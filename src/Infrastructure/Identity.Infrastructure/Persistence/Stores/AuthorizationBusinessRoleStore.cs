using Identity.Application;
using Identity.Application.Authorization;
using Identity.Application.Permissions;
using Identity.Contracts;
using Identity.Domain.Entities.Access;
using Microsoft.EntityFrameworkCore;

namespace Identity.Infrastructure.Persistence.Stores;

/// <summary>
/// Business roles kept in this service's own database instead of Keycloak groups. The role name is the
/// identity the API and the console use; permissions are stored as links to the permission catalog and
/// the scope policy as links to the scope definitions.
/// </summary>
internal sealed class AuthorizationBusinessRoleStore(AuthorizationDbContext db, IAccessActor actor,
    TimeProvider clock, IPermissionCatalogSync? catalogSync = null) : StoreBase(db, actor, clock), IBusinessRoleStore
{
    public async Task<Result<BusinessRoleDto>> GetAsync(string name, CancellationToken ct) =>
        await ReadAsync(name, ct) is { } role
            ? Result<BusinessRoleDto>.Success(role)
            : Error.NotFound("role.not_found", $"No role is named {Quote(name)}.");

    public async Task<Result<IReadOnlyCollection<BusinessRoleDto>>> ListAsync(CancellationToken ct)
    {
        var names = await Db.Roles.OrderBy(r => r.Name).Select(r => r.Name).ToListAsync(ct);
        var roles = new List<BusinessRoleDto>(names.Count);
        foreach (var name in names)
            if (await ReadAsync(name, ct) is { } role) roles.Add(role);
        return Result<IReadOnlyCollection<BusinessRoleDto>>.Success(roles);
    }

    public async Task<Result<BusinessRoleDto>> CreateAsync(string name, string? description,
        IReadOnlyCollection<string> permissions, RoleScopePolicy? scopePolicy, CancellationToken ct)
    {
        if (await Db.Roles.AnyAsync(r => r.Name == name, ct))
            return Error.Conflict("role.already_exists", $"A role named {Quote(name)} exists.");

        var resolved = await PermissionsAsync(permissions, ct);
        if (resolved.Error is not null) return resolved.Error;

        var role = new Role { Name = name, Description = description };
        foreach (var permission in resolved.Value)
            role.Permissions.Add(new RolePermission
            {
                RoleId = role.Id, PermissionId = permission.Id, CreatedAt = Now, CreatedBy = ActorSub,
            });
        Db.Roles.Add(role);
        Audit("role.create", "role", role.Id, new { role.Name, Permissions = permissions });
        var saved = await SaveAsync(Error.Conflict("role.already_exists", $"A role named {Quote(name)} exists."), ct);
        if (!saved.IsSuccess) return saved.Error!;

        if (scopePolicy is not null)
        {
            var policy = await ApplyPolicyAsync(role.Id, scopePolicy, ct);
            if (!policy.IsSuccess) return policy.Error!;
        }

        return await GetAsync(name, ct);
    }

    public async Task<Result> SetScopePolicyAsync(string name, RoleScopePolicy policy, CancellationToken ct)
    {
        var role = await Db.Roles.SingleOrDefaultAsync(r => r.Name == name, ct);
        if (role is null) return Error.NotFound("role.not_found", $"No role is named {Quote(name)}.");
        return await ApplyPolicyAsync(role.Id, policy, ct);
    }

    public async Task<Result<BusinessRoleDto>> UpdateAsync(string name, string? description, CancellationToken ct)
    {
        var role = await Db.Roles.SingleOrDefaultAsync(r => r.Name == name, ct);
        if (role is null) return Error.NotFound("role.not_found", $"No role is named {Quote(name)}.");

        role.Description = description;
        Audit("role.update", "role", role.Id, new { role.Description });
        var saved = await SaveAsync(ct);
        return saved.IsSuccess ? await GetAsync(name, ct) : saved.Error!;
    }

    public async Task<Result> DeleteAsync(string name, CancellationToken ct)
    {
        var role = await Db.Roles.SingleOrDefaultAsync(r => r.Name == name, ct);
        if (role is null) return Error.NotFound("role.not_found", $"No role is named {Quote(name)}.");
        if (role.IsSystem || role.IsSuperAdmin)
            return Error.Conflict("role.reserved", "A system or super-admin role cannot be deleted.");
        if (await Db.UserRoles.AnyAsync(u => u.RoleId == role.Id, ct) ||
            await Db.GroupRoles.AnyAsync(g => g.RoleId == role.Id, ct))
            return Error.Conflict("role.in_use", "Users or groups still hold this role.");

        Db.Roles.Remove(role);
        Audit("role.delete", "role", role.Id, new { role.Name });
        return await SaveAsync(ct);
    }

    public async Task<Result<IReadOnlyCollection<string>>> GetEffectivePermissionsAsync(string name,
        CancellationToken ct)
    {
        var role = await Db.Roles.Include(r => r.Permissions).SingleOrDefaultAsync(r => r.Name == name, ct);
        if (role is null) return Error.NotFound("role.not_found", $"No role is named {Quote(name)}.");

        var ids = role.Permissions.Select(p => p.PermissionId).ToArray();
        var names = await Db.Permissions.Where(p => ids.Contains(p.Id)).OrderBy(p => p.Name)
            .Select(p => p.Name).ToListAsync(ct);
        return Result<IReadOnlyCollection<string>>.Success(names);
    }

    public async Task<Result> AddPermissionsAsync(string name, IReadOnlyCollection<string> permissions,
        CancellationToken ct)
    {
        var role = await Db.Roles.Include(r => r.Permissions).SingleOrDefaultAsync(r => r.Name == name, ct);
        if (role is null) return Error.NotFound("role.not_found", $"No role is named {Quote(name)}.");

        var resolved = await PermissionsAsync(permissions, ct);
        if (resolved.Error is not null) return resolved.Error;
        var present = role.Permissions.Select(p => p.PermissionId).ToHashSet();
        foreach (var permission in resolved.Value.Where(p => !present.Contains(p.Id)))
            role.Permissions.Add(new RolePermission
            {
                RoleId = role.Id, PermissionId = permission.Id, CreatedAt = Now, CreatedBy = ActorSub,
            });

        Audit("role.permissions-add", "role", role.Id, new { Permissions = permissions });
        return await SaveAsync(ct);
    }

    public async Task<Result> RemovePermissionAsync(string name, string permission, CancellationToken ct)
    {
        var role = await Db.Roles.Include(r => r.Permissions).SingleOrDefaultAsync(r => r.Name == name, ct);
        if (role is null) return Error.NotFound("role.not_found", $"No role is named {Quote(name)}.");

        var permissionId = await Db.Permissions.Where(p => p.Name == permission).Select(p => p.Id)
            .SingleOrDefaultAsync(ct);
        var link = permissionId == Guid.Empty
            ? null
            : role.Permissions.FirstOrDefault(p => p.PermissionId == permissionId);
        if (link is null)
            return Error.NotFound("permission.not_assigned", "The role does not carry this permission.");

        role.Permissions.Remove(link);
        Audit("role.permission-remove", "role", role.Id, new { Permission = permission });
        return await SaveAsync(ct);
    }

    public async Task<Result> SetPermissionsAsync(string name, IReadOnlyCollection<string> permissions,
        CancellationToken ct)
    {
        var role = await Db.Roles.Include(r => r.Permissions).SingleOrDefaultAsync(r => r.Name == name, ct);
        if (role is null) return Error.NotFound("role.not_found", $"No role is named {Quote(name)}.");

        var resolved = await PermissionsAsync(permissions, ct);
        if (resolved.Error is not null) return resolved.Error;
        var wanted = resolved.Value.Select(p => p.Id).ToHashSet();

        foreach (var link in role.Permissions.Where(p => !wanted.Contains(p.PermissionId)).ToArray())
            role.Permissions.Remove(link);
        var present = role.Permissions.Select(p => p.PermissionId).ToHashSet();
        foreach (var permissionId in wanted.Where(id => !present.Contains(id)))
            role.Permissions.Add(new RolePermission
            {
                RoleId = role.Id, PermissionId = permissionId, CreatedAt = Now, CreatedBy = ActorSub,
            });

        Audit("role.permissions-set", "role", role.Id, new { Permissions = permissions });
        return await SaveAsync(ct);
    }

    /// <summary>Replaces the required and allowed scope keys of the role.</summary>
    private async Task<Result> ApplyPolicyAsync(Guid roleId, RoleScopePolicy policy, CancellationToken ct)
    {
        var required = policy.Required.ToHashSet(StringComparer.Ordinal);
        var wanted = required.Concat(policy.Allowed).ToHashSet(StringComparer.Ordinal);
        var scopes = wanted.Count == 0
            ? []
            : await Db.ScopeDefinitions.Where(s => wanted.Contains(s.Key)).ToListAsync(ct);
        var missing = wanted.Except(scopes.Select(s => s.Key), StringComparer.Ordinal).ToArray();
        if (missing.Length > 0)
            return Error.Validation("scope.not_found", $"Unknown scope keys: {string.Join(", ", missing)}.",
                new Dictionary<string, string[]> { ["scopes"] = missing });

        var existing = await Db.RoleScopeRestrictions.Where(r => r.RoleId == roleId).ToListAsync(ct);
        var kept = scopes.Select(s => s.Id).ToHashSet();
        foreach (var link in existing.Where(r => !kept.Contains(r.ScopeId)).ToArray())
            Db.RoleScopeRestrictions.Remove(link);
        foreach (var scope in scopes)
        {
            var link = existing.FirstOrDefault(r => r.ScopeId == scope.Id);
            if (link is null)
                Db.RoleScopeRestrictions.Add(new RoleScopeRestriction
                {
                    RoleId = roleId, ScopeId = scope.Id, IsRequired = required.Contains(scope.Key), CreatedAt = Now,
                });
            else
                link.IsRequired = required.Contains(scope.Key);
        }

        Audit("role.scope-policy", "role", roleId, new { Required = policy.Required, Allowed = policy.Allowed });
        return await SaveAsync(ct);
    }

    private async Task<BusinessRoleDto?> ReadAsync(string name, CancellationToken ct)
    {
        var role = await Db.Roles.Include(r => r.Permissions).SingleOrDefaultAsync(r => r.Name == name, ct);
        if (role is null) return null;

        var ids = role.Permissions.Select(p => p.PermissionId).ToArray();
        var permissions = ids.Length == 0
            ? []
            : await Db.Permissions.Where(p => ids.Contains(p.Id)).OrderBy(p => p.Name).Select(p => p.Name)
                .ToListAsync(ct);
        var restrictions = await Db.RoleScopeRestrictions.Where(r => r.RoleId == role.Id).ToListAsync(ct);
        var scopeIds = restrictions.Select(r => r.ScopeId).ToArray();
        var keys = scopeIds.Length == 0
            ? new Dictionary<Guid, string>()
            : await Db.ScopeDefinitions.Where(s => scopeIds.Contains(s.Id))
                .ToDictionaryAsync(s => s.Id, s => s.Key, ct);

        string[] OfKind(bool required) => restrictions.Where(r => r.IsRequired == required)
            .Select(r => keys.GetValueOrDefault(r.ScopeId)).OfType<string>().Order(StringComparer.Ordinal).ToArray();

        return new BusinessRoleDto(role.Name, role.Description, Composite: false, permissions, OfKind(true),
            OfKind(false));
    }

    /// <summary>Resolves permission names; a name the database does not know is copied from Keycloak first.</summary>
    private Task<Result<IReadOnlyCollection<Permission>>> PermissionsAsync(IReadOnlyCollection<string> names,
        CancellationToken ct) => PermissionResolver.ResolveAsync(Db, catalogSync, names, ct);
}
