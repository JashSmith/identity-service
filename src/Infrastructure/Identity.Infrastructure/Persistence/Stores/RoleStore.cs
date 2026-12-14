using Identity.Application;
using Identity.Application.Authorization;
using Identity.Application.Permissions;
using Identity.Contracts.Authorization;
using Identity.Domain.Entities.Access;
using Microsoft.EntityFrameworkCore;

namespace Identity.Infrastructure.Persistence.Stores;

/// <inheritdoc />
internal sealed class RoleStore(AuthorizationDbContext db, IAccessActor actor, TimeProvider clock,
    IPermissionCatalogSync? catalogSync = null) : StoreBase(db, actor, clock), IRoleStore
{
    public async Task<Result<IReadOnlyCollection<AccessRoleDto>>> ListAsync(CancellationToken ct)
    {
        var items = await Db.Roles
            .OrderBy(r => r.Name)
            .Select(r => new AccessRoleDto(r.Id, r.Name, r.Description, r.IsSuperAdmin, r.IsSystem, r.IsActive,
                r.Permissions.Count, Db.UserRoles.Count(u => u.RoleId == r.Id)))
            .ToListAsync(ct);
        return Result<IReadOnlyCollection<AccessRoleDto>>.Success(items);
    }

    public async Task<Result<AccessRoleDetailDto>> GetAsync(Guid id, CancellationToken ct) =>
        await DetailAsync(id, ct) is { } detail
            ? Result<AccessRoleDetailDto>.Success(detail)
            : Error.NotFound("role.not_found", "No role has this id.");

    public async Task<Result<AccessRoleDetailDto>> CreateAsync(CreateAccessRoleRequest request, CancellationToken ct)
    {
        if (await Db.Roles.AnyAsync(r => r.Name == request.Name, ct))
            return Error.Conflict("role.already_exists", $"A role named {Quote(request.Name)} exists.");

        var permissions = await PermissionsAsync(request.Permissions, ct);
        if (permissions.Error is not null) return permissions.Error;

        var role = new Role { Name = request.Name, Description = request.Description };
        foreach (var permission in permissions.Value)
            role.Permissions.Add(new RolePermission
            {
                RoleId = role.Id, PermissionId = permission.Id, CreatedAt = Now, CreatedBy = ActorSub,
            });
        Db.Roles.Add(role);
        Audit("role.create", "role", role.Id, new { role.Name, Permissions = request.Permissions });

        var saved = await SaveAsync(Error.Conflict("role.already_exists", $"A role named {Quote(request.Name)} exists."), ct);
        if (!saved.IsSuccess) return saved.Error!;
        return Result<AccessRoleDetailDto>.Success((await DetailAsync(role.Id, ct))!);
    }

    public async Task<Result> UpdateAsync(Guid id, UpdateAccessRoleRequest request, CancellationToken ct)
    {
        var role = await Db.Roles.SingleOrDefaultAsync(r => r.Id == id, ct);
        if (role is null) return Error.NotFound("role.not_found", "No role has this id.");

        if (request.Description is not null) role.Description = request.Description;
        if (request.IsActive is { } isActive)
        {
            if (role.IsSystem && !isActive)
                return Error.Conflict("role.system", "A system role cannot be deactivated.");
            role.IsActive = isActive;
        }

        Audit("role.update", "role", id, new { role.Description, role.IsActive });
        return await SaveAsync(ct);
    }

    public async Task<Result> DeleteAsync(Guid id, CancellationToken ct)
    {
        var role = await Db.Roles.SingleOrDefaultAsync(r => r.Id == id, ct);
        if (role is null) return Error.NotFound("role.not_found", "No role has this id.");
        if (role.IsSystem || role.IsSuperAdmin)
            return Error.Conflict("role.reserved", "A system or super-admin role cannot be deleted.");
        if (await Db.UserRoles.AnyAsync(u => u.RoleId == id, ct) || await Db.GroupRoles.AnyAsync(g => g.RoleId == id, ct))
            return Error.Conflict("role.in_use", "Users or groups still hold this role.");

        Db.Roles.Remove(role);
        Audit("role.delete", "role", id, new { role.Name });
        return await SaveAsync(ct);
    }

    public async Task<Result> SetPermissionsAsync(Guid id, IReadOnlyCollection<string> permissions,
        CancellationToken ct)
    {
        var role = await Db.Roles.Include(r => r.Permissions).SingleOrDefaultAsync(r => r.Id == id, ct);
        if (role is null) return Error.NotFound("role.not_found", "No role has this id.");

        var resolved = await PermissionsAsync(permissions, ct);
        if (resolved.Error is not null) return resolved.Error;
        var wanted = resolved.Value.Select(p => p.Id).ToHashSet();

        foreach (var link in role.Permissions.Where(l => !wanted.Contains(l.PermissionId)).ToArray())
            role.Permissions.Remove(link);
        var present = role.Permissions.Select(l => l.PermissionId).ToHashSet();
        foreach (var permissionId in wanted.Where(pid => !present.Contains(pid)))
            role.Permissions.Add(new RolePermission
            {
                RoleId = id, PermissionId = permissionId, CreatedAt = Now, CreatedBy = ActorSub,
            });

        Audit("role.permissions", "role", id, new { Permissions = permissions });
        return await SaveAsync(ct);
    }

    public async Task<Result> SetScopePolicyAsync(Guid id, SetRoleScopePolicyRequest request, CancellationToken ct)
    {
        var role = await Db.Roles.SingleOrDefaultAsync(r => r.Id == id, ct);
        if (role is null) return Error.NotFound("role.not_found", "No role has this id.");

        var required = request.Required.ToHashSet(StringComparer.Ordinal);
        var wanted = required.Concat(request.Allowed).ToHashSet(StringComparer.Ordinal);
        var scopes = await Db.ScopeDefinitions.Where(s => wanted.Contains(s.Key)).ToListAsync(ct);
        var missing = wanted.Except(scopes.Select(s => s.Key), StringComparer.Ordinal).ToArray();
        if (missing.Length > 0)
            return Error.Validation("scope.not_found", $"Unknown scope keys: {string.Join(", ", missing)}.",
                new Dictionary<string, string[]> { ["scopes"] = missing });

        var existing = await Db.RoleScopeRestrictions.Where(r => r.RoleId == id).ToListAsync(ct);
        var keptScopeIds = scopes.Select(s => s.Id).ToHashSet();
        foreach (var restriction in existing.Where(r => !keptScopeIds.Contains(r.ScopeId)).ToArray())
            Db.RoleScopeRestrictions.Remove(restriction);
        foreach (var scope in scopes)
        {
            var link = existing.FirstOrDefault(r => r.ScopeId == scope.Id);
            if (link is null)
                Db.RoleScopeRestrictions.Add(new RoleScopeRestriction
                {
                    RoleId = id, ScopeId = scope.Id, IsRequired = required.Contains(scope.Key), CreatedAt = Now,
                });
            else
                link.IsRequired = required.Contains(scope.Key);
        }

        Audit("role.scope-policy", "role", id, new { Required = request.Required, Allowed = request.Allowed });
        return await SaveAsync(ct);
    }

    public async Task<Result> AssignToUserAsync(Guid roleId, Guid keycloakUserId, CancellationToken ct)
    {
        if (!await Db.Roles.AnyAsync(r => r.Id == roleId, ct))
            return Error.NotFound("role.not_found", "No role has this id.");
        if (await Db.UserRoles.AnyAsync(u => u.RoleId == roleId && u.KeycloakUserId == keycloakUserId, ct))
            return Result.Success();

        Db.UserRoles.Add(new UserRoleAssignment
        {
            RoleId = roleId, KeycloakUserId = keycloakUserId, CreatedAt = Now, CreatedBy = ActorSub,
        });
        Audit("role.assign", "user", keycloakUserId, new { RoleId = roleId });
        return await SaveAsync(ct);
    }

    public async Task<Result> UnassignFromUserAsync(Guid roleId, Guid keycloakUserId, CancellationToken ct)
    {
        var link = await Db.UserRoles.SingleOrDefaultAsync(
            u => u.RoleId == roleId && u.KeycloakUserId == keycloakUserId, ct);
        if (link is null) return Error.NotFound("role.not_assigned", "The user does not hold this role.");

        Db.UserRoles.Remove(link);
        Audit("role.unassign", "user", keycloakUserId, new { RoleId = roleId });
        return await SaveAsync(ct);
    }

    /// <summary>Resolves permission names; a name the database does not know is copied from Keycloak first.</summary>
    private Task<Result<IReadOnlyCollection<Permission>>> PermissionsAsync(
        IReadOnlyCollection<string>? names, CancellationToken ct) =>
        PermissionResolver.ResolveAsync(Db, catalogSync, names ?? [], ct);

    private async Task<AccessRoleDetailDto?> DetailAsync(Guid id, CancellationToken ct)
    {
        var role = await Db.Roles.Include(r => r.Permissions).SingleOrDefaultAsync(r => r.Id == id, ct);
        if (role is null) return null;

        var permissionIds = role.Permissions.Select(p => p.PermissionId).ToArray();
        var permissions = await Db.Permissions.Where(p => permissionIds.Contains(p.Id))
            .OrderBy(p => p.Name).Select(p => p.Name).ToListAsync(ct);
        var restrictions = await Db.RoleScopeRestrictions.Where(r => r.RoleId == id).ToListAsync(ct);
        var scopeKeys = await ScopeKeysAsync(restrictions.Select(r => r.ScopeId).ToArray(), ct);
        var users = await Db.UserRoles.Where(u => u.RoleId == id).Select(u => u.KeycloakUserId).ToListAsync(ct);

        return new AccessRoleDetailDto(role.Id, role.Name, role.Description, role.IsSuperAdmin, role.IsSystem,
            role.IsActive, permissions,
            restrictions.Where(r => r.IsRequired).Select(r => scopeKeys.GetValueOrDefault(r.ScopeId)).OfType<string>().Order().ToArray(),
            restrictions.Where(r => !r.IsRequired).Select(r => scopeKeys.GetValueOrDefault(r.ScopeId)).OfType<string>().Order().ToArray(),
            users);
    }

    private async Task<Dictionary<Guid, string>> ScopeKeysAsync(Guid[] ids, CancellationToken ct) =>
        ids.Length == 0
            ? []
            : await Db.ScopeDefinitions.Where(s => ids.Contains(s.Id)).ToDictionaryAsync(s => s.Id, s => s.Key, ct);
}
