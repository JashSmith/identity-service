using Identity.Application;
using Identity.Application.Authorization;
using Identity.Contracts.Authorization;
using Microsoft.EntityFrameworkCore;

namespace Identity.Infrastructure.Persistence.Stores;

/// <summary>
/// Reads everything a user may do. Permissions come from the user's roles and from the roles of the
/// groups the user is in (the group tree included). A super-admin role grants every permission of
/// every active application. Claims and scopes are the union of the role values and the user values.
/// </summary>
internal sealed class AccessResolver(AuthorizationDbContext db) : IAccessResolver
{
    public async Task<Result<AccessContextDto>> ResolveAsync(Guid keycloakUserId, CancellationToken ct)
    {
        var groups = await GroupChainAsync(keycloakUserId, ct);
        var directRoles = await db.UserRoles.Where(u => u.KeycloakUserId == keycloakUserId)
            .Select(u => u.RoleId).ToListAsync(ct);
        var rolesOfGroups = groups.Count == 0
            ? []
            : await db.GroupRoles.Where(g => groups.Contains(g.GroupId)).Select(g => g.RoleId).ToListAsync(ct);
        var roleIds = directRoles.Concat(rolesOfGroups).Distinct().ToArray();

        var roles = await db.Roles.Where(r => roleIds.Contains(r.Id)).ToListAsync(ct);
        var activeRoleIds = roles.Where(r => r.IsActive).Select(r => r.Id).ToArray();
        var unrestricted = roles.Any(r => r.IsSuperAdmin && r.IsActive);

        // A stored name is the application's local permission (Module:Resource:Action); the token and every
        // policy use the full name {application}:{Module}:{Resource}:{Action}.
        var stored = unrestricted
            ? await db.Permissions
                .Where(p => !p.IsDeprecated && p.Application!.IsActive)
                .Select(p => new { Client = p.Application!.KeycloakClientId, p.Name }).ToListAsync(ct)
            : await db.RolePermissions
                .Where(l => activeRoleIds.Contains(l.RoleId) && !l.Permission!.IsDeprecated &&
                            l.Permission.Application!.IsActive)
                .Select(l => new { Client = l.Permission!.Application!.KeycloakClientId, l.Permission!.Name })
                .ToListAsync(ct);
        var permissions = stored.Select(p => Qualify(p.Client, p.Name))
            .Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal).ToList();

        var roleClaims = activeRoleIds.Length == 0
            ? []
            : await db.RoleClaimValues.Where(c => activeRoleIds.Contains(c.RoleId))
                .Select(c => new { c.ClaimDefinition!.Key, c.Value }).ToListAsync(ct);
        var userClaims = await db.UserClaimValues.Where(c => c.KeycloakUserId == keycloakUserId)
            .Select(c => new { c.ClaimDefinition!.Key, c.Value }).ToListAsync(ct);
        var claims = Group(roleClaims.Select(c => (c.Key, c.Value)).Concat(userClaims.Select(c => (c.Key, c.Value))));

        var scopeValues = await db.UserScopeValues.Where(v => v.KeycloakUserId == keycloakUserId)
            .Select(v => new { v.Scope!.Key, v.Value }).ToListAsync(ct);
        var scopes = Group(scopeValues.Select(v => (v.Key, v.Value)));

        return Result<AccessContextDto>.Success(new AccessContextDto(keycloakUserId, permissions,
            roles.Where(r => r.IsActive).Select(r => r.Name).OrderBy(n => n).ToArray(), groups,
            claims, scopes));
    }

    /// <summary>A stored local name becomes the full name, unless it already carries it.</summary>
    private static string Qualify(string clientId, string name) =>
        name.StartsWith(clientId + ":", StringComparison.Ordinal) ? name : $"{clientId}:{name}";

    /// <summary>The groups of the user and every ancestor of them.</summary>
    private async Task<IReadOnlyCollection<Guid>> GroupChainAsync(Guid keycloakUserId, CancellationToken ct)
    {
        var direct = await db.UserGroups.Where(u => u.KeycloakUserId == keycloakUserId)
            .Select(u => u.GroupId).ToListAsync(ct);
        if (direct.Count == 0) return [];

        var parents = await db.Groups.ToDictionaryAsync(g => g.Id, g => g.ParentId, ct);
        var result = new HashSet<Guid>();
        var pending = new Queue<Guid>(direct);
        while (pending.TryDequeue(out var groupId))
        {
            if (!result.Add(groupId)) continue;
            if (parents.TryGetValue(groupId, out var parent) && parent is { } next) pending.Enqueue(next);
        }

        return result;
    }

    private static IReadOnlyDictionary<string, IReadOnlyCollection<string>> Group(
        IEnumerable<(string Key, string Value)> values) =>
        values.GroupBy(v => v.Key, StringComparer.Ordinal)
            .ToDictionary(g => g.Key, g => (IReadOnlyCollection<string>)g.Select(v => v.Value)
                .Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal).ToArray(), StringComparer.Ordinal);
}
