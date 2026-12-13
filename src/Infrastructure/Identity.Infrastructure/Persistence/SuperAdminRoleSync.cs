using Identity.Application;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace Identity.Infrastructure.Persistence;

/// <summary>
/// Mirrors the members of the Keycloak <c>super-admins</c> group into the authorization database's
/// <c>super-admin</c> role. Until this bridge runs, those administrators hold permissions only through
/// token claims, so removing the claim mappers would lock them out. Members are only added, never removed.
/// </summary>
public sealed class SuperAdminRoleSync(
    AuthorizationDbContext db,
    IAdminGroupDirectory directory,
    ILogger<SuperAdminRoleSync>? logger = null)
{
    /// <summary>Name of the database role that holds every permission.</summary>
    public const string RoleName = "super-admin";

    private readonly ILogger _logger = (ILogger?)logger ?? NullLogger.Instance;

    /// <summary>Ensures the super-admin role exists and every member of the Keycloak group holds it.</summary>
    public async Task<Result> EnsureAsync(CancellationToken ct)
    {
        var members = await directory.GetMemberIdsAsync(ReservedGroups.SuperAdmins, ct);
        if (!members.IsSuccess) return members.Error!;

        await db.Database.ExecuteSqlAsync(
            $"INSERT INTO idn_role (id, name, description, is_super_admin, is_system, is_active) VALUES (gen_random_uuid(), {RoleName}, 'Every permission of every active application; mirrored from the Keycloak super-admins group', true, true, true) ON CONFLICT (name) DO UPDATE SET is_super_admin = true, is_system = true, is_active = true",
            ct);

        var users = members.Value.Select(id => Guid.TryParse(id, out var userId) ? userId : (Guid?)null)
            .OfType<Guid>().Distinct().ToArray();
        var added = 0;
        foreach (var userId in users)
            added += await db.Database.ExecuteSqlAsync(
                $"INSERT INTO idn_user_role (keycloak_user_id, role_id, created_by) SELECT {userId}, id, 'bootstrap' FROM idn_role WHERE name = {RoleName} ON CONFLICT DO NOTHING",
                ct);

        if (added > 0)
            _logger.LogInformation("Gave the {Role} role to {Count} super-admin(s) from Keycloak", RoleName, added);
        return Result.Success();
    }
}
