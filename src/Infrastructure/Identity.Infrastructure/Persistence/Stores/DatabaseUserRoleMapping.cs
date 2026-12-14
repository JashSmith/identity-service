using Identity.Application;
using Identity.Application.Authorization;
using Identity.Domain.Entities.Access;
using Microsoft.EntityFrameworkCore;

namespace Identity.Infrastructure.Persistence.Stores;

/// <summary>
/// User membership in a business role, stored in the authorization database. Business roles are no longer
/// Keycloak groups, so assignment writes <c>idn_user_role</c> instead of a group membership.
/// </summary>
internal sealed class DatabaseUserRoleMapping(AuthorizationDbContext db, IAccessActor actor, TimeProvider clock)
    : IUserRoleMapping
{
    /// <inheritdoc />
    public async Task<Result> AssignRoleAsync(string userId, string roleName, CancellationToken ct)
    {
        if (!Guid.TryParse(userId, out var keycloakUserId))
            return Error.Validation("user.invalid_id", "The user id must be a UUID.");

        var role = await db.Roles.SingleOrDefaultAsync(r => r.Name == roleName, ct);
        if (role is null)
            return Error.NotFound("role.not_found", $"Business role '{roleName}' was not found.");
        if (role.IsSuperAdmin)
            return Error.Validation("role.reserved", $"Role '{roleName}' can not be assigned here.");

        if (await db.UserRoles.AnyAsync(u => u.RoleId == role.Id && u.KeycloakUserId == keycloakUserId, ct))
            return Result.Success();

        db.UserRoles.Add(new UserRoleAssignment
        {
            RoleId = role.Id, KeycloakUserId = keycloakUserId, CreatedAt = clock.GetUtcNow(), CreatedBy = actor.ActorSub,
        });
        await db.SaveChangesAsync(ct);
        return Result.Success();
    }

    /// <inheritdoc />
    public async Task<Result> UnassignRoleAsync(string userId, string roleName, CancellationToken ct)
    {
        if (!Guid.TryParse(userId, out var keycloakUserId)) return Result.Success();

        var role = await db.Roles.SingleOrDefaultAsync(r => r.Name == roleName, ct);
        if (role is null) return Result.Success();
        var link = await db.UserRoles.SingleOrDefaultAsync(
            u => u.RoleId == role.Id && u.KeycloakUserId == keycloakUserId, ct);
        if (link is null) return Result.Success();

        db.UserRoles.Remove(link);
        await db.SaveChangesAsync(ct);
        return Result.Success();
    }
}
