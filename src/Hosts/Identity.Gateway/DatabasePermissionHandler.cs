using Identity.Application.Authorization;
using Microsoft.AspNetCore.Authorization;
using Nexid.Identity.Authorization;

namespace Identity.Gateway;

/// <summary>
/// Grants a permission policy from the authorization database, not from the token: the user's access
/// context (permissions of the user's roles and groups) is resolved for the token's <c>sub</c> and cached.
/// The claim-based handler stays registered as a second source during the migration.
/// </summary>
/// <param name="scopes">Creates a scope per request, because the resolver and the DbContext are scoped.</param>
public sealed class DatabasePermissionHandler(IServiceScopeFactory scopes) : AuthorizationHandler<PermissionRequirement>
{
    protected override async Task HandleRequirementAsync(AuthorizationHandlerContext context, PermissionRequirement requirement)
    {
        var subject = context.User.FindFirst("sub")?.Value;
        if (!Guid.TryParse(subject, out var userId)) return;

        await using var scope = scopes.CreateAsyncScope();
        var access = scope.ServiceProvider.GetRequiredService<AccessService>();
        var resolved = await access.GetContextAsync(userId, CancellationToken.None);
        if (!resolved.IsSuccess) return;

        if (resolved.Value.Permissions.Contains(requirement.Permission, StringComparer.Ordinal)) context.Succeed(requirement);
    }
}
