#pragma warning disable ASPDEPR002
using Identity.Application;
using Identity.Application.Authorization;
using Identity.Application.Scope;
using Identity.Contracts;
using Identity.Gateway.Errors;

namespace Identity.Gateway;

public static class AccessContextEndpoints
{
    public static RouteGroupBuilder MapAccessContext(this IEndpointRouteBuilder app)
    {
        var g = app.MapGroup("/api/identity").WithTags("Access");
        g.MapGet("/access-context", async (ICurrentUserContext current, AccessService access, IUserScopeReader scopes,
                CancellationToken ct) =>
            {
                if (current.UserId is null || !Guid.TryParse(current.UserId, out var userId)) return Results.Unauthorized();

                // The authorization database is the source of truth; the answer is cached per authorization version.
                var context = await access.GetContextAsync(userId, ct);
                if (!context.IsSuccess) return context.Error!.ToProblem();
                var document = await scopes.GetAsync(current.UserId, ct);
                if (!document.IsSuccess) return document.Error!.ToProblem();

                return Results.Ok(new AccessContextResponse(
                    current.UserId, current.Username,
                    context.Value.Permissions.ToArray(),
                    document.Value.Assignments.ToArray(),
                    context.Value.Scopes));
            }).RequireAuthorization()
            .WithName("GetAccessContext")
            .Produces<AccessContextResponse>(200)
            .WithOpenApi(o =>
            {
                o.Summary = "Current user's permissions + scoped assignments (authorization database, group ∪ user)";
                return o;
            });
        return g;
    }
}
