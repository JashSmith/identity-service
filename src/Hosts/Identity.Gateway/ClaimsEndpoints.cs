using Identity.Application.Authorization;
using Identity.Contracts.Authorization;
using Identity.Gateway.Errors;

namespace Identity.Gateway;

/// <summary>
/// Claim admin endpoints. Claim definitions and the claim values of users and roles live in the
/// authorization database, not in Keycloak.
/// </summary>
public static class ClaimsEndpoints
{
    public static RouteGroupBuilder MapClaims(this IEndpointRouteBuilder app)
    {
        var g = app.MapGroup("/api/identity/claims").WithTags("Claims");

        g.MapGet("", async (ClaimService claims, CancellationToken ct) =>
                (await claims.ListAsync(ct)).ToHttpResult(items => Results.Ok(items)))
            .RequireAuthorization(IamPermissions.ApplicationsRead)
            .WithName("ListClaims")
            .Produces<IReadOnlyCollection<AccessClaimDto>>(200);

        g.MapPost("", async (CreateAccessClaimRequest request, ClaimService claims, CancellationToken ct) =>
                (await claims.CreateAsync(request, ct))
                .ToHttpResult(created => Results.Created($"/api/identity/claims/{created.Id}", created)))
            .WithValidation<CreateAccessClaimRequest>()
            .RequireAuthorization(IamPermissions.ApplicationsManage)
            .WithName("CreateClaim")
            .Produces<AccessClaimDto>(201).ProducesProblem(400).ProducesProblem(409);

        g.MapDelete("/{id:guid}", async (Guid id, ClaimService claims, CancellationToken ct) =>
                (await claims.DeleteAsync(id, ct)).ToHttpResult(() => Results.NoContent()))
            .RequireAuthorization(IamPermissions.ApplicationsManage)
            .WithName("DeleteClaim")
            .Produces(204).ProducesProblem(404);

        g.MapGet("/users/{userId:guid}/values", async (Guid userId, ClaimService claims, CancellationToken ct) =>
                (await claims.GetUserValuesAsync(userId, ct)).ToHttpResult(values => Results.Ok(values)))
            .RequireAuthorization(IamPermissions.UsersRead)
            .WithName("GetUserClaimValues")
            .Produces<IReadOnlyDictionary<string, IReadOnlyCollection<string>>>(200);

        g.MapPut("/users/{userId:guid}/values", async (Guid userId, SetClaimValuesRequest request, ClaimService claims,
                CancellationToken ct) =>
                (await claims.SetUserValuesAsync(userId, request, ct))
                .ToHttpResult(() => Results.Ok(new { claim = request.Key, request.Values })))
            .WithValidation<SetClaimValuesRequest>()
            .RequireAuthorization(IamPermissions.UsersManage)
            .WithName("SetUserClaimValues")
            .Produces<object>(200).ProducesProblem(400).ProducesProblem(404);

        g.MapPut("/roles/{roleId:guid}/values", async (Guid roleId, SetClaimValuesRequest request, ClaimService claims,
                CancellationToken ct) =>
                (await claims.SetRoleValuesAsync(roleId, request, ct))
                .ToHttpResult(() => Results.Ok(new { claim = request.Key, request.Values })))
            .WithValidation<SetClaimValuesRequest>()
            .RequireAuthorization(IamPermissions.RolesManage)
            .WithName("SetRoleClaimValues")
            .Produces<object>(200).ProducesProblem(400).ProducesProblem(404);

        return g;
    }
}
