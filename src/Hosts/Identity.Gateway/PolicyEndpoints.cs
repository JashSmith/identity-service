using Identity.Application;
using Identity.Application.Policy;
using Identity.Contracts;
using Identity.Gateway.Errors;
using PolicyEntity = Identity.Domain.Entities.Policy.Policy;
using PolicyDecisionLogEntity = Identity.Domain.Entities.Policy.PolicyDecisionLog;
using Microsoft.AspNetCore.Http.HttpResults;

namespace Identity.Gateway;

public static class PolicyEndpoints
{
    public static IEndpointRouteBuilder MapPolicy(this IEndpointRouteBuilder app)
    {
        var g = app.MapGroup("/api/identity/policy").WithTags("Policy").RequireAuthorization();

        g.MapGet("", async (IPolicyStore store, CancellationToken ct) =>
                (await store.ListAsync(ct)).ToHttpResult(list => Results.Ok(list)))
            .WithName("ListPolicies").Produces<IReadOnlyList<PolicyEntity>>(200);

        g.MapGet("{id:guid}", async (Guid id, IPolicyStore store, CancellationToken ct) =>
                (await store.GetAsync(id, ct)).ToHttpResult(p => p is null ? Results.NotFound() : Results.Ok(p)))
            .WithName("GetPolicy").Produces<PolicyEntity>(200).ProducesProblem(404);

        g.MapPost("", async (PolicyEntity policy, IPolicyStore store, CancellationToken ct) =>
                (await store.CreateAsync(policy, ct)).ToHttpResult(p => Results.Created($"/api/identity/policy/{p.Id}", p)))
            .WithName("CreatePolicy").Produces<PolicyEntity>(201);

        g.MapPut("{id:guid}", async (Guid id, PolicyEntity policy, IPolicyStore store, CancellationToken ct) =>
            {
                policy.Id = id;
                return (await store.UpdateAsync(policy, ct)).ToHttpResult(() => Results.NoContent());
            })
            .WithName("UpdatePolicy").Produces(204).ProducesProblem(404);

        g.MapDelete("{id:guid}", async (Guid id, IPolicyStore store, CancellationToken ct) =>
                (await store.DeleteAsync(id, ct)).ToHttpResult(() => Results.NoContent()))
            .WithName("DeletePolicy").Produces(204).ProducesProblem(404);

        g.MapPost("decide", async (PolicyDecisionRequest req, IPolicyStore store, IPolicyEvaluator evaluator, CancellationToken ct) =>
            {
                var applicable = await store.GetApplicableAsync(req.TargetKind ?? "User", req.TargetId ?? string.Empty, ct);
                if (!applicable.IsSuccess) return Results.Problem(applicable.Error!.Message);
                var ctx = new PolicyEvaluationContext(
                    req.Subject ?? string.Empty,
                    req.Resource ?? string.Empty,
                    req.ResourceType ?? "Printer",
                    req.OuId,
                    req.DeviceId,
                    req.DeviceOs,
                    req.Now ?? DateTimeOffset.UtcNow,
                    req.TimeZone is null ? TimeZoneInfo.Utc : TimeZoneInfo.FindSystemTimeZoneById(req.TimeZone));
                var decision = evaluator.Evaluate(ctx, applicable.Value);
                await store.LogDecisionAsync(new PolicyDecisionLogEntity
                {
                    Subject = ctx.Subject,
                    Resource = ctx.Resource,
                    Decision = decision.Decision,
                    PolicyIds = string.Join(",", decision.PolicyIds),
                    CorrelationId = req.CorrelationId,
                }, ct);
                return Results.Ok(decision);
            })
            .WithName("DecidePolicy").Produces<PolicyDecision>(200);

        return app;
    }
}

public sealed record PolicyDecisionRequest(
    string? Subject,
    string? Resource,
    string? ResourceType,
    string? TargetKind,
    string? TargetId,
    Guid? OuId,
    Guid? DeviceId,
    string? DeviceOs,
    DateTimeOffset? Now,
    string? TimeZone,
    string? CorrelationId);
