using Identity.Application;
using Identity.Application.Endpoints;
using Identity.Application.Policy;
using ComplianceStateEntity = Identity.Domain.Entities.Policy.ComplianceState;
using Identity.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;

namespace Identity.Gateway;

public static class EndpointEndpoints
{
    public static IEndpointRouteBuilder MapEndpoints(this IEndpointRouteBuilder app)
    {
        var g = app.MapGroup("/api/identity/endpoints").WithTags("Endpoints").RequireAuthorization();

        g.MapGet("compliance", async (AuthorizationDbContext db, CancellationToken ct) =>
            {
                var list = await db.ComplianceStates.AsNoTracking().ToListAsync(ct);
                return Results.Ok(list);
            })
            .WithName("ListCompliance").Produces<IReadOnlyList<ComplianceStateEntity>>(200);

        g.MapPost("{deviceId:guid}/check", async (Guid deviceId, IPolicyStore store, IPolicyEvaluator evaluator,
            AuthorizationDbContext db, INetworkAccessPolicy net, CancellationToken ct) =>
            {
                var device = await db.Devices.AsNoTracking().FirstOrDefaultAsync(d => d.Id == deviceId, ct);
                if (device is null) return Results.NotFound();
                var targetKind = "Device";
                var targetId = deviceId.ToString();
                var applicable = await store.GetApplicableAsync(targetKind, targetId, ct);
                if (!applicable.IsSuccess) return Results.Problem(applicable.Error!.Message);
                var subject = device.AssignedUserId?.ToString() ?? ("device:" + deviceId);
                var ctx = new PolicyEvaluationContext(subject,
                    "device:" + deviceId, "Device", device.OuId, deviceId, device.Os,
                    DateTimeOffset.UtcNow, TimeZoneInfo.Utc);
                var decision = evaluator.Evaluate(ctx, applicable.Value);
                var state = decision.Decision == "Allow" ? "Compliant" : "NonCompliant";
                var existing = await db.ComplianceStates.FirstOrDefaultAsync(c => c.DeviceId == deviceId, ct);
                if (existing is null)
                {
                    existing = new ComplianceStateEntity { DeviceId = deviceId, State = state, CheckedAt = DateTimeOffset.UtcNow };
                    db.ComplianceStates.Add(existing);
                }
                else
                {
                    existing.State = state;
                    existing.CheckedAt = DateTimeOffset.UtcNow;
                }
                await db.SaveChangesAsync(ct);
                var allowed = await net.IsAllowedAsync(ctx.Subject, deviceId, ct);
                return Results.Ok(new { decision = decision.Decision, compliance = state, networkAllowed = allowed });
            })
            .WithName("CheckDeviceCompliance").Produces(200);

        g.MapPost("{deviceId:guid}/enroll", async (Guid deviceId, IEndpointOrchestrator orch, AuthorizationDbContext db, CancellationToken ct) =>
            {
                var device = await db.Devices.FirstOrDefaultAsync(d => d.Id == deviceId, ct);
                if (device is null) return Results.NotFound();
                var r = await orch.EnrollAsync(device, ct);
                return r.IsSuccess ? Results.NoContent() : Results.Problem(r.Error!.Message);
            })
            .WithName("EnrollDevice").Produces(204).ProducesProblem(404);

        return app;
    }
}
