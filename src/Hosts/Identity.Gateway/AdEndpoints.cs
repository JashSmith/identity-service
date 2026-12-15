using Identity.Application.Endpoints;
using Identity.Domain.Entities.Ad;
using Identity.Gateway.Errors;
using Identity.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;

namespace Identity.Gateway;

public static class AdEndpoints
{
    public static IEndpointRouteBuilder MapAd(this IEndpointRouteBuilder app)
    {
        var g = app.MapGroup("/api/identity/ad").WithTags("ActiveDirectory").RequireAuthorization();

        g.MapGet("connections", async (AuthorizationDbContext db, CancellationToken ct) =>
            {
                var list = await db.AdConnections.AsNoTracking().ToListAsync(ct);
                return Results.Ok(list);
            })
            .WithName("ListAdConnections").Produces<IReadOnlyList<AdConnection>>(200);

        g.MapPost("connections", async (AdConnection conn, AuthorizationDbContext db, CancellationToken ct) =>
            {
                if (conn.Id == Guid.Empty) conn.Id = Guid.CreateVersion7();
                db.AdConnections.Add(conn);
                await db.SaveChangesAsync(ct);
                return Results.Created($"/api/identity/ad/connections/{conn.Id}", conn);
            })
            .WithName("CreateAdConnection").Produces<AdConnection>(201);

        g.MapPost("connections/{id:guid}/test", async (Guid id, IActiveDirectoryProvisioner prov,
                IAdCredentialResolver credentials, AuthorizationDbContext db, CancellationToken ct) =>
            {
                var conn = await db.AdConnections.AsNoTracking().FirstOrDefaultAsync(c => c.Id == id, ct);
                if (conn is null) return Results.NotFound();
                var password = credentials.Resolve(conn.BindPasswordRef);
                if (!password.IsSuccess) return password.Error!.ToProblem();
                var r = await prov.TestConnectionAsync(conn.Host, conn.Port, conn.UseLdaps, conn.BindDn, password.Value, conn.BaseDn, ct);
                return r.IsSuccess ? Results.NoContent() : Results.Problem(r.Error!.Message);
            })
            .WithName("TestAdConnection").Produces(204).ProducesProblem(400).ProducesProblem(404);

        g.MapPost("connections/{id:guid}/sync", async (Guid id, IActiveDirectoryProvisioner prov,
                IAdCredentialResolver credentials, AuthorizationDbContext db, CancellationToken ct) =>
            {
                var conn = await db.AdConnections.AsNoTracking().FirstOrDefaultAsync(c => c.Id == id, ct);
                if (conn is null) return Results.NotFound();
                var password = credentials.Resolve(conn.BindPasswordRef);
                if (!password.IsSuccess) return password.Error!.ToProblem();
                var run = new AdSyncRun { ConnectionId = id, StartedAt = DateTimeOffset.UtcNow, Status = "Running" };
                db.AdSyncRuns.Add(run);
                await db.SaveChangesAsync(ct);
                var r = await prov.SyncUsersAsync(conn.Host, conn.Port, conn.UseLdaps, conn.BindDn, password.Value, conn.BaseDn, ct);
                run.FinishedAt = DateTimeOffset.UtcNow;
                if (r.IsSuccess) { run.Status = "Succeeded"; run.UsersSynced = r.Value; }
                else { run.Status = "Failed"; run.Error = r.Error!.Message; }
                await db.SaveChangesAsync(ct);
                return Results.Ok(run);
            })
            .WithName("SyncAd").Produces<AdSyncRun>(200).ProducesProblem(400);

        return app;
    }
}
