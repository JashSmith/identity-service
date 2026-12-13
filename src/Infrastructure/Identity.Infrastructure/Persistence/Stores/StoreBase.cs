using System.Text.Json;
using Identity.Application;
using Identity.Application.Authorization;
using Identity.Domain.Entities.Access;
using Microsoft.EntityFrameworkCore;
using Npgsql;

namespace Identity.Infrastructure.Persistence.Stores;

/// <summary>Shared plumbing of the authorization stores: audit rows, errors and one save path.</summary>
internal abstract class StoreBase(AuthorizationDbContext db, IAccessActor actor, TimeProvider clock)
{
    /// <summary>The authorization database.</summary>
    protected AuthorizationDbContext Db { get; } = db;

    /// <summary>The current time; the audit rows use it.</summary>
    protected DateTimeOffset Now => clock.GetUtcNow();

    /// <summary>The acting user or service, recorded on the link rows.</summary>
    protected string? ActorSub => actor.ActorSub;

    /// <summary>Adds an audit row for the change; it is written by the same <c>SaveChanges</c>.</summary>
    protected void Audit(string action, string targetType, Guid? targetId, object? payload = null) =>
        Db.AccessAuditRecords.Add(new AccessAuditRecord
        {
            OccurredAt = clock.GetUtcNow(),
            ActorSub = actor.ActorSub,
            Action = action,
            TargetType = targetType,
            TargetId = targetId,
            Payload = payload is null ? null : JsonSerializer.Serialize(payload),
            CorrelationId = actor.CorrelationId,
        });

    /// <summary>
    /// Saves the change. A unique-index violation becomes the given conflict; every other database
    /// failure is rethrown, so a real fault is never reported as a duplicate.
    /// </summary>
    protected async Task<Result> SaveAsync(Error duplicate, CancellationToken ct)
    {
        try
        {
            await Db.SaveChangesAsync(ct);
            return Result.Success();
        }
        catch (DbUpdateException ex) when (ex.InnerException is PostgresException { SqlState: "23505" })
        {
            return Result.Failure(duplicate);
        }
    }

    /// <summary>Saves a change without expecting a duplicate; a constraint violation becomes <c>store.conflict</c>.</summary>
    protected Task<Result> SaveAsync(CancellationToken ct) =>
        SaveAsync(Error.Conflict("store.conflict", "The change conflicts with existing data."), ct);

    /// <summary>Trims a name for messages.</summary>
    protected static string Quote(string value) => $"'{value}'";
}
