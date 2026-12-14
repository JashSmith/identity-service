using Identity.Application;
using Identity.Application.Jobs;
using Identity.Domain.Entities.Jobs;
using Identity.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;

namespace Identity.Infrastructure.Jobs;

/// <summary>PostgreSQL-outbox implementation of <see cref="IJobDispatcher"/>.</summary>
public sealed class OutboxJobDispatcher(AuthorizationDbContext db, TimeProvider clock) : IJobDispatcher
{
    public async Task<Result<Guid>> EnqueueAsync(string type, string payload, DateTimeOffset? runAt = null, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(type))
            return Error.Validation("job.type_required", "A job type is required.");

        var entry = new JobOutboxEntry
        {
            Id = Guid.CreateVersion7(),
            Type = type,
            Payload = string.IsNullOrWhiteSpace(payload) ? "{}" : payload,
            State = "Pending",
            Attempts = 0,
            CreatedAt = clock.GetUtcNow(),
            ScheduledAt = runAt,
        };
        db.JobOutbox.Add(entry);
        await db.SaveChangesAsync(ct);
        return Result<Guid>.Success(entry.Id);
    }

    public async Task<Result> CancelAsync(Guid id, CancellationToken ct = default)
    {
        var entry = await db.JobOutbox.FindAsync(new object[] { id }, ct);
        if (entry is null)
            return Error.NotFound("job.not_found", "Job not found.");
        if (entry.State != "Pending")
            return Error.Conflict("job.not_cancellable", "Only pending jobs can be cancelled.");
        entry.State = "Cancelled";
        entry.FinishedAt = clock.GetUtcNow();
        await db.SaveChangesAsync(ct);
        return Result.Success();
    }

    public async Task<Result<JobEnvelope?>> GetAsync(Guid id, CancellationToken ct = default)
    {
        var entry = await db.JobOutbox.AsNoTracking().FirstOrDefaultAsync(x => x.Id == id, ct);
        if (entry is null) return Result<JobEnvelope?>.Success(null);
        return Result<JobEnvelope?>.Success(ToEnvelope(entry));
    }

    private static JobEnvelope ToEnvelope(JobOutboxEntry e) =>
        new(e.Id, e.Type, e.Payload, Enum.Parse<JobState>(e.State), e.Attempts,
            e.CreatedAt, e.ScheduledAt, e.StartedAt, e.FinishedAt, e.LastError);
}
