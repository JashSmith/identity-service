using Identity.Contracts;

namespace Identity.Application.Jobs;

/// <summary>The lifecycle state of an enqueued job.</summary>
public enum JobState
{
    Pending,
    Running,
    Succeeded,
    Failed,
    Cancelled,
}

/// <summary>A job waiting in the outbox for a worker to pick it up.</summary>
public sealed record JobEnvelope(
    Guid Id,
    string Type,
    string Payload,
    JobState State,
    int Attempts,
    DateTimeOffset CreatedAt,
    DateTimeOffset? ScheduledAt,
    DateTimeOffset? StartedAt,
    DateTimeOffset? FinishedAt,
    string? LastError);

/// <summary>
/// Enqueues work for asynchronous execution. The default implementation writes to a PostgreSQL outbox
/// (<c>idn_job_outbox</c>) polled by a hosted worker; a different implementation (e.g. RabbitMQ) can be
/// swapped in without changing domain logic. Implementations must be safe for concurrent callers.
/// </summary>
public interface IJobDispatcher
{
    /// <summary>Enqueues a job of <paramref name="type"/> with the given JSON <paramref name="payload"/>.</summary>
    Task<Result<Guid>> EnqueueAsync(string type, string payload, DateTimeOffset? runAt = null, CancellationToken ct = default);

    /// <summary>Marks a pending job as cancelled. Running jobs are not interrupted.</summary>
    Task<Result> CancelAsync(Guid id, CancellationToken ct = default);

    /// <summary>Returns the current state of a job, or null when it does not exist.</summary>
    Task<Result<JobEnvelope?>> GetAsync(Guid id, CancellationToken ct = default);
}

/// <summary>Handles one job type. Register one implementation per <see cref="Type"/>.</summary>
public interface IJobHandler
{
    /// <summary>The job type this handler processes (matches <see cref="IJobDispatcher.EnqueueAsync"/>'s type).</summary>
    string Type { get; }

    /// <summary>Processes the job payload. Throwing or returning a failure schedules a retry.</summary>
    Task<Result> HandleAsync(string payload, CancellationToken ct);
}
