using Identity.Application.Jobs;
using Identity.Domain.Entities.Jobs;
using Identity.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace Identity.Infrastructure.Jobs;

/// <summary>Polls <c>idn_job_outbox</c> and runs the registered <see cref="IJobHandler"/> for each job.</summary>
public sealed class OutboxJobWorker(
    IServiceProvider services,
    ILogger<OutboxJobWorker> logger,
    TimeProvider clock) : BackgroundService
{
    private const int BatchSize = 10;
    private const int MaxAttempts = 3;

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                await ProcessBatchAsync(stoppingToken);
            }
            catch (Exception ex) when (!stoppingToken.IsCancellationRequested)
            {
                logger.LogError(ex, "Job worker batch failed.");
            }
            try { await Task.Delay(TimeSpan.FromSeconds(2), stoppingToken); }
            catch (OperationCanceledException) { }
        }
    }

    private async Task ProcessBatchAsync(CancellationToken ct)
    {
        using var scope = services.CreateScope();
        var db = scope.ServiceProvider.GetService<AuthorizationDbContext>();
        if (db is null) return;

        var now = clock.GetUtcNow();
        var candidates = await db.JobOutbox
            .Where(x => x.State == "Pending"
                        && (x.ScheduledAt == null || x.ScheduledAt <= now))
            .OrderBy(x => x.CreatedAt)
            .Take(BatchSize)
            .ToListAsync(ct);

        foreach (var job in candidates)
        {
            // Claim the job; skip if another worker got there first.
            var claimed = await db.Database.ExecuteSqlInterpolatedAsync(
                $"UPDATE idn_job_outbox SET state = 'Running', started_at = {now} WHERE id = {job.Id} AND state = 'Pending'", ct);
            if (claimed == 0) continue;
            job.Attempts += 1;

            var handler = scope.ServiceProvider.GetServices<IJobHandler>()
                .FirstOrDefault(h => h.Type == job.Type);
            if (handler is null)
            {
                job.State = "Failed";
                job.LastError = $"No handler registered for type '{job.Type}'.";
                job.FinishedAt = clock.GetUtcNow();
                await db.SaveChangesAsync(ct);
                continue;
            }

            try
            {
                var result = await handler.HandleAsync(job.Payload, ct);
                job.State = result.IsSuccess ? "Succeeded" : "Failed";
                if (!result.IsSuccess) job.LastError = result.Error?.Message;
            }
            catch (Exception ex)
            {
                job.State = job.Attempts >= MaxAttempts ? "Failed" : "Pending";
                job.LastError = ex.Message;
                logger.LogWarning(ex, "Job {JobId} of type {Type} failed (attempt {Attempt}).", job.Id, job.Type, job.Attempts);
            }
            job.FinishedAt = job.State is "Succeeded" or "Failed" ? clock.GetUtcNow() : null;
            await db.SaveChangesAsync(ct);
        }
    }
}
