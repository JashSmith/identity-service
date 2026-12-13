using System.Reflection;
using Identity.Application;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace Identity.Infrastructure.Persistence;

/// <summary>
/// Applies the embedded copies of <c>deploy/db/postgres/*.sql</c> at startup. The scripts are idempotent, so
/// a restart is a no-op. A database advisory lock keeps two starting instances from running them together.
/// </summary>
/// <param name="db">The authorization database.</param>
/// <param name="logger">Logger for the applied scripts.</param>
public sealed class AuthorizationSchemaInitializer(
    AuthorizationDbContext db,
    ILogger<AuthorizationSchemaInitializer>? logger = null)
{
    /// <summary>Arbitrary but fixed key of the advisory lock shared by every instance.</summary>
    private const long LockKey = 918_273_645;

    private readonly ILogger _logger = (ILogger?)logger ?? NullLogger.Instance;

    /// <summary>Creates or upgrades the schema; safe to run on every start.</summary>
    public async Task<Result> EnsureAsync(CancellationToken ct)
    {
        var scripts = typeof(AuthorizationSchemaInitializer).Assembly
            .GetManifestResourceNames()
            .Where(n => n.EndsWith(".sql", StringComparison.OrdinalIgnoreCase))
            .Order(StringComparer.Ordinal)
            .ToArray();
        if (scripts.Length == 0)
            return Error.Upstream("db.schema_missing", "The authorization schema scripts are not embedded in this build.");

        await db.Database.ExecuteSqlRawAsync($"SELECT pg_advisory_lock({LockKey})", ct);
        try
        {
            foreach (var name in scripts)
            {
                var sql = await ReadAsync(name, ct);
                await db.Database.ExecuteSqlRawAsync(sql, ct);
                _logger.LogInformation("Applied authorization schema script {Script}", name);
            }
        }
        finally
        {
            await db.Database.ExecuteSqlRawAsync($"SELECT pg_advisory_unlock({LockKey})", CancellationToken.None);
        }
        return Result.Success();
    }

    private static async Task<string> ReadAsync(string name, CancellationToken ct)
    {
        await using var stream = typeof(AuthorizationSchemaInitializer).Assembly.GetManifestResourceStream(name)
            ?? throw new InvalidOperationException($"Embedded schema script {name} disappeared.");
        using var reader = new StreamReader(stream);
        return await reader.ReadToEndAsync(ct);
    }
}
