using System.Text.Json;
using Identity.Application;
using Identity.Application.Authorization;
using Identity.Contracts.Authorization;
using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace Identity.Infrastructure.Persistence;

/// <summary>
/// Caches the access context of a user in memory (L1) and, when a distributed cache is configured, in
/// Redis (L2). The authorization version is part of the key, so any authorization change invalidates
/// every entry without a scan: new reads use the new version and old entries expire by their TTL.
/// </summary>
/// <param name="inner">The resolver that reads the database.</param>
/// <param name="versions">The current authorization version.</param>
/// <param name="local">Process-local cache.</param>
/// <param name="shared">Shared cache; null when Redis is not configured.</param>
/// <param name="logger">Logger for cache faults.</param>
public sealed class CachedAccessResolver(
    IAccessResolver inner,
    AccessVersionStore versions,
    IMemoryCache local,
    IDistributedCache? shared = null,
    ILogger<CachedAccessResolver>? logger = null) : IAccessResolver
{
    private static readonly TimeSpan LocalTtl = TimeSpan.FromMinutes(2);
    private static readonly TimeSpan SharedTtl = TimeSpan.FromMinutes(15);
    private const string KeyPrefix = "identity:access-context:";
    private readonly ILogger _logger = (ILogger?)logger ?? NullLogger.Instance;

    public async Task<Result<AccessContextDto>> ResolveAsync(Guid keycloakUserId, CancellationToken ct)
    {
        var key = $"{KeyPrefix}{await versions.GetAsync(ct)}:{keycloakUserId:N}";

        if (local.TryGetValue(key, out AccessContextDto? cached) && cached is not null) return cached;
        if (ReadShared(key) is { } sharedValue)
        {
            local.Set(key, sharedValue, LocalTtl);
            return sharedValue;
        }

        var resolved = await inner.ResolveAsync(keycloakUserId, ct);
        if (!resolved.IsSuccess) return resolved;

        local.Set(key, resolved.Value, LocalTtl);
        WriteShared(key, resolved.Value);
        return resolved;
    }

    private AccessContextDto? ReadShared(string key)
    {
        if (shared is null) return null;
        try
        {
            var raw = shared.GetString(key);
            return string.IsNullOrEmpty(raw) ? null : JsonSerializer.Deserialize<AccessContextDto>(raw);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            // A broken shared cache must not break authorization: the database is read instead.
            _logger.LogWarning(ex, "Shared access-context cache unreadable for {Key}", key);
            return null;
        }
    }

    private void WriteShared(string key, AccessContextDto value)
    {
        if (shared is null) return;
        try
        {
            shared.SetString(key, JsonSerializer.Serialize(value),
                new DistributedCacheEntryOptions { AbsoluteExpirationRelativeToNow = SharedTtl });
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _logger.LogWarning(ex, "Could not write the shared access-context cache for {Key}", key);
        }
    }
}
