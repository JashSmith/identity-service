using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Caching.Memory;

namespace Identity.Infrastructure.Persistence;

/// <summary>
/// The current authorization version of this service. Every write to authorization data increments it
/// (see <see cref="AuthorizationDbContext"/>), and cached access contexts carry it in their key, so a
/// change retires every cached answer at once.
/// </summary>
/// <param name="db">The authorization database.</param>
/// <param name="cache">Process-local cache; the version is read at most once every <see cref="MaxAge"/>.</param>
public sealed class AccessVersionStore(AuthorizationDbContext db, IMemoryCache cache)
{
    /// <summary>Cache key of this process's copy; a write removes it so the next read sees the new version.</summary>
    internal const string CacheKey = "identity:access-version";
    private static readonly TimeSpan MaxAge = TimeSpan.FromSeconds(2);

    /// <summary>The current version, or 0 when the table has no row yet.</summary>
    public async Task<long> GetAsync(CancellationToken ct)
    {
        if (cache.TryGetValue(CacheKey, out long cached)) return cached;

        var version = await db.Database
            .SqlQueryRaw<long>("SELECT version AS \"Value\" FROM idn_access_version WHERE id = 1")
            .SingleOrDefaultAsync(ct);
        cache.Set(CacheKey, version, MaxAge);
        return version;
    }
}
