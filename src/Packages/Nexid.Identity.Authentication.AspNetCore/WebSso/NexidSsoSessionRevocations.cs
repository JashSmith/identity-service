using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.Options;

namespace Nexid.Identity.Authentication.AspNetCore;

/// <summary>
/// Remembers the sessions ended by a back-channel logout, until the cookie of that session would
/// have expired anyway. Every application shares the store, so a sign-out in one ends the others.
/// </summary>
public sealed class NexidSsoSessionRevocations(IDistributedCache cache, IOptions<NexidWebSsoOptions> options)
{
    /// <summary>Prefix of every revocation entry.</summary>
    public const string KeyPrefix = "nexid-sso-revoked:";

    /// <summary>Marks the session as ended.</summary>
    public Task RevokeAsync(string? sessionId, CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(sessionId)) return Task.CompletedTask;
        var lifetime = options.Value.CookieLifetime > TimeSpan.Zero ? options.Value.CookieLifetime : TimeSpan.FromHours(8);
        return cache.SetAsync(KeyPrefix + sessionId, [1],
            new DistributedCacheEntryOptions { AbsoluteExpirationRelativeToNow = lifetime }, cancellationToken);
    }

    /// <summary>True when a back-channel logout ended this session.</summary>
    public async Task<bool> IsRevokedAsync(string? sessionId, CancellationToken cancellationToken) =>
        !string.IsNullOrWhiteSpace(sessionId) &&
        await cache.GetAsync(KeyPrefix + sessionId, cancellationToken) is not null;
}
