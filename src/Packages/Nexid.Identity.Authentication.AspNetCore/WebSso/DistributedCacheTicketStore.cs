using System.Security.Cryptography;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Extensions.Caching.Distributed;

namespace Nexid.Identity.Authentication.AspNetCore;

/// <summary>
/// Keeps the authentication ticket (claims, permissions, tokens) encrypted in the distributed cache
/// and puts only a short random key in the cookie. A large permission set therefore never grows the
/// cookie — browsers send cookies of a host to every port of it, including Keycloak.
/// </summary>
public sealed class DistributedCacheTicketStore : ITicketStore
{
    /// <summary>Prefix of every cache entry.</summary>
    public const string KeyPrefix = "nexid-ticket:";

    private const int KeyBytes = 16;
    private static readonly TimeSpan DefaultLifetime = TimeSpan.FromHours(8);
    private readonly IDistributedCache _cache;
    private readonly IDataProtector _protector;
    private readonly TimeSpan _lifetime;

    /// <param name="cache">The distributed cache that holds the tickets.</param>
    /// <param name="dataProtection">The data protection provider; its keys encrypt the tickets.</param>
    /// <param name="lifetime">The longest an unused ticket may stay; defaults to eight hours.</param>
    public DistributedCacheTicketStore(IDistributedCache cache, IDataProtectionProvider dataProtection,
        TimeSpan? lifetime = null)
    {
        _cache = cache;
        _protector = dataProtection.CreateProtector("Nexid.Identity.Authentication.AspNetCore.TicketStore.v1");
        _lifetime = lifetime is { } value && value > TimeSpan.Zero ? value : DefaultLifetime;
    }

    /// <inheritdoc />
    public async Task<string> StoreAsync(AuthenticationTicket ticket)
    {
        // 16 random bytes as hex: a 32 character key, whatever the number of claims is.
        var key = Convert.ToHexString(RandomNumberGenerator.GetBytes(KeyBytes)).ToLowerInvariant();
        await RenewAsync(key, ticket);
        return key;
    }

    /// <inheritdoc />
    public async Task RenewAsync(string key, AuthenticationTicket ticket)
    {
        var remaining = Remaining(ticket);
        if (remaining <= TimeSpan.Zero)
        {
            await _cache.RemoveAsync(KeyPrefix + key);
            return;
        }

        var options = new DistributedCacheEntryOptions
        {
            AbsoluteExpirationRelativeToNow = remaining < _lifetime ? remaining : _lifetime,
        };
        await _cache.SetAsync(KeyPrefix + key, _protector.Protect(TicketSerializer.Default.Serialize(ticket)), options);
    }

    /// <inheritdoc />
    public async Task<AuthenticationTicket?> RetrieveAsync(string key)
    {
        if (string.IsNullOrWhiteSpace(key)) return null;
        var data = await _cache.GetAsync(KeyPrefix + key);
        if (data is null) return null;
        try
        {
            return TicketSerializer.Default.Deserialize(_protector.Unprotect(data));
        }
        catch (CryptographicException)
        {
            // Written with other data protection keys (another instance, rotated keys): drop it so the
            // user signs in again instead of failing every request.
            await _cache.RemoveAsync(KeyPrefix + key);
            return null;
        }
    }

    /// <inheritdoc />
    public Task RemoveAsync(string key) => _cache.RemoveAsync(KeyPrefix + key);

    private static TimeSpan Remaining(AuthenticationTicket ticket) =>
        ticket.Properties.ExpiresUtc is { } expiresUtc ? expiresUtc - DateTimeOffset.UtcNow : TimeSpan.MaxValue;
}
