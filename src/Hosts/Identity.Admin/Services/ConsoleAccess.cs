using Microsoft.Extensions.Logging;

namespace Identity.Admin.Services;

/// <summary>
/// The signed-in administrator's permissions, read once per console session from the gateway's access
/// context. The authorization database is the source of truth, so the access token carries no permission
/// claims any more.
/// </summary>
public class ConsoleAccess(GatewayApi api, ILogger<ConsoleAccess>? logger = null)
{
    private IReadOnlySet<string>? _permissions;

    /// <summary>Every permission the administrator holds; empty when the gateway cannot be read.</summary>
    public virtual async Task<IReadOnlySet<string>> GetPermissionsAsync()
    {
        if (_permissions is not null) return _permissions;
        try
        {
            var context = await api.GetAsync<AccessContextView>("api/identity/access-context");
            _permissions = context.Permissions.ToHashSet(StringComparer.Ordinal);
            return _permissions;
        }
        catch (Exception ex) when (ex is ApiException or HttpRequestException)
        {
            // A failed read shows a menu without sections instead of breaking every page; the next render retries.
            logger?.LogWarning(ex, "Could not read the access context of the signed-in administrator");
            return new HashSet<string>(StringComparer.Ordinal);
        }
    }

    /// <summary>True when the administrator holds the permission.</summary>
    public async Task<bool> HasAsync(string permission) =>
        (await GetPermissionsAsync()).Contains(permission);
}
