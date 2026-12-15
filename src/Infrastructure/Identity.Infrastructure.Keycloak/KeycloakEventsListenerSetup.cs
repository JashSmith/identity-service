using System.Text.Json;
using Identity.Application;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

namespace Identity.Infrastructure.Keycloak;

/// <summary>
/// Enables the Nexid event listener (<c>nexid-events</c>, keycloak/extensions) on the tenant realm, so
/// authentication and admin events are pushed to the gateway over HMAC-signed HTTPS. Existing listener
/// entries are kept. A realm without the extension is still updated; Keycloak ignores unknown listeners
/// and logs a warning until the jar is installed.
/// </summary>
public sealed class KeycloakEventsListenerSetup(
    HttpClient http,
    IOptions<KeycloakOptions> keycloak,
    KeycloakAdminTokenProvider tokenProvider,
    ILogger<KeycloakEventsListenerSetup>? logger = null)
{
    public const string ListenerId = "nexid-events";
    private const string Resource = "events_listener";

    private readonly ILogger _logger = (ILogger?)logger ?? NullLogger.Instance;
    private readonly KeycloakAdminApi _api = new(http, keycloak.Value, tokenProvider, (ILogger?)logger ?? NullLogger.Instance);

    public async Task<Result> EnsureAsync(CancellationToken ct)
    {
        var realm = await _api.GetAsync("", Resource, ct);
        if (!realm.IsSuccess) return realm.Error!;

        var listeners = new List<string>();
        if (realm.Value.TryGetProperty("eventsListeners", out var existing) && existing.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in existing.EnumerateArray())
                if (item.ValueKind == JsonValueKind.String && item.GetString() is { Length: > 0 } id)
                    listeners.Add(id);
        }
        if (listeners.Contains(ListenerId, StringComparer.Ordinal)) return Result.Success();

        listeners.Add(ListenerId);
        var updated = await _api.SendWithoutResultAsync(HttpMethod.Put, "", new { eventsListeners = listeners },
            Resource, ct, includeKeycloakMessage: true);
        if (updated.IsSuccess)
            _logger.LogInformation("Enabled the '{Listener}' events listener on the tenant realm", ListenerId);
        return updated;
    }
}
