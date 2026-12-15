using System.Text.Json;
using Identity.Application;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

namespace Identity.Infrastructure.Keycloak;

/// <summary>
/// Ensures the tenant realm has the public <c>nexid-device</c> client with the OAuth 2.0 Device
/// Authorization Grant enabled, so embedded devices can sign in through <c>POST /api/identity/devices/authorize</c>.
/// An existing client is kept; only the device grant attribute is turned on when it is missing.
/// </summary>
public sealed class KeycloakDeviceClientSetup(
    HttpClient http,
    IOptions<KeycloakOptions> keycloak,
    KeycloakAdminTokenProvider tokenProvider,
    ILogger<KeycloakDeviceClientSetup>? logger = null)
{
    public const string ClientId = "nexid-device";
    public const string DeviceGrantAttribute = "oauth2.device.authorization.grant.enabled";
    private const string Resource = "client";

    private readonly ILogger _logger = (ILogger?)logger ?? NullLogger.Instance;
    private readonly KeycloakAdminApi _api = new(http, keycloak.Value, tokenProvider, (ILogger?)logger ?? NullLogger.Instance);

    public async Task<Result> EnsureAsync(CancellationToken ct)
    {
        var list = await _api.GetAsync($"clients?clientId={ClientId}", Resource, ct);
        if (!list.IsSuccess) return list.Error!;
        if (list.Value.ValueKind != JsonValueKind.Array) return Error.Unexpected("keycloak.invalid_response", "Keycloak returned a response the gateway could not read.");

        var existing = list.Value.EnumerateArray().FirstOrDefault(c =>
            KeycloakAdminApi.GetString(c, "clientId") == ClientId);
        if (existing.ValueKind == JsonValueKind.Undefined)
        {
            var created = await _api.SendWithoutResultAsync(HttpMethod.Post, "clients", NewClient(), Resource, ct, includeKeycloakMessage: true);
            if (created.IsSuccess)
                _logger.LogInformation("Created the '{Client}' device-flow client on the tenant realm", ClientId);
            return created;
        }

        if (IsEnabled(existing)) return Result.Success();

        var id = KeycloakAdminApi.GetString(existing, "id");
        if (string.IsNullOrEmpty(id))
            return Error.Unexpected("keycloak.invalid_response", "Keycloak returned a client without an id.");
        var body = JsonSerializer.Deserialize<Dictionary<string, object?>>(existing.GetRawText())!;
        var attributes = body.TryGetValue("attributes", out var a) && a is JsonElement ae && ae.ValueKind == JsonValueKind.Object
            ? JsonSerializer.Deserialize<Dictionary<string, object?>>(ae.GetRawText())!
            : new Dictionary<string, object?>();
        attributes[DeviceGrantAttribute] = "true";
        body["attributes"] = attributes;
        var updated = await _api.SendWithoutResultAsync(HttpMethod.Put, $"clients/{Uri.EscapeDataString(id)}", body,
            Resource, ct, includeKeycloakMessage: true);
        if (updated.IsSuccess)
            _logger.LogInformation("Enabled the device authorization grant on the existing '{Client}' client", ClientId);
        return updated;
    }

    private static bool IsEnabled(JsonElement client) =>
        client.TryGetProperty("attributes", out var attributes) && attributes.ValueKind == JsonValueKind.Object &&
        attributes.TryGetProperty(DeviceGrantAttribute, out var value) &&
        value.ValueKind is JsonValueKind.String or JsonValueKind.True &&
        (value.ValueKind == JsonValueKind.True || string.Equals(value.GetString(), "true", StringComparison.OrdinalIgnoreCase));

    private static object NewClient() => new
    {
        clientId = ClientId,
        name = "Nexid Device",
        description = "Public client for devices using the OAuth 2.0 device authorization grant",
        enabled = true,
        publicClient = true,
        standardFlowEnabled = false,
        implicitFlowEnabled = false,
        directAccessGrantsEnabled = false,
        serviceAccountsEnabled = false,
        fullScopeAllowed = true,
        protocol = "openid-connect",
        attributes = new Dictionary<string, string> { [DeviceGrantAttribute] = "true" },
        protocolMappers = new object[]
        {
            new
            {
                name = "subject-sub",
                protocol = "openid-connect",
                protocolMapper = "oidc-usermodel-property-mapper",
                config = new Dictionary<string, string>
                {
                    ["user.attribute"] = "id",
                    ["claim.name"] = "sub",
                    ["jsonType.label"] = "String",
                    ["id.token.claim"] = "true",
                    ["access.token.claim"] = "true",
                    ["userinfo.token.claim"] = "true",
                },
            },
            new
            {
                name = "sub-claim",
                protocol = "openid-connect",
                protocolMapper = "oidc-usermodel-property-mapper",
                config = new Dictionary<string, string>
                {
                    ["user.attribute"] = "username",
                    ["claim.name"] = "preferred_username",
                    ["jsonType.label"] = "String",
                    ["id.token.claim"] = "true",
                    ["access.token.claim"] = "true",
                    ["userinfo.token.claim"] = "true",
                },
            },
        },
    };
}
