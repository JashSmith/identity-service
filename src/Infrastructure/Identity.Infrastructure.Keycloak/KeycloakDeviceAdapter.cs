using System.Net.Http.Json;
using System.Text.Json;
using Identity.Application;
using Identity.Application.Devices;
using Identity.Contracts.Devices;
using Identity.Infrastructure.Keycloak;
using Microsoft.Extensions.Options;

namespace Identity.Infrastructure.Keycloak;

/// <summary>Drives the OAuth 2.0 device authorization grant against Keycloak for one tenant realm.</summary>
public sealed class KeycloakDeviceAdapter(HttpClient http, IOptions<KeycloakOptions> opts) : IDeviceFlowService
{
    private readonly KeycloakOptions _opts = opts.Value;

    public async Task<Result<DeviceAuthorizationResponse>> StartAsync(string realm, string clientId, string? scope, CancellationToken ct)
    {
        try
        {
            var url = $"{_opts.BaseUrl.TrimEnd('/')}/realms/{Uri.EscapeDataString(realm)}/protocol/openid-connect/auth/device";
            var form = new Dictionary<string, string> { ["client_id"] = clientId };
            if (!string.IsNullOrWhiteSpace(scope)) form["scope"] = scope;
            using var resp = await http.PostAsync(url, new FormUrlEncodedContent(form), ct);
            var body = await resp.Content.ReadAsStringAsync(ct);
            if (!resp.IsSuccessStatusCode)
                return Error.Upstream("device.start_failed", $"Keycloak answered {(int)resp.StatusCode}: {Trim(body)}");
            using var doc = JsonDocument.Parse(body);
            var root = doc.RootElement;
            return Result<DeviceAuthorizationResponse>.Success(new DeviceAuthorizationResponse(
                DeviceCode: root.GetProperty("device_code").GetString()!,
                UserCode: root.GetProperty("user_code").GetString()!,
                VerificationUri: root.GetProperty("verification_uri").GetString()!,
                VerificationUriComplete: root.TryGetProperty("verification_uri_complete", out var vuc) ? vuc.GetString() : null,
                ExpiresIn: root.TryGetProperty("expires_in", out var ei) ? ei.GetInt32() : 600,
                Interval: root.TryGetProperty("interval", out var iv) ? iv.GetInt32() : 5));
        }
        catch (Exception ex)
        {
            return Error.Upstream("device.start_failed", ex.Message);
        }
    }

    public async Task<Result<DeviceTokenResponse>> PollTokenAsync(string realm, string clientId, string deviceCode, CancellationToken ct)
    {
        try
        {
            var url = $"{_opts.BaseUrl.TrimEnd('/')}/realms/{Uri.EscapeDataString(realm)}/protocol/openid-connect/token";
            var form = new Dictionary<string, string>
            {
                ["grant_type"] = "urn:ietf:params:oauth:grant-type:device_code",
                ["device_code"] = deviceCode,
                ["client_id"] = clientId,
            };
            using var resp = await http.PostAsync(url, new FormUrlEncodedContent(form), ct);
            var body = await resp.Content.ReadAsStringAsync(ct);
            using var doc = JsonDocument.Parse(body);
            var root = doc.RootElement;
            if (root.TryGetProperty("error", out var err))
            {
                var code = err.GetString() ?? "device.error";
                return code switch
                {
                    "authorization_pending" => Error.Validation("device.authorization_pending", "Authorization pending."),
                    "slow_down" => Error.Validation("device.slow_down", "Slow down."),
                    "expired_token" => Error.Validation("device.expired_token", "Device code expired."),
                    "access_denied" => Error.Forbidden("device.access_denied", "Access denied."),
                    _ => Error.Upstream("device.token_failed", code),
                };
            }
            if (!resp.IsSuccessStatusCode)
                return Error.Upstream("device.token_failed", $"Keycloak answered {(int)resp.StatusCode}: {Trim(body)}");
            return Result<DeviceTokenResponse>.Success(new DeviceTokenResponse(
                AccessToken: root.GetProperty("access_token").GetString()!,
                RefreshToken: root.TryGetProperty("refresh_token", out var rt) ? rt.GetString() : null,
                TokenType: root.TryGetProperty("token_type", out var tt) ? tt.GetString()! : "Bearer",
                ExpiresIn: root.TryGetProperty("expires_in", out var ei) ? ei.GetInt32() : 300,
                Scope: root.TryGetProperty("scope", out var sc) ? sc.GetString() : null));
        }
        catch (Exception ex)
        {
            return Error.Upstream("device.token_failed", ex.Message);
        }
    }

    private static string Trim(string s) => s.Length > 200 ? s[..200] + "…" : s;
}
