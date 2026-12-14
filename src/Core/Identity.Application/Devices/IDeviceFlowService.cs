using Identity.Application;
using Identity.Contracts.Devices;

namespace Identity.Application.Devices;

/// <summary>Drives an OAuth 2.0 device authorization grant against Keycloak for a tenant realm.</summary>
public interface IDeviceFlowService
{
    Task<Result<DeviceAuthorizationResponse>> StartAsync(string realm, string clientId, string? scope, CancellationToken ct);

    /// <summary>
    /// Polls the token endpoint. Returns success with a token once the user has authorized the device;
    /// returns a failure with code <c>device.authorization_pending</c> or <c>device.slow_down</c> while waiting.
    /// </summary>
    Task<Result<DeviceTokenResponse>> PollTokenAsync(string realm, string clientId, string deviceCode, CancellationToken ct);
}
