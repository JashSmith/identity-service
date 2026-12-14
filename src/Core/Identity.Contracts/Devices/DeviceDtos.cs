namespace Identity.Contracts.Devices;

/// <summary>Response of the device authorization request (RFC 8628).</summary>
public sealed record DeviceAuthorizationResponse(
    string DeviceCode,
    string UserCode,
    string VerificationUri,
    string? VerificationUriComplete,
    int ExpiresIn,
    int Interval);

/// <summary>Result of polling the token endpoint during a device flow.</summary>
public sealed record DeviceTokenResponse(
    string AccessToken,
    string? RefreshToken,
    string TokenType,
    int ExpiresIn,
    string? Scope);
