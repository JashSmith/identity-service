namespace Identity.Contracts.Devices;

/// <summary>A configurable field of a certificate authority adapter, mirroring <c>SmsFieldDto</c>.</summary>
public sealed record CaFieldDto(string Key, string Label, string Kind, bool Required, string? Placeholder = null, string? Hint = null);

/// <summary>Request to issue a device certificate.</summary>
public sealed record CertificateRequest(Guid DeviceId, string Subject, TimeSpan Validity);

/// <summary>A certificate issued by a certificate authority.</summary>
public sealed record IssuedCertificate(string Thumbprint, string CertificatePem, string PrivateKeyPem, DateTimeOffset IssuedAt, DateTimeOffset ExpiresAt);
