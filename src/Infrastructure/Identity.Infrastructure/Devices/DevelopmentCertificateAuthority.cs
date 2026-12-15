using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Identity.Application;
using Identity.Application.Devices;
using Identity.Contracts.Devices;

namespace Identity.Infrastructure.Devices;

/// <summary>Development certificate authority: issues real self-signed certificates in memory. Not for production.</summary>
public sealed class DevelopmentCertificateAuthority : ICertificateAuthority
{
    public string Id => "development";
    public string DisplayName => "Development (self-signed)";
    public string Description => "Issues short-lived self-signed certificates for development and tests.";
    public bool IssuesCertificates => true;
    public IReadOnlyList<CaFieldDto> Fields => Array.Empty<CaFieldDto>();

    public Task<Result<IssuedCertificate>> IssueAsync(Identity.Contracts.Devices.CertificateRequest request, IReadOnlyDictionary<string, string> settings, CancellationToken ct)
    {
        try
        {
            using var rsa = RSA.Create(2048);
            var subject = new X500DistinguishedName($"CN={request.Subject}");
            var req = new System.Security.Cryptography.X509Certificates.CertificateRequest(subject, rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            var now = DateTimeOffset.UtcNow;
            var expires = now.Add(request.Validity);
            using var cert = req.CreateSelfSigned(now.AddMinutes(-1), expires);
            var certPem = cert.ExportCertificatePem();
            var keyPem = rsa.ExportPkcs8PrivateKeyPem();
            var thumbprint = Identity.Application.Devices.DeviceThumbprint.FromCertificate(cert);
            return Task.FromResult(Result<IssuedCertificate>.Success(
                new IssuedCertificate(thumbprint, certPem, keyPem, now, expires)));
        }
        catch (Exception ex)
        {
            return Task.FromResult(Result<IssuedCertificate>.Failure(
                new Error("ca.issue_failed", ex.Message, ErrorKind.Unexpected)));
        }
    }

    public Task<Result> RevokeAsync(string thumbprint, IReadOnlyDictionary<string, string> settings, CancellationToken ct)
    {
        // Development CA keeps no revocation list; revocation is recorded by the caller (idn_device_credential.revoked_at).
        return Task.FromResult(Result.Success());
    }
}
