using System.Security.Cryptography.X509Certificates;
using Identity.Application.Devices;
using Identity.Contracts.Devices;
using Identity.Infrastructure.Devices;

namespace Identity.Gateway.Tests;

public sealed class Phase1Tests
{
    [Fact]
    public async Task Development_certificate_authority_issues_a_valid_self_signed_certificate()
    {
        var ca = new DevelopmentCertificateAuthority();
        var result = await ca.IssueAsync(new Identity.Contracts.Devices.CertificateRequest(Guid.NewGuid(), "device-1", TimeSpan.FromDays(30)),
            new Dictionary<string, string>(), CancellationToken.None);

        Assert.True(result.IsSuccess);
        var issued = result.Value;
        Assert.False(string.IsNullOrWhiteSpace(issued.Thumbprint));
        Assert.False(string.IsNullOrWhiteSpace(issued.CertificatePem));
        Assert.False(string.IsNullOrWhiteSpace(issued.PrivateKeyPem));

        using var cert = X509Certificate2.CreateFromPem(issued.CertificatePem);
        Assert.True(cert.NotAfter > DateTime.UtcNow);
        Assert.Contains("device-1", cert.Subject, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Development_certificate_authority_revocation_succeeds()
    {
        var ca = new DevelopmentCertificateAuthority();
        var result = await ca.RevokeAsync("any-thumbprint", new Dictionary<string, string>(), CancellationToken.None);
        Assert.True(result.IsSuccess);
    }
}
