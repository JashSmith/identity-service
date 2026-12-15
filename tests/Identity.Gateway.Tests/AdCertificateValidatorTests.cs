using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Identity.Infrastructure.Endpoints;
using Microsoft.Extensions.Configuration;

namespace Identity.Gateway.Tests;

public sealed class AdCertificateValidatorTests : IDisposable
{
    private readonly string _caPath = Path.Combine(Path.GetTempPath(), $"ad-ca-{Guid.NewGuid():N}.pem");

    [Fact]
    public void Valid_certificate_from_the_configured_ca_is_accepted()
    {
        using var cert = CreateCertificate("ad.example");
        File.WriteAllText(_caPath, cert.ExportCertificatePem());
        var validator = CreateValidator(_caPath);

        Assert.True(validator.Validate("ad.example", cert));
    }

    [Fact]
    public void Certificate_for_another_host_is_rejected()
    {
        using var cert = CreateCertificate("ad.example");
        File.WriteAllText(_caPath, cert.ExportCertificatePem());
        var validator = CreateValidator(_caPath);

        Assert.False(validator.Validate("dc.other.example", cert));
    }

    [Fact]
    public void Self_signed_certificate_is_rejected_without_a_trusted_ca()
    {
        using var cert = CreateCertificate("ad.example");
        var validator = CreateValidator(null);

        Assert.False(validator.Validate("ad.example", cert));
    }

    [Fact]
    public void Certificate_from_another_ca_is_rejected()
    {
        using var serverCert = CreateCertificate("ad.example");
        using var otherCa = CreateCertificate("other.example");
        File.WriteAllText(_caPath, otherCa.ExportCertificatePem());
        var validator = CreateValidator(_caPath);

        Assert.False(validator.Validate("ad.example", serverCert));
    }

    [Fact]
    public void Missing_certificate_is_rejected()
    {
        var validator = CreateValidator(null);

        Assert.False(validator.Validate("ad.example", null));
    }

    private static AdCertificateValidator CreateValidator(string? caPath) =>
        new(new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            [AdCertificateValidator.TrustedCaPathKey] = caPath,
        }).Build());

    private static X509Certificate2 CreateCertificate(string host)
    {
        using var rsa = RSA.Create(2048);
        var request = new CertificateRequest($"CN={host}", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var san = new SubjectAlternativeNameBuilder();
        san.AddDnsName(host);
        request.CertificateExtensions.Add(san.Build());
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        using var created = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddDays(1));
        return X509CertificateLoader.LoadPkcs12(created.Export(X509ContentType.Pfx), null);
    }

    public void Dispose()
    {
        if (File.Exists(_caPath)) File.Delete(_caPath);
    }
}
