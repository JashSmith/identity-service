using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Extensions.Configuration;

namespace Identity.Infrastructure.Endpoints;

/// <summary>
/// Validates the certificate presented by an Active Directory LDAPS server. The system trust store is used
/// unless a trusted CA certificate file is configured in
/// <c>Identity:ActiveDirectory:TrustedCaCertificatePath</c> (PEM or DER); in that case only that CA is trusted.
/// The certificate must be valid, chain to the trusted store and match the server host name.
/// </summary>
public sealed class AdCertificateValidator
{
    public const string TrustedCaPathKey = "Identity:ActiveDirectory:TrustedCaCertificatePath";

    private readonly X509Certificate2Collection _trustedRoots;

    public AdCertificateValidator(IConfiguration configuration)
        : this(LoadRoots(configuration[TrustedCaPathKey]))
    {
    }

    internal AdCertificateValidator(X509Certificate2Collection? trustedRoots)
    {
        _trustedRoots = trustedRoots ?? [];
    }

    public bool Validate(string host, X509Certificate? certificate)
    {
        if (certificate is null || string.IsNullOrWhiteSpace(host)) return false;

        X509Certificate2? created = null;
        try
        {
            var cert = certificate as X509Certificate2 ?? (created = new X509Certificate2(certificate));
            if (!cert.MatchesHostname(host)) return false;

            using var chain = new X509Chain();
            // Directory servers rarely publish CRLs and revocation checks would make every bind depend on OCSP.
            chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
            if (_trustedRoots.Count > 0)
            {
                chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
                chain.ChainPolicy.CustomTrustStore.AddRange(_trustedRoots);
            }
            return chain.Build(cert);
        }
        catch (Exception ex) when (ex is CryptographicException or ArgumentException or FormatException)
        {
            return false;
        }
        finally
        {
            created?.Dispose();
        }
    }

    private static X509Certificate2Collection? LoadRoots(string? path)
    {
        if (string.IsNullOrWhiteSpace(path)) return null;
        if (!File.Exists(path))
            throw new InvalidOperationException(
                $"The Active Directory trusted CA certificate file '{path}' does not exist.");

        var roots = new X509Certificate2Collection();
        if (path.EndsWith(".pem", StringComparison.OrdinalIgnoreCase) ||
            path.EndsWith(".crt", StringComparison.OrdinalIgnoreCase) ||
            path.EndsWith(".cer", StringComparison.OrdinalIgnoreCase) && File.ReadAllText(path).Contains("BEGIN CERTIFICATE", StringComparison.Ordinal))
        {
            roots.ImportFromPemFile(path);
        }
        else
        {
            roots.Add(X509CertificateLoader.LoadCertificateFromFile(path));
        }
        if (roots.Count == 0)
            throw new InvalidOperationException(
                $"The Active Directory trusted CA certificate file '{path}' contains no certificate.");
        return roots;
    }
}
