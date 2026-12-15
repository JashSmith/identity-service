using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Identity.Application.Devices;

/// <summary>Thumbprint helpers: device certificates are identified by their SHA-256 thumbprint (upper-case hex).</summary>
public static class DeviceThumbprint
{
    public static string FromCertificate(X509Certificate2 certificate) =>
        Convert.ToHexString(SHA256.HashData(certificate.RawData));

    /// <summary>Accepts hex with or without colons/spaces and returns the upper-case form used in storage.</summary>
    public static string Normalize(string? value)
    {
        if (string.IsNullOrWhiteSpace(value)) return string.Empty;
        return new string(value.Where(Uri.IsHexDigit).ToArray()).ToUpperInvariant();
    }
}
