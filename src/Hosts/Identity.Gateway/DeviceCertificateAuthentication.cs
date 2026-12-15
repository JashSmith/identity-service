using System.Security.Claims;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Encodings.Web;
using Identity.Application.Devices;
using Identity.Gateway.Errors;
using Microsoft.AspNetCore.Authentication;
using Microsoft.Extensions.Options;

namespace Identity.Gateway;

/// <summary>
/// Authenticates a device agent with its TLS client certificate. The certificate must be currently valid and its
/// SHA-256 thumbprint must match an active <c>mtls</c> credential in <c>idn_device_credential</c> (not revoked,
/// not expired, device not revoked). Set <c>Identity:Mtls:ClientCertificateHeader</c> when a trusted TLS
/// terminating proxy forwards the client certificate (PEM or base64 DER).
/// </summary>
public sealed class DeviceCertificateAuthenticationHandler(
    IOptionsMonitor<AuthenticationSchemeOptions> options,
    ILoggerFactory logger,
    UrlEncoder encoder) : AuthenticationHandler<AuthenticationSchemeOptions>(options, logger, encoder)
{
    public const string DeviceIdClaim = "device_id";

    protected override async Task<AuthenticateResult> HandleAuthenticateAsync()
    {
        var certificate = ReadClientCertificate();
        if (certificate is null) return AuthenticateResult.NoResult();

        try
        {
            var now = DateTimeOffset.UtcNow;
            if (certificate.NotBefore.ToUniversalTime() > now.UtcDateTime ||
                certificate.NotAfter.ToUniversalTime() < now.UtcDateTime)
                return AuthenticateResult.Fail("The device certificate is expired or not yet valid.");

            var store = Context.RequestServices.GetRequiredService<IDeviceStore>();
            var found = await store.FindActiveCredentialAsync(
                DeviceThumbprint.FromCertificate(certificate), Context.RequestAborted);
            if (!found.IsSuccess || found.Value is null)
                return AuthenticateResult.Fail("The device certificate is unknown, expired or revoked.");

            var device = found.Value;
            var identity = new ClaimsIdentity(
            [
                new Claim(ClaimTypes.NameIdentifier, device.Id.ToString()),
                new Claim(DeviceIdClaim, device.Id.ToString()),
                new Claim(ClaimTypes.Name, device.Hostname),
            ], DeviceCertificateAuthenticationExtensions.Scheme);
            return AuthenticateResult.Success(
                new AuthenticationTicket(new ClaimsPrincipal(identity), DeviceCertificateAuthenticationExtensions.Scheme));
        }
        finally
        {
            if (!ReferenceEquals(certificate, Context.Connection.ClientCertificate)) certificate.Dispose();
        }
    }

    private X509Certificate2? ReadClientCertificate()
    {
        if (Context.Connection.ClientCertificate is { } tlsCertificate) return tlsCertificate;

        var headerName = Context.RequestServices.GetService<IConfiguration>()?["Identity:Mtls:ClientCertificateHeader"];
        if (string.IsNullOrWhiteSpace(headerName)) return null;
        var raw = Context.Request.Headers[headerName].ToString();
        if (string.IsNullOrWhiteSpace(raw)) return null;
        try
        {
            return raw.Contains("BEGIN CERTIFICATE", StringComparison.Ordinal)
                ? X509Certificate2.CreateFromPem(raw)
                : X509CertificateLoader.LoadCertificate(Convert.FromBase64String(raw));
        }
        catch (Exception ex) when (ex is CryptographicException or FormatException)
        {
            return null;
        }
    }
}

public static class DeviceCertificateAuthenticationExtensions
{
    public const string Scheme = "DeviceCertificate";
    public const string Policy = "DeviceCertificate";

    public static IServiceCollection AddDeviceCertificateAuthentication(this IServiceCollection services)
    {
        services.AddAuthentication()
            .AddScheme<AuthenticationSchemeOptions, DeviceCertificateAuthenticationHandler>(Scheme, _ => { });
        services.AddAuthorization(o => o.AddPolicy(Policy,
            p => p.AddAuthenticationSchemes(Scheme).RequireAuthenticatedUser()));
        return services;
    }
}
