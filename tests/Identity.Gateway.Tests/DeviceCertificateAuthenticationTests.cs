using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Identity.Application;
using Identity.Application.Devices;
using Identity.Domain.Entities.Devices;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;

namespace Identity.Gateway.Tests;

public sealed class DeviceCertificateAuthenticationTests
{
    [Fact]
    public async Task Active_device_certificate_authenticates_the_device()
    {
        using var cert = CreateCertificate();
        var device = new Device { Id = Guid.NewGuid(), Hostname = "pc-1", Os = "Windows" };
        var thumbprint = DeviceThumbprint.FromCertificate(cert);
        var store = new FakeDeviceStore(t => t == thumbprint ? device : null);

        var result = await AuthenticateAsync(store, cert);

        Assert.True(result.Succeeded);
        Assert.Equal(device.Id.ToString(), result.Principal!.FindFirst(DeviceCertificateAuthenticationHandler.DeviceIdClaim)?.Value);
        Assert.Equal("pc-1", result.Principal!.Identity!.Name);
    }

    [Fact]
    public async Task Request_without_a_client_certificate_is_not_authenticated()
    {
        var store = new FakeDeviceStore(_ => null);

        var result = await AuthenticateAsync(store, certificate: null);

        Assert.False(result.Succeeded);
    }

    [Fact]
    public async Task Revoked_or_unknown_device_certificate_is_rejected()
    {
        using var cert = CreateCertificate();
        var store = new FakeDeviceStore(_ => null);

        var result = await AuthenticateAsync(store, cert);

        Assert.False(result.Succeeded);
        Assert.Contains("unknown, expired or revoked", result.Failure!.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Expired_certificate_is_rejected()
    {
        using var cert = CreateExpiredCertificate();
        var device = new Device { Id = Guid.NewGuid(), Hostname = "pc-1", Os = "Windows" };
        var store = new FakeDeviceStore(_ => device);

        var result = await AuthenticateAsync(store, cert);

        Assert.False(result.Succeeded);
        Assert.Contains("expired", result.Failure!.Message, StringComparison.Ordinal);
    }

    private static async Task<AuthenticateResult> AuthenticateAsync(IDeviceStore store, X509Certificate2? certificate)
    {
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddOptions();
        services.AddSingleton(store);
        services.AddDeviceCertificateAuthentication();
        await using var provider = services.BuildServiceProvider();

        var context = new DefaultHttpContext { RequestServices = provider };
        context.Connection.ClientCertificate = certificate;
        return await provider.GetRequiredService<IAuthenticationService>()
            .AuthenticateAsync(context, DeviceCertificateAuthenticationExtensions.Scheme);
    }

    private static X509Certificate2 CreateCertificate() =>
        CreateCertificate(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddDays(1));

    private static X509Certificate2 CreateExpiredCertificate() =>
        CreateCertificate(DateTimeOffset.UtcNow.AddDays(-2), DateTimeOffset.UtcNow.AddDays(-1));

    private static X509Certificate2 CreateCertificate(DateTimeOffset notBefore, DateTimeOffset notAfter)
    {
        using var rsa = RSA.Create(2048);
        var request = new CertificateRequest("CN=pc-1", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using var created = request.CreateSelfSigned(notBefore, notAfter);
        return X509CertificateLoader.LoadPkcs12(created.Export(X509ContentType.Pfx), null);
    }

    private sealed class FakeDeviceStore(Func<string, Device?> find) : IDeviceStore
    {
        public Task<Result<Device?>> FindActiveCredentialAsync(string thumbprint, CancellationToken ct) =>
            Task.FromResult(Result<Device?>.Success(find(DeviceThumbprint.Normalize(thumbprint))));

        public Task<Result<Device>> CreateAsync(Device device, CancellationToken ct) =>
            Task.FromResult(Result<Device>.Success(device));

        public Task<Result<Device?>> GetAsync(Guid id, CancellationToken ct) =>
            Task.FromResult(Result<Device?>.Success(null));

        public Task<Result<IReadOnlyList<Device>>> ListAsync(CancellationToken ct) =>
            Task.FromResult(Result<IReadOnlyList<Device>>.Success([]));

        public Task<Result> RevokeCredentialAsync(string thumbprint, CancellationToken ct) =>
            Task.FromResult(Result.Success());

        public Task<Result<bool>> IsCredentialRevokedAsync(string thumbprint, CancellationToken ct) =>
            Task.FromResult(Result<bool>.Success(true));
    }
}
