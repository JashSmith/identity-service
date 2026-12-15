using System.Net;
using System.Text;
using System.Text.Json;
using Identity.Infrastructure.Keycloak;
using Microsoft.Extensions.Options;

namespace Identity.Gateway.Tests;

/// <summary>The device-flow client is created when missing and its grant is enabled when off.</summary>
public sealed class DeviceClientSetupTests
{
    private sealed class FakeKeycloak(object? existing) : HttpMessageHandler
    {
        public List<(HttpMethod Method, string Path, string? Body)> Requests { get; } = [];

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            var path = request.RequestUri!.AbsolutePath;
            var body = request.Content is null ? null : await request.Content.ReadAsStringAsync(ct);
            Requests.Add((request.Method, path, body));
            if (path.EndsWith("/token", StringComparison.Ordinal))
                return Json(new { access_token = "t", expires_in = 300 });
            if (path.EndsWith("/admin/realms/nexid/clients", StringComparison.Ordinal) && request.Method == HttpMethod.Get)
                return Json(existing is null ? Array.Empty<object>() : new[] { existing });
            if (path.Contains("/admin/realms/nexid/clients", StringComparison.Ordinal) &&
                (request.Method == HttpMethod.Post || request.Method == HttpMethod.Put))
                return new HttpResponseMessage(HttpStatusCode.Created);
            return new HttpResponseMessage(HttpStatusCode.InternalServerError);
        }

        private static HttpResponseMessage Json(object body) => new(HttpStatusCode.OK)
        {
            Content = new StringContent(JsonSerializer.Serialize(body), Encoding.UTF8, "application/json"),
        };
    }

    private static KeycloakDeviceClientSetup Setup(FakeKeycloak kc)
    {
        var options = Options.Create(new KeycloakOptions { BaseUrl = "http://kc.test", Realm = "nexid", AdminClientSecret = "s" });
        return new KeycloakDeviceClientSetup(new HttpClient(kc), options,
            new KeycloakAdminTokenProvider(new HttpClient(kc), options));
    }

    [Fact]
    public async Task Missing_client_is_created_as_public_with_device_grant()
    {
        var kc = new FakeKeycloak(null);

        var result = await Setup(kc).EnsureAsync(CancellationToken.None);

        Assert.True(result.IsSuccess);
        var post = Assert.Single(kc.Requests, r => r.Method == HttpMethod.Post && r.Path.EndsWith("/clients", StringComparison.Ordinal));
        using var body = JsonDocument.Parse(post.Body!);
        Assert.Equal(KeycloakDeviceClientSetup.ClientId, body.RootElement.GetProperty("clientId").GetString());
        Assert.True(body.RootElement.GetProperty("publicClient").GetBoolean());
        Assert.Equal("true", body.RootElement.GetProperty("attributes")
            .GetProperty(KeycloakDeviceClientSetup.DeviceGrantAttribute).GetString());
    }

    [Fact]
    public async Task Existing_client_with_the_grant_is_left_alone()
    {
        var kc = new FakeKeycloak(new
        {
            id = "c1",
            clientId = KeycloakDeviceClientSetup.ClientId,
            attributes = new Dictionary<string, string> { [KeycloakDeviceClientSetup.DeviceGrantAttribute] = "true" },
        });

        var result = await Setup(kc).EnsureAsync(CancellationToken.None);

        Assert.True(result.IsSuccess);
        Assert.DoesNotContain(kc.Requests, r => r.Method != HttpMethod.Get && !r.Path.EndsWith("/token", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Existing_client_without_the_grant_is_updated()
    {
        var kc = new FakeKeycloak(new
        {
            id = "c1",
            clientId = KeycloakDeviceClientSetup.ClientId,
            attributes = new Dictionary<string, string>(),
        });

        var result = await Setup(kc).EnsureAsync(CancellationToken.None);

        Assert.True(result.IsSuccess);
        var put = Assert.Single(kc.Requests, r => r.Method == HttpMethod.Put);
        using var body = JsonDocument.Parse(put.Body!);
        Assert.Equal("true", body.RootElement.GetProperty("attributes")
            .GetProperty(KeycloakDeviceClientSetup.DeviceGrantAttribute).GetString());
    }
}
