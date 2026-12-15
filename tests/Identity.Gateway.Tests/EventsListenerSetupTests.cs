using System.Net;
using System.Text;
using System.Text.Json;
using Identity.Infrastructure.Keycloak;
using Microsoft.Extensions.Options;

namespace Identity.Gateway.Tests;

/// <summary>Enabling the nexid-events listener keeps existing listeners and is idempotent.</summary>
public sealed class EventsListenerSetupTests
{
    private sealed class FakeKeycloak(string[] listeners) : HttpMessageHandler
    {
        public List<(HttpMethod Method, string Path, string? Body)> Requests { get; } = [];

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            var path = request.RequestUri!.AbsolutePath;
            var body = request.Content is null ? null : await request.Content.ReadAsStringAsync(ct);
            Requests.Add((request.Method, path, body));
            if (path.EndsWith("/token", StringComparison.Ordinal))
                return Json(new { access_token = "t", expires_in = 300 });
            if (path.EndsWith("/admin/realms/nexid", StringComparison.Ordinal) && request.Method == HttpMethod.Get)
                return Json(new { realm = "nexid", eventsListeners = listeners });
            if (path.EndsWith("/admin/realms/nexid", StringComparison.Ordinal) && request.Method == HttpMethod.Put)
                return new HttpResponseMessage(HttpStatusCode.NoContent);
            return new HttpResponseMessage(HttpStatusCode.InternalServerError);
        }

        private static HttpResponseMessage Json(object body) => new(HttpStatusCode.OK)
        {
            Content = new StringContent(JsonSerializer.Serialize(body), Encoding.UTF8, "application/json"),
        };
    }

    private static KeycloakEventsListenerSetup Setup(FakeKeycloak kc)
    {
        var options = Options.Create(new KeycloakOptions { BaseUrl = "http://kc.test", Realm = "nexid", AdminClientSecret = "s" });
        return new KeycloakEventsListenerSetup(new HttpClient(kc), options,
            new KeycloakAdminTokenProvider(new HttpClient(kc), options));
    }

    [Fact]
    public async Task Missing_listener_is_added_and_existing_listeners_are_kept()
    {
        var kc = new FakeKeycloak(["jboss-logging"]);

        var result = await Setup(kc).EnsureAsync(CancellationToken.None);

        Assert.True(result.IsSuccess);
        var put = Assert.Single(kc.Requests, r => r.Method == HttpMethod.Put);
        using var body = JsonDocument.Parse(put.Body!);
        var listeners = body.RootElement.GetProperty("eventsListeners").EnumerateArray().Select(x => x.GetString()!).ToArray();
        Assert.Equal(["jboss-logging", KeycloakEventsListenerSetup.ListenerId], listeners);
    }

    [Fact]
    public async Task Existing_listener_is_left_alone()
    {
        var kc = new FakeKeycloak(["nexid-events"]);

        var result = await Setup(kc).EnsureAsync(CancellationToken.None);

        Assert.True(result.IsSuccess);
        Assert.DoesNotContain(kc.Requests, r => r.Method == HttpMethod.Put);
    }
}
