using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Identity.Application;
using Identity.Gateway.Errors;
using Identity.Gateway.Tenancy;
using Microsoft.Extensions.Options;

namespace Identity.Gateway;

/// <summary>Receives Keycloak authentication/admin events pushed by the <c>nexid-events</c> listener.</summary>
public static class EventEndpoints
{
    public const string TimestampHeader = SmsLoginEndpoints.TimestampHeader;
    public const string SignatureHeader = SmsLoginEndpoints.SignatureHeader;
    public static readonly TimeSpan MaxClockSkew = SmsLoginEndpoints.MaxClockSkew;

    public static IEndpointRouteBuilder MapEvents(this IEndpointRouteBuilder app)
    {
        app.MapPost("/api/identity/internal/events", ReceiveAsync)
            .AllowAnonymous().ExcludeFromDescription()
            .WithName("KeycloakEventHook");
        return app;
    }

    private static async Task<IResult> ReceiveAsync(HttpContext http, IOptions<SmsLoginHookOptions> options, ILoggerFactory loggers, CancellationToken ct)
    {
        var logger = loggers.CreateLogger("Identity.Gateway.Events");
        using var reader = new StreamReader(http.Request.Body, Encoding.UTF8);
        var body = await reader.ReadToEndAsync(ct);

        var refused = SmsLoginEndpoints.Verify(options.Value.HookSecret, http.Request.Headers[TimestampHeader], http.Request.Headers[SignatureHeader], body, DateTimeOffset.UtcNow);
        if (refused is not null)
        {
            logger.LogWarning("Refused a Keycloak event hook call: {Reason}", refused);
            return Results.Problem(statusCode: StatusCodes.Status401Unauthorized, title: "Invalid signature");
        }

        try
        {
            using var doc = JsonDocument.Parse(body);
            logger.LogInformation("Received Keycloak event: {Kind} {Type} realm={Realm} user={User}",
                doc.RootElement.TryGetProperty("kind", out var k) ? k.GetString() : "?",
                doc.RootElement.TryGetProperty("type", out var t) ? t.GetString() : "?",
                doc.RootElement.TryGetProperty("realmId", out var r) ? r.GetString() : "?",
                doc.RootElement.TryGetProperty("userId", out var u) ? u.GetString() : "?");
        }
        catch (JsonException)
        {
            return Error.Validation("request.malformed", "The request body is not valid JSON.").ToProblem();
        }
        return Results.NoContent();
    }
}
