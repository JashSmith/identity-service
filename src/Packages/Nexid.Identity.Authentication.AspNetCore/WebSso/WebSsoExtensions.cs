using System.Globalization;
using System.IdentityModel.Tokens.Jwt;
using System.Net;
using System.Security.Claims;
using System.Text.Json;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace Nexid.Identity.Authentication.AspNetCore;

/// <summary>
/// Single sign-on for server-rendered applications (MVC, Razor Pages, Blazor Server, BFF for a SPA).
/// The application signs the user in through Keycloak once, keeps the tokens and the permissions on
/// the server, and never puts them in the browser.
/// </summary>
public static class WebSsoExtensions
{
    /// <summary>Name of the cookie scheme that holds the session key.</summary>
    public const string CookieScheme = "Nexid.Sso.Cookie";

    /// <summary>Name of the OIDC scheme that talks to Keycloak.</summary>
    public const string OidcScheme = "Nexid.Sso.Oidc";

    /// <summary>
    /// Adds the cookie session (server-side ticket store), the OIDC sign-in and the back-channel
    /// logout handling.
    /// </summary>
    public static IServiceCollection AddNexidWebSso(this IServiceCollection services,
        Action<NexidWebSsoOptions> configure)
    {
        var options = new NexidWebSsoOptions();
        configure(options);
        if (string.IsNullOrWhiteSpace(options.Authority))
            throw new InvalidOperationException("Web SSO authority is required.");
        if (string.IsNullOrWhiteSpace(options.ClientId))
            throw new InvalidOperationException("Web SSO client id is required.");
        options.Authority = options.Authority.TrimEnd('/');

        services.Configure(configure);
        services.AddDistributedMemoryCache();
        services.AddSingleton<NexidSsoSessionRevocations>();
        services.AddSingleton<ITicketStore>(provider => new DistributedCacheTicketStore(
            provider.GetRequiredService<IDistributedCache>(),
            provider.GetRequiredService<Microsoft.AspNetCore.DataProtection.IDataProtectionProvider>(),
            options.CookieLifetime));
        // The cookie carries only the session key; the ticket itself stays in the cache.
        services.AddOptions<CookieAuthenticationOptions>(CookieScheme)
            .Configure<ITicketStore>((cookie, store) => cookie.SessionStore = store);

        services.AddAuthentication(o =>
            {
                o.DefaultScheme = CookieScheme;
                o.DefaultSignInScheme = CookieScheme;
                o.DefaultChallengeScheme = OidcScheme;
            })
            .AddCookie(CookieScheme, o =>
            {
                o.Cookie.Name = options.CookieName;
                o.Cookie.HttpOnly = true;
                o.Cookie.SameSite = SameSiteMode.Lax;
                o.Cookie.SecurePolicy = CookieSecurePolicy.SameAsRequest;
                o.LoginPath = options.LoginPath;
                o.LogoutPath = options.LogoutPath;
                o.ExpireTimeSpan = options.CookieLifetime;
                o.SlidingExpiration = true;
                o.Events.OnValidatePrincipal = async context =>
                {
                    var revocations = context.HttpContext.RequestServices.GetRequiredService<NexidSsoSessionRevocations>();
                    if (await revocations.IsRevokedAsync(
                            context.Principal?.FindFirst(NexidWebSsoDefaults.SessionIdClaim)?.Value,
                            context.HttpContext.RequestAborted))
                    {
                        context.RejectPrincipal();
                        await context.HttpContext.SignOutAsync(CookieScheme);
                        return;
                    }

                    await RenewAccessTokenAsync(context, options);
                };
            })
            .AddOpenIdConnect(OidcScheme, o =>
            {
                o.Authority = options.Authority;
                o.ClientId = options.ClientId;
                o.ClientSecret = string.IsNullOrWhiteSpace(options.ClientSecret) ? null : options.ClientSecret;
                o.RequireHttpsMetadata = options.RequireHttpsMetadata;
                o.ResponseType = "code";
                o.UsePkce = true;
                o.SaveTokens = true;
                o.MapInboundClaims = false;
                o.CallbackPath = options.CallbackPath;
                o.SignedOutCallbackPath = "/auth/signed-out";
                o.GetClaimsFromUserInfoEndpoint = false;
                o.TokenValidationParameters = new TokenValidationParameters
                {
                    NameClaimType = "preferred_username",
                    RoleClaimType = "roles",
                };
                o.Scope.Clear();
                foreach (var scope in options.Scopes.Where(s => !string.IsNullOrWhiteSpace(s))) o.Scope.Add(scope);
                o.Events.OnTicketReceived = context =>
                {
                    if (context is { Principal: not null, Properties: not null })
                        AddPermissions(context.Principal, context.Properties.GetTokenValue("access_token"));
                    return Task.CompletedTask;
                };
            });

        return services;
    }

    /// <summary>
    /// Maps <c>/auth/login</c>, <c>/auth/logout</c> and <c>/auth/backchannel-logout</c> (the paths in
    /// <see cref="NexidWebSsoOptions"/>).
    /// </summary>
    public static IEndpointRouteBuilder MapNexidSso(this IEndpointRouteBuilder endpoints)
    {
        var options = endpoints.ServiceProvider.GetRequiredService<IOptions<NexidWebSsoOptions>>().Value;

        endpoints.MapGet(options.LoginPath, (HttpContext http) =>
        {
            var returnUrl = http.Request.Query["returnUrl"].ToString();
            if (string.IsNullOrWhiteSpace(returnUrl)) returnUrl = http.Request.Query["ReturnUrl"].ToString();
            var target = IsLocal(returnUrl) ? returnUrl : "/";
            return Results.Challenge(new AuthenticationProperties { RedirectUri = target }, [OidcScheme]);
        }).AllowAnonymous();

        endpoints.MapMethods(options.LogoutPath, ["GET", "POST"], async (HttpContext http) =>
        {
            var idToken = await http.GetTokenAsync(CookieScheme, "id_token");
            await http.SignOutAsync(CookieScheme);
            await http.SignOutAsync(OidcScheme);

            var endSession = EndSessionEndpoint(http);
            if (endSession is null) return Results.Redirect("/");
            // Ending the Keycloak session is what signs the user out of the other applications too.
            var url = string.IsNullOrWhiteSpace(idToken)
                ? endSession
                : $"{endSession}{(endSession.Contains('?') ? '&' : '?')}id_token_hint={WebUtility.UrlEncode(idToken)}";
            return Results.Redirect(url);
        }).AllowAnonymous();

        endpoints.MapPost(options.BackchannelLogoutPath, async (HttpContext http) =>
        {
            var form = await http.Request.ReadFormAsync(http.RequestAborted);
            var token = form["logout_token"].ToString();
            var keys = SigningKeys(http);
            if (keys is null) return Results.StatusCode(StatusCodes.Status503ServiceUnavailable);

            var clientId = http.RequestServices.GetRequiredService<IOptions<NexidWebSsoOptions>>().Value.ClientId;
            var sessionId = await ValidateLogoutTokenAsync(token, IssuerOf(http) ?? string.Empty, clientId, keys);
            if (sessionId is null) return Results.BadRequest();
            await http.RequestServices.GetRequiredService<NexidSsoSessionRevocations>()
                .RevokeAsync(sessionId, http.RequestAborted);
            return Results.Ok();
        }).AllowAnonymous();

        return endpoints;
    }

    /// <summary>
    /// Validates an OIDC back-channel logout token and returns its session id, or null when the token
    /// is not a valid logout token for this client.
    /// </summary>
    public static async Task<string?> ValidateLogoutTokenAsync(string? token, string issuer, string clientId,
        IEnumerable<SecurityKey> keys)
    {
        if (string.IsNullOrWhiteSpace(token)) return null;
        var handler = new JsonWebTokenHandler();
        if (!handler.CanReadToken(token)) return null;

        var result = await handler.ValidateTokenAsync(token, new TokenValidationParameters
        {
            ValidateIssuer = true,
            ValidIssuer = issuer.TrimEnd('/'),
            ValidateAudience = true,
            ValidAudience = clientId,
            ValidateLifetime = true,
            ValidateIssuerSigningKey = true,
            IssuerSigningKeys = keys,
            ValidAlgorithms = ["RS256"],
            ClockSkew = TimeSpan.FromMinutes(1),
        });
        if (!result.IsValid) return null;

        // An ID token is not a logout token: it carries a nonce and no back-channel logout event.
        var parsed = handler.ReadJsonWebToken(token);
        if (parsed.TryGetPayloadValue<string>("nonce", out var nonce) && !string.IsNullOrEmpty(nonce)) return null;
        if (!parsed.TryGetPayloadValue<JsonElement>("events", out var events)) return null;
        if (events.ValueKind != JsonValueKind.Object ||
            !events.TryGetProperty(NexidWebSsoDefaults.BackchannelLogoutEvent, out _)) return null;

        var sessionId = parsed.TryGetPayloadValue<string>(NexidWebSsoDefaults.SessionIdClaim, out var sid) ? sid : null;
        return string.IsNullOrWhiteSpace(sessionId) ? null : sessionId;
    }

    /// <summary>
    /// Copies the permissions and the session id of an access token onto the principal, so the
    /// application authorises locally instead of calling the gateway on every request.
    /// </summary>
    public static void AddPermissions(ClaimsPrincipal principal, string? accessToken)
    {
        if (principal is null || string.IsNullOrWhiteSpace(accessToken)) return;
        var handler = new JwtSecurityTokenHandler();
        if (!handler.CanReadToken(accessToken)) return;

        JwtSecurityToken token;
        try
        {
            token = handler.ReadJwtToken(accessToken);
        }
        catch (ArgumentException)
        {
            return;
        }

        var identity = principal.Identities.FirstOrDefault(i => i.IsAuthenticated) ?? principal.Identities.FirstOrDefault();
        if (identity is null) return;
        foreach (var permission in token.Claims
                     .Where(c => string.Equals(c.Type, NexidWebSsoDefaults.PermissionClaim, StringComparison.Ordinal))
                     .Select(c => c.Value)
                     .Distinct(StringComparer.Ordinal))
        {
            if (!identity.HasClaim(NexidWebSsoDefaults.PermissionClaim, permission))
                identity.AddClaim(new Claim(NexidWebSsoDefaults.PermissionClaim, permission));
        }

        var sessionId = token.Claims
            .FirstOrDefault(c => string.Equals(c.Type, NexidWebSsoDefaults.SessionIdClaim, StringComparison.Ordinal))?.Value;
        if (!string.IsNullOrWhiteSpace(sessionId) && !identity.HasClaim(NexidWebSsoDefaults.SessionIdClaim, sessionId))
            identity.AddClaim(new Claim(NexidWebSsoDefaults.SessionIdClaim, sessionId));
    }

    /// <summary>Renews the access token with the refresh token shortly before it expires.</summary>
    private static async Task RenewAccessTokenAsync(CookieValidatePrincipalContext context, NexidWebSsoOptions options)
    {
        if (context.Principal is null) return;
        var refreshToken = context.Properties.GetTokenValue("refresh_token");
        if (string.IsNullOrWhiteSpace(refreshToken)) return;
        var expiresAt = context.Properties.GetTokenValue("expires_at");
        if (DateTimeOffset.TryParse(expiresAt, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var at) &&
            at - DateTimeOffset.UtcNow > options.RenewBeforeExpiry) return;

        var oidc = context.HttpContext.RequestServices
            .GetRequiredService<IOptionsMonitor<OpenIdConnectOptions>>().Get(OidcScheme);
        var tokenEndpoint = oidc.Configuration?.TokenEndpoint;
        if (tokenEndpoint is null) return;

        using var body = new FormUrlEncodedContent(new Dictionary<string, string?>
        {
            ["grant_type"] = "refresh_token",
            ["refresh_token"] = refreshToken,
            ["client_id"] = options.ClientId,
            ["client_secret"] = string.IsNullOrWhiteSpace(options.ClientSecret) ? null : options.ClientSecret,
        });

        HttpResponseMessage response;
        try
        {
            response = await oidc.Backchannel.PostAsync(tokenEndpoint, body, context.HttpContext.RequestAborted);
        }
        catch (HttpRequestException)
        {
            // A short network failure must not sign the user out; the cookie lifetime still ends the session.
            return;
        }

        using (response)
        {
            if (response.StatusCode == HttpStatusCode.BadRequest)
            {
                // invalid_grant: the organisation session or the refresh token is gone.
                context.RejectPrincipal();
                await context.HttpContext.SignOutAsync(CookieScheme);
                return;
            }

            if (!response.IsSuccessStatusCode) return;
            var payload = JsonDocument.Parse(await response.Content.ReadAsStringAsync(context.HttpContext.RequestAborted));
            var root = payload.RootElement;
            if (root.TryGetProperty("access_token", out var accessToken) && accessToken.GetString() is { Length: > 0 } renewed)
            {
                AddPermissions(context.Principal, renewed);
                context.Properties.UpdateTokenValue("access_token", renewed);
            }

            if (root.TryGetProperty("refresh_token", out var newRefresh) && newRefresh.GetString() is { Length: > 0 } rotated)
                context.Properties.UpdateTokenValue("refresh_token", rotated);
            if (root.TryGetProperty("expires_in", out var expiresIn) && expiresIn.TryGetInt32(out var seconds))
                context.Properties.UpdateTokenValue("expires_at",
                    DateTimeOffset.UtcNow.AddSeconds(seconds).ToString("o", CultureInfo.InvariantCulture));
            context.ShouldRenew = true;
        }
    }

    private static string? IssuerOf(HttpContext http) =>
        http.RequestServices.GetRequiredService<IOptionsMonitor<OpenIdConnectOptions>>()
            .Get(OidcScheme).Configuration?.Issuer;

    private static string? EndSessionEndpoint(HttpContext http) =>
        http.RequestServices.GetRequiredService<IOptionsMonitor<OpenIdConnectOptions>>()
            .Get(OidcScheme).Configuration?.EndSessionEndpoint;

    private static ICollection<SecurityKey>? SigningKeys(HttpContext http) =>
        http.RequestServices.GetRequiredService<IOptionsMonitor<OpenIdConnectOptions>>()
            .Get(OidcScheme).Configuration?.SigningKeys;

    private static bool IsLocal(string? url) =>
        !string.IsNullOrWhiteSpace(url) && url.StartsWith('/') && !url.StartsWith("//", StringComparison.Ordinal);
}
