namespace Nexid.Identity.Authentication.AspNetCore;

/// <summary>
/// Settings of the server-rendered web SSO (BFF): the application signs the user in through
/// Keycloak, keeps the tokens on the server and hands the browser only a short cookie key.
/// </summary>
public sealed class NexidWebSsoOptions
{
    /// <summary>Gets or sets the OIDC authority (the identity gateway address of the organisation).</summary>
    public string Authority { get; set; } = string.Empty;

    /// <summary>Gets or sets the client id registered for this application.</summary>
    public string ClientId { get; set; } = string.Empty;

    /// <summary>Gets or sets the client secret; empty for a public client.</summary>
    public string ClientSecret { get; set; } = string.Empty;

    /// <summary>Gets or sets a value indicating whether HTTPS is required to read the discovery document.</summary>
    public bool RequireHttpsMetadata { get; set; } = true;

    /// <summary>Gets or sets the name of the authentication cookie.</summary>
    public string CookieName { get; set; } = ".Nexid.Sso";

    /// <summary>Gets or sets how long the sign-in lasts; the session entry and the revocation entry use it too.</summary>
    public TimeSpan CookieLifetime { get; set; } = TimeSpan.FromHours(8);

    /// <summary>Gets or sets the scopes requested from Keycloak.</summary>
    public string[] Scopes { get; set; } = ["openid", "profile", "email"];

    /// <summary>Gets or sets the path Keycloak returns to after sign-in.</summary>
    public string CallbackPath { get; set; } = "/auth/callback";

    /// <summary>Gets or sets the path that starts the sign-in.</summary>
    public string LoginPath { get; set; } = "/auth/login";

    /// <summary>Gets or sets the path that signs the user out and ends the organisation session.</summary>
    public string LogoutPath { get; set; } = "/auth/logout";

    /// <summary>Gets or sets the path Keycloak calls to end this application's session (back-channel logout).</summary>
    public string BackchannelLogoutPath { get; set; } = "/auth/backchannel-logout";

    /// <summary>Gets or sets how long before expiry the access token is renewed with the refresh token.</summary>
    public TimeSpan RenewBeforeExpiry { get; set; } = TimeSpan.FromMinutes(2);
}

/// <summary>Fixed names shared by the web SSO handlers, the gateway and the tests.</summary>
public static class NexidWebSsoDefaults
{
    /// <summary>The <c>events</c> member of an OIDC back-channel logout token.</summary>
    public const string BackchannelLogoutEvent = "http://schemas.openid.net/event/backchannel-logout";

    /// <summary>The claim that carries one permission (<c>App:Module:Resource:Action</c>).</summary>
    public const string PermissionClaim = "permissions";

    /// <summary>The Keycloak session id claim.</summary>
    public const string SessionIdClaim = "sid";
}
