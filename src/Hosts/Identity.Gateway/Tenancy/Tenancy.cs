using Identity.Application;
using Identity.Contracts.Tenancy;
using Identity.Gateway.Errors;
using Identity.Infrastructure.Keycloak;

namespace Identity.Gateway.Tenancy;

/// <summary>
/// One tenant (organization) = one Keycloak realm with its own gateway clients. The default tenant comes from
/// <c>Identity:KeycloakAdmin</c> and <c>Identity:Keycloak</c>; more come from <c>Identity:Tenants</c>
/// (a list; secrets through configuration/Aspire parameters, never committed). <see cref="BaseUrl"/> lets a
/// very large tenant live on its own Keycloak cluster.
/// </summary>
public sealed class TenantDefinition
{
    public string Id { get; set; } = "";
    public string? DisplayName { get; set; }
    public string Realm { get; set; } = "";
    public string? BaseUrl { get; set; }
    public string AdminClientId { get; set; } = "identity-gateway-admin";
    public string AdminClientSecret { get; set; } = "";
    public string ClientId { get; set; } = "identity-gateway";
    public string? ClientSecret { get; set; }
}

/// <summary>Public view of a tenant (no secrets).</summary>
public sealed record TenantDto(string Id, string? DisplayName, string Realm, bool IsDefault);

/// <summary>The configured tenants and how each maps to Keycloak.</summary>
public sealed class TenantRegistry
{
    public const string HeaderName = "X-Tenant-Id";

    private readonly Dictionary<string, TenantDefinition> _tenants = new(StringComparer.OrdinalIgnoreCase);
    private readonly string _defaultBaseUrl;
    private readonly string _issuerBase;

    public TenantRegistry(IConfiguration cfg)
    {
        _defaultBaseUrl = (cfg["Identity:KeycloakAdmin:BaseUrl"] ?? cfg["Identity:Keycloak:BaseUrl"] ?? "http://localhost:8080").TrimEnd('/');
        // Tokens are issued as <issuer base>/realms/<realm>; the base is the configured authority without its realm,
        // else the public Keycloak URL (when containers use an internal admin URL), else the admin base URL.
        var authority = cfg["Identity:Authority"]?.TrimEnd('/');
        var realmsAt = authority?.LastIndexOf("/realms/", StringComparison.Ordinal) ?? -1;
        var publicBase = cfg["Identity:Keycloak:PublicBaseUrl"]?.TrimEnd('/');
        _issuerBase = realmsAt > 0 ? authority![..realmsAt]
            : string.IsNullOrWhiteSpace(publicBase) ? _defaultBaseUrl : publicBase;

        // Organizations created by the first-run setup; the gateway reads the same file as the setup service.
        foreach (var stored in TenantStore.Read(cfg["Identity:TenantStore:Path"]))
        {
            _tenants[stored.Id] = new TenantDefinition
            {
                Id = stored.Id,
                DisplayName = stored.DisplayName,
                Realm = stored.Realm,
                AdminClientSecret = stored.AdminClientSecret,
                ClientSecret = stored.ClientSecret,
            };
        }

        // Operator configuration still works for deployments that pass realms as environment variables.
        var realm = cfg["Identity:KeycloakAdmin:Realm"] ?? cfg["Identity:Keycloak:Realm"];
        if (!string.IsNullOrWhiteSpace(realm))
        {
            var configured = new TenantDefinition
            {
                Id = cfg["Identity:DefaultTenant"] ?? realm,
                DisplayName = cfg["Identity:DefaultTenantName"],
                Realm = realm,
                AdminClientId = cfg["Identity:KeycloakAdmin:AdminClientId"] ?? "identity-gateway-admin",
                AdminClientSecret = cfg["Identity:KeycloakAdmin:AdminClientSecret"] ?? "",
                ClientId = cfg["Identity:Keycloak:ClientId"] ?? "identity-gateway",
                ClientSecret = cfg["Identity:Keycloak:ClientSecret"],
            };
            // An organization from the setup store wins: its secrets are the live ones.
            if (_tenants.TryGetValue(configured.Id, out var stored))
            {
                Default = stored;
            }
            else
            {
                _tenants[configured.Id] = configured;
                Default = configured;
            }
        }

        foreach (var tenant in cfg.GetSection("Identity:Tenants").Get<TenantDefinition[]>() ?? [])
        {
            if (string.IsNullOrWhiteSpace(tenant.Id) || string.IsNullOrWhiteSpace(tenant.Realm))
                throw new InvalidOperationException("Every Identity:Tenants entry needs an Id and a Realm.");
            if (!_tenants.TryAdd(tenant.Id, tenant))
                throw new InvalidOperationException($"Tenant '{tenant.Id}' is configured twice.");
        }

        // With no configured default, the first organization created by the setup wizard is the default.
        Default ??= _tenants.Values.FirstOrDefault();
    }

    public TenantDefinition? Default { get; }

    public IReadOnlyCollection<TenantDefinition> All => _tenants.Values;

    public bool TryGet(string id, out TenantDefinition tenant) => _tenants.TryGetValue(id, out tenant!);

    public string BaseUrl(TenantDefinition tenant) => (tenant.BaseUrl ?? _defaultBaseUrl).TrimEnd('/');

    /// <summary>The <c>iss</c> of tokens issued by the tenant's realm.</summary>
    public string Issuer(TenantDefinition tenant) =>
        $"{(tenant.BaseUrl is null ? _issuerBase : tenant.BaseUrl.TrimEnd('/'))}/realms/{tenant.Realm}";

    public KeycloakOptions KeycloakOptions(TenantDefinition tenant) => new()
    {
        BaseUrl = BaseUrl(tenant),
        Realm = tenant.Realm,
        AdminClientId = tenant.AdminClientId,
        AdminClientSecret = tenant.AdminClientSecret,
    };

    public TenantDto ToDto(TenantDefinition tenant) => new(tenant.Id, tenant.DisplayName, tenant.Realm, ReferenceEquals(tenant, Default));
}

/// <summary>The current request's tenant (the default one outside requests).</summary>
public sealed class HttpTenantContext(IHttpContextAccessor http, TenantRegistry tenants) : ITenantContext
{
    public string TenantId => http.HttpContext?.GetTenant(tenants)?.Id ?? tenants.Default?.Id ?? string.Empty;
}

public static class TenantHttpExtensions
{
    private const string ItemKey = "identity.tenant";

    public static TenantDefinition? GetTenant(this HttpContext http, TenantRegistry tenants) =>
        http.Items.TryGetValue(ItemKey, out var t) && t is TenantDefinition tenant ? tenant : tenants.Default;

    public static TenantDefinition GetTenant(this HttpContext http) =>
        http.GetTenant(http.RequestServices.GetRequiredService<TenantRegistry>())
        ?? throw new InvalidOperationException("No organization is configured yet; complete the first-run setup.");

    internal static void SetTenant(this HttpContext http, TenantDefinition tenant) => http.Items[ItemKey] = tenant;
}

/// <summary>
/// Picks the tenant from the <c>X-Tenant-Id</c> header, or the <c>tenant</c> query parameter for anonymous
/// discovery/JWKS URLs (default tenant when neither is sent), and runs the request
/// against that tenant's realm. Unknown tenants are rejected before anything else happens.
/// </summary>
public sealed class TenantResolutionMiddleware(RequestDelegate next, TenantRegistry tenants)
{
    public async Task InvokeAsync(HttpContext http)
    {
        var requested = http.Request.Headers[TenantRegistry.HeaderName].ToString();
        if (string.IsNullOrWhiteSpace(requested)) requested = http.Request.Query["tenant"].ToString();
        TenantDefinition? tenant;
        if (string.IsNullOrWhiteSpace(requested)) tenant = tenants.Default;
        else if (!tenants.TryGet(requested.Trim(), out tenant))
        {
            await Error.Validation("tenant.unknown", $"Tenant '{requested}' is not configured.").ToProblem().ExecuteAsync(http);
            return;
        }
        if (tenant is null)
        {
            // No organization exists yet. Health stays reachable; everything else asks for the setup wizard.
            if (http.Request.Path.StartsWithSegments("/health") || http.Request.Path.StartsWithSegments("/alive"))
            {
                await next(http);
                return;
            }
            await Error.Validation("tenant.none", "No organization is configured yet; complete the first-run setup.")
                .ToProblem().ExecuteAsync(http);
            return;
        }

        http.SetTenant(tenant);
        using (KeycloakTenant.Use(tenants.KeycloakOptions(tenant)))
            await next(http);
    }
}

/// <summary>
/// A token is only valid for the tenant whose realm issued it: an administrator of one tenant cannot act on
/// another by changing the tenant header. Runs after authentication.
/// </summary>
public sealed class TenantIssuerMiddleware(RequestDelegate next, TenantRegistry tenants)
{
    public async Task InvokeAsync(HttpContext http)
    {
        if (http.User.Identity?.IsAuthenticated == true)
        {
            var issuer = http.User.FindFirst("iss")?.Value?.TrimEnd('/');
            var tenant = http.GetTenant(tenants);
            if (tenant is not null && !string.Equals(issuer, tenants.Issuer(tenant), StringComparison.Ordinal))
            {
                await Error.Forbidden("tenant.mismatch", "The access token was not issued for this tenant.").ToProblem().ExecuteAsync(http);
                return;
            }
        }
        await next(http);
    }
}
