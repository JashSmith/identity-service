namespace Identity.Domain.Entities.Access;

/// <summary>Kind of application registered with the identity service.</summary>
public enum IdentityApplicationType
{
    /// <summary>A backend microservice consumed by other services.</summary>
    Service = 0,

    /// <summary>A browser / SPA application.</summary>
    Web = 1,

    /// <summary>A machine-client-protocol server or agent.</summary>
    Mcp = 2
}

/// <summary>
/// An application, service or MCP server that is managed by this service. Each application
/// owns its own permission namespace and is backed by a Keycloak client used only for
/// authentication (client credentials or OIDC).
/// </summary>
public sealed class IdentityApplication : AuditableEntity
{
    /// <summary>Gets or sets the unique, URL-safe application slug (e.g. <c>order-service</c>).</summary>
    public string Slug { get; set; } = string.Empty;

    /// <summary>Gets or sets the human-readable name.</summary>
    public string Name { get; set; } = string.Empty;

    /// <summary>Gets or sets an optional description.</summary>
    public string? Description { get; set; }

    /// <summary>Gets or sets the application type.</summary>
    public IdentityApplicationType Type { get; set; } = IdentityApplicationType.Service;

    /// <summary>Gets or sets the Keycloak client id created for this application.</summary>
    public string KeycloakClientId { get; set; } = string.Empty;

    /// <summary>Gets or sets a reference to the client secret (Vault path or configuration key, never the secret).</summary>
    public string? ClientSecretRef { get; set; }

    /// <summary>Gets or sets a value indicating whether the application may authenticate.</summary>
    public bool IsActive { get; set; } = true;

    /// <summary>Gets the permissions owned by this application.</summary>
    public ICollection<Permission> Permissions { get; set; } = new List<Permission>();
}

/// <summary>
/// A fine-grained permission owned by exactly one application (one action on one page of one
/// section). Permissions are registered by the owning application from its code.
/// </summary>
public sealed class Permission : AuditableEntity
{
    /// <summary>Gets or sets the owning application id.</summary>
    public Guid ApplicationId { get; set; }

    /// <summary>Gets or sets the owning application.</summary>
    public IdentityApplication? Application { get; set; }

    /// <summary>Gets or sets the permission name, unique inside the application (e.g. <c>Orders.Create</c>).</summary>
    public string Name { get; set; } = string.Empty;

    /// <summary>Gets or sets an optional description.</summary>
    public string? Description { get; set; }

    /// <summary>Gets or sets the functional section (e.g. <c>Orders</c>).</summary>
    public string? Section { get; set; }

    /// <summary>Gets or sets the page or screen the permission belongs to.</summary>
    public string? Page { get; set; }

    /// <summary>Gets or sets the action name (e.g. <c>Create</c>).</summary>
    public string? Action { get; set; }

    /// <summary>Gets or sets a value indicating whether the permission is deprecated but kept for history.</summary>
    public bool IsDeprecated { get; set; }
}
