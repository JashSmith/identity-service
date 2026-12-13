namespace Identity.Domain.Entities.Access;

/// <summary>Definition of a dynamic authorization claim (e.g. <c>employee-class</c>).</summary>
public sealed class ClaimDefinition : AuditableEntity
{
    /// <summary>Gets or sets the unique claim key.</summary>
    public string Key { get; set; } = string.Empty;

    /// <summary>Gets or sets the value type (String, Number, Boolean, Date).</summary>
    public string ValueType { get; set; } = "String";

    /// <summary>Gets or sets an optional description.</summary>
    public string? Description { get; set; }

    /// <summary>Gets or sets a value indicating whether the claim is active.</summary>
    public bool IsActive { get; set; } = true;
}

/// <summary>A claim value attached directly to a user.</summary>
public sealed class UserClaimValue
{
    /// <summary>Gets or sets the Keycloak user id (<c>sub</c>).</summary>
    public Guid KeycloakUserId { get; set; }

    /// <summary>Gets or sets the claim definition id.</summary>
    public Guid ClaimDefinitionId { get; set; }

    /// <summary>Gets or sets the claim definition.</summary>
    public ClaimDefinition? ClaimDefinition { get; set; }

    /// <summary>Gets or sets the claim value.</summary>
    public string Value { get; set; } = string.Empty;

    /// <summary>Gets or sets the creation timestamp (UTC).</summary>
    public DateTimeOffset CreatedAt { get; set; }

    /// <summary>Gets or sets the actor that created the value.</summary>
    public string? CreatedBy { get; set; }
}

/// <summary>A claim value attached to a role; every member of the role inherits it.</summary>
public sealed class RoleClaimValue
{
    /// <summary>Gets or sets the role id.</summary>
    public Guid RoleId { get; set; }

    /// <summary>Gets or sets the role.</summary>
    public Role? Role { get; set; }

    /// <summary>Gets or sets the claim definition id.</summary>
    public Guid ClaimDefinitionId { get; set; }

    /// <summary>Gets or sets the claim definition.</summary>
    public ClaimDefinition? ClaimDefinition { get; set; }

    /// <summary>Gets or sets the claim value.</summary>
    public string Value { get; set; } = string.Empty;

    /// <summary>Gets or sets the creation timestamp (UTC).</summary>
    public DateTimeOffset CreatedAt { get; set; }

    /// <summary>Gets or sets the actor that created the value.</summary>
    public string? CreatedBy { get; set; }
}

/// <summary>
/// Definition of a data scope dimension (e.g. <c>region</c>, <c>branch</c>). A scope restricts
/// <b>where</b> a permission applies, not <b>what</b> the user may do.
/// </summary>
public sealed class ScopeDefinition : AuditableEntity
{
    /// <summary>Gets or sets the unique scope key.</summary>
    public string Key { get; set; } = string.Empty;

    /// <summary>Gets or sets the display name.</summary>
    public string DisplayName { get; set; } = string.Empty;

    /// <summary>Gets or sets an optional description.</summary>
    public string? Description { get; set; }

    /// <summary>Gets or sets the value type (String, Number, ...).</summary>
    public string ValueType { get; set; } = "String";

    /// <summary>Gets or sets a value indicating whether new assignments may use this scope.</summary>
    public bool IsActive { get; set; } = true;

    /// <summary>Gets or sets the parent scope id; a child scope narrows its parent.</summary>
    public Guid? ParentScopeId { get; set; }

    /// <summary>Gets or sets the parent scope.</summary>
    public ScopeDefinition? ParentScope { get; set; }
}

/// <summary>
/// A value of a scope's catalog (e.g. <c>region = tehran-2</c>), with its label and the parent value
/// it belongs to. Assignments are checked against this catalog.
/// </summary>
public sealed class ScopeValueEntry
{
    /// <summary>Gets or sets the scope definition id.</summary>
    public Guid ScopeId { get; set; }

    /// <summary>Gets or sets the scope definition.</summary>
    public ScopeDefinition? Scope { get; set; }

    /// <summary>Gets or sets the value.</summary>
    public string Value { get; set; } = string.Empty;

    /// <summary>Gets or sets the display label of the value.</summary>
    public string? Label { get; set; }

    /// <summary>Gets or sets the value of the parent scope this value belongs to.</summary>
    public string? ParentValue { get; set; }

    /// <summary>Gets or sets the creation timestamp (UTC).</summary>
    public DateTimeOffset CreatedAt { get; set; }

    /// <summary>Gets or sets the actor that created the value.</summary>
    public string? CreatedBy { get; set; }
}

/// <summary>Which scope dimensions a resource (e.g. <c>Orders</c>) accepts.</summary>
public sealed class ResourceScope
{
    /// <summary>Gets or sets the resource key (e.g. <c>Orders</c>).</summary>
    public string ResourceKey { get; set; } = string.Empty;

    /// <summary>Gets or sets the scope definition id.</summary>
    public Guid ScopeId { get; set; }

    /// <summary>Gets or sets the scope definition.</summary>
    public ScopeDefinition? Scope { get; set; }

    /// <summary>Gets or sets the creation timestamp (UTC).</summary>
    public DateTimeOffset CreatedAt { get; set; }
}

/// <summary>Restricts which scope dimensions a role may carry.</summary>
public sealed class RoleScopeRestriction
{
    /// <summary>Gets or sets the role id.</summary>
    public Guid RoleId { get; set; }

    /// <summary>Gets or sets the role.</summary>
    public Role? Role { get; set; }

    /// <summary>Gets or sets the scope definition id.</summary>
    public Guid ScopeId { get; set; }

    /// <summary>Gets or sets the scope definition.</summary>
    public ScopeDefinition? Scope { get; set; }

    /// <summary>Gets or sets a value indicating whether every holder of the role must have a concrete value.</summary>
    public bool IsRequired { get; set; }

    /// <summary>Gets or sets the creation timestamp (UTC).</summary>
    public DateTimeOffset CreatedAt { get; set; }
}

/// <summary>A scope value granted to a user (e.g. <c>region = tehran-2</c>), multivalued.</summary>
public sealed class UserScopeValue
{
    /// <summary>Gets or sets the Keycloak user id (<c>sub</c>).</summary>
    public Guid KeycloakUserId { get; set; }

    /// <summary>Gets or sets the business role the value was granted for; empty for a direct value.</summary>
    public string RoleName { get; set; } = string.Empty;

    /// <summary>Gets or sets the scope definition id.</summary>
    public Guid ScopeId { get; set; }

    /// <summary>Gets or sets the scope definition.</summary>
    public ScopeDefinition? Scope { get; set; }

    /// <summary>Gets or sets the scope value.</summary>
    public string Value { get; set; } = string.Empty;

    /// <summary>Gets or sets the creation timestamp (UTC).</summary>
    public DateTimeOffset CreatedAt { get; set; }

    /// <summary>Gets or sets the actor that created the value.</summary>
    public string? CreatedBy { get; set; }
}

/// <summary>A scope value every member of a group holds (e.g. <c>region = tehran-2</c>).</summary>
public sealed class GroupScopeValue
{
    /// <summary>Gets or sets the group id.</summary>
    public Guid GroupId { get; set; }

    /// <summary>Gets or sets the group.</summary>
    public Group? Group { get; set; }

    /// <summary>Gets or sets the scope definition id.</summary>
    public Guid ScopeId { get; set; }

    /// <summary>Gets or sets the scope definition.</summary>
    public ScopeDefinition? Scope { get; set; }

    /// <summary>Gets or sets the scope value.</summary>
    public string Value { get; set; } = string.Empty;

    /// <summary>Gets or sets the creation timestamp (UTC).</summary>
    public DateTimeOffset CreatedAt { get; set; }

    /// <summary>Gets or sets the actor that created the value.</summary>
    public string? CreatedBy { get; set; }
}

/// <summary>Append-only audit record for authorization changes.</summary>
public sealed class AccessAuditRecord : AuditableEntity
{
    /// <summary>Gets or sets when the change happened (UTC).</summary>
    public DateTimeOffset OccurredAt { get; set; }

    /// <summary>Gets or sets the acting user or service (<c>sub</c>).</summary>
    public string? ActorSub { get; set; }

    /// <summary>Gets or sets the action name (e.g. <c>role.create</c>).</summary>
    public string Action { get; set; } = string.Empty;

    /// <summary>Gets or sets the affected record type.</summary>
    public string? TargetType { get; set; }

    /// <summary>Gets or sets the affected record id.</summary>
    public Guid? TargetId { get; set; }

    /// <summary>Gets or sets the change payload as JSON.</summary>
    public string? Payload { get; set; }

    /// <summary>Gets or sets the correlation id of the incoming request.</summary>
    public string? CorrelationId { get; set; }
}
