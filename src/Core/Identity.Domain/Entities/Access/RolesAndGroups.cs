namespace Identity.Domain.Entities.Access;

/// <summary>
/// A business role (e.g. Accountant, RegionalManager). Roles bundle permissions and are the
/// unit that is assigned to users or groups.
/// </summary>
public sealed class Role : AuditableEntity
{
    /// <summary>Gets or sets the unique role name.</summary>
    public string Name { get; set; } = string.Empty;

    /// <summary>Gets or sets an optional description.</summary>
    public string? Description { get; set; }

    /// <summary>Gets or sets a value indicating whether this role grants unrestricted access.</summary>
    public bool IsSuperAdmin { get; set; }

    /// <summary>Gets or sets a value indicating whether the role is required and cannot be deleted.</summary>
    public bool IsSystem { get; set; }

    /// <summary>Gets or sets a value indicating whether the role is active.</summary>
    public bool IsActive { get; set; } = true;

    /// <summary>Gets the permission links of this role.</summary>
    public ICollection<RolePermission> Permissions { get; set; } = new List<RolePermission>();
}

/// <summary>Link between a role and a permission.</summary>
public sealed class RolePermission
{
    /// <summary>Gets or sets the role id.</summary>
    public Guid RoleId { get; set; }

    /// <summary>Gets or sets the role.</summary>
    public Role? Role { get; set; }

    /// <summary>Gets or sets the permission id.</summary>
    public Guid PermissionId { get; set; }

    /// <summary>Gets or sets the permission.</summary>
    public Permission? Permission { get; set; }

    /// <summary>Gets or sets the creation timestamp (UTC).</summary>
    public DateTimeOffset CreatedAt { get; set; }

    /// <summary>Gets or sets the actor that created the link.</summary>
    public string? CreatedBy { get; set; }
}

/// <summary>
/// An organizational group (e.g. Finance, Tehran branch). Groups bundle roles and may hold
/// scope values; membership is stored per Keycloak user id.
/// </summary>
public sealed class Group : AuditableEntity
{
    /// <summary>Gets or sets the unique group name.</summary>
    public string Name { get; set; } = string.Empty;

    /// <summary>Gets or sets an optional description.</summary>
    public string? Description { get; set; }

    /// <summary>Gets or sets the optional parent group id.</summary>
    public Guid? ParentId { get; set; }

    /// <summary>Gets or sets the parent group.</summary>
    public Group? Parent { get; set; }

    /// <summary>Gets the child groups.</summary>
    public ICollection<Group> Children { get; set; } = new List<Group>();

    /// <summary>Gets the role links of this group.</summary>
    public ICollection<GroupRole> Roles { get; set; } = new List<GroupRole>();
}

/// <summary>Link between a group and a role.</summary>
public sealed class GroupRole
{
    /// <summary>Gets or sets the group id.</summary>
    public Guid GroupId { get; set; }

    /// <summary>Gets or sets the group.</summary>
    public Group? Group { get; set; }

    /// <summary>Gets or sets the role id.</summary>
    public Guid RoleId { get; set; }

    /// <summary>Gets or sets the role.</summary>
    public Role? Role { get; set; }

    /// <summary>Gets or sets the creation timestamp (UTC).</summary>
    public DateTimeOffset CreatedAt { get; set; }

    /// <summary>Gets or sets the actor that created the link.</summary>
    public string? CreatedBy { get; set; }
}

/// <summary>
/// Direct role assignment to a user. The user itself lives in Keycloak; only its immutable
/// <c>sub</c> is stored here, without a foreign key.
/// </summary>
public sealed class UserRoleAssignment
{
    /// <summary>Gets or sets the Keycloak user id (<c>sub</c>).</summary>
    public Guid KeycloakUserId { get; set; }

    /// <summary>Gets or sets the role id.</summary>
    public Guid RoleId { get; set; }

    /// <summary>Gets or sets the role.</summary>
    public Role? Role { get; set; }

    /// <summary>Gets or sets the creation timestamp (UTC).</summary>
    public DateTimeOffset CreatedAt { get; set; }

    /// <summary>Gets or sets the actor that created the assignment.</summary>
    public string? CreatedBy { get; set; }
}

/// <summary>Group membership of a Keycloak user.</summary>
public sealed class UserGroupAssignment
{
    /// <summary>Gets or sets the Keycloak user id (<c>sub</c>).</summary>
    public Guid KeycloakUserId { get; set; }

    /// <summary>Gets or sets the group id.</summary>
    public Guid GroupId { get; set; }

    /// <summary>Gets or sets the group.</summary>
    public Group? Group { get; set; }

    /// <summary>Gets or sets the creation timestamp (UTC).</summary>
    public DateTimeOffset CreatedAt { get; set; }

    /// <summary>Gets or sets the actor that created the membership.</summary>
    public string? CreatedBy { get; set; }
}
