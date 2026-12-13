namespace Identity.Contracts.Authorization;

/// <summary>The kinds of application that can be registered with the identity service.</summary>
public static class AccessApplicationTypes
{
    /// <summary>A backend microservice.</summary>
    public const string Service = "Service";

    /// <summary>A browser / SPA application.</summary>
    public const string Web = "Web";

    /// <summary>A machine-client-protocol server or agent.</summary>
    public const string Mcp = "Mcp";

    /// <summary>True when <paramref name="type"/> is one of the three kinds.</summary>
    public static bool IsKnown(string? type) =>
        type is Service or Web or Mcp;
}

/// <summary>An application, service or MCP server that owns a permission namespace.</summary>
public sealed record AccessApplicationDto(
    Guid Id,
    string Slug,
    string Name,
    string? Description,
    string Type,
    string KeycloakClientId,
    string? ClientSecretRef,
    bool IsActive,
    int PermissionCount);

/// <summary>One permission of an application (one action on one page of one section).</summary>
public sealed record AccessPermissionDto(
    Guid Id,
    Guid ApplicationId,
    string ApplicationSlug,
    string Name,
    string? Description,
    string? Section,
    string? Page,
    string? Action,
    bool IsDeprecated);

/// <summary>A business role, as shown in lists.</summary>
public sealed record AccessRoleDto(
    Guid Id,
    string Name,
    string? Description,
    bool IsSuperAdmin,
    bool IsSystem,
    bool IsActive,
    int PermissionCount,
    int UserCount);

/// <summary>A business role with its permissions, scope policy and holders.</summary>
public sealed record AccessRoleDetailDto(
    Guid Id,
    string Name,
    string? Description,
    bool IsSuperAdmin,
    bool IsSystem,
    bool IsActive,
    IReadOnlyCollection<string> Permissions,
    IReadOnlyCollection<string> RequiredScopes,
    IReadOnlyCollection<string> AllowedScopes,
    IReadOnlyCollection<Guid> Users);

/// <summary>An organizational group, as shown in lists.</summary>
public sealed record AccessGroupDto(
    Guid Id,
    string Name,
    string? Description,
    Guid? ParentId,
    int RoleCount,
    int MemberCount);

/// <summary>An organizational group with its roles, members and children.</summary>
public sealed record AccessGroupDetailDto(
    Guid Id,
    string Name,
    string? Description,
    Guid? ParentId,
    IReadOnlyCollection<string> Roles,
    IReadOnlyCollection<Guid> Members,
    IReadOnlyCollection<Guid> ChildGroups);

/// <summary>A claim definition (a named value that a role or user can carry).</summary>
public sealed record AccessClaimDto(
    Guid Id,
    string Key,
    string ValueType,
    string? Description,
    bool IsActive);

/// <summary>A data scope definition (for example <c>region</c> or <c>branch</c>).</summary>
public sealed record AccessScopeDto(
    Guid Id,
    string Key,
    string DisplayName,
    string? Description,
    string ValueType,
    bool IsActive,
    IReadOnlyCollection<string> Resources);

/// <summary>Everything a user may do: the answer of the access-context API.</summary>
public sealed record AccessContextDto(
    Guid UserId,
    IReadOnlyCollection<string> Permissions,
    IReadOnlyCollection<string> Roles,
    IReadOnlyCollection<Guid> Groups,
    IReadOnlyDictionary<string, IReadOnlyCollection<string>> Claims,
    IReadOnlyDictionary<string, IReadOnlyCollection<string>> Scopes);

/// <summary>Result of registering the permissions of one application.</summary>
public sealed record PermissionSyncResult(int Added, int Deprecated, int Unchanged);

// ---------------------------------------------------------------- requests

/// <summary>Request to register an application, service or MCP server.</summary>
public sealed record CreateAccessApplicationRequest(
    string Slug,
    string Name,
    string? Description,
    string Type,
    string KeycloakClientId);

/// <summary>Request to register the permissions an application declares in its code.</summary>
public sealed record RegisterPermissionsRequest(
    string ApplicationSlug,
    IReadOnlyCollection<string> Permissions);

/// <summary>Request to create a business role.</summary>
public sealed record CreateAccessRoleRequest(
    string Name,
    string? Description,
    IReadOnlyCollection<string>? Permissions);

/// <summary>Request to change a role's description or active state.</summary>
public sealed record UpdateAccessRoleRequest(string? Description, bool? IsActive);

/// <summary>Request to make a role's permissions exactly this list.</summary>
public sealed record SetRolePermissionsRequest(IReadOnlyCollection<string> Permissions);

/// <summary>Request to replace a role's scope policy.</summary>
public sealed record SetRoleScopePolicyRequest(
    IReadOnlyCollection<string> Required,
    IReadOnlyCollection<string> Allowed);

/// <summary>Request to create an organizational group.</summary>
public sealed record CreateAccessGroupRequest(
    string Name,
    string? Description,
    Guid? ParentId,
    IReadOnlyCollection<string>? Roles);

/// <summary>Request to change a group's name, description or parent.</summary>
public sealed record UpdateAccessGroupRequest(string? Name, string? Description, Guid? ParentId);

/// <summary>Request to make a group's roles exactly this list.</summary>
public sealed record SetGroupRolesRequest(IReadOnlyCollection<string> Roles);

/// <summary>Request to define a claim.</summary>
public sealed record CreateAccessClaimRequest(string Key, string ValueType, string? Description);

/// <summary>Request to make the values of one claim exactly this list.</summary>
public sealed record SetClaimValuesRequest(string Key, IReadOnlyCollection<string> Values);

/// <summary>Request to define a data scope.</summary>
public sealed record CreateAccessScopeRequest(
    string Key,
    string DisplayName,
    string? Description,
    string ValueType,
    IReadOnlyCollection<string>? Resources);

/// <summary>Request to change a data scope.</summary>
public sealed record UpdateAccessScopeRequest(string? DisplayName, string? Description, bool? IsActive);

/// <summary>Request to make one scope's values of a user exactly this list.</summary>
public sealed record SetScopeValuesRequest(string Key, IReadOnlyCollection<string> Values);
