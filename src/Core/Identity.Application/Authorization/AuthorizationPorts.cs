using Identity.Contracts.Authorization;

namespace Identity.Application.Authorization;

/// <summary>
/// Registered applications and their permission namespaces. Every operation reports failures as
/// <see cref="Error"/>s: <c>application.not_found</c>, <c>application.slug_exists</c>,
/// <c>permission.not_found</c> or <c>store.unavailable</c>.
/// </summary>
public interface IApplicationStore
{
    Task<Result<IReadOnlyCollection<AccessApplicationDto>>> ListAsync(CancellationToken ct);

    Task<Result<AccessApplicationDto>> GetAsync(Guid id, CancellationToken ct);

    Task<Result<AccessApplicationDto>> CreateAsync(CreateAccessApplicationRequest request, CancellationToken ct);

    /// <summary>Activates or deactivates an application; a deactivated one may not authenticate.</summary>
    Task<Result> SetActiveAsync(Guid id, bool isActive, CancellationToken ct);
}

/// <summary>Permissions owned by applications.</summary>
public interface IPermissionStore
{
    Task<Result<IReadOnlyCollection<AccessPermissionDto>>> ListAsync(string? applicationSlug, CancellationToken ct);

    /// <summary>
    /// Registers the permissions one application declares: adds the new ones and marks the missing
    /// ones deprecated. Nothing is ever deleted, so a returning permission keeps its role links.
    /// </summary>
    Task<Result<PermissionSyncResult>> RegisterAsync(RegisterPermissionsRequest request, CancellationToken ct);
}

/// <summary>Business roles, their permissions, their scope policy and their members.</summary>
public interface IRoleStore
{
    Task<Result<IReadOnlyCollection<AccessRoleDto>>> ListAsync(CancellationToken ct);

    Task<Result<AccessRoleDetailDto>> GetAsync(Guid id, CancellationToken ct);

    Task<Result<AccessRoleDetailDto>> CreateAsync(CreateAccessRoleRequest request, CancellationToken ct);

    Task<Result> UpdateAsync(Guid id, UpdateAccessRoleRequest request, CancellationToken ct);

    /// <summary>Deletes a role; fails with <c>role.in_use</c> while users or groups still hold it.</summary>
    Task<Result> DeleteAsync(Guid id, CancellationToken ct);

    Task<Result> SetPermissionsAsync(Guid id, IReadOnlyCollection<string> permissions, CancellationToken ct);

    Task<Result> SetScopePolicyAsync(Guid id, SetRoleScopePolicyRequest request, CancellationToken ct);

    Task<Result> AssignToUserAsync(Guid roleId, Guid keycloakUserId, CancellationToken ct);

    Task<Result> UnassignFromUserAsync(Guid roleId, Guid keycloakUserId, CancellationToken ct);
}

/// <summary>Organizational groups (a tree), their roles and their members.</summary>
public interface IGroupStore
{
    Task<Result<IReadOnlyCollection<AccessGroupDto>>> ListAsync(CancellationToken ct);

    Task<Result<AccessGroupDetailDto>> GetAsync(Guid id, CancellationToken ct);

    Task<Result<AccessGroupDetailDto>> CreateAsync(CreateAccessGroupRequest request, CancellationToken ct);

    Task<Result> UpdateAsync(Guid id, UpdateAccessGroupRequest request, CancellationToken ct);

    /// <summary>Deletes a group; fails with <c>group.has_children</c> or <c>group.has_members</c>.</summary>
    Task<Result> DeleteAsync(Guid id, CancellationToken ct);

    Task<Result> SetRolesAsync(Guid id, IReadOnlyCollection<string> roles, CancellationToken ct);

    Task<Result> AddMemberAsync(Guid groupId, Guid keycloakUserId, CancellationToken ct);

    Task<Result> RemoveMemberAsync(Guid groupId, Guid keycloakUserId, CancellationToken ct);
}

/// <summary>Claim definitions and the claim values of users and roles.</summary>
public interface IClaimStore
{
    Task<Result<IReadOnlyCollection<AccessClaimDto>>> ListAsync(CancellationToken ct);

    Task<Result<AccessClaimDto>> CreateAsync(CreateAccessClaimRequest request, CancellationToken ct);

    Task<Result> DeleteAsync(Guid id, CancellationToken ct);

    /// <summary>The user's own claim values, keyed by claim key.</summary>
    Task<Result<IReadOnlyDictionary<string, IReadOnlyCollection<string>>>> GetUserValuesAsync(Guid keycloakUserId,
        CancellationToken ct);

    /// <summary>Replaces the values of one claim for a user; an empty list removes them.</summary>
    Task<Result> SetUserValuesAsync(Guid keycloakUserId, SetClaimValuesRequest request, CancellationToken ct);

    /// <summary>Replaces the values of one claim for a role; every holder inherits them.</summary>
    Task<Result> SetRoleValuesAsync(Guid roleId, SetClaimValuesRequest request, CancellationToken ct);
}

/// <summary>Data scopes: their definitions, the resources that accept them and the values users hold.</summary>
public interface IScopeStore
{
    Task<Result<IReadOnlyCollection<AccessScopeDto>>> ListAsync(CancellationToken ct);

    Task<Result<AccessScopeDto>> CreateAsync(CreateAccessScopeRequest request, CancellationToken ct);

    Task<Result> UpdateAsync(Guid id, UpdateAccessScopeRequest request, CancellationToken ct);

    Task<Result> DeleteAsync(Guid id, CancellationToken ct);

    /// <summary>The scope keys a resource accepts; empty means every active scope.</summary>
    Task<Result<IReadOnlyCollection<string>>> GetResourceScopesAsync(string resourceKey, CancellationToken ct);

    /// <summary>The user's own scope values, keyed by scope key.</summary>
    Task<Result<IReadOnlyDictionary<string, IReadOnlyCollection<string>>>> GetUserValuesAsync(Guid keycloakUserId,
        CancellationToken ct);

    Task<Result> SetUserValuesAsync(Guid keycloakUserId, SetScopeValuesRequest request, CancellationToken ct);
}

/// <summary>Turns the stored authorization data into the answer of the access-context API.</summary>
public interface IAccessResolver
{
    /// <summary>
    /// Everything the user may do: permissions (directly, through roles and through groups),
    /// claims and scope values. A super-admin role returns every permission of every active application.
    /// </summary>
    Task<Result<AccessContextDto>> ResolveAsync(Guid keycloakUserId, CancellationToken ct);
}

/// <summary>Who performs an authorization change; stored in the audit columns and audit rows.</summary>
public interface IAccessActor
{
    /// <summary>The acting user or service (<c>sub</c>), or null for a background change.</summary>
    string? ActorSub { get; }

    /// <summary>The correlation id of the incoming request, when there is one.</summary>
    string? CorrelationId { get; }
}
