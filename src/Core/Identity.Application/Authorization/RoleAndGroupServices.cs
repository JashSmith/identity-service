using Identity.Contracts.Authorization;

namespace Identity.Application.Authorization;

/// <summary>Normalizes text that comes from a request before it is stored.</summary>
internal static class AccessRequestText
{
    /// <summary>Trims a value and turns an empty one into null.</summary>
    public static string? Clean(string? value) => string.IsNullOrWhiteSpace(value) ? null : value.Trim();

    /// <summary>Trims, drops empty entries and removes duplicates.</summary>
    public static IReadOnlyCollection<string> CleanList(IEnumerable<string>? values) => values is null
        ? []
        : values.Select(v => v?.Trim()).Where(v => !string.IsNullOrEmpty(v)).Select(v => v!)
            .Distinct(StringComparer.Ordinal).ToArray();
}

/// <summary>Use cases for business roles: create, change, delete, and assigning them to users.</summary>
public sealed class RoleService(IRoleStore store)
{
    /// <summary>Lists every role with its permission and user counts.</summary>
    public Task<Result<IReadOnlyCollection<AccessRoleDto>>> ListAsync(CancellationToken ct) => store.ListAsync(ct);

    /// <summary>Reads one role with its permissions, scope policy and holders.</summary>
    public Task<Result<AccessRoleDetailDto>> GetAsync(Guid id, CancellationToken ct) => store.GetAsync(id, ct);

    /// <summary>Creates a role and assigns the given permissions.</summary>
    public Task<Result<AccessRoleDetailDto>> CreateAsync(CreateAccessRoleRequest request, CancellationToken ct) =>
        store.CreateAsync(request with
        {
            Name = request.Name.Trim(),
            Description = AccessRequestText.Clean(request.Description),
            Permissions = AccessRequestText.CleanList(request.Permissions),
        }, ct);

    /// <summary>Changes the description or the active state of a role.</summary>
    public Task<Result> UpdateAsync(Guid id, UpdateAccessRoleRequest request, CancellationToken ct) =>
        store.UpdateAsync(id, request with { Description = AccessRequestText.Clean(request.Description) }, ct);

    /// <summary>Deletes a role that no user and no group holds.</summary>
    public Task<Result> DeleteAsync(Guid id, CancellationToken ct) => store.DeleteAsync(id, ct);

    /// <summary>Makes the role's permissions exactly this list.</summary>
    public Task<Result> SetPermissionsAsync(Guid id, SetRolePermissionsRequest request, CancellationToken ct) =>
        store.SetPermissionsAsync(id, AccessRequestText.CleanList(request.Permissions), ct);

    /// <summary>Replaces the scope keys the role requires and allows.</summary>
    public Task<Result> SetScopePolicyAsync(Guid id, SetRoleScopePolicyRequest request, CancellationToken ct) =>
        store.SetScopePolicyAsync(id, request with
        {
            Required = AccessRequestText.CleanList(request.Required),
            Allowed = AccessRequestText.CleanList(request.Allowed),
        }, ct);

    /// <summary>Gives the role to a user.</summary>
    public Task<Result> AssignToUserAsync(Guid id, Guid keycloakUserId, CancellationToken ct) =>
        store.AssignToUserAsync(id, keycloakUserId, ct);

    /// <summary>Takes the role from a user.</summary>
    public Task<Result> UnassignFromUserAsync(Guid id, Guid keycloakUserId, CancellationToken ct) =>
        store.UnassignFromUserAsync(id, keycloakUserId, ct);
}

/// <summary>Use cases for organizational groups: the tree, their roles and their members.</summary>
public sealed class GroupService(IGroupStore store)
{
    /// <summary>Lists every group with its role and member counts.</summary>
    public Task<Result<IReadOnlyCollection<AccessGroupDto>>> ListAsync(CancellationToken ct) => store.ListAsync(ct);

    /// <summary>Reads one group with its roles, members and children.</summary>
    public Task<Result<AccessGroupDetailDto>> GetAsync(Guid id, CancellationToken ct) => store.GetAsync(id, ct);

    /// <summary>Creates a group under an optional parent and assigns the given roles.</summary>
    public Task<Result<AccessGroupDetailDto>> CreateAsync(CreateAccessGroupRequest request, CancellationToken ct) =>
        store.CreateAsync(request with
        {
            Name = request.Name.Trim(),
            Description = AccessRequestText.Clean(request.Description),
            Roles = AccessRequestText.CleanList(request.Roles),
        }, ct);

    /// <summary>Changes the name, description or parent of a group.</summary>
    public Task<Result> UpdateAsync(Guid id, UpdateAccessGroupRequest request, CancellationToken ct) =>
        store.UpdateAsync(id, request with
        {
            Name = AccessRequestText.Clean(request.Name),
            Description = AccessRequestText.Clean(request.Description),
        }, ct);

    /// <summary>Deletes an empty group that has no children.</summary>
    public Task<Result> DeleteAsync(Guid id, CancellationToken ct) => store.DeleteAsync(id, ct);

    /// <summary>Makes the group's roles exactly this list.</summary>
    public Task<Result> SetRolesAsync(Guid id, SetGroupRolesRequest request, CancellationToken ct) =>
        store.SetRolesAsync(id, AccessRequestText.CleanList(request.Roles), ct);

    /// <summary>Adds a user to the group.</summary>
    public Task<Result> AddMemberAsync(Guid id, Guid keycloakUserId, CancellationToken ct) =>
        store.AddMemberAsync(id, keycloakUserId, ct);

    /// <summary>Removes a user from the group.</summary>
    public Task<Result> RemoveMemberAsync(Guid id, Guid keycloakUserId, CancellationToken ct) =>
        store.RemoveMemberAsync(id, keycloakUserId, ct);
}
