using Identity.Contracts.Authorization;

namespace Identity.Application.Authorization;

/// <summary>Use cases for applications: registering them and turning them on or off.</summary>
public sealed class ApplicationService(IApplicationStore store)
{
    /// <summary>Lists every registered application.</summary>
    public Task<Result<IReadOnlyCollection<AccessApplicationDto>>> ListAsync(CancellationToken ct) => store.ListAsync(ct);

    /// <summary>Reads one application.</summary>
    public Task<Result<AccessApplicationDto>> GetAsync(Guid id, CancellationToken ct) => store.GetAsync(id, ct);

    /// <summary>Registers an application, a service or an MCP server.</summary>
    public Task<Result<AccessApplicationDto>> CreateAsync(CreateAccessApplicationRequest request, CancellationToken ct) =>
        store.CreateAsync(request with
        {
            Slug = request.Slug.Trim().ToLowerInvariant(),
            Name = request.Name.Trim(),
            Description = AccessRequestText.Clean(request.Description),
            KeycloakClientId = request.KeycloakClientId.Trim(),
        }, ct);

    /// <summary>Activates or deactivates an application.</summary>
    public Task<Result> SetActiveAsync(Guid id, bool isActive, CancellationToken ct) => store.SetActiveAsync(id, isActive, ct);
}

/// <summary>Use cases for permissions: reading the catalog and registering an application's manifest.</summary>
public sealed class PermissionService(IPermissionStore store)
{
    /// <summary>Lists the permissions of one application, or of every application.</summary>
    public Task<Result<IReadOnlyCollection<AccessPermissionDto>>> ListAsync(string? applicationSlug,
        CancellationToken ct) =>
        store.ListAsync(AccessRequestText.Clean(applicationSlug), ct);

    /// <summary>Registers the permissions an application declares in its code.</summary>
    public Task<Result<PermissionSyncResult>> RegisterAsync(RegisterPermissionsRequest request, CancellationToken ct) =>
        store.RegisterAsync(request with
        {
            ApplicationSlug = request.ApplicationSlug.Trim().ToLowerInvariant(),
            Permissions = AccessRequestText.CleanList(request.Permissions),
        }, ct);
}

/// <summary>Use cases for claims: the definitions and the values of users and roles.</summary>
public sealed class ClaimService(IClaimStore store)
{
    /// <summary>Lists every claim definition.</summary>
    public Task<Result<IReadOnlyCollection<AccessClaimDto>>> ListAsync(CancellationToken ct) => store.ListAsync(ct);

    /// <summary>Defines a new claim.</summary>
    public Task<Result<AccessClaimDto>> CreateAsync(CreateAccessClaimRequest request, CancellationToken ct) =>
        store.CreateAsync(request with
        {
            Key = request.Key.Trim().ToLowerInvariant(),
            Description = AccessRequestText.Clean(request.Description),
        }, ct);

    /// <summary>Deletes a claim definition and every value of it.</summary>
    public Task<Result> DeleteAsync(Guid id, CancellationToken ct) => store.DeleteAsync(id, ct);

    /// <summary>The user's own claim values.</summary>
    public Task<Result<IReadOnlyDictionary<string, IReadOnlyCollection<string>>>> GetUserValuesAsync(Guid keycloakUserId,
        CancellationToken ct) => store.GetUserValuesAsync(keycloakUserId, ct);

    /// <summary>Makes the values of one claim of a user exact.</summary>
    public Task<Result> SetUserValuesAsync(Guid keycloakUserId, SetClaimValuesRequest request, CancellationToken ct) =>
        store.SetUserValuesAsync(keycloakUserId, request with
        {
            Key = request.Key.Trim().ToLowerInvariant(),
            Values = AccessRequestText.CleanList(request.Values),
        }, ct);

    /// <summary>Makes the values of one claim of a role exact; every holder inherits them.</summary>
    public Task<Result> SetRoleValuesAsync(Guid roleId, SetClaimValuesRequest request, CancellationToken ct) =>
        store.SetRoleValuesAsync(roleId, request with
        {
            Key = request.Key.Trim().ToLowerInvariant(),
            Values = AccessRequestText.CleanList(request.Values),
        }, ct);
}

/// <summary>Use cases for data scopes: definitions, resource links and a user's values.</summary>
public sealed class ScopeService(IScopeStore store)
{
    /// <summary>Lists every scope with the resources that accept it.</summary>
    public Task<Result<IReadOnlyCollection<AccessScopeDto>>> ListAsync(CancellationToken ct) => store.ListAsync(ct);

    /// <summary>Defines a new scope and the resources that accept it.</summary>
    public Task<Result<AccessScopeDto>> CreateAsync(CreateAccessScopeRequest request, CancellationToken ct) =>
        store.CreateAsync(request with
        {
            Key = request.Key.Trim().ToLowerInvariant(),
            DisplayName = request.DisplayName.Trim(),
            Description = AccessRequestText.Clean(request.Description),
            Resources = AccessRequestText.CleanList(request.Resources),
        }, ct);

    /// <summary>Changes the display name, description or active state of a scope.</summary>
    public Task<Result> UpdateAsync(Guid id, UpdateAccessScopeRequest request, CancellationToken ct) =>
        store.UpdateAsync(id, request with
        {
            DisplayName = AccessRequestText.Clean(request.DisplayName),
            Description = AccessRequestText.Clean(request.Description),
        }, ct);

    /// <summary>Deletes a scope and every value of it.</summary>
    public Task<Result> DeleteAsync(Guid id, CancellationToken ct) => store.DeleteAsync(id, ct);

    /// <summary>The scope keys a resource accepts.</summary>
    public Task<Result<IReadOnlyCollection<string>>> GetResourceScopesAsync(string resourceKey, CancellationToken ct) =>
        store.GetResourceScopesAsync(resourceKey.Trim(), ct);

    /// <summary>The user's own scope values.</summary>
    public Task<Result<IReadOnlyDictionary<string, IReadOnlyCollection<string>>>> GetUserValuesAsync(Guid keycloakUserId,
        CancellationToken ct) => store.GetUserValuesAsync(keycloakUserId, ct);

    /// <summary>Makes the values of one scope of a user exact.</summary>
    public Task<Result> SetUserValuesAsync(Guid keycloakUserId, SetScopeValuesRequest request, CancellationToken ct) =>
        store.SetUserValuesAsync(keycloakUserId, request with
        {
            Key = request.Key.Trim().ToLowerInvariant(),
            Values = AccessRequestText.CleanList(request.Values),
        }, ct);
}

/// <summary>Use case for the access context: everything a user may do, in one answer.</summary>
public sealed class AccessService(IAccessResolver resolver)
{
    /// <summary>Resolves the permissions, roles, groups, claims and scopes of a user.</summary>
    public Task<Result<AccessContextDto>> GetContextAsync(Guid keycloakUserId, CancellationToken ct) =>
        resolver.ResolveAsync(keycloakUserId, ct);
}
