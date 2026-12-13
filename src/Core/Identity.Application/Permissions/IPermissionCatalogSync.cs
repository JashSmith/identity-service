namespace Identity.Application.Permissions;

/// <summary>
/// Bridges the application catalog to the authorization database. Applications and their permission names
/// still live in Keycloak client roles; this copies the requested names into the database (creating the
/// application row when needed) so roles, claims and the access context can work on database rows only.
/// </summary>
public interface IPermissionCatalogSync
{
    /// <summary>Makes sure the named permissions of <paramref name="applicationId"/> exist in the database.</summary>
    Task<Result> EnsureAsync(string applicationId, IReadOnlyCollection<string> names, CancellationToken ct);
}
