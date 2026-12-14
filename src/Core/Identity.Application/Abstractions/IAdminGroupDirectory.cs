namespace Identity.Application;

/// <summary>
/// Reads the members of a reserved Keycloak group. Group membership is user identity, so it stays in
/// Keycloak until the authorization database holds it; the gateway mirrors it into roles.
/// </summary>
public interface IAdminGroupDirectory
{
    /// <summary>The Keycloak user ids (<c>sub</c>) of the members of the named group; empty when the group does not exist.</summary>
    /// <param name="groupName">The Keycloak group name.</param>
    /// <param name="ct">Cancellation token.</param>
    Task<Result<IReadOnlyCollection<string>>> GetMemberIdsAsync(string groupName, CancellationToken ct);
}
