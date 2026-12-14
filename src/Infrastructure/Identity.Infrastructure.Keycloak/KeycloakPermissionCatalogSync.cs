using Identity.Application;
using Identity.Application.Authorization;
using Identity.Application.Permissions;
using Identity.Contracts.Authorization;

namespace Identity.Infrastructure.Keycloak;

/// <summary>
/// Reads the permission names of an application from its Keycloak client roles and copies them into the
/// authorization database. Existing database permissions are kept (never deprecated here), so the call is safe
/// to repeat and cannot remove a permission that a role still uses.
/// </summary>
public sealed class KeycloakPermissionCatalogSync(
    IPermissionCatalog catalog,
    IApplicationStore applications,
    IPermissionStore permissions) : IPermissionCatalogSync
{
    /// <inheritdoc />
    public async Task<Result> EnsureAsync(string applicationId, IReadOnlyCollection<string> names, CancellationToken ct)
    {
        var declared = await catalog.ListAsync(applicationId, includeDeprecated: true, ct);
        if (!declared.IsSuccess) return declared.Error!;

        var registered = await applications.ListAsync(ct);
        if (!registered.IsSuccess) return registered.Error!;
        if (registered.Value.All(a => a.Slug != applicationId))
        {
            var created = await applications.CreateAsync(
                new CreateAccessApplicationRequest(applicationId, applicationId, null, "Service", applicationId), ct);
            // A concurrent start may have created it first; that is not a failure.
            if (!created.IsSuccess && created.Error!.Code != "application.slug_exists") return created.Error!;
        }

        var stored = await permissions.ListAsync(applicationId, ct);
        if (!stored.IsSuccess) return stored.Error!;

        // The union keeps every stored permission; only the asked names are added.
        var wanted = stored.Value.Select(p => p.Name)
            .Concat(names)
            .Concat(declared.Value.Select(p => p.Name))
            .Distinct(StringComparer.Ordinal)
            .ToArray();
        if (wanted.Length == 0) return Result.Success();

        var synced = await permissions.RegisterAsync(new RegisterPermissionsRequest(applicationId, wanted), ct);
        return synced.IsSuccess ? Result.Success() : synced.Error!;
    }
}
