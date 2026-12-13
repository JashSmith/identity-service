using System.Reflection;
using Identity.Application;
using Identity.Application.Authorization;
using Identity.Contracts.Authorization;
using Identity.Infrastructure.Keycloak;

namespace Identity.Gateway.Bootstrap;

/// <summary>
/// Registers the gateway's own permission manifest in the authorization database, so the gateway's
/// permissions exist there and a super-admin holds them through the database.
/// </summary>
public sealed class DatabasePermissionRegistrar(IApplicationStore applications, IPermissionStore permissions)
{
    public const string ServiceId = "identity-gateway";

    public async Task<Result> RegisterAsync(Assembly assembly, CancellationToken ct)
    {
        var names = GatewayPermissionRegistrar.Discover(assembly).Select(p => p.Name).Distinct(StringComparer.Ordinal)
            .Order(StringComparer.Ordinal).ToArray();
        if (names.Length == 0) return Result.Success();

        var registered = await applications.ListAsync(ct);
        if (!registered.IsSuccess) return registered.Error!;
        if (registered.Value.All(a => a.Slug != ServiceId))
        {
            var created = await applications.CreateAsync(
                new CreateAccessApplicationRequest(ServiceId, "Identity Gateway",
                    "The gateway's own management application", "Service", ServiceId), ct);
            // A concurrent start may have created it first; that is not a failure.
            if (!created.IsSuccess && created.Error!.Code != "application.slug_exists") return created.Error!;
        }

        var synced = await permissions.RegisterAsync(new RegisterPermissionsRequest(ServiceId, names), ct);
        return synced.IsSuccess ? Result.Success() : synced.Error!;
    }
}
