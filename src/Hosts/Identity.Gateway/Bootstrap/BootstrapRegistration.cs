using Identity.Application;
using Identity.Infrastructure.Keycloak;

namespace Identity.Gateway.Bootstrap;

public static class BootstrapRegistration
{
    /// <summary>
    /// Registers the Keycloak bootstrap: the steps in execution order, the background runner, and its
    /// readiness health check ("keycloak-bootstrap").
    /// </summary>
    public static IServiceCollection AddKeycloakBootstrap(this IServiceCollection services)
    {
        // The scope registry is owned by the authorization database and needs no bootstrap step.

        // 0. The authorization database schema (deploy/db/postgres/*.sql, embedded and idempotent).
        services.AddSingleton(new BootstrapStep("authorization-schema", async (sp, ct) =>
        {
            await using var scope = sp.CreateAsyncScope();
            var db = scope.ServiceProvider.GetService<Identity.Infrastructure.Persistence.AuthorizationDbContext>();
            if (db is null) return Result.Success();
            return await scope.ServiceProvider
                .GetRequiredService<Identity.Infrastructure.Persistence.AuthorizationSchemaInitializer>()
                .EnsureAsync(ct);
        }));

        // 1. The shared client scope that carries the gateway audience and drops the obsolete permission
        //    mappers: permissions reach services through the access context, not through tokens.
        services.AddSingleton(new BootstrapStep("access-scope", (sp, ct) =>
            sp.GetRequiredService<Identity.Application.Permissions.IApplicationCatalog>().EnsureAccessScopeAsync(ct)));

        // 4. The gateway's own management permissions (identity-gateway:*), granted to super-admins.
        services.AddSingleton(new BootstrapStep("gateway-permissions", (sp, ct) =>
            sp.GetRequiredService<GatewayPermissionRegistrar>().RegisterAsync(typeof(Program).Assembly, ct)));

        // 4b. The same permissions in the authorization database, which now answers the access context.
        services.AddSingleton(new BootstrapStep("gateway-permissions-db", (sp, ct) =>
            sp.GetRequiredService<DatabasePermissionRegistrar>().RegisterAsync(typeof(Program).Assembly, ct)));

        // 4c. The Keycloak super-admins group as the database super-admin role. Until this bridge, those
        // administrators hold permissions only through token claims, so the claim mappers cannot go yet.
        services.AddSingleton(new BootstrapStep("super-admins-db", async (sp, ct) =>
        {
            await using var scope = sp.CreateAsyncScope();
            return await scope.ServiceProvider.GetRequiredService<Identity.Infrastructure.Persistence.SuperAdminRoleSync>()
                .EnsureAsync(ct);
        }));

        // 5. The admin console's OIDC client (when a console is configured).
        services.AddSingleton(new BootstrapStep("admin-console-client", (sp, ct) =>
            sp.GetRequiredService<KeycloakAdminConsoleClient>().EnsureAsync(ct)));

        // 6a. Push authentication and admin events to the gateway (when the keycloak/extensions jar is installed).
        services.AddSingleton(new BootstrapStep("events-listener", (sp, ct) =>
            sp.GetRequiredService<Identity.Infrastructure.Keycloak.KeycloakEventsListenerSetup>().EnsureAsync(ct)));

        // 6b. The public device-flow client for embedded devices (OAuth 2.0 Device Authorization Grant).
        services.AddSingleton(new BootstrapStep("device-client", (sp, ct) =>
            sp.GetRequiredService<Identity.Infrastructure.Keycloak.KeycloakDeviceClientSetup>().EnsureAsync(ct)));

        // 6. Weekly schedules on Keycloak's own login pages (when the keycloak/extensions jar is installed).
        services.AddSingleton(new BootstrapStep("schedule-authenticator", (sp, ct) =>
            sp.GetRequiredService<KeycloakScheduleAuthenticatorSetup>().EnsureAsync(ct)));

        // 6b. SMS sign-in steps in the login and token-endpoint flows, switched by the tenant's stored mode.
        services.AddSingleton(new BootstrapStep("sms-login-flows", async (sp, ct) =>
        {
            var settings = await sp.GetRequiredService<Identity.Application.Sms.ISmsLoginSettingsStore>().GetAsync(ct);
            if (!settings.IsSuccess) return settings.Error!;
            return await sp.GetRequiredService<Identity.Application.Sms.ISmsLoginFlows>().ApplyAsync(settings.Value.Mode, ct);
        }));

        services.AddSingleton<KeycloakBootstrapper>();
        services.AddHostedService(sp => sp.GetRequiredService<KeycloakBootstrapper>());
        services.AddHealthChecks().AddCheck<KeycloakBootstrapper>("keycloak-bootstrap", tags: ["ready"]);
        return services;
    }
}
