using Identity.Application;
using Identity.Application.Authorization;
using Identity.Application.Devices;
using Identity.Application.Jobs;
using Identity.Application.Endpoints;
using Identity.Application.Policy;
using Identity.Infrastructure.Endpoints;
using Identity.Infrastructure.Devices;
using Identity.Infrastructure.Jobs;
using Identity.Infrastructure.Policy;
using Identity.Infrastructure.Persistence.Stores;
using Microsoft.Extensions.DependencyInjection;

namespace Identity.Infrastructure.Persistence;

/// <summary>Registers the stores that read and write the authorization database.</summary>
public static class AuthorizationPersistenceExtensions
{
    /// <summary>
    /// Registers every store and the access resolver. The host must register
    /// <see cref="AuthorizationDbContext"/>, <see cref="IAccessActor"/> and <see cref="TimeProvider"/>.
    /// </summary>
    public static IServiceCollection AddAuthorizationPersistence(this IServiceCollection services)
    {
        services.AddScoped<IApplicationStore, ApplicationStore>();
        services.AddScoped<IBusinessRoleStore, AuthorizationBusinessRoleStore>();
        services.AddScoped<IPermissionStore, PermissionStore>();
        services.AddScoped<IRoleStore, RoleStore>();
        services.AddScoped<IGroupStore, GroupStore>();
        services.AddScoped<IClaimStore, ClaimStore>();
        services.AddScoped<IScopeStore, ScopeStore>();
        // Access contexts are cached with the authorization version in the key, so a change retires them all.
        services.AddMemoryCache();
        services.AddScoped<AccessVersionStore>();
        services.AddScoped<SuperAdminRoleSync>();
        services.AddScoped<AuthorizationSchemaInitializer>();
        services.AddScoped<AccessResolver>();
        services.AddScoped<IAccessResolver>(sp => new CachedAccessResolver(
            sp.GetRequiredService<AccessResolver>(),
            sp.GetRequiredService<AccessVersionStore>(),
            sp.GetRequiredService<Microsoft.Extensions.Caching.Memory.IMemoryCache>(),
            sp.GetService<Microsoft.Extensions.Caching.Distributed.IDistributedCache>(),
            sp.GetService<Microsoft.Extensions.Logging.ILogger<CachedAccessResolver>>()));
        // The scope registry and the user's scope values are owned by this database too.
        services.AddScoped<Identity.Application.Scope.IScopeDefinitionLookup, ScopeRegistryStore>();
        services.AddScoped<Identity.Application.Scope.IResourceScopeResolver, ScopeRegistryStore>();
        services.AddScoped<Identity.Application.Scope.IScopeRegistryAdmin, ScopeRegistryStore>();
        services.AddScoped<Identity.Application.Scope.IScopeCacheInvalidator, ScopeRegistryStore>();
        services.AddScoped<IScopedAccessStore, UserScopeStore>();
        // Job queue: PostgreSQL outbox polled by OutboxJobWorker. Swappable for RabbitMQ later.
        services.AddScoped<IJobDispatcher, OutboxJobDispatcher>();
        services.AddScoped<IDeviceStore, DeviceStore>();
        services.AddScoped<IPolicyStore, PolicyStore>();
        services.AddTransient<IPolicyEvaluator, PolicyEvaluator>();
        services.AddSingleton<IEndpointOrchestrator, NoOpEndpointOrchestrator>();
        services.AddSingleton<INetworkAccessPolicy, DefaultNetworkAccessPolicy>();
        services.AddSingleton<AdCertificateValidator>();
        services.AddSingleton<IActiveDirectoryProvisioner, LdapDirectoryProvisioner>();
        services.AddSingleton<IAdCredentialResolver, ConfigurationAdCredentialResolver>();
        // A business role is a database row now, so membership is a row in idn_user_role, not a Keycloak group.
        services.AddScoped<IUserRoleMapping, DatabaseUserRoleMapping>();
        services.AddScoped<Identity.Application.Scope.IUserScopeReader, UserScopeStore>();
        return services;
    }
}
