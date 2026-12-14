using Microsoft.Extensions.DependencyInjection;

namespace Identity.Application.Authorization;

/// <summary>Registers the authorization use cases of the application layer.</summary>
public static class AuthorizationUseCases
{
    /// <summary>Registers one service per aggregate; every call is scoped like its stores.</summary>
    public static IServiceCollection AddAuthorizationUseCases(this IServiceCollection services) => services
        .AddScoped<ApplicationService>()
        .AddScoped<PermissionService>()
        .AddScoped<RoleService>()
        .AddScoped<GroupService>()
        .AddScoped<ClaimService>()
        .AddScoped<ScopeService>()
        .AddScoped<AccessService>();
}
