using Identity.Application.Devices;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace Identity.Infrastructure.Devices;

public static class CertificateAuthorityExtensions
{
    public static IServiceCollection AddBuiltInCertificateAuthorities(this IServiceCollection services)
    {
        services.TryAddSingleton(TimeProvider.System);
        services.AddSingleton<DevelopmentCertificateAuthority>();
        services.AddSingleton<ICertificateAuthority>(sp => sp.GetRequiredService<DevelopmentCertificateAuthority>());
        return services;
    }

    public static IServiceCollection AddCertificateAuthority<TAuthority>(this IServiceCollection services)
        where TAuthority : class, ICertificateAuthority
    {
        services.AddSingleton<TAuthority>();
        services.AddSingleton<ICertificateAuthority>(sp => sp.GetRequiredService<TAuthority>());
        return services;
    }
}
