using Identity.Application;
using Identity.Application.Endpoints;
using Microsoft.Extensions.Configuration;

namespace Identity.Infrastructure.Endpoints;

/// <summary>
/// Reads an AD bind password from the gateway configuration section
/// <c>Identity:ActiveDirectory:BindPasswords</c>, using the connection's <c>BindPasswordRef</c> as the key.
/// Secrets come from Aspire parameters or environment variables, never from the database or code.
/// </summary>
public sealed class ConfigurationAdCredentialResolver(IConfiguration configuration) : IAdCredentialResolver
{
    public const string SectionPath = "Identity:ActiveDirectory:BindPasswords";

    public Result<string> Resolve(string? bindPasswordRef)
    {
        if (string.IsNullOrWhiteSpace(bindPasswordRef))
            return Error.Validation("ad.bind_password_ref_missing",
                "The AD connection has no bind password reference (BindPasswordRef).");

        var value = configuration[$"{SectionPath}:{bindPasswordRef.Trim()}"];
        if (string.IsNullOrEmpty(value))
            return Error.Validation("ad.bind_password_missing",
                $"No bind password is configured for reference '{bindPasswordRef.Trim()}'.");

        return Result<string>.Success(value);
    }
}
