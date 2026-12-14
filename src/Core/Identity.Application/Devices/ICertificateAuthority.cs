using Identity.Application;
using Identity.Contracts.Devices;

namespace Identity.Application.Devices;

/// <summary>
/// A certificate authority that issues and revokes device certificates. Add one by implementing this
/// interface and registering it with <c>services.AddCertificateAuthority&lt;T&gt;()</c>; the console then
/// offers it and builds its settings form from <see cref="Fields"/>.
/// </summary>
public interface ICertificateAuthority
{
    /// <summary>Stable lower-case id stored in settings, e.g. "development" or "step-ca".</summary>
    string Id { get; }

    string DisplayName { get; }
    string Description { get; }

    /// <summary>False only for authorities that never issue real certificates (development).</summary>
    bool IssuesCertificates { get; }

    IReadOnlyList<CaFieldDto> Fields { get; }

    Task<Result<IssuedCertificate>> IssueAsync(CertificateRequest request, IReadOnlyDictionary<string, string> settings, CancellationToken ct);

    Task<Result> RevokeAsync(string thumbprint, IReadOnlyDictionary<string, string> settings, CancellationToken ct);
}
