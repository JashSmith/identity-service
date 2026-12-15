using Identity.Application;

namespace Identity.Application.Endpoints;

/// <summary>Provisions users/groups into Active Directory (Windows AD or Samba) over LDAPS.</summary>
public interface IActiveDirectoryProvisioner
{
    Task<Result> TestConnectionAsync(string host, int port, string bindDn, string bindPassword, string baseDn, CancellationToken ct);
    Task<Result<int>> SyncUsersAsync(string host, int port, string bindDn, string bindPassword, string baseDn, CancellationToken ct);
}
