using System.DirectoryServices.Protocols;
using System.Net;
using Identity.Application;
using Identity.Application.Endpoints;
using Microsoft.Extensions.Logging;

namespace Identity.Infrastructure.Endpoints;

public sealed class LdapDirectoryProvisioner(
    ILogger<LdapDirectoryProvisioner> logger,
    AdCertificateValidator certificateValidator) : IActiveDirectoryProvisioner
{
    public Task<Result> TestConnectionAsync(string host, int port, bool useLdaps, string bindDn, string bindPassword,
        string baseDn, CancellationToken ct)
    {
        try
        {
            using var conn = Create(host, port, useLdaps, bindDn, bindPassword, certificateValidator);
            conn.Bind();
            return Task.FromResult(Result.Success());
        }
        catch (Exception ex)
        {
            logger.LogWarning(ex, "AD connection test failed");
            return Task.FromResult<Result>(Error.Upstream("ad.connection_failed", ex.Message));
        }
    }

    public Task<Result<int>> SyncUsersAsync(string host, int port, bool useLdaps, string bindDn, string bindPassword,
        string baseDn, CancellationToken ct)
    {
        try
        {
            using var conn = Create(host, port, useLdaps, bindDn, bindPassword, certificateValidator);
            conn.Bind();
            var req = new SearchRequest(baseDn, "(objectClass=user)", SearchScope.Subtree, "sAMAccountName");
            var resp = (SearchResponse)conn.SendRequest(req);
            return Task.FromResult(Result<int>.Success(resp.Entries.Count));
        }
        catch (Exception ex)
        {
            logger.LogWarning(ex, "AD user sync failed");
            return Task.FromResult<Result<int>>(Error.Upstream("ad.sync_failed", ex.Message));
        }
    }

    private static LdapConnection Create(string host, int port, bool useLdaps, string bindDn, string bindPassword,
        AdCertificateValidator certificateValidator)
    {
        var id = new LdapDirectoryIdentifier(host, port);
        var cred = new NetworkCredential(bindDn, bindPassword);
        var conn = new LdapConnection(id, cred, AuthType.Basic)
        {
            SessionOptions =
            {
                SecureSocketLayer = useLdaps,
                VerifyServerCertificate = (_, certificate) => certificateValidator.Validate(host, certificate),
            },
        };
        conn.SessionOptions.ProtocolVersion = 3;
        return conn;
    }
}
