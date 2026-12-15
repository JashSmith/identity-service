using Identity.Application;

namespace Identity.Application.Endpoints;

/// <summary>Decides whether a device/user may access the network (mTLS + OIDC gate).</summary>
public interface INetworkAccessPolicy
{
    Task<bool> IsAllowedAsync(string subject, Guid? deviceId, CancellationToken ct);
}

public sealed class DefaultNetworkAccessPolicy : INetworkAccessPolicy
{
    public Task<bool> IsAllowedAsync(string subject, Guid? deviceId, CancellationToken ct) => Task.FromResult(true);
}
