using Identity.Application;
using Identity.Domain.Entities.Devices;

namespace Identity.Application.Devices;

/// <summary>Persistence for devices and their credentials.</summary>
public interface IDeviceStore
{
    Task<Result<Device>> CreateAsync(Device device, CancellationToken ct);
    Task<Result<Device?>> GetAsync(Guid id, CancellationToken ct);
    Task<Result<IReadOnlyList<Device>>> ListAsync(CancellationToken ct);
    Task<Result> RevokeCredentialAsync(string thumbprint, CancellationToken ct);
    Task<Result<bool>> IsCredentialRevokedAsync(string thumbprint, CancellationToken ct);
}
