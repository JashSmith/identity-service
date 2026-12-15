using Identity.Application;
using Identity.Application.Devices;
using Identity.Domain.Entities.Devices;
using Identity.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;

namespace Identity.Infrastructure.Devices;

public sealed class DeviceStore(AuthorizationDbContext db, TimeProvider clock) : IDeviceStore
{
    public async Task<Result<Device>> CreateAsync(Device device, CancellationToken ct)
    {
        if (device.Id == Guid.Empty) device.Id = Guid.CreateVersion7();
        db.Devices.Add(device);
        await db.SaveChangesAsync(ct);
        return Result<Device>.Success(device);
    }

    public async Task<Result<Device?>> GetAsync(Guid id, CancellationToken ct)
    {
        var d = await db.Devices.AsNoTracking().FirstOrDefaultAsync(x => x.Id == id, ct);
        return Result<Device?>.Success(d);
    }

    public async Task<Result<IReadOnlyList<Device>>> ListAsync(CancellationToken ct)
    {
        var list = await db.Devices.AsNoTracking().OrderBy(x => x.Hostname).ToListAsync(ct);
        return Result<IReadOnlyList<Device>>.Success(list);
    }

    public async Task<Result> RevokeCredentialAsync(string thumbprint, CancellationToken ct)
    {
        var normalized = DeviceThumbprint.Normalize(thumbprint);
        var cred = await db.DeviceCredentials.FirstOrDefaultAsync(x => x.Thumbprint == normalized, ct);
        if (cred is null) return Error.NotFound("device.credential_not_found", "Credential not found.");
        if (cred.RevokedAt is null) cred.RevokedAt = clock.GetUtcNow();
        await db.SaveChangesAsync(ct);
        return Result.Success();
    }

    public async Task<Result<bool>> IsCredentialRevokedAsync(string thumbprint, CancellationToken ct)
    {
        var normalized = DeviceThumbprint.Normalize(thumbprint);
        var cred = await db.DeviceCredentials.AsNoTracking().FirstOrDefaultAsync(x => x.Thumbprint == normalized, ct);
        if (cred is null) return Result<bool>.Success(true);
        return Result<bool>.Success(cred.RevokedAt is not null || cred.ExpiresAt < clock.GetUtcNow());
    }

    public async Task<Result<Device?>> FindActiveCredentialAsync(string thumbprint, CancellationToken ct)
    {
        var normalized = DeviceThumbprint.Normalize(thumbprint);
        if (normalized.Length == 0) return Result<Device?>.Success(null);
        var now = clock.GetUtcNow();
        var cred = await db.DeviceCredentials.AsNoTracking().Include(x => x.Device)
            .FirstOrDefaultAsync(x => x.Thumbprint == normalized && x.Kind == "mtls" &&
                x.RevokedAt == null && x.ExpiresAt > now && x.Device != null && x.Device.State != "Revoked", ct);
        return Result<Device?>.Success(cred?.Device);
    }
}
