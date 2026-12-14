using Identity.Application;
using Identity.Domain.Entities.Devices;

namespace Identity.Application.Endpoints;

/// <summary>Abstraction over an endpoint management backend (FleetDM, Ansible, ...).</summary>
public interface IEndpointOrchestrator
{
    Task<Result> EnrollAsync(Device device, CancellationToken ct);
    Task<Result> RunCommandAsync(Guid deviceId, string command, CancellationToken ct);
    Task<Result<string>> GetStateAsync(Guid deviceId, CancellationToken ct);
}

/// <summary>Default no-op orchestrator used when no backend is configured.</summary>
public sealed class NoOpEndpointOrchestrator : IEndpointOrchestrator
{
    public Task<Result> EnrollAsync(Device device, CancellationToken ct) => Task.FromResult(Result.Success());
    public Task<Result> RunCommandAsync(Guid deviceId, string command, CancellationToken ct) => Task.FromResult(Result.Success());
    public Task<Result<string>> GetStateAsync(Guid deviceId, CancellationToken ct) => Task.FromResult(Result<string>.Success("unknown"));
}
