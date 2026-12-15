using Identity.Application;
using PolicyEntity = Identity.Domain.Entities.Policy.Policy;
using PolicyDecisionLogEntity = Identity.Domain.Entities.Policy.PolicyDecisionLog;

namespace Identity.Application.Policy;

public interface IPolicyStore
{
    Task<Result<PolicyEntity>> CreateAsync(PolicyEntity policy, CancellationToken ct);
    Task<Result<PolicyEntity?>> GetAsync(Guid id, CancellationToken ct);
    Task<Result<IReadOnlyList<PolicyEntity>>> ListAsync(CancellationToken ct);
    Task<Result> UpdateAsync(PolicyEntity policy, CancellationToken ct);
    Task<Result> DeleteAsync(Guid id, CancellationToken ct);
    Task<Result<IReadOnlyList<PolicyEntity>>> GetApplicableAsync(string targetKind, string targetId, CancellationToken ct);
    Task<Result> LogDecisionAsync(PolicyDecisionLogEntity entry, CancellationToken ct);
}
