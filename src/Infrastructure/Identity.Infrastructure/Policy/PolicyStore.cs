using Identity.Application;
using Identity.Application.Policy;
using PolicyEntity = Identity.Domain.Entities.Policy.Policy;
using PolicyDecisionLogEntity = Identity.Domain.Entities.Policy.PolicyDecisionLog;
using Identity.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;

namespace Identity.Infrastructure.Policy;

public sealed class PolicyStore(AuthorizationDbContext db, TimeProvider clock) : IPolicyStore
{
    public async Task<Result<PolicyEntity>> CreateAsync(PolicyEntity policy, CancellationToken ct)
    {
        if (policy.Id == Guid.Empty) policy.Id = Guid.CreateVersion7();
        db.Policies.Add(policy);
        await db.SaveChangesAsync(ct);
        return Result<PolicyEntity>.Success(policy);
    }

    public async Task<Result<PolicyEntity?>> GetAsync(Guid id, CancellationToken ct)
    {
        var p = await db.Policies.AsNoTracking().FirstOrDefaultAsync(x => x.Id == id, ct);
        return Result<PolicyEntity?>.Success(p);
    }

    public async Task<Result<IReadOnlyList<PolicyEntity>>> ListAsync(CancellationToken ct)
    {
        var list = await db.Policies.AsNoTracking().OrderBy(x => x.Priority).ThenBy(x => x.Name).ToListAsync(ct);
        return Result<IReadOnlyList<PolicyEntity>>.Success(list);
    }

    public async Task<Result> UpdateAsync(PolicyEntity policy, CancellationToken ct)
    {
        var existing = await db.Policies.FirstOrDefaultAsync(x => x.Id == policy.Id, ct);
        if (existing is null) return Error.NotFound("policy.not_found", "Policy not found.");
        existing.Name = policy.Name;
        existing.Description = policy.Description;
        existing.Kind = policy.Kind;
        existing.Effect = policy.Effect;
        existing.Schedule = policy.Schedule;
        existing.Conditions = policy.Conditions;
        existing.Priority = policy.Priority;
        await db.SaveChangesAsync(ct);
        return Result.Success();
    }

    public async Task<Result> DeleteAsync(Guid id, CancellationToken ct)
    {
        var existing = await db.Policies.FirstOrDefaultAsync(x => x.Id == id, ct);
        if (existing is null) return Error.NotFound("policy.not_found", "Policy not found.");
        existing.IsDeleted = true;
        await db.SaveChangesAsync(ct);
        return Result.Success();
    }

    public async Task<Result<IReadOnlyList<PolicyEntity>>> GetApplicableAsync(string targetKind, string targetId, CancellationToken ct)
    {
        var policyIds = await db.PolicyAssignments.AsNoTracking()
            .Where(a => a.TargetKind == targetKind && a.TargetId == targetId && !a.IsDeleted)
            .Select(a => a.PolicyId)
            .ToListAsync(ct);
        var policies = await db.Policies.AsNoTracking()
            .Where(p => policyIds.Contains(p.Id) && !p.IsDeleted)
            .ToListAsync(ct);
        return Result<IReadOnlyList<PolicyEntity>>.Success(policies);
    }

    public async Task<Result> LogDecisionAsync(PolicyDecisionLogEntity entry, CancellationToken ct)
    {
        if (entry.Id == Guid.Empty) entry.Id = Guid.CreateVersion7();
        if (entry.OccurredAt == default) entry.OccurredAt = clock.GetUtcNow();
        db.PolicyDecisionLogs.Add(entry);
        await db.SaveChangesAsync(ct);
        return Result.Success();
    }
}
