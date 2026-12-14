using Identity.Application;
using Identity.Contracts;
using PolicyEntity = Identity.Domain.Entities.Policy.Policy;

namespace Identity.Application.Policy;

/// <summary>Result of evaluating policies for a subject and resource.</summary>
public sealed record PolicyDecision(
    string Decision,
    IReadOnlyList<Guid> PolicyIds,
    string? Reason);

/// <summary>Inputs to a policy evaluation. Pure data; no I/O.</summary>
public sealed record PolicyEvaluationContext(
    string Subject,
    string Resource,
    string ResourceType,
    Guid? OuId,
    Guid? DeviceId,
    string? DeviceOs,
    DateTimeOffset Now,
    TimeZoneInfo TimeZone);

/// <summary>
/// Pure policy decision engine. Given applicable policies and a context, returns Allow/Deny.
/// No I/O: callers load policies first.
/// </summary>
public interface IPolicyEvaluator
{
    PolicyDecision Evaluate(PolicyEvaluationContext context, IEnumerable<PolicyEntity> policies);
}

/// <summary>Default implementation: higher priority wins; ties go to Deny; default is Deny.</summary>
public sealed class PolicyEvaluator : IPolicyEvaluator
{
    public PolicyDecision Evaluate(PolicyEvaluationContext context, IEnumerable<PolicyEntity> policies)
    {
        var applicable = new List<PolicyEntity>();
        foreach (var p in policies)
        {
            if (!ConditionsMatch(p.Conditions, context)) continue;
            if (p.Schedule is not null && !ScheduleAllows(p.Schedule, context)) continue;
            applicable.Add(p);
        }

        if (applicable.Count == 0)
            return new PolicyDecision("Deny", Array.Empty<Guid>(), "no applicable policy");

        // Higher priority first; on tie, Deny first.
        var ordered = applicable
            .OrderByDescending(p => p.Priority)
            .ThenBy(p => p.Effect == "Allow" ? 1 : 0)
            .ToList();

        var winner = ordered[0];
        var ids = ordered.Where(p => p.Priority == winner.Priority).Select(p => p.Id).ToList();
        return new PolicyDecision(winner.Effect, ids, null);
    }

    private static bool ScheduleAllows(string scheduleText, PolicyEvaluationContext ctx)
    {
        if (!WeeklySchedule.TryParse(scheduleText, out var schedule, out _)) return false;
        return schedule.Allows(ctx.Now, ctx.TimeZone);
    }

    private static bool ConditionsMatch(string? conditions, PolicyEvaluationContext ctx)
    {
        if (string.IsNullOrWhiteSpace(conditions)) return true;
        // Minimal condition matcher: "key=value,key2=value2".
        foreach (var part in conditions.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            var kv = part.Split('=', 2);
            if (kv.Length != 2) return false;
            var key = kv[0].Trim().ToLowerInvariant();
            var val = kv[1].Trim();
            var actual = key switch
            {
                "resourceType" or "resourcetype" => ctx.ResourceType,
                "deviceOs" or "deviceos" => ctx.DeviceOs ?? string.Empty,
                "ouId" or "ouid" => ctx.OuId?.ToString() ?? string.Empty,
                _ => string.Empty,
            };
            if (!string.Equals(actual, val, StringComparison.OrdinalIgnoreCase)) return false;
        }
        return true;
    }
}
