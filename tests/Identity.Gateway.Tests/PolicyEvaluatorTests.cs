using Identity.Application.Policy;
using Identity.Contracts;
using Identity.Domain.Entities.Policy;
using PolicyEntity = Identity.Domain.Entities.Policy.Policy;

namespace Identity.Gateway.Tests;

public sealed class PolicyEvaluatorTests
{
    private static PolicyEvaluator Ev() => new();

    [Fact]
    public void No_applicable_policy_denies()
    {
        var ctx = new PolicyEvaluationContext("u1", "printer-1", "Printer", null, null, null,
            DateTimeOffset.UtcNow, TimeZoneInfo.Utc);
        var decision = Ev().Evaluate(ctx, Array.Empty<PolicyEntity>());
        Assert.Equal("Deny", decision.Decision);
    }

    [Fact]
    public void Allow_policy_grants()
    {
        var ctx = new PolicyEvaluationContext("u1", "printer-1", "Printer", null, null, null,
            DateTimeOffset.UtcNow, TimeZoneInfo.Utc);
        var policy = new PolicyEntity { Effect = "Allow", Priority = 1 };
        var decision = Ev().Evaluate(ctx, new[] { policy });
        Assert.Equal("Allow", decision.Decision);
    }

    [Fact]
    public void Deny_wins_tie()
    {
        var ctx = new PolicyEvaluationContext("u1", "printer-1", "Printer", null, null, null,
            DateTimeOffset.UtcNow, TimeZoneInfo.Utc);
        var allow = new PolicyEntity { Effect = "Allow", Priority = 1 };
        var deny = new PolicyEntity { Effect = "Deny", Priority = 1 };
        var decision = Ev().Evaluate(ctx, new[] { allow, deny });
        Assert.Equal("Deny", decision.Decision);
    }

    [Fact]
    public void Higher_priority_wins()
    {
        var ctx = new PolicyEvaluationContext("u1", "printer-1", "Printer", null, null, null,
            DateTimeOffset.UtcNow, TimeZoneInfo.Utc);
        var allow = new PolicyEntity { Effect = "Allow", Priority = 5 };
        var deny = new PolicyEntity { Effect = "Deny", Priority = 1 };
        var decision = Ev().Evaluate(ctx, new[] { allow, deny });
        Assert.Equal("Allow", decision.Decision);
    }

    [Fact]
    public void Schedule_outside_window_skips_policy()
    {
        var tz = TimeZoneInfo.Utc;
        var now = new DateTimeOffset(2026, 12, 14, 2, 0, 0, TimeSpan.Zero); // 02:00
        var ctx = new PolicyEvaluationContext("u1", "printer-1", "Printer", null, null, null, now, tz);
        var policy = new PolicyEntity { Effect = "Allow", Priority = 1, Schedule = "sat=08:00-16:00" };
        // Monday 02:00 → not in schedule → policy skipped → deny
        var monday = new DateTimeOffset(2026, 12, 14, 2, 0, 0, TimeSpan.Zero);
        // 2026-12-14 is a Monday
        var ctx2 = new PolicyEvaluationContext("u1", "printer-1", "Printer", null, null, null, monday, tz);
        var decision = Ev().Evaluate(ctx2, new[] { policy });
        Assert.Equal("Deny", decision.Decision);
    }

    [Fact]
    public void Condition_mismatch_skips_policy()
    {
        var ctx = new PolicyEvaluationContext("u1", "printer-1", "Printer", null, null, "Windows", DateTimeOffset.UtcNow, TimeZoneInfo.Utc);
        var policy = new PolicyEntity { Effect = "Allow", Priority = 1, Conditions = "deviceOs=Linux" };
        var decision = Ev().Evaluate(ctx, new[] { policy });
        Assert.Equal("Deny", decision.Decision);
    }
}
