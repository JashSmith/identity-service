namespace Identity.Domain.Entities.Policy;

using Identity.Domain.Entities.Access;
using Identity.Domain.Entities.Devices;

/// <summary>A reusable policy (hardware, access or network).</summary>
public sealed class Policy : AuditableEntity
{
    public string Kind { get; set; } = "Hardware";
    /// <summary><c>Allow</c> or <c>Deny</c>.</summary>
    public string Effect { get; set; } = "Deny";
    /// <summary>Serialized <c>WeeklySchedule</c>, or null for always.</summary>
    public string? Schedule { get; set; }
    /// <summary>Extra conditions as JSON (e.g. device OS, resource kind).</summary>
    public string? Conditions { get; set; }
    public int Priority { get; set; }
    public string? Name { get; set; }
    public string? Description { get; set; }
}

/// <summary>Links a policy to a target (user, role, group, OU or device).</summary>
public sealed class PolicyAssignment : AuditableEntity
{
    public Guid PolicyId { get; set; }
    public Policy? Policy { get; set; }
    /// <summary>Target kind: User, Role, Group, Ou, Device.</summary>
    public string TargetKind { get; set; } = "User";
    /// <summary>Target id (Keycloak sub for users, or row id for others).</summary>
    public string TargetId { get; set; } = string.Empty;
}

/// <summary>An append-only record of a policy decision.</summary>
public sealed class PolicyDecisionLog
{
    public Guid Id { get; set; } = Guid.CreateVersion7();
    public string Subject { get; set; } = string.Empty;
    public string Resource { get; set; } = string.Empty;
    public string Decision { get; set; } = string.Empty;
    public string? PolicyIds { get; set; }
    public DateTimeOffset OccurredAt { get; set; }
    public string? CorrelationId { get; set; }
}

/// <summary>A managed hardware/network resource (printer, USB class, network).</summary>
public sealed class ManagedResource : AuditableEntity
{
    /// <summary>Resource kind: Printer, UsbClass, Network.</summary>
    public string Kind { get; set; } = "Printer";
    public string Identifier { get; set; } = string.Empty;
    public Guid? DeviceId { get; set; }
    public Device? Device { get; set; }
    public Guid? OuId { get; set; }
    public Ou? Ou { get; set; }
}

/// <summary>Compliance state of a device against a policy.</summary>
public sealed class ComplianceState : AuditableEntity
{
    public Guid DeviceId { get; set; }
    public Device? Device { get; set; }
    public Guid? PolicyId { get; set; }
    public Policy? Policy { get; set; }
    public string State { get; set; } = "Unknown";
    public DateTimeOffset CheckedAt { get; set; }
}
