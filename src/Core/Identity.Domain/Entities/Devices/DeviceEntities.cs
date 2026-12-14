namespace Identity.Domain.Entities.Devices;

using Identity.Domain.Entities.Access;

/// <summary>An organizational unit in the control plane (mirrors an AD/FreeIPA OU, but lives here).</summary>
public sealed class Ou : AuditableEntity
{
    public string Name { get; set; } = string.Empty;
    public Guid? ParentId { get; set; }
    public Ou? Parent { get; set; }
    public ICollection<Ou> Children { get; set; } = new List<Ou>();
    /// <summary>External reference (e.g. LDAP DN or FreeIPA path) used to link with a directory.</summary>
    public string? ExternalRef { get; set; }
}

/// <summary>A registered endpoint (Windows, Linux or embedded device).</summary>
public sealed class Device : AuditableEntity
{
    public string Hostname { get; set; } = string.Empty;
    public string Os { get; set; } = string.Empty;
    public Guid? OuId { get; set; }
    public Ou? Ou { get; set; }
    /// <summary>Keycloak <c>sub</c> of the user the device is assigned to, if any.</summary>
    public Guid? AssignedUserId { get; set; }
    public string State { get; set; } = "Pending";
    public DateTimeOffset? LastSeenAt { get; set; }
    public string? AgentVersion { get; set; }
    public string? Fingerprint { get; set; }
    public ICollection<DeviceCredential> Credentials { get; set; } = new List<DeviceCredential>();
}

/// <summary>A credential (mTLS certificate or OIDC device grant) bound to a device.</summary>
public sealed class DeviceCredential : AuditableEntity
{
    public Guid DeviceId { get; set; }
    public Device? Device { get; set; }
    /// <summary>Credential kind: <c>mtls</c> or <c>oidc-device</c>.</summary>
    public string Kind { get; set; } = "mtls";
    public string Thumbprint { get; set; } = string.Empty;
    public DateTimeOffset IssuedAt { get; set; }
    public DateTimeOffset ExpiresAt { get; set; }
    public DateTimeOffset? RevokedAt { get; set; }
    public bool IsRevoked => RevokedAt is not null;
}
