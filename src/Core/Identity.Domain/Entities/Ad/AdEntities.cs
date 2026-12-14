namespace Identity.Domain.Entities.Ad;

using Identity.Domain.Entities.Access;

public sealed class AdConnection : AuditableEntity
{
    public string Name { get; set; } = string.Empty;
    public string Host { get; set; } = string.Empty;
    public int Port { get; set; } = 636;
    public string BaseDn { get; set; } = string.Empty;
    public string BindDn { get; set; } = string.Empty;
    public string? BindPasswordRef { get; set; }
    public bool UseLdaps { get; set; } = true;
}

public sealed class AdSyncRun
{
    public Guid Id { get; set; } = Guid.CreateVersion7();
    public Guid ConnectionId { get; set; }
    public DateTimeOffset StartedAt { get; set; }
    public DateTimeOffset? FinishedAt { get; set; }
    public string Status { get; set; } = "Running";
    public int UsersSynced { get; set; }
    public string? Error { get; set; }
}
