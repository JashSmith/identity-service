namespace Identity.Domain.Entities.Access;

/// <summary>
/// Base type for facade-owned authorization records. Identifiers are GUID primary keys
/// (PostgreSQL <c>uuid</c>), audit columns are stamped by the persistence layer, and
/// <see cref="Version"/> is an optimistic-concurrency token.
/// </summary>
public abstract class AuditableEntity
{
    /// <summary>Gets or sets the immutable primary key.</summary>
    public Guid Id { get; set; } = Guid.CreateVersion7();

    /// <summary>Gets or sets the creation timestamp (UTC).</summary>
    public DateTimeOffset CreatedAt { get; set; }

    /// <summary>Gets or sets the actor (<c>sub</c>) that created the record.</summary>
    public string? CreatedBy { get; set; }

    /// <summary>Gets or sets the last modification timestamp (UTC).</summary>
    public DateTimeOffset? ModifiedAt { get; set; }

    /// <summary>Gets or sets the actor (<c>sub</c>) that last modified the record.</summary>
    public string? ModifiedBy { get; set; }

    /// <summary>Gets or sets the optimistic-concurrency version, incremented on every update.</summary>
    public long Version { get; set; }

    /// <summary>Gets or sets a value indicating whether the record is soft-deleted.</summary>
    public bool IsDeleted { get; set; }
}
