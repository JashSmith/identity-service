using System.Linq.Expressions;
using Identity.Domain.Entities.Access;
using Identity.Domain.Entities.Ad;
using Identity.Domain.Entities.Devices;
using PolicyEntity = Identity.Domain.Entities.Policy.Policy;
using PolicyDecisionLogEntity = Identity.Domain.Entities.Policy.PolicyDecisionLog;
using ComplianceStateEntity = Identity.Domain.Entities.Policy.ComplianceState;
using ManagedResourceEntity = Identity.Domain.Entities.Policy.ManagedResource;
using Identity.Domain.Entities.Jobs;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Caching.Memory;

namespace Identity.Infrastructure.Persistence;

/// <summary>
/// PostgreSQL persistence for authorization data owned by this service: applications,
/// permissions, roles, groups, claims and scopes. Users themselves stay in Keycloak, so
/// user references are immutable <c>sub</c> values stored as <c>uuid</c> without a foreign key.
/// </summary>
public sealed class AuthorizationDbContext : DbContext
{
    private readonly TimeProvider _clock;
    private readonly IMemoryCache? _cache;

    /// <summary>Initializes a new instance of the <see cref="AuthorizationDbContext"/> class.</summary>
    /// <param name="options">Context options.</param>
    /// <param name="clock">Clock used to stamp audit columns.</param>
    /// <param name="cache">Process-local cache; its copy of the authorization version is dropped after a write.</param>
    public AuthorizationDbContext(DbContextOptions<AuthorizationDbContext> options, TimeProvider clock,
        IMemoryCache? cache = null)
        : base(options)
    {
        _clock = clock;
        _cache = cache;
    }

    /// <summary>Gets or sets the actor (<c>sub</c>) recorded in audit columns.</summary>
    public string? CurrentActor { get; set; }

    /// <summary>Gets the registered applications.</summary>
    public DbSet<IdentityApplication> Applications => Set<IdentityApplication>();

    /// <summary>Gets the registered permissions.</summary>
    public DbSet<Permission> Permissions => Set<Permission>();

    /// <summary>Gets the business roles.</summary>
    public DbSet<Role> Roles => Set<Role>();

    /// <summary>Gets the role-permission links.</summary>
    public DbSet<RolePermission> RolePermissions => Set<RolePermission>();

    /// <summary>Gets the organizational groups.</summary>
    public DbSet<Group> Groups => Set<Group>();

    /// <summary>Gets the group-role links.</summary>
    public DbSet<GroupRole> GroupRoles => Set<GroupRole>();

    /// <summary>Gets the direct user-role assignments.</summary>
    public DbSet<UserRoleAssignment> UserRoles => Set<UserRoleAssignment>();

    /// <summary>Gets the user-group memberships.</summary>
    public DbSet<UserGroupAssignment> UserGroups => Set<UserGroupAssignment>();

    /// <summary>Gets the claim definitions.</summary>
    public DbSet<ClaimDefinition> ClaimDefinitions => Set<ClaimDefinition>();

    /// <summary>Gets the user claim values.</summary>
    public DbSet<UserClaimValue> UserClaimValues => Set<UserClaimValue>();

    /// <summary>Gets the role claim values.</summary>
    public DbSet<RoleClaimValue> RoleClaimValues => Set<RoleClaimValue>();

    /// <summary>Gets the scope definitions.</summary>
    public DbSet<ScopeDefinition> ScopeDefinitions => Set<ScopeDefinition>();

    /// <summary>Gets the value catalog of the scope definitions.</summary>
    public DbSet<ScopeValueEntry> ScopeValues => Set<ScopeValueEntry>();

    /// <summary>Gets the resource-to-scope links.</summary>
    public DbSet<ResourceScope> ResourceScopes => Set<ResourceScope>();

    /// <summary>Gets the role-to-scope restrictions.</summary>
    public DbSet<RoleScopeRestriction> RoleScopeRestrictions => Set<RoleScopeRestriction>();

    /// <summary>Gets the user scope values.</summary>
    public DbSet<UserScopeValue> UserScopeValues => Set<UserScopeValue>();

    /// <summary>Gets the group scope values.</summary>
    public DbSet<GroupScopeValue> GroupScopeValues => Set<GroupScopeValue>();

    /// <summary>Gets the audit records.</summary>
    public DbSet<AccessAuditRecord> AccessAuditRecords => Set<AccessAuditRecord>();

    /// <summary>Gets the job outbox entries.</summary>
    public DbSet<JobOutboxEntry> JobOutbox => Set<JobOutboxEntry>();

    /// <summary>Gets the organizational units.</summary>
    public DbSet<Ou> Ous => Set<Ou>();

    /// <summary>Gets the devices.</summary>
    public DbSet<Device> Devices => Set<Device>();

    /// <summary>Gets the device credentials.</summary>
    public DbSet<DeviceCredential> DeviceCredentials => Set<DeviceCredential>();

    /// <summary>Gets the AD connections.</summary>
    public DbSet<AdConnection> AdConnections => Set<AdConnection>();

    /// <summary>Gets the AD sync runs.</summary>
    public DbSet<AdSyncRun> AdSyncRuns => Set<AdSyncRun>();

    /// <summary>Gets the policies.</summary>
    public DbSet<PolicyEntity> Policies => Set<PolicyEntity>();

    /// <summary>Gets the policy assignments.</summary>
    public DbSet<Identity.Domain.Entities.Policy.PolicyAssignment> PolicyAssignments => Set<Identity.Domain.Entities.Policy.PolicyAssignment>();

    /// <summary>Gets the policy decision log.</summary>
    public DbSet<PolicyDecisionLogEntity> PolicyDecisionLogs => Set<PolicyDecisionLogEntity>();

    /// <summary>Gets the managed resources.</summary>
    public DbSet<ManagedResourceEntity> ManagedResources => Set<ManagedResourceEntity>();

    /// <summary>Gets the compliance states.</summary>
    public DbSet<ComplianceStateEntity> ComplianceStates => Set<ComplianceStateEntity>();

    /// <inheritdoc />
    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        var role = modelBuilder.Entity<Role>();
        role.ToTable("idn_role");
        role.HasKey(x => x.Id).HasName("pk_idn_role");
        role.Property(x => x.Id).HasColumnName("id");
        role.Property(x => x.Name).HasColumnName("name").HasMaxLength(150).IsRequired();
        role.Property(x => x.Description).HasColumnName("description").HasMaxLength(1000);
        role.Property(x => x.IsSuperAdmin).HasColumnName("is_super_admin");
        role.Property(x => x.IsSystem).HasColumnName("is_system");
        role.Property(x => x.IsActive).HasColumnName("is_active");
        role.HasIndex(x => x.Name).IsUnique().HasDatabaseName("uq_idn_role_name");

        var application = modelBuilder.Entity<IdentityApplication>();
        application.ToTable("idn_application");
        application.HasKey(x => x.Id).HasName("pk_idn_application");
        application.Property(x => x.Id).HasColumnName("id");
        application.Property(x => x.Slug).HasColumnName("slug").HasMaxLength(64).IsRequired();
        application.Property(x => x.Name).HasColumnName("name").HasMaxLength(200).IsRequired();
        application.Property(x => x.Description).HasColumnName("description").HasMaxLength(1000);
        application.Property(x => x.Type).HasColumnName("type").HasConversion<string>().HasMaxLength(20).IsRequired();
        application.Property(x => x.KeycloakClientId).HasColumnName("keycloak_client_id").HasMaxLength(200).IsRequired();
        application.Property(x => x.ClientSecretRef).HasColumnName("client_secret_ref").HasMaxLength(300);
        application.Property(x => x.IsActive).HasColumnName("is_active");
        application.HasIndex(x => x.Slug).IsUnique().HasDatabaseName("uq_idn_application_slug");
        application.HasIndex(x => x.KeycloakClientId).IsUnique().HasDatabaseName("uq_idn_application_keycloak_client");
        application.ToTable(t => t.HasCheckConstraint("ck_idn_application_type", "type in ('Service','Web','Mcp')"));

        var permission = modelBuilder.Entity<Permission>();
        permission.ToTable("idn_permission");
        permission.HasKey(x => x.Id).HasName("pk_idn_permission");
        permission.Property(x => x.Id).HasColumnName("id");
        permission.Property(x => x.ApplicationId).HasColumnName("application_id");
        permission.Property(x => x.Name).HasColumnName("name").HasMaxLength(200).IsRequired();
        permission.Property(x => x.Description).HasColumnName("description").HasMaxLength(1000);
        permission.Property(x => x.Section).HasColumnName("section").HasMaxLength(100);
        permission.Property(x => x.Page).HasColumnName("page").HasMaxLength(100);
        permission.Property(x => x.Action).HasColumnName("action").HasMaxLength(100);
        permission.Property(x => x.IsDeprecated).HasColumnName("is_deprecated");
        permission.HasIndex(x => new { x.ApplicationId, x.Name }).IsUnique()
            .HasDatabaseName("uq_idn_permission_application_name");
        permission.HasOne(x => x.Application).WithMany(x => x.Permissions)
            .HasForeignKey(x => x.ApplicationId)
            .OnDelete(DeleteBehavior.Restrict)
            .HasConstraintName("fk_idn_permission_application");

        var rolePermission = modelBuilder.Entity<RolePermission>();
        rolePermission.ToTable("idn_role_permission");
        rolePermission.HasKey(x => new { x.RoleId, x.PermissionId }).HasName("pk_idn_role_permission");
        rolePermission.Property(x => x.RoleId).HasColumnName("role_id");
        rolePermission.Property(x => x.PermissionId).HasColumnName("permission_id");
        rolePermission.Property(x => x.CreatedAt).HasColumnName("created_at");
        rolePermission.Property(x => x.CreatedBy).HasColumnName("created_by").HasMaxLength(200);
        rolePermission.HasOne(x => x.Role).WithMany(x => x.Permissions)
            .HasForeignKey(x => x.RoleId).OnDelete(DeleteBehavior.Cascade)
            .HasConstraintName("fk_idn_role_permission_role");
        rolePermission.HasOne(x => x.Permission).WithMany()
            .HasForeignKey(x => x.PermissionId).OnDelete(DeleteBehavior.Restrict)
            .HasConstraintName("fk_idn_role_permission_permission");

        var group = modelBuilder.Entity<Group>();
        group.ToTable("idn_group");
        group.HasKey(x => x.Id).HasName("pk_idn_group");
        group.Property(x => x.Id).HasColumnName("id");
        group.Property(x => x.Name).HasColumnName("name").HasMaxLength(150).IsRequired();
        group.Property(x => x.Description).HasColumnName("description").HasMaxLength(1000);
        group.Property(x => x.ParentId).HasColumnName("parent_id");
        group.HasIndex(x => x.Name).IsUnique().HasDatabaseName("uq_idn_group_name");
        group.HasOne(x => x.Parent).WithMany(x => x.Children)
            .HasForeignKey(x => x.ParentId).OnDelete(DeleteBehavior.Restrict)
            .HasConstraintName("fk_idn_group_parent");

        var groupRole = modelBuilder.Entity<GroupRole>();
        groupRole.ToTable("idn_group_role");
        groupRole.HasKey(x => new { x.GroupId, x.RoleId }).HasName("pk_idn_group_role");
        groupRole.Property(x => x.GroupId).HasColumnName("group_id");
        groupRole.Property(x => x.RoleId).HasColumnName("role_id");
        groupRole.Property(x => x.CreatedAt).HasColumnName("created_at");
        groupRole.Property(x => x.CreatedBy).HasColumnName("created_by").HasMaxLength(200);
        groupRole.HasOne(x => x.Group).WithMany(x => x.Roles)
            .HasForeignKey(x => x.GroupId).OnDelete(DeleteBehavior.Cascade)
            .HasConstraintName("fk_idn_group_role_group");
        groupRole.HasOne(x => x.Role).WithMany()
            .HasForeignKey(x => x.RoleId).OnDelete(DeleteBehavior.Restrict)
            .HasConstraintName("fk_idn_group_role_role");

        var userRole = modelBuilder.Entity<UserRoleAssignment>();
        userRole.ToTable("idn_user_role");
        userRole.HasKey(x => new { x.KeycloakUserId, x.RoleId }).HasName("pk_idn_user_role");
        userRole.Property(x => x.KeycloakUserId).HasColumnName("keycloak_user_id");
        userRole.Property(x => x.RoleId).HasColumnName("role_id");
        userRole.Property(x => x.CreatedAt).HasColumnName("created_at");
        userRole.Property(x => x.CreatedBy).HasColumnName("created_by").HasMaxLength(200);
        userRole.HasIndex(x => x.KeycloakUserId).HasDatabaseName("ix_idn_user_role_user");
        userRole.HasOne(x => x.Role).WithMany()
            .HasForeignKey(x => x.RoleId).OnDelete(DeleteBehavior.Cascade)
            .HasConstraintName("fk_idn_user_role_role");

        var userGroup = modelBuilder.Entity<UserGroupAssignment>();
        userGroup.ToTable("idn_user_group");
        userGroup.HasKey(x => new { x.KeycloakUserId, x.GroupId }).HasName("pk_idn_user_group");
        userGroup.Property(x => x.KeycloakUserId).HasColumnName("keycloak_user_id");
        userGroup.Property(x => x.GroupId).HasColumnName("group_id");
        userGroup.Property(x => x.CreatedAt).HasColumnName("created_at");
        userGroup.Property(x => x.CreatedBy).HasColumnName("created_by").HasMaxLength(200);
        userGroup.HasIndex(x => x.KeycloakUserId).HasDatabaseName("ix_idn_user_group_user");
        userGroup.HasOne(x => x.Group).WithMany()
            .HasForeignKey(x => x.GroupId).OnDelete(DeleteBehavior.Cascade)
            .HasConstraintName("fk_idn_user_group_group");

        var claimDefinition = modelBuilder.Entity<ClaimDefinition>();
        claimDefinition.ToTable("idn_claim_definition");
        claimDefinition.HasKey(x => x.Id).HasName("pk_idn_claim_definition");
        claimDefinition.Property(x => x.Id).HasColumnName("id");
        claimDefinition.Property(x => x.Key).HasColumnName("key").HasMaxLength(100).IsRequired();
        claimDefinition.Property(x => x.ValueType).HasColumnName("value_type").HasMaxLength(20).IsRequired();
        claimDefinition.Property(x => x.Description).HasColumnName("description").HasMaxLength(1000);
        claimDefinition.Property(x => x.IsActive).HasColumnName("is_active");
        claimDefinition.HasIndex(x => x.Key).IsUnique().HasDatabaseName("uq_idn_claim_definition_key");

        var userClaim = modelBuilder.Entity<UserClaimValue>();
        userClaim.ToTable("idn_user_claim");
        userClaim.HasKey(x => new { x.KeycloakUserId, x.ClaimDefinitionId, x.Value }).HasName("pk_idn_user_claim");
        userClaim.Property(x => x.KeycloakUserId).HasColumnName("keycloak_user_id");
        userClaim.Property(x => x.ClaimDefinitionId).HasColumnName("claim_definition_id");
        userClaim.Property(x => x.Value).HasColumnName("value").HasMaxLength(500);
        userClaim.Property(x => x.CreatedAt).HasColumnName("created_at");
        userClaim.Property(x => x.CreatedBy).HasColumnName("created_by").HasMaxLength(200);
        userClaim.HasOne(x => x.ClaimDefinition).WithMany()
            .HasForeignKey(x => x.ClaimDefinitionId).OnDelete(DeleteBehavior.Cascade)
            .HasConstraintName("fk_idn_user_claim_definition");

        var roleClaim = modelBuilder.Entity<RoleClaimValue>();
        roleClaim.ToTable("idn_role_claim");
        roleClaim.HasKey(x => new { x.RoleId, x.ClaimDefinitionId, x.Value }).HasName("pk_idn_role_claim");
        roleClaim.Property(x => x.RoleId).HasColumnName("role_id");
        roleClaim.Property(x => x.ClaimDefinitionId).HasColumnName("claim_definition_id");
        roleClaim.Property(x => x.Value).HasColumnName("value").HasMaxLength(500);
        roleClaim.Property(x => x.CreatedAt).HasColumnName("created_at");
        roleClaim.Property(x => x.CreatedBy).HasColumnName("created_by").HasMaxLength(200);
        roleClaim.HasOne(x => x.Role).WithMany()
            .HasForeignKey(x => x.RoleId).OnDelete(DeleteBehavior.Cascade)
            .HasConstraintName("fk_idn_role_claim_role");
        roleClaim.HasOne(x => x.ClaimDefinition).WithMany()
            .HasForeignKey(x => x.ClaimDefinitionId).OnDelete(DeleteBehavior.Cascade)
            .HasConstraintName("fk_idn_role_claim_definition");

        var scope = modelBuilder.Entity<ScopeDefinition>();
        scope.ToTable("idn_scope_definition");
        scope.HasKey(x => x.Id).HasName("pk_idn_scope_definition");
        scope.Property(x => x.Id).HasColumnName("id");
        scope.Property(x => x.Key).HasColumnName("key").HasMaxLength(100).IsRequired();
        scope.Property(x => x.DisplayName).HasColumnName("display_name").HasMaxLength(200).IsRequired();
        scope.Property(x => x.Description).HasColumnName("description").HasMaxLength(1000);
        scope.Property(x => x.ValueType).HasColumnName("value_type").HasMaxLength(20).IsRequired();
        scope.Property(x => x.IsActive).HasColumnName("is_active");
        scope.Property(x => x.ParentScopeId).HasColumnName("parent_scope_id");
        scope.HasIndex(x => x.Key).IsUnique().HasDatabaseName("uq_idn_scope_definition_key");
        scope.HasIndex(x => x.ParentScopeId).HasDatabaseName("ix_idn_scope_definition_parent");
        scope.HasOne(x => x.ParentScope).WithMany()
            .HasForeignKey(x => x.ParentScopeId).OnDelete(DeleteBehavior.Restrict)
            .HasConstraintName("fk_idn_scope_definition_parent");

        var scopeValue = modelBuilder.Entity<ScopeValueEntry>();
        scopeValue.ToTable("idn_scope_value");
        scopeValue.HasKey(x => new { x.ScopeId, x.Value }).HasName("pk_idn_scope_value");
        scopeValue.Property(x => x.ScopeId).HasColumnName("scope_id");
        scopeValue.Property(x => x.Value).HasColumnName("value").HasMaxLength(256);
        scopeValue.Property(x => x.Label).HasColumnName("label").HasMaxLength(200);
        scopeValue.Property(x => x.ParentValue).HasColumnName("parent_value").HasMaxLength(256);
        scopeValue.Property(x => x.CreatedAt).HasColumnName("created_at");
        scopeValue.Property(x => x.CreatedBy).HasColumnName("created_by").HasMaxLength(200);
        scopeValue.HasOne(x => x.Scope).WithMany()
            .HasForeignKey(x => x.ScopeId).OnDelete(DeleteBehavior.Cascade)
            .HasConstraintName("fk_idn_scope_value_scope");

        var resourceScope = modelBuilder.Entity<ResourceScope>();
        resourceScope.ToTable("idn_resource_scope");
        resourceScope.HasKey(x => new { x.ResourceKey, x.ScopeId }).HasName("pk_idn_resource_scope");
        resourceScope.Property(x => x.ResourceKey).HasColumnName("resource_key").HasMaxLength(100);
        resourceScope.Property(x => x.ScopeId).HasColumnName("scope_id");
        resourceScope.Property(x => x.CreatedAt).HasColumnName("created_at");
        resourceScope.HasOne(x => x.Scope).WithMany()
            .HasForeignKey(x => x.ScopeId).OnDelete(DeleteBehavior.Cascade)
            .HasConstraintName("fk_idn_resource_scope_scope");

        var roleScope = modelBuilder.Entity<RoleScopeRestriction>();
        roleScope.ToTable("idn_role_scope_restriction");
        roleScope.HasKey(x => new { x.RoleId, x.ScopeId }).HasName("pk_idn_role_scope_restriction");
        roleScope.Property(x => x.RoleId).HasColumnName("role_id");
        roleScope.Property(x => x.ScopeId).HasColumnName("scope_id");
        roleScope.Property(x => x.IsRequired).HasColumnName("is_required");
        roleScope.Property(x => x.CreatedAt).HasColumnName("created_at");
        roleScope.HasOne(x => x.Role).WithMany()
            .HasForeignKey(x => x.RoleId).OnDelete(DeleteBehavior.Cascade)
            .HasConstraintName("fk_idn_role_scope_restriction_role");
        roleScope.HasOne(x => x.Scope).WithMany()
            .HasForeignKey(x => x.ScopeId).OnDelete(DeleteBehavior.Cascade)
            .HasConstraintName("fk_idn_role_scope_restriction_scope");

        var userScope = modelBuilder.Entity<UserScopeValue>();
        userScope.ToTable("idn_user_scope_value");
        userScope.HasKey(x => new { x.KeycloakUserId, x.RoleName, x.ScopeId, x.Value }).HasName("pk_idn_user_scope_value");
        userScope.Property(x => x.KeycloakUserId).HasColumnName("keycloak_user_id");
        userScope.Property(x => x.RoleName).HasColumnName("role_name").HasMaxLength(150);
        userScope.Property(x => x.ScopeId).HasColumnName("scope_id");
        userScope.Property(x => x.Value).HasColumnName("value").HasMaxLength(256);
        userScope.Property(x => x.CreatedAt).HasColumnName("created_at");
        userScope.Property(x => x.CreatedBy).HasColumnName("created_by").HasMaxLength(200);
        userScope.HasIndex(x => x.KeycloakUserId).HasDatabaseName("ix_idn_user_scope_value_user");
        userScope.HasOne(x => x.Scope).WithMany()
            .HasForeignKey(x => x.ScopeId).OnDelete(DeleteBehavior.Cascade)
            .HasConstraintName("fk_idn_user_scope_value_scope");

        var groupScope = modelBuilder.Entity<GroupScopeValue>();
        groupScope.ToTable("idn_group_scope_value");
        groupScope.HasKey(x => new { x.GroupId, x.ScopeId, x.Value }).HasName("pk_idn_group_scope_value");
        groupScope.Property(x => x.GroupId).HasColumnName("group_id");
        groupScope.Property(x => x.ScopeId).HasColumnName("scope_id");
        groupScope.Property(x => x.Value).HasColumnName("value").HasMaxLength(256);
        groupScope.Property(x => x.CreatedAt).HasColumnName("created_at");
        groupScope.Property(x => x.CreatedBy).HasColumnName("created_by").HasMaxLength(200);
        groupScope.HasIndex(x => x.GroupId).HasDatabaseName("ix_idn_group_scope_value_group");
        groupScope.HasOne(x => x.Group).WithMany()
            .HasForeignKey(x => x.GroupId).OnDelete(DeleteBehavior.Cascade)
            .HasConstraintName("fk_idn_group_scope_value_group");
        groupScope.HasOne(x => x.Scope).WithMany()
            .HasForeignKey(x => x.ScopeId).OnDelete(DeleteBehavior.Cascade)
            .HasConstraintName("fk_idn_group_scope_value_scope");

        var audit = modelBuilder.Entity<AccessAuditRecord>();
        audit.ToTable("idn_access_audit");
        audit.HasKey(x => x.Id).HasName("pk_idn_access_audit");
        audit.Property(x => x.Id).HasColumnName("id");
        audit.Property(x => x.OccurredAt).HasColumnName("occurred_at");
        audit.Property(x => x.ActorSub).HasColumnName("actor_sub").HasMaxLength(200);
        audit.Property(x => x.Action).HasColumnName("action").HasMaxLength(100).IsRequired();
        audit.Property(x => x.TargetType).HasColumnName("target_type").HasMaxLength(100);
        audit.Property(x => x.TargetId).HasColumnName("target_id");
        audit.Property(x => x.Payload).HasColumnName("payload").HasColumnType("jsonb");
        audit.Property(x => x.CorrelationId).HasColumnName("correlation_id").HasMaxLength(100);
        audit.HasIndex(x => x.OccurredAt).HasDatabaseName("ix_idn_access_audit_occurred_at");

        var job = modelBuilder.Entity<JobOutboxEntry>();
        job.ToTable("idn_job_outbox");
        job.HasKey(x => x.Id).HasName("pk_idn_job_outbox");
        job.Property(x => x.Id).HasColumnName("id");
        job.Property(x => x.Type).HasColumnName("type").HasMaxLength(200).IsRequired();
        job.Property(x => x.Payload).HasColumnName("payload").HasColumnType("jsonb").IsRequired();
        job.Property(x => x.State).HasColumnName("state").HasMaxLength(20).IsRequired();
        job.Property(x => x.Attempts).HasColumnName("attempts");
        job.Property(x => x.CreatedAt).HasColumnName("created_at");
        job.Property(x => x.ScheduledAt).HasColumnName("scheduled_at");
        job.Property(x => x.StartedAt).HasColumnName("started_at");
        job.Property(x => x.FinishedAt).HasColumnName("finished_at");
        job.Property(x => x.LastError).HasColumnName("last_error");
        job.HasIndex(x => new { x.State, x.ScheduledAt, x.CreatedAt })
            .HasDatabaseName("ix_idn_job_outbox_state_scheduled");

        var ou = modelBuilder.Entity<Ou>();
        ou.ToTable("idn_ou");
        ou.HasKey(x => x.Id).HasName("pk_idn_ou");
        ou.Property(x => x.Id).HasColumnName("id");
        ou.Property(x => x.Name).HasColumnName("name").HasMaxLength(150).IsRequired();
        ou.Property(x => x.ParentId).HasColumnName("parent_id");
        ou.Property(x => x.ExternalRef).HasColumnName("external_ref").HasMaxLength(500);
        ou.HasOne(x => x.Parent).WithMany(x => x.Children)
            .HasForeignKey(x => x.ParentId).OnDelete(DeleteBehavior.Restrict)
            .HasConstraintName("fk_idn_ou_parent");

        var device = modelBuilder.Entity<Device>();
        device.ToTable("idn_device");
        device.HasKey(x => x.Id).HasName("pk_idn_device");
        device.Property(x => x.Id).HasColumnName("id");
        device.Property(x => x.Hostname).HasColumnName("hostname").HasMaxLength(255).IsRequired();
        device.Property(x => x.Os).HasColumnName("os").HasMaxLength(50).IsRequired();
        device.Property(x => x.OuId).HasColumnName("ou_id");
        device.Property(x => x.AssignedUserId).HasColumnName("assigned_user_id");
        device.Property(x => x.State).HasColumnName("state").HasMaxLength(20).IsRequired();
        device.Property(x => x.LastSeenAt).HasColumnName("last_seen_at");
        device.Property(x => x.AgentVersion).HasColumnName("agent_version").HasMaxLength(50);
        device.Property(x => x.Fingerprint).HasColumnName("fingerprint").HasMaxLength(256);
        device.HasOne(x => x.Ou).WithMany()
            .HasForeignKey(x => x.OuId).OnDelete(DeleteBehavior.SetNull)
            .HasConstraintName("fk_idn_device_ou");

        var cred = modelBuilder.Entity<DeviceCredential>();
        cred.ToTable("idn_device_credential");
        cred.HasKey(x => x.Id).HasName("pk_idn_device_credential");
        cred.Property(x => x.Id).HasColumnName("id");
        cred.Property(x => x.DeviceId).HasColumnName("device_id");
        cred.Property(x => x.Kind).HasColumnName("kind").HasMaxLength(20).IsRequired();
        cred.Property(x => x.Thumbprint).HasColumnName("thumbprint").HasMaxLength(256).IsRequired();
        cred.Property(x => x.IssuedAt).HasColumnName("issued_at");
        cred.Property(x => x.ExpiresAt).HasColumnName("expires_at");
        cred.Property(x => x.RevokedAt).HasColumnName("revoked_at");
        cred.HasOne(x => x.Device).WithMany(x => x.Credentials)
            .HasForeignKey(x => x.DeviceId).OnDelete(DeleteBehavior.Cascade)
            .HasConstraintName("fk_idn_device_credential_device");

        var policy = modelBuilder.Entity<PolicyEntity>();
        policy.ToTable("idn_policy");
        policy.HasKey(x => x.Id).HasName("pk_idn_policy");
        policy.Property(x => x.Id).HasColumnName("id");
        policy.Property(x => x.Name).HasColumnName("name").HasMaxLength(200);
        policy.Property(x => x.Description).HasColumnName("description").HasMaxLength(1000);
        policy.Property(x => x.Kind).HasColumnName("kind").HasMaxLength(20).IsRequired();
        policy.Property(x => x.Effect).HasColumnName("effect").HasMaxLength(10).IsRequired();
        policy.Property(x => x.Schedule).HasColumnName("schedule").HasMaxLength(255);
        policy.Property(x => x.Conditions).HasColumnName("conditions").HasColumnType("jsonb");
        policy.Property(x => x.Priority).HasColumnName("priority");

        var pa = modelBuilder.Entity<Identity.Domain.Entities.Policy.PolicyAssignment>();
        pa.ToTable("idn_policy_assignment");
        pa.HasKey(x => x.Id).HasName("pk_idn_policy_assignment");
        pa.Property(x => x.Id).HasColumnName("id");
        pa.Property(x => x.PolicyId).HasColumnName("policy_id");
        pa.Property(x => x.TargetKind).HasColumnName("target_kind").HasMaxLength(20).IsRequired();
        pa.Property(x => x.TargetId).HasColumnName("target_id").HasMaxLength(200).IsRequired();
        pa.HasOne(x => x.Policy).WithMany()
            .HasForeignKey(x => x.PolicyId).OnDelete(DeleteBehavior.Cascade)
            .HasConstraintName("fk_idn_policy_assignment_policy");

        var pdl = modelBuilder.Entity<PolicyDecisionLogEntity>();
        pdl.ToTable("idn_policy_decision_log");
        pdl.HasKey(x => x.Id).HasName("pk_idn_policy_decision_log");
        pdl.Property(x => x.Id).HasColumnName("id");
        pdl.Property(x => x.Subject).HasColumnName("subject").HasMaxLength(200).IsRequired();
        pdl.Property(x => x.Resource).HasColumnName("resource").HasMaxLength(500).IsRequired();
        pdl.Property(x => x.Decision).HasColumnName("decision").HasMaxLength(10).IsRequired();
        pdl.Property(x => x.PolicyIds).HasColumnName("policy_ids").HasColumnType("text");
        pdl.Property(x => x.OccurredAt).HasColumnName("occurred_at");
        pdl.Property(x => x.CorrelationId).HasColumnName("correlation_id").HasMaxLength(100);

        var mr = modelBuilder.Entity<ManagedResourceEntity>();
        mr.ToTable("idn_resource");
        mr.HasKey(x => x.Id).HasName("pk_idn_resource");
        mr.Property(x => x.Id).HasColumnName("id");
        mr.Property(x => x.Kind).HasColumnName("kind").HasMaxLength(20).IsRequired();
        mr.Property(x => x.Identifier).HasColumnName("identifier").HasMaxLength(255).IsRequired();
        mr.Property(x => x.DeviceId).HasColumnName("device_id");
        mr.Property(x => x.OuId).HasColumnName("ou_id");
        mr.HasOne(x => x.Device).WithMany()
            .HasForeignKey(x => x.DeviceId).OnDelete(DeleteBehavior.SetNull)
            .HasConstraintName("fk_idn_resource_device");
        mr.HasOne(x => x.Ou).WithMany()
            .HasForeignKey(x => x.OuId).OnDelete(DeleteBehavior.SetNull)
            .HasConstraintName("fk_idn_resource_ou");

        var cs = modelBuilder.Entity<ComplianceStateEntity>();
        cs.ToTable("idn_compliance_state");
        cs.HasKey(x => x.Id).HasName("pk_idn_compliance_state");
        cs.Property(x => x.Id).HasColumnName("id");
        cs.Property(x => x.DeviceId).HasColumnName("device_id");
        cs.Property(x => x.PolicyId).HasColumnName("policy_id");
        cs.Property(x => x.State).HasColumnName("state").HasMaxLength(20).IsRequired();
        cs.Property(x => x.CheckedAt).HasColumnName("checked_at");
        cs.HasOne(x => x.Device).WithMany()
            .HasForeignKey(x => x.DeviceId).OnDelete(DeleteBehavior.Cascade)
            .HasConstraintName("fk_idn_compliance_state_device");
        cs.HasOne(x => x.Policy).WithMany()
            .HasForeignKey(x => x.PolicyId).OnDelete(DeleteBehavior.SetNull)
            .HasConstraintName("fk_idn_compliance_state_policy");

        var adConn = modelBuilder.Entity<AdConnection>();
        adConn.ToTable("idn_ad_connection");
        adConn.HasKey(x => x.Id).HasName("pk_idn_ad_connection");
        adConn.Property(x => x.Id).HasColumnName("id");
        adConn.Property(x => x.Name).HasColumnName("name").HasMaxLength(200).IsRequired();
        adConn.Property(x => x.Host).HasColumnName("host").HasMaxLength(255).IsRequired();
        adConn.Property(x => x.Port).HasColumnName("port");
        adConn.Property(x => x.BaseDn).HasColumnName("base_dn").HasMaxLength(500).IsRequired();
        adConn.Property(x => x.BindDn).HasColumnName("bind_dn").HasMaxLength(500).IsRequired();
        adConn.Property(x => x.BindPasswordRef).HasColumnName("bind_password_ref").HasMaxLength(300);
        adConn.Property(x => x.UseLdaps).HasColumnName("use_ldaps");

        var adRun = modelBuilder.Entity<AdSyncRun>();
        adRun.ToTable("idn_ad_sync_run");
        adRun.HasKey(x => x.Id).HasName("pk_idn_ad_sync_run");
        adRun.Property(x => x.Id).HasColumnName("id");
        adRun.Property(x => x.ConnectionId).HasColumnName("connection_id");
        adRun.Property(x => x.StartedAt).HasColumnName("started_at");
        adRun.Property(x => x.FinishedAt).HasColumnName("finished_at");
        adRun.Property(x => x.Status).HasColumnName("status").HasMaxLength(20).IsRequired();
        adRun.Property(x => x.UsersSynced).HasColumnName("users_synced");
        adRun.Property(x => x.Error).HasColumnName("error").HasColumnType("text");
        adRun.HasOne<AdConnection>().WithMany()
            .HasForeignKey(x => x.ConnectionId).OnDelete(DeleteBehavior.Cascade)
            .HasConstraintName("fk_idn_ad_sync_run_connection");

        // Shared audit columns for every AuditableEntity-derived table.
        foreach (var entity in modelBuilder.Model.GetEntityTypes()
                     .Where(t => typeof(AuditableEntity).IsAssignableFrom(t.ClrType)))
        {
            var builder = modelBuilder.Entity(entity.ClrType);
            builder.Property(nameof(AuditableEntity.CreatedAt)).HasColumnName("created_at");
            builder.Property(nameof(AuditableEntity.CreatedBy)).HasColumnName("created_by").HasMaxLength(200);
            builder.Property(nameof(AuditableEntity.ModifiedAt)).HasColumnName("modified_at");
            builder.Property(nameof(AuditableEntity.ModifiedBy)).HasColumnName("modified_by").HasMaxLength(200);
            builder.Property(nameof(AuditableEntity.Version)).HasColumnName("version").IsConcurrencyToken();
            builder.Property(nameof(AuditableEntity.IsDeleted)).HasColumnName("is_deleted");
            builder.HasIndex(nameof(AuditableEntity.IsDeleted)).HasDatabaseName($"ix_{entity.GetTableName()}_is_deleted");
        }

        ApplySoftDeleteFilters(modelBuilder);
    }

    /// <inheritdoc />
    public override int SaveChanges(bool acceptAllChangesOnSuccess)
    {
        StampAuditColumns();
        var saved = base.SaveChanges(acceptAllChangesOnSuccess);
        if (saved > 0) BumpAccessVersion();
        return saved;
    }

    /// <inheritdoc />
    public override async Task<int> SaveChangesAsync(bool acceptAllChangesOnSuccess, CancellationToken cancellationToken = default)
    {
        StampAuditColumns();
        var saved = await base.SaveChangesAsync(acceptAllChangesOnSuccess, cancellationToken);
        if (saved > 0) await BumpAccessVersionAsync(cancellationToken);
        return saved;
    }

    /// <summary>
    /// Every change to authorization data makes cached access contexts stale. The version is part of their
    /// cache key, so a single UPDATE retires all of them at once.
    /// </summary>
    private void BumpAccessVersion()
    {
        Database.ExecuteSqlRaw("UPDATE idn_access_version SET version = version + 1, updated_at = now() WHERE id = 1");
        _cache?.Remove(AccessVersionStore.CacheKey);
    }

    private async Task BumpAccessVersionAsync(CancellationToken ct)
    {
        await Database.ExecuteSqlRawAsync("UPDATE idn_access_version SET version = version + 1, updated_at = now() WHERE id = 1", ct);
        _cache?.Remove(AccessVersionStore.CacheKey);
    }

    private void StampAuditColumns()
    {
        var now = _clock.GetUtcNow();
        foreach (var entry in ChangeTracker.Entries<AuditableEntity>())
        {
            switch (entry.State)
            {
                case EntityState.Added:
                    if (entry.Entity.Id == Guid.Empty) entry.Entity.Id = Guid.CreateVersion7();
                    if (entry.Entity.CreatedAt == default) entry.Entity.CreatedAt = now;
                    entry.Entity.CreatedBy ??= CurrentActor;
                    entry.Entity.Version = 1;
                    break;
                case EntityState.Modified:
                    entry.Entity.ModifiedAt = now;
                    entry.Entity.ModifiedBy = CurrentActor;
                    entry.Entity.Version++;
                    break;
            }
        }
    }

    private static void ApplySoftDeleteFilters(ModelBuilder modelBuilder)
    {
        foreach (var entityType in modelBuilder.Model.GetEntityTypes()
                     .Where(t => typeof(AuditableEntity).IsAssignableFrom(t.ClrType)))
        {
            var parameter = Expression.Parameter(entityType.ClrType, "e");
            var body = Expression.Not(Expression.Property(parameter, nameof(AuditableEntity.IsDeleted)));
            modelBuilder.Entity(entityType.ClrType).HasQueryFilter(Expression.Lambda(body, parameter));
        }
    }
}
