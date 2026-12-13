using Identity.Application;
using Identity.Application.Authorization;
using Identity.Application.Scope;
using Identity.Contracts;
using Identity.Domain.Entities.Access;
using Microsoft.EntityFrameworkCore;

namespace Identity.Infrastructure.Persistence.Stores;

/// <summary>
/// The scope values users hold, stored in the authorization database.
/// <list type="bullet">
/// <item><see cref="IScopedAccessStore"/> reads and writes only the user's own assignments, one entry per
/// business role. Values a user inherits from a group are never part of this view: writing the merged view
/// back would copy group scopes onto the user, who would keep them after leaving the group.</item>
/// <item><see cref="IUserScopeReader"/> is the read-only merged view (user ∪ groups, including parent groups)
/// that tokens carry.</item>
/// </list>
/// </summary>
internal sealed class UserScopeStore(AuthorizationDbContext db, IAccessActor actor, TimeProvider clock)
    : StoreBase(db, actor, clock), IScopedAccessStore, IUserScopeReader
{
    /// <summary>The source name of the user's own values in the merged view.</summary>
    private const string UserSource = "_user";

    private static Error UserNotFound(string userId) => Error.NotFound("user.not_found", $"User '{userId}' was not found.");

    // ---------- IScopedAccessStore: the user's own assignments ----------

    async Task<Result<ScopedAccessDocument>> IScopedAccessStore.GetAsync(string userId, CancellationToken ct)
    {
        if (!Guid.TryParse(userId, out var id)) return UserNotFound(userId);

        var rows = await OwnRowsAsync(id, ct);
        if (rows.Count == 0) return ScopedAccessDocument.Empty;

        var assignments = rows
            .GroupBy(r => r.RoleName, StringComparer.Ordinal)
            .OrderBy(g => g.Key, StringComparer.Ordinal)
            .Select(g => new ScopedRoleAssignment(g.Key, ToScopes(g)))
            .ToArray();
        return new ScopedAccessDocument(assignments);
    }

    public async Task<Result> SetAsync(string userId, ScopedAccessDocument document, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(document);
        if (!Guid.TryParse(userId, out var id)) return UserNotFound(userId);

        var wanted = document.Assignments
            .Where(a => !string.IsNullOrWhiteSpace(a.Role))
            .Select(a => new { Role = a.Role.Trim(), Scopes = a.Scopes.Where(kv => kv.Value.Count > 0).ToArray() })
            .ToArray();

        var keys = wanted.SelectMany(a => a.Scopes.Select(kv => kv.Key)).Distinct(StringComparer.Ordinal).ToArray();
        if (keys.Length > 0)
        {
            var known = await Db.ScopeDefinitions.Where(s => keys.Contains(s.Key))
                .Select(s => new { s.Id, s.Key, s.IsActive }).ToListAsync(ct);
            var missing = keys.Except(known.Select(s => s.Key), StringComparer.Ordinal).ToArray();
            if (missing.Length > 0)
                return Error.Validation("scope.not_found", $"Unknown scope keys: {string.Join(", ", missing)}.");
            var inactive = known.Where(s => !s.IsActive).Select(s => s.Key).ToArray();
            if (inactive.Length > 0)
                return Error.Conflict("scope.inactive", $"These scopes no longer accept values: {string.Join(", ", inactive)}.");
            var byKey = known.ToDictionary(s => s.Key, s => s.Id, StringComparer.Ordinal);

            var existing = await OwnRowsAsync(id, ct);
            Db.UserScopeValues.RemoveRange(existing);
            foreach (var assignment in wanted)
            foreach (var (key, values) in assignment.Scopes)
            foreach (var value in values.Where(v => !string.IsNullOrWhiteSpace(v)).Select(v => v.Trim())
                         .Distinct(StringComparer.Ordinal))
                Db.UserScopeValues.Add(new UserScopeValue
                {
                    KeycloakUserId = id,
                    RoleName = assignment.Role,
                    ScopeId = byKey[key],
                    Value = value,
                    CreatedAt = Now,
                    CreatedBy = ActorSub,
                });
        }
        else
        {
            Db.UserScopeValues.RemoveRange(await OwnRowsAsync(id, ct));
        }

        Audit("user.scopes", "user", id, new { Roles = wanted.Select(a => a.Role).ToArray() });
        return await SaveAsync(ct);
    }

    // ---------- IUserScopeReader: merged view (user ∪ groups) ----------

    public async Task<Result<ScopedAccessDocument>> GetAsync(string userId, CancellationToken ct)
    {
        if (!Guid.TryParse(userId, out var id)) return UserNotFound(userId);

        var sources = new List<ScopedRoleAssignment>();
        var own = await OwnRowsAsync(id, ct);
        if (own.Count > 0) sources.Add(new ScopedRoleAssignment(UserSource, ToScopes(own)));

        foreach (var (groupName, values) in await GroupScopesAsync(id, ct))
            sources.Add(new ScopedRoleAssignment(groupName, values));

        return sources.Count == 0
            ? ScopedAccessDocument.Empty
            : new ScopedAccessDocument(sources.OrderBy(s => s.Role, StringComparer.Ordinal).ToArray());
    }

    public async Task<Result<IReadOnlyDictionary<string, IReadOnlyCollection<string>>>> GetEffectiveAsync(
        string userId, CancellationToken ct)
    {
        var document = await GetAsync(userId, ct);
        if (!document.IsSuccess) return document.Error!;

        var merged = new Dictionary<string, SortedSet<string>>(StringComparer.Ordinal);
        foreach (var (key, values) in document.Value.Assignments.SelectMany(a => a.Scopes))
        {
            if (!merged.TryGetValue(key, out var set)) merged[key] = set = new SortedSet<string>(StringComparer.Ordinal);
            foreach (var value in values) set.Add(value);
        }
        return Result<IReadOnlyDictionary<string, IReadOnlyCollection<string>>>.Success(merged
            .Where(kv => kv.Value.Count > 0)
            .ToDictionary(kv => kv.Key, kv => (IReadOnlyCollection<string>)kv.Value.ToArray(), StringComparer.Ordinal));
    }

    // ---------- helpers ----------

    private Task<List<UserScopeValue>> OwnRowsAsync(Guid keycloakUserId, CancellationToken ct) =>
        Db.UserScopeValues.Include(v => v.Scope)
            .Where(v => v.KeycloakUserId == keycloakUserId && v.RoleName != string.Empty)
            .ToListAsync(ct);

    private static Dictionary<string, IReadOnlyCollection<string>> ToScopes(IEnumerable<UserScopeValue> rows) =>
        rows.GroupBy(r => r.Scope!.Key, StringComparer.Ordinal)
            .ToDictionary(g => g.Key,
                g => (IReadOnlyCollection<string>)g.Select(r => r.Value).Distinct(StringComparer.Ordinal)
                    .Order(StringComparer.Ordinal).ToArray(), StringComparer.Ordinal);

    /// <summary>
    /// The scope values of every group the user belongs to, including the parent groups of those groups,
    /// keyed by group name.
    /// </summary>
    private async Task<List<(string Name, IReadOnlyDictionary<string, IReadOnlyCollection<string>> Scopes)>>
        GroupScopesAsync(Guid keycloakUserId, CancellationToken ct)
    {
        var memberships = await Db.UserGroups.Where(g => g.KeycloakUserId == keycloakUserId)
            .Select(g => g.GroupId).ToListAsync(ct);
        if (memberships.Count == 0) return [];

        var groups = await Db.Groups.Select(g => new { g.Id, g.Name, g.ParentId }).ToListAsync(ct);
        var byId = groups.ToDictionary(g => g.Id);

        // Walk the tree upward so a group also carries the values of its ancestors.
        var members = new HashSet<Guid>();
        var pending = new Queue<Guid>(memberships);
        while (pending.Count > 0)
        {
            var current = pending.Dequeue();
            if (!members.Add(current)) continue;
            if (byId.TryGetValue(current, out var group) && group.ParentId is { } parentId) pending.Enqueue(parentId);
        }

        var values = await Db.GroupScopeValues.Include(v => v.Scope)
            .Where(v => members.Contains(v.GroupId))
            .Select(v => new { v.GroupId, Key = v.Scope!.Key, v.Value })
            .ToListAsync(ct);

        return values.GroupBy(v => v.GroupId)
            .Select(g =>
            {
                var name = byId.TryGetValue(g.Key, out var group) ? group.Name : g.Key.ToString();
                var scopes = g.GroupBy(v => v.Key, StringComparer.Ordinal)
                    .ToDictionary(k => k.Key,
                        k => (IReadOnlyCollection<string>)k.Select(v => v.Value).Distinct(StringComparer.Ordinal)
                            .Order(StringComparer.Ordinal).ToArray(), StringComparer.Ordinal);
                return (name, (IReadOnlyDictionary<string, IReadOnlyCollection<string>>)scopes);
            })
            .OrderBy(g => g.name, StringComparer.Ordinal)
            .ToList();
    }
}
