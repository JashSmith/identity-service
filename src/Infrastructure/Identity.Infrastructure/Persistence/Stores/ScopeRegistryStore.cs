using Identity.Application;
using Identity.Application.Authorization;
using Identity.Application.Scope;
using Identity.Contracts;
using Identity.Domain.Entities.Access;
using Microsoft.EntityFrameworkCore;

namespace Identity.Infrastructure.Persistence.Stores;

/// <summary>
/// The scope registry owned by this service: definitions, their parent, their value catalog, the
/// resources that accept them and the scope policy of every role. Everything is read from the
/// authorization database; Keycloak is not involved.
/// </summary>
internal sealed class ScopeRegistryStore(AuthorizationDbContext db, IAccessActor actor, TimeProvider clock)
    : StoreBase(db, actor, clock), IScopeDefinitionLookup, IResourceScopeResolver, IScopeRegistryAdmin, IScopeCacheInvalidator
{
    private static Error ScopeNotFound(string key) => Error.NotFound("scope.not_found", $"Scope '{key}' was not found.");

    private static ScopeDefinitionDto ToDto(ScopeDefinition scope) =>
        new(scope.Key, scope.DisplayName, scope.Description, scope.IsActive, scope.ValueType, scope.ParentScope?.Key);

    // ---------- IScopeDefinitionLookup / IResourceScopeResolver ----------

    public async Task<Result<bool>> ExistsActiveAsync(string key, CancellationToken ct) =>
        Result<bool>.Success(await Db.ScopeDefinitions.AnyAsync(s => s.Key == key && s.IsActive, ct));

    public async Task<Result<bool>> IsScopeAllowedForRoleAsync(string role, string scopeKey, CancellationToken ct)
    {
        // A role without a scope policy restricts nothing.
        var restricted = await Db.RoleScopeRestrictions
            .Where(r => r.Role!.Name == role)
            .Select(r => r.Scope!.Key)
            .ToListAsync(ct);
        return Result<bool>.Success(restricted.Count == 0 ||
                                    restricted.Any(k => string.Equals(k, scopeKey, StringComparison.OrdinalIgnoreCase)));
    }

    public async Task<Result<ScopeRules>> GetRulesAsync(string key, CancellationToken ct)
    {
        var scope = await Db.ScopeDefinitions.Include(s => s.ParentScope)
            .FirstOrDefaultAsync(s => s.Key == key && s.IsActive, ct);
        if (scope is null) return ScopeNotFound(key);

        var values = await ValuesAsync(scope.Id, ct);
        return Result<ScopeRules>.Success(new ScopeRules(scope.Key, scope.ParentScope?.Key, values));
    }

    /// <summary>Scope keys that filter <paramref name="resourceKey"/>; an unmapped resource accepts none.</summary>
    public async Task<HashSet<string>> GetScopesForResourceAsync(string resourceKey, CancellationToken ct)
    {
        var keys = await Db.ResourceScopes
            .Where(r => r.ResourceKey == resourceKey && r.Scope!.IsActive)
            .Select(r => r.Scope!.Key)
            .ToListAsync(ct);
        return new HashSet<string>(keys, StringComparer.OrdinalIgnoreCase);
    }

    // ---------- IScopeRegistryAdmin ----------

    public async Task<Result<IReadOnlyCollection<ScopeDefinitionDto>>> ListScopesAsync(CancellationToken ct)
    {
        var scopes = await Db.ScopeDefinitions.Include(s => s.ParentScope).OrderBy(s => s.Key).ToListAsync(ct);
        return Result<IReadOnlyCollection<ScopeDefinitionDto>>.Success(scopes.Select(ToDto).ToArray());
    }

    public async Task<Result<ScopeDefinitionDto>> GetScopeAsync(string key, CancellationToken ct)
    {
        var scope = await Db.ScopeDefinitions.Include(s => s.ParentScope).FirstOrDefaultAsync(s => s.Key == key, ct);
        return scope is null ? ScopeNotFound(key) : ToDto(scope);
    }

    public async Task<Result<IReadOnlyCollection<ResourceScopeMappingDto>>> ListResourcesAsync(CancellationToken ct)
    {
        var links = await Db.ResourceScopes.Select(r => new { r.ResourceKey, Key = r.Scope!.Key }).ToListAsync(ct);
        return Result<IReadOnlyCollection<ResourceScopeMappingDto>>.Success(links
            .GroupBy(l => l.ResourceKey, StringComparer.Ordinal)
            .Select(g => new ResourceScopeMappingDto(g.Key, g.Select(l => l.Key).Order(StringComparer.Ordinal).ToArray()))
            .OrderBy(r => r.Key, StringComparer.Ordinal)
            .ToArray());
    }

    public async Task<Result<IReadOnlyCollection<string>>> GetResourcesForScopeAsync(string key, CancellationToken ct)
    {
        var scope = await Db.ScopeDefinitions.FirstOrDefaultAsync(s => s.Key == key, ct);
        if (scope is null) return ScopeNotFound(key);
        var resources = await Db.ResourceScopes.Where(r => r.ScopeId == scope.Id)
            .Select(r => r.ResourceKey).OrderBy(r => r).ToListAsync(ct);
        return Result<IReadOnlyCollection<string>>.Success(resources);
    }

    public async Task<Result<ScopeDefinitionDto>> CreateScopeAsync(string key, string? displayName, string? description,
        IReadOnlyCollection<string>? resources, string? parent, CancellationToken ct)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(key);
        if (await Db.ScopeDefinitions.AnyAsync(s => s.Key == key, ct))
            return Error.Conflict("scope.already_exists", $"Scope {Quote(key)} already exists.");

        var parentScope = await ResolveParentAsync(key, parent, ct);
        if (!parentScope.IsSuccess) return parentScope.Error!;

        var scope = new ScopeDefinition
        {
            Key = key,
            DisplayName = string.IsNullOrWhiteSpace(displayName) ? key : displayName,
            Description = description,
            ParentScopeId = parentScope.Value?.Id,
        };
        Db.ScopeDefinitions.Add(scope);
        AddResources(scope, resources ?? []);
        Audit("scope.create", "scope", scope.Id, new { scope.Key, Resources = resources ?? [] });

        var saved = await SaveAsync(Error.Conflict("scope.already_exists", $"Scope {Quote(key)} already exists."), ct);
        if (!saved.IsSuccess) return saved.Error!;
        scope.ParentScope = parentScope.Value;
        return ToDto(scope);
    }

    public async Task<Result<ScopeDefinitionDto>> UpdateScopeAsync(string key, string? displayName, string? description,
        bool? isActive, IReadOnlyCollection<string>? resources, string? parent, CancellationToken ct)
    {
        var scope = await Db.ScopeDefinitions.Include(s => s.ParentScope).FirstOrDefaultAsync(s => s.Key == key, ct);
        if (scope is null) return ScopeNotFound(key);

        if (displayName is not null) scope.DisplayName = displayName;
        if (description is not null) scope.Description = description;
        if (isActive is { } active) scope.IsActive = active;

        // null keeps the parent; an empty string removes it.
        if (parent is not null)
        {
            var resolved = await ResolveParentAsync(key, parent, ct);
            if (!resolved.IsSuccess) return resolved.Error!;
            scope.ParentScopeId = resolved.Value?.Id;
            scope.ParentScope = resolved.Value;
        }
        if (resources is not null) await ReplaceResourcesAsync(scope, resources, ct);

        Audit("scope.update", "scope", scope.Id, new { scope.DisplayName, scope.IsActive, Parent = scope.ParentScope?.Key });
        var saved = await SaveAsync(ct);
        return saved.IsSuccess ? ToDto(scope) : saved.Error!;
    }

    public async Task<Result> DeleteScopeAsync(string key, CancellationToken ct)
    {
        var scope = await Db.ScopeDefinitions.FirstOrDefaultAsync(s => s.Key == key, ct);
        if (scope is null) return ScopeNotFound(key);

        Db.ScopeDefinitions.Remove(scope);
        Audit("scope.delete", "scope", scope.Id, new { scope.Key });
        return await SaveAsync(ct);
    }

    public async Task<Result> SetScopeResourcesAsync(string key, IReadOnlyCollection<string> resources, CancellationToken ct)
    {
        var scope = await Db.ScopeDefinitions.FirstOrDefaultAsync(s => s.Key == key, ct);
        if (scope is null) return ScopeNotFound(key);

        await ReplaceResourcesAsync(scope, resources, ct);
        Audit("scope.resources", "scope", scope.Id, new { scope.Key, Resources = resources });
        return await SaveAsync(ct);
    }

    public async Task<Result<IReadOnlyCollection<ScopeValueDto>>> GetValuesAsync(string key, CancellationToken ct)
    {
        var scope = await Db.ScopeDefinitions.FirstOrDefaultAsync(s => s.Key == key, ct);
        return scope is null
            ? ScopeNotFound(key)
            : Result<IReadOnlyCollection<ScopeValueDto>>.Success(await ValuesAsync(scope.Id, ct));
    }

    public async Task<Result> SetValuesAsync(string key, IReadOnlyCollection<ScopeValueDto> values, CancellationToken ct)
    {
        var scope = await Db.ScopeDefinitions.Include(s => s.ParentScope).FirstOrDefaultAsync(s => s.Key == key, ct);
        if (scope is null) return ScopeNotFound(key);

        var normalized = values
            .Select(v => new ScopeValueDto(v.Value.Trim(), string.IsNullOrWhiteSpace(v.Label) ? null : v.Label.Trim(),
                string.IsNullOrWhiteSpace(v.Parent) ? null : v.Parent.Trim()))
            .Where(v => v.Value.Length > 0)
            .ToArray();

        var duplicates = normalized.GroupBy(v => v.Value, StringComparer.Ordinal).Where(g => g.Count() > 1)
            .Select(g => g.Key).ToArray();
        if (duplicates.Length > 0)
            return Error.Validation("scope.duplicate_values", $"Duplicate values: {string.Join(", ", duplicates)}.");

        // Values of a child scope must point at existing values of the parent (when the parent has a catalog).
        if (scope.ParentScopeId is { } parentId)
        {
            var parentValues = (await ValuesAsync(parentId, ct)).Select(v => v.Value).ToHashSet(StringComparer.Ordinal);
            var orphans = normalized.Where(v => parentValues.Count > 0 && (v.Parent is null || !parentValues.Contains(v.Parent)))
                .Select(v => v.Value).ToArray();
            if (orphans.Length > 0)
                return Error.Validation("scope.invalid_parent_value",
                    $"Values without a known '{scope.ParentScope?.Key}' parent: {string.Join(", ", orphans)}.");
        }

        var existing = await Db.ScopeValues.Where(v => v.ScopeId == scope.Id).ToListAsync(ct);
        Db.ScopeValues.RemoveRange(existing);
        foreach (var value in normalized)
            Db.ScopeValues.Add(new ScopeValueEntry
            {
                ScopeId = scope.Id,
                Value = value.Value,
                Label = value.Label,
                ParentValue = value.Parent,
                CreatedAt = Now,
                CreatedBy = ActorSub,
            });

        Audit("scope.values", "scope", scope.Id, new { scope.Key, Values = normalized });
        return await SaveAsync(ct);
    }

    public void Invalidate()
    {
        // Reads go straight to the database, so there is no cached copy to drop.
    }

    // ---------- helpers ----------

    private async Task<IReadOnlyCollection<ScopeValueDto>> ValuesAsync(Guid scopeId, CancellationToken ct)
    {
        var values = await Db.ScopeValues.Where(v => v.ScopeId == scopeId)
            .OrderBy(v => v.Value)
            .Select(v => new ScopeValueDto(v.Value, v.Label, v.ParentValue))
            .ToListAsync(ct);
        return values;
    }

    /// <summary>
    /// The scope named by <paramref name="parent"/>, or null for no parent. A parent must exist and
    /// must not lead back to <paramref name="key"/>, so the tree never has a cycle.
    /// </summary>
    private async Task<Result<ScopeDefinition?>> ResolveParentAsync(string key, string? parent, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(parent)) return Result<ScopeDefinition?>.Success(null);

        var byKey = await Db.ScopeDefinitions.ToDictionaryAsync(s => s.Key, StringComparer.Ordinal, ct);
        if (!byKey.ContainsKey(parent))
            return Error.Validation("scope.parent_not_found", $"Parent scope '{parent}' does not exist.");

        for (var current = byKey[parent]; current is not null;)
        {
            if (string.Equals(current.Key, key, StringComparison.Ordinal))
                return Error.Validation("scope.parent_cycle",
                    $"Scope '{parent}' cannot be the parent of '{key}': it would form a cycle.");
            current = current.ParentScopeId is { } id && byKey.Values.FirstOrDefault(s => s.Id == id) is { } next ? next : null;
        }
        return Result<ScopeDefinition?>.Success(byKey[parent]);
    }

    private void AddResources(ScopeDefinition scope, IReadOnlyCollection<string> resources)
    {
        foreach (var resource in resources.Where(r => !string.IsNullOrWhiteSpace(r)).Select(r => r.Trim())
                     .Distinct(StringComparer.OrdinalIgnoreCase))
            Db.ResourceScopes.Add(new ResourceScope { ResourceKey = resource, ScopeId = scope.Id, CreatedAt = Now });
    }

    /// <summary>Replaces the resource links of the scope with <paramref name="resources"/>.</summary>
    private async Task ReplaceResourcesAsync(ScopeDefinition scope, IReadOnlyCollection<string> resources, CancellationToken ct)
    {
        var existing = await Db.ResourceScopes.Where(r => r.ScopeId == scope.Id).ToListAsync(ct);
        Db.ResourceScopes.RemoveRange(existing);
        AddResources(scope, resources);
    }
}
