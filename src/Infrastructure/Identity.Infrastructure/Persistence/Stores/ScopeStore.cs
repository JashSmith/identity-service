using Identity.Application;
using Identity.Application.Authorization;
using Identity.Contracts.Authorization;
using Identity.Domain.Entities.Access;
using Microsoft.EntityFrameworkCore;

namespace Identity.Infrastructure.Persistence.Stores;

/// <inheritdoc />
internal sealed class ScopeStore(AuthorizationDbContext db, IAccessActor actor, TimeProvider clock)
    : StoreBase(db, actor, clock), IScopeStore
{
    public async Task<Result<IReadOnlyCollection<AccessScopeDto>>> ListAsync(CancellationToken ct)
    {
        var scopes = await Db.ScopeDefinitions.OrderBy(s => s.Key).ToListAsync(ct);
        var resources = await Db.ResourceScopes.ToListAsync(ct);
        var byScope = resources.GroupBy(r => r.ScopeId)
            .ToDictionary(g => g.Key, g => (IReadOnlyCollection<string>)g.Select(r => r.ResourceKey).Order().ToArray());

        var items = scopes.Select(s => new AccessScopeDto(s.Id, s.Key, s.DisplayName, s.Description, s.ValueType,
            s.IsActive, byScope.GetValueOrDefault(s.Id) ?? [])).ToArray();
        return Result<IReadOnlyCollection<AccessScopeDto>>.Success(items);
    }

    public async Task<Result<AccessScopeDto>> CreateAsync(CreateAccessScopeRequest request, CancellationToken ct)
    {
        if (await Db.ScopeDefinitions.AnyAsync(s => s.Key == request.Key, ct))
            return Error.Conflict("scope.already_exists", $"A scope with key {Quote(request.Key)} exists.");

        var scope = new ScopeDefinition
        {
            Key = request.Key,
            DisplayName = request.DisplayName,
            Description = request.Description,
            ValueType = request.ValueType,
        };
        Db.ScopeDefinitions.Add(scope);
        foreach (var resource in request.Resources ?? [])
            Db.ResourceScopes.Add(new ResourceScope
            {
                ResourceKey = resource, ScopeId = scope.Id, CreatedAt = Now,
            });

        Audit("scope.create", "scope", scope.Id, new { scope.Key, request.Resources });
        var saved = await SaveAsync(Error.Conflict("scope.already_exists", $"A scope with key {Quote(request.Key)} exists."), ct);
        return saved.IsSuccess
            ? Result<AccessScopeDto>.Success(new AccessScopeDto(scope.Id, scope.Key, scope.DisplayName,
                scope.Description, scope.ValueType, scope.IsActive, request.Resources ?? []))
            : Result<AccessScopeDto>.Failure(saved.Error!);
    }

    public async Task<Result> UpdateAsync(Guid id, UpdateAccessScopeRequest request, CancellationToken ct)
    {
        var scope = await Db.ScopeDefinitions.SingleOrDefaultAsync(s => s.Id == id, ct);
        if (scope is null) return Error.NotFound("scope.not_found", "No scope has this id.");

        if (request.DisplayName is { } displayName) scope.DisplayName = displayName;
        if (request.Description is not null) scope.Description = request.Description;
        if (request.IsActive is { } isActive) scope.IsActive = isActive;

        Audit("scope.update", "scope", id, new { scope.DisplayName, scope.IsActive });
        return await SaveAsync(ct);
    }

    public async Task<Result> DeleteAsync(Guid id, CancellationToken ct)
    {
        var scope = await Db.ScopeDefinitions.SingleOrDefaultAsync(s => s.Id == id, ct);
        if (scope is null) return Error.NotFound("scope.not_found", "No scope has this id.");

        Db.ScopeDefinitions.Remove(scope);
        Audit("scope.delete", "scope", id, new { scope.Key });
        return await SaveAsync(ct);
    }

    public async Task<Result<IReadOnlyCollection<string>>> GetResourceScopesAsync(string resourceKey,
        CancellationToken ct)
    {
        var hints = await Db.ResourceScopes.Where(r => r.ResourceKey == resourceKey)
            .Select(r => r.Scope!.Key).ToListAsync(ct);
        if (hints.Count > 0) return Result<IReadOnlyCollection<string>>.Success(hints);

        // A resource without a link accepts every active scope.
        var all = await Db.ScopeDefinitions.Where(s => s.IsActive).Select(s => s.Key).ToListAsync(ct);
        return Result<IReadOnlyCollection<string>>.Success(all);
    }

    public async Task<Result<IReadOnlyDictionary<string, IReadOnlyCollection<string>>>> GetUserValuesAsync(
        Guid keycloakUserId, CancellationToken ct)
    {
        var values = await Db.UserScopeValues
            .Where(v => v.KeycloakUserId == keycloakUserId)
            .Select(v => new { v.Scope!.Key, v.Value })
            .ToListAsync(ct);
        var grouped = values.GroupBy(v => v.Key, StringComparer.Ordinal)
            .ToDictionary(g => g.Key, g => (IReadOnlyCollection<string>)g.Select(v => v.Value).ToArray(),
                StringComparer.Ordinal);
        return Result<IReadOnlyDictionary<string, IReadOnlyCollection<string>>>.Success(grouped);
    }

    public async Task<Result> SetUserValuesAsync(Guid keycloakUserId, SetScopeValuesRequest request,
        CancellationToken ct)
    {
        var scope = await Db.ScopeDefinitions.SingleOrDefaultAsync(s => s.Key == request.Key, ct);
        if (scope is null)
            return Error.NotFound("scope.not_found", $"No scope has key {Quote(request.Key)}.");
        if (!scope.IsActive)
            return Error.Conflict("scope.inactive", "The scope no longer accepts new values.");

        var current = await Db.UserScopeValues
            .Where(v => v.KeycloakUserId == keycloakUserId && v.ScopeId == scope.Id).ToListAsync(ct);
        Db.UserScopeValues.RemoveRange(current);
        foreach (var value in request.Values.Distinct(StringComparer.Ordinal))
            Db.UserScopeValues.Add(new UserScopeValue
            {
                KeycloakUserId = keycloakUserId,
                ScopeId = scope.Id,
                Value = value,
                CreatedAt = Now,
                CreatedBy = ActorSub,
            });

        Audit("scope.user-values", "user", keycloakUserId, new { scope.Key, request.Values });
        return await SaveAsync(ct);
    }
}
