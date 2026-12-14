using Identity.Application;
using Identity.Application.Authorization;
using Identity.Contracts.Authorization;
using Identity.Domain.Entities.Access;
using Microsoft.EntityFrameworkCore;

namespace Identity.Infrastructure.Persistence.Stores;

/// <inheritdoc />
internal sealed class ClaimStore(AuthorizationDbContext db, IAccessActor actor, TimeProvider clock)
    : StoreBase(db, actor, clock), IClaimStore
{
    public async Task<Result<IReadOnlyCollection<AccessClaimDto>>> ListAsync(CancellationToken ct)
    {
        var items = await Db.ClaimDefinitions.OrderBy(c => c.Key)
            .Select(c => new AccessClaimDto(c.Id, c.Key, c.ValueType, c.Description, c.IsActive))
            .ToListAsync(ct);
        return Result<IReadOnlyCollection<AccessClaimDto>>.Success(items);
    }

    public async Task<Result<AccessClaimDto>> CreateAsync(CreateAccessClaimRequest request, CancellationToken ct)
    {
        if (await Db.ClaimDefinitions.AnyAsync(c => c.Key == request.Key, ct))
            return Error.Conflict("claim.already_exists", $"A claim named {Quote(request.Key)} exists.");

        var claim = new ClaimDefinition
        {
            Key = request.Key, ValueType = request.ValueType, Description = request.Description,
        };
        Db.ClaimDefinitions.Add(claim);
        Audit("claim.create", "claim", claim.Id, new { claim.Key, claim.ValueType });
        var saved = await SaveAsync(Error.Conflict("claim.already_exists", $"A claim named {Quote(request.Key)} exists."), ct);
        return saved.IsSuccess
            ? Result<AccessClaimDto>.Success(new AccessClaimDto(claim.Id, claim.Key, claim.ValueType, claim.Description,
                claim.IsActive))
            : Result<AccessClaimDto>.Failure(saved.Error!);
    }

    public async Task<Result> DeleteAsync(Guid id, CancellationToken ct)
    {
        var claim = await Db.ClaimDefinitions.SingleOrDefaultAsync(c => c.Id == id, ct);
        if (claim is null) return Error.NotFound("claim.not_found", "No claim has this id.");

        Db.ClaimDefinitions.Remove(claim);
        Audit("claim.delete", "claim", id, new { claim.Key });
        return await SaveAsync(ct);
    }

    public async Task<Result<IReadOnlyDictionary<string, IReadOnlyCollection<string>>>> GetUserValuesAsync(
        Guid keycloakUserId, CancellationToken ct)
    {
        var values = await Db.UserClaimValues
            .Where(c => c.KeycloakUserId == keycloakUserId)
            .Select(c => new { c.ClaimDefinition!.Key, c.Value })
            .ToListAsync(ct);
        return Result<IReadOnlyDictionary<string, IReadOnlyCollection<string>>>.Success(
            Group(values.Select(v => (v.Key, v.Value))));
    }

    public async Task<Result> SetUserValuesAsync(Guid keycloakUserId, SetClaimValuesRequest request,
        CancellationToken ct)
    {
        var claim = await Db.ClaimDefinitions.SingleOrDefaultAsync(c => c.Key == request.Key, ct);
        if (claim is null)
            return Error.NotFound("claim.not_found", $"No claim has key {Quote(request.Key)}.");

        var current = await Db.UserClaimValues
            .Where(c => c.KeycloakUserId == keycloakUserId && c.ClaimDefinitionId == claim.Id).ToListAsync(ct);
        Db.UserClaimValues.RemoveRange(current);
        foreach (var value in request.Values.Distinct(StringComparer.Ordinal))
            Db.UserClaimValues.Add(new UserClaimValue
            {
                KeycloakUserId = keycloakUserId,
                ClaimDefinitionId = claim.Id,
                Value = value,
                CreatedAt = Now,
                CreatedBy = ActorSub,
            });

        Audit("claim.user-values", "user", keycloakUserId, new { claim.Key, request.Values });
        return await SaveAsync(ct);
    }

    public async Task<Result> SetRoleValuesAsync(Guid roleId, SetClaimValuesRequest request, CancellationToken ct)
    {
        var claim = await Db.ClaimDefinitions.SingleOrDefaultAsync(c => c.Key == request.Key, ct);
        if (claim is null)
            return Error.NotFound("claim.not_found", $"No claim has key {Quote(request.Key)}.");
        if (!await Db.Roles.AnyAsync(r => r.Id == roleId, ct))
            return Error.NotFound("role.not_found", "No role has this id.");

        var current = await Db.RoleClaimValues
            .Where(c => c.RoleId == roleId && c.ClaimDefinitionId == claim.Id).ToListAsync(ct);
        Db.RoleClaimValues.RemoveRange(current);
        foreach (var value in request.Values.Distinct(StringComparer.Ordinal))
            Db.RoleClaimValues.Add(new RoleClaimValue
            {
                RoleId = roleId,
                ClaimDefinitionId = claim.Id,
                Value = value,
                CreatedAt = Now,
                CreatedBy = ActorSub,
            });

        Audit("claim.role-values", "role", roleId, new { claim.Key, request.Values });
        return await SaveAsync(ct);
    }

    private static IReadOnlyDictionary<string, IReadOnlyCollection<string>> Group(
        IEnumerable<(string Key, string Value)> values) =>
        values.GroupBy(v => v.Key, StringComparer.Ordinal)
            .ToDictionary(g => g.Key, g => (IReadOnlyCollection<string>)g.Select(v => v.Value).ToArray(),
                StringComparer.Ordinal);
}
