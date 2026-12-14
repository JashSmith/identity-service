using Identity.Application;
using Identity.Application.Authorization;
using Identity.Contracts.Authorization;
using Identity.Domain.Entities.Access;
using Microsoft.EntityFrameworkCore;

namespace Identity.Infrastructure.Persistence.Stores;

/// <inheritdoc />
internal sealed class GroupStore(AuthorizationDbContext db, IAccessActor actor, TimeProvider clock)
    : StoreBase(db, actor, clock), IGroupStore
{
    public async Task<Result<IReadOnlyCollection<AccessGroupDto>>> ListAsync(CancellationToken ct)
    {
        var items = await Db.Groups
            .OrderBy(g => g.Name)
            .Select(g => new AccessGroupDto(g.Id, g.Name, g.Description, g.ParentId, g.Roles.Count,
                Db.UserGroups.Count(u => u.GroupId == g.Id)))
            .ToListAsync(ct);
        return Result<IReadOnlyCollection<AccessGroupDto>>.Success(items);
    }

    public async Task<Result<AccessGroupDetailDto>> GetAsync(Guid id, CancellationToken ct) =>
        await DetailAsync(id, ct) is { } detail
            ? Result<AccessGroupDetailDto>.Success(detail)
            : Error.NotFound("group.not_found", "No group has this id.");

    public async Task<Result<AccessGroupDetailDto>> CreateAsync(CreateAccessGroupRequest request, CancellationToken ct)
    {
        if (await Db.Groups.AnyAsync(g => g.Name == request.Name, ct))
            return Error.Conflict("group.already_exists", $"A group named {Quote(request.Name)} exists.");
        if (request.ParentId is { } parentId && !await Db.Groups.AnyAsync(g => g.Id == parentId, ct))
            return Error.NotFound("group.parent_not_found", "The parent group does not exist.");

        var roles = await RolesAsync(request.Roles, ct);
        if (roles.Error is not null) return roles.Error;

        var group = new Group { Name = request.Name, Description = request.Description, ParentId = request.ParentId };
        foreach (var role in roles.Value)
            group.Roles.Add(new GroupRole
            {
                GroupId = group.Id, RoleId = role.Id, CreatedAt = Now, CreatedBy = ActorSub,
            });
        Db.Groups.Add(group);
        Audit("group.create", "group", group.Id, new { group.Name, Roles = request.Roles });

        var saved = await SaveAsync(Error.Conflict("group.already_exists", $"A group named {Quote(request.Name)} exists."), ct);
        if (!saved.IsSuccess) return saved.Error!;
        return Result<AccessGroupDetailDto>.Success((await DetailAsync(group.Id, ct))!);
    }

    public async Task<Result> UpdateAsync(Guid id, UpdateAccessGroupRequest request, CancellationToken ct)
    {
        var group = await Db.Groups.SingleOrDefaultAsync(g => g.Id == id, ct);
        if (group is null) return Error.NotFound("group.not_found", "No group has this id.");

        if (request.Name is { } name && name != group.Name)
        {
            if (await Db.Groups.AnyAsync(g => g.Name == name && g.Id != id, ct))
                return Error.Conflict("group.already_exists", $"A group named {Quote(name)} exists.");
            group.Name = name;
        }

        if (request.Description is not null) group.Description = request.Description;
        if (request.ParentId != group.ParentId)
        {
            if (request.ParentId is { } parentId)
            {
                if (parentId == id) return Error.Validation("group.parent_invalid", "A group cannot be its own parent.");
                if (!await Db.Groups.AnyAsync(g => g.Id == parentId, ct))
                    return Error.NotFound("group.parent_not_found", "The parent group does not exist.");
                if (await IsDescendantAsync(parentId, id, ct))
                    return Error.Validation("group.parent_invalid", "The parent is a child of this group.");
            }

            group.ParentId = request.ParentId;
        }

        Audit("group.update", "group", id, new { group.Name, group.ParentId });
        return await SaveAsync(ct);
    }

    public async Task<Result> DeleteAsync(Guid id, CancellationToken ct)
    {
        var group = await Db.Groups.SingleOrDefaultAsync(g => g.Id == id, ct);
        if (group is null) return Error.NotFound("group.not_found", "No group has this id.");
        if (await Db.Groups.AnyAsync(g => g.ParentId == id, ct))
            return Error.Conflict("group.has_children", "The group still has child groups.");
        if (await Db.UserGroups.AnyAsync(u => u.GroupId == id, ct))
            return Error.Conflict("group.has_members", "The group still has members.");

        Db.Groups.Remove(group);
        Audit("group.delete", "group", id, new { group.Name });
        return await SaveAsync(ct);
    }

    public async Task<Result> SetRolesAsync(Guid id, IReadOnlyCollection<string> roles, CancellationToken ct)
    {
        var group = await Db.Groups.Include(g => g.Roles).SingleOrDefaultAsync(g => g.Id == id, ct);
        if (group is null) return Error.NotFound("group.not_found", "No group has this id.");

        var resolved = await RolesAsync(roles, ct);
        if (resolved.Error is not null) return resolved.Error;
        var wanted = resolved.Value.Select(r => r.Id).ToHashSet();

        foreach (var link in group.Roles.Where(l => !wanted.Contains(l.RoleId)).ToArray())
            group.Roles.Remove(link);
        var present = group.Roles.Select(l => l.RoleId).ToHashSet();
        foreach (var roleId in wanted.Where(rid => !present.Contains(rid)))
            group.Roles.Add(new GroupRole
            {
                GroupId = id, RoleId = roleId, CreatedAt = Now, CreatedBy = ActorSub,
            });

        Audit("group.roles", "group", id, new { Roles = roles });
        return await SaveAsync(ct);
    }

    public async Task<Result> AddMemberAsync(Guid groupId, Guid keycloakUserId, CancellationToken ct)
    {
        if (!await Db.Groups.AnyAsync(g => g.Id == groupId, ct))
            return Error.NotFound("group.not_found", "No group has this id.");
        if (await Db.UserGroups.AnyAsync(u => u.GroupId == groupId && u.KeycloakUserId == keycloakUserId, ct))
            return Result.Success();

        Db.UserGroups.Add(new UserGroupAssignment
        {
            GroupId = groupId, KeycloakUserId = keycloakUserId, CreatedAt = Now, CreatedBy = ActorSub,
        });
        Audit("group.member-add", "user", keycloakUserId, new { GroupId = groupId });
        return await SaveAsync(ct);
    }

    public async Task<Result> RemoveMemberAsync(Guid groupId, Guid keycloakUserId, CancellationToken ct)
    {
        var link = await Db.UserGroups.SingleOrDefaultAsync(
            u => u.GroupId == groupId && u.KeycloakUserId == keycloakUserId, ct);
        if (link is null) return Error.NotFound("group.member_not_found", "The user is not a member of the group.");

        Db.UserGroups.Remove(link);
        Audit("group.member-remove", "user", keycloakUserId, new { GroupId = groupId });
        return await SaveAsync(ct);
    }

    /// <summary>True when <paramref name="candidate"/> is below <paramref name="groupId"/> in the tree.</summary>
    private async Task<bool> IsDescendantAsync(Guid candidate, Guid groupId, CancellationToken ct)
    {
        var parents = await Db.Groups.ToDictionaryAsync(g => g.Id, g => g.ParentId, ct);
        var visited = new HashSet<Guid>();
        for (var current = candidate; visited.Add(current);)
        {
            if (current == groupId) return true;
            if (!parents.TryGetValue(current, out var parent) || parent is not { } next) return false;
            current = next;
        }

        return false;
    }

    private async Task<Result<IReadOnlyCollection<Role>>> RolesAsync(IReadOnlyCollection<string>? names,
        CancellationToken ct)
    {
        var wanted = (names ?? []).ToHashSet(StringComparer.Ordinal);
        if (wanted.Count == 0) return Result<IReadOnlyCollection<Role>>.Success([]);
        var roles = await Db.Roles.Where(r => wanted.Contains(r.Name)).ToListAsync(ct);
        var missing = wanted.Except(roles.Select(r => r.Name), StringComparer.Ordinal).ToArray();
        return missing.Length > 0
            ? Error.Validation("role.not_found", $"Unknown roles: {string.Join(", ", missing)}.",
                new Dictionary<string, string[]> { ["roles"] = missing })
            : Result<IReadOnlyCollection<Role>>.Success(roles);
    }

    private async Task<AccessGroupDetailDto?> DetailAsync(Guid id, CancellationToken ct)
    {
        var group = await Db.Groups.Include(g => g.Roles).SingleOrDefaultAsync(g => g.Id == id, ct);
        if (group is null) return null;

        var roleIds = group.Roles.Select(r => r.RoleId).ToArray();
        var roles = await Db.Roles.Where(r => roleIds.Contains(r.Id)).OrderBy(r => r.Name)
            .Select(r => r.Name).ToListAsync(ct);
        var members = await Db.UserGroups.Where(u => u.GroupId == id).OrderBy(u => u.KeycloakUserId)
            .Select(u => u.KeycloakUserId).ToListAsync(ct);
        var children = await Db.Groups.Where(g => g.ParentId == id).OrderBy(g => g.Name)
            .Select(g => g.Id).ToListAsync(ct);

        return new AccessGroupDetailDto(group.Id, group.Name, group.Description, group.ParentId, roles, members, children);
    }
}
