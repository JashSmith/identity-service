using Identity.Application;
using Identity.Application.Authorization;
using Identity.Contracts.Authorization;
using Identity.Domain.Entities.Access;
using Microsoft.EntityFrameworkCore;

namespace Identity.Infrastructure.Persistence.Stores;

/// <inheritdoc />
internal sealed class PermissionStore(AuthorizationDbContext db, IAccessActor actor, TimeProvider clock)
    : StoreBase(db, actor, clock), IPermissionStore
{
    public async Task<Result<IReadOnlyCollection<AccessPermissionDto>>> ListAsync(string? applicationSlug,
        CancellationToken ct)
    {
        var query = Db.Permissions.Include(p => p.Application).AsQueryable();
        if (!string.IsNullOrWhiteSpace(applicationSlug))
            query = query.Where(p => p.Application!.Slug == applicationSlug);

        var items = await query
            .OrderBy(p => p.Application!.Slug).ThenBy(p => p.Name)
            .Select(p => new AccessPermissionDto(p.Id, p.ApplicationId, p.Application!.Slug, p.Name, p.Description,
                p.Section, p.Page, p.Action, p.IsDeprecated))
            .ToListAsync(ct);
        return Result<IReadOnlyCollection<AccessPermissionDto>>.Success(items);
    }

    public async Task<Result<PermissionSyncResult>> RegisterAsync(RegisterPermissionsRequest request,
        CancellationToken ct)
    {
        var application = await Db.Applications.SingleOrDefaultAsync(a => a.Slug == request.ApplicationSlug, ct);
        if (application is null)
            return Error.NotFound("application.not_found", $"No application has slug {Quote(request.ApplicationSlug)}.");

        var declared = request.Permissions.ToHashSet(StringComparer.Ordinal);
        var stored = await Db.Permissions.Where(p => p.ApplicationId == application.Id).ToListAsync(ct);
        var added = 0;
        var deprecated = 0;
        var unchanged = 0;

        foreach (var permission in stored)
        {
            var shouldDeprecate = !declared.Contains(permission.Name);
            if (permission.IsDeprecated == shouldDeprecate)
            {
                unchanged++;
                continue;
            }

            permission.IsDeprecated = shouldDeprecate;
            if (shouldDeprecate) deprecated++;
            else added++;
        }

        foreach (var name in declared.Except(stored.Select(p => p.Name), StringComparer.Ordinal))
        {
            Db.Permissions.Add(NewPermission(application.Id, name));
            added++;
        }

        Audit("permission.register", "application", application.Id,
            new { Declared = declared.Count, Added = added, Deprecated = deprecated });
        var saved = await SaveAsync(ct);
        return saved.IsSuccess
            ? Result<PermissionSyncResult>.Success(new PermissionSyncResult(added, deprecated, unchanged))
            : Result<PermissionSyncResult>.Failure(saved.Error!);
    }

    /// <summary>
    /// Builds a permission from its name. <c>App:Module:Resource:Action</c>, <c>App.Module.Resource.Action</c>
    /// and <c>Section.Page.Action</c> are all understood; the last segment is the action.
    /// </summary>
    internal static Permission NewPermission(Guid applicationId, string name)
    {
        var parts = name.Split([':', '.'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        var action = parts.Length > 0 ? parts[^1] : name;
        var page = parts.Length > 1 ? parts[^2] : null;
        var section = parts.Length > 2 ? parts[^3] : null;
        return new Permission
        {
            ApplicationId = applicationId,
            Name = name,
            Action = action,
            Page = page,
            Section = section,
        };
    }
}
