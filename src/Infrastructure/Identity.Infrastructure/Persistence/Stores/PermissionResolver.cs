using Identity.Application;
using Identity.Application.Permissions;
using Identity.Domain.Entities.Access;
using Microsoft.EntityFrameworkCore;

namespace Identity.Infrastructure.Persistence.Stores;

/// <summary>
/// Resolves permission names against the database. Names the database does not know yet are first copied
/// from the Keycloak application catalog (<see cref="IPermissionCatalogSync"/>), so a permission created in
/// the console can be assigned to a role at once.
/// </summary>
internal static class PermissionResolver
{
    public static async Task<Result<IReadOnlyCollection<Permission>>> ResolveAsync(AuthorizationDbContext db,
        IPermissionCatalogSync? catalogSync, IReadOnlyCollection<string> names, CancellationToken ct)
    {
        var wanted = names.ToHashSet(StringComparer.Ordinal);
        if (wanted.Count == 0) return Result<IReadOnlyCollection<Permission>>.Success([]);

        var permissions = await LoadAsync(db, wanted, ct);
        var missing = wanted.Except(permissions.Select(p => p.Name), StringComparer.Ordinal).ToArray();
        if (missing.Length > 0 && catalogSync is not null)
        {
            // A full name is {application}:{Module}:{Resource}:{Action}; the first segment names the application.
            foreach (var group in missing.GroupBy(Name => Name.Split(':')[0], StringComparer.Ordinal))
            {
                var synced = await catalogSync.EnsureAsync(group.Key, group.ToArray(), ct);
                if (!synced.IsSuccess) return synced.Error!;
            }
            permissions = await LoadAsync(db, wanted, ct);
            missing = wanted.Except(permissions.Select(p => p.Name), StringComparer.Ordinal).ToArray();
        }

        return missing.Length > 0
            ? Error.Validation("permission.not_found", $"Unknown permissions: {string.Join(", ", missing)}.",
                new Dictionary<string, string[]> { ["permissions"] = missing })
            : Result<IReadOnlyCollection<Permission>>.Success(permissions);
    }

    private static Task<List<Permission>> LoadAsync(AuthorizationDbContext db, HashSet<string> wanted, CancellationToken ct) =>
        db.Permissions.Where(p => wanted.Contains(p.Name)).ToListAsync(ct);
}
