using Identity.Application;
using Identity.Application.Authorization;
using Identity.Contracts.Authorization;
using Identity.Domain.Entities.Access;
using Microsoft.EntityFrameworkCore;

namespace Identity.Infrastructure.Persistence.Stores;

/// <inheritdoc />
internal sealed class ApplicationStore(AuthorizationDbContext db, IAccessActor actor, TimeProvider clock)
    : StoreBase(db, actor, clock), IApplicationStore
{
    public async Task<Result<IReadOnlyCollection<AccessApplicationDto>>> ListAsync(CancellationToken ct)
    {
        var items = await Map(Db.Applications.OrderBy(a => a.Slug)).ToListAsync(ct);
        return Result<IReadOnlyCollection<AccessApplicationDto>>.Success(items);
    }

    public async Task<Result<AccessApplicationDto>> GetAsync(Guid id, CancellationToken ct)
    {
        var found = await Map(Db.Applications.Where(a => a.Id == id)).SingleOrDefaultAsync(ct);
        return found is null
            ? Error.NotFound("application.not_found", "No application has this id.")
            : Result<AccessApplicationDto>.Success(found);
    }

    public async Task<Result<AccessApplicationDto>> CreateAsync(CreateAccessApplicationRequest request,
        CancellationToken ct)
    {
        if (await Db.Applications.AnyAsync(a => a.Slug == request.Slug, ct))
            return Error.Conflict("application.slug_exists", $"An application with slug {Quote(request.Slug)} exists.");
        if (await Db.Applications.AnyAsync(a => a.KeycloakClientId == request.KeycloakClientId, ct))
            return Error.Conflict("application.client_exists", "This Keycloak client is already registered.");
        if (!Enum.TryParse<IdentityApplicationType>(request.Type, ignoreCase: false, out var type))
            return Error.Validation("application.type_invalid", "Type must be Service, Web or Mcp.");

        var application = new IdentityApplication
        {
            Slug = request.Slug,
            Name = request.Name,
            Description = request.Description,
            Type = type,
            KeycloakClientId = request.KeycloakClientId,
        };
        Db.Applications.Add(application);
        Audit("application.create", "application", application.Id, new { application.Slug, application.Type });
        var saved = await SaveAsync(
            Error.Conflict("application.slug_exists", $"An application with slug {Quote(request.Slug)} exists."), ct);
        return saved.IsSuccess
            ? Result<AccessApplicationDto>.Success(ToDto(application, 0))
            : Result<AccessApplicationDto>.Failure(saved.Error!);
    }

    public async Task<Result> SetActiveAsync(Guid id, bool isActive, CancellationToken ct)
    {
        var application = await Db.Applications.SingleOrDefaultAsync(a => a.Id == id, ct);
        if (application is null) return Error.NotFound("application.not_found", "No application has this id.");
        application.IsActive = isActive;
        Audit(isActive ? "application.activate" : "application.deactivate", "application", id);
        return await SaveAsync(ct);
    }

    private static IQueryable<AccessApplicationDto> Map(IQueryable<IdentityApplication> source) =>
        source.Select(a => new AccessApplicationDto(
            a.Id, a.Slug, a.Name, a.Description, a.Type.ToString(), a.KeycloakClientId, a.ClientSecretRef,
            a.IsActive, a.Permissions.Count(p => !p.IsDeprecated)));

    private static AccessApplicationDto ToDto(IdentityApplication a, int permissionCount) =>
        new(a.Id, a.Slug, a.Name, a.Description, a.Type.ToString(), a.KeycloakClientId, a.ClientSecretRef, a.IsActive,
            permissionCount);
}
