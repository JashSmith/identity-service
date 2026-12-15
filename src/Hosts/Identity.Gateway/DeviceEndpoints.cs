using System.Security.Claims;
using Identity.Application;
using Identity.Application.Devices;
using Identity.Contracts.Devices;
using Identity.Domain.Entities.Devices;
using Identity.Gateway.Errors;
using Identity.Gateway.Tenancy;

namespace Identity.Gateway;

public static class DeviceEndpoints
{
    public static IEndpointRouteBuilder MapDevices(this IEndpointRouteBuilder app)
    {
        var g = app.MapGroup("/api/identity/devices").WithTags("Devices");

        g.MapPost("/authorize", async (DeviceAuthorizeRequest body, IDeviceFlowService flow, ITenantContext tenantCtx, TenantRegistry tenants, CancellationToken ct) =>
        {
            if (!tenants.TryGet(tenantCtx.TenantId, out var tenant) || tenant is null)
                return Error.Validation("tenant.unknown", "Tenant not configured.").ToProblem();
            var clientId = string.IsNullOrWhiteSpace(body.ClientId) ? "nexid-device" : body.ClientId;
            var result = await flow.StartAsync(tenant.Realm, clientId, body.Scope, ct);
            return result.ToHttpResult(r => Results.Ok(r));
        })
        .WithName("DeviceAuthorize")
        .Produces<DeviceAuthorizationResponse>(200).ProducesProblem(400).ProducesProblem(502);

        g.MapPost("/token", async (DeviceTokenRequest body, IDeviceFlowService flow, ITenantContext tenantCtx, TenantRegistry tenants, CancellationToken ct) =>
        {
            if (!tenants.TryGet(tenantCtx.TenantId, out var tenant) || tenant is null)
                return Error.Validation("tenant.unknown", "Tenant not configured.").ToProblem();
            var clientId = string.IsNullOrWhiteSpace(body.ClientId) ? "nexid-device" : body.ClientId;
            var result = await flow.PollTokenAsync(tenant.Realm, clientId, body.DeviceCode, ct);
            return result.ToHttpResult(r => Results.Ok(r));
        })
        .WithName("DeviceToken")
        .Produces<DeviceTokenResponse>(200).ProducesProblem(400).ProducesProblem(502);

        // The calling device, authenticated by its mTLS client certificate.
        g.MapGet("me", async (ClaimsPrincipal user, IDeviceStore store, CancellationToken ct) =>
            {
                var idText = user.FindFirst(DeviceCertificateAuthenticationHandler.DeviceIdClaim)?.Value;
                if (!Guid.TryParse(idText, out var id)) return Results.Unauthorized();
                var result = await store.GetAsync(id, ct);
                return result.ToHttpResult(device => device is null ? Results.NotFound() : Results.Ok(device));
            })
            .RequireAuthorization(DeviceCertificateAuthenticationExtensions.Policy)
            .WithName("GetCurrentDevice")
            .Produces<Device>(200).ProducesProblem(401);

        g.MapGet("", async (IDeviceStore store, CancellationToken ct) =>
                (await store.ListAsync(ct)).ToHttpResult(list => Results.Ok(list)))
            .RequireAuthorization(IamPermissions.SettingsRead)
            .WithName("ListDevices")
            .Produces<IReadOnlyList<Device>>(200);

        g.MapPost("/credentials/{thumbprint}/revoke", async (string thumbprint, IDeviceStore store, CancellationToken ct) =>
                (await store.RevokeCredentialAsync(thumbprint, ct)).ToHttpResult(() => Results.NoContent()))
            .RequireAuthorization(IamPermissions.SettingsManage)
            .WithName("RevokeDeviceCredential")
            .Produces(204).ProducesProblem(404);

        return app;
    }
}

public sealed record DeviceAuthorizeRequest(string? ClientId = null, string? Scope = null);
public sealed record DeviceTokenRequest(string DeviceCode, string? ClientId = null);
