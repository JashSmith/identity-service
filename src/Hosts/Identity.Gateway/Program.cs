using Nexid.Identity.Authentication.AspNetCore;
using Nexid.Identity.Authorization.AspNetCore;
using Microsoft.EntityFrameworkCore;
using Identity.Application.Authorization;
using Identity.Infrastructure.Persistence;
using Identity.Gateway;
using Identity.Application;
using Identity.Contracts;
using FluentValidation;
using Identity.Gateway.Errors;
using Scalar.AspNetCore;
using Identity.Gateway.Bootstrap;

var builder = WebApplication.CreateBuilder(args);
builder.AddServiceDefaults();
// The accepted issuer is the default organization's realm; with no organization yet the placeholder can never
// match a real token, because the services only start after the first-run setup created one.
var authority = builder.Configuration["Identity:Authority"]?.TrimEnd('/');
var audience = builder.Configuration["Identity:Audience"] ?? string.Empty;
var requireHttpsMetadata = builder.Configuration["Identity:RequireHttpsMetadata"] ?? "false";

if (builder.Environment.IsDevelopment())
{
    Microsoft.IdentityModel.Logging.IdentityModelEventSource.ShowPII = true;
}

builder.Services.AddSingleton(TimeProvider.System);
// Device agents authenticate with an mTLS client certificate; the handler validates it against idn_device_credential.
builder.Services.AddDeviceCertificateAuthentication();
// Request (but do not require) client certificates on TLS endpoints; the device policy enforces the presence.
builder.WebHost.ConfigureKestrel(kestrel => kestrel.ConfigureHttpsDefaults(https =>
    https.ClientCertificateMode = Microsoft.AspNetCore.Server.Kestrel.Https.ClientCertificateMode.AllowCertificate));
// One error contract: RFC 9457 problem details with a stable "code" (see Errors/ErrorResults).
builder.Services.AddProblemDetails();
builder.Services.AddExceptionHandler<Identity.Gateway.Errors.GlobalExceptionHandler>();
builder.Services.AddValidatorsFromAssemblyContaining<ProvisioningOrchestrator>(includeInternalTypes: true);
builder.Services.AddHttpContextAccessor();
builder.Services.AddHttpClient();

// Authorization store owned by this service: applications, permissions, roles, groups,
// claims and scopes. Users stay in Keycloak; only authorization data lives here.
var authorizationConnection = builder.Configuration["Database:ConnectionStrings:postgres"];
if (!string.IsNullOrWhiteSpace(authorizationConnection))
{
    builder.Services.AddDbContext<AuthorizationDbContext>(options => options.UseNpgsql(authorizationConnection));
    builder.Services.AddScoped<IAccessActor, HttpAccessActor>();
    builder.Services.AddAuthorizationUseCases();
    builder.Services.AddAuthorizationPersistence();
    // Outbox job worker: polls idn_job_outbox and runs registered IJobHandler implementations.
    builder.Services.AddHostedService<Identity.Infrastructure.Jobs.OutboxJobWorker>();
}
builder.Services.AddScoped<ICurrentUserContext, HttpCurrentUserContext>();
// One Keycloak realm per tenant (see Tenancy/Tenancy.cs); tokens of every tenant realm are accepted.
var tenantRegistry = new Identity.Gateway.Tenancy.TenantRegistry(builder.Configuration);
builder.Services.AddSingleton(tenantRegistry);
builder.Services.AddSingleton<ITenantContext, Identity.Gateway.Tenancy.HttpTenantContext>();
builder.Services.AddNexidAuthentication(options =>
{
    options.Authority = authority ?? (tenantRegistry.Default is { } defaultTenant
        ? tenantRegistry.Issuer(defaultTenant)
        : "http://127.0.0.1:9/realms/none");
    options.AdditionalAuthorities = tenantRegistry.All.Where(t => !ReferenceEquals(t, tenantRegistry.Default))
        .Select(tenantRegistry.Issuer).ToArray();
    options.Audience = audience;
    options.RequireHttpsMetadata = bool.TryParse(requireHttpsMetadata, out var result) && result;
});
builder.Services.AddNexidAuthorization();
// Permission policies also read the authorization database: the user's access context is resolved for
// the token's sub and cached per authorization version. Token claims remain a second source for now.
builder.Services.AddSingleton<Microsoft.AspNetCore.Authorization.IAuthorizationHandler, DatabasePermissionHandler>();
builder.Services.AddGrpc();

builder.Services.Configure<Identity.Infrastructure.Keycloak.KeycloakOptions>(
    builder.Configuration.GetSection("Identity:KeycloakAdmin"));
builder.Services.AddSingleton<IAuditSink>(sp => new Identity.Infrastructure.NoopAuditSink());
builder.Services.AddSingleton<ICacheInvalidationService, Identity.Infrastructure.Redis.RedisCacheInvalidator>();

// Directory, user sessions, roles & permissions — Keycloak is source of truth
builder.Services.AddHttpClient<Identity.Infrastructure.Keycloak.KeycloakDirectoryAdapter>();
builder.Services.AddSingleton<IUserDirectory>(sp =>
    sp.GetRequiredService<Identity.Infrastructure.Keycloak.KeycloakDirectoryAdapter>());
builder.Services.AddSingleton<IUserSessionService>(sp =>
    sp.GetRequiredService<Identity.Infrastructure.Keycloak.KeycloakDirectoryAdapter>());
builder.Services.AddSingleton<IRoleDirectory>(sp =>
    sp.GetRequiredService<Identity.Infrastructure.Keycloak.KeycloakDirectoryAdapter>());
builder.Services.AddSingleton<IAdminGroupDirectory>(sp =>
    sp.GetRequiredService<Identity.Infrastructure.Keycloak.KeycloakDirectoryAdapter>());
// Applications and their permission catalog (clients and client roles in Keycloak).
builder.Services.AddHttpClient<Identity.Infrastructure.Keycloak.KeycloakApplicationCatalog>();
builder.Services.AddHttpClient<Identity.Infrastructure.Keycloak.KeycloakDeviceAdapter>();
builder.Services.AddTransient<Identity.Application.Devices.IDeviceFlowService>(sp =>
    sp.GetRequiredService<Identity.Infrastructure.Keycloak.KeycloakDeviceAdapter>());
builder.Services.AddTransient<Identity.Application.Permissions.IApplicationCatalog>(sp =>
    sp.GetRequiredService<Identity.Infrastructure.Keycloak.KeycloakApplicationCatalog>());
builder.Services.AddTransient<Identity.Application.Permissions.IPermissionCatalog>(sp =>
    sp.GetRequiredService<Identity.Infrastructure.Keycloak.KeycloakApplicationCatalog>());
builder.Services.AddTransient<Identity.Application.Permissions.IApplicationLoginPages>(sp =>
    sp.GetRequiredService<Identity.Infrastructure.Keycloak.KeycloakApplicationCatalog>());
builder.Services.AddTransient<Identity.Application.Permissions.IApplicationLogoutSettings>(sp =>
    sp.GetRequiredService<Identity.Infrastructure.Keycloak.KeycloakApplicationCatalog>());
// Applications and permission names still live in Keycloak; this copies the ones a role needs into the
// authorization database, so role and claim checks read the database only.
builder.Services.AddScoped<Identity.Application.Permissions.IPermissionCatalogSync,
    Identity.Infrastructure.Keycloak.KeycloakPermissionCatalogSync>();

// Dynamic roles/scope infrastructure
builder.Services.AddMemoryCache();
// Shared L2 cache (Redis) so multiple gateway replicas invalidate each other's registry copies.
var redisConfig = builder.Configuration["Identity:Redis:Configuration"];
if (!string.IsNullOrWhiteSpace(redisConfig))
    builder.Services.AddStackExchangeRedisCache(o => o.Configuration = redisConfig);
builder.Services.ConfigureHttpJsonOptions(o => o.SerializerOptions.Converters.Add(new ScopeDictionaryConverter()));
builder.Services.Configure<ScopedAccessOptions>(
    builder.Configuration.GetSection("Identity:ScopedAccess"));
builder.Services.AddSingleton<IScopedAccessSerializer, ScopedAccessSerializer>();
builder.Services
    .AddSingleton<Identity.Application.Scope.IScopeValueValidator,
        Identity.Application.Scope.DefaultScopeValueValidator>();
builder.Services.AddSingleton<Identity.Application.Scope.IScopeValueValidatorRegistry,
    Identity.Application.Scope.ScopeValueValidatorRegistry>();
// Scopes live in the authorization database, so the validator (and the lookup it uses) is scoped.
builder.Services.AddScoped<Identity.Application.Scope.ScopeAssignmentValidator>();
// The stores are registered by AddAuthorizationPersistence().
builder.Services.AddSingleton(TimeProvider.System);
builder.Services.AddSingleton<Identity.Infrastructure.Keycloak.KeycloakAdminTokenCache>();
builder.Services.AddHttpClient<Identity.Infrastructure.Keycloak.KeycloakAdminTokenProvider>();
builder.Services.AddHttpClient<Identity.Infrastructure.Keycloak.KeycloakUserProvisioner>();
builder.Services.AddSingleton<IUserProvisioningService>(sp =>
    sp.GetRequiredService<Identity.Infrastructure.Keycloak.KeycloakUserProvisioner>());
builder.Services.Configure<Identity.Infrastructure.Keycloak.AdminConsoleClientOptions>(
    builder.Configuration.GetSection("Identity:AdminConsole"));
builder.Services.AddHttpClient<Identity.Infrastructure.Keycloak.KeycloakAdminConsoleClient>();
builder.Services.AddHttpClient<Identity.Infrastructure.Keycloak.KeycloakScheduleAuthenticatorSetup>();
builder.Services.AddHttpClient<Identity.Infrastructure.Keycloak.KeycloakEventsListenerSetup>();
builder.Services.AddHttpClient<Identity.Infrastructure.Keycloak.KeycloakDeviceClientSetup>();
builder.Services.AddHttpClient<Identity.Infrastructure.Keycloak.KeycloakAuthSettingsAdapter>();
builder.Services.AddSingleton<Identity.Application.Settings.IAuthSettingsService>(sp =>
    sp.GetRequiredService<Identity.Infrastructure.Keycloak.KeycloakAuthSettingsAdapter>());
// SMS: providers (Kavenegar, development) behind Identity.Application.Sms; settings in realm attributes.
Identity.Infrastructure.Sms.SmsServiceCollectionExtensions.AddBuiltInSmsProviders(builder.Services);
Identity.Infrastructure.Devices.CertificateAuthorityExtensions.AddBuiltInCertificateAuthorities(builder.Services);
builder.Services.AddHttpClient<Identity.Infrastructure.Keycloak.KeycloakSmsSettingsStore>();
builder.Services.AddSingleton<Identity.Application.Sms.ISmsSettingsStore>(sp =>
    sp.GetRequiredService<Identity.Infrastructure.Keycloak.KeycloakSmsSettingsStore>());
builder.Services.AddSingleton<Identity.Application.Sms.SmsService>();
// SMS sign-in: Keycloak's Nexid authenticators make and check the codes; the gateway delivers them (SmsLoginEndpoints).
builder.Services.AddHttpClient<Identity.Infrastructure.Keycloak.KeycloakSmsLoginSettingsStore>();
builder.Services.AddSingleton<Identity.Application.Sms.ISmsLoginSettingsStore>(sp =>
    sp.GetRequiredService<Identity.Infrastructure.Keycloak.KeycloakSmsLoginSettingsStore>());
builder.Services.AddHttpClient<Identity.Infrastructure.Keycloak.KeycloakSmsLoginFlowSetup>();
builder.Services.AddSingleton<Identity.Application.Sms.ISmsLoginFlows>(sp =>
    sp.GetRequiredService<Identity.Infrastructure.Keycloak.KeycloakSmsLoginFlowSetup>());
builder.Services.AddSingleton<Identity.Application.Sms.SmsLoginService>();
builder.Services.Configure<Identity.Gateway.SmsLoginHookOptions>(builder.Configuration.GetSection("Identity:SmsLogin"));
builder.Services.AddHttpClient<Identity.Infrastructure.Keycloak.KeycloakAuditAdapter>();
builder.Services.AddSingleton<Identity.Application.Audit.IAuditEventReader>(sp =>
    sp.GetRequiredService<Identity.Infrastructure.Keycloak.KeycloakAuditAdapter>());
builder.Services.AddSingleton<Identity.Application.Audit.AuditService>();
builder.Services.AddHttpClient<Identity.Infrastructure.Keycloak.KeycloakAccessScheduleStore>();
// Schedules read the business roles, which live in the authorization database, so the store is scoped.
builder.Services.AddScoped<Identity.Application.Schedules.IAccessScheduleStore>(sp =>
    sp.GetRequiredService<Identity.Infrastructure.Keycloak.KeycloakAccessScheduleStore>());
builder.Services.AddSingleton(builder.Configuration.GetSection("Identity:Schedules").Get<Identity.Application.Schedules.AccessScheduleOptions>()
    ?? new Identity.Application.Schedules.AccessScheduleOptions());
builder.Services.AddSingleton(TimeProvider.System);
builder.Services.AddScoped<Identity.Application.Schedules.AccessScheduleService>();
builder.Services.AddHttpClient<Identity.Infrastructure.Keycloak.KeycloakUserLifecycleAdapter>();
builder.Services.AddSingleton<IUserLifecycleService>(sp =>
    sp.GetRequiredService<Identity.Infrastructure.Keycloak.KeycloakUserLifecycleAdapter>());
builder.Services.AddScoped<ProvisioningOrchestrator>(sp =>
    new ProvisioningOrchestrator(
        sp.GetRequiredService<IUserProvisioningService>(),
        sp.GetRequiredService<IScopedAccessStore>(),
        sp.GetRequiredService<IBusinessRoleStore>(),
        sp.GetRequiredService<IUserRoleMapping>(),
        sp.GetRequiredService<Identity.Application.Scope.ScopeAssignmentValidator>(),
        sp.GetRequiredService<IUserProfileRequirements>(),
        sp.GetRequiredService<DelegationGuard>(),
        sp.GetRequiredService<Identity.Application.Scope.IScopeDefinitionLookup>()));
builder.Services.AddScoped<ICurrentAdministrator, HttpCurrentAdministrator>();
builder.Services.AddScoped<DelegationGuard>();
// Singleton so the cached required-profile attributes are shared by every endpoint and the
// orchestrator; AddHttpClient alone would register it transient and defeat the cache.
builder.Services.AddSingleton<Identity.Infrastructure.Keycloak.KeycloakUserProfileHardening>(sp =>
    new Identity.Infrastructure.Keycloak.KeycloakUserProfileHardening(
        sp.GetRequiredService<IHttpClientFactory>()
            .CreateClient(nameof(Identity.Infrastructure.Keycloak.KeycloakUserProfileHardening)),
        Microsoft.Extensions.Options.Options.Create(
            sp.GetRequiredService<Microsoft.Extensions.Options.IOptions<Identity.Infrastructure.Keycloak.KeycloakOptions>>().Value),
        sp.GetRequiredService<Identity.Infrastructure.Keycloak.KeycloakAdminTokenProvider>(),
        sp.GetRequiredService<ILogger<Identity.Infrastructure.Keycloak.KeycloakUserProfileHardening>>()));
builder.Services.AddSingleton<IUserProfileRequirements>(sp =>
    sp.GetRequiredService<Identity.Infrastructure.Keycloak.KeycloakUserProfileHardening>());
builder.Services.AddTransient<Identity.Infrastructure.Keycloak.GatewayPermissionRegistrar>();
builder.Services.AddTransient<Identity.Gateway.Bootstrap.DatabasePermissionRegistrar>();


builder.Services.AddHealthChecks();
// Prepares Keycloak (scope registry, claim mappers, gateway permissions, super-admins) with retries;
// the gateway reports unhealthy until that has succeeded.
builder.Services.AddKeycloakBootstrap();

builder.Services.AddEndpointsApiExplorer();
builder.Services.AddOpenApi("v1", o =>
{
    o.AddDocumentTransformer((document, _, _) =>
    {
        document.Info.Title = "Identity Gateway";
        document.Info.Description =
            "Keycloak-centric gateway — auth proxy, directory, permissions, key lifecycle. " +
            "Present a Keycloak-issued JWT via the Bearer scheme below; privileged groups need the " +
            "matching Identity.* permission claims (e.g. identity.users.manage, identity.roles.manage).";
        var bearer = new Microsoft.OpenApi.OpenApiSecurityScheme
        {
            Type = Microsoft.OpenApi.SecuritySchemeType.Http,
            Scheme = "bearer",
            BearerFormat = "JWT",
            Description = "Keycloak-issued JWT"
        };
        var components = document.Components ?? new Microsoft.OpenApi.OpenApiComponents();
        document.Components = components;
        components.SecuritySchemes ??= new Dictionary<string, Microsoft.OpenApi.IOpenApiSecurityScheme>();
        components.SecuritySchemes["Bearer"] = bearer;
        document.Security =
        [
            new Microsoft.OpenApi.OpenApiSecurityRequirement
            {
                [new Microsoft.OpenApi.OpenApiSecuritySchemeReference("Bearer", document)] = []
            }
        ];
        return Task.CompletedTask;
    });
});

var app = builder.Build();
// Registered before everything else so no exception reaches the developer page, which would
// echo request headers (including bearer tokens) back to the caller.
app.UseExceptionHandler();
app.UseStatusCodePages();
app.MapDefaultEndpoints();
if (app.Environment.IsDevelopment())
{
    // Scalar reads the Microsoft.OpenApi document at /openapi/v1.json — full interactive UI
    // with "Try it" requests against every REST group.
    app.MapScalarApiReference(options => options
        .WithTitle("Identity Gateway")
        .WithOpenApiRoutePattern("/openapi/v1.json")
        .AddPreferredSecuritySchemes(["Bearer"]));
}

app.MapOpenApi();
// No HTTPS endpoint exists in Development/compose (plain HTTP on 5080), so a redirect here would 307 every request.
if (!app.Environment.IsDevelopment()) app.UseHttpsRedirection();
app.UseMiddleware<Identity.Gateway.Tenancy.TenantResolutionMiddleware>();
app.UseAuthentication();
app.UseMiddleware<Identity.Gateway.Tenancy.TenantIssuerMiddleware>();
app.UseAuthorization();
// Liveness = the process answers. Readiness (/health, ServiceDefaults) also waits for the Keycloak bootstrap; mixing
// the two made Aspire report the gateway unhealthy for the whole bootstrap.
app.MapHealthChecks("/health/live", new Microsoft.AspNetCore.Diagnostics.HealthChecks.HealthCheckOptions
{
    Predicate = check => check.Tags.Contains("live"),
});
app.MapHealthChecks("/health/ready");
app.MapOidcProxy();
app.MapGet("/api/identity/me", (ICurrentUserContext current) =>
        current.UserId is null
            ? Results.Unauthorized()
            : Results.Ok(
                new { current.UserId, current.Username, current.Roles, current.Permissions, current.SessionId }))
    .RequireAuthorization()
    .WithTags("Users")
    .WithName("Me")
    .Produces<object>(200);
app.MapAuth();
app.MapUsers();
app.MapUserManagement();
app.MapUserLifecycle();
app.MapSchedules();
app.MapSettings();
app.MapAudit();
app.MapSms();
app.MapSmsLogin();
app.MapDevices();
app.MapEvents();
app.MapPolicy();
app.MapEndpoints();
app.MapAd();
app.MapGet("/api/identity/tenants", (Identity.Gateway.Tenancy.TenantRegistry tenants) =>
        Results.Ok(tenants.All.Select(tenants.ToDto).ToArray()))
    .RequireAuthorization(IamPermissions.SystemRead).WithTags("Tenants").WithName("ListTenants")
    .Produces<Identity.Gateway.Tenancy.TenantDto[]>(200);
app.MapBusinessRoles();
app.MapScopeAdmin();
app.MapClaims();
app.MapAccessContext();
app.MapPermissions();
app.MapGrpcService<Nexid.Identity.Grpc.IdentityGrpcService>();
// Unknown API routes answer with a 404 problem.
app.MapFallback("/api/{**path}", () =>
    Error.NotFound("route.not_found", "No API endpoint matches this path.").ToProblem());
app.Run();

public partial class Program;