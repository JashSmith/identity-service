using Identity.Contracts.Mail;
using Identity.Contracts.Settings;
using Identity.Contracts.Tenancy;
using Identity.Setup;

var builder = WebApplication.CreateBuilder(args);

var options = new SetupOptions();
builder.Configuration.GetSection("Setup").Bind(options);
options.TenantStorePath = TenantStore.ResolvePath(
    builder.Configuration["Identity:TenantStore:Path"] ?? options.TenantStorePath);

builder.Services.AddSingleton(options);
builder.Services.AddHttpClient<RealmProvisioner>(client =>
{
    client.BaseAddress = new Uri(options.KeycloakBaseUrl.TrimEnd('/') + "/");
    client.Timeout = TimeSpan.FromSeconds(30);
});

var app = builder.Build();

app.UseDefaultFiles();
app.UseStaticFiles();

// The AppHost waits for this check: 503 means "no organization yet, complete the wizard".
app.MapGet("/health", (SetupOptions setup) =>
    TenantStore.Read(setup.TenantStorePath).Count > 0 ? Results.Ok("configured") : Results.StatusCode(503));

app.MapGet("/alive", () => Results.Ok("alive"));

app.MapGet("/api/setup/status", async (SetupOptions setup, RealmProvisioner provisioner, CancellationToken ct) =>
{
    var tenants = TenantStore.Read(setup.TenantStorePath);
    var configuredIds = tenants.Select(t => t.Id).ToHashSet(StringComparer.OrdinalIgnoreCase);
    var existing = tenants.Count == 0
        ? (await provisioner.ListExistingRealmsAsync(ct)).Where(r => !configuredIds.Contains(r)).ToArray()
        : [];
    return Results.Ok(new
    {
        configured = tenants.Count > 0,
        organizations = tenants.Select(t => new { t.Id, t.DisplayName }),
        existingRealms = existing,
        // One entry per installed layout: the wizard shows the label and the description of each.
        themes = setup.LoginThemes.Select(name => LoginThemeCatalog.Find(name)
            ?? new LoginThemeOption(name, name, "قالب نصب‌شده روی Keycloak.")),
        consoleUrl = setup.ConsoleBaseUrl,
    });
});

// Checks the mail server before the organization is created; nothing is sent.
app.MapPost("/api/setup/smtp/test", async (SmtpSetup smtp, CancellationToken ct) =>
{
    if (RealmProvisioner.ValidateSmtp(smtp) is { } invalid)
        return Results.BadRequest(new { error = invalid });
    var (ok, error) = await SmtpProbe.TestAsync(smtp, ct);
    return ok ? Results.Ok(new { ok }) : Results.BadRequest(new { error });
});

app.MapPost("/api/setup/adopt", async (AdoptRequest request, RealmProvisioner provisioner, CancellationToken ct) =>
{
    var result = await provisioner.AdoptAsync(request.Realm, ct);
    return result.Success
        ? Results.Ok(new { tenantId = result.TenantId })
        : Results.BadRequest(new { error = result.Error });
});

app.MapPost("/api/setup/organization", async (OrganizationRequest request, RealmProvisioner provisioner, CancellationToken ct) =>
{
    var result = await provisioner.CreateAsync(request, ct);
    return result.Success
        ? Results.Ok(new { tenantId = result.TenantId })
        : Results.BadRequest(new { error = result.Error });
});

app.Run();

public sealed record AdoptRequest(string? Realm);
