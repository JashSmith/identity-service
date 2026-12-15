using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Identity.Contracts.Mail;
using Identity.Contracts.Settings;
using Identity.Contracts.Tenancy;

namespace Identity.Setup;

/// <summary>Values the setup wizard collects; validated here, never trusted from the browser alone.</summary>
public sealed record OrganizationRequest(
    string? Name,
    string? Realm,
    string? AdminUsername,
    string? AdminPassword,
    string? LoginTheme,
    string[]? Features = null,
    SmtpSetup? Smtp = null);

/// <summary>The features the wizard asks about. Each one changes what the organization gets at creation.</summary>
public static class SetupFeatures
{
    public const string Sms = "sms";
    public const string Email = "email";
    public const string Ldap = "ldap";
    public static readonly string[] All = [Sms, Email, Ldap];
}

public sealed record SetupResult(bool Success, string? Error = null, string? TenantId = null);

/// <summary>
/// Creates the first organization. It is the only component that holds master-realm credentials, so the
/// gateway and the console never see them (the recorded architecture decision).
/// </summary>
public sealed partial class RealmProvisioner(HttpClient http, SetupOptions options, ILogger<RealmProvisioner> logger)
{
    public const string GatewayAdminClient = "identity-gateway-admin";
    public const string GatewayClient = "identity-gateway";

    [GeneratedRegex("^[a-z0-9][a-z0-9._-]{1,49}$")]
    private static partial Regex RealmPattern();

    public static string? Validate(OrganizationRequest request, IReadOnlyCollection<string> themes)
    {
        if (string.IsNullOrWhiteSpace(request.Name) || request.Name.Trim().Length < 2 || request.Name.Trim().Length > 100)
            return "نام سازمان باید بین ۲ تا ۱۰۰ نویسه باشد.";
        if (string.IsNullOrWhiteSpace(request.Realm) || !RealmPattern().IsMatch(request.Realm.Trim()))
            return "شناسه سازمان باید ۲ تا ۵۰ نویسه باشد و با حرف یا رقم انگلیسی شروع شود؛ فقط حرف کوچک انگلیسی، رقم، نقطه، خط تیره و زیرخط مجاز است.";
        if (request.Realm.Trim() is "master")
            return "شناسه master برای سازمان مجاز نیست.";
        if (string.IsNullOrWhiteSpace(request.AdminUsername) || request.AdminUsername.Trim().Length < 3)
            return "نام کاربری مدیر باید دست‌کم ۳ نویسه باشد.";
        if (string.IsNullOrWhiteSpace(request.AdminPassword) || request.AdminPassword.Length < 8)
            return "رمز عبور مدیر باید دست‌کم ۸ نویسه باشد.";
        if (themes.Count > 0 && !themes.Contains(request.LoginTheme ?? ""))
            return "قالب صفحه ورود انتخاب‌شده نصب نیست.";

        var features = request.Features ?? [];
        if (features.Any(f => !SetupFeatures.All.Contains(f)))
            return "امکانات انتخاب‌شده معتبر نیست.";
        if (features.Contains(SetupFeatures.Email))
            return ValidateSmtp(request.Smtp);
        return null;
    }

    /// <summary>The mail server is only checked when the organization uses email.</summary>
    public static string? ValidateSmtp(SmtpSetup? smtp)
    {
        if (smtp is null) return "برای ایمیل، تنظیمات سرور ارسال را کامل کنید.";
        if (string.IsNullOrWhiteSpace(smtp.Host) || smtp.Host.Trim().Length > 200)
            return "آدرس سرور ایمیل را وارد کنید.";
        var port = smtp.Port ?? 587;
        if (port is < 1 or > 65535)
            return "درگاه سرور ایمیل باید بین ۱ تا ۶۵۵۳۵ باشد.";
        if (string.IsNullOrWhiteSpace(smtp.From) || !smtp.From.Contains('@', StringComparison.Ordinal) || smtp.From.Trim().Length > 200)
            return "نشانی فرستنده ایمیل معتبر نیست.";
        if (!string.IsNullOrWhiteSpace(smtp.Security) && SmtpProbe.Normalize(smtp.Security) != smtp.Security.Trim().ToLowerInvariant())
            return "نوع رمزنگاری ایمیل معتبر نیست.";
        return null;
    }

    public static string SuggestRealm(string? name)
    {
        if (string.IsNullOrWhiteSpace(name)) return "";
        var slug = name.Trim().ToLowerInvariant()
            .Replace(' ', '-')
            .Replace('‌', '-');
        slug = Regex.Replace(slug, "[^a-z0-9._-]", "");
        slug = Regex.Replace(slug, "-{2,}", "-").Trim('-', '.', '_');
        return slug.Length > 50 ? slug[..50] : slug;
    }

    /// <summary>Realms that already exist in Keycloak, so an installation can keep its organizations.</summary>
    public async Task<IReadOnlyList<string>> ListExistingRealmsAsync(CancellationToken ct)
    {
        var token = await MasterTokenAsync(ct);
        if (token is null) return [];
        using var request = new HttpRequestMessage(HttpMethod.Get, "admin/realms");
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        using var response = await http.SendAsync(request, ct);
        if (!response.IsSuccessStatusCode) return [];
        var realms = await response.Content.ReadFromJsonAsync<JsonElement>(ct);
        return realms.ValueKind == JsonValueKind.Array
            ? realms.EnumerateArray()
                .Select(r => r.TryGetProperty("realm", out var name) ? name.GetString() : null)
                .Where(r => !string.IsNullOrWhiteSpace(r) && r != "master")
                .Select(r => r!)
                .Order(StringComparer.OrdinalIgnoreCase)
                .ToArray()
            : [];
    }

    /// <summary>
    /// Connects an organization that already exists (for example a realm created before the setup wizard existed).
    /// Its gateway client secrets are reset to the configured ones, so the gateway can manage it again.
    /// </summary>
    public async Task<SetupResult> AdoptAsync(string? realmName, CancellationToken ct)
    {
        var realm = realmName?.Trim() ?? "";
        if (!RealmPattern().IsMatch(realm) || realm == "master")
            return new SetupResult(false, "شناسه سازمان نامعتبر است.");

        var token = await MasterTokenAsync(ct);
        if (token is null) return new SetupResult(false, "ورود به Keycloak با حساب مدیر کل انجام نشد.");

        var realmResponse = await GetAsync($"admin/realms/{Uri.EscapeDataString(realm)}", token, ct);
        if (!realmResponse.IsSuccess) return realmResponse.Error!;
        var displayName = realmResponse.Body.TryGetProperty("displayName", out var dn) && dn.ValueKind == JsonValueKind.String
            ? dn.GetString() ?? realm : realm;
        var theme = realmResponse.Body.TryGetProperty("loginTheme", out var lt) && lt.ValueKind == JsonValueKind.String
            ? lt.GetString() : null;

        foreach (var (clientId, secret) in new[]
                 {
                     (GatewayAdminClient, options.GatewayAdminClientSecret),
                     (GatewayClient, options.GatewayClientSecret),
                 })
        {
            if (string.IsNullOrWhiteSpace(secret))
                return new SetupResult(false, "کلید سرویس درگاه تنظیم نشده است؛ به مدیر سامانه اطلاع دهید.");
            var clients = await GetAsync($"admin/realms/{Uri.EscapeDataString(realm)}/clients?clientId={Uri.EscapeDataString(clientId)}", token, ct);
            if (!clients.IsSuccess) return clients.Error!;
            var client = clients.Body.EnumerateArray().FirstOrDefault();
            if (client.ValueKind != JsonValueKind.Object)
                return new SetupResult(false, $"این سازمان کلاینت {clientId} را ندارد و با این سامانه ساخته نشده است.");
            var id = client.TryGetProperty("id", out var uuid) ? uuid.GetString() : null;
            if (id is null) return new SetupResult(false, "کلاینت سرویس درگاه در این سازمان پیدا نشد.");
            using var update = new HttpRequestMessage(HttpMethod.Put, $"admin/realms/{Uri.EscapeDataString(realm)}/clients/{Uri.EscapeDataString(id)}")
            {
                Content = JsonContent.Create(new { secret }),
            };
            update.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
            using var updated = await http.SendAsync(update, ct);
            if (!updated.IsSuccessStatusCode)
                return new SetupResult(false, $"به‌روزرسانی کلاینت {clientId} ناموفق بود (HTTP {(int)updated.StatusCode}).");
        }

        TenantStore.Add(options.TenantStorePath, new StoredTenant
        {
            Id = realm,
            DisplayName = displayName,
            Realm = realm,
            AdminClientSecret = options.GatewayAdminClientSecret,
            ClientSecret = options.GatewayClientSecret,
            LoginTheme = theme,
        });
        logger.LogInformation("Existing organization {Realm} connected during first-run setup", realm);
        return new SetupResult(true, TenantId: realm);
    }

    private async Task<(bool IsSuccess, JsonElement Body, SetupResult? Error)> GetAsync(string path, string token, CancellationToken ct)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, path);
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        using var response = await http.SendAsync(request, ct);
        if (!response.IsSuccessStatusCode)
            return (false, default, new SetupResult(false, $"خواندن تنظیمات سازمان ناموفق بود (HTTP {(int)response.StatusCode})."));
        return (true, await response.Content.ReadFromJsonAsync<JsonElement>(ct), null);
    }

    public async Task<SetupResult> CreateAsync(OrganizationRequest request, CancellationToken ct)
    {
        var themes = options.LoginThemes.ToArray();
        if (Validate(request, themes) is { } invalid) return new SetupResult(false, invalid);

        var name = request.Name!.Trim();
        var realmName = request.Realm!.Trim();
        var username = request.AdminUsername!.Trim();
        var password = request.AdminPassword!;
        var theme = string.IsNullOrWhiteSpace(request.LoginTheme) ? themes.FirstOrDefault() ?? "" : request.LoginTheme;
        var features = (request.Features ?? []).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal).ToArray();
        var smtp = features.Contains(SetupFeatures.Email)
            ? new StoredSmtp(request.Smtp!.Host!.Trim(), request.Smtp.Port ?? 587, request.Smtp.From!.Trim(),
                string.IsNullOrWhiteSpace(request.Smtp.Username) ? null : request.Smtp.Username.Trim(),
                string.IsNullOrWhiteSpace(request.Smtp.Password) ? null : request.Smtp.Password,
                SmtpProbe.Normalize(request.Smtp.Security))
            : null;

        var token = await MasterTokenAsync(ct);
        if (token is null) return new SetupResult(false, "ورود به Keycloak با حساب مدیر کل انجام نشد. رمز مدیر کل را بررسی کنید.");

        using var realmRequest = new HttpRequestMessage(HttpMethod.Get, $"admin/realms/{Uri.EscapeDataString(realmName)}");
        realmRequest.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        using (var existing = await http.SendAsync(realmRequest, ct))
        {
            if (existing.IsSuccessStatusCode)
                return new SetupResult(false, "سازمانی با این شناسه از قبل وجود دارد. شناسه دیگری انتخاب کنید.");
            if (existing.StatusCode != HttpStatusCode.NotFound)
                return new SetupResult(false, $"بررسی سازمان موجود ناموفق بود (HTTP {(int)existing.StatusCode}).");
        }

        var adminSecret = Random(40);
        var gatewaySecret = Random(40);
        var realm = Render(realmName, name, username, password, theme, smtp, adminSecret, gatewaySecret);

        using var create = new HttpRequestMessage(HttpMethod.Post, "admin/realms") { Content = JsonContent.Create(realm) };
        create.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        using (var created = await http.SendAsync(create, ct))
        {
            if (!created.IsSuccessStatusCode)
            {
                var body = await created.Content.ReadAsStringAsync(ct);
                logger.LogWarning("Creating realm {Realm} failed with HTTP {Status}: {Body}", realmName, (int)created.StatusCode, body);
                return new SetupResult(false, $"ساخت سازمان ناموفق بود (HTTP {(int)created.StatusCode}).");
            }
        }

        TenantStore.Add(options.TenantStorePath, new StoredTenant
        {
            Id = realmName,
            DisplayName = name,
            Realm = realmName,
            AdminClientSecret = adminSecret,
            ClientSecret = gatewaySecret,
            LoginTheme = theme,
            Features = features,
            Smtp = smtp,
        });
        logger.LogInformation("Organization {Realm} created during first-run setup with features {Features}",
            realmName, string.Join(',', features));
        return new SetupResult(true, TenantId: realmName);
    }

    private async Task<string?> MasterTokenAsync(CancellationToken ct)
    {
        using var response = await http.PostAsync("realms/master/protocol/openid-connect/token",
            new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["grant_type"] = "password",
                ["client_id"] = "admin-cli",
                ["username"] = options.MasterUser,
                ["password"] = options.MasterPassword,
            }), ct);
        if (!response.IsSuccessStatusCode)
        {
            logger.LogWarning("Master sign-in failed with HTTP {Status}", (int)response.StatusCode);
            return null;
        }
        var json = await response.Content.ReadFromJsonAsync<JsonElement>(ct);
        return json.TryGetProperty("access_token", out var value) ? value.GetString() : null;
    }

    private static JsonObject Render(string realmName, string displayName, string username, string password, string theme,
        StoredSmtp? smtp, string adminSecret, string gatewaySecret)
    {
        using var stream = typeof(RealmProvisioner).Assembly.GetManifestResourceStream("tenant-realm-template.json")
                           ?? throw new InvalidOperationException("The realm template is not embedded.");
        var realm = JsonNode.Parse(stream)!.AsObject();
        realm["realm"] = realmName;
        realm["displayName"] = displayName;
        realm["enabled"] = true;
        if (!string.IsNullOrWhiteSpace(theme)) realm["loginTheme"] = theme;

        // Keycloak sends its own mail (password reset, email verification, one-time codes) through this server.
        if (smtp is not null)
        {
            realm["smtpServer"] = new JsonObject
            {
                ["host"] = smtp.Host,
                ["port"] = smtp.Port.ToString(),
                ["from"] = smtp.From,
                ["fromDisplayName"] = displayName,
                ["ssl"] = smtp.Security == "ssl" ? "true" : "false",
                ["starttls"] = smtp.Security == "starttls" ? "true" : "false",
                ["auth"] = smtp.Username is null ? "false" : "true",
                ["user"] = smtp.Username ?? "",
                ["password"] = smtp.Password ?? "",
            };
        }

        foreach (var client in realm["clients"]!.AsArray().Select(c => c!.AsObject()))
        {
            // Public clients (e.g. nexid-device) have no secret.
            if (client["publicClient"]?.GetValue<bool>() == true) continue;
            client["secret"] = client["clientId"]!.GetValue<string>() switch
            {
                GatewayAdminClient => adminSecret,
                GatewayClient => gatewaySecret,
                _ => throw new InvalidOperationException($"The template has an unexpected client '{client["clientId"]}'."),
            };
        }

        var admin = realm["users"]!.AsArray().Select(u => u!.AsObject()).Single(u => u["serviceAccountClientId"] is null);
        admin["username"] = username;
        admin["email"] = $"{username}@{realmName}.local";
        admin["credentials"] = new JsonArray(new JsonObject
        {
            ["type"] = "password",
            ["value"] = password,
            ["temporary"] = false,
        });
        admin["requiredActions"] = new JsonArray();
        return realm;
    }

    private static string Random(int length)
    {
        const string alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
        return string.Create(length, alphabet, (span, chars) =>
        {
            for (var i = 0; i < span.Length; i++) span[i] = chars[RandomNumberGenerator.GetInt32(chars.Length)];
        });
    }
}

/// <summary>Settings of the setup host (<c>Setup</c> section). The master password is a secret from Aspire.</summary>
public sealed class SetupOptions
{
    public string KeycloakBaseUrl { get; set; } = "http://localhost:18080";
    public string MasterUser { get; set; } = "admin";
    public string MasterPassword { get; set; } = "";
    public string TenantStorePath { get; set; } = "";
    public string ConsoleBaseUrl { get; set; } = "http://localhost:5090";
    /// <summary>Login page layouts the wizard offers; a comma-separated list of installed theme names.</summary>
    public string Themes { get; set; } = string.Join(',', LoginThemeCatalog.All.Select(t => t.Name));
    /// <summary>Secrets of the gateway's clients, used when an existing organization is adopted.</summary>
    public string GatewayAdminClientSecret { get; set; } = "";
    public string GatewayClientSecret { get; set; } = "";
    public IReadOnlyCollection<string> LoginThemes =>
        Themes.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
}
