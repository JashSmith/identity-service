using System.Text.Json;

namespace Identity.Contracts.Tenancy;

/// <summary>
/// One organization created during the first-run setup (one Keycloak realm). The client secrets are generated
/// when the organization is created and kept in a local file that only the services read. This file is a
/// development convenience: in production the same values come from a secret store.
/// </summary>
public sealed record StoredTenant
{
    public string Id { get; init; } = "";
    public string DisplayName { get; init; } = "";
    public string Realm { get; init; } = "";
    public string AdminClientSecret { get; init; } = "";
    public string ClientSecret { get; init; } = "";
    public string? LoginTheme { get; init; }
    /// <summary>Features chosen in the first-run wizard: <c>sms</c>, <c>email</c>, <c>ldap</c>.</summary>
    public string[]? Features { get; init; }
    /// <summary>The organization's outgoing mail server, when <c>email</c> is one of the features.</summary>
    public StoredSmtp? Smtp { get; init; }
}

/// <summary>Outgoing mail server of one organization. It also goes into the organization's Keycloak realm.</summary>
public sealed record StoredSmtp(string Host, int Port, string From, string? Username = null, string? Password = null, string Security = "starttls");

/// <summary>
/// The tenant file shared by the setup service, the gateway and the console. Reads are tolerant: a missing or
/// broken file means "no organization yet", which sends the setup service into first-run mode.
/// </summary>
public static class TenantStore
{
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web) { WriteIndented = true };

    /// <summary>Fallback location when no host passes <c>Identity:TenantStore:Path</c>.</summary>
    public static string DefaultPath() => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "nexid", "tenants.json");

    public static string ResolvePath(string? configured) =>
        string.IsNullOrWhiteSpace(configured) ? DefaultPath() : configured;

    public static IReadOnlyList<StoredTenant> Read(string? path)
    {
        var file = ResolvePath(path);
        try
        {
            if (!File.Exists(file)) return [];
            var tenants = JsonSerializer.Deserialize<List<StoredTenant>>(File.ReadAllText(file), Json);
            return tenants?.Where(t => !string.IsNullOrWhiteSpace(t.Id) && !string.IsNullOrWhiteSpace(t.Realm)).ToArray() ?? [];
        }
        catch (Exception ex) when (ex is IOException or JsonException or UnauthorizedAccessException)
        {
            // A half-written file must not stop the services; setup rewrites it atomically.
            return [];
        }
    }

    public static void Write(string? path, IEnumerable<StoredTenant> tenants)
    {
        var file = ResolvePath(path);
        var folder = Path.GetDirectoryName(file);
        if (!string.IsNullOrEmpty(folder)) Directory.CreateDirectory(folder);

        var temp = file + ".tmp";
        File.WriteAllText(temp, JsonSerializer.Serialize(tenants.ToArray(), Json));
        if (!OperatingSystem.IsWindows())
            File.SetUnixFileMode(temp, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        File.Move(temp, file, overwrite: true);
    }

    public static void Add(string? path, StoredTenant tenant)
    {
        var tenants = Read(path).Where(t => !string.Equals(t.Id, tenant.Id, StringComparison.OrdinalIgnoreCase)).ToList();
        tenants.Add(tenant);
        Write(path, tenants);
    }
}
