using Identity.Contracts.Mail;
using Identity.Contracts.Tenancy;
using Identity.Setup;

namespace Identity.Setup.Tests;

public sealed class TenantStoreTests : IDisposable
{
    private readonly string _folder = Path.Combine(Path.GetTempPath(), "nexid-tests-" + Guid.NewGuid().ToString("N"));

    private string Path_ => Path.Combine(_folder, "tenants.json");

    public void Dispose()
    {
        if (Directory.Exists(_folder)) Directory.Delete(_folder, recursive: true);
    }

    private static StoredTenant Tenant(string id, string? theme = "nexid") => new()
    {
        Id = id,
        DisplayName = "شرکت " + id,
        Realm = id,
        AdminClientSecret = "admin-secret",
        ClientSecret = "client-secret",
        LoginTheme = theme,
        Features = ["email"],
        Smtp = new StoredSmtp("smtp.example.com", 587, "no-reply@example.com", "mailer", "mail-secret", "starttls"),
    };

    [Fact]
    public void Read_returns_no_organization_when_the_file_does_not_exist()
    {
        Assert.Empty(TenantStore.Read(Path_));
        Assert.False(File.Exists(Path_));
    }

    [Fact]
    public void Write_then_read_keeps_every_field()
    {
        TenantStore.Write(Path_, [Tenant("company-a")]);

        var tenant = Assert.Single(TenantStore.Read(Path_));
        Assert.Equal("company-a", tenant.Id);
        Assert.Equal("شرکت company-a", tenant.DisplayName);
        Assert.Equal("company-a", tenant.Realm);
        Assert.Equal("admin-secret", tenant.AdminClientSecret);
        Assert.Equal("client-secret", tenant.ClientSecret);
        Assert.Equal("nexid", tenant.LoginTheme);
    }

    [Fact]
    public void Write_then_read_keeps_the_features_and_the_mail_server()
    {
        TenantStore.Write(Path_, [Tenant("company-a")]);

        var tenant = Assert.Single(TenantStore.Read(Path_));
        Assert.Equal(["email"], tenant.Features!);
        var smtp = Assert.IsType<StoredSmtp>(tenant.Smtp);
        Assert.Equal("smtp.example.com", smtp.Host);
        Assert.Equal(587, smtp.Port);
        Assert.Equal("no-reply@example.com", smtp.From);
        Assert.Equal("mailer", smtp.Username);
        Assert.Equal("mail-secret", smtp.Password);
        Assert.Equal("starttls", smtp.Security);
    }

    [Fact]
    public void An_organization_without_features_reads_back_with_none()
    {
        Directory.CreateDirectory(_folder);
        File.WriteAllText(Path_, """[{ "id": "company-a", "realm": "company-a" }]""");

        var tenant = Assert.Single(TenantStore.Read(Path_));
        Assert.Null(tenant.Features);
        Assert.Null(tenant.Smtp);
    }

    [Fact]
    public void Write_creates_the_folder_of_a_new_store()
    {
        var nested = Path.Combine(_folder, "a", "b", "tenants.json");
        TenantStore.Write(nested, [Tenant("company-a")]);

        Assert.True(File.Exists(nested));
    }

    [Fact]
    public void Write_replaces_the_file_and_leaves_no_temporary_file()
    {
        TenantStore.Write(Path_, [Tenant("first")]);
        TenantStore.Write(Path_, [Tenant("second")]);

        var tenant = Assert.Single(TenantStore.Read(Path_));
        Assert.Equal("second", tenant.Id);
        Assert.False(File.Exists(Path_ + ".tmp"));
    }

    [Fact]
    public void Write_keeps_the_file_readable_by_the_owner_only()
    {
        if (OperatingSystem.IsWindows()) return;

        TenantStore.Write(Path_, [Tenant("company-a")]);

        Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(Path_));
    }

    [Fact]
    public void Read_treats_a_broken_file_as_no_organization()
    {
        Directory.CreateDirectory(_folder);
        File.WriteAllText(Path_, "{ \"this is not\": a list");

        Assert.Empty(TenantStore.Read(Path_));
    }

    [Fact]
    public void Read_skips_entries_without_id_or_realm()
    {
        Directory.CreateDirectory(_folder);
        File.WriteAllText(Path_, """
            [
              { "id": "company-a", "realm": "company-a" },
              { "id": "", "realm": "no-id" },
              { "id": "no-realm", "realm": "" }
            ]
            """);

        var tenant = Assert.Single(TenantStore.Read(Path_));
        Assert.Equal("company-a", tenant.Id);
    }

    [Fact]
    public void Add_appends_to_the_existing_organizations()
    {
        TenantStore.Add(Path_, Tenant("first"));
        TenantStore.Add(Path_, Tenant("second"));

        Assert.Equal(["first", "second"], TenantStore.Read(Path_).Select(t => t.Id));
    }

    [Fact]
    public void Add_replaces_an_organization_with_the_same_id_whatever_the_case()
    {
        TenantStore.Add(Path_, Tenant("company-a"));
        TenantStore.Add(Path_, Tenant("COMPANY-A") with { DisplayName = "new name" });

        var tenant = Assert.Single(TenantStore.Read(Path_));
        Assert.Equal("COMPANY-A", tenant.Id);
        Assert.Equal("new name", tenant.DisplayName);
    }

    [Fact]
    public void Add_keeps_the_other_organizations_when_it_replaces_one()
    {
        TenantStore.Add(Path_, Tenant("first"));
        TenantStore.Add(Path_, Tenant("second"));
        TenantStore.Add(Path_, Tenant("first") with { DisplayName = "new name" });

        var tenants = TenantStore.Read(Path_);
        Assert.Equal(2, tenants.Count);
        Assert.Equal(["first", "second"], tenants.Select(t => t.Id).Order());
        Assert.Equal("new name", tenants.Single(t => t.Id == "first").DisplayName);
    }

    [Fact]
    public void ResolvePath_falls_back_to_the_default_location()
    {
        Assert.Equal(TenantStore.DefaultPath(), TenantStore.ResolvePath(null));
        Assert.Equal(TenantStore.DefaultPath(), TenantStore.ResolvePath("   "));
        Assert.Equal(Path_, TenantStore.ResolvePath(Path_));
    }
}

public sealed class SetupWizardValidationTests
{
    private static readonly string[] Themes = ["nexid", "nexid-minimal"];

    private static OrganizationRequest Request(
        string? name = "شرکت الف",
        string? realm = "company-a",
        string? username = "admin",
        string? password = "secret123",
        string? theme = "nexid",
        string[]? features = null,
        SmtpSetup? smtp = null) => new(name, realm, username, password, theme, features, smtp);

    private static SmtpSetup Mail(string? host = "smtp.example.com", int? port = 587, string? from = "no-reply@example.com",
        string? security = "starttls") => new(host, port, from, null, null, security);

    [Fact]
    public void A_complete_request_is_valid()
    {
        Assert.Null(RealmProvisioner.Validate(Request(), Themes));
    }

    [Theory]
    [InlineData("")]
    [InlineData(" ")]
    [InlineData("ا")]
    public void The_organization_name_needs_at_least_two_characters(string name)
    {
        Assert.NotNull(RealmProvisioner.Validate(Request(name: name), Themes));
    }

    [Fact]
    public void The_organization_name_cannot_be_longer_than_100_characters()
    {
        Assert.Null(RealmProvisioner.Validate(Request(name: new string('ا', 100)), Themes));
        Assert.NotNull(RealmProvisioner.Validate(Request(name: new string('ا', 101)), Themes));
    }

    [Theory]
    [InlineData("company-a")]
    [InlineData("company.a")]
    [InlineData("company_a")]
    [InlineData("company1")]
    [InlineData("ab")]
    public void A_technical_realm_id_is_accepted(string realm)
    {
        Assert.Null(RealmProvisioner.Validate(Request(realm: realm), Themes));
    }

    [Theory]
    [InlineData("")]
    [InlineData("a")]
    [InlineData("Company")]
    [InlineData("company a")]
    [InlineData("-company")]
    [InlineData("شرکت")]
    [InlineData("company#a")]
    public void A_bad_technical_realm_id_is_refused(string realm)
    {
        Assert.NotNull(RealmProvisioner.Validate(Request(realm: realm), Themes));
    }

    [Fact]
    public void A_realm_id_longer_than_50_characters_is_refused()
    {
        Assert.Null(RealmProvisioner.Validate(Request(realm: "a" + new string('b', 48)), Themes));
        Assert.NotNull(RealmProvisioner.Validate(Request(realm: "a" + new string('b', 50)), Themes));
    }

    [Fact]
    public void The_master_realm_id_belongs_to_keycloak()
    {
        Assert.NotNull(RealmProvisioner.Validate(Request(realm: "master"), Themes));
    }

    [Fact]
    public void The_administrator_name_needs_three_characters()
    {
        Assert.NotNull(RealmProvisioner.Validate(Request(username: "ab"), Themes));
        Assert.Null(RealmProvisioner.Validate(Request(username: "abc"), Themes));
    }

    [Fact]
    public void The_administrator_password_needs_eight_characters()
    {
        Assert.NotNull(RealmProvisioner.Validate(Request(password: "1234567"), Themes));
        Assert.Null(RealmProvisioner.Validate(Request(password: "12345678"), Themes));
    }

    [Fact]
    public void A_login_theme_that_is_not_installed_is_refused()
    {
        Assert.NotNull(RealmProvisioner.Validate(Request(theme: "unknown-theme"), Themes));
    }

    [Fact]
    public void Any_theme_is_accepted_when_no_theme_is_installed()
    {
        Assert.Null(RealmProvisioner.Validate(Request(theme: "unknown-theme"), []));
    }

    [Fact]
    public void No_feature_is_a_valid_choice()
    {
        Assert.Null(RealmProvisioner.Validate(Request(features: []), Themes));
    }

    [Fact]
    public void Sms_and_directory_alone_are_valid_choices()
    {
        Assert.Null(RealmProvisioner.Validate(Request(features: [SetupFeatures.Sms, SetupFeatures.Ldap]), Themes));
    }

    [Fact]
    public void An_unknown_feature_is_refused()
    {
        Assert.NotNull(RealmProvisioner.Validate(Request(features: ["telepathy"]), Themes));
    }

    [Fact]
    public void Email_needs_a_mail_server()
    {
        Assert.NotNull(RealmProvisioner.Validate(Request(features: [SetupFeatures.Email], smtp: null), Themes));
    }

    [Fact]
    public void Email_with_a_complete_mail_server_is_valid()
    {
        Assert.Null(RealmProvisioner.Validate(Request(features: [SetupFeatures.Email], smtp: Mail()), Themes));
    }

    [Theory]
    [InlineData(null, 587, "no-reply@example.com", "starttls")]
    [InlineData(" ", 587, "no-reply@example.com", "starttls")]
    [InlineData("smtp.example.com", 0, "no-reply@example.com", "starttls")]
    [InlineData("smtp.example.com", 70000, "no-reply@example.com", "starttls")]
    [InlineData("smtp.example.com", 587, "no-reply", "starttls")]
    [InlineData("smtp.example.com", 587, "", "starttls")]
    [InlineData("smtp.example.com", 587, "no-reply@example.com", "rot13")]
    public void A_bad_mail_server_is_refused(string? host, int port, string? from, string security)
    {
        Assert.NotNull(RealmProvisioner.Validate(Request(features: [SetupFeatures.Email],
            smtp: new SmtpSetup(host, port, from, null, null, security)), Themes));
    }

    [Fact]
    public void A_mail_server_is_ignored_when_email_is_not_a_feature()
    {
        Assert.Null(RealmProvisioner.Validate(Request(features: [SetupFeatures.Sms], smtp: Mail(host: null)), Themes));
    }

    [Theory]
    [InlineData(null, "starttls")]
    [InlineData("", "starttls")]
    [InlineData("STARTTLS", "starttls")]
    [InlineData(" SSL ", "ssl")]
    [InlineData("none", "none")]
    [InlineData("rot13", "starttls")]
    public void An_unknown_encryption_falls_back_to_starttls(string? security, string expected)
    {
        Assert.Equal(expected, SmtpProbe.Normalize(security));
    }

    [Theory]
    [InlineData("Company A", "company-a")]
    [InlineData("  Company  A  ", "company-a")]
    [InlineData("شرکت الف", "")]
    [InlineData("", "")]
    [InlineData("ACME.Co", "acme.co")]
    public void SuggestRealm_makes_a_technical_id_from_a_name(string name, string expected)
    {
        Assert.Equal(expected, RealmProvisioner.SuggestRealm(name));
    }

    [Fact]
    public void SuggestRealm_shortens_a_long_name()
    {
        var slug = RealmProvisioner.SuggestRealm(new string('a', 80));

        Assert.Equal(50, slug.Length);
    }
}
