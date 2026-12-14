using System.Text.Json;
using Identity.Admin.Components.Pages.Settings;
using Identity.Admin.Services;
using Identity.Contracts;

namespace Identity.Admin.Tests;

/// <summary>The email tab: the realm's SMTP server, a write-only password and a connection test.</summary>
public sealed class EmailSettingsTests : ConsoleTestContext
{
    private static readonly EmailSettingsDto Stored = new(true, "smtp.example.com", 587, "no-reply@example.com",
        "شرکت الف", "mailer", "**********", "starttls");

    private void EmailGateway(EmailSettingsDto? settings = null) =>
        Gateway.Json("GET api/identity/settings/email", settings ?? Stored);

    private IRenderedComponent<EmailSettings> Tab(bool canManage = true) =>
        Render<EmailSettings>(p => p.Add(c => c.CanManage, canManage));

    [Fact]
    public void The_form_shows_the_stored_server_and_hides_the_password()
    {
        SignIn(Permissions.SettingsRead, Permissions.SettingsManage);
        EmailGateway();

        var tab = Tab();

        tab.WaitForAssertion(() => Assert.Equal("smtp.example.com", tab.Find("#email-host").GetAttribute("value")));
        Assert.Equal("no-reply@example.com", tab.Find("#email-from").GetAttribute("value"));
        Assert.Equal("", tab.Find("input[type=password]").GetAttribute("value") ?? "");
        Assert.Contains("رمز ذخیره شده است", tab.Markup);
    }

    [Fact]
    public void Saving_sends_the_mask_back_for_an_untouched_password()
    {
        SignIn(Permissions.SettingsRead, Permissions.SettingsManage);
        EmailGateway();
        Gateway.Json("PUT api/identity/settings/email", Stored);
        var tab = Tab();
        tab.WaitForAssertion(() => Assert.NotEmpty(tab.FindAll("button[name=email-save]")));

        tab.Find("button[name=email-save]").Click();

        tab.WaitForAssertion(() => Assert.Contains(Gateway.Requests, r => r.Route == "PUT api/identity/settings/email"));
        using var body = JsonDocument.Parse(Gateway.Requests.Single(r => r.Route == "PUT api/identity/settings/email").Body!);
        Assert.Equal("smtp.example.com", body.RootElement.GetProperty("host").GetString());
        Assert.Equal("**********", body.RootElement.GetProperty("password").GetString());
        Assert.True(body.RootElement.GetProperty("enabled").GetBoolean());
    }

    [Fact]
    public void The_connection_test_posts_the_form_to_the_gateway()
    {
        SignIn(Permissions.SettingsRead, Permissions.SettingsManage);
        EmailGateway();
        Gateway.Json("POST api/identity/settings/email/test", new { success = true });
        var tab = Tab();
        tab.WaitForAssertion(() => Assert.NotEmpty(tab.FindAll("button[name=email-test]")));

        tab.Find("button[name=email-test]").Click();

        tab.WaitForAssertion(() => Assert.Contains(Gateway.Requests, r => r.Route == "POST api/identity/settings/email/test"));
    }

    [Fact]
    public void Readers_see_the_settings_but_get_no_buttons()
    {
        SignIn(Permissions.SettingsRead);
        EmailGateway();

        var tab = Tab(canManage: false);

        tab.WaitForAssertion(() => Assert.Equal("smtp.example.com", tab.Find("#email-host").GetAttribute("value")));
        Assert.Empty(tab.FindAll("button[name=email-save]"));
        Assert.Empty(tab.FindAll("button[name=email-test]"));
    }

    [Fact]
    public void A_gateway_failure_offers_a_retry()
    {
        SignIn(Permissions.SettingsRead);
        Gateway.Problem("GET api/identity/settings/email", System.Net.HttpStatusCode.ServiceUnavailable);

        var tab = Tab(canManage: false);

        tab.WaitForAssertion(() => Assert.Contains("تنظیمات ایمیل خوانده نشد", tab.Markup));
    }
}
