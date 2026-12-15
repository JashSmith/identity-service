using Identity.Admin.Components.Layout;
using Identity.Admin.Services;
using Microsoft.Extensions.DependencyInjection;

namespace Identity.Admin.Tests;

/// <summary>The menu shows a section only to administrators holding its read permission (permission state).</summary>
public sealed class NavMenuTests : BunitContext
{
    private IRenderedComponent<NavMenu> RenderAs(params string[] permissions)
    {
        Services.AddScoped<ConsoleAccess>(_ => new FixedAccess(permissions));
        var auth = AddAuthorization();
        auth.SetAuthorized("admin");
        return Render<NavMenu>();
    }

    /// <summary>The menu reads permissions from the access context, so the test fixes that set.</summary>
    private sealed class FixedAccess(params string[] permissions) : ConsoleAccess(null!, null)
    {
        public override Task<IReadOnlySet<string>> GetPermissionsAsync() =>
            Task.FromResult<IReadOnlySet<string>>(permissions.ToHashSet(StringComparer.Ordinal));
    }

    private static string[] Links(IRenderedComponent<NavMenu> menu) =>
        menu.FindAll("a.av-nav__link").Select(a => a.GetAttribute("href")!).ToArray();

    [Fact]
    public void Administrator_without_permissions_sees_only_the_dashboard()
    {
        var menu = RenderAs();

        Assert.Equal(["/"], Links(menu));
        Assert.Empty(menu.FindAll(".av-nav__title"));
    }

    [Fact]
    public void Each_read_permission_reveals_its_section_and_group()
    {
        var menu = RenderAs(Permissions.UsersRead, Permissions.SettingsRead);

        Assert.Equal(["/", "/users", "/policy", "/settings", "/endpoints"], Links(menu));
        Assert.Equal(["هویت و دسترسی", "سیاست‌ها", "سامانه"], menu.FindAll(".av-nav__title").Select(t => t.TextContent));
    }

    [Fact]
    public void Super_admin_sees_every_section()
    {
        var menu = RenderAs(Permissions.UsersRead, Permissions.RolesRead, Permissions.ScopesRead, Permissions.ApplicationsRead,
            Permissions.SchedulesRead, Permissions.SettingsRead, Permissions.SystemRead);

        Assert.Equal(["/", "/users", "/roles", "/scopes", "/claims", "/applications", "/schedules", "/policy", "/settings", "/tenants", "/endpoints"], Links(menu));
        Assert.NotNull(menu.Find("nav[aria-label]"));
    }

    [Fact]
    public void Anonymous_visitor_sees_no_menu()
    {
        Services.AddScoped<ConsoleAccess>(_ => new FixedAccess());
        AddAuthorization();

        var menu = Render<NavMenu>();

        Assert.Empty(menu.FindAll("nav"));
    }
}
