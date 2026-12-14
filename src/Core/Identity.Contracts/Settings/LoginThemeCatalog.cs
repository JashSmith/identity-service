namespace Identity.Contracts.Settings;

/// <summary>One login page layout an organization can choose (a Keycloak login theme in <c>keycloak/themes</c>).</summary>
public sealed record LoginThemeOption(string Name, string Label, string Description);

/// <summary>
/// The login page layouts this system ships. The setup wizard and the console's settings use this list, so a new
/// theme under <c>keycloak/themes</c> shows up in both places by adding one entry here.
/// </summary>
public static class LoginThemeCatalog
{
    public static IReadOnlyList<LoginThemeOption> All { get; } =
    [
        new("nexid", "نکسید (نقش ایرانی)",
            "کارت سفید روی پس‌زمینه با نقش هندسی ایرانی و رنگ سازمان. پیش‌فرض."),
        new("nexid-minimal", "ساده و روشن",
            "کارت بی‌حاشیه روی پس‌زمینه روشن، بدون نقش و سایه. مناسب سامانه‌های سازمانی آرام."),
        new("nexid-split", "دو ستونی با پنل برند",
            "پنل رنگی سازمان در یک سو و فرم ورود در سوی دیگر. در نمایشگر کوچک تک‌ستونی می‌شود."),
        new("nexid-gradient", "گرادیان رنگ سازمان",
            "پس‌زمینه گرادیانی از رنگ سازمان و کارت شیشه‌ای نیمه‌شفاف."),
    ];

    public static LoginThemeOption? Find(string? name) =>
        string.IsNullOrWhiteSpace(name)
            ? null
            : All.FirstOrDefault(t => string.Equals(t.Name, name.Trim(), StringComparison.OrdinalIgnoreCase));

    /// <summary>Label of a theme, or the raw theme name for a theme installed outside this system.</summary>
    public static string LabelOf(string? name) => Find(name)?.Label ?? name ?? "";
}
