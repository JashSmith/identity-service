# درگاه هویت نکسید (Identity Gateway)

درگاه هویت نکسید یک لایه .NET بدون پایگاه داده روی Keycloak است. Keycloak را از دید کاربران و مدیران پنهان می‌کند، ولی بیشتر امکاناتش را از طریق APIهای یکپارچه و یک کنسول مدیریت فارسی در اختیار سازمان می‌گذارد.

- [معرفی](#معرفی)
- [قابلیت‌ها](#قابلیتها)
- [معماری در یک نگاه](#معماری-در-یک-نگاه)
- [شروع سریع](#شروع-سریع)
- [کنسول مدیریت](#کنسول-مدیریت)
- [اتصال یک سرویس](#اتصال-یک-سرویس)
- [تست‌ها](#تستها)
- [افزودن سازمان جدید](#افزودن-سازمان-جدید)
- [مستندات بیشتر](#مستندات-بیشتر)
- [محدودیت‌های شناخته‌شده](#محدودیتهای-شناختهشده)

## معرفی

مدیر سیستم، مدیر فناوری یا مدیری که مدیریت بخشی از سازمان به او سپرده شده، از این سامانه برای این کارها استفاده می‌کند:

- تعریف اپلیکیشن‌ها و سرویس‌ها و دسترسی‌های هر کدام؛
- تعریف نقش‌های سازمانی و دادن دسترسی به آن‌ها به‌صورت درختی (اپلیکیشن ← ماژول ← منبع ← عمل)؛
- تعریف کاربر و محدود کردن او به بخشی از داده‌ها (مثلاً استان، شهر یا شعبه)؛
- تعیین برنامه زمانی هفتگی برای نقش، دسترسی یا کاربر؛
- مدیریت روش‌های ورود: ورود مستقیم، SSO با صفحه ورود اختصاصی هر اپلیکیشن، LDAP و Active Directory، ورود دومرحله‌ای.

همه داده‌ها در Keycloak ذخیره می‌شوند. درگاه پایگاه داده‌ای ندارد و Redis فقط نقش Cache را دارد.

## قابلیت‌ها

| قابلیت | توضیح |
|---|---|
| اپلیکیشن و دسترسی | هر اپلیکیشن یک Client در Keycloak است. دسترسی‌ها به شکل `App:Module:Resource:Action` نام‌گذاری می‌شوند و سرویس‌ها می‌توانند دسترسی‌های خود را خودکار ثبت کنند. |
| نقش سازمانی | هر نقش یک Group است. دسترسی‌ها با درخت و «انتخاب همه» در هر سطح، یا «همه دسترسی‌های خواندنی یک اپلیکیشن» انتخاب می‌شوند. |
| محدوده داده | کلیدهای محدوده (مثل `province` و `city`) با سلسله‌مراتب والد و فرزند و فهرست مقادیر مجاز تعریف می‌شوند و روی کاربر ثبت می‌شوند. |
| مدیریت تفویضی | هر نقش می‌تواند محدوده‌های الزامی داشته باشد. مدیر تفویضی فقط کاربران محدوده خودش را می‌بیند و فقط دسترسی‌هایی را می‌دهد که خودش دارد. |
| برنامه زمانی | برنامه هفتگی روی سازمان، نقش، دسترسی یا کاربر، با اولویت کاربر ← دسترسی ← نقش ← سازمان. ورود، تمدید توکن و سرویس‌ها خارج از برنامه رد می‌شوند. |
| چرخه کاربر | ایجاد، ویرایش، رمز عبور، رفع قفل، حذف رمز یک‌بارمصرف، اقدامات الزامی، نشست‌ها. |
| تنظیمات احراز هویت | عمر توکن و نشست، سیاست رمز عبور، قفل حساب، ورود دومرحله‌ای، صفحه ورود فارسی، سرویس‌های ورود خارجی، LDAP و Active Directory. |
| چندسازمانی | هر سازمان یک Realm جدا در Keycloak است. توکن هر سازمان فقط برای همان سازمان معتبر است. |
| ورود یکپارچه برای همه پروژه‌ها | بسته `AddNexidWebSso` برای وب‌اپلیکیشن‌های .NET، توکن Bearer برای APIها و تنظیمات استاندارد OIDC برای هر زبان دیگر؛ با خروج یکپارچه. |
| صفحه ورود هر اپلیکیشن | ورود مرکزی، ورود مرکزی با لوگو و رنگ خود اپلیکیشن، قالب کاملاً اختصاصی، یا فرم ورود داخل اپلیکیشن. |
| پیامک | لایه مشترک ارسال پیامک با کاوه‌نگار و حالت آزمایشی؛ انتخاب سرویس و تنظیم آن برای هر سازمان در کنسول؛ افزودن سرویس تازه با یک کلاس. |
| ورود با پیامک | ورود بدون رمز با شماره موبایل و کد، یا کد پیامکی به‌عنوان عامل دوم؛ روی صفحه ورود همه اپلیکیشن‌ها و در API ورود، قابل انتخاب برای هر سازمان. |
| داشبورد و ممیزی | روند ورود موفق و ناموفق، پرکاربردترین اپلیکیشن‌ها و آخرین تغییرات مدیریتی، از رویدادهای خود Keycloak. |
| کنسول مدیریت | کنسول فارسی و راست‌به‌چپ با رنگ‌های ایرانی، فونت وزیرمتن، حالت روشن، تیره و سیستمی؛ منوها بر اساس دسترسی مدیر. |

## معماری در یک نگاه

```mermaid
flowchart LR
    Admin[مدیر] -->|OIDC + PKCE| Console[کنسول مدیریت<br/>Identity.Admin]
    Console -->|REST + Bearer| Gateway[درگاه هویت<br/>Identity.Gateway]
    Service[سرویس‌های سازمان<br/>Nexid.Identity.*] -->|ثبت دسترسی، برنامه زمانی| Gateway
    Web[وب‌اپلیکیشن‌ها<br/>AddNexidWebSso] -->|discovery| Gateway
    Web -->|ورود یکپارچه| Keycloak
    User[کاربر] -->|ورود| Gateway
    Gateway -->|Admin REST API| Keycloak[(Keycloak<br/>یک Realm برای هر سازمان)]
    Gateway -.->|Cache| Redis[(Redis)]
    Keycloak --> Postgres[(PostgreSQL)]
```

جزئیات در [معماری](docs/architecture.md) آمده است.

## شروع سریع

پیش‌نیاز: ‏.NET 10 SDK و Docker. سپس:

```bash
dotnet build IdentityService.slnx
dotnet run --project src/Hosts/Identity.AppHost --launch-profile http
```

| سرویس | آدرس |
|---|---|
| کنسول مدیریت | `http://localhost:5090` |
| درگاه هویت | `http://localhost:5080` |
| ‏Keycloak | `https://localhost:18080` |
| داشبورد Aspire | `http://localhost:15140` |

کاربر پیش‌فرض محیط توسعه `admin` با رمز `admin` در سازمان `nexid` (نکسید) است. راهنمای کامل اجرا در [راهنمای اجرا](docs/running.md) است.

## کنسول مدیریت

‏`http://localhost:5090` را باز کنید، سازمان را انتخاب کنید و در صفحه ورود فارسی Keycloak وارد شوید. هر بخش فقط برای مدیری نمایش داده می‌شود که دسترسی خواندن آن را دارد. راهنمای کامل در [راهنمای کنسول مدیریت](docs/console.md) است.

![داشبورد کنسول](docs/images/console-dashboard-light.png)

## اتصال یک سرویس

یک وب‌اپلیکیشن با یک خط به ورود یکپارچه سازمان وصل می‌شود:

```csharp
builder.Services.AddNexidWebSso(o =>
{
    o.Authority = "http://localhost:5080";          // درگاه، نه Keycloak
    o.ClientId = "crm";
    o.ClientSecret = builder.Configuration["Identity:ClientSecret"]!;
});
builder.Services.AddNexidAuthorization(o => o.ApplicationId = "crm");
builder.Services.AddNexidAccessContext(o => o.GatewayBaseUrl = "http://localhost:5080");
// ...
app.MapNexidSso();
```

یک API با توکن Bearer:

```csharp
builder.Services.AddNexidAuthentication(o =>
{
    o.Authority = "http://localhost:5080";          // درگاه، نه Keycloak
    o.AcceptIssuerFromDiscovery = true;
});
builder.Services.AddNexidAuthorization(o => o.ApplicationId = "order-service");
builder.Services.AddNexidAccessContext(o => o.GatewayBaseUrl = "http://localhost:5080");
builder.Services.AddNexidAccessSchedules(o => o.GatewayBaseUrl = "http://localhost:5080");
builder.Services.AddPermissionRegistration(o =>
{
    o.IdentityServer = new Uri("http://localhost:5080");
    o.ServiceName = "order-service";
    o.ClientId = "order-service";
    o.ClientSecret = builder.Configuration["PermissionRegistration:ClientSecret"];
});

app.MapGet("/api/orders", ListOrders).RequireAuthorization("Orders:Order:View");
```

در این مثال‌ها `crm` و `order-service` شناسه اپلیکیشن‌هایی است که پیش‌تر در کنسول یا با `POST /api/identity/applications` ثبت شده‌اند. روش‌های دیگر (SPA، ‏Java، ‏Python، ورود از داخل اپلیکیشن، سرویس به سرویس) در [راهنمای اتصال پروژه‌ها](docs/integration.md) آمده است. فهرست درخواست‌های API در [`Identity.Gateway.http`](src/Hosts/Identity.Gateway/Identity.Gateway.http) و [خلاصه API](docs/api.md) آمده است.

## تست‌ها

```bash
dotnet test IdentityService.slnx                          # تست‌های واحد و یکپارچگی
IDENTITY_E2E=1 dotnet test tests/Identity.E2E.Tests       # تست‌های سرتاسری روی Stack واقعی
bash scripts/smoke-test.sh                                # سناریوی کسب‌وکار روی Stack در حال اجرا
```

تست‌های سرتاسری خودشان Stack را با `Aspire.Hosting.Testing` بالا می‌آورند. برای اجرای آن‌ها Docker لازم است و Stack توسعه باید خاموش باشد.

## افزودن سازمان جدید

ابزار `tools/Identity.TenantProvisioning` با حساب Realm اصلی Keycloak یک Realm کامل برای سازمان جدید می‌سازد و تنظیمات درگاه و کنسول را با رمزهای تصادفی تحویل می‌دهد. جزئیات در [راهنمای اجرا](docs/running.md) است.

## مستندات بیشتر

- [فهرست مستندات](docs/README.md)
- [راهنمای اتصال پروژه‌ها](docs/integration.md)
- [صفحه ورود اپلیکیشن‌ها](docs/login-pages.md)
- [راهنمای کنسول مدیریت](docs/console.md)
- [پیامک](docs/sms.md)
- [ورود با پیامک](docs/sms-login.md)
- [معماری و مدل داده در Keycloak](docs/architecture.md)
- [راهنمای اجرا و عیب‌یابی](docs/running.md)
- [خلاصه API](docs/api.md)
- ‏[CLAUDE.md](CLAUDE.md): راهنمای توسعه و تصمیم‌های الزام‌آور معماری

مجموعه Postman در پوشه `postman` از سند OpenAPI خود درگاه ساخته می‌شود (`python scripts/generate-postman.py`) و با API هماهنگ است. اول درخواست «Sign in» را اجرا کنید.

## محدودیت‌های شناخته‌شده

- برای اعمال برنامه زمانی و ورود با پیامک روی صفحه ورود خود Keycloak باید افزونه `keycloak/extensions` ساخته شود (`bash scripts/build-keycloak-extensions.sh`، فقط با Docker). نشست SSO که از قبل باز است، تا پایان زمان بیکاری دوباره بررسی نمی‌شود.
- کنسول توکن‌ها را در حافظه سرور نگه می‌دارد؛ با راه‌اندازی دوباره کنسول، مدیران باید دوباره وارد شوند.
