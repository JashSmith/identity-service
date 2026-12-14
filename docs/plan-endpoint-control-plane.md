# پلان: تبدیل درگاه هویت به Control Plane دستگاه‌ها

وضعیت: **تأییدشده توسط مالک — مبنای فاز ۰**. هیچ کدی در این مرحله تغییر نکرده است.

- [هدف](#هدف)
- [تصمیم‌های تأییدشده](#تصمیمهای-تأییدشده)
- [وضعیت فعلی](#وضعیت-فعلی)
- [ماتریس شکاف](#ماتریس-شکاف)
- [مدل داده هدف](#مدل-داده-هدف)
- [پورت‌های افزونه](#پورتهای-افزونه)
- [استراتژی Keycloak](#استراتژی-keycloak)
- [چک‌لیست امنیت](#چکلیست-امنیت)
- [نقشه راه](#نقشه-راه)
- [فرض‌ها و ریسک‌ها](#فرضها-و-ریسکها)

## هدف

سامانه فعلی یک لایه IAM روی Keycloak است: ورود، نقش، مجوز، Scope و برنامه زمانی.
هدف این پلان، گسترش همان سامانه به یک **Control Plane یکپارچه برای هویت، سیاست و مدیریت endpoint** است
که ویندوز، لینوکس و دستگاه‌های تعبیه‌شده را زیر یک معماری مرکزی اداره می‌کند.

جمله کلیدی: **Keycloak می‌گوید «تو کی هستی». این سامانه می‌گوید «چه کاری، روی کدام دستگاه، در چه زمانی»**.

| نیاز هدف | جایگاه در این پلان |
|---|---|
| هویت مرکزی و SSO | همان Keycloak فعلی، بدون تغییر نقش |
| سیاست ریزدانه و زمانی | موتور سیاست + برنامه زمانی موجود |
| پل ویندوز، لینوکس و دستگاه تعبیه‌شده | `IDirectoryBridge`، mTLS، ‏OIDC Device Flow |
| مدیریت خودکار endpoint | `IEndpointOrchestrator` + Job |
| وضعیت زنده و پایش | `ITelemetryCollector` + heartbeat دستگاه |

## تصمیم‌های تأییدشده

| # | موضوع | تصمیم مالک |
|---|---|---|
| ۱ | قاعده داده | قاعده «Keycloak تنها محل داده» به داده‌های هویتی محدود شد. کاربر و نشست در Keycloak می‌ماند. دستگاه، OU، سیاست، Job و تله‌متری در PostgreSQL با پیشوند `idn_` ذخیره می‌شوند |
| ۲ | عامل دستگاه | در مخزن جداگانه با Rust یا Go ساخته می‌شود. در این مخزن فقط قراردادها (OpenAPI و gRPC) و endpointهای سمت سرور تعریف می‌شوند |
| ۳ | PKI | پشت `ICertificateAuthority`. پیاده‌سازی پیش‌فرض فاز ۱: ‏CA داخلی سبک مبتنی بر EST (مثل `step-ca`). آداپتور AD CS در آینده اضافه می‌شود |
| ۴ | ابزار UEM | اولویت: تعریف کامل `IEndpointOrchestrator` و آداپتور FleetDM و Ansible؛ ارسال مستقیم Job به عامل اختصاصی در صورت نیاز. بازنویسی UEM از صفر انجام نمی‌شود |
| ۵ | Active Directory | `IDirectoryBridge` هم با Windows AD و هم با Samba AD کار می‌کند. فاز ۳ روی LDAPS (پورت ۶۳۶) و نگاشت OU و سیاست است. Kerberos و SPNEGO در طراحی دیده می‌شود، در فاز بعد پیاده می‌شود |
| ۶ | صف و مقیاس | الگوی PostgreSQL Outbox، پشت انتزاع `IJobDispatcher`. انتقال به RabbitMQ در مقیاس بالا بدون تغییر منطق دامنه ممکن باشد |
| ۷ | محیط تولید | Docker Compose با تفکیک dev و prod، استاندارد پایه استقرار. Aspire برای اجرای محلی توسعه می‌ماند |
| ۸ | شبکه | mTLS و OIDC Device Flow کافی است. `INetworkAccessPolicy` تعریف می‌شود، پیاده‌سازی FreeRADIUS اختیاری و در فازهای بعد |

## وضعیت فعلی

| مورد | وضعیت واقعی در مخزن |
|---|---|
| پلتفرم | ‏.NET 10، Minimal API، Aspire 13.6، Keycloak 26.4، PostgreSQL، Redis، Radzen Blazor، EF Core 10 |
| میزبان‌ها | ‏درگاه ۵۰۸۰، کنسول ۵۰۹۰، ‏Setup ۵۰۹۱، ‏AppHost، ‏ServiceDefaults |
| چندسازمانی | یک Realm برای هر سازمان، سرآیند `X-Tenant-Id`، اعتبارسنجی چند صادرکننده |
| احراز هویت | Keycloak توکن می‌سازد؛ درگاه فقط proxy می‌کند |
| مجوزدهی | دیتابیس خودی `identity_authorization` با جدول‌های `idn_` و ‏`/api/identity/access-context` و کش نسخه‌دار |
| سیاست زمانی | ویژگی `access.schedule` در چهار سطح: کاربر، دسترسی، نقش، سازمان. اعمال در درگاه، در افزونه Java کلیدکول و در بسته‌های مصرف‌کننده |
| برنامه زمانی | فقط برای ورود کاربر است، نه برای دستگاه و نه برای منبع سخت‌افزاری |
| دستگاه | هیچ موجودیت، endpoint یا آداپتوری وجود ندارد |
| ممیزی | خواندن رویدادهای کلیدکول + جدول `idn_access_audit` |

## ماتریس شکاف

| نیاز هدف | وضعیت | شکاف |
|---|---|---|
| هویت مرکزی و SSO | موجود | توکن هنوز claim مجوز دارد؛ `DatabasePermissionHandler` منبع دوم است و مهاجرت کامل نشده |
| سیاست سخت‌افزاری (چاپگر، USB، شبکه) | غایب | نه موجودیت منبع، نه سیاست دستگاه |
| کنترل دسترسی زمانی | نسبی | موتور چهارسطحی هست، ولی فقط برای ورود کاربر؛ بدون تقویم و تعطیلات |
| پل ویندوز | نسبی | فقط LDAP به‌عنوان user storage؛ Kerberos، ‏Samba AD و GPO نیست |
| پل لینوکس | غایب | ‏FreeIPA، ‏SSSD، ‏PAM، ‏CUPS و Polkit نیست |
| دستگاه تعبیه‌شده | غایب | ‏Device Flow در Keycloak هست، ولی endpoint و کلاینت ندارد؛ ‏PKI و RADIUS نیست |
| مدیریت نرم‌افزار | غایب | نه Job، نه صف، نه آداپتور توزیع |
| وضعیت زنده | نسبی | نشست‌های کلیدکول خوانده می‌شود؛ heartbeat و تله‌متری دستگاه نیست |
| زیرساخت استقرار | نسبی | فقط اسکریپت SQL؛ ‏compose و CI و مهاجرت خودکار نیست |

## مدل داده هدف

جدول‌های جدید با همان قاعده فعلی ساخته می‌شوند: پیشوند `idn_`، کلید `uuid`، ستون‌های ممیزی و حذف نرم.

| جدول | نقش | ستون‌های کلیدی |
|---|---|---|
| ‏`idn_ou` | واحد سازمانی درختی | `id`, `name`, `parent_id`, `external_ref` (DN یا مسیر FreeIPA) |
| ‏`idn_device` | ثبت دستگاه | `id`, `hostname`, `os`, `ou_id`, `assigned_user_id`, `state`, `last_seen_at`, `agent_version`, `fingerprint` |
| ‏`idn_device_credential` | هویت دستگاه | `device_id`, `kind` (`mtls`, `oidc-device`), `thumbprint`, `issued_at`, `expires_at`, `revoked_at` |
| ‏`idn_resource` | منبع سخت‌افزاری | `id`, `kind` (`Printer`, `UsbClass`, `Network`), `identifier`, `device_id`, `ou_id` |
| ‏`idn_policy` | سیاست قابل استفاده مجدد | `id`, `kind`, `effect`, `schedule`, `conditions` (jsonb), `priority` |
| ‏`idn_policy_assignment` | اتصال سیاست به هدف | `policy_id`, `target_kind` (`User`, `Role`, `Group`, `Ou`, `Device`), `target_id` |
| ‏`idn_policy_decision_log` | پاسخ موتور تصمیم | `subject`, `resource`, `decision`, `policy_ids`, `occurred_at`, `correlation_id` |
| ‏`idn_deployment_job` | کار نصب یا پیکربندی | `id`, `package_ref`, `target_kind`, `selector`, `state`, `created_by`, `scheduled_at` |
| ‏`idn_deployment_target` | نتیجه هر دستگاه | `job_id`, `device_id`, `state`, `attempts`, `last_error`, `finished_at` |
| ‏`idn_device_telemetry` | heartbeat و رویداد | `device_id`, `occurred_at`, `kind`, `payload` (jsonb) |
| ‏`idn_compliance_state` | وضعیت انطباق جاری | `device_id`, `policy_id`, `state`, `checked_at` |
| ‏`idn_audit_chain` | زنجیره تغییرناپذیر ممیزی | `id`, `prev_hash`, `hash`, `payload` |

قالب زمان‌بندی جدید ساخته نمی‌شود: همان `WeeklySchedule` موجود در `idn_policy.schedule` بازاستفاده می‌شود.

## پورت‌های افزونه

پورت‌ها در `Identity.Application` تعریف می‌شوند و پیاده‌سازی‌ها در `Infrastructure` می‌مانند؛ همان قاعده
وابستگی که تست‌های معماری امروز بررسی می‌کنند.

| پورت | مسئولیت | پیاده‌سازی فاز اول |
|---|---|---|
| ‏`IIdentityProviderAdapter` | هویت در Keycloak | ‏Keycloak موجود |
| ‏`IDirectoryBridge` | کاربر، گروه و OU در AD یا FreeIPA | ‏LDAPS روی Windows AD و Samba AD |
| ‏`IEndpointOrchestrator` | اجرای Job روی دستگاه | ‏FleetDM و Ansible |
| ‏`ITelemetryCollector` | دریافت و خواندن رویداد دستگاه | ‏Heartbeat + ‏OTLP |
| ‏`ICertificateAuthority` | صدور و ابطال گواهی | ‏EST روی `step-ca` |
| ‏`INetworkAccessPolicy` | اجازه شبکه | تعریف فقط؛ ‏FreeRADIUS در فاز بعد |
| ‏`IJobDispatcher` | صف کار | ‏PostgreSQL Outbox |
| ‏`IPolicyEvaluator` | تصمیم دسترسی | خالص و بدون I/O و قابل تست واحد |

ثبت هر پیاده‌سازی مثل `ISmsProvider` است: `AddEndpointOrchestrator<T>()` با فهرست `Fields` تا کنسول
فرم تنظیمات را خودکار بسازد.

## استراتژی Keycloak

- کاربر و نشست و MFA در Keycloak می‌مانند؛ تغییر نمی‌کنند.
- دستگاه تعبیه‌شده با **OIDC Device Flow** وارد می‌شود: یک client عمومی برای هر نوع دستگاه.
- عامل دستگاه با **mTLS** احراز می‌شود: گواهی کلاینت در Keycloak 26 پشتیبانی می‌شود و اثر انگشت در `idn_device_credential` نگه داشته می‌شود.
- ‏OU در `idn_ou` می‌ماند، چون تصمیم ۲۰۲۶-۱۲-۱۲ گروه‌های Keycloak را حذف کرد. پیوند با AD و FreeIPA فقط از طریق `external_ref` است.
- کنترل زمانی: افزونه `nexid-access-schedule` گسترش می‌یابد و پیش از اجازه، `POST /api/identity/policy/decide` را صدا می‌زند. منطق تصمیم در .NET می‌ماند و افزونه فقط مصرف‌کننده است.
- رویداد زنده: یک `EventListenerProvider` جاوا رویداد را با امضای HMAC به درگاه می‌فرستد؛ همان الگوی `GatewaySmsSender`.

## چک‌لیست امنیت

- ‏LDAPS روی پورت ۶۳۶ با truststore مشخص؛ رمز Bind فقط از پارامتر Aspire.
- ‏mTLS اجباری برای عامل؛ گواهی کوتاه‌عمر (حداکثر ۳۰ روز) و ابطال در CA و در `idn_device_credential`.
- ‏Job از طریق Outbox در PostgreSQL؛ هیچ broker جدیدی در فاز اول اضافه نمی‌شود.
- ‏RBAC مدیران با همان نام‌گذاری موجود: `identity-gateway:Devices:Device:Manage`. نقش `super-admin` بدون تغییر می‌ماند.
- ممیزی فقط append و زنجیره‌ای با هش؛ حذف یا ویرایش رکورد ممیزی مجاز نیست.
- رازها در کد و در فایل‌های commit‌شده نیستند؛ همان قاعده فعلی.

## نقشه راه

| فاز | کار | فایل‌های اصلی | معیار پذیرش |
|---|---|---|---|
| ۰. تثبیت | ‏Docker Compose با تفکیک dev و prod، ‏CI، مهاجرت خودکار اسکیما | `deploy/compose/*`، `.github/workflows/*`، `src/Infrastructure/Identity.Infrastructure/Persistence/AuthorizationSchemaInitializer.cs` | ‏`docker compose up` بالا می‌آید؛ `dotnet test` سبز؛ اسکیما دو بار بی‌خطا اجرا می‌شود |
| ۱. Keycloak و PKI | ‏Device Flow، ‏mTLS client، ‏OU، ‏event listener، آداپتور EST | `src/Core/Identity.Application/Devices/*`، `src/Hosts/Identity.Gateway/DeviceEndpoints.cs`، `src/Infrastructure/Identity.Infrastructure.Keycloak/KeycloakDeviceAdapter.cs`، `keycloak/extensions/.../DevicePostureAuthenticator.java` | تست ورود دستگاه، رد گواهی باطل، رسیدن رویداد به کنسول |
| ۲. سیاست و زمان | `IPolicyEvaluator`، سیاست منبع، زمان روی دستگاه | `src/Core/Identity.Domain/Entities/Policy/*`، `deploy/db/postgres/003_policy.sql`، `src/Hosts/Identity.Admin/Components/Pages/Settings/Policy.razor` | تست واحد تصمیم + تست E2E «‏USB در ساعت غیرمجاز رد شود» |
| ۳. پل‌های سیستم‌عامل | `IDirectoryBridge`، نگاشت GPO به سیاست، ‏PAM و CUPS و Polkit | `src/Infrastructure/Identity.Infrastructure.Directory/*`، `src/Infrastructure/Identity.Infrastructure.Linux/*` | اجرای واقعی روی یک ویندوز و یک لینوکس آزمایشی |
| ۴. مدیریت و پایش | آداپتورهای `IEndpointOrchestrator`، صف Job، `ITelemetryCollector`، صفحه وضعیت زنده | `src/Infrastructure/Identity.Infrastructure.Endpoint/*`، `src/Hosts/Identity.Worker/*`، `src/Hosts/Identity.Admin/Components/Pages/Devices/*` | نصب یک بسته روی یک دستگاه و نمایش heartbeat در چند ثانیه |

مهاجرت داده: کاربران در Keycloak هستند و مهاجرت لازم نیست. فقط `idn_group` به `idn_ou` و
ویژگی `access.schedule` به `idn_policy` با اسکریپت idempotent منتقل می‌شود.

## فرض‌ها و ریسک‌ها

1. عامل دستگاه در مخزن جداگانه ساخته می‌شود؛ این مخزن فقط قرارداد و endpoint دارد. تا آماده‌شدن عامل، تست فاز ۱ تا ۳ با یک عامل شبیه‌سازی‌شده در تست‌ها انجام می‌شود.
2. ‏`step-ca` سرویس جدیدی در استک است؛ در فاز ۰ فقط در compose تولیدی تعریف می‌شود و در Aspire اختیاری می‌ماند.
3. ‏Outbox به یک worker نیاز دارد. تا فاز ۴ در همان درگاه اجرا می‌شود و بعد به میزبان جدا منتقل می‌شود.
4. مهاجرت کامل مجوز از claim توکن به `access-context` هنوز باز است؛ اگر انجام نشود، دو منبع تصمیم باقی می‌ماند.
5. مقیاس واقعی دستگاه‌ها هنوز اعلام نشده است. بالای چند صد هزار دستگاه، Outbox و کش نگاشت درگاه باید بازبینی شوند.
6. ‏Kerberos و SPNEGO در طراحی دیده شده‌اند، ولی پیاده‌سازی نشده‌اند؛ ورود یکپارچه ویندوز تا آن زمان از LDAPS استفاده می‌کند.
