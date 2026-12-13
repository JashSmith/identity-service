# این پروژه در چه زمینه‌ای کار می‌کند؟

سند معرفی حوزه کسب‌وکار (Business Domain) برای سرویس Identity در پلتفرم سرویس‌گرای شرکت.
مخاطب: تیم فنی، مدیر محصول، تیم عملیات. همه اعداد و نام‌ها از کد همین مخزن گرفته شده‌اند.

---

## ۱. در یک جمله

این پروژه یک **سرویس هویت و دسترسی (Identity & Access Management)** است: یک لایه .NET روی
‏**Keycloak** که ورود کاربران، نقش‌های کاری، مجوزهای ریزدانه (صفحه و عملیات هر سرویس) و
**محدوده‌های داده (Scope)** مثل «شعبه تهران-۲» را برای کل پلتفرم مدیریت می‌کند.

این سرویس خودش «سرویس‌دهنده هویت» نیست. Keycloak هویت را می‌سازد؛ این سرویس آن را
**می‌پوشاند، یکدست می‌کند، در دسترس بقیه سرویس‌ها می‌گذارد و چرخه نقش/مجوز/محدوده را اداره می‌کند**.

## ۲. مسئله‌ای که حل می‌کند

در یک پلتفرم چندسرویسی، هر سرویس سؤال‌های تکراری دارد:

| سؤال | پاسخ در این پروژه |
|---|---|
| این کاربر کیست و توکنش معتبر است؟ | Keycloak توکن امضا می‌کند؛ سرویس‌ها آن را محلی (بدون تماس شبکه) اعتبارسنجی می‌کنند |
| این کاربر چه کارهایی را می‌تواند انجام دهد؟ | مجوزها در دیتابیس مجوز؛ سرویس‌ها از `/api/identity/access-context` می‌خوانند |
| هر سرویس چطور مجوزهایش را معرفی کند؟ | سرویس با `[RequirePermission("Orders.Read")]` مجوزها را کشف و در استارتاپ ثبت می‌کند |
| این کاربر کدام داده‌ها را ببیند؟ | Scope های زمان‌اجرا (`authz.scope.region=tehran-2`) و فیلتر داده در سطح کوئری |
| مدیر سیستم چطور نقش کاری بسازد؟ | API نقش‌های کسب‌وکار؛ هر نقش یک Group در Keycloak می‌شود |
| مدیر کل چطور همیشه دسترسی کامل داشته باشد؟ | نقش `super-admin` در دیتابیس که از گروه `super-admins` در Keycloak پر می‌شود |

بدون این لایه، هر سرویس باید خودش Keycloak Admin API، مدل نقش، کش و سیاست دسترسی را
می‌فهمید و تکرار می‌کرد.

## ۳. مرز مسئولیت — چه چیزی مال Keycloak است و چه چیزی مال این سرویس

| قابلیت | مالک |
|---|---|
| کاربران، رمز عبور، نشست، MFA، فدراسیون هویت | Keycloak |
| صدور/تمدید/ابطال توکن و امضای JWT (RSA) | Keycloak |
| ‏Realm، Client، Client Role، Group، Attribute، User Profile | Keycloak |
| پوشش OIDC (discovery + JWKS) برای مصرف‌کننده‌ها | این سرویس (proxy) |
| ثبت و تاریخ‌گذاری مانیفست مجوزهای هر سرویس | این سرویس |
| تبدیل نقش کسب‌وکار ↔ گروه، مجوز ↔ Client Role | این سرویس |
| اعتبارسنجی و نرمال‌سازی مقادیر Scope | این سرویس |
| کش (حافظه + Redis) و ابطال آن | این سرویس |
| ممیزی، پاک‌سازی راز، هدرگذاری متغیرهای حساس | این سرویس |
| چرخه عمر کلید امضا (Key Lifecycle) | این سرویس — **ماژول فعلاً بلااستفاده؛ دست نزنید** |

نتیجه مهم برای طراحی: **پایگاه‌داده‌ای برای مجوزها و Scope در این سرویس وجود ندارد.**
‏Keycloak منبع حقیقت است. تنها چیزی که در DB می‌ماند metadata دوران گذشته (کلید/Vault) است و
در کد فعلی دیتابیس فقط برای **تشخیص اتصال** استفاده می‌شود
‏(`DatabaseDiagnosticsService` → `GET /api/system/database-info`).

## ۴. واژه‌نامه حوزه

| مفهوم | معنا در این سیستم | چطور در Keycloak ذخیره می‌شود |
|---|---|---|
| **کاربر (User)** | کارمند یا اپراتور پلتفرم | Keycloak User؛ `sub` تغییرناپذیر است |
| **نقش کسب‌وکار (Business Role)** | نقش سازمانی مثل «حسابدار»، «مدیر منطقه» | Group با همان نام، مثلاً `/Accountant` |
| **مجوز (Permission)** | یک عمل مشخص در یک سرویس، مثل `Orders.Cancel` | Client Role روی client همان سرویس |
| **ثبت مجوز (Manifest)** | فهرست مجوزهایی که یک سرویس اعلام می‌کند | تاریخ در سرویس، نقش‌ها در Keycloak |
| ‏**Scope** | بعد داده‌ای مثل `region`، `branch`، `warehouse` | جدول `idn_user_scope_value` (به‌ازای نقش) و `idn_group_scope_value` |
| **رجیستری Scope** | فهرست مجاز Scope ها و اینکه هر منبع (resource) کدام Scope ها را می‌پذیرد | `idn_scope_definition`، `idn_scope_value` و `idn_resource_scope` |
| **تخصیص محدوده‌دار** | «نقش X با محدوده `region=[tehran-1]`» | Attribute کاربر + عضویت گروه |
| ‏**Context دسترسی** | جمع‌بندی مؤثر مجوزها و Scope های کاربر | DTO سرویس؛ fallback برای توکن‌های بزرگ |
| **سوپر ادمین** | مدیر با دسترسی نامحدود و همیشگی | Group `/super-admins` |
| **سرویس مصرف‌کننده** | هر میکروسرویس که از این سرویس توکن/مجوز می‌گیرد | Client اختصاصی با Client Credentials |

### ‏Scope در عمل چیست؟

مثال واقعی از نیاز کسب‌وکار: «این کاربر فقط مجاز است در تهران، منطقه ۲ کار کند.»
یک مجوز (`Orders.View`) می‌گوید **چه کاری**؛ یک Scope می‌گوید **روی کدام داده**.
سرویس‌های کسب‌وکار Scope را می‌گیرند و کوئری دیتابیس خودشان را فیلتر می‌کنند.

## ۵. بازیگران (Actors)

1. **سوپر ادمین** — همه مجوزها را دارد. گروه `super-admins` در استارتاپ ساخته و با همه
   ‏Client Role های ثبت‌شده پر می‌شود (`EnsureSuperAdminGroupAsync`).
2. **ادمین واگذارشده (Delegated admin)** — عضو گروهی با مجوزهای `identity.*`؛ فقط بخشی از
   مدیریت هویت را انجام می‌دهد.
3. **کاربر نهایی** — لاگین می‌کند و از سرویس‌ها استفاده می‌کند؛ فقط Scope های داده‌شده را دارد.
4. **سرویس‌های پلتفرم** — مانیفست مجوز ثبت می‌کنند و توکن کاربر را محلی بررسی می‌کنند.
5. **تیم عملیات** — Vault، Redis، Keycloak و چرخه کلید را اداره می‌کند.

## ۶. جریان کسب‌وکار هدف (End-to-End)

```
سرویس جدید (order-service)
   │ ۱. [RequirePermission] کشف می‌شود → مانیفست + هش SHA-256
   ▼
Identity Facade ── ۲. client و client role ها را در Keycloak می‌سازد
   │                 ۳. mapper مجوز را تضمین می‌کند (permissions/permission)
   │                 ۴. مجوز جدید را به گروه super-admins وصل می‌کند
   ▼
سوپر ادمین لاگین می‌کند (توکن واقعی Keycloak با claims)
   │ ۵. POST /business-roles "Account"  → Group در Keycloak
   │ ۶. POST /business-roles/Account/permissions → نگاشت Client Role روی Group
   │ ۷. POST /scopes → Scope جدید در /iam-scope-registry (+ mapper claim)
   │ ۸. POST /users با assignments → کاربر + عضویت گروه + Attribute محدوده
   ▼
کاربر جدید لاگین می‌کند → توکن شامل: permissions، authz.scope.region، iam_access
   ▼
سرویس کسب‌وکار: مجوز را از claim، محدوده را از claim می‌خواند
   → ScopeFilterService کوئری را فیلتر می‌کند (deny-by-default)
```

هر گام نمایش قابل اجرا دارد: `deploy/smoke-test.sh` و بخش «Business roles & scoped access»
در `docs/running.md`.

## ۷. چه چیزی جزو حوزه **نیست** (Non-goals)

- این سرویس رمز عبور ذخیره یا هش نمی‌کند.
- توکن نمی‌سازد، امضا نمی‌کند، تمدید یا ابطال نمی‌کند (فقط proxy می‌کند).
- برای هر درخواست معمولی به Facade یا Keycloak تماس نمی‌گیرد؛ اعتبارسنجی محلی است.
- جدول دوم `Users`/`Roles`/`Sessions` نمی‌سازد.
- نقش خارجی را خودکار به مجوز داخلی تبدیل نمی‌کند (نگاشت باید صریح باشد).
- مجوزی را که از مانیفست حذف شده، خودکار از Keycloak پاک نمی‌کند (فقط deprecate).

## ۸. ساختار راه‌حل و نقش هر بخش

```
src/
  Identity.Domain/                     قواعد و موجودیت‌های داخلی (BusinessRole، مانیفست، رویداد ممیزی)
  Identity.Application/                use-case ها و پورت‌ها (IBusinessRoleStore، IScopedAccessStore، ...)
  Identity.Contracts/                  DTO های پایدار REST
  Identity.Infrastructure.Keycloak/    آداپتر Keycloak Admin REST و OIDC
  Identity.Infrastructure.Redis/       ابطال کش L2
  Identity.Infrastructure/             تشخیص دیتابیس، لاگ ممیزی، پاک‌سازی راز
  Identity.Api/                        نقطه ترکیب (Composition Root)، Minimal API، gRPC، Scalar
  Company.Identity.*                   پکیج‌های مصرف‌کننده (Authentication، Authorization، PermissionRegistration، gRPC)
samples/OrderService.Sample/           سرویس نمونه: ۱۰ اندپوینت مجوزدار + نمونه فیلتر Scope
deploy/                                docker-compose، realm-company.json، Dockerfile ها، smoke-test.sh
tests/                                 تست‌های واحد، معماری و سناریوی مجوز
docs/                                  معماری، اجرا، چرخه کلید، گزارش مهندسی، همین سند
```

نکته معماری: `Identity.Domain` و `Identity.Application` به Keycloak، EF Core یا ASP.NET
وابسته نیستند. آداپترهای Keycloak در `Identity.Infrastructure.Keycloak` هستند و تایپ‌های
‏Keycloak به بیرون نشت نمی‌کنند.

## ۹. فن‌آوری و محیط اجرا

| مورد | مقدار در همین مخزن |
|---|---|
| .NET | `net10.0` (`Directory.Build.props`)، `TreatWarningsAsErrors=true` |
| ‏IdP | Keycloak 26.4 (realm `company`) |
| کش | `IMemoryCache` (L1) + Redis (L2) |
| رازها | Vault (`hashicorp/vault:1.20`) و configuration؛ هیچ رازی در کد نیست |
| دیتابیس Keycloak | قابل انتخاب در compose: `postgres` (پیش‌فرض) / `mssql` / `oracle` |
| پورت‌ها | Facade 5080، Keycloak 8080، سرویس نمونه 5180، Vault 8200 |
| مستندات تعاملی API | `/scalar` و `/openapi/v1.json` |

## ۱۰. سطح API (خلاصه قرارداد)

| گروه | مسیرها | کار |
|---|---|---|
| ‏Auth | `POST /api/identity/auth/login|refresh|introspect|logout` | عبور دادن grant به Keycloak |
| ‏OIDC | `GET /.well-known/openid-configuration`، `GET /api/identity/oidc/jwks` | پوشش discovery و JWKS |
| ‏Directory | `GET /api/identity/users`، `/users/{id}`، `/roles`، `/permissions` | خواندن دایرکتوری |
| ‏Users | `POST/PUT/DELETE /api/identity/users`، `reset-password`، `sessions`، `revoke` | مدیریت کاربران |
| ‏Business Roles | `CRUD /api/identity/business-roles` + `/permissions` + `/effective-permissions` | نقش کسب‌وکار → Group |
| ‏Scoped Access | `/users/{id}/scoped-access`، `/users/{id}/scoped-assignments/{role}` | تعیین محدوده داده |
| ‏Access | `GET /api/identity/access-context` | جمع‌بندی مؤثر دسترسی |
| ‏Scopes | `CRUD /api/identity/scopes`، `/scopes/{key}/resources` | رجیستری Scope |
| ‏Claims | `CRUD /api/identity/claims`، `/claims/users/{id}/values`، `/claims/roles/{id}/values` | ویژگی‌های دسترسی |
| ‏Permissions | `POST /api/identity/permissions/register` | ثبت مانیفست |
| ‏System | `GET /api/system/database-info`، `/health/live` | سلامت و تشخیص |
| ‏gRPC | `IdentityService` | همان معنای DTO ها روی gRPC |

## ۱۱. Claim هایی که سرویس‌ها مصرف می‌کنند

| ‏Claim | منبع | مصرف |
|---|---|---|
| ‏`sub` | شناسه Keycloak | شناسه پایدار کاربر |
| ‏`preferred_username` | نام کاربری | نمایش |
| ‏`permissions` / `permission` | دیگر صادر نمی‌شود؛ منبع، `/api/identity/access-context` است | `[RequirePermission]` از Access Context |
| ‏`authz.scope.<key>` | دیگر صادر نمی‌شود؛ Scopeها در پاسخ Access Context هستند | فیلتر داده در سرویس |

## ۱۲. محدودیت‌ها و نکته‌های واقعی کد

موارد زیر هنگام خواندن مستندات قدیمی مهم‌اند:

1. **کلیدهای Super Admin:** در `deploy/realm-company.json` فقط گروه‌های `super-admins` و
   ‏`iam-scope-registry` تعریف شده‌اند. `super-admins` تنها گروه ادمین در realm و در کد است؛
   کد همه مجوزهای ثبت‌شده را به همان وصل می‌کند. گروه `key-admins` فقط در مستندات قدیمی بود و
   از README و `docs/architecture.md` حذف شد.
2. **جدول‌های Scope در Oracle:** در کد فعلی Scope کاملاً Attribute-محور و در Keycloak است.
   هیچ DbContext یا جدول دسترسی در دیتابیس سرویس وجود ندارد؛ تنظیمات `Database:*` فقط برای
   ‏probe سلامت `/api/system/database-info` استفاده می‌شوند. ادعای «جدول‌های Scope در Oracle»
   از README و `docs/architecture.md` اصلاح شد.
3. **مقادیر پیش‌فرض رجیستری:** اگر گروه `iam-scope-registry` خالی یا Keycloak در دسترس نباشد،
   کد به فهرست پیش‌فرض (`region`، `branch`، `department`، `organization`، `warehouse`،
   ‏`customer`، `project`، `test-key`) تکیه می‌کند تا اعتبارسنجی نشکند.
4. **تازگی دسترسی:** توکن قبلی تغییر نمی‌کند. برای دیدن Scope یا مجوز جدید، توکن جدید لازم است
   ‏(`refresh` یا لاگین دوباره). عمر Access Token کلاینت `identity-facade` برابر ۳۰۰ ثانیه است.
5. **ماژول کلید:** چرخه کلید و Vault پیاده‌سازی شده ولی بلااستفاده است و طبق قرار پروژه
   نباید تغییر کند.

## ۱۳. برای مطالعه بیشتر

- ‏`docs/architecture.md` — تصمیم‌ها، دیاگرام‌ها، مدل تهدید، سیاست کش
- ‏`docs/engineering-report.md` — نگاشت دقیق مفاهیم به Keycloak
- ‏`docs/running.md` — راه‌اندازی و سناریوهای curl
- ‏`docs/key-lifecycle.md` — چرخه کلید امضا
- ‏`samples/OrderService.Sample/` — سرویس مصرف‌کننده مرجع
