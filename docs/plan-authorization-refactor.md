# پلان بازطراحی: Keycloak فقط احراز هویت، Identity Service مالک سطح دسترسی

وضعیت: **پیش‌نویس — منتظر تأیید شما**. هیچ کدی در این مرحله تغییر نکرده است.

---

## ۱. هدف

| موضوع | الان (کد فعلی) | هدف |
|---|---|---|
| احراز هویت | Keycloak | Keycloak (بدون تغییر) |
| نقش‌ها، گروه‌ها، مجوزها، Scope ها | Group/ClientRole/Attribute داخل Keycloak | جدول‌های خودمان در دیتابیس Identity Service |
| ثبت اپلیکیشن/سرویس/MCP | دستی در realm یا هنگام ثبت مانیفست | خود سرویس، از طریق API اپلیکیشن‌ها |
| استخراج سطح دسترسی | mapper های Keycloak روی توکن | Identity Service (`/api/identity/access-context`) + کش |

جمله کلیدی: **Keycloak می‌گوید «تو کی هستی». Identity Service می‌گوید «چه کاری می‌توانی بکنی».**

## ۲. مرز مسئولیت جدید

| قابلیت | مالک |
|---|---|
| کاربر، رمز، نشست، MFA، فدراسیون هویت | Keycloak |
| صدور، تمدید، ابطال و امضای توکن | Keycloak |
| سرویس‌های Keycloak (Client) برای کاربران انسانی | Keycloak (ساخته‌شده توسط Identity Service) |
| اپلیکیشن‌ها (Service/Web/MCP) و مالکیت فضای نام مجوز | Identity Service |
| نقش، گروه، مجوز، Claim، Scope، نگاشت منبع↔Scope | Identity Service |
| تخصیص نقش/گروه به کاربر و مقدار Scope | Identity Service |
| تصمیم دسترسی و Context دسترسی | Identity Service |
| ممیزی، کش، ابطال کش | Identity Service |

## ۳. مدل داده (PostgreSQL، PK از نوع `uuid`)

تصمیم نهایی: PostgreSQL. جدول‌ها با حروف کوچک و پیشوند `idn_`؛ کلیدها `uuid`؛ نام
‏constraint ها با پیشوند `pk_`، `fk_`، `ix_`، `uq_`، `ck_`.

| جدول | نقش | ستون‌های کلیدی |
|---|---|---|
| ‏`IDN_APPLICATION` | اپلیکیشن/سرویس/MCP ثبت‌شده | `Id`, `Slug(UQ)`, `Name`, `Type`, `KeycloakClientId(UQ)`, `ClientSecretRef`, `IsActive` |
| ‏`IDN_PERMISSION` | مجوز هر اپلیکیشن (صفحه/بخش/عملیان) | `Id`, `ApplicationId(FK)`, `Name(UQ با App)`, `Section`, `Page`, `Action`, `IsDeprecated` |
| ‏`IDN_ROLE` | نقش کاری (حسابدار، مدیر منطقه) | `Id`, `Name(UQ)`, `IsSuperAdmin`, `IsSystem` |
| ‏`IDN_ROLE_PERMISSION` | مجوزهای هر نقش | `RoleId`, `PermissionId` |
| ‏`IDN_GROUP` | گروه سازمانی (درختی) | `Id`, `Name(UQ)`, `ParentId(FK self)` |
| ‏`IDN_GROUP_ROLE` | نقش‌های هر گروه | `GroupId`, `RoleId` |
| ‏`IDN_USER_ROLE` | کاربر ↔ نقش | `KeycloakUserId(RAW16)`, `RoleId` |
| ‏`IDN_USER_GROUP` | کاربر ↔ گروه | `KeycloakUserId`, `GroupId` |
| ‏`IDN_CLAIM_DEFINITION` | تعریف Claim داینامیک | `Id`, `Key(UQ)`, `ValueType`, `Description` |
| ‏`IDN_USER_CLAIM` / `IDN_ROLE_CLAIM` | مقدار Claim | `OwnerId`, `ClaimDefinitionId`, `Value` |
| ‏`IDN_SCOPE` | تعریف Scope (`region`, `branch`, …) | `Id`, `Key(UQ)`, `DisplayName`, `ValueType`, `IsActive` |
| ‏`IDN_RESOURCE_SCOPE` | هر منبع کدام Scope را می‌پذیرد | `ResourceKey`, `ScopeId` |
| ‏`IDN_ROLE_SCOPE_RESTRICTION` | محدودیت Scope مجاز هر نقش | `RoleId`, `ScopeId` |
| ‏`IDN_USER_SCOPE_VALUE` | مقدار Scope کاربر (چندمقداری) | `KeycloakUserId`, `ScopeId`, `Value` |
| ‏`IDN_AUDIT_EVENT` | ممیزی تغییرات دسترسی | `Id`, `OccurredAt`, `ActorSub`, `Action`, `Target`, `Payload` |

نکته: جدول کاربر نداریم. شناسه کاربر همان `sub` از Keycloak است (GUID). همه جدول‌ها
‏`CreatedAt/By`, `ModifiedAt/By`, `RowVersion`, `IsDeleted` دارند.

## ۴. سؤال اصلی معماری: claim چطور به سرویس‌ها برسد؟

اگر مجوز در دیتابیس ما باشد، mapper های Keycloak دیگر نمی‌توانند آن را در توکن بگذارند.
سه گزینه:

| گزینه | چطور کار می‌کند | هزینه | مزیت |
|---|---|---|---|
| ‏**A. Context API (توصیه‌شده)** | توکن فقط `sub` دارد؛ سرویس مصرف‌کننده یک‌بار `GET /api/identity/access-context` می‌گیرد و در حافظه/Redis کش می‌کند (کلید: `sub` + `access version`) | یک تماس اضافه با کش؛ تغییر فوری دسترسی ممکن است | منبع حقیقت یکی است؛ تغییر نقش بلافاصله اثر می‌کند؛ هیچ داده‌ای در توکن کپی نمی‌شود |
| ‏B. نوشتن مجدد در Keycloak | Identity Service مقادیر را در Attribute کاربر می‌نویسد تا mapper همان claim قبلی را بدهد | نوشتن دوطرفه؛ همگام‌سازی؛ همان مشکل فعلی ولی با دو منبع | توکن خودبسنده می‌ماند؛ مصرف‌کننده تغییر نمی‌خواهد |
| ‏C. هر دو (A + زیرمجموعه کوچک B) | Claim های پرتکرار در توکن، بقیه از API | پیچیده‌تر | سازگاری با سرویس‌های موجود |

توصیه من: **A**، با یک نسخه‌بندی (`authz_version`) تا کش سریع باطل شود.

## ۵. فازها

| فاز | کار | خروجی |
|---|---|---|
| **۰. حسابرسی وابستگی** | فهرست همه جاهایی که منطق دسترسی در آن به Keycloak چسبیده است (بدون تغییر کد) | گزارش + لیست فایل |
| **۱. دیتابیس** | اسکریپت idempotent ساخت جدول‌ها، EF Core mapping، seed نقش `super-admin` و Scope پیش‌فرض | اسکریپت + migration |
| **۲. Domain و Application** | موجودیت‌ها، Value Object ها، use-case ها با Result pattern، FluentValidation، پورت‌های جدید (`IRoleStore`, `IPermissionStore`, `IScopeStore`, `IAccessResolver`) | لایه‌های تمیز |
| **۳. Keycloak محدود به هویت** | نگه‌داشتن: login proxy، directory، ساخت/ویرایش کاربر، ساخت Client برای اپلیکیشن جدید. حذف: Group/Role/Scope/Claim mapper و Provisioner | آداپتر کوچک |
| **۴. Access Context** | `/api/identity/access-context` از دیتابیس، کش L1+L2، `authz_version`، ابطال روی هر تغییر | API نهایی |
| **۵. ثبت اپلیکیشن** | `POST /api/identity/applications` → رکورد DB + Client در Keycloak + فضای نام مجوز؛ MCP هم همان مسیر | مسیر خودسرویس |
| **۶. مهاجرت داده** | انتقال Group/Role/Attribute های فعلی realm به جدول‌ها (اسکریپت یک‌باره و idempotent) | داده منتقل‌شده |
| **۷. مصرف‌کننده‌ها** | `Company.Identity.Authorization`: خواندن از Context API با کش، نه claim توکن | پکیج به‌روز |
| **۸. تست و smoke** | تست واحد + `deploy/smoke-test.sh` بازنویسی‌شده برای جریان جدید | تست سبز |
| **۹. مستندات** | README، architecture، domain-overview، ERD | مستند هم‌راست |

## ۶. فایل‌هایی که تغییر می‌کنند (تخمین)

حذف/جایگزینی: `KeycloakGroupBusinessRoleStore`, `KeycloakScopeRegistryStore`,
‏`KeycloakScopeAttributeStore`, `KeycloakUserGroupMembership`, `KeycloakClientRoleProvisioner`,
‏`KeycloakRoleProvisioner`, `KeycloakScopeClaimMapper`, `KeycloakIamAccessClaimMapper`,
‏`KeycloakUserProfileHardening`.

بازنویسی: `BusinessRolesEndpoints`, `UserManagementEndpoints`, `AccessContextEndpoints`,
‏`ScopeAdminEndpoints`, `PermissionEndpoints`, `ProvisioningOrchestrator`.

بدون تغییر: ماژول کلید (طبق قرار پروژه)، `AuthEndpoints` و `OidcProxyEndpoints` (نقش proxy
همان می‌ماند)، `Company.Identity.Authentication`.

## ۷. ریسک‌ها و تغییرات شکننده

1. سرویس‌های موجود که مجوز را از claim می‌خوانند، باید کش/Context API را صدا بزنند.
2. حذف mapper ها یعنی توکن لاغر می‌شود؛ هر مصرف‌کننده باید سازگار شود.
3. باید تصمیم بگیرید `iam-scope-registry` از Keycloak حذف شود یا فقط منبع ثانویه بماند.
4. مهاجرت داده یک‌طرفه است؛ قبلش باید از realm بکاپ بگیریم.

## ۸. تصمیم‌های تأییدشده (۲۰۲۶-۱۲-۱۲)

| موضوع | تصمیم |
|---|---|
| انتشار مجوز/Scope | **Access Context API + کش** (گزینه A). توکن فقط شناسه کاربر را دارد. |
| دیتابیس | **PostgreSQL**، `uuid` به‌عنوان PK |
| داده فعلی realm | **شروع از صفر**؛ مهاجرت انجام نمی‌شود |
| گروه‌های Keycloak | **حذف کامل** از Keycloak؛ `iam-scope-registry` و `super-admins` در سالیسیس حذف می‌شوند و معادلشان در دیتابیس است |

## ۹. وضعیت فاز ۱ (انجام‌شده)

| مورد | مسیر |
|---|---|
| موجودیت‌های دامنه | `src/Core/Identity.Domain/Entities/Access/` |
| ‏DbContext و نگاشت‌ها | `src/Infrastructure/Identity.Infrastructure/Persistence/AuthorizationDbContext.cs` |
| اسکریپت schema (idempotent) | `deploy/db/postgres/001_authorization_schema.sql` |
| اسکریپت seed (idempotent) | `deploy/db/postgres/002_seed_authorization.sql` |

اجرای اسکریپت‌ها روی دیتابیس محلی:

```bash
psql "$IDENTITY_DB_CONNECTION" -f deploy/db/postgres/001_authorization_schema.sql
psql "$IDENTITY_DB_CONNECTION" -f deploy/db/postgres/002_seed_authorization.sql
```

### پاک‌سازی انجام‌شده (۲۰۲۶-۱۲-۱۲)

- پوشه‌های مرده زیر `src` حذف شدند؛ فقط `Core`، `Hosts`، `Infrastructure` و `Packages` ماند.
- نام `avash` از کل مخزن حذف شد: پکیج‌ها `Nexid.Identity.*`، تم `keycloak/themes/nexid`، realm `realm-nexid.json`،
  پکیج جاوا `com.nexid...`، متغیرها `NEXID_*`.
- قاعده‌ی `**/[Pp]ackages/*` در `.gitignore` استثنا گرفت تا سورس `src/Packages` کامیت شود (پیش‌تر همین قاعده
  باعث شده بود فایل‌های وب SSO هیچ‌وقت وارد مخزن نشوند).

## ۱۰. وضعیت فاز ۲ (انجام‌شده)

| مورد | مسیر |
|---|---|
| قراردادها (DTO و درخواست‌ها) | `src/Core/Identity.Contracts/Authorization/AuthorizationDtos.cs` |
| پورت‌ها (Store ها و `IAccessResolver`) | `src/Core/Identity.Application/Authorization/AuthorizationPorts.cs` |
| قاعده‌های اعتبارسنجی | `src/Core/Identity.Application/Authorization/AuthorizationValidators.cs` |
| ‏use-case ها | `RoleAndGroupServices.cs` و `ClaimsScopesAndAccessServices.cs` |
| پیاده‌سازی EF | `src/Infrastructure/Identity.Infrastructure/Persistence/Stores/` |
| ثبت در DI | `AuthorizationUseCases.AddAuthorizationUseCases()` و `AddAuthorizationPersistence()` |

ستون `is_required` به `idn_role_scope_restriction` اضافه شد تا «Scope اجباری» و «Scope مجاز» از هم جدا شوند.

## ۱۱. وضعیت فاز ۳ (در جریان)

انجام‌شده — **نقش‌ها**:

| مورد | مسیر |
|---|---|
| فروشگاه نقش روی دیتابیس | `src/Infrastructure/Identity.Infrastructure/Persistence/Stores/AuthorizationBusinessRoleStore.cs` |
| حذف از Keycloak | `KeycloakGroupBusinessRoleStore` و تست‌هایش پاک شدند؛ `Program.cs` دیگر آن را ثبت نمی‌کند |

اندپوینت‌ها، کنسول و `ProvisioningOrchestrator` همان مسیر قبلی (`/api/identity/business-roles`) و همان DTO را می‌بینند؛ فقط منبع داده عوض شده است.

انجام‌شده — **Scope ها**:

| مورد | مسیر |
|---|---|
| رجیستری Scope روی دیتابیس | `Persistence/Stores/ScopeRegistryStore.cs` (`IScopeDefinitionLookup`, `IResourceScopeResolver`, `IScopeRegistryAdmin`) |
| مقدارهای Scope کاربر و گروه | `Persistence/Stores/UserScopeStore.cs` (`IScopedAccessStore`, `IUserScopeReader`) |
| موجودیت‌های جدید | `ScopeValueEntry`، `GroupScopeValue` و `parent_scope_id` روی `ScopeDefinition` |
| جدول‌های جدید | `idn_scope_value` و `idn_group_scope_value`؛ ستون `role_name` روی `idn_user_scope_value` |
| حذف از Keycloak | `KeycloakScopeRegistryStore`، `KeycloakScopeAttributeStore`، `ScopeAttributeProvisioner` و `KeycloakScopeClaimMapper` پاک شدند؛ step `scope-registry` برداشته شد |

رفتار روی PostgreSQL واقعی بررسی شد: ساخت Scope با والد، جلوگیری از تکراری و چرخه، فهرست مقدارها،
قاعده‌ی مقدار فرزند، سیاست Scope نقش، نوشتن/خواندن مقدار کاربر و ادغام با گروه.

انجام‌شده — **Claim ها**:

| مورد | مسیر |
|---|---|
| فروشگاه Claim روی دیتابیس | `Persistence/Stores/ClaimStore.cs` (تعریف، مقدار کاربر و مقدار نقش) |
| اندپوینت‌ها | `src/Hosts/Identity.Gateway/ClaimsEndpoints.cs` (`/api/identity/claims`، `/claims/users/{id}/values`، `/claims/roles/{id}/values`) |
| صفحه کنسول | `src/Hosts/Identity.Admin/Components/Pages/Claims/Claims.razor` و `ClaimDialog.razor` |

رفتار روی PostgreSQL واقعی بررسی شد: ساخت با کلید تمیزشده، `claim.already_exists`، مقدار کاربر و نقش،
‏`claim.not_found`، `role.not_found` و حذف مقدارها همراه با تعریف.

## ۱۲. وضعیت فاز ۴ (انجام‌شده — Access Context)

| مورد | مسیر |
|---|---|
| خواندن از دیتابیس | `Persistence/Stores/AccessResolver.cs`؛ نام کامل مجوز = `{KeycloakClientId}:{نام محلی}` |
| کش L1+L2 | `Persistence/CachedAccessResolver.cs` (حافظه + Redis اختیاری) |
| نسخه‌ی مجوز | جدول `idn_access_version` و `Persistence/AccessVersionStore.cs` |
| ابطال | هر نوشتن در `AuthorizationDbContext.SaveChanges*` نسخه را +۱ می‌کند و کش نسخه را پاک می‌کند |
| اندپوینت | `src/Hosts/Identity.Gateway/AccessContextEndpoints.cs` روی `AccessService` + `IUserScopeReader` |
| مجوزدهی درگاه | `src/Hosts/Identity.Gateway/DatabasePermissionHandler.cs` (منبع دوم؛ Claim توکن هنوز فعال است) |
| مجوزهای درگاه در دیتابیس | `Bootstrap/DatabasePermissionRegistrar.cs` و step `gateway-permissions-db` |

بررسی روی PostgreSQL واقعی: نسخه با هر نوشتن بالا می‌رود، پاسخ کش‌شده تا ابطال معتبر می‌ماند و بعد از
نوشتن، تغییر دیده می‌شود؛ اسکریپت اسکیمای جدید دو بار بدون خطا اجرا شد.

**پل ادمین‌ها (انجام‌شده):** step `super-admins-db` با `Persistence/SuperAdminRoleSync.cs`
نقش `super-admin` را در دیتابیس می‌سازد و اعضای گروه `super-admins` در Keycloak را به آن وصل می‌کند
(فقط افزودن، بدون حذف؛ تکرارپذیر). خواندن اعضا از `IAdminGroupDirectory` روی
‏`KeycloakDirectoryAdapter` است.

## ۱۳. وضعیت پایان‌بندی (انجام‌شده)

| مورد | مسیر |
|---|---|
| کنسول بدون Claim | `src/Hosts/Identity.Admin/Services/ConsoleAccess.cs`؛ `ConsolePage.Can` و `NavMenu` از `/api/identity/access-context` می‌خوانند |
| مجوزدهی در پکیج مصرف‌کننده | `PermissionAuthorizationHandler` وقتی Claim نبود، `ICurrentAccessContext` را می‌پرسد (درگاه پاسخ را کش می‌کند) |
| حذف provisioner | `KeycloakClientRoleProvisioner`، `IKeycloakClientRoleProvisioner`، `KeycloakIamAccessClaimMapper` و اندپوینت `/permissions/reconcile-admin` حذف شدند |
| حذف mapper های Claim | step های `iam-access-claim`، `super-admins` و `permission-claims` برداشته شدند؛ mapper های `perm-*` در scope `iam-permissions` پاک می‌شوند و فقط mapper مخاطب باقی می‌ماند |
| سرویس‌های مصرف‌کننده | باید `AddNexidAccessContext(o => o.GatewayBaseUrl = ...)` را ثبت کنند؛ توکن دیگر `permissions`، `authz.scope.*` و `iam_access` ندارد |
| عضویت کاربر در نقش | `Persistence/Stores/DatabaseUserRoleMapping.cs`؛ عضويت در `idn_user_role` ذخیره می‌شود، نه Group در Keycloak |
| پل کاتالوگ مجوز | `KeycloakPermissionCatalogSync`؛ نام مجوزی که در دیتابیس نیست، هنگام تخصیص از Client Role های Keycloak کپی می‌شود |
| دیتابیس و اسکیمای اجرا | AppHost دیتابیس `identity_authorization` را می‌سازد و `Database__ConnectionStrings__postgres` را به درگاه می‌دهد؛ اسکریپت‌های `deploy/db/postgres/*.sql` در استارتاپ اجرا می‌شوند (`AuthorizationSchemaInitializer`) |
| بررسی واقعی | `bash scripts/smoke-test.sh` همه ۷ مرحله سبز؛ ورود ادمین، access-context، نقش، مجوز، کاربر و Scope |
