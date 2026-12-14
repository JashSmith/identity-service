-- Identity Service — authorization schema (PostgreSQL).
-- Idempotent: safe to run repeatedly. Mirrors Identity.Infrastructure.Persistence.AuthorizationDbContext.
-- Conventions: table prefix idn_, PK_/FK_/UQ_/IX_/CK_ constraint prefixes, uuid primary keys,
-- audit columns (created_at/by, modified_at/by, version, is_deleted), soft delete.

BEGIN;

CREATE TABLE IF NOT EXISTS idn_application (
    id                  uuid          NOT NULL,
    slug                varchar(64)   NOT NULL,
    name                varchar(200)  NOT NULL,
    description         varchar(1000),
    type                varchar(20)   NOT NULL,
    keycloak_client_id  varchar(200)  NOT NULL,
    client_secret_ref   varchar(300),
    is_active           boolean       NOT NULL DEFAULT true,
    created_at          timestamptz   NOT NULL DEFAULT now(),
    created_by          varchar(200),
    modified_at         timestamptz,
    modified_by         varchar(200),
    version             bigint        NOT NULL DEFAULT 1,
    is_deleted          boolean       NOT NULL DEFAULT false,
    CONSTRAINT pk_idn_application PRIMARY KEY (id),
    CONSTRAINT ck_idn_application_type CHECK (type IN ('Service', 'Web', 'Mcp'))
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_idn_application_slug ON idn_application (slug);
CREATE UNIQUE INDEX IF NOT EXISTS uq_idn_application_keycloak_client ON idn_application (keycloak_client_id);
CREATE INDEX IF NOT EXISTS ix_idn_application_is_deleted ON idn_application (is_deleted);

CREATE TABLE IF NOT EXISTS idn_permission (
    id              uuid          NOT NULL,
    application_id  uuid          NOT NULL,
    name            varchar(200)  NOT NULL,
    description     varchar(1000),
    section         varchar(100),
    page            varchar(100),
    action          varchar(100),
    is_deprecated   boolean       NOT NULL DEFAULT false,
    created_at      timestamptz   NOT NULL DEFAULT now(),
    created_by      varchar(200),
    modified_at     timestamptz,
    modified_by     varchar(200),
    version         bigint        NOT NULL DEFAULT 1,
    is_deleted      boolean       NOT NULL DEFAULT false,
    CONSTRAINT pk_idn_permission PRIMARY KEY (id),
    CONSTRAINT fk_idn_permission_application FOREIGN KEY (application_id)
        REFERENCES idn_application (id) ON DELETE RESTRICT
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_idn_permission_application_name ON idn_permission (application_id, name);
CREATE INDEX IF NOT EXISTS ix_idn_permission_application ON idn_permission (application_id);
CREATE INDEX IF NOT EXISTS ix_idn_permission_is_deleted ON idn_permission (is_deleted);

CREATE TABLE IF NOT EXISTS idn_role (
    id              uuid          NOT NULL,
    name            varchar(150)  NOT NULL,
    description     varchar(1000),
    is_super_admin  boolean       NOT NULL DEFAULT false,
    is_system       boolean       NOT NULL DEFAULT false,
    is_active       boolean       NOT NULL DEFAULT true,
    created_at      timestamptz   NOT NULL DEFAULT now(),
    created_by      varchar(200),
    modified_at     timestamptz,
    modified_by     varchar(200),
    version         bigint        NOT NULL DEFAULT 1,
    is_deleted      boolean       NOT NULL DEFAULT false,
    CONSTRAINT pk_idn_role PRIMARY KEY (id)
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_idn_role_name ON idn_role (name);
CREATE INDEX IF NOT EXISTS ix_idn_role_is_deleted ON idn_role (is_deleted);

CREATE TABLE IF NOT EXISTS idn_role_permission (
    role_id        uuid        NOT NULL,
    permission_id  uuid        NOT NULL,
    created_at     timestamptz NOT NULL DEFAULT now(),
    created_by     varchar(200),
    CONSTRAINT pk_idn_role_permission PRIMARY KEY (role_id, permission_id),
    CONSTRAINT fk_idn_role_permission_role FOREIGN KEY (role_id)
        REFERENCES idn_role (id) ON DELETE CASCADE,
    CONSTRAINT fk_idn_role_permission_permission FOREIGN KEY (permission_id)
        REFERENCES idn_permission (id) ON DELETE RESTRICT
);
CREATE INDEX IF NOT EXISTS ix_idn_role_permission_permission ON idn_role_permission (permission_id);

CREATE TABLE IF NOT EXISTS idn_group (
    id           uuid          NOT NULL,
    name         varchar(150)  NOT NULL,
    description  varchar(1000),
    parent_id    uuid,
    created_at   timestamptz   NOT NULL DEFAULT now(),
    created_by   varchar(200),
    modified_at  timestamptz,
    modified_by  varchar(200),
    version      bigint        NOT NULL DEFAULT 1,
    is_deleted   boolean       NOT NULL DEFAULT false,
    CONSTRAINT pk_idn_group PRIMARY KEY (id),
    CONSTRAINT fk_idn_group_parent FOREIGN KEY (parent_id)
        REFERENCES idn_group (id) ON DELETE RESTRICT,
    CONSTRAINT ck_idn_group_not_self_parent CHECK (parent_id IS NULL OR parent_id <> id)
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_idn_group_name ON idn_group (name);
CREATE INDEX IF NOT EXISTS ix_idn_group_parent ON idn_group (parent_id);
CREATE INDEX IF NOT EXISTS ix_idn_group_is_deleted ON idn_group (is_deleted);

CREATE TABLE IF NOT EXISTS idn_group_role (
    group_id    uuid        NOT NULL,
    role_id     uuid        NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    created_by  varchar(200),
    CONSTRAINT pk_idn_group_role PRIMARY KEY (group_id, role_id),
    CONSTRAINT fk_idn_group_role_group FOREIGN KEY (group_id)
        REFERENCES idn_group (id) ON DELETE CASCADE,
    CONSTRAINT fk_idn_group_role_role FOREIGN KEY (role_id)
        REFERENCES idn_role (id) ON DELETE RESTRICT
);
CREATE INDEX IF NOT EXISTS ix_idn_group_role_role ON idn_group_role (role_id);

-- Users stay in Keycloak: keycloak_user_id is the immutable sub, with no foreign key.
CREATE TABLE IF NOT EXISTS idn_user_role (
    keycloak_user_id  uuid        NOT NULL,
    role_id           uuid        NOT NULL,
    created_at        timestamptz NOT NULL DEFAULT now(),
    created_by        varchar(200),
    CONSTRAINT pk_idn_user_role PRIMARY KEY (keycloak_user_id, role_id),
    CONSTRAINT fk_idn_user_role_role FOREIGN KEY (role_id)
        REFERENCES idn_role (id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS ix_idn_user_role_user ON idn_user_role (keycloak_user_id);

CREATE TABLE IF NOT EXISTS idn_user_group (
    keycloak_user_id  uuid        NOT NULL,
    group_id          uuid        NOT NULL,
    created_at        timestamptz NOT NULL DEFAULT now(),
    created_by        varchar(200),
    CONSTRAINT pk_idn_user_group PRIMARY KEY (keycloak_user_id, group_id),
    CONSTRAINT fk_idn_user_group_group FOREIGN KEY (group_id)
        REFERENCES idn_group (id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS ix_idn_user_group_user ON idn_user_group (keycloak_user_id);

CREATE TABLE IF NOT EXISTS idn_claim_definition (
    id           uuid          NOT NULL,
    key          varchar(100)  NOT NULL,
    value_type   varchar(20)   NOT NULL DEFAULT 'String',
    description  varchar(1000),
    is_active    boolean       NOT NULL DEFAULT true,
    created_at   timestamptz   NOT NULL DEFAULT now(),
    created_by   varchar(200),
    modified_at  timestamptz,
    modified_by  varchar(200),
    version      bigint        NOT NULL DEFAULT 1,
    is_deleted   boolean       NOT NULL DEFAULT false,
    CONSTRAINT pk_idn_claim_definition PRIMARY KEY (id)
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_idn_claim_definition_key ON idn_claim_definition (key);
CREATE INDEX IF NOT EXISTS ix_idn_claim_definition_is_deleted ON idn_claim_definition (is_deleted);

CREATE TABLE IF NOT EXISTS idn_user_claim (
    keycloak_user_id     uuid          NOT NULL,
    claim_definition_id  uuid          NOT NULL,
    value                varchar(500)  NOT NULL,
    created_at           timestamptz   NOT NULL DEFAULT now(),
    created_by           varchar(200),
    CONSTRAINT pk_idn_user_claim PRIMARY KEY (keycloak_user_id, claim_definition_id, value),
    CONSTRAINT fk_idn_user_claim_definition FOREIGN KEY (claim_definition_id)
        REFERENCES idn_claim_definition (id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS idn_role_claim (
    role_id              uuid          NOT NULL,
    claim_definition_id  uuid          NOT NULL,
    value                varchar(500)  NOT NULL,
    created_at           timestamptz   NOT NULL DEFAULT now(),
    created_by           varchar(200),
    CONSTRAINT pk_idn_role_claim PRIMARY KEY (role_id, claim_definition_id, value),
    CONSTRAINT fk_idn_role_claim_role FOREIGN KEY (role_id)
        REFERENCES idn_role (id) ON DELETE CASCADE,
    CONSTRAINT fk_idn_role_claim_definition FOREIGN KEY (claim_definition_id)
        REFERENCES idn_claim_definition (id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS idn_scope_definition (
    id            uuid          NOT NULL,
    key           varchar(100)  NOT NULL,
    display_name  varchar(200)  NOT NULL,
    description   varchar(1000),
    value_type    varchar(20)   NOT NULL DEFAULT 'String',
    is_active     boolean       NOT NULL DEFAULT true,
    parent_scope_id uuid,
    created_at    timestamptz   NOT NULL DEFAULT now(),
    created_by    varchar(200),
    modified_at   timestamptz,
    modified_by   varchar(200),
    version       bigint        NOT NULL DEFAULT 1,
    is_deleted    boolean       NOT NULL DEFAULT false,
    CONSTRAINT pk_idn_scope_definition PRIMARY KEY (id),
    CONSTRAINT fk_idn_scope_definition_parent FOREIGN KEY (parent_scope_id)
        REFERENCES idn_scope_definition (id) ON DELETE RESTRICT
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_idn_scope_definition_key ON idn_scope_definition (key);
CREATE INDEX IF NOT EXISTS ix_idn_scope_definition_parent ON idn_scope_definition (parent_scope_id);
CREATE INDEX IF NOT EXISTS ix_idn_scope_definition_is_deleted ON idn_scope_definition (is_deleted);
-- Idempotent upgrade for databases created before scopes could have a parent.
ALTER TABLE idn_scope_definition
    ADD COLUMN IF NOT EXISTS parent_scope_id uuid;
DO $$ BEGIN
    ALTER TABLE idn_scope_definition
        ADD CONSTRAINT fk_idn_scope_definition_parent FOREIGN KEY (parent_scope_id)
            REFERENCES idn_scope_definition (id) ON DELETE RESTRICT;
EXCEPTION WHEN duplicate_object THEN NULL;
END $$;

CREATE TABLE IF NOT EXISTS idn_scope_value (
    scope_id      uuid          NOT NULL,
    value         varchar(256)  NOT NULL,
    label         varchar(200),
    parent_value  varchar(256),
    created_at    timestamptz   NOT NULL DEFAULT now(),
    created_by    varchar(200),
    CONSTRAINT pk_idn_scope_value PRIMARY KEY (scope_id, value),
    CONSTRAINT fk_idn_scope_value_scope FOREIGN KEY (scope_id)
        REFERENCES idn_scope_definition (id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS idn_resource_scope (
    resource_key  varchar(100)  NOT NULL,
    scope_id      uuid          NOT NULL,
    created_at    timestamptz   NOT NULL DEFAULT now(),
    CONSTRAINT pk_idn_resource_scope PRIMARY KEY (resource_key, scope_id),
    CONSTRAINT fk_idn_resource_scope_scope FOREIGN KEY (scope_id)
        REFERENCES idn_scope_definition (id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS idn_role_scope_restriction (
    role_id     uuid        NOT NULL,
    scope_id    uuid        NOT NULL,
    is_required boolean     NOT NULL DEFAULT false,
    created_at  timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT pk_idn_role_scope_restriction PRIMARY KEY (role_id, scope_id),
    CONSTRAINT fk_idn_role_scope_restriction_role FOREIGN KEY (role_id)
        REFERENCES idn_role (id) ON DELETE CASCADE,
    CONSTRAINT fk_idn_role_scope_restriction_scope FOREIGN KEY (scope_id)
        REFERENCES idn_scope_definition (id) ON DELETE CASCADE
);
-- Idempotent upgrade for databases created before the required flag existed.
ALTER TABLE idn_role_scope_restriction
    ADD COLUMN IF NOT EXISTS is_required boolean NOT NULL DEFAULT false;

CREATE TABLE IF NOT EXISTS idn_user_scope_value (
    keycloak_user_id  uuid          NOT NULL,
    role_name         varchar(150)  NOT NULL DEFAULT '',
    scope_id          uuid          NOT NULL,
    value             varchar(256)  NOT NULL,
    created_at        timestamptz   NOT NULL DEFAULT now(),
    created_by        varchar(200),
    CONSTRAINT pk_idn_user_scope_value PRIMARY KEY (keycloak_user_id, role_name, scope_id, value),
    CONSTRAINT fk_idn_user_scope_value_scope FOREIGN KEY (scope_id)
        REFERENCES idn_scope_definition (id) ON DELETE CASCADE
);
-- Idempotent upgrade: values are now held per business role ('' = a direct value).
ALTER TABLE idn_user_scope_value
    ADD COLUMN IF NOT EXISTS role_name varchar(150) NOT NULL DEFAULT '';
DO $$ BEGIN
    ALTER TABLE idn_user_scope_value DROP CONSTRAINT IF EXISTS pk_idn_user_scope_value;
    ALTER TABLE idn_user_scope_value
        ADD CONSTRAINT pk_idn_user_scope_value PRIMARY KEY (keycloak_user_id, role_name, scope_id, value);
EXCEPTION WHEN duplicate_object THEN NULL;
END $$;
CREATE INDEX IF NOT EXISTS ix_idn_user_scope_value_user ON idn_user_scope_value (keycloak_user_id);

CREATE TABLE IF NOT EXISTS idn_group_scope_value (
    group_id    uuid          NOT NULL,
    scope_id    uuid          NOT NULL,
    value       varchar(256)  NOT NULL,
    created_at  timestamptz   NOT NULL DEFAULT now(),
    created_by  varchar(200),
    CONSTRAINT pk_idn_group_scope_value PRIMARY KEY (group_id, scope_id, value),
    CONSTRAINT fk_idn_group_scope_value_group FOREIGN KEY (group_id)
        REFERENCES idn_group (id) ON DELETE CASCADE,
    CONSTRAINT fk_idn_group_scope_value_scope FOREIGN KEY (scope_id)
        REFERENCES idn_scope_definition (id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS ix_idn_group_scope_value_group ON idn_group_scope_value (group_id);

-- One row: the authorization version. Every write to authorization data increments it, so cached
-- access contexts (which carry it in their key) are retired without a scan.
CREATE TABLE IF NOT EXISTS idn_access_version (
    id          integer     NOT NULL,
    version     bigint      NOT NULL DEFAULT 1,
    updated_at  timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT pk_idn_access_version PRIMARY KEY (id),
    CONSTRAINT ck_idn_access_version_single CHECK (id = 1)
);
INSERT INTO idn_access_version (id) VALUES (1) ON CONFLICT (id) DO NOTHING;

CREATE TABLE IF NOT EXISTS idn_access_audit (
    id              uuid          NOT NULL,
    occurred_at     timestamptz   NOT NULL DEFAULT now(),
    actor_sub       varchar(200),
    action          varchar(100)  NOT NULL,
    target_type     varchar(100),
    target_id       uuid,
    payload         jsonb,
    correlation_id  varchar(100),
    created_at      timestamptz   NOT NULL DEFAULT now(),
    created_by      varchar(200),
    modified_at     timestamptz,
    modified_by     varchar(200),
    version         bigint        NOT NULL DEFAULT 1,
    is_deleted      boolean       NOT NULL DEFAULT false,
    CONSTRAINT pk_idn_access_audit PRIMARY KEY (id)
);
CREATE INDEX IF NOT EXISTS ix_idn_access_audit_occurred_at ON idn_access_audit (occurred_at);
CREATE INDEX IF NOT EXISTS ix_idn_access_audit_is_deleted ON idn_access_audit (is_deleted);

COMMIT;
