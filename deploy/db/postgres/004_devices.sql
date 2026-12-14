-- Device control plane: organizational units, devices and their credentials. Idempotent.
CREATE TABLE IF NOT EXISTS idn_ou (
    id            uuid        PRIMARY KEY,
    name          varchar(150) NOT NULL,
    parent_id     uuid        REFERENCES idn_ou(id) ON DELETE RESTRICT,
    external_ref  varchar(500),
    created_at    timestamptz NOT NULL DEFAULT now(),
    created_by    varchar(200),
    modified_at   timestamptz,
    modified_by   varchar(200),
    version       bigint      NOT NULL DEFAULT 1,
    is_deleted    boolean     NOT NULL DEFAULT false
);
CREATE INDEX IF NOT EXISTS ix_idn_ou_parent ON idn_ou(parent_id);
CREATE INDEX IF NOT EXISTS ix_idn_ou_name ON idn_ou(name);

CREATE TABLE IF NOT EXISTS idn_device (
    id              uuid        PRIMARY KEY,
    hostname        varchar(255) NOT NULL,
    os              varchar(50)  NOT NULL,
    ou_id           uuid        REFERENCES idn_ou(id) ON DELETE SET NULL,
    assigned_user_id uuid,
    state           varchar(20)  NOT NULL DEFAULT 'Pending',
    last_seen_at    timestamptz,
    agent_version   varchar(50),
    fingerprint     varchar(256),
    created_at      timestamptz NOT NULL DEFAULT now(),
    created_by      varchar(200),
    modified_at     timestamptz,
    modified_by     varchar(200),
    version         bigint      NOT NULL DEFAULT 1,
    is_deleted      boolean     NOT NULL DEFAULT false
);
CREATE INDEX IF NOT EXISTS ix_idn_device_ou ON idn_device(ou_id);
CREATE INDEX IF NOT EXISTS ix_idn_device_state ON idn_device(state);
CREATE INDEX IF NOT EXISTS ix_idn_device_hostname ON idn_device(hostname);

CREATE TABLE IF NOT EXISTS idn_device_credential (
    id            uuid        PRIMARY KEY,
    device_id     uuid        NOT NULL REFERENCES idn_device(id) ON DELETE CASCADE,
    kind          varchar(20) NOT NULL,
    thumbprint    varchar(256) NOT NULL,
    issued_at     timestamptz NOT NULL,
    expires_at    timestamptz NOT NULL,
    revoked_at    timestamptz,
    created_at    timestamptz NOT NULL DEFAULT now(),
    created_by    varchar(200),
    modified_at   timestamptz,
    modified_by   varchar(200),
    version       bigint      NOT NULL DEFAULT 1,
    is_deleted    boolean     NOT NULL DEFAULT false
);
CREATE INDEX IF NOT EXISTS ix_idn_device_credential_device ON idn_device_credential(device_id);
CREATE INDEX IF NOT EXISTS ix_idn_device_credential_thumbprint ON idn_device_credential(thumbprint);

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'ck_idn_device_state') THEN
        ALTER TABLE idn_device ADD CONSTRAINT ck_idn_device_state
            CHECK (state IN ('Pending','Active','Revoked'));
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'ck_idn_device_credential_kind') THEN
        ALTER TABLE idn_device_credential ADD CONSTRAINT ck_idn_device_credential_kind
            CHECK (kind IN ('mtls','oidc-device'));
    END IF;
END $$;

-- Migrate organizational groups (idn_group) into idn_ou, preserving ids and parents.
INSERT INTO idn_ou (id, name, parent_id, created_at, created_by, version, is_deleted)
SELECT g.id, g.name, g.parent_id, g.created_at, g.created_by, g.version, g.is_deleted
FROM idn_group g
WHERE NOT EXISTS (SELECT 1 FROM idn_ou o WHERE o.id = g.id)
ON CONFLICT (id) DO NOTHING;
