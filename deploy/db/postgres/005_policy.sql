-- Policy control plane: policies, assignments, decision log, resources, compliance. Idempotent.
CREATE TABLE IF NOT EXISTS idn_policy (
    id            uuid        PRIMARY KEY,
    name          varchar(200),
    description   varchar(1000),
    kind          varchar(20)  NOT NULL DEFAULT 'Hardware',
    effect        varchar(10)  NOT NULL DEFAULT 'Deny',
    schedule      varchar(255),
    conditions    jsonb,
    priority      integer      NOT NULL DEFAULT 0,
    created_at    timestamptz NOT NULL DEFAULT now(),
    created_by    varchar(200),
    modified_at   timestamptz,
    modified_by   varchar(200),
    version       bigint      NOT NULL DEFAULT 1,
    is_deleted    boolean     NOT NULL DEFAULT false
);
CREATE INDEX IF NOT EXISTS ix_idn_policy_kind ON idn_policy(kind);

CREATE TABLE IF NOT EXISTS idn_policy_assignment (
    id            uuid        PRIMARY KEY,
    policy_id     uuid        NOT NULL REFERENCES idn_policy(id) ON DELETE CASCADE,
    target_kind   varchar(20) NOT NULL,
    target_id     varchar(200) NOT NULL,
    created_at    timestamptz NOT NULL DEFAULT now(),
    created_by    varchar(200),
    modified_at   timestamptz,
    modified_by   varchar(200),
    version       bigint      NOT NULL DEFAULT 1,
    is_deleted    boolean     NOT NULL DEFAULT false
);
CREATE INDEX IF NOT EXISTS ix_idn_policy_assignment_target ON idn_policy_assignment(target_kind, target_id);
CREATE INDEX IF NOT EXISTS ix_idn_policy_assignment_policy ON idn_policy_assignment(policy_id);

CREATE TABLE IF NOT EXISTS idn_policy_decision_log (
    id             uuid        PRIMARY KEY,
    subject        varchar(200) NOT NULL,
    resource       varchar(500) NOT NULL,
    decision       varchar(10)  NOT NULL,
    policy_ids     text,
    occurred_at    timestamptz  NOT NULL DEFAULT now(),
    correlation_id varchar(100)
);
CREATE INDEX IF NOT EXISTS ix_idn_policy_decision_log_occurred ON idn_policy_decision_log(occurred_at);

CREATE TABLE IF NOT EXISTS idn_resource (
    id            uuid        PRIMARY KEY,
    kind          varchar(20)  NOT NULL DEFAULT 'Printer',
    identifier    varchar(255) NOT NULL,
    device_id     uuid        REFERENCES idn_device(id) ON DELETE SET NULL,
    ou_id         uuid        REFERENCES idn_ou(id) ON DELETE SET NULL,
    created_at    timestamptz NOT NULL DEFAULT now(),
    created_by    varchar(200),
    modified_at   timestamptz,
    modified_by   varchar(200),
    version       bigint      NOT NULL DEFAULT 1,
    is_deleted    boolean     NOT NULL DEFAULT false
);
CREATE INDEX IF NOT EXISTS ix_idn_resource_kind ON idn_resource(kind);
CREATE INDEX IF NOT EXISTS ix_idn_resource_device ON idn_resource(device_id);

CREATE TABLE IF NOT EXISTS idn_compliance_state (
    id            uuid        PRIMARY KEY,
    device_id     uuid        NOT NULL REFERENCES idn_device(id) ON DELETE CASCADE,
    policy_id     uuid        REFERENCES idn_policy(id) ON DELETE SET NULL,
    state         varchar(20) NOT NULL DEFAULT 'Unknown',
    checked_at    timestamptz NOT NULL DEFAULT now(),
    created_at    timestamptz NOT NULL DEFAULT now(),
    created_by    varchar(200),
    modified_at   timestamptz,
    modified_by   varchar(200),
    version       bigint      NOT NULL DEFAULT 1,
    is_deleted    boolean     NOT NULL DEFAULT false
);
CREATE INDEX IF NOT EXISTS ix_idn_compliance_state_device ON idn_compliance_state(device_id);

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'ck_idn_policy_effect') THEN
        ALTER TABLE idn_policy ADD CONSTRAINT ck_idn_policy_effect CHECK (effect IN ('Allow','Deny'));
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'ck_idn_policy_kind') THEN
        ALTER TABLE idn_policy ADD CONSTRAINT ck_idn_policy_kind CHECK (kind IN ('Hardware','Access','Network'));
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'ck_idn_policy_assignment_target') THEN
        ALTER TABLE idn_policy_assignment ADD CONSTRAINT ck_idn_policy_assignment_target
            CHECK (target_kind IN ('User','Role','Group','Ou','Device'));
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'ck_idn_resource_kind') THEN
        ALTER TABLE idn_resource ADD CONSTRAINT ck_idn_resource_kind CHECK (kind IN ('Printer','UsbClass','Network'));
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'ck_idn_compliance_state') THEN
        ALTER TABLE idn_compliance_state ADD CONSTRAINT ck_idn_compliance_state CHECK (state IN ('Compliant','NonCompliant','Unknown'));
    END IF;
END $$;
