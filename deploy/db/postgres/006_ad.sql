-- Active Directory connections and sync runs. Idempotent.
CREATE TABLE IF NOT EXISTS idn_ad_connection (
    id            uuid        PRIMARY KEY,
    name          varchar(200) NOT NULL,
    host          varchar(255) NOT NULL,
    port          integer     NOT NULL DEFAULT 636,
    base_dn       varchar(500) NOT NULL,
    bind_dn       varchar(500) NOT NULL,
    bind_password_ref varchar(300),
    use_ldaps     boolean     NOT NULL DEFAULT true,
    created_at    timestamptz NOT NULL DEFAULT now(),
    created_by    varchar(200),
    modified_at   timestamptz,
    modified_by   varchar(200),
    version       bigint      NOT NULL DEFAULT 1,
    is_deleted    boolean     NOT NULL DEFAULT false
);
CREATE INDEX IF NOT EXISTS ix_idn_ad_connection_name ON idn_ad_connection(name);

CREATE TABLE IF NOT EXISTS idn_ad_sync_run (
    id            uuid        PRIMARY KEY,
    connection_id uuid        NOT NULL REFERENCES idn_ad_connection(id) ON DELETE CASCADE,
    started_at    timestamptz NOT NULL DEFAULT now(),
    finished_at   timestamptz,
    status        varchar(20) NOT NULL DEFAULT 'Running',
    users_synced  integer     NOT NULL DEFAULT 0,
    error         text
);
CREATE INDEX IF NOT EXISTS ix_idn_ad_sync_run_connection ON idn_ad_sync_run(connection_id);
