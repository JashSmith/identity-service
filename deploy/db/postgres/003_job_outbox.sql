-- Job outbox for IJobDispatcher. Idempotent: safe to run on every start.
CREATE TABLE IF NOT EXISTS idn_job_outbox (
    id            uuid        PRIMARY KEY,
    type          text        NOT NULL,
    payload       jsonb       NOT NULL DEFAULT '{}'::jsonb,
    state         text        NOT NULL DEFAULT 'Pending',
    attempts      integer     NOT NULL DEFAULT 0,
    created_at    timestamptz NOT NULL DEFAULT now(),
    scheduled_at  timestamptz,
    started_at    timestamptz,
    finished_at   timestamptz,
    last_error    text
);

CREATE INDEX IF NOT EXISTS ix_idn_job_outbox_state_scheduled
    ON idn_job_outbox (state, scheduled_at, created_at);

CREATE INDEX IF NOT EXISTS ix_idn_job_outbox_type
    ON idn_job_outbox (type);

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'ck_idn_job_outbox_state'
    ) THEN
        ALTER TABLE idn_job_outbox
            ADD CONSTRAINT ck_idn_job_outbox_state
            CHECK (state IN ('Pending','Running','Succeeded','Failed','Cancelled'));
    END IF;
END $$;
