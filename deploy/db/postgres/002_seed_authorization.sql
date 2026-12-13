-- Identity Service — seed data (PostgreSQL). Idempotent: safe to run repeatedly.
-- Seeds the always-present super-admin role and the default data scope dimensions.

BEGIN;

-- The super-admin role must always exist and must never be deleted.
INSERT INTO idn_role (id, name, description, is_super_admin, is_system, is_active, created_by)
VALUES (
    '00000000-0000-0000-0000-000000000001',
    'super-admin',
    'Always-present unrestricted role; holds every permission and every scope.',
    true,
    true,
    true,
    'system'
)
ON CONFLICT (id) DO UPDATE
    SET is_super_admin = true,
        is_system = true,
        is_active = true,
        is_deleted = false;

CREATE UNIQUE INDEX IF NOT EXISTS uq_idn_role_name ON idn_role (name);

INSERT INTO idn_scope_definition (id, key, display_name, description, value_type, is_active, created_by)
VALUES
    ('00000000-0000-0000-0000-000000000101', 'region', 'Region', 'Geographic region (e.g. tehran-2)', 'String', true, 'system'),
    ('00000000-0000-0000-0000-000000000102', 'branch', 'Branch', 'Branch or office', 'String', true, 'system')
ON CONFLICT (key) DO NOTHING;

-- The sample order service is seeded as a registered application so the local stack works
-- before any service registers itself.
INSERT INTO idn_application (id, slug, name, description, type, keycloak_client_id, is_active, created_by)
VALUES (
    '00000000-0000-0000-0000-000000000201',
    'order-service',
    'Order Service (sample)',
    'Sample consumer used by the local docker compose stack.',
    'Service',
    'order-service',
    true,
    'system'
)
ON CONFLICT (id) DO NOTHING;

COMMIT;
