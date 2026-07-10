-- +goose Up
-- Self-service identity is bound to one organization. Enforce the invariant
-- in PostgreSQL so concurrent gateway processes cannot provision the same
-- verified administrator into separate tenants.
CREATE UNIQUE INDEX IF NOT EXISTS org_registry_admin_email_unique
    ON demo.org_registry (LOWER(admin_email));

-- +goose Down
DROP INDEX IF EXISTS demo.org_registry_admin_email_unique;
