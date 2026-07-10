-- +goose Up
-- Keep each provisioned tenant's role policy beside its durable org record so
-- onboarding can create identity and initial enforcement state atomically.

ALTER TABLE demo.org_registry
    ADD COLUMN IF NOT EXISTS policy_roles BYTEA;

-- +goose Down
ALTER TABLE demo.org_registry
    DROP COLUMN IF EXISTS policy_roles;
