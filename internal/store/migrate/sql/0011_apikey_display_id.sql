-- +goose Up
-- +goose StatementBegin
-- YAML-authored API keys carry a human-readable id like "smoke-key" or
-- "ci-runner". The database primary key stays as a UUID; the
-- display_id holds the YAML-authored identifier for operator display
-- and for seed idempotency. Uniqueness is per-tenant.
ALTER TABLE api_keys
  ADD COLUMN display_id TEXT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS api_keys_tenant_display_id_uniq
  ON api_keys (tenant_id, display_id)
  WHERE display_id IS NOT NULL;
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP INDEX IF EXISTS api_keys_tenant_display_id_uniq;
ALTER TABLE api_keys DROP COLUMN IF EXISTS display_id;
-- +goose StatementEnd
