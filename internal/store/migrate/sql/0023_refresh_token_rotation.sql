-- +goose Up
-- Keep consumed refresh-token digests as replay markers. Existing rows remain
-- family-less until their first successful rotation so upgrades do not require
-- inventing or exposing new client credentials.
ALTER TABLE demo.refresh_tokens ADD COLUMN IF NOT EXISTS family_id TEXT;
ALTER TABLE demo.refresh_tokens ADD COLUMN IF NOT EXISTS generation BIGINT NOT NULL DEFAULT 0;
ALTER TABLE demo.refresh_tokens ADD COLUMN IF NOT EXISTS consumed_at TIMESTAMPTZ;
ALTER TABLE demo.refresh_tokens ADD COLUMN IF NOT EXISTS revoked_at TIMESTAMPTZ;

CREATE INDEX IF NOT EXISTS refresh_tokens_family
    ON demo.refresh_tokens (family_id)
    WHERE family_id IS NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS refresh_tokens_family_active
    ON demo.refresh_tokens (family_id)
    WHERE family_id IS NOT NULL AND consumed_at IS NULL AND revoked_at IS NULL;

-- +goose Down
DROP INDEX IF EXISTS demo.refresh_tokens_family_active;
DROP INDEX IF EXISTS demo.refresh_tokens_family;
ALTER TABLE demo.refresh_tokens DROP COLUMN IF EXISTS revoked_at;
ALTER TABLE demo.refresh_tokens DROP COLUMN IF EXISTS consumed_at;
ALTER TABLE demo.refresh_tokens DROP COLUMN IF EXISTS generation;
ALTER TABLE demo.refresh_tokens DROP COLUMN IF EXISTS family_id;
