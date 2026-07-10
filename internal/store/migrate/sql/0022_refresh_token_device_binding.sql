-- +goose Up
-- Bind each newly issued client refresh credential to the stable device that
-- received it. Nullable preserves upgrade compatibility for rows issued by an
-- older binary; the application only rebinds legacy opaque device subjects.
ALTER TABLE demo.refresh_tokens ADD COLUMN IF NOT EXISTS device_id TEXT;
CREATE INDEX IF NOT EXISTS refresh_tokens_device
    ON demo.refresh_tokens (tenant_id, device_id)
    WHERE device_id IS NOT NULL;

-- +goose Down
DROP INDEX IF EXISTS demo.refresh_tokens_device;
ALTER TABLE demo.refresh_tokens DROP COLUMN IF EXISTS device_id;
