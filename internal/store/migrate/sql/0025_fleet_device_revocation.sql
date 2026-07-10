-- +goose Up
-- Retain a durable tombstone for revoked devices. Deleting the row would let a
-- shared enrollment App ID recreate the same device and revive unexpired JWTs.
ALTER TABLE demo.fleet_devices ADD COLUMN IF NOT EXISTS revoked_at TIMESTAMPTZ;

CREATE INDEX IF NOT EXISTS fleet_devices_active_tenant
    ON demo.fleet_devices (tenant_id, last_seen_at DESC)
    WHERE revoked_at IS NULL;

-- +goose Down
DROP INDEX IF EXISTS demo.fleet_devices_active_tenant;
ALTER TABLE demo.fleet_devices DROP COLUMN IF EXISTS revoked_at;
