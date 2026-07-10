-- +goose Up
-- Client-generated device IDs are only unique within an organization. Keep
-- the tenant in the primary key so enrollment or telemetry from one tenant
-- cannot replace another tenant's device record.
ALTER TABLE demo.fleet_devices DROP CONSTRAINT IF EXISTS fleet_devices_pkey;
ALTER TABLE demo.fleet_devices ADD PRIMARY KEY (tenant_id, device_id);

-- +goose Down
-- A downgrade cannot represent duplicate device IDs across tenants. Retain
-- the newest record for each ID before restoring the legacy global key.
DELETE FROM demo.fleet_devices older
USING demo.fleet_devices newer
WHERE older.device_id = newer.device_id
  AND (older.last_seen_at, older.tenant_id) < (newer.last_seen_at, newer.tenant_id);
ALTER TABLE demo.fleet_devices DROP CONSTRAINT IF EXISTS fleet_devices_pkey;
ALTER TABLE demo.fleet_devices ADD PRIMARY KEY (device_id);
