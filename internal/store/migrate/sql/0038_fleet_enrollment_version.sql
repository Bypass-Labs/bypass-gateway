-- +goose Up
-- Preserve version provenance established by the validated schema-one
-- enrollment handshake separately from client-reported usage telemetry.
-- Existing rows intentionally remain NULL: the display version may have come
-- from untrusted telemetry and is not safe to backfill.
ALTER TABLE demo.fleet_devices
    ADD COLUMN IF NOT EXISTS enrollment_version TEXT;

-- +goose Down
-- Retain this additive nullable column. Older binaries use explicit column
-- lists and safely ignore it, while retaining it prevents migration rollback
-- from racing current enrollment queries or discarding trusted provenance.
SELECT 1;
