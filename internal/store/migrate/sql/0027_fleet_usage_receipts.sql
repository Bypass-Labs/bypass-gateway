-- +goose Up
-- Durable idempotency receipts keep client retry handling aligned with the
-- append-only audit record and prevent fleet counters from being incremented
-- more than once after a timeout or lost response.
CREATE TABLE IF NOT EXISTS demo.fleet_usage_receipts (
    tenant_id   TEXT NOT NULL CHECK (tenant_id <> '' AND length(tenant_id) <= 128),
    request_id  UUID NOT NULL,
    device_id   TEXT NOT NULL CHECK (device_id <> '' AND length(device_id) <= 128),
    payload_hash BYTEA NOT NULL CHECK (octet_length(payload_hash) = 32),
    recorded_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, request_id)
);

CREATE INDEX IF NOT EXISTS fleet_usage_receipts_tenant_recorded
    ON demo.fleet_usage_receipts (tenant_id, recorded_at DESC);

-- +goose Down
DROP TABLE IF EXISTS demo.fleet_usage_receipts;
