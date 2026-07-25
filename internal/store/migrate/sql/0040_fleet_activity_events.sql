-- +goose Up
-- Fleet Activity is a tenant read model, not process-local diagnostic state.
-- Persist the complete, already-validated client event so a POST accepted by
-- one gateway replica is immediately visible from every other replica and
-- remains visible across restarts.
CREATE TABLE IF NOT EXISTS demo.fleet_activity_events (
    tenant_id    TEXT NOT NULL
        CHECK (tenant_id <> '' AND length(tenant_id) <= 128),
    request_id   UUID NOT NULL,
    device_id    TEXT NOT NULL
        CHECK (device_id <> '' AND length(device_id) <= 128),
    observed_at  TIMESTAMPTZ NOT NULL,
    source       TEXT NOT NULL
        CHECK (source IN ('extension', 'macos', 'windows', 'linux', 'unknown')),
    event_payload JSONB NOT NULL
        CHECK (jsonb_typeof(event_payload) = 'object'),
    PRIMARY KEY (tenant_id, request_id)
);

CREATE INDEX IF NOT EXISTS fleet_activity_events_tenant_observed
    ON demo.fleet_activity_events (tenant_id, observed_at DESC, request_id DESC);

-- The runtime needs the same tenant-scoped CRUD surface used by admission,
-- bounded retention, and Activity reads.
-- +goose StatementBegin
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aifw_runtime_role') THEN
        GRANT USAGE ON SCHEMA demo TO aifw_runtime_role;
        GRANT SELECT, INSERT, DELETE ON demo.fleet_activity_events
            TO aifw_runtime_role;
    END IF;
END
$$;
-- +goose StatementEnd

-- +goose Down
-- Never make a binary rollback silently erase tenant investigation history.
LOCK TABLE demo.fleet_activity_events IN ACCESS EXCLUSIVE MODE;

-- +goose StatementBegin
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM demo.fleet_activity_events) THEN
        RAISE EXCEPTION 'migration 40 downgrade refused: durable fleet activity exists';
    END IF;
END
$$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aifw_runtime_role') THEN
        REVOKE ALL PRIVILEGES ON demo.fleet_activity_events FROM aifw_runtime_role;
    END IF;
END
$$;
-- +goose StatementEnd

DROP TABLE IF EXISTS demo.fleet_activity_events;
