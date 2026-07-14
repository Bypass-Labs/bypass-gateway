-- +goose Up
-- Role-budget counters must survive gateway restarts and remain atomic across
-- replicas. Counter keys contain a tenant identifier and a truncated HMAC of
-- the subject; raw user identities are never persisted here.
CREATE TABLE IF NOT EXISTS demo.gateway_budget_counters (
    counter_key   TEXT PRIMARY KEY
        CHECK (counter_key <> '' AND octet_length(counter_key) <= 512),
    counter_value BIGINT NOT NULL,
    expires_at    TIMESTAMPTZ,
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS gateway_budget_counters_expiry
    ON demo.gateway_budget_counters (expires_at)
    WHERE expires_at IS NOT NULL;

-- The gateway's runtime connection needs only this table inside the demo
-- schema. Guard the grant for restricted development databases where the
-- production role cannot be created.
-- +goose StatementBegin
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aifw_runtime_role') THEN
        GRANT USAGE ON SCHEMA demo TO aifw_runtime_role;
        GRANT SELECT, INSERT, UPDATE, DELETE ON demo.gateway_budget_counters
            TO aifw_runtime_role;
    END IF;
END
$$;
-- +goose StatementEnd

-- +goose Down
-- Serialize the safety decision with runtime counter mutations. A mutation
-- either commits before this lock and is observed below, or waits until the
-- rollback transaction finishes and then fails against the removed table.
LOCK TABLE demo.gateway_budget_counters IN ACCESS EXCLUSIVE MODE;

-- Do not silently erase live accounting state during a rollback.
-- +goose StatementBegin
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM demo.gateway_budget_counters) THEN
        RAISE EXCEPTION 'migration 36 downgrade refused: durable gateway budget counters exist';
    END IF;
END
$$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aifw_runtime_role') THEN
        REVOKE ALL PRIVILEGES ON demo.gateway_budget_counters FROM aifw_runtime_role;
        REVOKE USAGE ON SCHEMA demo FROM aifw_runtime_role;
    END IF;
END
$$;
-- +goose StatementEnd

DROP TABLE IF EXISTS demo.gateway_budget_counters;
