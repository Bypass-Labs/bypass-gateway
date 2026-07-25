-- +goose Up
-- Device routing is an enforcement input consumed by independently scheduled
-- gateway and client-sync requests. Keep it durable so a dashboard write on
-- one gateway instance cannot disagree with a policy bundle built by another.
CREATE TABLE IF NOT EXISTS demo.device_routing_configs (
    tenant_id TEXT PRIMARY KEY CHECK (
      tenant_id <> '' AND tenant_id = lower(tenant_id) AND length(tenant_id) <= 128
    ),
    traffic_modes JSONB NOT NULL DEFAULT '{"windows":"ai_only","macos":"ai_only","linux":"ai_only"}'::jsonb,
    traffic_exclusions JSONB NOT NULL DEFAULT '{"windows":[],"macos":[],"linux":[]}'::jsonb,
    revision BIGINT NOT NULL DEFAULT 1 CHECK (revision >= 1),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (jsonb_typeof(traffic_modes) = 'object'),
    CHECK (jsonb_typeof(traffic_exclusions) = 'object'),
    CHECK ((traffic_modes - 'windows' - 'macos' - 'linux') = '{}'::jsonb),
    CHECK ((traffic_exclusions - 'windows' - 'macos' - 'linux') = '{}'::jsonb),
    CHECK (traffic_modes->>'windows' IN ('all','ai_only','all_plus_exclusions')),
    CHECK (traffic_modes->>'macos' IN ('all','ai_only','all_plus_exclusions')),
    CHECK (traffic_modes->>'linux' IN ('all','ai_only','all_plus_exclusions')),
    CHECK (jsonb_typeof(traffic_exclusions->'windows') = 'array'),
    CHECK (jsonb_typeof(traffic_exclusions->'macos') = 'array'),
    CHECK (jsonb_typeof(traffic_exclusions->'linux') = 'array')
);

-- The production gateway uses a restricted runtime role. Give it access only
-- to this enforcement input rather than broad demo-schema write privileges.
-- +goose StatementBegin
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aifw_runtime_role') THEN
        GRANT USAGE ON SCHEMA demo TO aifw_runtime_role;
        GRANT SELECT, INSERT, UPDATE ON demo.device_routing_configs
            TO aifw_runtime_role;
    END IF;
END
$$;
-- +goose StatementEnd

-- +goose Down
-- Retain enforcement state across binary rollback. Older binaries use explicit
-- tables and safely ignore this additive relation; dropping it would silently
-- revert every tenant to AI-only routing on the next upgrade.
SELECT 1;
