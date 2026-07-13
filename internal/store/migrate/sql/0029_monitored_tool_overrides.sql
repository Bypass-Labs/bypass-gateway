-- +goose Up
-- Built-in AI service identity remains code-defined. This table stores only a
-- tenant's category delta, allowing catalog defaults to evolve without copying
-- canonical names and domains into tenant-owned rows.
CREATE TABLE IF NOT EXISTS demo.monitored_tool_overrides (
    tenant_id TEXT NOT NULL CHECK (tenant_id <> '' AND tenant_id = lower(tenant_id) AND length(tenant_id) <= 128),
    tool_id    TEXT NOT NULL CHECK (tool_id <> '' AND length(tool_id) <= 64),
    category   TEXT NOT NULL CHECK (category IN ('sanctioned', 'unsanctioned', 'blocked')),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, tool_id)
);

-- +goose Down
DROP TABLE IF EXISTS demo.monitored_tool_overrides;
