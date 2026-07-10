-- +goose Up
-- Tenant-owned monitored-tool inventory. Built-in tools remain code-defined and
-- are intentionally absent from this table so they cannot be mutated or deleted.
CREATE TABLE IF NOT EXISTS demo.monitored_tools (
    tenant_id TEXT NOT NULL CHECK (tenant_id <> '' AND tenant_id = lower(tenant_id) AND length(tenant_id) <= 128),
    id         TEXT NOT NULL CHECK (id <> '' AND length(id) <= 64),
    domain     TEXT NOT NULL CHECK (domain <> '' AND domain = lower(domain) AND length(domain) <= 253),
    name       TEXT NOT NULL CHECK (name <> '' AND length(name) <= 128),
    category   TEXT NOT NULL CHECK (category IN ('sanctioned', 'unsanctioned', 'blocked')),
    added_by   TEXT NOT NULL DEFAULT '' CHECK (length(added_by) <= 320),
    added_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, id),
    CONSTRAINT monitored_tools_tenant_domain_unique UNIQUE (tenant_id, domain)
);

CREATE INDEX IF NOT EXISTS monitored_tools_tenant_added
    ON demo.monitored_tools (tenant_id, added_at, id);

-- +goose Down
DROP TABLE IF EXISTS demo.monitored_tools;
