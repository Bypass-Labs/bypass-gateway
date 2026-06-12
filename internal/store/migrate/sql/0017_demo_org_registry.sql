-- +goose Up
-- Persistent org provisioning tables for the demo multi-tenancy system.
-- Signing keys, org records, refresh tokens, and fleet devices survive
-- server restarts instead of living only in memory.

CREATE TABLE IF NOT EXISTS demo.signing_keys (
    kid        TEXT PRIMARY KEY,
    priv_seed  BYTEA NOT NULL,
    pub_key    BYTEA NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS demo.org_registry (
    tenant_id    TEXT PRIMARY KEY,
    app_id       TEXT NOT NULL UNIQUE,
    admin_email  TEXT NOT NULL,
    sso_provider TEXT NOT NULL DEFAULT 'none',
    entra_tenant TEXT,
    groups       JSONB NOT NULL DEFAULT '[]',
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS demo.refresh_tokens (
    token      TEXT PRIMARY KEY,
    app_id     TEXT NOT NULL,
    email      TEXT NOT NULL,
    tenant_id  TEXT NOT NULL,
    roles      JSONB NOT NULL DEFAULT '[]',
    expires_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS refresh_tokens_app_id ON demo.refresh_tokens (app_id);

CREATE TABLE IF NOT EXISTS demo.fleet_devices (
    device_id        TEXT PRIMARY KEY,
    hostname         TEXT NOT NULL,
    os               TEXT,
    os_version       TEXT,
    username         TEXT,
    email            TEXT,
    tenant_id        TEXT NOT NULL,
    app_id           TEXT NOT NULL,
    enrolled_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    total_requests   INTEGER NOT NULL DEFAULT 0,
    total_tokens_in  INTEGER NOT NULL DEFAULT 0,
    total_tokens_out INTEGER NOT NULL DEFAULT 0,
    version          TEXT,
    role             TEXT
);
CREATE INDEX IF NOT EXISTS fleet_devices_tenant ON demo.fleet_devices (tenant_id);

-- +goose Down
DROP TABLE IF EXISTS demo.fleet_devices;
DROP TABLE IF EXISTS demo.refresh_tokens;
DROP TABLE IF EXISTS demo.org_registry;
DROP TABLE IF EXISTS demo.signing_keys;
