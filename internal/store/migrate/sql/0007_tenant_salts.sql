-- +goose Up
CREATE TABLE tenant_salts (
  tenant_id  TEXT PRIMARY KEY REFERENCES tenants(id) ON DELETE CASCADE,
  salt       BYTEA NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  zeroed_at  TIMESTAMPTZ NULL,
  CHECK (octet_length(salt) = 32)
);

-- +goose Down
DROP TABLE IF EXISTS tenant_salts;
