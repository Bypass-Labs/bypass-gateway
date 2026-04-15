-- +goose Up
CREATE TABLE catalog_versions (
  id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id       TEXT NULL,
  raw             BYTEA NOT NULL,
  sha256          BYTEA NOT NULL,
  live            BOOLEAN NOT NULL DEFAULT false,
  created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
  created_by_hmac BYTEA NULL,
  CHECK (octet_length(sha256) = 32)
);
CREATE UNIQUE INDEX catalog_versions_unique
  ON catalog_versions (COALESCE(tenant_id, ''), sha256);
CREATE UNIQUE INDEX catalog_versions_one_live
  ON catalog_versions (COALESCE(tenant_id, '')) WHERE live;

-- +goose Down
DROP TABLE IF EXISTS catalog_versions;
