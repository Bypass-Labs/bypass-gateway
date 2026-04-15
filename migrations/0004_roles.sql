-- +goose Up
CREATE TABLE roles (
  tenant_id        TEXT NULL,
  name             TEXT NOT NULL,
  live_version_id  UUID,
  sensitive        BOOLEAN NOT NULL DEFAULT false,
  created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX roles_unique_name
  ON roles (COALESCE(tenant_id, ''), name);

CREATE TABLE role_versions (
  id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id       TEXT NULL,
  role_name       TEXT NOT NULL,
  spec_yaml       BYTEA NOT NULL,
  spec_sha256     BYTEA NOT NULL,
  created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
  created_by_hmac BYTEA NULL,
  approved_by_hmac BYTEA NULL,
  approved_at     TIMESTAMPTZ NULL,
  promoted        BOOLEAN NOT NULL DEFAULT false,
  CHECK (octet_length(spec_sha256) = 32)
);
CREATE UNIQUE INDEX role_versions_unique
  ON role_versions (COALESCE(tenant_id, ''), role_name, spec_sha256);
CREATE INDEX role_versions_by_role
  ON role_versions (COALESCE(tenant_id, ''), role_name, created_at DESC);

ALTER TABLE roles
  ADD CONSTRAINT roles_live_version_fk
  FOREIGN KEY (live_version_id) REFERENCES role_versions(id)
  DEFERRABLE INITIALLY DEFERRED;

-- +goose Down
ALTER TABLE roles DROP CONSTRAINT IF EXISTS roles_live_version_fk;
DROP TABLE IF EXISTS role_versions;
DROP TABLE IF EXISTS roles;
