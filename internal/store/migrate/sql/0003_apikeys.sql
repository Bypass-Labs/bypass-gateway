-- +goose Up
CREATE TABLE api_keys (
  id               UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id        TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  sub              TEXT NOT NULL,
  roles            JSONB NOT NULL DEFAULT '[]'::jsonb
                      CHECK (jsonb_typeof(roles) = 'array'),
  attributes       JSONB NOT NULL DEFAULT '{}'::jsonb
                      CHECK (jsonb_typeof(attributes) = 'object'),
  prefix           TEXT NOT NULL,
  hash_sha256      BYTEA NOT NULL,
  expires_at       TIMESTAMPTZ NULL,
  created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
  created_by_hmac  BYTEA NULL,
  last_used_at     TIMESTAMPTZ NULL,
  revoked_at       TIMESTAMPTZ NULL,
  revoked_by_hmac  BYTEA NULL,
  revoke_reason    TEXT NULL,
  CHECK (octet_length(hash_sha256) = 32),
  CHECK (char_length(prefix) BETWEEN 4 AND 16)
);
CREATE UNIQUE INDEX api_keys_active_hash
  ON api_keys (tenant_id, hash_sha256)
  WHERE revoked_at IS NULL;
CREATE INDEX api_keys_by_tenant_active
  ON api_keys (tenant_id) WHERE revoked_at IS NULL;

-- +goose Down
DROP TABLE IF EXISTS api_keys;
