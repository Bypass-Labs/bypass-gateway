-- +goose Up
CREATE TABLE tenants (
  id               TEXT PRIMARY KEY,
  audience         TEXT NOT NULL,
  role_allowlist   JSONB NOT NULL DEFAULT '[]'::jsonb
                     CHECK (jsonb_typeof(role_allowlist) = 'array'),
  max_jwt_lifetime INTERVAL NOT NULL,
  max_clock_skew   INTERVAL NOT NULL DEFAULT '60 seconds',
  allowed_algs     JSONB NOT NULL
                     CHECK (jsonb_typeof(allowed_algs) = 'array'),
  require_jti      BOOLEAN NOT NULL DEFAULT false,
  header_mode      JSONB NOT NULL DEFAULT '{"enabled":false}'::jsonb,
  apps             JSONB NOT NULL DEFAULT '[]'::jsonb
                     CHECK (jsonb_typeof(apps) = 'array'),
  created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
  CHECK (audience = 'aifw://' || id)
);

CREATE TABLE tenant_issuers (
  tenant_id    TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  issuer       TEXT NOT NULL,
  jwks_url     TEXT NOT NULL,
  spki_pin_hex TEXT,
  position     INT  NOT NULL,
  PRIMARY KEY (tenant_id, issuer)
);
CREATE INDEX tenant_issuers_by_issuer ON tenant_issuers(issuer);

-- +goose Down
DROP TABLE IF EXISTS tenant_issuers;
DROP TABLE IF EXISTS tenants;
