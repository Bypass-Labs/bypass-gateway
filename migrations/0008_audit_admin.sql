-- +goose Up
CREATE TABLE audit_admin (
  id           UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  ts           TIMESTAMPTZ NOT NULL DEFAULT now(),
  tenant_id    TEXT NULL,
  actor_hmac   BYTEA NOT NULL,
  action       TEXT NOT NULL CHECK (action IN (
                 'tenant.upsert','tenant.delete',
                 'apikey.create','apikey.revoke','apikey.prune',
                 'role.create_version','role.promote','role.rollback',
                 'catalog.import','catalog.promote',
                 'seed.apply','migrate.apply','migrate.verify',
                 'gdpr.shred')),
  target       TEXT NOT NULL,
  reason       TEXT NULL,
  version_from TEXT NULL,
  version_to   TEXT NULL,
  outcome      TEXT NOT NULL CHECK (outcome IN ('ok','error')),
  error_code   TEXT NULL
);
CREATE INDEX audit_admin_by_tenant_ts
  ON audit_admin (tenant_id, ts DESC);
CREATE INDEX audit_admin_by_action_ts
  ON audit_admin (action, ts DESC);

-- +goose Down
DROP TABLE IF EXISTS audit_admin;
