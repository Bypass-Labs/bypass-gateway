-- +goose Up
-- Dynamic demo organizations get a durable, reversible lifecycle tombstone.
-- This deliberately does not hard-delete tenant content: policy/audit history,
-- endpoint state, and external identity data require a separate retention and
-- erasure architecture before permanent purge can be claimed.
ALTER TABLE demo.org_registry
  ADD COLUMN IF NOT EXISTS lifecycle_state TEXT NOT NULL DEFAULT 'active',
  ADD COLUMN IF NOT EXISTS lifecycle_revision BIGINT NOT NULL DEFAULT 1,
  ADD COLUMN IF NOT EXISTS session_valid_after TIMESTAMPTZ NOT NULL DEFAULT to_timestamp(0),
  ADD COLUMN IF NOT EXISTS deleted_at TIMESTAMPTZ,
  ADD COLUMN IF NOT EXISTS deleted_by_hmac BYTEA,
  ADD COLUMN IF NOT EXISTS delete_reason TEXT,
  ADD COLUMN IF NOT EXISTS recovery_expires_at TIMESTAMPTZ;

ALTER TABLE demo.org_registry
  DROP CONSTRAINT IF EXISTS org_registry_lifecycle_valid;
ALTER TABLE demo.org_registry
  ADD CONSTRAINT org_registry_lifecycle_valid CHECK (
    lifecycle_revision >= 1
    AND lifecycle_state IN ('active', 'deletion_pending')
    AND octet_length(app_id) BETWEEN 3 AND 128
    AND (
      lifecycle_state = 'active'
      AND deleted_at IS NULL
      AND deleted_by_hmac IS NULL
      AND delete_reason IS NULL
      AND recovery_expires_at IS NULL
      OR
      lifecycle_state = 'deletion_pending'
      AND deleted_at IS NOT NULL
      AND octet_length(deleted_by_hmac) = 32
      AND octet_length(delete_reason) BETWEEN 8 AND 2000
      AND recovery_expires_at > deleted_at
    )
  );

CREATE INDEX IF NOT EXISTS org_registry_lifecycle_recovery
  ON demo.org_registry (recovery_expires_at, tenant_id)
  WHERE lifecycle_state = 'deletion_pending';

-- An invitation invalidated by scheduled deletion never revives on restore.
ALTER TABLE demo.org_invitations
  ADD COLUMN IF NOT EXISTS revoked_at TIMESTAMPTZ,
  ADD COLUMN IF NOT EXISTS revoke_reason TEXT;
ALTER TABLE demo.org_invitations
  DROP CONSTRAINT IF EXISTS org_invitations_revocation_valid;
ALTER TABLE demo.org_invitations
  ADD CONSTRAINT org_invitations_revocation_valid CHECK (
    (revoked_at IS NULL AND revoke_reason IS NULL)
    OR
    (revoked_at IS NOT NULL AND octet_length(revoke_reason) BETWEEN 8 AND 2000)
  );
CREATE INDEX IF NOT EXISTS org_invitations_tenant_active
  ON demo.org_invitations (tenant_id, expires_at, id)
  WHERE consumed_at IS NULL AND revoked_at IS NULL;

ALTER TABLE audit_admin DROP CONSTRAINT IF EXISTS audit_admin_action_check;
ALTER TABLE audit_admin ADD CONSTRAINT audit_admin_action_check CHECK (action IN (
  'tenant.upsert','tenant.delete',
  'apikey.create','apikey.revoke','apikey.prune',
  'role.create_version','role.promote','role.rollback',
  'catalog.import','catalog.promote',
  'seed.apply','migrate.apply','migrate.verify',
  'gdpr.shred','gdpr.erase','gdpr.certificates',
  'org.bind_auth_source',
  'policy.initialize','policy.application_mode','policy.application_change',
  'policy.rule_create','policy.rule_edit','policy.rule_validate',
  'policy.rule_activate','policy.rule_submit','policy.rule_approve',
  'policy.rule_disable','policy.rule_archive','policy.rule_bulk_activate','policy.rule_bulk_disable',
  'policy.rule_bulk_publish',
  'policy.rule_override','policy.rollback','policy.ai_propose','policy.ai_instruction_retention',
  'onboarding.skip','onboarding.join','onboarding.invitation_create',
  'super_admin.tenant_schedule_delete','super_admin.tenant_restore'
));

-- +goose Down
-- Do not erase a lifecycle tombstone, invitation revocation, or administrative
-- evidence to make an older binary start.
-- +goose StatementBegin
DO $$
BEGIN
  IF EXISTS (
    SELECT 1
    FROM demo.org_registry
    WHERE lifecycle_state <> 'active'
       OR lifecycle_revision <> 1
       OR session_valid_after <> to_timestamp(0)
       OR deleted_at IS NOT NULL
       OR deleted_by_hmac IS NOT NULL
       OR delete_reason IS NOT NULL
       OR recovery_expires_at IS NOT NULL
  ) OR EXISTS (
    SELECT 1 FROM demo.org_invitations WHERE revoked_at IS NOT NULL
  ) OR EXISTS (
    SELECT 1
    FROM audit_admin
    WHERE action IN (
      'super_admin.tenant_schedule_delete',
      'super_admin.tenant_restore'
    )
  ) THEN
    RAISE EXCEPTION USING
      ERRCODE = '55000',
      MESSAGE = 'migration 41 downgrade refused: super-admin lifecycle evidence exists';
  END IF;
END $$;
-- +goose StatementEnd

DROP INDEX IF EXISTS demo.org_invitations_tenant_active;
ALTER TABLE demo.org_invitations
  DROP CONSTRAINT IF EXISTS org_invitations_revocation_valid;
ALTER TABLE demo.org_invitations
  DROP COLUMN IF EXISTS revoke_reason,
  DROP COLUMN IF EXISTS revoked_at;

DROP INDEX IF EXISTS demo.org_registry_lifecycle_recovery;
ALTER TABLE demo.org_registry
  DROP CONSTRAINT IF EXISTS org_registry_lifecycle_valid;
ALTER TABLE demo.org_registry
  DROP COLUMN IF EXISTS recovery_expires_at,
  DROP COLUMN IF EXISTS delete_reason,
  DROP COLUMN IF EXISTS deleted_by_hmac,
  DROP COLUMN IF EXISTS deleted_at,
  DROP COLUMN IF EXISTS session_valid_after,
  DROP COLUMN IF EXISTS lifecycle_revision,
  DROP COLUMN IF EXISTS lifecycle_state;

ALTER TABLE audit_admin DROP CONSTRAINT IF EXISTS audit_admin_action_check;
ALTER TABLE audit_admin ADD CONSTRAINT audit_admin_action_check CHECK (action IN (
  'tenant.upsert','tenant.delete',
  'apikey.create','apikey.revoke','apikey.prune',
  'role.create_version','role.promote','role.rollback',
  'catalog.import','catalog.promote',
  'seed.apply','migrate.apply','migrate.verify',
  'gdpr.shred','gdpr.erase','gdpr.certificates',
  'org.bind_auth_source',
  'policy.initialize','policy.application_mode','policy.application_change',
  'policy.rule_create','policy.rule_edit','policy.rule_validate',
  'policy.rule_activate','policy.rule_submit','policy.rule_approve',
  'policy.rule_disable','policy.rule_archive','policy.rule_bulk_activate','policy.rule_bulk_disable',
  'policy.rule_bulk_publish',
  'policy.rule_override','policy.rollback','policy.ai_propose','policy.ai_instruction_retention',
  'onboarding.skip','onboarding.join','onboarding.invitation_create'
));
