-- +goose Up
-- Policy AI instruction-retention publication was introduced after the v33
-- lifecycle action constraints shipped. Extend both immutable history and the
-- transactional admin audit allowlists for existing and new installations.
ALTER TABLE demo.policy_versions DROP CONSTRAINT IF EXISTS policy_versions_action_check;
ALTER TABLE demo.policy_versions ADD CONSTRAINT policy_versions_action_check CHECK (action IN (
  'policy.initialize','policy.application_mode','policy.application_change',
  'policy.rule_create','policy.rule_edit','policy.rule_validate',
  'policy.rule_activate','policy.rule_submit','policy.rule_approve',
  'policy.rule_disable','policy.rule_archive','policy.rule_bulk_activate','policy.rule_bulk_disable',
  'policy.rule_override','policy.rollback','policy.ai_propose','policy.ai_instruction_retention'
));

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
  'policy.rule_override','policy.rollback','policy.ai_propose','policy.ai_instruction_retention',
  'onboarding.skip','onboarding.join','onboarding.invitation_create'
));

-- +goose Down
-- +goose StatementBegin
DO $$
BEGIN
  IF EXISTS (
    SELECT 1 FROM demo.policy_versions
    WHERE action = 'policy.ai_instruction_retention'
  ) OR EXISTS (
    SELECT 1 FROM audit_admin
    WHERE action = 'policy.ai_instruction_retention'
  ) THEN
    RAISE EXCEPTION USING
      ERRCODE = '55000',
      MESSAGE = 'migration 34 downgrade refused: AI instruction retention policy history exists';
  END IF;
END $$;
-- +goose StatementEnd

ALTER TABLE demo.policy_versions DROP CONSTRAINT IF EXISTS policy_versions_action_check;
ALTER TABLE demo.policy_versions ADD CONSTRAINT policy_versions_action_check CHECK (action IN (
  'policy.initialize','policy.application_mode','policy.application_change',
  'policy.rule_create','policy.rule_edit','policy.rule_validate',
  'policy.rule_activate','policy.rule_submit','policy.rule_approve',
  'policy.rule_disable','policy.rule_archive','policy.rule_bulk_activate','policy.rule_bulk_disable',
  'policy.rule_override','policy.rollback','policy.ai_propose'
));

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
  'policy.rule_override','policy.rollback','policy.ai_propose',
  'onboarding.skip','onboarding.join','onboarding.invitation_create'
));
