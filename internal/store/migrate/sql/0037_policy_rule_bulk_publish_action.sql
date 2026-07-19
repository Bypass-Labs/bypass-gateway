-- +goose Up
-- The Rules screen publishes staged mixed lifecycle/action edits as one
-- immutable `policy.rule_bulk_publish` revision. The application allowlist
-- accepted that action, but the persisted-history and administrative-audit
-- check constraints were not extended with it, causing PostgreSQL-backed
-- publication to fail after a successful preview.
ALTER TABLE demo.policy_versions DROP CONSTRAINT IF EXISTS policy_versions_action_check;
ALTER TABLE demo.policy_versions ADD CONSTRAINT policy_versions_action_check CHECK (action IN (
  'policy.initialize','policy.application_mode','policy.application_change',
  'policy.rule_create','policy.rule_edit','policy.rule_validate',
  'policy.rule_activate','policy.rule_submit','policy.rule_approve',
  'policy.rule_disable','policy.rule_archive','policy.rule_bulk_activate','policy.rule_bulk_disable',
  'policy.rule_bulk_publish',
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
  'policy.rule_bulk_publish',
  'policy.rule_override','policy.rollback','policy.ai_propose','policy.ai_instruction_retention',
  'onboarding.skip','onboarding.join','onboarding.invitation_create'
));

-- +goose Down
-- A historical staged publication is part of the immutable audit chain; do
-- not restore the older constraint while that evidence exists.
-- +goose StatementBegin
DO $$
BEGIN
  IF EXISTS (
    SELECT 1 FROM demo.policy_versions
    WHERE action = 'policy.rule_bulk_publish'
  ) OR EXISTS (
    SELECT 1 FROM audit_admin
    WHERE action = 'policy.rule_bulk_publish'
  ) THEN
    RAISE EXCEPTION USING
      ERRCODE = '55000',
      MESSAGE = 'migration 37 downgrade refused: staged rule publication history exists';
  END IF;
END $$;
-- +goose StatementEnd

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
