-- +goose Up
-- One immutable tenant policy chain backs application access, rule lifecycle,
-- per-rule actions, overrides, preview/rollback, and the runtime client bundle.
CREATE TABLE IF NOT EXISTS demo.policy_heads (
    tenant_id  TEXT PRIMARY KEY CHECK (tenant_id <> '' AND tenant_id = lower(tenant_id) AND length(tenant_id) <= 128),
    revision   BIGINT NOT NULL CHECK (revision >= 1),
    version    TEXT NOT NULL CHECK (version ~ '^pv_[0-9]+_[0-9a-f]{16}$'),
    document   JSONB NOT NULL CHECK (jsonb_typeof(document) = 'object'),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, version),
    UNIQUE (tenant_id, revision)
);

CREATE TABLE IF NOT EXISTS demo.policy_versions (
    tenant_id     TEXT NOT NULL CHECK (tenant_id <> '' AND tenant_id = lower(tenant_id) AND length(tenant_id) <= 128),
    revision      BIGINT NOT NULL CHECK (revision >= 1),
    version       TEXT NOT NULL CHECK (version ~ '^pv_[0-9]+_[0-9a-f]{16}$'),
    parent_version TEXT NULL,
    document      JSONB NOT NULL CHECK (jsonb_typeof(document) = 'object'),
    action        TEXT NOT NULL CHECK (action IN (
      'policy.initialize','policy.application_mode','policy.application_change',
      'policy.rule_create','policy.rule_edit','policy.rule_validate',
	  'policy.rule_activate','policy.rule_submit','policy.rule_approve',
	  'policy.rule_disable','policy.rule_archive','policy.rule_bulk_activate','policy.rule_bulk_disable',
	      'policy.rule_override','policy.rollback','policy.ai_propose'
    )),
    source_screen TEXT NOT NULL CHECK (source_screen ~ '^[a-z][a-z0-9_]{0,31}$'),
    target        TEXT NOT NULL CHECK (target <> '' AND length(target) <= 256),
    actor_hmac    BYTEA NOT NULL CHECK (octet_length(actor_hmac) = 32),
    summary       TEXT NOT NULL CHECK (summary <> '' AND length(summary) <= 2000),
    details       JSONB NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(details) = 'object'),
    correlation_id UUID NOT NULL,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, revision),
    UNIQUE (tenant_id, version),
	UNIQUE (tenant_id, revision, version),
    UNIQUE (tenant_id, correlation_id)
);

-- +goose StatementBegin
DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_catalog.pg_constraint
    WHERE conname = 'policy_heads_version_fk'
      AND conrelid = 'demo.policy_heads'::regclass
  ) THEN
    ALTER TABLE demo.policy_heads
      ADD CONSTRAINT policy_heads_version_fk
      FOREIGN KEY (tenant_id, revision, version)
      REFERENCES demo.policy_versions (tenant_id, revision, version)
      DEFERRABLE INITIALLY DEFERRED;
  END IF;
END $$;
-- +goose StatementEnd

CREATE INDEX IF NOT EXISTS policy_versions_tenant_created
    ON demo.policy_versions (tenant_id, created_at DESC, revision DESC);
CREATE INDEX IF NOT EXISTS policy_versions_tenant_target
    ON demo.policy_versions (tenant_id, target, revision DESC);

CREATE TABLE IF NOT EXISTS demo.policy_idempotency (
    tenant_id     TEXT NOT NULL,
    request_key   TEXT NOT NULL CHECK (length(request_key) BETWEEN 8 AND 128),
    request_hash  BYTEA NOT NULL CHECK (octet_length(request_hash) = 32),
    revision      BIGINT NOT NULL,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, request_key),
    FOREIGN KEY (tenant_id, revision)
      REFERENCES demo.policy_versions (tenant_id, revision)
      ON DELETE RESTRICT
);

-- Rule matches reported by an authenticated device are durable and bound to
-- immutable policy metadata. Match truth remains explicitly client-reported;
-- the gateway verifies the referenced rule version and actions before insert.
CREATE TABLE IF NOT EXISTS demo.policy_rule_evidence (
	tenant_id        TEXT NOT NULL,
	request_id       UUID NOT NULL,
	device_id        TEXT NOT NULL CHECK (device_id <> '' AND length(device_id) <= 128),
	policy_version   TEXT NOT NULL,
	bundle_version   TEXT NOT NULL CHECK (bundle_version ~ '^(pb|sb)_[0-9a-f]{32}$'),
	rule_id          TEXT NOT NULL CHECK (rule_id <> '' AND length(rule_id) <= 128),
	rule_version     TEXT NOT NULL CHECK (rule_version <> '' AND length(rule_version) <= 128),
	configured_action TEXT NOT NULL CHECK (configured_action IN ('monitor','block')),
	effective_action  TEXT NOT NULL CHECK (effective_action IN ('monitor','block')),
	outcome            TEXT NOT NULL CHECK (outcome IN ('monitor','block') AND outcome = effective_action),
	override_applied   BOOLEAN NOT NULL DEFAULT false,
	evidence_trust     TEXT NOT NULL CHECK (evidence_trust = 'client_reported_policy_verified'),
	observed_at        TIMESTAMPTZ NOT NULL,
	created_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
	PRIMARY KEY (tenant_id, request_id, rule_id),
	FOREIGN KEY (tenant_id, policy_version)
	  REFERENCES demo.policy_versions (tenant_id, version)
	  ON DELETE RESTRICT
);

CREATE INDEX IF NOT EXISTS policy_rule_evidence_tenant_action
	ON demo.policy_rule_evidence (tenant_id, effective_action, observed_at DESC);
CREATE INDEX IF NOT EXISTS policy_rule_evidence_tenant_rule
	ON demo.policy_rule_evidence (tenant_id, rule_id, observed_at DESC);

-- Individual evaluation profiles are server-persisted so "Do this later"
-- survives refresh, browser restart, and sign-in on another supported device.
-- email_hash is a domain-separated digest of auth_source + verified email; the
-- same address at two identity providers therefore never aliases authority.
CREATE TABLE IF NOT EXISTS demo.individual_profiles (
    email_hash  BYTEA PRIMARY KEY CHECK (octet_length(email_hash) = 32),
    tenant_id   TEXT NOT NULL UNIQUE CHECK (tenant_id ~ '^personal-[0-9a-f]{20}$'),
    auth_source TEXT NOT NULL CHECK (auth_source IN ('builtin','firebase','native')),
    state       TEXT NOT NULL CHECK (state IN ('active','joined')),
    revision    BIGINT NOT NULL DEFAULT 1 CHECK (revision >= 1),
    joined_tenant_id TEXT NULL REFERENCES demo.org_registry (tenant_id) ON DELETE RESTRICT,
    skipped_at  TIMESTAMPTZ NULL,
    joined_at   TIMESTAMPTZ NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (
      (state = 'active' AND joined_tenant_id IS NULL AND joined_at IS NULL AND skipped_at IS NOT NULL)
      OR
      (state = 'joined' AND joined_tenant_id IS NOT NULL AND joined_at IS NOT NULL)
    ),
    CHECK (updated_at >= created_at),
    CHECK (skipped_at IS NULL OR skipped_at >= created_at),
    CHECK (joined_at IS NULL OR joined_at >= created_at)
);

-- Organization membership is intentionally distinct from administrator
-- ownership in org_registry. App IDs and invitations can grant only these
-- least-privilege roles; existing admin authorization remains unchanged.
CREATE TABLE IF NOT EXISTS demo.org_memberships (
    identity_hash BYTEA PRIMARY KEY
      REFERENCES demo.individual_profiles (email_hash) ON DELETE RESTRICT,
    tenant_id      TEXT NOT NULL
      REFERENCES demo.org_registry (tenant_id) ON DELETE RESTRICT,
    role           TEXT NOT NULL CHECK (role IN ('member','viewer')),
    source         TEXT NOT NULL CHECK (source IN ('app_id','invitation')),
    joined_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS org_memberships_tenant_joined
    ON demo.org_memberships (tenant_id, joined_at DESC, identity_hash);

-- Invitation plaintext is returned once and never stored. Invites are bound to
-- a normalized-email digest, expire, and are consumed by exactly one identity.
CREATE TABLE IF NOT EXISTS demo.org_invitations (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id       TEXT NOT NULL
      REFERENCES demo.org_registry (tenant_id) ON DELETE RESTRICT,
    token_hash      BYTEA NOT NULL UNIQUE CHECK (octet_length(token_hash) = 32),
    invitee_hash    BYTEA NOT NULL CHECK (octet_length(invitee_hash) = 32),
    role            TEXT NOT NULL DEFAULT 'member' CHECK (role IN ('member','viewer')),
    created_by_hmac BYTEA NOT NULL CHECK (octet_length(created_by_hmac) = 32),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at      TIMESTAMPTZ NOT NULL,
    consumed_at     TIMESTAMPTZ NULL,
    consumed_by     BYTEA NULL
      REFERENCES demo.individual_profiles (email_hash) ON DELETE RESTRICT,
    CHECK (expires_at > created_at),
    CHECK ((consumed_at IS NULL AND consumed_by IS NULL) OR
           (consumed_at IS NOT NULL AND consumed_by IS NOT NULL)),
    CHECK (consumed_at IS NULL OR consumed_at >= created_at)
);

CREATE INDEX IF NOT EXISTS org_invitations_tenant_created
    ON demo.org_invitations (tenant_id, created_at DESC, id);
CREATE INDEX IF NOT EXISTS org_invitations_expiry
    ON demo.org_invitations (expires_at) WHERE consumed_at IS NULL;

-- A successful retry returns the exact prior safe response. A reused key with a
-- different request digest is rejected, preventing ambiguous double joins.
CREATE TABLE IF NOT EXISTS demo.onboarding_idempotency (
    identity_hash   BYTEA NOT NULL
      REFERENCES demo.individual_profiles (email_hash) ON DELETE RESTRICT,
    request_key     TEXT NOT NULL CHECK (length(request_key) BETWEEN 8 AND 128),
    request_hash    BYTEA NOT NULL CHECK (octet_length(request_hash) = 32),
    profile_revision BIGINT NOT NULL CHECK (profile_revision >= 1),
    response        JSONB NOT NULL CHECK (jsonb_typeof(response) = 'object'),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (identity_hash, request_key)
);

-- Keep control-plane policy changes in the existing administrative audit log
-- as well as the richer immutable version event. Both writes occur in the same
-- transaction, so a policy cannot publish without its audit evidence.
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

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION demo.reject_policy_version_mutation()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog
AS $function$
BEGIN
  RAISE EXCEPTION USING ERRCODE = '55000', MESSAGE = 'policy history is immutable';
END
$function$;
-- +goose StatementEnd

DROP TRIGGER IF EXISTS policy_versions_immutable ON demo.policy_versions;
CREATE TRIGGER policy_versions_immutable
BEFORE UPDATE OR DELETE ON demo.policy_versions
FOR EACH ROW EXECUTE FUNCTION demo.reject_policy_version_mutation();

DROP TRIGGER IF EXISTS policy_versions_no_truncate ON demo.policy_versions;
CREATE TRIGGER policy_versions_no_truncate
BEFORE TRUNCATE ON demo.policy_versions
FOR EACH STATEMENT EXECUTE FUNCTION demo.reject_policy_version_mutation();

DROP TRIGGER IF EXISTS policy_rule_evidence_immutable ON demo.policy_rule_evidence;
CREATE TRIGGER policy_rule_evidence_immutable
BEFORE UPDATE OR DELETE ON demo.policy_rule_evidence
FOR EACH ROW EXECUTE FUNCTION demo.reject_policy_version_mutation();

DROP TRIGGER IF EXISTS policy_rule_evidence_no_truncate ON demo.policy_rule_evidence;
CREATE TRIGGER policy_rule_evidence_no_truncate
BEFORE TRUNCATE ON demo.policy_rule_evidence
FOR EACH STATEMENT EXECUTE FUNCTION demo.reject_policy_version_mutation();

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION demo.verify_policy_head()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog
AS $function$
DECLARE
  immutable_document jsonb;
BEGIN
  SELECT document INTO immutable_document
  FROM demo.policy_versions
  WHERE tenant_id = NEW.tenant_id
    AND revision = NEW.revision
    AND version = NEW.version;
  IF NOT FOUND OR immutable_document IS DISTINCT FROM NEW.document THEN
    RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'policy head must exactly match immutable policy history';
  END IF;
  RETURN NEW;
END
$function$;
-- +goose StatementEnd

DROP TRIGGER IF EXISTS policy_heads_match_history ON demo.policy_heads;
CREATE TRIGGER policy_heads_match_history
BEFORE INSERT OR UPDATE ON demo.policy_heads
FOR EACH ROW EXECUTE FUNCTION demo.verify_policy_head();

-- The head is the only authoritative pointer to the policy enforced now.
-- Deleting it would let lazy initialization recreate revision 1 without a
-- lifecycle event, so recovery must always publish a new immutable version.
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION demo.reject_policy_head_delete()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog
AS $function$
BEGIN
  RAISE EXCEPTION USING ERRCODE = '55000', MESSAGE = 'policy head cannot be deleted; publish a new policy version instead';
END
$function$;
-- +goose StatementEnd

DROP TRIGGER IF EXISTS policy_heads_no_delete ON demo.policy_heads;
CREATE TRIGGER policy_heads_no_delete
BEFORE DELETE ON demo.policy_heads
FOR EACH ROW EXECUTE FUNCTION demo.reject_policy_head_delete();

DROP TRIGGER IF EXISTS policy_heads_no_truncate ON demo.policy_heads;
CREATE TRIGGER policy_heads_no_truncate
BEFORE TRUNCATE ON demo.policy_heads
FOR EACH STATEMENT EXECUTE FUNCTION demo.reject_policy_head_delete();

-- +goose Down
-- Refuse a security-downgrade that would make a v32 gateway silently ignore an
-- active enforcement policy, rule history, or an individual workspace.
LOCK TABLE demo.policy_heads, demo.policy_versions, demo.policy_idempotency,
	demo.policy_rule_evidence, demo.individual_profiles, demo.org_memberships,
	demo.org_invitations, demo.onboarding_idempotency IN ACCESS EXCLUSIVE MODE;

-- +goose StatementBegin
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM demo.policy_heads)
	 OR EXISTS (SELECT 1 FROM demo.policy_versions)
	 OR EXISTS (SELECT 1 FROM demo.policy_rule_evidence)
     OR EXISTS (SELECT 1 FROM demo.individual_profiles)
	 OR EXISTS (SELECT 1 FROM demo.org_memberships)
     OR EXISTS (SELECT 1 FROM demo.org_invitations) THEN
    RAISE EXCEPTION USING
      ERRCODE = '55000',
      MESSAGE = 'migration 33 downgrade refused: tenant policy or individual workspace state exists';
  END IF;
END $$;
-- +goose StatementEnd

DROP TRIGGER IF EXISTS policy_heads_no_delete ON demo.policy_heads;
DROP TRIGGER IF EXISTS policy_heads_no_truncate ON demo.policy_heads;
DROP FUNCTION IF EXISTS demo.reject_policy_head_delete();
DROP TRIGGER IF EXISTS policy_heads_match_history ON demo.policy_heads;
DROP FUNCTION IF EXISTS demo.verify_policy_head();
DROP TRIGGER IF EXISTS policy_rule_evidence_immutable ON demo.policy_rule_evidence;
DROP TRIGGER IF EXISTS policy_rule_evidence_no_truncate ON demo.policy_rule_evidence;
DROP TRIGGER IF EXISTS policy_versions_immutable ON demo.policy_versions;
DROP TRIGGER IF EXISTS policy_versions_no_truncate ON demo.policy_versions;
DROP FUNCTION IF EXISTS demo.reject_policy_version_mutation();
ALTER TABLE demo.policy_heads DROP CONSTRAINT IF EXISTS policy_heads_version_fk;
DROP TABLE IF EXISTS demo.policy_rule_evidence;
DROP TABLE IF EXISTS demo.policy_idempotency;
DROP TABLE IF EXISTS demo.policy_heads;
DROP TABLE IF EXISTS demo.policy_versions;
DROP TABLE IF EXISTS demo.onboarding_idempotency;
DROP TABLE IF EXISTS demo.org_invitations;
DROP TABLE IF EXISTS demo.org_memberships;
DROP TABLE IF EXISTS demo.individual_profiles;

ALTER TABLE audit_admin DROP CONSTRAINT IF EXISTS audit_admin_action_check;
ALTER TABLE audit_admin ADD CONSTRAINT audit_admin_action_check CHECK (action IN (
  'tenant.upsert','tenant.delete',
  'apikey.create','apikey.revoke','apikey.prune',
  'role.create_version','role.promote','role.rollback',
  'catalog.import','catalog.promote',
  'seed.apply','migrate.apply','migrate.verify',
  'gdpr.shred','gdpr.erase','gdpr.certificates',
  'org.bind_auth_source'
));
