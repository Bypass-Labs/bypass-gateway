-- +goose Up
-- Bind each dynamically provisioned organization to the authentication source
-- that proved administrator ownership. Existing rows are deliberately marked
-- legacy: inferring a source from matching email addresses would preserve the
-- provider-confusion vulnerability this column closes.
ALTER TABLE demo.org_registry
    ADD COLUMN IF NOT EXISTS admin_auth_source TEXT NOT NULL DEFAULT 'legacy';

-- The default exists only to backfill pre-v31 rows. New organizations must
-- always persist the authentication source that proved administrator control.
ALTER TABLE demo.org_registry
    ALTER COLUMN admin_auth_source DROP DEFAULT;

-- v31 does not yet have generation-bound device credentials. Preserve an exact
-- marker for devices revoked by provider recovery so v32 can distinguish them
-- from permanent administrative revocations during its backfill.
ALTER TABLE demo.fleet_devices
    ADD COLUMN IF NOT EXISTS auth_source_recovery_pending BOOLEAN NOT NULL DEFAULT FALSE;

ALTER TABLE demo.org_registry
    DROP CONSTRAINT IF EXISTS org_registry_admin_auth_source_valid;

ALTER TABLE demo.org_registry
    ADD CONSTRAINT org_registry_admin_auth_source_valid
    CHECK (admin_auth_source IN ('legacy', 'builtin', 'firebase', 'native'));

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

-- The recovery operation is database-enforced. Callers can execute this one
-- validated transition, but cannot directly alter provider bindings, App IDs,
-- device tombstones, refresh revocations, or audit records.
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION demo.bind_legacy_org_admin_auth_source(
  p_tenant_id TEXT,
  p_source TEXT,
  p_reason TEXT,
  p_actor_hmac BYTEA,
  p_new_app_id TEXT
) RETURNS TEXT
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog
AS $function$
DECLARE
  v_current_source TEXT;
BEGIN
  IF p_tenant_id IS NULL
     OR p_tenant_id <> btrim(p_tenant_id)
     OR char_length(p_tenant_id) < 1
     OR char_length(p_tenant_id) > 255 THEN
    RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid organization tenant ID';
  END IF;
  IF p_source IS NULL OR p_source NOT IN ('builtin', 'firebase', 'native') THEN
    RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid organization authentication source';
  END IF;
  IF p_reason IS NULL
     OR p_reason <> btrim(p_reason)
     OR char_length(btrim(p_reason)) < 1
     OR char_length(p_reason) > 2000 THEN
    RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid organization binding reason';
  END IF;
  IF p_actor_hmac IS NULL OR octet_length(p_actor_hmac) <> 32 THEN
    RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid operator actor digest';
  END IF;
  IF p_new_app_id IS NULL OR p_new_app_id !~ '^wcf_[A-Za-z0-9_-]{43}$' THEN
    RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid replacement App ID';
  END IF;

  SELECT registry.admin_auth_source
  INTO v_current_source
  FROM demo.org_registry AS registry
  WHERE registry.tenant_id = p_tenant_id
  FOR UPDATE;

  IF NOT FOUND THEN
    RAISE EXCEPTION USING ERRCODE = 'P3101', MESSAGE = 'organization not found';
  END IF;
  IF v_current_source <> 'legacy' THEN
    RAISE EXCEPTION USING ERRCODE = 'P3102', MESSAGE = 'organization authentication source is already bound';
  END IF;

  UPDATE demo.org_registry AS registry
  SET admin_auth_source = p_source,
      app_id = p_new_app_id
  WHERE registry.tenant_id = p_tenant_id
    AND registry.admin_auth_source = 'legacy';
  IF NOT FOUND THEN
    RAISE EXCEPTION USING ERRCODE = 'P3102', MESSAGE = 'organization authentication source is already bound';
  END IF;

  UPDATE demo.fleet_devices AS device
  SET revoked_at = COALESCE(device.revoked_at, CURRENT_TIMESTAMP),
      auth_source_recovery_pending = TRUE
  WHERE device.tenant_id = p_tenant_id
    AND device.revoked_at IS NULL;

  UPDATE demo.refresh_tokens AS token
  SET revoked_at = COALESCE(token.revoked_at, CURRENT_TIMESTAMP)
  WHERE token.tenant_id = p_tenant_id;

  INSERT INTO public.audit_admin (
    tenant_id, actor_hmac, action, target, reason,
    version_from, version_to, outcome
  ) VALUES (
    p_tenant_id, p_actor_hmac, 'org.bind_auth_source', p_tenant_id, p_reason,
    'legacy', p_source, 'ok'
  );

  RETURN p_new_app_id;
END
$function$;
-- +goose StatementEnd

REVOKE ALL ON FUNCTION demo.bind_legacy_org_admin_auth_source(TEXT, TEXT, TEXT, BYTEA, TEXT) FROM PUBLIC;

-- +goose StatementBegin
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aifw_admin_role') THEN
    REVOKE ALL PRIVILEGES ON demo.org_registry, demo.fleet_devices, demo.refresh_tokens FROM aifw_admin_role;
    GRANT USAGE ON SCHEMA demo TO aifw_admin_role;
    GRANT EXECUTE ON FUNCTION demo.bind_legacy_org_admin_auth_source(TEXT, TEXT, TEXT, BYTEA, TEXT)
      TO aifw_admin_role;

    IF has_table_privilege(
         'aifw_admin_role', 'demo.org_registry', 'SELECT,INSERT,UPDATE,DELETE'
       )
       OR has_table_privilege(
         'aifw_admin_role', 'demo.fleet_devices', 'SELECT,INSERT,UPDATE,DELETE'
       )
       OR has_table_privilege(
         'aifw_admin_role', 'demo.refresh_tokens', 'SELECT,INSERT,UPDATE,DELETE'
       ) THEN
      RAISE EXCEPTION USING
        ERRCODE = 'P3104',
        MESSAGE = 'organization recovery role retains direct demo-table privileges';
    END IF;
    IF NOT has_function_privilege(
      'aifw_admin_role',
      'demo.bind_legacy_org_admin_auth_source(text,text,text,bytea,text)'::regprocedure,
      'EXECUTE'
    ) THEN
      RAISE EXCEPTION USING
        ERRCODE = 'P3104',
        MESSAGE = 'organization recovery role cannot execute recovery function';
    END IF;
  END IF;

  IF EXISTS (
    SELECT 1
    FROM pg_proc AS proc
    CROSS JOIN LATERAL aclexplode(
      COALESCE(proc.proacl, acldefault('f', proc.proowner))
    ) AS privilege
    WHERE proc.oid =
      'demo.bind_legacy_org_admin_auth_source(text,text,text,bytea,text)'::regprocedure
      AND privilege.grantee = 0
      AND privilege.privilege_type = 'EXECUTE'
  ) THEN
    RAISE EXCEPTION USING
      ERRCODE = 'P3104',
      MESSAGE = 'organization recovery function remains executable by PUBLIC';
  END IF;
END $$;
-- +goose StatementEnd

-- +goose Down
-- Provider binding is a security boundary, not merely additive data. A v30
-- runtime cannot enforce it, so never permit a downgrade while any organization
-- depends on it.
-- +goose StatementBegin
DO $$
BEGIN
  LOCK TABLE demo.org_registry IN ACCESS EXCLUSIVE MODE;
  IF EXISTS (
    SELECT 1
    FROM demo.org_registry
    WHERE admin_auth_source <> 'legacy'
  ) THEN
    RAISE EXCEPTION USING
      ERRCODE = 'P3103',
      MESSAGE = 'migration 31 downgrade refused: explicit organization authentication bindings exist';
  END IF;
END $$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aifw_admin_role') THEN
    REVOKE EXECUTE ON FUNCTION demo.bind_legacy_org_admin_auth_source(TEXT, TEXT, TEXT, BYTEA, TEXT)
      FROM aifw_admin_role;
    REVOKE USAGE ON SCHEMA demo FROM aifw_admin_role;
  END IF;
END $$;
-- +goose StatementEnd

DROP FUNCTION demo.bind_legacy_org_admin_auth_source(TEXT, TEXT, TEXT, BYTEA, TEXT);

ALTER TABLE demo.fleet_devices
    DROP COLUMN IF EXISTS auth_source_recovery_pending;

ALTER TABLE audit_admin DROP CONSTRAINT IF EXISTS audit_admin_action_check;
ALTER TABLE audit_admin ADD CONSTRAINT audit_admin_action_check CHECK (action IN (
  'tenant.upsert','tenant.delete',
  'apikey.create','apikey.revoke','apikey.prune',
  'role.create_version','role.promote','role.rollback',
  'catalog.import','catalog.promote',
  'seed.apply','migrate.apply','migrate.verify',
  'gdpr.shred','gdpr.erase','gdpr.certificates',
  -- Recovery records remain valid if an empty registry is rolled back after a
  -- previously bound organization was deliberately removed.
  'org.bind_auth_source'
));

ALTER TABLE demo.org_registry
    DROP CONSTRAINT IF EXISTS org_registry_admin_auth_source_valid;

ALTER TABLE demo.org_registry
    DROP COLUMN IF EXISTS admin_auth_source;
