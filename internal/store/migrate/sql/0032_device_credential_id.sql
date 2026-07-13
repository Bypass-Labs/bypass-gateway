-- +goose Up
-- Bind every newly issued device access token to one enrollment generation.
-- Existing devices remain on the legacy sentinel so access tokens issued by an
-- older binary continue to work until the device enrolls again.
ALTER TABLE demo.fleet_devices
    ADD COLUMN IF NOT EXISTS device_credential_id TEXT NOT NULL DEFAULT 'legacy';

ALTER TABLE demo.fleet_devices
    DROP CONSTRAINT IF EXISTS fleet_devices_device_credential_id_valid;
ALTER TABLE demo.fleet_devices
    ADD CONSTRAINT fleet_devices_device_credential_id_valid CHECK (
        device_credential_id IN ('legacy', 'recovery')
        OR device_credential_id ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'
    );

-- A provider recovery can commit while the database genuinely reports v31,
-- before this credential column exists. Convert only the rows that v31 marked
-- in the same transaction as its revocation; pre-existing revoked devices must
-- remain permanent.
-- +goose StatementBegin
DO $$
BEGIN
  IF EXISTS (
    SELECT 1
    FROM pg_catalog.pg_attribute AS attribute
    JOIN pg_catalog.pg_class AS relation ON relation.oid = attribute.attrelid
    JOIN pg_catalog.pg_namespace AS namespace ON namespace.oid = relation.relnamespace
    WHERE namespace.nspname = 'demo'
      AND relation.relname = 'fleet_devices'
      AND attribute.attname = 'auth_source_recovery_pending'
      AND attribute.attnum > 0
      AND NOT attribute.attisdropped
  ) THEN
    EXECUTE 'UPDATE demo.fleet_devices
             SET device_credential_id = ''recovery''
             WHERE auth_source_recovery_pending';
  END IF;
END $$;
-- +goose StatementEnd

ALTER TABLE demo.fleet_devices
    DROP COLUMN IF EXISTS auth_source_recovery_pending;

-- Replace the v31 recovery function so active devices receive a controlled
-- re-enrollment marker as well as a durable revocation tombstone.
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
      device_credential_id = 'recovery'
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

-- Reconcile databases that briefly applied the earlier v31 table grants.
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
-- A downgrade cannot validate credential IDs carried by newer JWTs. Revoke
-- active generation-bound rows and retain a recovery marker so the same
-- installed client can enroll again after v32 is re-applied without reviving
-- its pre-downgrade JWT. The additive column is intentionally retained: older
-- binaries use explicit column lists and safely ignore it.
UPDATE demo.fleet_devices
SET revoked_at = COALESCE(revoked_at, CURRENT_TIMESTAMP),
    device_credential_id = 'recovery'
WHERE revoked_at IS NULL
  AND device_credential_id <> 'legacy';

-- The credential column is intentionally retained, so keep the v32 recovery
-- function as well. A recovery performed while the schema reports v31 must
-- still mark stable device IDs as eligible for controlled re-enrollment.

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
