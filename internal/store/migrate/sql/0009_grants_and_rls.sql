-- +goose Up
-- +goose StatementBegin
DO $$
BEGIN
  BEGIN
    CREATE ROLE aifw_runtime_role  NOINHERIT NOLOGIN;
  EXCEPTION
    WHEN duplicate_object THEN NULL;
    WHEN insufficient_privilege THEN NULL;
  END;
  BEGIN
    CREATE ROLE aifw_admin_role    NOINHERIT NOLOGIN BYPASSRLS;
  EXCEPTION
    WHEN duplicate_object THEN NULL;
    WHEN insufficient_privilege THEN NULL;
    WHEN feature_not_supported THEN
      BEGIN
        CREATE ROLE aifw_admin_role NOINHERIT NOLOGIN;
      EXCEPTION
        WHEN duplicate_object THEN NULL;
        WHEN insufficient_privilege THEN NULL;
      END;
  END;
  BEGIN
    CREATE ROLE aifw_migrator_role NOINHERIT NOLOGIN;
  EXCEPTION
    WHEN duplicate_object THEN NULL;
    WHEN insufficient_privilege THEN NULL;
  END;
END $$;
-- +goose StatementEnd

-- Grants are guarded: if the role doesn't exist (e.g. restricted local
-- dev user could not create it), the grant is skipped via DO block.
-- +goose StatementBegin
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aifw_runtime_role') THEN
    GRANT USAGE ON SCHEMA public TO aifw_runtime_role;
    GRANT SELECT ON tenants, tenant_issuers, api_keys, roles, role_versions,
                   catalog_versions, seed_state, schema_meta
      TO aifw_runtime_role;
    GRANT UPDATE (last_used_at) ON api_keys TO aifw_runtime_role;
    GRANT INSERT ON audit_admin TO aifw_runtime_role;
    REVOKE ALL ON tenant_salts FROM aifw_runtime_role;
  END IF;
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aifw_admin_role') THEN
    GRANT USAGE ON SCHEMA public TO aifw_admin_role;
    GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public
      TO aifw_admin_role;
    REVOKE UPDATE, DELETE ON audit_admin FROM aifw_admin_role;
    GRANT  SELECT, INSERT ON audit_admin TO aifw_admin_role;
  END IF;
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aifw_migrator_role') THEN
    GRANT CREATE, USAGE ON SCHEMA public TO aifw_migrator_role;
  END IF;
END $$;
-- +goose StatementEnd

-- RLS is applied unconditionally; the runtime daemon starts with
-- BYPASSRLS-equivalent admin users on laptop, and production uses the
-- three dedicated roles.
ALTER TABLE api_keys       ENABLE ROW LEVEL SECURITY;
ALTER TABLE api_keys       FORCE  ROW LEVEL SECURITY;
ALTER TABLE tenant_issuers ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenant_issuers FORCE  ROW LEVEL SECURITY;
ALTER TABLE tenant_salts   ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenant_salts   FORCE  ROW LEVEL SECURITY;

-- +goose StatementBegin
DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_policies
    WHERE schemaname = current_schema() AND tablename = 'api_keys'
      AND policyname = 'api_keys_tenant_isolation'
  ) THEN
    CREATE POLICY api_keys_tenant_isolation ON api_keys
      USING (tenant_id = current_setting('app.current_tenant', true))
      WITH CHECK (tenant_id = current_setting('app.current_tenant', true));
  END IF;
  IF NOT EXISTS (
    SELECT 1 FROM pg_policies
    WHERE schemaname = current_schema() AND tablename = 'tenant_issuers'
      AND policyname = 'tenant_issuers_tenant_isolation'
  ) THEN
    CREATE POLICY tenant_issuers_tenant_isolation ON tenant_issuers
      USING (tenant_id = current_setting('app.current_tenant', true))
      WITH CHECK (tenant_id = current_setting('app.current_tenant', true));
  END IF;
  IF NOT EXISTS (
    SELECT 1 FROM pg_policies
    WHERE schemaname = current_schema() AND tablename = 'tenant_salts'
      AND policyname = 'tenant_salts_tenant_isolation'
  ) THEN
    CREATE POLICY tenant_salts_tenant_isolation ON tenant_salts
      USING (tenant_id = current_setting('app.current_tenant', true))
      WITH CHECK (tenant_id = current_setting('app.current_tenant', true));
  END IF;
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aifw_runtime_role') THEN
    IF NOT EXISTS (
      SELECT 1 FROM pg_policies
      WHERE schemaname = current_schema() AND tablename = 'api_keys'
        AND policyname = 'api_keys_runtime_refresh'
    ) THEN
      CREATE POLICY api_keys_runtime_refresh ON api_keys
        FOR SELECT
        TO aifw_runtime_role
        USING (revoked_at IS NULL
               AND (expires_at IS NULL OR expires_at > now()));
    END IF;
  END IF;
END $$;
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DO $$
BEGIN
  DROP POLICY IF EXISTS api_keys_tenant_isolation ON api_keys;
  DROP POLICY IF EXISTS tenant_issuers_tenant_isolation ON tenant_issuers;
  DROP POLICY IF EXISTS tenant_salts_tenant_isolation ON tenant_salts;
  IF EXISTS (SELECT 1 FROM pg_policies WHERE policyname = 'api_keys_runtime_refresh') THEN
    DROP POLICY api_keys_runtime_refresh ON api_keys;
  END IF;
END $$;
-- +goose StatementEnd
ALTER TABLE api_keys       DISABLE ROW LEVEL SECURITY;
ALTER TABLE tenant_issuers DISABLE ROW LEVEL SECURITY;
ALTER TABLE tenant_salts   DISABLE ROW LEVEL SECURITY;
