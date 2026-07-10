-- +goose Up
-- Repair tenant RLS policies in databases that host more than one migrated
-- schema. Migration 0009 originally checked policy names without a schema or
-- table qualifier, so an identically named policy in another schema could
-- suppress creation while FORCE ROW LEVEL SECURITY remained enabled.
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
    WHERE schemaname = current_schema() AND tablename = 'tenant_salts'
      AND policyname = 'tenant_salts_tenant_isolation'
  ) THEN
    CREATE POLICY tenant_salts_tenant_isolation ON tenant_salts
      USING (tenant_id = current_setting('app.current_tenant', true))
      WITH CHECK (tenant_id = current_setting('app.current_tenant', true));
  END IF;

  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aifw_runtime_role')
     AND NOT EXISTS (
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
END $$;
-- +goose StatementEnd

-- +goose Down
-- This migration repairs policies owned by earlier migrations. Rolling it back
-- must not remove those baseline security policies.
SELECT 1;
