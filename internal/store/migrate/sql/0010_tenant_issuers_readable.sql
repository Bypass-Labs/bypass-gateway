-- +goose Up
-- +goose StatementBegin
-- tenant_issuers is the discovery table used by the JWT auth path to
-- resolve (iss, aud) → tenant BEFORE the tenant context is known. The
-- original RLS policy made it read-scoped by app.current_tenant, which
-- silently returned zero rows for the cross-tenant discovery query and
-- broke the auth path. Fix: reads are unrestricted (discovery must work
-- cross-tenant), writes remain tenant-scoped (an admin writer must have
-- set app.current_tenant before INSERT/UPDATE/DELETE).
--
-- Security rationale: the sensitivity of tenant_issuers is that it maps
-- issuers to tenant IDs. This is OPERATIONAL metadata, not user data.
-- The firewall API never exposes a "list all tenant_issuers" endpoint;
-- the only consumer is the identity resolver's tenant disambiguation.
-- A database compromise reveals the mapping, not any secret. Tenants'
-- identifying data (API key hashes, salts, audit actors) remains
-- protected by the other RLS policies which stay unchanged.
DROP POLICY IF EXISTS tenant_issuers_tenant_isolation ON tenant_issuers;
CREATE POLICY tenant_issuers_read_all ON tenant_issuers
  FOR SELECT
  USING (true);
CREATE POLICY tenant_issuers_write_scoped ON tenant_issuers
  FOR ALL
  USING (tenant_id = current_setting('app.current_tenant', true))
  WITH CHECK (tenant_id = current_setting('app.current_tenant', true));
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP POLICY IF EXISTS tenant_issuers_write_scoped ON tenant_issuers;
DROP POLICY IF EXISTS tenant_issuers_read_all ON tenant_issuers;
CREATE POLICY tenant_issuers_tenant_isolation ON tenant_issuers
  USING (tenant_id = current_setting('app.current_tenant', true))
  WITH CHECK (tenant_id = current_setting('app.current_tenant', true));
-- +goose StatementEnd
