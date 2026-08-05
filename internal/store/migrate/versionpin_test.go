package migrate

import (
	"crypto/sha256"
	"fmt"
	"io/fs"
	"strconv"
	"strings"
	"testing"
)

// TestMaxKnownVersionMatchesEmbeddedMigrations guards the classic half-fix:
// adding a migration file without bumping MaxKnownVersion makes the daemon
// apply the new migration and then, on the next line, refuse to start against
// its own freshly-migrated schema (store.ErrSchemaTooNew). The pin must equal
// the highest embedded migration number.
func TestMaxKnownVersionMatchesEmbeddedMigrations(t *testing.T) {
	entries, err := fs.ReadDir(FS(), "sql")
	if err != nil {
		t.Fatalf("read embedded sql dir: %v", err)
	}
	highest := 0
	for _, e := range entries {
		name := e.Name()
		if !strings.HasSuffix(name, ".sql") {
			continue
		}
		idx := strings.IndexByte(name, '_')
		if idx <= 0 {
			t.Fatalf("migration %q has no NNNN_ numeric prefix", name)
		}
		n, err := strconv.Atoi(name[:idx])
		if err != nil {
			t.Fatalf("migration %q has non-numeric prefix: %v", name, err)
		}
		if n > highest {
			highest = n
		}
	}
	if highest == 0 {
		t.Fatal("no embedded migrations found")
	}
	if highest != MaxKnownVersion {
		t.Fatalf("MaxKnownVersion = %d but highest embedded migration is %d — bump the constant in versionpin.go",
			MaxKnownVersion, highest)
	}
}

func TestOrgAuthSourceMigrationReconcilesAnExistingDemoSchema(t *testing.T) {
	migration, err := fs.ReadFile(FS(), "sql/0031_org_admin_auth_source.sql")
	if err != nil {
		t.Fatal(err)
	}
	up, _, ok := strings.Cut(string(migration), "-- +goose Down")
	if !ok {
		t.Fatal("migration has no down section")
	}
	for _, statement := range []string{
		"ADD COLUMN IF NOT EXISTS admin_auth_source",
		"ADD COLUMN IF NOT EXISTS auth_source_recovery_pending",
		"auth_source_recovery_pending = TRUE",
		"DROP CONSTRAINT IF EXISTS org_registry_admin_auth_source_valid",
		"SECURITY DEFINER",
		"SET search_path = pg_catalog",
		"REVOKE ALL ON FUNCTION demo.bind_legacy_org_admin_auth_source",
		"REVOKE ALL PRIVILEGES ON demo.org_registry, demo.fleet_devices, demo.refresh_tokens",
		"GRANT EXECUTE ON FUNCTION demo.bind_legacy_org_admin_auth_source",
	} {
		if !strings.Contains(up, statement) {
			t.Fatalf("up migration must reconcile an existing demo schema with %q", statement)
		}
	}
	if strings.Contains(up, "GRANT SELECT, UPDATE ON demo.") {
		t.Fatal("auth-source recovery migration must not grant direct demo-table updates")
	}
	if strings.Contains(string(migration), "v31_snapshot") {
		t.Fatal("migration 31 must not restore a deleted organization's binding from a stale snapshot")
	}

	down := string(migration[len(up)+len("-- +goose Down"):])
	lock := strings.Index(down, "LOCK TABLE demo.org_registry IN ACCESS EXCLUSIVE MODE")
	guard := strings.Index(down, "migration 31 downgrade refused")
	drop := strings.Index(down, "DROP COLUMN IF EXISTS admin_auth_source")
	if lock < 0 || guard < 0 || drop < 0 || lock > guard || guard > drop {
		t.Fatal("migration 31 Down must lock and guard explicit bindings before dropping provider enforcement")
	}
}

func TestDeviceCredentialMigrationRetainsCredentialAwareRecoveryFunction(t *testing.T) {
	migration, err := fs.ReadFile(FS(), "sql/0032_device_credential_id.sql")
	if err != nil {
		t.Fatal(err)
	}
	text := string(migration)
	if strings.Count(text, "CREATE OR REPLACE FUNCTION demo.bind_legacy_org_admin_auth_source") != 1 {
		t.Fatal("migration 32 must install one credential-aware function and retain it on Down")
	}
	_, down, ok := strings.Cut(text, "-- +goose Down")
	if !ok || strings.Contains(down, "CREATE OR REPLACE FUNCTION demo.bind_legacy_org_admin_auth_source") {
		t.Fatal("migration 32 Down must not replace the credential-aware recovery function")
	}
	for _, statement := range []string{
		"device_credential_id = 'recovery'",
		"WHERE auth_source_recovery_pending",
		"DROP COLUMN IF EXISTS auth_source_recovery_pending",
		"SECURITY DEFINER",
		"SET search_path = pg_catalog",
		"REVOKE ALL ON FUNCTION demo.bind_legacy_org_admin_auth_source",
		"REVOKE ALL PRIVILEGES ON demo.org_registry, demo.fleet_devices, demo.refresh_tokens",
	} {
		if !strings.Contains(text, statement) {
			t.Fatalf("migration 32 recovery function is missing %q", statement)
		}
	}
}

func TestTenantPolicyMigrationProtectsCurrentHeadDeletion(t *testing.T) {
	migration, err := fs.ReadFile(FS(), "sql/0033_tenant_policy_lifecycle.sql")
	if err != nil {
		t.Fatal(err)
	}
	up, down, ok := strings.Cut(string(migration), "-- +goose Down")
	if !ok {
		t.Fatal("migration 33 has no Down section")
	}
	for _, statement := range []string{
		"CREATE TRIGGER policy_heads_no_delete",
		"BEFORE DELETE ON demo.policy_heads",
		"policy head cannot be deleted; publish a new policy version instead",
	} {
		if !strings.Contains(up, statement) {
			t.Fatalf("migration 33 Up is missing %q", statement)
		}
	}
	dropTrigger := strings.Index(down, "DROP TRIGGER IF EXISTS policy_heads_no_delete")
	dropFunction := strings.Index(down, "DROP FUNCTION IF EXISTS demo.reject_policy_head_delete")
	dropTable := strings.Index(down, "DROP TABLE IF EXISTS demo.policy_heads")
	if dropTrigger < 0 || dropFunction < 0 || dropTable < 0 || dropTrigger > dropFunction || dropFunction > dropTable {
		t.Fatal("migration 33 Down must remove the head deletion guard before dropping policy_heads")
	}
}

func TestPolicyAIRetentionActionMigrationUpgradesExistingLifecycleSchema(t *testing.T) {
	migration, err := fs.ReadFile(FS(), "sql/0034_policy_ai_retention_action.sql")
	if err != nil {
		t.Fatal(err)
	}
	up, down, ok := strings.Cut(string(migration), "-- +goose Down")
	if !ok {
		t.Fatal("migration 34 has no Down section")
	}
	if strings.Count(up, "'policy.ai_instruction_retention'") != 2 ||
		!strings.Contains(up, "policy_versions_action_check") ||
		!strings.Contains(up, "audit_admin_action_check") {
		t.Fatal("migration 34 Up must extend both policy history and admin audit action constraints")
	}
	if !strings.Contains(down, "migration 34 downgrade refused") ||
		strings.Count(down, "'policy.ai_instruction_retention'") != 2 {
		t.Fatal("migration 34 Down must detect retained history before restoring v33 constraints")
	}
}

func TestAuditRuleOutcomeMigrationProtectsHashChainedEvidence(t *testing.T) {
	migration, err := fs.ReadFile(FS(), "sql/0035_audit_rule_outcomes.sql")
	if err != nil {
		t.Fatal(err)
	}
	up, down, ok := strings.Cut(string(migration), "-- +goose Down")
	if !ok {
		t.Fatal("migration 35 has no Down section")
	}
	for _, statement := range []string{
		"ADD COLUMN rule_outcomes JSONB NOT NULL",
		"CHECK (jsonb_typeof(rule_outcomes) = 'array')",
		"CREATE OR REPLACE VIEW demo.durable_policy_rule_evidence",
		"current_schema() = 'public'",
		"to_regclass('demo.durable_policy_rule_evidence') IS NULL",
		"record.catalog_version AS catalog_version",
		"NULL::text AS bundle_version",
		"'gateway_evaluated_policy'::text AS evidence_trust",
	} {
		if !strings.Contains(up, statement) {
			t.Fatalf("migration 35 Up is missing %q", statement)
		}
	}
	if !strings.Contains(down, "migration 35 downgrade refused") ||
		!strings.Contains(down, "jsonb_array_length(rule_outcomes) > 0") {
		t.Fatal("migration 35 Down must retain populated hash-chained rule outcomes")
	}
	if dropView, guard := strings.Index(down, "DROP VIEW IF EXISTS demo.durable_policy_rule_evidence"), strings.Index(down, "migration 35 downgrade refused"); dropView < 0 || guard < 0 || dropView > guard {
		t.Fatal("migration 35 Down must remove the dependent read model before checking outcome retention")
	}
}

func TestGatewayBudgetMigrationProtectsDurableCounters(t *testing.T) {
	migration, err := fs.ReadFile(FS(), "sql/0036_gateway_budget_counters.sql")
	if err != nil {
		t.Fatal(err)
	}
	up, down, ok := strings.Cut(string(migration), "-- +goose Down")
	if !ok {
		t.Fatal("migration 36 has no Down section")
	}
	for _, statement := range []string{
		"CREATE TABLE IF NOT EXISTS demo.gateway_budget_counters",
		"counter_key   TEXT PRIMARY KEY",
		"counter_value BIGINT NOT NULL",
		"expires_at    TIMESTAMPTZ",
		"gateway_budget_counters_expiry",
		"GRANT USAGE ON SCHEMA demo TO aifw_runtime_role",
		"GRANT SELECT, INSERT, UPDATE, DELETE ON demo.gateway_budget_counters",
	} {
		if !strings.Contains(up, statement) {
			t.Fatalf("migration 36 Up is missing %q", statement)
		}
	}
	if !strings.Contains(down, "migration 36 downgrade refused") ||
		!strings.Contains(down, "LOCK TABLE demo.gateway_budget_counters IN ACCESS EXCLUSIVE MODE") ||
		!strings.Contains(down, "IF EXISTS (SELECT 1 FROM demo.gateway_budget_counters)") ||
		!strings.Contains(down, "REVOKE ALL PRIVILEGES ON demo.gateway_budget_counters FROM aifw_runtime_role") {
		t.Fatal("migration 36 Down must refuse to discard durable budget counters")
	}
	lock := strings.Index(down, "LOCK TABLE demo.gateway_budget_counters")
	guard := strings.Index(down, "migration 36 downgrade refused")
	drop := strings.Index(down, "DROP TABLE IF EXISTS demo.gateway_budget_counters")
	if lock < 0 || guard < 0 || drop < 0 || lock > guard || guard > drop {
		t.Fatal("migration 36 Down must lock admissions, check safety, then drop the counter table")
	}
}

func TestPolicyRuleBulkPublishActionMigrationUpgradesBothAuditConstraints(t *testing.T) {
	migration, err := fs.ReadFile(FS(), "sql/0037_policy_rule_bulk_publish_action.sql")
	if err != nil {
		t.Fatal(err)
	}
	up, down, ok := strings.Cut(string(migration), "-- +goose Down")
	if !ok {
		t.Fatal("migration 37 has no Down section")
	}
	if strings.Count(up, "'policy.rule_bulk_publish'") != 2 ||
		!strings.Contains(up, "policy_versions_action_check") ||
		!strings.Contains(up, "audit_admin_action_check") {
		t.Fatal("migration 37 Up must extend both immutable history and admin audit constraints")
	}
	if strings.Count(down, "'policy.rule_bulk_publish'") != 2 ||
		!strings.Contains(down, "migration 37 downgrade refused") {
		t.Fatal("migration 37 Down must retain staged publication history before restoring old constraints")
	}
}

func TestFleetEnrollmentVersionMigrationDoesNotTrustExistingTelemetry(t *testing.T) {
	migration, err := fs.ReadFile(FS(), "sql/0038_fleet_enrollment_version.sql")
	if err != nil {
		t.Fatal(err)
	}
	up, down, ok := strings.Cut(string(migration), "-- +goose Down")
	if !ok {
		t.Fatal("migration 38 has no Down section")
	}
	if !strings.Contains(up, "ADD COLUMN IF NOT EXISTS enrollment_version TEXT") {
		t.Fatal("migration 38 Up must add nullable trusted enrollment provenance")
	}
	if strings.Contains(up, "UPDATE demo.fleet_devices") || strings.Contains(up, "SET enrollment_version") || strings.Contains(up, "NOT NULL") {
		t.Fatal("migration 38 must leave existing enrollment provenance NULL instead of backfilling telemetry")
	}
	if strings.Contains(down, "DROP COLUMN") || !strings.Contains(down, "Retain this additive nullable column") {
		t.Fatal("migration 38 Down must retain additive enrollment provenance for rollback safety")
	}
}

func TestDeviceRoutingConfigMigrationIsDurableAndRollbackSafe(t *testing.T) {
	migration, err := fs.ReadFile(FS(), "sql/0039_device_routing_config.sql")
	if err != nil {
		t.Fatal(err)
	}
	up, down, ok := strings.Cut(string(migration), "-- +goose Down")
	if !ok {
		t.Fatal("migration 39 has no Down section")
	}
	for _, statement := range []string{
		"CREATE TABLE IF NOT EXISTS demo.device_routing_configs",
		"traffic_modes JSONB NOT NULL",
		"traffic_exclusions JSONB NOT NULL",
		"revision BIGINT NOT NULL DEFAULT 1",
		"traffic_modes - 'windows' - 'macos' - 'linux'",
		"traffic_modes->>'windows' IN ('all','ai_only','all_plus_exclusions')",
		"GRANT SELECT, INSERT, UPDATE ON demo.device_routing_configs",
	} {
		if !strings.Contains(up, statement) {
			t.Fatalf("migration 39 Up is missing %q", statement)
		}
	}
	if strings.Contains(down, "DROP TABLE") ||
		!strings.Contains(down, "Retain enforcement state across binary rollback") {
		t.Fatal("migration 39 Down must retain durable routing enforcement state")
	}
}

func TestFleetActivityMigrationIsSharedBoundedAndRollbackSafe(t *testing.T) {
	migration, err := fs.ReadFile(FS(), "sql/0040_fleet_activity_events.sql")
	if err != nil {
		t.Fatal(err)
	}
	up, down, ok := strings.Cut(string(migration), "-- +goose Down")
	if !ok {
		t.Fatal("migration 40 has no Down section")
	}
	for _, statement := range []string{
		"CREATE TABLE IF NOT EXISTS demo.fleet_activity_events",
		"PRIMARY KEY (tenant_id, request_id)",
		"event_payload JSONB NOT NULL",
		"jsonb_typeof(event_payload) = 'object'",
		"fleet_activity_events_tenant_observed",
		"GRANT SELECT, INSERT, DELETE ON demo.fleet_activity_events",
	} {
		if !strings.Contains(up, statement) {
			t.Fatalf("migration 40 Up is missing %q", statement)
		}
	}
	lock := strings.Index(down, "LOCK TABLE demo.fleet_activity_events")
	guard := strings.Index(down, "migration 40 downgrade refused")
	drop := strings.Index(down, "DROP TABLE IF EXISTS demo.fleet_activity_events")
	if lock < 0 || guard < 0 || drop < 0 || lock > guard || guard > drop {
		t.Fatal("migration 40 Down must lock writes, protect durable Activity, then drop the table")
	}
}

func TestSuperAdminTenantLifecycleMigrationIsReversibleAndAudited(t *testing.T) {
	migration, err := fs.ReadFile(FS(), "sql/0041_super_admin_tenant_lifecycle.sql")
	if err != nil {
		t.Fatal(err)
	}
	up, down, ok := strings.Cut(string(migration), "-- +goose Down")
	if !ok {
		t.Fatal("migration 41 has no Down section")
	}
	for _, statement := range []string{
		"lifecycle_state TEXT NOT NULL DEFAULT 'active'",
		"lifecycle_revision BIGINT NOT NULL DEFAULT 1",
		"session_valid_after TIMESTAMPTZ NOT NULL",
		"deleted_by_hmac BYTEA",
		"recovery_expires_at TIMESTAMPTZ",
		"org_registry_lifecycle_valid",
		"revoked_at TIMESTAMPTZ",
		"org_invitations_revocation_valid",
		"'super_admin.tenant_schedule_delete'",
		"'super_admin.tenant_restore'",
	} {
		if !strings.Contains(up, statement) {
			t.Fatalf("migration 41 Up is missing %q", statement)
		}
	}
	guard := strings.Index(down, "migration 41 downgrade refused")
	drop := strings.Index(down, "DROP COLUMN IF EXISTS lifecycle_state")
	constraint := strings.Index(down, "ALTER TABLE audit_admin DROP CONSTRAINT")
	if guard < 0 || drop < 0 || constraint < 0 || guard > drop || guard > constraint {
		t.Fatal("migration 41 Down must reject retained lifecycle evidence before replacing schema or audit constraints")
	}
	for _, action := range []string{
		"'policy.rule_bulk_publish'",
		"'policy.ai_instruction_retention'",
		"'onboarding.invitation_create'",
	} {
		if strings.Count(up, action) != 1 || strings.Count(down, action) != 1 {
			t.Fatalf("migration 41 must preserve the current audit action %s in Up and Down", action)
		}
	}
}

func TestManualGroupMembershipMigrationIsDurableAndRollbackSafe(t *testing.T) {
	migration, err := fs.ReadFile(FS(), "sql/0042_manual_group_membership.sql")
	if err != nil {
		t.Fatal(err)
	}
	up, down, ok := strings.Cut(string(migration), "-- +goose Down")
	if !ok {
		t.Fatal("migration 42 has no Down section")
	}
	for _, statement := range []string{
		"CREATE TABLE IF NOT EXISTS demo.manual_groups",
		"CREATE TABLE IF NOT EXISTS demo.manual_group_members",
		"PRIMARY KEY (tenant_id, group_id, member_email)",
		"REFERENCES demo.manual_groups (tenant_id, id) ON DELETE CASCADE",
		"GRANT SELECT, INSERT, UPDATE, DELETE ON demo.manual_groups",
	} {
		if !strings.Contains(up, statement) {
			t.Fatalf("migration 42 Up is missing %q", statement)
		}
	}
	lock := strings.Index(down, "LOCK TABLE demo.manual_groups")
	guard := strings.Index(down, "migration 42 downgrade refused")
	drop := strings.Index(down, "DROP TABLE IF EXISTS demo.manual_groups")
	if lock < 0 || guard < 0 || drop < 0 || lock > guard || guard > drop {
		t.Fatal("migration 42 Down must lock writes, protect group state, then drop tables")
	}
}

func TestAuditHashVersionMigrationPreservesHistoricalEvidence(t *testing.T) {
	migration, err := fs.ReadFile(FS(), "sql/0043_audit_hash_version.sql")
	if err != nil {
		t.Fatal(err)
	}
	up, down, ok := strings.Cut(string(migration), "-- +goose Down")
	if !ok {
		t.Fatal("migration 43 has no Down section")
	}
	for _, statement := range []string{
		"ADD COLUMN hash_version SMALLINT NOT NULL DEFAULT 1",
		"CHECK (hash_version IN (1, 2))",
		"historical rows are version 1",
		"CREATE TRIGGER audit_records_reject_row_mutation",
		"BEFORE UPDATE OR DELETE ON audit_records",
		"CREATE TRIGGER audit_records_reject_truncate",
		"BEFORE TRUNCATE ON audit_records",
	} {
		if !strings.Contains(up, statement) {
			t.Fatalf("migration 43 Up is missing %q", statement)
		}
	}
	lock := strings.Index(down, "LOCK TABLE audit_records")
	guard := strings.Index(down, "migration 43 downgrade refused")
	dropTrigger := strings.Index(down, "DROP TRIGGER IF EXISTS audit_records_reject_truncate")
	drop := strings.Index(down, "DROP COLUMN IF EXISTS hash_version")
	if lock < 0 || guard < 0 || dropTrigger < 0 || drop < 0 || lock > guard || guard > dropTrigger || dropTrigger > drop {
		t.Fatal("migration 43 Down must lock writes, protect versioned evidence, then drop the column")
	}
}

func TestShippedFleetRevocationMigrationRemainsImmutable(t *testing.T) {
	migration, err := fs.ReadFile(FS(), "sql/0025_fleet_device_revocation.sql")
	if err != nil {
		t.Fatal(err)
	}
	const want = "580a61f88652e1bb33d406de09fe2ed566df8cb35321f7bb8827e5691f5d487f"
	if got := fmt.Sprintf("%x", sha256.Sum256(migration)); got != want {
		t.Fatalf("shipped migration 0025 changed: hash = %s, want %s", got, want)
	}
}
