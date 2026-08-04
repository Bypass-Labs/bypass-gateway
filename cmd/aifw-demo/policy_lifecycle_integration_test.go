//go:build integration

package main

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aifw/aifw/internal/applicationpolicy"
	"github.com/aifw/aifw/internal/store/migrate"
	"github.com/google/uuid"
)

func newPGPolicyLifecycleTestStore(t *testing.T) (*PolicyLifecycleStore, *sql.DB, string) {
	t.Helper()
	dsn := strings.TrimSpace(os.Getenv("TEST_DATABASE_URL"))
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL is required for policy lifecycle integration tests")
	}
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(8)
	t.Cleanup(func() { _ = db.Close() })
	if err := db.PingContext(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := migrate.Up(context.Background(), db, nil); err != nil {
		t.Fatal(err)
	}
	tenantID := "policy-" + strings.ReplaceAll(uuid.NewString(), "-", "")[:16]
	t.Cleanup(func() {
		if err := cleanupPGPolicyLifecycleTenant(context.Background(), db, tenantID); err != nil {
			t.Errorf("clean policy lifecycle integration tenant: %v", err)
		}
	})
	if residual, err := countPGPolicyLifecycleTenantRows(context.Background(), db, tenantID); err != nil || residual != 0 {
		t.Fatalf("policy lifecycle tenant starts with %d residual rows: %v", residual, err)
	}
	return NewPGPolicyLifecycleStore(db), db, tenantID
}

func cleanupPGPolicyLifecycleTenant(ctx context.Context, db *sql.DB, tenantID string) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	// PostgreSQL rolls all ALTER TABLE operations back if any cleanup step fails,
	// so the guards cannot be left disabled on an error path.
	statements := []string{
		`DELETE FROM demo.monitored_tools WHERE tenant_id = $1`,
		`ALTER TABLE demo.policy_heads DISABLE TRIGGER policy_heads_no_delete`,
		`ALTER TABLE demo.policy_heads DISABLE TRIGGER policy_heads_no_truncate`,
		`ALTER TABLE demo.policy_versions DISABLE TRIGGER policy_versions_immutable`,
		`ALTER TABLE demo.policy_versions DISABLE TRIGGER policy_versions_no_truncate`,
		`ALTER TABLE demo.policy_rule_evidence DISABLE TRIGGER policy_rule_evidence_immutable`,
		`ALTER TABLE demo.policy_rule_evidence DISABLE TRIGGER policy_rule_evidence_no_truncate`,
		// Some lifecycle tests deliberately downgrade below migration 43 before
		// cleanup. USER is valid whether or not the append-only triggers exist,
		// while still limiting this owner-only maintenance window to non-system
		// triggers on the audit table.
		`ALTER TABLE audit_records DISABLE TRIGGER USER`,
		`DELETE FROM demo.policy_rule_evidence WHERE tenant_id = $1`,
		`DELETE FROM audit_records WHERE tenant = $1`,
		`DELETE FROM demo.policy_idempotency WHERE tenant_id = $1`,
		`DELETE FROM demo.policy_heads WHERE tenant_id = $1`,
		`DELETE FROM demo.policy_versions WHERE tenant_id = $1`,
		`DELETE FROM public.audit_admin WHERE tenant_id = $1`,
		`SET CONSTRAINTS ALL IMMEDIATE`,
		`ALTER TABLE audit_records ENABLE TRIGGER USER`,
		`ALTER TABLE demo.policy_rule_evidence ENABLE TRIGGER policy_rule_evidence_no_truncate`,
		`ALTER TABLE demo.policy_rule_evidence ENABLE TRIGGER policy_rule_evidence_immutable`,
		`ALTER TABLE demo.policy_versions ENABLE TRIGGER policy_versions_no_truncate`,
		`ALTER TABLE demo.policy_versions ENABLE TRIGGER policy_versions_immutable`,
		`ALTER TABLE demo.policy_heads ENABLE TRIGGER policy_heads_no_truncate`,
		`ALTER TABLE demo.policy_heads ENABLE TRIGGER policy_heads_no_delete`,
	}
	for _, statement := range statements {
		args := []any(nil)
		if strings.Contains(statement, "$1") {
			args = append(args, tenantID)
		}
		if _, err := tx.ExecContext(ctx, statement, args...); err != nil {
			return fmt.Errorf("execute %q: %w", statement, err)
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	residual, err := countPGPolicyLifecycleTenantRows(ctx, db, tenantID)
	if err != nil {
		return err
	}
	if residual != 0 {
		return fmt.Errorf("%d policy lifecycle rows remain", residual)
	}
	return nil
}

func countPGPolicyLifecycleTenantRows(ctx context.Context, db *sql.DB, tenantID string) (int, error) {
	var count int
	err := db.QueryRowContext(ctx, `SELECT
		(SELECT count(*) FROM demo.monitored_tools WHERE tenant_id = $1) +
		(SELECT count(*) FROM demo.policy_rule_evidence WHERE tenant_id = $1) +
		(SELECT count(*) FROM audit_records WHERE tenant = $1) +
		(SELECT count(*) FROM demo.policy_idempotency WHERE tenant_id = $1) +
		(SELECT count(*) FROM demo.policy_heads WHERE tenant_id = $1) +
		(SELECT count(*) FROM demo.policy_versions WHERE tenant_id = $1) +
		(SELECT count(*) FROM public.audit_admin WHERE tenant_id = $1)`, tenantID).Scan(&count)
	return count, err
}

func TestPGPolicyCatalogIdentityMutationUsesCrossStoreAdvisoryLock(t *testing.T) {
	publisher, db, tenantID := newPGPolicyLifecycleTestStore(t)
	guardStore := NewPGPolicyLifecycleStore(db)
	tools := NewPGToolsStore(db)
	publisher.BindReferenceCatalogs(tools, nil)

	tool, err := tools.Add(t.Context(), tenantID, MonitoredTool{Domain: "before.integration.example", Name: "Before"})
	if err != nil {
		t.Fatal(err)
	}
	initial, err := publisher.Snapshot(t.Context(), tenantID)
	if err != nil {
		t.Fatal(err)
	}

	publicationEntered := make(chan struct{})
	releasePublication := make(chan struct{})
	publicationDone := make(chan error, 1)
	go func() {
		mutation := testPolicyMutation(initial.Revision, "pg-catalog-race-publish", "policy.application_change")
		_, _, mutateErr := publisher.Mutate(context.Background(), tenantID, mutation, func(document *tenantPolicyDocument) error {
			close(publicationEntered)
			<-releasePublication
			document.ApplicationIntents[tool.ID] = applicationpolicy.IntentAllow
			return nil
		})
		publicationDone <- mutateErr
	}()
	select {
	case <-publicationEntered:
	case <-time.After(5 * time.Second):
		t.Fatal("publication did not reach the advisory-locked mutation callback")
	}

	changedDomain := "after.integration.example"
	type updateResult struct {
		updated bool
		err     error
	}
	updateDone := make(chan updateResult, 1)
	go func() {
		_, updated, updateErr := tools.UpdateWithPolicyGuard(context.Background(), guardStore, tenantID, tool.ID, MonitoredToolUpdate{Domain: &changedDomain})
		updateDone <- updateResult{updated: updated, err: updateErr}
	}()
	select {
	case result := <-updateDone:
		t.Fatalf("separate lifecycle store bypassed PostgreSQL advisory lock: %+v", result)
	case <-time.After(100 * time.Millisecond):
	}

	close(releasePublication)
	if err := <-publicationDone; err != nil {
		t.Fatalf("publish first application reference: %v", err)
	}
	result := <-updateDone
	if result.updated || !errors.Is(result.err, errApplicationReferencedByPolicy) {
		t.Fatalf("guarded PostgreSQL domain update = (%t, %v)", result.updated, result.err)
	}
	listed, err := tools.List(t.Context(), tenantID)
	if err != nil {
		t.Fatal(err)
	}
	for _, candidate := range listed {
		if candidate.ID == tool.ID && candidate.Domain != "before.integration.example" {
			t.Fatalf("referenced PostgreSQL application domain changed to %q", candidate.Domain)
		}
	}
}

func TestPGPolicyPublicationValidatesApplicationCatalogWithOneConnection(t *testing.T) {
	store, db, tenantID := newPGPolicyLifecycleTestStore(t)
	tools := NewPGToolsStore(db)
	store.BindReferenceCatalogs(tools, nil)
	tool, err := tools.Add(t.Context(), tenantID, MonitoredTool{Domain: "single-connection.example", Name: "Single connection"})
	if err != nil {
		t.Fatal(err)
	}
	initial, err := store.Snapshot(t.Context(), tenantID)
	if err != nil {
		t.Fatal(err)
	}

	db.SetMaxOpenConns(1)
	t.Cleanup(func() { db.SetMaxOpenConns(8) })
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	mutation := testPolicyMutation(initial.Revision, "pg-single-connection-catalog", "policy.application_change")
	next, _, err := store.Mutate(ctx, tenantID, mutation, func(document *tenantPolicyDocument) error {
		document.ApplicationIntents[tool.ID] = applicationpolicy.IntentAllow
		return nil
	})
	if err != nil {
		t.Fatalf("single-connection publication: %v", err)
	}
	if next.Document.ApplicationIntents[tool.ID] != applicationpolicy.IntentAllow {
		t.Fatalf("published document omitted application %q", tool.ID)
	}
	db.SetMaxOpenConns(8)
}

func TestPGPolicyPublicationPersistsManagedRuleActionChange(t *testing.T) {
	store, db, tenantID := newPGPolicyLifecycleTestStore(t)
	initial, err := store.Snapshot(t.Context(), tenantID)
	if err != nil {
		t.Fatal(err)
	}
	mutation := testPolicyMutation(initial.Revision, "pg-managed-rule-monitor-0001", "policy.rule_bulk_publish")
	mutation.SourceScreen = "rules"
	mutation.Target = "rules:bulk"
	mutation.Summary = "Published one managed rule action change."
	mutation.Details = map[string]any{
		"changes": []map[string]string{{"rule_id": "R-EN-PI-001", "action": "monitor"}},
	}
	next, event, err := store.Mutate(t.Context(), tenantID, mutation, func(document *tenantPolicyDocument) error {
		document.ManagedRules["R-EN-PI-001"] = managedRuleControl{
			ConfiguredAction: ruleActionMonitor,
			Status:           ruleStatusActive,
			Version:          2,
			UpdatedAt:        time.Now().UTC(),
		}
		return nil
	})
	if err != nil {
		t.Fatalf("publish managed action change: %v", err)
	}
	if next.Revision != initial.Revision+1 || next.Document.ManagedRules["R-EN-PI-001"].ConfiguredAction != ruleActionMonitor ||
		event.Action != "policy.rule_bulk_publish" {
		t.Fatalf("managed action publication next=%+v event=%+v", next, event)
	}
	var storedAction string
	if err := db.QueryRowContext(t.Context(), `SELECT document->'managed_rules'->'R-EN-PI-001'->>'configured_action'
		FROM demo.policy_heads WHERE tenant_id=$1`, tenantID).Scan(&storedAction); err != nil {
		t.Fatal(err)
	}
	if storedAction != string(ruleActionMonitor) {
		t.Fatalf("stored managed action=%q, want monitor", storedAction)
	}
}

func TestPGPolicyAIInstructionRetentionPublicationSatisfiesActionConstraints(t *testing.T) {
	store, db, tenantID := newPGPolicyLifecycleTestStore(t)
	initial, err := store.Snapshot(t.Context(), tenantID)
	if err != nil {
		t.Fatal(err)
	}
	mutation := testPolicyMutation(initial.Revision, "pg-ai-retention-0001", "policy.ai_instruction_retention")
	mutation.SourceScreen = "rules"
	mutation.Target = "ai_instruction_retention"
	mutation.Summary = "Retain only a digest of future AI authoring instructions."
	mutation.Details = map[string]any{"before": "redacted", "after": "hash_only"}
	published, event, err := store.Mutate(t.Context(), tenantID, mutation, func(document *tenantPolicyDocument) error {
		document.AIInstructionRetention = aiInstructionRetentionHashOnly
		return nil
	})
	if err != nil || published.Revision != initial.Revision+1 ||
		published.Document.AIInstructionRetention != aiInstructionRetentionHashOnly ||
		event.Action != "policy.ai_instruction_retention" {
		t.Fatalf("retention publication snapshot=%+v event=%+v err=%v", published, event, err)
	}
	var versions, audits int
	if err := db.QueryRowContext(t.Context(), `SELECT
		(SELECT count(*) FROM demo.policy_versions WHERE tenant_id = $1 AND action = 'policy.ai_instruction_retention'),
		(SELECT count(*) FROM audit_admin WHERE tenant_id = $1 AND action = 'policy.ai_instruction_retention')`, tenantID).
		Scan(&versions, &audits); err != nil {
		t.Fatal(err)
	}
	if versions != 1 || audits != 1 {
		t.Fatalf("retention publication evidence versions=%d audits=%d", versions, audits)
	}
}

func TestPGPolicyLifecycleIsDurableAtomicAndImmutable(t *testing.T) {
	store, db, tenantID := newPGPolicyLifecycleTestStore(t)
	initial, err := store.Snapshot(t.Context(), tenantID)
	if err != nil || initial.Revision != 1 {
		t.Fatalf("initial snapshot = (%+v, %v)", initial, err)
	}
	requestHash := sha256.Sum256([]byte("concurrent policy publication"))
	actor := sha256.Sum256([]byte("policy integration actor"))
	mutation := policyMutation{
		ExpectedRevision: 1, IdempotencyKey: uuid.NewString(), RequestHash: requestHash,
		Action: "policy.application_change", SourceScreen: "applications", Target: "applications",
		ActorHMAC: actor[:], Summary: "Prepare one application allow intent.", CorrelationID: uuid.NewString(),
		Details: map[string]any{"application_id": "integration-app"},
	}

	var wait sync.WaitGroup
	wait.Add(2)
	results := make(chan tenantPolicySnapshot, 2)
	errorsFound := make(chan error, 2)
	for range 2 {
		go func() {
			defer wait.Done()
			next, _, mutateErr := store.Mutate(context.Background(), tenantID, mutation, func(document *tenantPolicyDocument) error {
				document.ApplicationIntents["integration-app"] = applicationpolicy.IntentAllow
				return nil
			})
			results <- next
			errorsFound <- mutateErr
		}()
	}
	wait.Wait()
	close(results)
	close(errorsFound)
	for mutateErr := range errorsFound {
		if mutateErr != nil {
			t.Fatalf("concurrent idempotent publication: %v", mutateErr)
		}
	}
	for snapshot := range results {
		if snapshot.Revision != 2 || snapshot.Document.ApplicationIntents["integration-app"] != applicationpolicy.IntentAllow {
			t.Fatalf("published snapshot = %+v", snapshot)
		}
	}

	restarted := NewPGPolicyLifecycleStore(db)
	persisted, err := restarted.Snapshot(t.Context(), tenantID)
	if err != nil || persisted.Revision != 2 || persisted.Version == initial.Version {
		t.Fatalf("persisted snapshot = (%+v, %v)", persisted, err)
	}
	referenced, err := restarted.ApplicationReferenced(t.Context(), tenantID, "integration-app")
	if err != nil || !referenced {
		t.Fatalf("historical application reference = (%t, %v)", referenced, err)
	}
	ruleHash := sha256.Sum256([]byte("rule application references"))
	ruleMutation := policyMutation{
		ExpectedRevision: persisted.Revision, IdempotencyKey: uuid.NewString(), RequestHash: ruleHash,
		Action: "policy.rule_create", SourceScreen: "rules", Target: "rule:integration-references",
		ActorHMAC: actor[:], Summary: "Create an application-scoped rule.", CorrelationID: uuid.NewString(),
		Details: map[string]any{"rule_id": "integration-references"},
	}
	now := time.Now().UTC()
	if _, _, err := restarted.Mutate(t.Context(), tenantID, ruleMutation, func(document *tenantPolicyDocument) error {
		document.Rules = append(document.Rules, tenantRule{
			ID: "integration-references", Version: 1, Name: "Integration references",
			Source: ruleSourceManual, Status: ruleStatusDraft, ConfiguredAction: ruleActionMonitor,
			Severity: "medium", Conditions: ruleConditions{
				Applications: []string{"integration-condition-app"}, Roles: []string{"finance"},
			},
			Exceptions: ruleConditions{
				Applications: []string{"integration-exception-app"}, Roles: []string{"engineering"},
			},
			CreatedAt: now, UpdatedAt: now,
		})
		return nil
	}); err != nil {
		t.Fatalf("publish scoped rule: %v", err)
	}
	for _, applicationID := range []string{"integration-condition-app", "integration-exception-app"} {
		referenced, refErr := NewPGPolicyLifecycleStore(db).ApplicationReferenced(t.Context(), tenantID, applicationID)
		if refErr != nil || !referenced {
			t.Fatalf("historical rule application reference %q = (%t, %v)", applicationID, referenced, refErr)
		}
	}
	for _, role := range []string{"finance", "engineering"} {
		referenced, refErr := NewPGPolicyLifecycleStore(db).RoleReferenced(t.Context(), tenantID, strings.ToUpper(role))
		if refErr != nil || !referenced {
			t.Fatalf("historical rule role reference %q = (%t, %v)", role, referenced, refErr)
		}
	}

	if _, err := db.Exec(`UPDATE demo.policy_heads SET document = '{}'::jsonb WHERE tenant_id = $1`, tenantID); err == nil || !strings.Contains(err.Error(), "exactly match") {
		t.Fatalf("head/history divergence error = %v", err)
	}
	if _, err := db.Exec(`DELETE FROM demo.policy_heads WHERE tenant_id = $1`, tenantID); err == nil || !strings.Contains(err.Error(), "cannot be deleted") {
		t.Fatalf("head deletion error = %v", err)
	}
	if _, err := db.Exec(`TRUNCATE demo.policy_heads`); err == nil || !strings.Contains(err.Error(), "cannot be deleted") {
		t.Fatalf("head truncate error = %v", err)
	}
	if _, err := db.Exec(`UPDATE demo.policy_versions SET summary = 'tampered' WHERE tenant_id = $1`, tenantID); err == nil || !strings.Contains(err.Error(), "immutable") {
		t.Fatalf("history mutation error = %v", err)
	}
	if _, err := db.Exec(`TRUNCATE demo.policy_versions CASCADE`); err == nil || !strings.Contains(err.Error(), "immutable") {
		t.Fatalf("history truncate error = %v", err)
	}

	requestID := uuid.NewString()
	if _, err := db.Exec(`INSERT INTO demo.policy_rule_evidence
		(tenant_id, request_id, device_id, policy_version, bundle_version, rule_id, rule_version,
		 configured_action, effective_action, outcome, override_applied, evidence_trust, observed_at)
		VALUES ($1,$2,'device-integration',$3,'pb_0123456789abcdef0123456789abcdef',
		        'rule-integration','1','monitor','monitor','monitor',false,
		        'client_reported_policy_verified',now())`, tenantID, requestID, persisted.Version); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO demo.policy_rule_evidence
		(tenant_id, request_id, device_id, policy_version, bundle_version, rule_id, rule_version,
		 configured_action, effective_action, outcome, override_applied, evidence_trust, observed_at)
		VALUES ($1,$2,'browser-integration',$3,'sb_0123456789abcdef0123456789abcdef',
		        'browser-rule-integration','1','block','block','block',false,
		        'client_reported_policy_verified',now())`, tenantID, uuid.NewString(), persisted.Version); err != nil {
		t.Fatalf("persist signed browser evidence: %v", err)
	}
	if _, err := db.Exec(`UPDATE demo.policy_rule_evidence SET outcome = 'block' WHERE tenant_id = $1 AND request_id = $2`, tenantID, requestID); err == nil || !strings.Contains(err.Error(), "immutable") {
		t.Fatalf("evidence mutation error = %v", err)
	}
	if _, err := db.Exec(`TRUNCATE demo.policy_rule_evidence`); err == nil || !strings.Contains(err.Error(), "immutable") {
		t.Fatalf("evidence truncate error = %v", err)
	}

	if err := migrate.Down(t.Context(), db, 32); err == nil || !strings.Contains(err.Error(), "downgrade refused") {
		t.Fatalf("migration downgrade error = %v", err)
	}
	version, err := migrate.CurrentVersion(t.Context(), db)
	if err != nil || version != 33 {
		t.Fatalf("version after refused downgrade = %d, %v", version, err)
	}
}
