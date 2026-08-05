//go:build integration

package audit_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/aifw/aifw/internal/audit"
	"github.com/aifw/aifw/internal/compliance"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

// e2ePool connects only to an explicitly configured integration database.
func e2ePool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	dsn := os.Getenv("AIFW_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("AIFW_TEST_DATABASE_URL is required for audit integration tests")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatalf("connect pool: %v", err)
	}
	t.Cleanup(func() { pool.Close() })
	return pool
}

// cleanTenant removes all records for a given tenant.
func cleanTenant(t *testing.T, pool *pgxpool.Pool, tenant string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	if _, err := tx.Exec(ctx, `ALTER TABLE audit_records DISABLE TRIGGER audit_records_reject_row_mutation`); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `DELETE FROM audit_records WHERE tenant=$1`, tenant); err != nil {
		t.Fatalf("clean tenant %s: %v", tenant, err)
	}
	if _, err := tx.Exec(ctx, `ALTER TABLE audit_records ENABLE TRIGGER audit_records_reject_row_mutation`); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
}

// randBytes returns n cryptographically random bytes.
func randBytes(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
}

// buildChain computes PrevHash/ThisHash for a slice of records.
func buildChain(t *testing.T, records []audit.Record) []audit.Record {
	t.Helper()
	out := make([]audit.Record, len(records))
	for i, r := range records {
		if i > 0 {
			r.PrevHash = out[i-1].ThisHash
		}
		h, err := r.ComputeHash()
		if err != nil {
			t.Fatalf("ComputeHash[%d]: %v", i, err)
		}
		r.ThisHash = h
		out[i] = r
	}
	return out
}

func TestE2E_FullPipeline(t *testing.T) {
	pool := e2ePool(t)
	tenant := "e2e-test-full"
	cleanTenant(t, pool, tenant)
	t.Cleanup(func() { cleanTenant(t, pool, tenant) })

	ctx := context.Background()
	store := audit.NewPGAuditStore(pool)
	now := time.Now().UTC().Truncate(time.Millisecond)

	// Build 50 records with realistic data.
	verdicts := []string{"allow", "allow", "allow", "block", "restrict"}
	roles := []string{"support_agent", "senior_dev", "finance_analyst"}
	tools := []string{"ticket.read", "db.query", "deploy.production", "file.read", "chat.send"}
	detectionVerdicts := []string{"pass", "pass", "pass", "attack"}
	reasonCodes := []string{"", "", "tool_blocked", "prompt_injection", "rate_limit"}

	var expectedAllow, expectedBlock, expectedRestrict, expectedAttacks int

	raw := make([]audit.Record, 50)
	for i := 0; i < 50; i++ {
		v := verdicts[i%len(verdicts)]
		dv := detectionVerdicts[i%len(detectionVerdicts)]
		role := roles[i%len(roles)]
		rc := reasonCodes[i%len(reasonCodes)]

		switch v {
		case "allow":
			expectedAllow++
		case "block":
			expectedBlock++
		case "restrict":
			expectedRestrict++
		}
		if dv == "attack" {
			expectedAttacks++
		}

		raw[i] = audit.Record{
			ID:                    uuid.New().String(),
			Ts:                    now.Add(time.Duration(i-50) * time.Second),
			Tenant:                tenant,
			IdentityHMAC:          randBytes(32),
			AuthMethod:            "jwt",
			SourceIPHMAC:          randBytes(32),
			SessionID:             uuid.New().String(),
			Role:                  role,
			PolicyVersion:         "v2.1",
			CatalogVersion:        "v3.0",
			Model:                 "gpt-4",
			ToolsRequested:        []string{tools[i%len(tools)]},
			ToolsStripped:         []string{},
			ToolCallsEmitted:      []audit.ToolCallEntry{{Name: tools[i%len(tools)], ArgHash: "abc123", Verdict: v}},
			DetectionVerdict:      dv,
			DetectionRulesMatched: []string{},
			Verdict:               v,
			VerdictSource:         "policy",
			VerdictReasonCode:     rc,
			LatencyMs:             10 + i,
		}
	}

	chained := buildChain(t, raw)

	if err := store.InsertBatch(ctx, chained); err != nil {
		t.Fatalf("InsertBatch: %v", err)
	}

	// Query back.
	recs, total, err := store.QueryRecords(ctx, audit.RecordQuery{
		Tenant: tenant,
		Limit:  100,
	})
	if err != nil {
		t.Fatalf("QueryRecords: %v", err)
	}
	if total != 50 {
		t.Errorf("QueryRecords total: got %d, want 50", total)
	}
	if len(recs) != 50 {
		t.Fatalf("QueryRecords len: got %d, want 50", len(recs))
	}

	// Records come back DESC; reverse to ASC for chain verification.
	asc := make([]audit.Record, len(recs))
	for i, r := range recs {
		asc[len(recs)-1-i] = r
	}
	ver := audit.Verifier{}
	vr := ver.Verify(asc)
	if !vr.OK {
		t.Fatalf("Chain verification failed at record %s", vr.BrokenAtID)
	}

	// AggregateStats.
	from := now.Add(-1 * time.Hour)
	to := now.Add(1 * time.Hour)
	stats, err := store.AggregateStats(ctx, tenant, from, to)
	if err != nil {
		t.Fatalf("AggregateStats: %v", err)
	}
	if stats.TotalRequests != 50 {
		t.Errorf("TotalRequests: got %d, want 50", stats.TotalRequests)
	}
	if stats.AllowCount != expectedAllow {
		t.Errorf("AllowCount: got %d, want %d", stats.AllowCount, expectedAllow)
	}
	if stats.BlockCount != expectedBlock {
		t.Errorf("BlockCount: got %d, want %d", stats.BlockCount, expectedBlock)
	}
	if stats.RestrictedCount != expectedRestrict {
		t.Errorf("RestrictedCount: got %d, want %d", stats.RestrictedCount, expectedRestrict)
	}
	if stats.AttackAttempts != expectedAttacks {
		t.Errorf("AttackAttempts: got %d, want %d", stats.AttackAttempts, expectedAttacks)
	}

	// Load mappings and create Reporter.
	mappings, err := compliance.LoadEmbeddedMappings()
	if err != nil {
		t.Fatalf("LoadEmbeddedMappings: %v", err)
	}
	if len(mappings) == 0 {
		t.Fatal("no framework mappings loaded")
	}
	if _, ok := mappings["soc2"]; !ok {
		t.Fatal("soc2 mapping not found")
	}
	if _, ok := mappings["iso27001"]; !ok {
		t.Fatal("iso27001 mapping not found")
	}

	reporter := compliance.NewReporter(store, mappings)
	report, err := reporter.Generate(ctx, compliance.ReportRequest{
		Tenant:     tenant,
		Frameworks: []string{"soc2", "iso27001"},
		From:       from,
		To:         to,
	})
	if err != nil {
		t.Fatalf("Generate report: %v", err)
	}

	if report.Stats.TotalRequests != 50 {
		t.Errorf("Report TotalRequests: got %d, want 50", report.Stats.TotalRequests)
	}
	if report.Stats.BlockCount != expectedBlock {
		t.Errorf("Report BlockCount: got %d, want %d", report.Stats.BlockCount, expectedBlock)
	}
	if report.Tenant != tenant {
		t.Errorf("Report Tenant: got %q, want %q", report.Tenant, tenant)
	}
	if len(report.Frameworks) != 2 {
		t.Fatalf("Report Frameworks count: got %d, want 2", len(report.Frameworks))
	}

	// Verify frameworks have controls with evidence.
	for _, fw := range report.Frameworks {
		if len(fw.Controls) == 0 {
			t.Errorf("Framework %s has 0 controls", fw.Framework)
		}
		hasEvidence := false
		for _, ctrl := range fw.Controls {
			for _, ev := range ctrl.EvidenceItems {
				if ev.Count > 0 {
					hasEvidence = true
				}
			}
		}
		if !hasEvidence {
			t.Errorf("Framework %s has no evidence counts > 0", fw.Framework)
		}
	}

	// Render JSON.
	jsonBytes, err := compliance.RenderJSON(report)
	if err != nil {
		t.Fatalf("RenderJSON: %v", err)
	}
	if !json.Valid(jsonBytes) {
		t.Fatal("RenderJSON produced invalid JSON")
	}
	var jsonReport map[string]interface{}
	if err := json.Unmarshal(jsonBytes, &jsonReport); err != nil {
		t.Fatalf("Unmarshal JSON: %v", err)
	}
	if jsonReport["tenant"] != tenant {
		t.Errorf("JSON tenant: got %v, want %s", jsonReport["tenant"], tenant)
	}
	fws, ok := jsonReport["frameworks"].([]interface{})
	if !ok || len(fws) != 2 {
		t.Errorf("JSON frameworks count: got %v, want 2", jsonReport["frameworks"])
	}

	// Render PDF.
	pdfBytes, err := compliance.RenderPDF(report)
	if err != nil {
		t.Fatalf("RenderPDF: %v", err)
	}
	if !bytes.HasPrefix(pdfBytes, []byte("%PDF")) {
		t.Error("PDF does not start with %%PDF")
	}
	if len(pdfBytes) < 1000 {
		t.Errorf("PDF too small: %d bytes", len(pdfBytes))
	}

	// Render OSCAL.
	oscalBytes, err := compliance.RenderOSCAL(report)
	if err != nil {
		t.Fatalf("RenderOSCAL: %v", err)
	}
	if !json.Valid(oscalBytes) {
		t.Fatal("RenderOSCAL produced invalid JSON")
	}
	var oscalDoc map[string]interface{}
	if err := json.Unmarshal(oscalBytes, &oscalDoc); err != nil {
		t.Fatalf("Unmarshal OSCAL: %v", err)
	}
	if _, ok := oscalDoc["assessment-results"]; !ok {
		t.Error("OSCAL missing 'assessment-results' key")
	}

	// Write PDF to a test-owned temp directory so repeated runs do not share state.
	pdfPath := filepath.Join(t.TempDir(), "e2e_test_report.pdf")
	if err := os.WriteFile(pdfPath, pdfBytes, 0644); err != nil {
		t.Fatalf("Write PDF to %s: %v", pdfPath, err)
	}
	t.Logf("PDF written to %s (%d bytes)", pdfPath, len(pdfBytes))
}

func TestE2E_ChainIntegritySurvivesRoundTrip(t *testing.T) {
	pool := e2ePool(t)
	tenant := "e2e-test-chain"
	cleanTenant(t, pool, tenant)
	t.Cleanup(func() { cleanTenant(t, pool, tenant) })

	ctx := context.Background()
	store := audit.NewPGAuditStore(pool)
	now := time.Now().UTC().Truncate(time.Millisecond)

	raw := make([]audit.Record, 20)
	for i := 0; i < 20; i++ {
		raw[i] = audit.Record{
			ID:                    uuid.New().String(),
			Ts:                    now.Add(time.Duration(i-20) * time.Second),
			Tenant:                tenant,
			IdentityHMAC:          randBytes(32),
			AuthMethod:            "apikey",
			SourceIPHMAC:          randBytes(32),
			SessionID:             uuid.New().String(),
			Role:                  "dev",
			PolicyVersion:         "v1",
			CatalogVersion:        "v1",
			Model:                 "claude-3",
			ToolsRequested:        []string{"code.run"},
			ToolsStripped:         []string{},
			ToolCallsEmitted:      []audit.ToolCallEntry{},
			DetectionVerdict:      "pass",
			DetectionRulesMatched: []string{},
			Verdict:               "allow",
			VerdictSource:         "policy",
			VerdictReasonCode:     "",
			LatencyMs:             5,
		}
	}
	chained := buildChain(t, raw)

	if err := store.InsertBatch(ctx, chained); err != nil {
		t.Fatalf("InsertBatch: %v", err)
	}

	recs, total, err := store.QueryRecords(ctx, audit.RecordQuery{
		Tenant: tenant,
		Limit:  100,
	})
	if err != nil {
		t.Fatalf("QueryRecords: %v", err)
	}
	if total != 20 {
		t.Fatalf("total: got %d, want 20", total)
	}

	// Reverse to ASC.
	asc := make([]audit.Record, len(recs))
	for i, r := range recs {
		asc[len(recs)-1-i] = r
	}

	ver := audit.Verifier{}
	vr := ver.Verify(asc)
	if !vr.OK {
		t.Fatalf("Chain verification failed at record %s (expected %x, got %x)",
			vr.BrokenAtID, vr.Expected, vr.Got)
	}
}

func TestE2E_AggregateStatsAccuracy(t *testing.T) {
	pool := e2ePool(t)
	tenant := "e2e-test-stats"
	cleanTenant(t, pool, tenant)
	t.Cleanup(func() { cleanTenant(t, pool, tenant) })

	ctx := context.Background()
	store := audit.NewPGAuditStore(pool)
	now := time.Now().UTC().Truncate(time.Millisecond)

	identityA := randBytes(32)
	identityB := randBytes(32)
	identityC := randBytes(32)
	identityD := randBytes(32)

	raw := make([]audit.Record, 0, 20)
	idx := 0
	makeRec := func(verdict, detVerdict, role, reasonCode string, idHMAC []byte) audit.Record {
		r := audit.Record{
			ID:                    uuid.New().String(),
			Ts:                    now.Add(time.Duration(idx-20) * time.Second),
			Tenant:                tenant,
			IdentityHMAC:          idHMAC,
			AuthMethod:            "jwt",
			SourceIPHMAC:          randBytes(32),
			SessionID:             uuid.New().String(),
			Role:                  role,
			PolicyVersion:         "v1",
			CatalogVersion:        "v1",
			Model:                 "gpt-4",
			ToolsRequested:        []string{"tool.a"},
			ToolsStripped:         []string{},
			ToolCallsEmitted:      []audit.ToolCallEntry{},
			DetectionVerdict:      detVerdict,
			DetectionRulesMatched: []string{},
			Verdict:               verdict,
			VerdictSource:         "policy",
			VerdictReasonCode:     reasonCode,
			LatencyMs:             10,
		}
		idx++
		return r
	}

	// 10 allow
	for i := 0; i < 5; i++ {
		raw = append(raw, makeRec("allow", "pass", "support_agent", "", identityA))
	}
	for i := 0; i < 5; i++ {
		raw = append(raw, makeRec("allow", "pass", "senior_dev", "", identityB))
	}
	// 5 block
	for i := 0; i < 5; i++ {
		raw = append(raw, makeRec("block", "pass", "finance_analyst", "tool_blocked", identityC))
	}
	// 3 restrict
	for i := 0; i < 3; i++ {
		raw = append(raw, makeRec("restrict", "pass", "support_agent", "rate_limit", identityD))
	}
	// 2 attack (verdict=allow)
	raw = append(raw, makeRec("allow", "attack", "senior_dev", "", randBytes(32)))
	raw = append(raw, makeRec("allow", "attack", "senior_dev", "", randBytes(32)))

	chained := buildChain(t, raw)
	if err := store.InsertBatch(ctx, chained); err != nil {
		t.Fatalf("InsertBatch: %v", err)
	}

	from := now.Add(-1 * time.Hour)
	to := now.Add(1 * time.Hour)
	stats, err := store.AggregateStats(ctx, tenant, from, to)
	if err != nil {
		t.Fatalf("AggregateStats: %v", err)
	}

	if stats.TotalRequests != 20 {
		t.Errorf("TotalRequests: got %d, want 20", stats.TotalRequests)
	}
	// Allow = 10 + 2 (attack ones have verdict=allow) = 12
	if stats.AllowCount != 12 {
		t.Errorf("AllowCount: got %d, want 12", stats.AllowCount)
	}
	if stats.BlockCount != 5 {
		t.Errorf("BlockCount: got %d, want 5", stats.BlockCount)
	}
	if stats.RestrictedCount != 3 {
		t.Errorf("RestrictedCount: got %d, want 3", stats.RestrictedCount)
	}
	if stats.AttackAttempts != 2 {
		t.Errorf("AttackAttempts: got %d, want 2", stats.AttackAttempts)
	}
	// 4 fixed + 2 random = 6
	if stats.UniqueIdentities != 6 {
		t.Errorf("UniqueIdentities: got %d, want 6", stats.UniqueIdentities)
	}

	if len(stats.TopBlockReasons) == 0 {
		t.Error("expected TopBlockReasons to have entries")
	}
	if len(stats.TopRoles) == 0 {
		t.Error("expected TopRoles to have entries")
	}

	roleMap := map[string]int{}
	for _, rc := range stats.TopRoles {
		roleMap[rc.Role] = rc.Count
	}
	if roleMap["support_agent"] != 8 {
		t.Errorf("support_agent count: got %d, want 8", roleMap["support_agent"])
	}
	if roleMap["senior_dev"] != 7 {
		t.Errorf("senior_dev count: got %d, want 7", roleMap["senior_dev"])
	}
	if roleMap["finance_analyst"] != 5 {
		t.Errorf("finance_analyst count: got %d, want 5", roleMap["finance_analyst"])
	}
}

func TestE2E_MerkleRootFromRealData(t *testing.T) {
	pool := e2ePool(t)
	tenant := "e2e-test-merkle"
	cleanTenant(t, pool, tenant)
	t.Cleanup(func() { cleanTenant(t, pool, tenant) })

	ctx := context.Background()
	store := audit.NewPGAuditStore(pool)
	now := time.Now().UTC().Truncate(time.Millisecond)

	raw := make([]audit.Record, 30)
	for i := 0; i < 30; i++ {
		raw[i] = audit.Record{
			ID:                    uuid.New().String(),
			Ts:                    now.Add(time.Duration(i-30) * time.Second),
			Tenant:                tenant,
			IdentityHMAC:          randBytes(32),
			AuthMethod:            "jwt",
			SourceIPHMAC:          randBytes(32),
			SessionID:             uuid.New().String(),
			Role:                  "analyst",
			PolicyVersion:         "v1",
			CatalogVersion:        "v1",
			Model:                 "gpt-4",
			ToolsRequested:        []string{"tool.x"},
			ToolsStripped:         []string{},
			ToolCallsEmitted:      []audit.ToolCallEntry{},
			DetectionVerdict:      "pass",
			DetectionRulesMatched: []string{},
			Verdict:               "allow",
			VerdictSource:         "policy",
			VerdictReasonCode:     "",
			LatencyMs:             5,
		}
	}
	chained := buildChain(t, raw)

	if err := store.InsertBatch(ctx, chained); err != nil {
		t.Fatalf("InsertBatch: %v", err)
	}

	recs, _, err := store.QueryRecords(ctx, audit.RecordQuery{
		Tenant: tenant,
		Limit:  100,
	})
	if err != nil {
		t.Fatalf("QueryRecords: %v", err)
	}

	// Reverse to ASC.
	asc := make([]audit.Record, len(recs))
	for i, r := range recs {
		asc[len(recs)-1-i] = r
	}

	root := audit.ComputeMerkleRoot(asc)
	if root == nil {
		t.Fatal("Merkle root is nil")
	}
	if len(root) != 32 {
		t.Fatalf("Merkle root length: got %d, want 32", len(root))
	}

	// Tamper with one record and recompute.
	tampered := make([]audit.Record, len(asc))
	copy(tampered, asc)
	tampered[15].ThisHash = randBytes(32)
	tamperedRoot := audit.ComputeMerkleRoot(tampered)
	if bytes.Equal(root, tamperedRoot) {
		t.Error("Merkle root did not change after tampering")
	}
}
