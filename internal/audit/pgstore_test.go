package audit

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/aifw/aifw/internal/store/migrate"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	_ "github.com/jackc/pgx/v5/stdlib"
)

// testPool opens a pool for integration tests, skipping if AIFW_TEST_DATABASE_URL is unset.
// It also truncates audit_records so tests start clean.
func testPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	dsn := os.Getenv("AIFW_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("AIFW_TEST_DATABASE_URL not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatalf("connect pool: %v", err)
	}
	t.Cleanup(func() { pool.Close() })

	// Test cleanup is an explicit owner-only maintenance transaction. Production
	// application SQL cannot disable the append-only audit triggers.
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	for _, statement := range []string{
		`ALTER TABLE audit_records DISABLE TRIGGER audit_records_reject_row_mutation`,
		`ALTER TABLE audit_records DISABLE TRIGGER audit_records_reject_truncate`,
		`DELETE FROM audit_records`,
		`ALTER TABLE audit_records ENABLE TRIGGER audit_records_reject_truncate`,
		`ALTER TABLE audit_records ENABLE TRIGGER audit_records_reject_row_mutation`,
	} {
		if _, err := tx.Exec(ctx, statement); err != nil {
			t.Fatalf("audit test cleanup %q: %v", statement, err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	return pool
}

// makeTestRecord constructs a minimal valid Record with a random identity_hmac.
func makeTestRecord(tenant, verdict string, ts time.Time) Record {
	idHMAC := make([]byte, 32)
	_, _ = rand.Read(idHMAC)
	return Record{
		ID:                uuid.New().String(),
		Ts:                ts,
		Tenant:            tenant,
		IdentityHMAC:      idHMAC,
		AuthMethod:        "jwt",
		Role:              "analyst",
		PolicyVersion:     "v1",
		CatalogVersion:    "v1",
		DetectionVerdict:  "pass",
		Verdict:           verdict,
		VerdictSource:     "policy",
		VerdictReasonCode: "",
	}
}

// chainRecords links PrevHash/ThisHash across a slice (first gets zero prev).
func chainRecords(t *testing.T, records []Record) []Record {
	t.Helper()
	out := make([]Record, len(records))
	for i, r := range records {
		if i > 0 {
			r.PrevHash = out[i-1].ThisHash
		}
		h, err := r.ComputeHash()
		if err != nil {
			t.Fatalf("ComputeHash: %v", err)
		}
		r.ThisHash = h
		out[i] = r
	}
	return out
}

func TestPGAuditStore_InsertAndQuery(t *testing.T) {
	pool := testPool(t)
	s := NewPGAuditStore(pool)
	ctx := context.Background()

	now := time.Now().UTC().Truncate(time.Millisecond)
	tenant := "test-tenant"

	raw := []Record{
		makeTestRecord(tenant, "allow", now.Add(-4*time.Second)),
		makeTestRecord(tenant, "allow", now.Add(-3*time.Second)),
		makeTestRecord(tenant, "block", now.Add(-2*time.Second)),
		makeTestRecord(tenant, "allow", now.Add(-1*time.Second)),
		makeTestRecord(tenant, "block", now),
	}
	raw[2].VerdictReasonCode = "prompt_injection"
	chained := chainRecords(t, raw)

	if err := s.InsertBatch(ctx, chained); err != nil {
		t.Fatalf("InsertBatch: %v", err)
	}

	// Query all records back.
	recs, total, err := s.QueryRecords(ctx, RecordQuery{
		Tenant: tenant,
		Limit:  100,
	})
	if err != nil {
		t.Fatalf("QueryRecords: %v", err)
	}
	if total != 5 {
		t.Errorf("total: got %d, want 5", total)
	}
	if len(recs) != 5 {
		t.Fatalf("records returned: got %d, want 5", len(recs))
	}
	var storedOutcomeType string
	if err := pool.QueryRow(ctx, `SELECT jsonb_typeof(rule_outcomes) FROM audit_records WHERE id=$1`, chained[0].ID).Scan(&storedOutcomeType); err != nil {
		t.Fatal(err)
	}
	if storedOutcomeType != "array" || len(byRuleOutcomes(recs, chained[0].ID)) != 0 {
		t.Fatalf("empty rule outcomes stored as %q / %#v, want JSON array / empty", storedOutcomeType, byRuleOutcomes(recs, chained[0].ID))
	}

	// Results come back ORDER BY ts DESC; rebuild ascending for chain check.
	byID := make(map[string]Record, len(recs))
	for _, r := range recs {
		byID[r.ID] = r
		if r.HashVersion != CurrentHashVersion {
			t.Fatalf("stored record %s hash version = %d, want %d", r.ID, r.HashVersion, CurrentHashVersion)
		}
	}
	for i := 1; i < len(chained); i++ {
		cur := byID[chained[i].ID]
		prev := byID[chained[i-1].ID]
		if !bytes.Equal(cur.PrevHash, prev.ThisHash) {
			t.Errorf("chain broken between %s and %s", chained[i-1].ID, chained[i].ID)
		}
	}

	// Filter by verdict=block — expect 2.
	blocked, cnt, err := s.QueryRecords(ctx, RecordQuery{
		Tenant:  tenant,
		Verdict: "block",
		Limit:   100,
	})
	if err != nil {
		t.Fatalf("QueryRecords filter: %v", err)
	}
	if cnt != 2 {
		t.Errorf("block count: got %d, want 2", cnt)
	}
	if len(blocked) != 2 {
		t.Errorf("block records: got %d, want 2", len(blocked))
	}

	matched, cnt, err := s.QueryRecords(ctx, RecordQuery{
		Tenant: tenant,
		Search: "PROMPT_injection",
		Limit:  100,
	})
	if err != nil {
		t.Fatalf("QueryRecords search: %v", err)
	}
	if cnt != 1 || len(matched) != 1 || matched[0].ID != chained[2].ID {
		t.Fatalf("search results = %d/%d, want record %s", len(matched), cnt, chained[2].ID)
	}
}

func byRuleOutcomes(records []Record, id string) []RuleOutcome {
	for _, record := range records {
		if record.ID == id {
			return record.RuleOutcomes
		}
	}
	return nil
}

func TestPGAuditStore_RuleOutcomesAreQueryableAndHashProtected(t *testing.T) {
	pool := testPool(t)
	store := NewPGAuditStore(pool)
	ctx := context.Background()
	record := makeTestRecord("rule-evidence-tenant", "block", time.Now().UTC())
	record.PolicyVersion = "pv_2_0123456789abcdef"
	record.RuleOutcomes = []RuleOutcome{{
		RuleID: "R-EN-PE-001", RuleVersion: "2", ConfiguredAction: "monitor",
		EffectiveAction: "block", Outcome: "block", OverrideApplied: true,
	}}
	if err := store.InsertBatch(ctx, []Record{record}); err != nil {
		t.Fatal(err)
	}
	records, total, err := store.QueryRecords(ctx, RecordQuery{
		Tenant: record.Tenant, Search: "r-en-pe-001", Limit: 10,
	})
	if err != nil {
		t.Fatal(err)
	}
	if total != 1 || len(records) != 1 || len(records[0].RuleOutcomes) != 1 || records[0].RuleOutcomes[0] != record.RuleOutcomes[0] {
		t.Fatalf("queried rule outcomes = total %d records %+v", total, records)
	}
	if result := (&Verifier{}).Verify(records); !result.OK {
		t.Fatalf("untampered rule outcome chain failed at %s", result.BrokenAtID)
	}

	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	if _, err := tx.Exec(ctx, `ALTER TABLE audit_records DISABLE TRIGGER audit_records_reject_row_mutation`); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `UPDATE audit_records
		SET rule_outcomes = jsonb_set(rule_outcomes, '{0,override_applied}', 'false'::jsonb)
		WHERE id=$1`, record.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `ALTER TABLE audit_records ENABLE TRIGGER audit_records_reject_row_mutation`); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	tampered, _, err := store.QueryRecords(ctx, RecordQuery{Tenant: record.Tenant, Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if result := (&Verifier{}).Verify(tampered); result.OK || result.BrokenAtID != record.ID {
		t.Fatalf("tampered rule outcome was not detected: %+v", result)
	}
}

func TestPGAuditStore_DiagnoseRecordIsSanitized(t *testing.T) {
	pool := testPool(t)
	store := NewPGAuditStore(pool)
	ctx := context.Background()
	record := makeTestRecord("diagnostic-tenant", "allow", time.Now().UTC())
	if err := store.InsertBatch(ctx, []Record{record}); err != nil {
		t.Fatal(err)
	}

	diagnostic, err := store.DiagnoseRecord(ctx, record.Tenant, record.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !diagnostic.Verified || diagnostic.RecordID != record.ID || diagnostic.HashVersion != CurrentHashVersion {
		t.Fatalf("unexpected diagnostic: %+v", diagnostic)
	}
}

func TestPGAuditStore_DiagnoseRecordReadsPreHashVersionSchema(t *testing.T) {
	dsn := os.Getenv("AIFW_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("AIFW_TEST_DATABASE_URL not set")
	}
	pool := testPool(t)
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(4)
	t.Cleanup(func() { _ = db.Close() })

	ctx := context.Background()
	if err := migrate.Down(ctx, db, 42); err != nil {
		t.Fatalf("migrate to pre-hash-version schema: %v", err)
	}

	record := makeTestRecord("pre-version-diagnostic-tenant", "allow", time.Now().UTC().Truncate(time.Microsecond))
	record.HashVersion = LegacyHashVersion
	record.ToolsRequested = []string{}
	record.ToolsStripped = []string{}
	record.ToolCallsEmitted = []ToolCallEntry{}
	record.DetectionRulesMatched = []string{}
	record.RuleOutcomes = []RuleOutcome{}
	record.ThisHash = mustRecordHash(t, record)
	t.Cleanup(func() {
		cleanupCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		tx, txErr := pool.Begin(cleanupCtx)
		if txErr == nil {
			_, txErr = tx.Exec(cleanupCtx, `ALTER TABLE audit_records DISABLE TRIGGER USER`)
		}
		if txErr == nil {
			_, txErr = tx.Exec(cleanupCtx, `DELETE FROM audit_records WHERE id=$1`, record.ID)
		}
		if txErr == nil {
			_, txErr = tx.Exec(cleanupCtx, `ALTER TABLE audit_records ENABLE TRIGGER USER`)
		}
		if txErr == nil {
			txErr = tx.Commit(cleanupCtx)
		} else if tx != nil {
			_ = tx.Rollback(cleanupCtx)
		}
		if txErr != nil {
			t.Errorf("clean pre-version diagnostic fixture: %v", txErr)
		}
		if upErr := migrate.Up(cleanupCtx, db, nil); upErr != nil {
			t.Errorf("restore current audit schema: %v", upErr)
		}
	})

	if _, err := pool.Exec(ctx, `
		INSERT INTO audit_records (
			id, ts, tenant, identity_hmac, auth_method, source_ip_hmac,
			session_id, role, policy_version, catalog_version, model,
			tools_requested, tools_stripped, tool_calls_emitted,
			detection_verdict, detection_rules_matched, rule_outcomes,
			verdict, verdict_source, verdict_reason_code,
			latency_ms, prev_hash, this_hash
		) VALUES (
			$1,$2,$3,$4,$5,$6,
			$7,$8,$9,$10,$11,
			$12,$13,$14,
			$15,$16,$17,
			$18,$19,$20,
			$21,$22,$23
		)`,
		record.ID, record.Ts, record.Tenant, record.IdentityHMAC, record.AuthMethod, record.SourceIPHMAC,
		record.SessionID, record.Role, record.PolicyVersion, record.CatalogVersion, record.Model,
		record.ToolsRequested, record.ToolsStripped, []byte(`[]`),
		record.DetectionVerdict, record.DetectionRulesMatched, []byte(`[]`),
		record.Verdict, record.VerdictSource, record.VerdictReasonCode,
		record.LatencyMs, record.PrevHash, record.ThisHash,
	); err != nil {
		t.Fatal(err)
	}

	diagnostic, err := NewPGAuditStore(pool).DiagnoseRecord(ctx, record.Tenant, record.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !diagnostic.Verified || diagnostic.HashVersion != LegacyHashVersion {
		t.Fatalf("pre-version diagnostic = %+v", diagnostic)
	}
}

func TestPGAuditStore_RejectsPostInsertMutation(t *testing.T) {
	pool := testPool(t)
	store := NewPGAuditStore(pool)
	ctx := context.Background()
	record := makeTestRecord("immutable-audit-tenant", "allow", time.Now().UTC())
	if err := store.InsertBatch(ctx, []Record{record}); err != nil {
		t.Fatal(err)
	}

	for name, statement := range map[string]string{
		"update":   `UPDATE audit_records SET role='changed' WHERE id=$1`,
		"delete":   `DELETE FROM audit_records WHERE id=$1`,
		"truncate": `TRUNCATE audit_records`,
	} {
		t.Run(name, func(t *testing.T) {
			var args []any
			if name != "truncate" {
				args = append(args, record.ID)
			}
			_, err := pool.Exec(ctx, statement, args...)
			var pgErr *pgconn.PgError
			if !errors.As(err, &pgErr) || pgErr.Code != "55000" || !strings.Contains(pgErr.Message, "append-only") {
				t.Fatalf("mutation error = %v, want append-only SQLSTATE 55000", err)
			}
		})
	}

	_, total, err := store.QueryRecords(ctx, RecordQuery{Tenant: record.Tenant, Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if total != 1 {
		t.Fatalf("record count after rejected mutations = %d, want 1", total)
	}
}

func TestPGAuditStore_ReadsNullableLegacySessionAndModel(t *testing.T) {
	pool := testPool(t)
	store := NewPGAuditStore(pool)
	ctx := context.Background()
	record := makeTestRecord("nullable-legacy-tenant", "allow", time.Now().UTC().Truncate(time.Microsecond))
	record.HashVersion = LegacyHashVersion
	record.ThisHash = mustRecordHash(t, record)
	if _, err := pool.Exec(ctx, `
		INSERT INTO audit_records (
			id, ts, tenant, identity_hmac, auth_method, role, policy_version,
			catalog_version, detection_verdict, verdict, verdict_source,
			verdict_reason_code, this_hash
		) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)`,
		record.ID, record.Ts, record.Tenant, record.IdentityHMAC, record.AuthMethod,
		record.Role, record.PolicyVersion, record.CatalogVersion, record.DetectionVerdict,
		record.Verdict, record.VerdictSource, record.VerdictReasonCode, record.ThisHash,
	); err != nil {
		t.Fatal(err)
	}

	records, total, err := store.QueryRecords(ctx, RecordQuery{Tenant: record.Tenant, Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if total != 1 || len(records) != 1 || records[0].SessionID != "" || records[0].Model != "" {
		t.Fatalf("nullable legacy row = %d/%+v", total, records)
	}
	diagnostic, err := store.DiagnoseRecord(ctx, record.Tenant, record.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !diagnostic.Verified {
		t.Fatalf("nullable legacy row did not verify: %+v", diagnostic)
	}
}

func TestPGAuditStore_ContinuesLegacyV1ChainWithCurrentV2Record(t *testing.T) {
	pool := testPool(t)
	store := NewPGAuditStore(pool)
	ctx := context.Background()
	tenant := "rolling-version-tenant"
	legacy := makeTestRecord(tenant, "allow", time.Now().UTC().Add(-time.Second).Truncate(time.Microsecond))
	legacy.HashVersion = LegacyHashVersion
	legacy.ToolsRequested = []string{}
	legacy.ToolsStripped = []string{}
	legacy.ToolCallsEmitted = []ToolCallEntry{}
	legacy.DetectionRulesMatched = []string{}
	legacy.ThisHash = mustRecordHash(t, legacy)
	if _, err := pool.Exec(ctx, `
		INSERT INTO audit_records (
			id, ts, tenant, identity_hmac, auth_method, source_ip_hmac,
			session_id, role, policy_version, catalog_version, model,
			tools_requested, tools_stripped, tool_calls_emitted,
			detection_verdict, detection_rules_matched, rule_outcomes,
			verdict, verdict_source, verdict_reason_code,
			latency_ms, prev_hash, this_hash
		) VALUES (
			$1,$2,$3,$4,$5,$6,
			$7,$8,$9,$10,$11,
			$12,$13,$14,
			$15,$16,$17,
			$18,$19,$20,
			$21,$22,$23
		)`,
		legacy.ID, legacy.Ts, legacy.Tenant, legacy.IdentityHMAC, legacy.AuthMethod, legacy.SourceIPHMAC,
		legacy.SessionID, legacy.Role, legacy.PolicyVersion, legacy.CatalogVersion, legacy.Model,
		legacy.ToolsRequested, legacy.ToolsStripped, []byte(`[]`),
		legacy.DetectionVerdict, legacy.DetectionRulesMatched, []byte(`[]`),
		legacy.Verdict, legacy.VerdictSource, legacy.VerdictReasonCode,
		legacy.LatencyMs, legacy.PrevHash, legacy.ThisHash,
	); err != nil {
		t.Fatal(err)
	}

	current := makeTestRecord(tenant, "allow", time.Now().UTC())
	if err := store.InsertBatch(ctx, []Record{current}); err != nil {
		t.Fatal(err)
	}
	records, total, err := store.QueryRecords(ctx, RecordQuery{Tenant: tenant, Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if total != 2 {
		t.Fatalf("total = %d, want 2", total)
	}
	ordered, ok := OrderRecordsByChain(records)
	if !ok {
		t.Fatalf("could not order mixed chain: %+v", records)
	}
	if ordered[0].HashVersion != LegacyHashVersion || ordered[1].HashVersion != CurrentHashVersion {
		t.Fatalf("hash versions = %d -> %d", ordered[0].HashVersion, ordered[1].HashVersion)
	}
	if result := (&Verifier{}).Verify(ordered); !result.OK {
		t.Fatalf("mixed persisted chain failed at %s", result.BrokenAtID)
	}
}

func TestPGAuditStore_LastHash(t *testing.T) {
	pool := testPool(t)
	s := NewPGAuditStore(pool)
	ctx := context.Background()

	// No records yet — should return nil, nil.
	h, err := s.LastHash(ctx, "no-tenant")
	if err != nil {
		t.Fatalf("LastHash on empty: %v", err)
	}
	if h != nil {
		t.Errorf("expected nil hash on empty table, got %x", h)
	}

	tenant := "hash-tenant"
	now := time.Now().UTC().Truncate(time.Millisecond)
	raw := []Record{
		makeTestRecord(tenant, "allow", now.Add(-2*time.Second)),
		makeTestRecord(tenant, "allow", now.Add(-1*time.Second)),
		makeTestRecord(tenant, "block", now),
	}
	chained := chainRecords(t, raw)

	if err := s.InsertBatch(ctx, chained); err != nil {
		t.Fatalf("InsertBatch: %v", err)
	}

	got, err := s.LastHash(ctx, tenant)
	if err != nil {
		t.Fatalf("LastHash: %v", err)
	}
	want := chained[2].ThisHash
	if !bytes.Equal(got, want) {
		t.Errorf("LastHash mismatch: got %x, want %x", got, want)
	}
}

func TestPGAuditStore_InsertBatchIsIdempotentByRecordID(t *testing.T) {
	pool := testPool(t)
	s := NewPGAuditStore(pool)
	ctx := context.Background()
	tenant := "idempotent-tenant"
	now := time.Now().UTC().Truncate(time.Millisecond)

	first := chainRecords(t, []Record{makeTestRecord(tenant, "allow", now)})
	if err := s.InsertBatch(ctx, first); err != nil {
		t.Fatalf("first InsertBatch: %v", err)
	}
	if err := s.InsertBatch(ctx, first); err != nil {
		t.Fatalf("replayed InsertBatch: %v", err)
	}
	retry := first[0]
	retry.Ts = retry.Ts.Add(time.Hour)
	retry.SourceIPHMAC = bytes.Repeat([]byte{0x9a}, 32)
	if err := s.InsertBatch(ctx, []Record{retry}); err != nil {
		t.Fatalf("replayed InsertBatch with new transport metadata: %v", err)
	}
	if err := s.InsertBatch(ctx, []Record{makeTestRecord(tenant, "block", now.Add(time.Second))}); err != nil {
		t.Fatalf("following InsertBatch: %v", err)
	}

	records, total, err := s.QueryRecords(ctx, RecordQuery{Tenant: tenant, Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if total != 2 || len(records) != 2 {
		t.Fatalf("records after replay = %d/%d, want 2/2", len(records), total)
	}
	records[0], records[1] = records[1], records[0]
	if result := (&Verifier{}).Verify(records); !result.OK {
		t.Fatalf("chain after replay is broken at %s", result.BrokenAtID)
	}
}

func TestPGAuditStore_RejectsConflictingRecordIDReplay(t *testing.T) {
	pool := testPool(t)
	s := NewPGAuditStore(pool)
	ctx := context.Background()
	tenant := "conflicting-replay-tenant"
	record := makeTestRecord(tenant, "allow", time.Now().UTC().Truncate(time.Millisecond))
	if err := s.InsertBatch(ctx, []Record{record}); err != nil {
		t.Fatalf("first InsertBatch: %v", err)
	}

	conflict := record
	conflict.Verdict = "block"
	conflict.VerdictReasonCode = "different_event"
	if err := s.InsertBatch(ctx, []Record{conflict}); !errors.Is(err, ErrInvalidRecord) {
		t.Fatalf("conflicting replay error = %v, want ErrInvalidRecord", err)
	}
}

func TestPGAuditStore_AggregateStats(t *testing.T) {
	pool := testPool(t)
	s := NewPGAuditStore(pool)
	ctx := context.Background()

	tenant := "stats-tenant"
	now := time.Now().UTC().Truncate(time.Millisecond)

	// Shared identity (same HMAC) for 2 records to test UniqueIdentities.
	sharedID := make([]byte, 32)
	_, _ = rand.Read(sharedID)

	raw := []Record{
		{
			ID: uuid.New().String(), Ts: now.Add(-5 * time.Second), Tenant: tenant,
			IdentityHMAC: sharedID, AuthMethod: "jwt", Role: "admin",
			PolicyVersion: "v1", CatalogVersion: "v1",
			DetectionVerdict: "pass", Verdict: "allow",
			VerdictSource: "policy", VerdictReasonCode: "",
		},
		{
			ID: uuid.New().String(), Ts: now.Add(-4 * time.Second), Tenant: tenant,
			IdentityHMAC: sharedID, AuthMethod: "jwt", Role: "admin",
			PolicyVersion: "v1", CatalogVersion: "v1",
			DetectionVerdict: "attack", Verdict: "block",
			VerdictSource: "detection", VerdictReasonCode: "prompt_injection",
		},
		{
			ID: uuid.New().String(), Ts: now.Add(-3 * time.Second), Tenant: tenant,
			IdentityHMAC: func() []byte { b := make([]byte, 32); _, _ = rand.Read(b); return b }(),
			AuthMethod:   "jwt", Role: "analyst",
			PolicyVersion: "v1", CatalogVersion: "v1",
			DetectionVerdict: "pass", Verdict: "restrict",
			VerdictSource: "policy", VerdictReasonCode: "tool_not_allowed",
		},
		{
			ID: uuid.New().String(), Ts: now.Add(-2 * time.Second), Tenant: tenant,
			IdentityHMAC: func() []byte { b := make([]byte, 32); _, _ = rand.Read(b); return b }(),
			AuthMethod:   "jwt", Role: "analyst",
			PolicyVersion: "v1", CatalogVersion: "v1",
			DetectionVerdict: "pass", Verdict: "allow",
			VerdictSource: "policy", VerdictReasonCode: "",
		},
		{
			ID: uuid.New().String(), Ts: now.Add(-time.Second), Tenant: tenant,
			IdentityHMAC: func() []byte { b := make([]byte, 32); _, _ = rand.Read(b); return b }(),
			AuthMethod:   "jwt", Role: "analyst",
			PolicyVersion: "v1", CatalogVersion: "v1",
			DetectionVerdict: "block", Verdict: "would_block",
			VerdictSource: "detection", VerdictReasonCode: "prompt_injection",
		},
	}
	chained := chainRecords(t, raw)
	if err := s.InsertBatch(ctx, chained); err != nil {
		t.Fatalf("InsertBatch: %v", err)
	}

	from := now.Add(-10 * time.Second)
	to := now.Add(10 * time.Second)

	stats, err := s.AggregateStats(ctx, tenant, from, to)
	if err != nil {
		t.Fatalf("AggregateStats: %v", err)
	}

	if stats.TotalRequests != 5 {
		t.Errorf("TotalRequests: got %d, want 5", stats.TotalRequests)
	}
	if stats.AllowCount != 2 {
		t.Errorf("AllowCount: got %d, want 2", stats.AllowCount)
	}
	if stats.BlockCount != 1 {
		t.Errorf("BlockCount: got %d, want 1", stats.BlockCount)
	}
	if stats.RestrictedCount != 1 {
		t.Errorf("RestrictedCount: got %d, want 1", stats.RestrictedCount)
	}
	if stats.MonitorCount != 1 {
		t.Errorf("MonitorCount: got %d, want 1", stats.MonitorCount)
	}
	if stats.UniqueIdentities != 4 {
		t.Errorf("UniqueIdentities: got %d, want 4", stats.UniqueIdentities)
	}
	if stats.AttackAttempts != 1 {
		t.Errorf("AttackAttempts: got %d, want 1", stats.AttackAttempts)
	}
	if len(stats.TopBlockReasons) == 0 {
		t.Error("expected at least one TopBlockReason entry")
	}
	if len(stats.TopRoles) == 0 {
		t.Error("expected at least one TopRole entry")
	}
}
