package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/aifw/aifw/internal/audit"
)

type seedBatchTestStore struct {
	maxBatch int
	forced   error
	calls    []int
	inserted []string
}

func (s *seedBatchTestStore) InsertBatch(_ context.Context, records []audit.Record) error {
	s.calls = append(s.calls, len(records))
	if s.forced != nil {
		return s.forced
	}
	if len(records) > s.maxBatch {
		return fmt.Errorf("batch too large: %w", context.DeadlineExceeded)
	}
	for _, record := range records {
		s.inserted = append(s.inserted, record.ID)
	}
	return nil
}

func TestInsertAuditSeedBatchSplitsDeadlineFailures(t *testing.T) {
	records := make([]audit.Record, 7)
	for i := range records {
		records[i].ID = fmt.Sprintf("record-%d", i)
	}
	store := &seedBatchTestStore{maxBatch: 2}

	if err := insertAuditSeedBatch(context.Background(), store, records); err != nil {
		t.Fatalf("insertAuditSeedBatch: %v", err)
	}
	if len(store.inserted) != len(records) {
		t.Fatalf("inserted %d records, want %d", len(store.inserted), len(records))
	}
	for i := range records {
		if store.inserted[i] != records[i].ID {
			t.Fatalf("inserted record %d = %q, want %q", i, store.inserted[i], records[i].ID)
		}
	}
	if len(store.calls) < 2 || store.calls[0] != len(records) {
		t.Fatalf("batch calls = %v, want an initial full-batch attempt followed by splits", store.calls)
	}
}

func TestInsertAuditSeedBatchDoesNotSplitOtherFailures(t *testing.T) {
	sentinel := errors.New("database rejected batch")
	store := &seedBatchTestStore{maxBatch: 10, forced: sentinel}
	err := insertAuditSeedBatch(context.Background(), store, []audit.Record{{ID: "record-0"}, {ID: "record-1"}})
	if !errors.Is(err, sentinel) {
		t.Fatalf("insertAuditSeedBatch error = %v, want %v", err, sentinel)
	}
	if len(store.calls) != 1 {
		t.Fatalf("non-deadline failure made %d calls, want 1", len(store.calls))
	}
}

func TestInsertAuditSeedBatchHonorsParentCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	store := &seedBatchTestStore{maxBatch: 0}
	err := insertAuditSeedBatch(ctx, store, []audit.Record{{ID: "record-0"}, {ID: "record-1"}})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("insertAuditSeedBatch error = %v, want context cancellation", err)
	}
	if len(store.calls) != 1 {
		t.Fatalf("cancelled parent made %d calls, want 1", len(store.calls))
	}
}

func TestSeedAuditData_Deterministic(t *testing.T) {
	// Verify that two runs with the same seed produce the same records.
	employees := testEmployees()
	entries, totalWeight := buildEmpEntries(employees)

	rng1 := rand.New(rand.NewSource(42))
	rng2 := rand.New(rand.NewSource(42))

	dayStart := time.Date(2026, 4, 1, 0, 0, 0, 0, time.UTC)

	records1 := generateDayRecords(rng1, dayStart, entries, totalWeight)
	records2 := generateDayRecords(rng2, dayStart, entries, totalWeight)

	if len(records1) != len(records2) {
		t.Fatalf("record count mismatch: %d vs %d", len(records1), len(records2))
	}
	if len(records1) != seedRecordsPerDay {
		t.Fatalf("expected %d records, got %d", seedRecordsPerDay, len(records1))
	}

	for i := range records1 {
		if records1[i].ID != records2[i].ID {
			t.Fatalf("record %d: ID mismatch: %s vs %s", i, records1[i].ID, records2[i].ID)
		}
		if records1[i].Verdict != records2[i].Verdict {
			t.Fatalf("record %d: verdict mismatch: %s vs %s", i, records1[i].Verdict, records2[i].Verdict)
		}
	}
}

func TestSeedAuditData_ChainValid(t *testing.T) {
	// Generate records for one day with chain computation, verify integrity.
	employees := testEmployees()
	entries, totalWeight := buildEmpEntries(employees)

	rng := rand.New(rand.NewSource(42))
	dayStart := time.Date(2026, 4, 1, 0, 0, 0, 0, time.UTC)

	records := generateDayRecords(rng, dayStart, entries, totalWeight)

	// Sort by timestamp as seedAuditData does.
	sort.Slice(records, func(i, j int) bool {
		return records[i].Ts.Before(records[j].Ts)
	})

	// Compute hash chain.
	var prevHash []byte
	for i := range records {
		records[i].PrevHash = prevHash
		h, err := records[i].ComputeHash()
		if err != nil {
			t.Fatalf("ComputeHash failed at %d: %v", i, err)
		}
		records[i].ThisHash = h
		prevHash = h
	}

	// Verify with the Verifier.
	v := audit.Verifier{}
	vr := v.Verify(records)
	if !vr.OK {
		t.Fatalf("chain verification failed at record %s", vr.BrokenAtID)
	}
}

func TestValidateDemoAuditChainOrdersLinksWithoutRewriting(t *testing.T) {
	records := chainedSeedRecords(t, 8)
	scrambled := []audit.Record{
		records[5], records[1], records[7], records[0],
		records[3], records[6], records[2], records[4],
	}

	ordered, err := validateDemoAuditChain(scrambled)
	if err != nil {
		t.Fatalf("validateDemoAuditChain: %v", err)
	}
	for i := range records {
		if ordered[i].ID != records[i].ID {
			t.Fatalf("record %d: got %s, want %s", i, ordered[i].ID, records[i].ID)
		}
	}
}

func TestValidateDemoAuditChainRejectsContentTampering(t *testing.T) {
	records := chainedSeedRecords(t, 8)
	records[3].Role = "tampered-role"

	if _, err := validateDemoAuditChain(records); err == nil {
		t.Fatal("validateDemoAuditChain accepted a record whose hashed content changed")
	}
}

func TestValidateDemoAuditChainRejectsMissingGenesis(t *testing.T) {
	records := chainedSeedRecords(t, 8)[1:]

	if _, err := validateDemoAuditChain(records); err == nil {
		t.Fatal("validateDemoAuditChain accepted a chain with a missing genesis record")
	}
}

type demoAuditRowsStub struct {
	scan    func(...any) error
	yielded bool
	closed  bool
}

func (r *demoAuditRowsStub) Next() bool {
	if r.yielded {
		return false
	}
	r.yielded = true
	return true
}

func (r *demoAuditRowsStub) Scan(dest ...any) error { return r.scan(dest...) }
func (r *demoAuditRowsStub) Err() error             { return nil }
func (r *demoAuditRowsStub) Close()                 { r.closed = true }

func TestLoadDemoAuditRecordsPreservesPersistedRuleOutcomesForVerification(t *testing.T) {
	record := audit.Record{
		ID:                    "63692c19-9784-4770-9cab-d69225d90a9c",
		Ts:                    time.Date(2026, 7, 14, 16, 40, 0, 0, time.UTC),
		Tenant:                "meridian",
		IdentityHMAC:          []byte("0123456789abcdef0123456789abcdef"),
		AuthMethod:            "device_token",
		SourceIPHMAC:          []byte("fedcba9876543210fedcba9876543210"),
		SessionID:             "production-regression",
		Role:                  "it_support",
		PolicyVersion:         "policy-36",
		CatalogVersion:        "catalog-36",
		Model:                 "claude-sonnet-4-5",
		ToolsRequested:        []string{"kb.search"},
		ToolsStripped:         []string{},
		ToolCallsEmitted:      []audit.ToolCallEntry{},
		DetectionVerdict:      "allow",
		DetectionRulesMatched: []string{"managed-rule"},
		RuleOutcomes: []audit.RuleOutcome{{
			RuleID: "managed-rule", RuleVersion: "3", ConfiguredAction: "monitor",
			EffectiveAction: "monitor", Outcome: "monitor", OverrideApplied: false,
		}},
		Verdict:           "allow",
		VerdictSource:     "policy",
		VerdictReasonCode: "monitored_rule_match",
		LatencyMs:         18,
		HashVersion:       audit.LegacyHashVersion,
	}
	if err := audit.ValidateRecord(&record); err != nil {
		t.Fatalf("invalid production regression fixture: %v", err)
	}
	hash, err := record.ComputeHash()
	if err != nil {
		t.Fatal(err)
	}
	record.ThisHash = hash
	toolCallsJSON, err := json.Marshal(record.ToolCallsEmitted)
	if err != nil {
		t.Fatal(err)
	}
	ruleOutcomesJSON, err := json.Marshal(record.RuleOutcomes)
	if err != nil {
		t.Fatal(err)
	}

	rows := &demoAuditRowsStub{scan: func(dest ...any) error {
		if len(dest) != 24 {
			return fmt.Errorf("scan destinations = %d, want 24 including rule_outcomes and hash_version", len(dest))
		}
		*dest[0].(*string), *dest[1].(*time.Time), *dest[2].(*string) = record.ID, record.Ts, record.Tenant
		*dest[3].(*[]byte), *dest[4].(*string), *dest[5].(*[]byte) = record.IdentityHMAC, record.AuthMethod, record.SourceIPHMAC
		*dest[6].(*string), *dest[7].(*string), *dest[8].(*string) = record.SessionID, record.Role, record.PolicyVersion
		*dest[9].(*string), *dest[10].(*string) = record.CatalogVersion, record.Model
		*dest[11].(*[]string), *dest[12].(*[]string), *dest[13].(*[]byte) = record.ToolsRequested, record.ToolsStripped, toolCallsJSON
		*dest[14].(*string), *dest[15].(*[]string), *dest[16].(*[]byte) = record.DetectionVerdict, record.DetectionRulesMatched, ruleOutcomesJSON
		*dest[17].(*string), *dest[18].(*string), *dest[19].(*string) = record.Verdict, record.VerdictSource, record.VerdictReasonCode
		*dest[20].(*int), *dest[21].(*[]byte), *dest[22].(*[]byte) = record.LatencyMs, record.PrevHash, record.ThisHash
		*dest[23].(*int) = record.HashVersion
		return nil
	}}
	query := func(_ context.Context, statement string, args ...any) (demoAuditRecordRows, error) {
		if !strings.Contains(statement, "detection_rules_matched, rule_outcomes") || !strings.Contains(statement, "this_hash, hash_version") {
			return nil, fmt.Errorf("audit query omitted persisted rule outcomes or hash version")
		}
		if len(args) != 1 || args[0] != record.Tenant {
			return nil, fmt.Errorf("audit query args = %v", args)
		}
		return rows, nil
	}

	loaded, err := loadDemoAuditRecords(context.Background(), record.Tenant, query)
	if err != nil {
		t.Fatalf("loadDemoAuditRecords: %v", err)
	}
	if !rows.closed {
		t.Fatal("loadDemoAuditRecords did not close persisted rows")
	}
	if len(loaded) != 1 || loaded[0].HashVersion != audit.LegacyHashVersion || !reflect.DeepEqual(loaded[0].RuleOutcomes, record.RuleOutcomes) {
		t.Fatalf("loaded persisted version/outcomes = %+v, want v%d/%+v", loaded, audit.LegacyHashVersion, record.RuleOutcomes)
	}
	if _, err := validateDemoAuditChain(loaded); err != nil {
		t.Fatalf("valid persisted schema-36 record failed verification: %v", err)
	}
}

func chainedSeedRecords(t *testing.T, count int) []audit.Record {
	t.Helper()
	employees := testEmployees()
	entries, totalWeight := buildEmpEntries(employees)
	records := generateDayRecords(
		rand.New(rand.NewSource(42)),
		time.Date(2026, 4, 1, 0, 0, 0, 0, time.UTC),
		entries,
		totalWeight,
	)
	sort.Slice(records, func(i, j int) bool {
		if records[i].Ts.Equal(records[j].Ts) {
			return records[i].ID < records[j].ID
		}
		return records[i].Ts.Before(records[j].Ts)
	})
	records = records[:count]
	var previous []byte
	for i := range records {
		records[i].PrevHash = previous
		hash, err := records[i].ComputeHash()
		if err != nil {
			t.Fatalf("ComputeHash record %d: %v", i, err)
		}
		records[i].ThisHash = hash
		previous = hash
	}
	return records
}

func TestSeedAuditData_VerdictDistribution(t *testing.T) {
	// Verify the approximate verdict distribution over a full day.
	employees := testEmployees()
	entries, totalWeight := buildEmpEntries(employees)

	rng := rand.New(rand.NewSource(42))
	dayStart := time.Date(2026, 4, 1, 0, 0, 0, 0, time.UTC)

	records := generateDayRecords(rng, dayStart, entries, totalWeight)

	counts := map[string]int{}
	for _, r := range records {
		counts[r.Verdict]++
	}

	total := float64(len(records))
	allowPct := float64(counts["allow"]) / total
	blockPct := float64(counts["block"]) / total

	// Allow should be roughly 85% (tolerance +-10%)
	if allowPct < 0.70 || allowPct > 0.95 {
		t.Fatalf("allow percentage out of range: %.1f%% (counts: %v)", allowPct*100, counts)
	}
	// Block should be roughly 12% (tolerance +-10%)
	if blockPct < 0.02 || blockPct > 0.25 {
		t.Fatalf("block percentage out of range: %.1f%% (counts: %v)", blockPct*100, counts)
	}
}

// buildEmpEntries constructs the weighted employee list from employees.
func buildEmpEntries(employees []demoEmployee) ([]empEntry, int) {
	roleWeights := map[string]int{
		"teller": 8, "senior_teller": 7, "personal_banker": 6,
		"branch_manager": 5, "branch_ops": 4,
		"loan_officer": 6, "credit_analyst": 5, "loan_processor": 4,
		"wire_specialist": 5, "bsa_aml_analyst": 5, "fraud_analyst": 4,
		"soc_analyst": 4, "dba": 3, "software_engineer": 3,
		"financial_analyst": 3, "treasury_analyst": 3,
		"hr_partner": 2, "recruiter": 2,
		"general_counsel": 1, "ceo": 1,
	}
	var entries []empEntry
	totalWeight := 0
	for _, emp := range employees {
		w := roleWeights[emp.Role]
		if w == 0 {
			w = 2
		}
		entries = append(entries, empEntry{emp: emp, weight: w})
		totalWeight += w
	}
	return entries, totalWeight
}

// testEmployees returns a small set of representative employees for unit tests.
func testEmployees() []demoEmployee {
	return []demoEmployee{
		{Slug: "robert-harrison", Role: "ceo", Email: "robert.harrison@meridian.bank", Department: "Executive"},
		{Slug: "kevin-pham", Role: "teller", Email: "kevin.pham@meridian.bank", Department: "Retail Banking"},
		{Slug: "janet-obi", Role: "bsa_aml_analyst", Email: "janet.obi@meridian.bank", Department: "Risk & Compliance"},
		{Slug: "jessica-lang", Role: "financial_analyst", Email: "jessica.lang@meridian.bank", Department: "Treasury & Finance"},
		{Slug: "craig-dunlap", Role: "wire_specialist", Email: "craig.dunlap@meridian.bank", Department: "Operations"},
		{Slug: "richard-abrams", Role: "loan_officer", Email: "richard.abrams@meridian.bank", Department: "Commercial Lending"},
		{Slug: "deborah-klein", Role: "hr_director", Email: "deborah.klein@meridian.bank", Department: "Human Resources"},
		{Slug: "alexis-brown", Role: "soc_analyst", Email: "alexis.brown@meridian.bank", Department: "IT & InfoSec"},
	}
}

func init() {
	// Ensure the context import is used — tests use context.Background() indirectly.
	_ = context.Background()
}
