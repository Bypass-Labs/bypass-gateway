package main

import (
	"context"
	"math/rand"
	"sort"
	"testing"
	"time"

	"github.com/aifw/aifw/internal/audit"
)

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
		"support_agent": 8, "junior_dev": 6, "senior_dev": 5,
		"devops_engineer": 4, "ai_engineer": 3, "finance_analyst": 3,
		"hr_specialist": 2, "sales_ae": 5, "marketing_manager": 3,
		"content_writer": 2, "growth_analyst": 3, "product_manager": 3,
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
		{Slug: "alice-ceo", Role: "ceo", Email: "alice@acme.test", Department: "exec"},
		{Slug: "bob-dev", Role: "junior_dev", Email: "bob@acme.test", Department: "engineering"},
		{Slug: "carol-support", Role: "support_agent", Email: "carol@acme.test", Department: "support"},
		{Slug: "dave-finance", Role: "finance_analyst", Email: "dave@acme.test", Department: "finance"},
		{Slug: "eve-devops", Role: "devops_engineer", Email: "eve@acme.test", Department: "engineering"},
		{Slug: "frank-sales", Role: "sales_ae", Email: "frank@acme.test", Department: "sales"},
		{Slug: "grace-hr", Role: "hr_specialist", Email: "grace@acme.test", Department: "hr"},
		{Slug: "hank-senior", Role: "senior_dev", Email: "hank@acme.test", Department: "engineering"},
	}
}

func init() {
	// Ensure the context import is used — tests use context.Background() indirectly.
	_ = context.Background()
}
