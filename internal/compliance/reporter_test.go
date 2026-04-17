package compliance_test

import (
	"context"
	"testing"
	"time"

	"github.com/aifw/aifw/internal/audit"
	"github.com/aifw/aifw/internal/compliance"
)

// mockDataSource implements compliance.ReportDataSource for testing.
type mockDataSource struct {
	records []audit.Record
	stats   *audit.AuditStats
}

func (m *mockDataSource) QueryRecords(_ context.Context, _ audit.RecordQuery) ([]audit.Record, int, error) {
	// Return in DESC order (newest first) to match real PGAuditStore behavior.
	desc := make([]audit.Record, len(m.records))
	for i, r := range m.records {
		desc[len(m.records)-1-i] = r
	}
	return desc, len(desc), nil
}

func (m *mockDataSource) AggregateStats(_ context.Context, _ string, _, _ time.Time) (*audit.AuditStats, error) {
	return m.stats, nil
}

func testRecords() []audit.Record {
	now := time.Date(2026, 4, 15, 12, 0, 0, 0, time.UTC)
	r1 := audit.Record{
		ID:                    "rec-001",
		Ts:                    now,
		Tenant:                "acme",
		IdentityHMAC:          []byte{0x01, 0x02},
		AuthMethod:            "jwt",
		SourceIPHMAC:          []byte{0x03},
		SessionID:             "sess-1",
		Role:                  "developer",
		PolicyVersion:         "v1.2.0",
		CatalogVersion:        "cat-3",
		Model:                 "gpt-4",
		ToolsRequested:        []string{"read_file"},
		ToolsStripped:         []string{"exec_cmd"},
		DetectionVerdict:      "pass",
		DetectionRulesMatched: []string{"rule-1"},
		Verdict:               "allow",
		VerdictSource:         "policy",
		VerdictReasonCode:     "",
		LatencyMs:             42,
	}
	// Compute hash for r1 (first in chain).
	h1, _ := r1.ComputeHash()
	r1.ThisHash = h1

	r2 := audit.Record{
		ID:                    "rec-002",
		Ts:                    now.Add(time.Second),
		Tenant:                "acme",
		IdentityHMAC:          []byte{0x04, 0x05},
		AuthMethod:            "api_key",
		SourceIPHMAC:          []byte{0x06},
		SessionID:             "sess-2",
		Role:                  "admin",
		PolicyVersion:         "v1.2.0",
		CatalogVersion:        "cat-3",
		Model:                 "claude-3",
		ToolsRequested:        []string{},
		ToolsStripped:         []string{},
		DetectionVerdict:      "block",
		DetectionRulesMatched: []string{},
		Verdict:               "block",
		VerdictSource:         "detection",
		VerdictReasonCode:     "prompt_injection",
		LatencyMs:             15,
		PrevHash:              h1,
	}
	h2, _ := r2.ComputeHash()
	r2.ThisHash = h2

	return []audit.Record{r1, r2}
}

func testStats() *audit.AuditStats {
	return &audit.AuditStats{
		TotalRequests:    2,
		AllowCount:       1,
		BlockCount:       1,
		RestrictedCount:  0,
		UniqueIdentities: 2,
		AttackAttempts:   1,
		TopBlockReasons:  []audit.ReasonCount{{Code: "prompt_injection", Count: 1}},
		TopRoles:         []audit.RoleCount{{Role: "developer", Count: 1}, {Role: "admin", Count: 1}},
	}
}

func testMappings(t *testing.T) map[string]*compliance.FrameworkMapping {
	t.Helper()
	m, err := compliance.LoadEmbeddedMappings()
	if err != nil {
		t.Fatalf("LoadEmbeddedMappings: %v", err)
	}
	return m
}

func TestReporter_GenerateSOC2(t *testing.T) {
	ds := &mockDataSource{records: testRecords(), stats: testStats()}
	mappings := testMappings(t)
	reporter := compliance.NewReporter(ds, mappings)

	report, err := reporter.Generate(context.Background(), compliance.ReportRequest{
		Tenant:     "acme",
		Frameworks: []string{"soc2"},
		From:       time.Date(2026, 4, 1, 0, 0, 0, 0, time.UTC),
		To:         time.Date(2026, 5, 1, 0, 0, 0, 0, time.UTC),
	})
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}

	if report.Tenant != "acme" {
		t.Errorf("tenant = %q, want %q", report.Tenant, "acme")
	}
	if len(report.Frameworks) != 1 {
		t.Fatalf("frameworks = %d, want 1", len(report.Frameworks))
	}
	fw := report.Frameworks[0]
	if fw.Framework != "soc2" {
		t.Errorf("framework = %q, want %q", fw.Framework, "soc2")
	}
	if len(fw.Controls) == 0 {
		t.Fatal("soc2 has 0 controls")
	}
	// Verify evidence counting works: CC6.1 has "verdict_source = 'policy'" —
	// record rec-001 has VerdictSource="policy", so count >= 1.
	for _, ctrl := range fw.Controls {
		if ctrl.ID == "CC6.1" {
			if len(ctrl.EvidenceItems) == 0 {
				t.Fatal("CC6.1 has no evidence items")
			}
			if ctrl.EvidenceItems[0].Count < 1 {
				t.Errorf("CC6.1 evidence[0].Count = %d, want >= 1", ctrl.EvidenceItems[0].Count)
			}
			break
		}
	}
	if !report.ChainIntegrity.Verified {
		t.Errorf("chain integrity not verified: %s", report.ChainIntegrity.Message)
	}
	if report.Stats.TotalRequests != 2 {
		t.Errorf("total requests = %d, want 2", report.Stats.TotalRequests)
	}
}

func TestReporter_AllFrameworks(t *testing.T) {
	ds := &mockDataSource{records: testRecords(), stats: testStats()}
	mappings := testMappings(t)
	reporter := compliance.NewReporter(ds, mappings)

	allNames := make([]string, 0, len(mappings))
	for name := range mappings {
		allNames = append(allNames, name)
	}

	report, err := reporter.Generate(context.Background(), compliance.ReportRequest{
		Tenant:     "acme",
		Frameworks: allNames,
		From:       time.Date(2026, 4, 1, 0, 0, 0, 0, time.UTC),
		To:         time.Date(2026, 5, 1, 0, 0, 0, 0, time.UTC),
	})
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}

	if len(report.Frameworks) != 7 {
		t.Errorf("frameworks = %d, want 7", len(report.Frameworks))
	}
}

func TestReporter_UnknownFramework(t *testing.T) {
	ds := &mockDataSource{records: nil, stats: testStats()}
	mappings := testMappings(t)
	reporter := compliance.NewReporter(ds, mappings)

	_, err := reporter.Generate(context.Background(), compliance.ReportRequest{
		Tenant:     "acme",
		Frameworks: []string{"nonexistent"},
		From:       time.Date(2026, 4, 1, 0, 0, 0, 0, time.UTC),
		To:         time.Date(2026, 5, 1, 0, 0, 0, 0, time.UTC),
	})
	if err == nil {
		t.Fatal("expected error for unknown framework, got nil")
	}
}
