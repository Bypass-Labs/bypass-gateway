package compliance_test

import (
	"context"
	"errors"
	"fmt"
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

func (m *mockDataSource) QueryRecords(_ context.Context, q audit.RecordQuery) ([]audit.Record, int, error) {
	// Return in DESC order (newest first) to match real PGAuditStore behavior.
	desc := make([]audit.Record, len(m.records))
	for i, r := range m.records {
		desc[len(m.records)-1-i] = r
	}
	if q.Offset >= len(desc) {
		return nil, len(desc), nil
	}
	end := q.Offset + q.Limit
	if end > len(desc) {
		end = len(desc)
	}
	return desc[q.Offset:end], len(desc), nil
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
	if fw.Status != compliance.AssessmentSatisfied {
		t.Errorf("framework status = %q, want %q", fw.Status, compliance.AssessmentSatisfied)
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

func TestReporter_PaginatesFullChainAndEvidence(t *testing.T) {
	records := make([]audit.Record, audit.DefaultChainScanPageSize+1)
	for i := range records {
		records[i] = audit.Record{
			ID:            fmt.Sprintf("record-%05d", i),
			Ts:            time.Date(2026, 4, 1, 0, 0, 0, 0, time.UTC).Add(time.Duration(i) * time.Second),
			Tenant:        "acme",
			IdentityHMAC:  make([]byte, 32),
			AuthMethod:    "jwt",
			Role:          "employee",
			Verdict:       "allow",
			VerdictSource: "policy",
		}
		if i > 0 {
			records[i].PrevHash = records[i-1].ThisHash
		}
		var err error
		records[i].ThisHash, err = records[i].ComputeHash()
		if err != nil {
			t.Fatal(err)
		}
	}
	mappings := map[string]*compliance.FrameworkMapping{
		"test": {
			Framework: "test",
			Controls: []compliance.Control{{
				ID: "C1",
				SatisfiedBy: []compliance.Evidence{{
					Capability:    "policy",
					EvidenceQuery: "verdict_source = 'policy'",
				}},
			}},
		},
	}
	reporter := compliance.NewReporter(&mockDataSource{
		records: records,
		stats:   &audit.AuditStats{TotalRequests: len(records)},
	}, mappings)

	report, err := reporter.Generate(context.Background(), compliance.ReportRequest{
		Tenant:     "acme",
		Frameworks: []string{"test"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !report.ChainIntegrity.Verified {
		t.Fatalf("paginated chain not verified: %+v", report.ChainIntegrity)
	}
	if got := report.Frameworks[0].Controls[0].EvidenceItems[0].Count; got != len(records) {
		t.Fatalf("evidence count = %d, want %d", got, len(records))
	}
}

func TestReporter_NoAuditDataIsUnknown(t *testing.T) {
	ds := &mockDataSource{records: nil, stats: &audit.AuditStats{}}
	reporter := compliance.NewReporter(ds, testMappings(t))

	report, err := reporter.Generate(context.Background(), compliance.ReportRequest{
		Tenant:     "acme",
		Frameworks: []string{"soc2"},
	})
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}

	if report.ChainIntegrity.Verified {
		t.Fatal("empty audit window must not report a verified chain")
	}
	if report.ChainIntegrity.Status != compliance.ChainUnknown {
		t.Errorf("chain status = %q, want %q", report.ChainIntegrity.Status, compliance.ChainUnknown)
	}
	if got := report.Frameworks[0].Status; got != compliance.AssessmentUnknown {
		t.Errorf("framework status = %q, want %q", got, compliance.AssessmentUnknown)
	}
	for _, ctrl := range report.Frameworks[0].Controls {
		if ctrl.Status != compliance.AssessmentUnknown {
			t.Errorf("control %s status = %q, want %q", ctrl.ID, ctrl.Status, compliance.AssessmentUnknown)
		}
		for _, evidence := range ctrl.EvidenceItems {
			if evidence.Count != 0 {
				t.Errorf("control %s evidence %s count = %d, want 0", ctrl.ID, evidence.Capability, evidence.Count)
			}
		}
	}
}

func TestReporter_StatusRequiresEveryEvidenceRequirement(t *testing.T) {
	record := testRecords()[0]
	record.AuthMethod = ""
	record.ThisHash = nil
	hash, err := record.ComputeHash()
	if err != nil {
		t.Fatalf("ComputeHash: %v", err)
	}
	record.ThisHash = hash

	mappings := map[string]*compliance.FrameworkMapping{
		"test": {
			Framework: "test",
			Controls: []compliance.Control{
				{
					ID: "C1",
					SatisfiedBy: []compliance.Evidence{
						{Capability: "policy", EvidenceQuery: "verdict_source = 'policy'"},
						{Capability: "identity", EvidenceQuery: "auth_method != 'anonymous'"},
					},
				},
			},
		},
	}
	ds := &mockDataSource{records: []audit.Record{record}, stats: &audit.AuditStats{TotalRequests: 1}}
	reporter := compliance.NewReporter(ds, mappings)

	report, err := reporter.Generate(context.Background(), compliance.ReportRequest{Tenant: "acme", Frameworks: []string{"test"}})
	if err != nil {
		t.Fatalf("Generate partial: %v", err)
	}
	ctrl := report.Frameworks[0].Controls[0]
	if ctrl.Status != compliance.AssessmentPartial {
		t.Errorf("control status = %q, want %q", ctrl.Status, compliance.AssessmentPartial)
	}
	if ctrl.EvidenceItems[1].Count != 0 {
		t.Errorf("missing auth method counted as negative-predicate evidence: got %d", ctrl.EvidenceItems[1].Count)
	}

	record.AuthMethod = "jwt"
	record.ThisHash = nil
	hash, err = record.ComputeHash()
	if err != nil {
		t.Fatalf("ComputeHash authenticated record: %v", err)
	}
	record.ThisHash = hash
	ds.records = []audit.Record{record}
	report, err = reporter.Generate(context.Background(), compliance.ReportRequest{Tenant: "acme", Frameworks: []string{"test"}})
	if err != nil {
		t.Fatalf("Generate satisfied: %v", err)
	}
	if got := report.Frameworks[0].Controls[0].Status; got != compliance.AssessmentSatisfied {
		t.Errorf("control status = %q, want %q", got, compliance.AssessmentSatisfied)
	}

	mappings["test"].Controls[0].Status = compliance.AssessmentPlanned
	report, err = reporter.Generate(context.Background(), compliance.ReportRequest{Tenant: "acme", Frameworks: []string{"test"}})
	if err != nil {
		t.Fatalf("Generate planned: %v", err)
	}
	if got := report.Frameworks[0].Controls[0].Status; got != compliance.AssessmentPlanned {
		t.Errorf("planned mapping was promoted to %q", got)
	}
}

func TestReporter_UnverifiedChainCannotSatisfyControl(t *testing.T) {
	record := testRecords()[0]
	record.ThisHash = []byte("tampered")
	mappings := map[string]*compliance.FrameworkMapping{
		"test": {
			Framework: "test",
			Controls: []compliance.Control{
				{
					ID: "C1",
					SatisfiedBy: []compliance.Evidence{
						{Capability: "policy", EvidenceQuery: "verdict_source = 'policy'"},
					},
				},
			},
		},
	}
	reporter := compliance.NewReporter(
		&mockDataSource{records: []audit.Record{record}, stats: &audit.AuditStats{TotalRequests: 1}},
		mappings,
	)

	report, err := reporter.Generate(context.Background(), compliance.ReportRequest{Tenant: "acme", Frameworks: []string{"test"}})
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	if got := report.Frameworks[0].Controls[0].Status; got != compliance.AssessmentUnverified {
		t.Errorf("control status = %q, want %q", got, compliance.AssessmentUnverified)
	}
	if got := report.Frameworks[0].Status; got != compliance.AssessmentUnverified {
		t.Errorf("framework status = %q, want %q", got, compliance.AssessmentUnverified)
	}
}

func TestReporter_NormalizesFrameworkAliases(t *testing.T) {
	ds := &mockDataSource{records: testRecords(), stats: testStats()}
	reporter := compliance.NewReporter(ds, testMappings(t))

	report, err := reporter.Generate(context.Background(), compliance.ReportRequest{
		Tenant:     "acme",
		Frameworks: []string{"pci", "PCI-DSS", "pcidss"},
	})
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	if len(report.Frameworks) != 1 {
		t.Fatalf("frameworks = %d, want 1 canonical report", len(report.Frameworks))
	}
	if got := report.Frameworks[0].Framework; got != "pcidss" {
		t.Errorf("framework = %q, want %q", got, "pcidss")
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

	if len(report.Frameworks) != 10 {
		t.Errorf("frameworks = %d, want 10", len(report.Frameworks))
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
	if !errors.Is(err, compliance.ErrUnknownFramework) {
		t.Errorf("error = %v, want ErrUnknownFramework", err)
	}
}
