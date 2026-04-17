package compliance_test

import (
	"encoding/json"
	"testing"

	"github.com/aifw/aifw/internal/compliance"
)

func TestRenderJSON(t *testing.T) {
	report := testReport()

	data, err := compliance.RenderJSON(report)
	if err != nil {
		t.Fatalf("RenderJSON: %v", err)
	}
	if len(data) == 0 {
		t.Fatal("RenderJSON returned empty output")
	}

	// Verify valid JSON.
	if !json.Valid(data) {
		t.Fatal("output is not valid JSON")
	}

	// Round-trip: unmarshal back to Report.
	var rt compliance.Report
	if err := json.Unmarshal(data, &rt); err != nil {
		t.Fatalf("round-trip unmarshal: %v", err)
	}
	if rt.Tenant != report.Tenant {
		t.Errorf("tenant = %q, want %q", rt.Tenant, report.Tenant)
	}
	if len(rt.Frameworks) != len(report.Frameworks) {
		t.Errorf("frameworks = %d, want %d", len(rt.Frameworks), len(report.Frameworks))
	}
}
