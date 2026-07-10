package compliance_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/aifw/aifw/internal/compliance"
)

func TestRenderOSCAL(t *testing.T) {
	report := testReport()

	data, err := compliance.RenderOSCAL(report)
	if err != nil {
		t.Fatalf("RenderOSCAL: %v", err)
	}
	if len(data) == 0 {
		t.Fatal("RenderOSCAL returned empty output")
	}

	// Verify valid JSON.
	if !json.Valid(data) {
		t.Fatal("output is not valid JSON")
	}

	// Verify top-level key.
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if _, ok := raw["assessment-results"]; !ok {
		t.Fatal("missing 'assessment-results' key")
	}

	// Verify findings count matches controls.
	var envelope struct {
		AR struct {
			Results []struct {
				Findings []json.RawMessage `json:"findings"`
			} `json:"results"`
		} `json:"assessment-results"`
	}
	if err := json.Unmarshal(data, &envelope); err != nil {
		t.Fatalf("unmarshal envelope: %v", err)
	}
	if len(envelope.AR.Results) != 1 {
		t.Fatalf("results = %d, want 1", len(envelope.AR.Results))
	}
	// testReport has 3 controls total (2 soc2 + 1 gdpr).
	if got := len(envelope.AR.Results[0].Findings); got != 3 {
		t.Errorf("findings = %d, want 3", got)
	}
}

func TestRenderOSCALPreservesUnknownEvidenceAssessment(t *testing.T) {
	report := testReport()
	report.Frameworks = report.Frameworks[:1]
	report.Frameworks[0].Controls = report.Frameworks[0].Controls[:1]
	report.Frameworks[0].Controls[0].Status = compliance.AssessmentUnknown
	report.Frameworks[0].Controls[0].EvidenceItems[0].Count = 0

	data, err := compliance.RenderOSCAL(report)
	if err != nil {
		t.Fatalf("RenderOSCAL: %v", err)
	}
	var envelope struct {
		AR struct {
			Results []struct {
				Findings []struct {
					Description string `json:"description"`
					Target      struct {
						Status struct {
							State string `json:"state"`
						} `json:"status"`
					} `json:"target"`
				} `json:"findings"`
			} `json:"results"`
		} `json:"assessment-results"`
	}
	if err := json.Unmarshal(data, &envelope); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	finding := envelope.AR.Results[0].Findings[0]
	if finding.Target.Status.State == "satisfied" {
		t.Fatal("unknown evidence assessment must not render as OSCAL satisfied")
	}
	if !strings.Contains(finding.Description, "Evidence assessment: unknown") {
		t.Errorf("description does not preserve unknown status: %q", finding.Description)
	}
}
