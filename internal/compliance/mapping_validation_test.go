package compliance

import "testing"

func TestValidateMappingRejectsUnsupportedEvidenceQuery(t *testing.T) {
	mapping := &FrameworkMapping{
		Framework: "test",
		Version:   "1",
		Controls: []Control{
			{
				ID:          "C1",
				Title:       "Test control",
				Description: "Test description",
				Status:      "satisfied",
				SatisfiedBy: []Evidence{
					{
						Capability:    "unknown",
						EvidenceQuery: "made_up_field IS NOT NULL",
						EvidenceLabel: "Unsupported evidence",
					},
				},
			},
		},
	}

	if err := validateMapping("test.yaml", mapping); err == nil {
		t.Fatal("expected unsupported evidence query to fail validation")
	}
}

func TestValidateMappingRejectsControlWithoutEvidence(t *testing.T) {
	mapping := &FrameworkMapping{
		Framework: "test",
		Version:   "1",
		Controls: []Control{
			{ID: "C1", Title: "Test control", Description: "Test description", Status: "satisfied"},
		},
	}

	if err := validateMapping("test.yaml", mapping); err == nil {
		t.Fatal("expected control without evidence requirements to fail validation")
	}
}
