package compliance_test

import (
	"testing"

	"github.com/aifw/aifw/internal/compliance"
)

var expectedFrameworks = []string{
	"soc2", "iso27001", "hipaa", "gdpr", "pcidss", "euaiact", "uae_ia",
	"152fz", "243fz", "aiethics",
}

func TestLoadAllMappings(t *testing.T) {
	mappings, err := compliance.LoadEmbeddedMappings()
	if err != nil {
		t.Fatalf("LoadEmbeddedMappings() error: %v", err)
	}

	if len(mappings) != len(expectedFrameworks) {
		t.Errorf("got %d frameworks, want %d", len(mappings), len(expectedFrameworks))
	}

	for _, name := range expectedFrameworks {
		m, ok := mappings[name]
		if !ok {
			t.Errorf("missing framework %q", name)
			continue
		}
		if m.Framework == "" {
			t.Errorf("framework %q has empty Framework field", name)
		}
		if len(m.Controls) == 0 {
			t.Errorf("framework %q has no controls", name)
		}
		for i, c := range m.Controls {
			if c.ID == "" {
				t.Errorf("framework %q control[%d] has empty ID", name, i)
			}
			if c.Status == "" {
				t.Errorf("framework %q control[%d] (id=%s) has empty Status", name, i, c.ID)
			}
		}
	}
}

func TestLoadMappings_NoDuplicateControlIDs(t *testing.T) {
	mappings, err := compliance.LoadEmbeddedMappings()
	if err != nil {
		t.Fatalf("LoadEmbeddedMappings() error: %v", err)
	}

	for name, m := range mappings {
		seen := make(map[string]bool, len(m.Controls))
		for _, c := range m.Controls {
			if seen[c.ID] {
				t.Errorf("framework %q has duplicate control ID %q", name, c.ID)
			}
			seen[c.ID] = true
		}
	}
}
