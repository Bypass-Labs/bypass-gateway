package setup

import "testing"

func TestSetupTools_AllHaveSchemas(t *testing.T) {
	tools := SetupTools()
	if len(tools) != 8 {
		t.Fatalf("expected 8 tools, got %d", len(tools))
	}
	expectedNames := map[string]bool{
		"add_tool":           false,
		"add_scope":          false,
		"add_role":           false,
		"add_topic":          false,
		"set_identity":       false,
		"add_api_key":        false,
		"get_current_config": false,
		"validate_config":    false,
	}
	for _, tool := range tools {
		if tool.Name == "" {
			t.Fatal("tool has empty name")
		}
		if tool.InputSchema == nil {
			t.Fatalf("tool %q has nil input_schema", tool.Name)
		}
		if len(tool.InputSchema) == 0 {
			t.Fatalf("tool %q has empty input_schema", tool.Name)
		}
		if _, ok := expectedNames[tool.Name]; !ok {
			t.Fatalf("unexpected tool %q", tool.Name)
		}
		expectedNames[tool.Name] = true
	}
	for name, found := range expectedNames {
		if !found {
			t.Fatalf("missing expected tool %q", name)
		}
	}
}
