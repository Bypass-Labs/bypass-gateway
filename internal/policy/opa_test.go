package policy

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/aifw/aifw/internal/catalog"
)

func loadDemoCatalogForOPA(t *testing.T) *catalog.Catalog {
	t.Helper()
	cat, err := catalog.LoadFile(context.Background(), "../../configs/demo/catalog.yaml")
	if err != nil {
		t.Fatal(err)
	}
	return cat
}

func loadDemoRolesForOPA(t *testing.T) (*RoleSet, *OPAEvaluator) {
	t.Helper()
	ctx := context.Background()
	cat := loadDemoCatalogForOPA(t)
	rs, err := LoadRoleSetFile(ctx, "../../configs/demo/roles.yaml")
	if err != nil {
		t.Fatal(err)
	}
	data, err := GenerateOPADataFromRoleSet(rs, cat)
	if err != nil {
		t.Fatal(err)
	}
	opa, err := CompileOPA(ctx, data)
	if err != nil {
		t.Fatal(err)
	}
	return rs, opa
}

func TestOPA_ModelAllow(t *testing.T) {
	_, opa := loadDemoRolesForOPA(t)
	ctx := context.Background()

	ok := opa.EvalModel(ctx, map[string]any{
		"role": "default_model_tier", "model": "claude-sonnet-4-5",
	})
	if !ok {
		t.Fatal("default_model_tier should be allowed claude-sonnet-4-5")
	}

	ok = opa.EvalModel(ctx, map[string]any{
		"role": "default_model_tier", "model": "gpt-4-turbo",
	})
	if ok {
		t.Fatal("default_model_tier should NOT be allowed gpt-4-turbo")
	}
}

func TestOPA_ToolVerdict(t *testing.T) {
	_, opa := loadDemoRolesForOPA(t)
	ctx := context.Background()

	cases := []struct {
		role, tool, want string
	}{
		{"pii_redaction_enforced", "kb.search", "allowed"},
		{"default_model_tier", "data.query", "allowed"},
		{"default_model_tier", "loan.review", "denied_explicit"},
		{"default_model_tier", "wire.process", "denied_explicit"},
		{"default_model_tier", "fraud.detect", "not_allowed"}, // neither allowed nor denied
		{"frontier_model_access", "data.query", "allowed"},
		{"read_only_mode", "kb.search", "denied_explicit"},
		{"pii_redaction_enforced", "hr.query", "allowed"},
	}
	for _, c := range cases {
		got := opa.EvalToolCall(ctx, map[string]any{
			"role": c.role, "tool": c.tool,
		})
		if got != c.want {
			t.Errorf("%s/%s: got=%s want=%s", c.role, c.tool, got, c.want)
		}
	}
}

func TestOPA_TopicDeny(t *testing.T) {
	_, opa := loadDemoRolesForOPA(t)
	ctx := context.Background()

	ok := opa.EvalTopics(ctx, map[string]any{
		"role": "default_model_tier", "topics": []any{"compensation"},
	})
	if ok {
		t.Fatal("default_model_tier should be denied compensation topic")
	}

	ok = opa.EvalTopics(ctx, map[string]any{
		"role": "frontier_model_access", "topics": []any{"compensation"},
	})
	if !ok {
		t.Fatal("frontier_model_access should be allowed compensation topic")
	}
}

func TestOPA_FailClosed_UnknownRole(t *testing.T) {
	_, opa := loadDemoRolesForOPA(t)
	ctx := context.Background()

	ok := opa.EvalModel(ctx, map[string]any{
		"role": "nonexistent_role", "model": "claude-sonnet-4-5",
	})
	if ok {
		t.Fatal("unknown role must fail closed (deny)")
	}

	verdict := opa.EvalToolCall(ctx, map[string]any{
		"role": "nonexistent_role", "tool": "kb.search",
	})
	if verdict != "not_allowed" {
		t.Fatalf("unknown role tool verdict=%s, want not_allowed", verdict)
	}
}

func TestOPA_FailClosed_EmptyInput(t *testing.T) {
	_, opa := loadDemoRolesForOPA(t)
	ctx := context.Background()

	ok := opa.EvalModel(ctx, map[string]any{})
	if ok {
		t.Fatal("empty input must fail closed")
	}

	verdict := opa.EvalToolCall(ctx, map[string]any{})
	if verdict != "not_allowed" {
		t.Fatalf("empty input tool verdict=%s, want not_allowed", verdict)
	}
}

func TestOPA_ScopeAllow(t *testing.T) {
	_, opa := loadDemoRolesForOPA(t)
	ctx := context.Background()

	ok := opa.EvalScopes(ctx, map[string]any{
		"role": "default_model_tier", "scopes": []any{"kb:article:123"},
	})
	if !ok {
		t.Fatal("default_model_tier should be allowed kb:* scopes")
	}

	ok = opa.EvalScopes(ctx, map[string]any{
		"role": "default_model_tier", "scopes": []any{"loans:status:5001"},
	})
	if ok {
		t.Fatal("default_model_tier should be denied loans:* scopes (not in allowlist)")
	}
}

func TestOPA_GenerateDataRoundTrip(t *testing.T) {
	rs, _ := loadDemoRolesForOPA(t)
	cat := loadDemoCatalogForOPA(t)
	data, err := GenerateOPADataFromRoleSet(rs, cat)
	if err != nil {
		t.Fatal(err)
	}
	if len(data) < 100 {
		t.Fatalf("generated data suspiciously small: %d bytes", len(data))
	}
	// Re-compile with the generated data to prove it's valid.
	_, err = CompileOPA(context.Background(), data)
	if err != nil {
		t.Fatalf("generated data failed to compile: %v", err)
	}
}

// TestOPA_GenerateData_IncludesDerivedToolDeny is the defect-2 regression:
// GenerateOPAData must include tools whose touches_scopes are implied-denied
// by a role's scope-deny, even though the raw roles passed in never carry a
// populated derivedDeny field. The pii_redaction_enforced role denies scope
// "customers:pii"; account.lookup_full touches "customers:pii" and is NOT in
// that role's explicit tool-deny list, so it must appear in tools_deny only via
// derived deny.
func TestOPA_GenerateData_IncludesDerivedToolDeny(t *testing.T) {
	ctx := context.Background()
	cat := loadDemoCatalogForOPA(t)
	rs, err := LoadRoleSetFile(ctx, "../../configs/demo/roles.yaml")
	if err != nil {
		t.Fatal(err)
	}
	data, err := GenerateOPADataFromRoleSet(rs, cat)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]struct {
		ToolsDeny []string `json:"tools_deny"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	role, ok := doc["pii_redaction_enforced"]
	if !ok {
		t.Fatal("pii_redaction_enforced role missing from generated OPA data")
	}
	if !contains(role.ToolsDeny, "account.lookup_full") {
		t.Fatalf("derived tool-deny missing: pii_redaction_enforced tools_deny=%v, want account.lookup_full (derived from scope-deny customers:pii)", role.ToolsDeny)
	}
	// Sanity: account.lookup_full is NOT explicitly denied in the role YAML, so
	// the only way it appears is the derived path being populated at gen time.
	for _, r := range rs.RolesSlice() {
		if r.Name != "pii_redaction_enforced" {
			continue
		}
		if contains(r.Perms.Tools.Deny, "account.lookup_full") {
			t.Fatal("test precondition broken: account.lookup_full is now explicitly denied for pii_redaction_enforced")
		}
	}
}
