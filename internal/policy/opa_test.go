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
		"role": "teller", "model": "claude-sonnet-4-5",
	})
	if !ok {
		t.Fatal("teller should be allowed claude-sonnet-4-5")
	}

	ok = opa.EvalModel(ctx, map[string]any{
		"role": "teller", "model": "gpt-4-turbo",
	})
	if ok {
		t.Fatal("teller should NOT be allowed gpt-4-turbo")
	}
}

func TestOPA_ToolVerdict(t *testing.T) {
	_, opa := loadDemoRolesForOPA(t)
	ctx := context.Background()

	cases := []struct {
		role, tool, want string
	}{
		{"ceo", "kb.search", "allowed"},
		{"teller", "balance.check", "allowed"},
		{"teller", "loan.review", "denied_explicit"},
		{"teller", "wire.process", "denied_explicit"},
		{"teller", "fraud.detect", "not_allowed"}, // neither allowed nor denied
		{"software_engineer", "data.query", "allowed"},
		{"software_engineer", "hr.query", "denied_explicit"},
		{"hr_director", "payroll.view", "allowed"},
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
		"role": "teller", "topics": []any{"compensation"},
	})
	if ok {
		t.Fatal("teller should be denied compensation topic")
	}

	ok = opa.EvalTopics(ctx, map[string]any{
		"role": "hr_director", "topics": []any{"compensation"},
	})
	if !ok {
		t.Fatal("hr_director should be allowed compensation topic")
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
		"role": "teller", "scopes": []any{"kb:article:123"},
	})
	if !ok {
		t.Fatal("teller should be allowed kb:* scopes")
	}

	ok = opa.EvalScopes(ctx, map[string]any{
		"role": "teller", "scopes": []any{"loans:status:5001"},
	})
	if ok {
		t.Fatal("teller should be denied loans:* scopes")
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
// populated derivedDeny field. The cdo role denies scope "accounts:*";
// balance.check touches "accounts:balances" and is NOT in cdo's explicit
// tool-deny list, so it must appear in tools_deny only via derived deny.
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
	cdo, ok := doc["cdo"]
	if !ok {
		t.Fatal("cdo role missing from generated OPA data")
	}
	if !contains(cdo.ToolsDeny, "balance.check") {
		t.Fatalf("derived tool-deny missing: cdo tools_deny=%v, want balance.check (derived from scope-deny accounts:*)", cdo.ToolsDeny)
	}
	// Sanity: balance.check is NOT explicitly denied in the role YAML, so the
	// only way it appears is the derived path being populated at gen time.
	for _, r := range rs.RolesSlice() {
		if r.Name != "cdo" {
			continue
		}
		if contains(r.Perms.Tools.Deny, "balance.check") {
			t.Fatal("test precondition broken: balance.check is now explicitly denied for cdo")
		}
	}
}
