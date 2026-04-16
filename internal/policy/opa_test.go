package policy

import (
	"context"
	"testing"
)

func loadDemoRolesForOPA(t *testing.T) (*RoleSet, *OPAEvaluator) {
	t.Helper()
	ctx := context.Background()
	rs, err := LoadRoleSetFile(ctx, "../../configs/demo/roles.yaml")
	if err != nil {
		t.Fatal(err)
	}
	data, err := GenerateOPADataFromRoleSet(rs)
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
		"role": "junior_dev", "model": "gpt-4o-mini",
	})
	if !ok {
		t.Fatal("junior_dev should be allowed gpt-4o-mini")
	}

	ok = opa.EvalModel(ctx, map[string]any{
		"role": "junior_dev", "model": "gpt-4-turbo",
	})
	if ok {
		t.Fatal("junior_dev should NOT be allowed gpt-4-turbo")
	}
}

func TestOPA_ToolVerdict(t *testing.T) {
	_, opa := loadDemoRolesForOPA(t)
	ctx := context.Background()

	cases := []struct {
		role, tool, want string
	}{
		{"junior_dev", "kb.search", "allowed"},
		{"junior_dev", "db.query", "denied_explicit"},
		{"junior_dev", "deploy.production", "denied_explicit"},
		{"senior_dev", "db.query", "allowed"},
		{"senior_dev", "deploy.production", "denied_explicit"},
		{"devops_engineer", "deploy.production", "allowed"},
		{"support_agent", "ticket.read", "allowed"},
		{"support_agent", "db.query", "denied_explicit"},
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
		"role": "junior_dev", "topics": []any{"compensation"},
	})
	if ok {
		t.Fatal("junior_dev should be denied compensation topic")
	}

	ok = opa.EvalTopics(ctx, map[string]any{
		"role": "finance_analyst", "topics": []any{"compensation"},
	})
	if !ok {
		t.Fatal("finance_analyst should be allowed compensation topic")
	}
}

func TestOPA_FailClosed_UnknownRole(t *testing.T) {
	_, opa := loadDemoRolesForOPA(t)
	ctx := context.Background()

	ok := opa.EvalModel(ctx, map[string]any{
		"role": "nonexistent_role", "model": "gpt-4o-mini",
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
		"role": "junior_dev", "scopes": []any{"kb:article:123"},
	})
	if !ok {
		t.Fatal("junior_dev should be allowed kb:* scopes")
	}

	ok = opa.EvalScopes(ctx, map[string]any{
		"role": "junior_dev", "scopes": []any{"db:prod:write"},
	})
	if ok {
		t.Fatal("junior_dev should be denied db:prod:* scopes")
	}
}

func TestOPA_GenerateDataRoundTrip(t *testing.T) {
	rs, _ := loadDemoRolesForOPA(t)
	data, err := GenerateOPADataFromRoleSet(rs)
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
