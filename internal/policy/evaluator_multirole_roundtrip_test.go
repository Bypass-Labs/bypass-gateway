package policy

import (
	"context"
	"strings"
	"testing"
)

// TestEvaluate_MultiRole_DecisionRolesRoundTrip is the regression for the
// response-phase re-auth bug: for 2+ active roles, Decision.Role is a
// non-resolvable "synthetic:a,b" display label. Callers that re-authorize
// (the response phase) must pass Decision.Roles — the real component names —
// not Decision.Role. Before the fix, feeding Decision.Role back blocked every
// multi-role user's tool calls.
func TestEvaluate_MultiRole_DecisionRolesRoundTrip(t *testing.T) {
	y := `
tenant: acme
roles:
  - role: a
    permissions:
      tools: {allow: [kb.search]}
      data_scopes: {}
      topics: {}
  - role: b
    permissions:
      tools: {allow: [kb.search]}
      data_scopes: {}
      topics: {}
`
	eng, err := loadRolesAgainstAcme(t, y)
	if err != nil {
		t.Fatal(err)
	}
	id := newIdentity("alice", "acme", nil)
	ctx := context.Background()

	d, err := eng.Evaluate(ctx, id, &Request{Identity: id, RoleNames: []string{"a", "b"}})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(d.Role, "synthetic:") {
		t.Fatalf("expected a synthetic display Role for multi-role, got %q", d.Role)
	}
	if len(d.Roles) != 2 || d.Roles[0] != "a" || d.Roles[1] != "b" {
		t.Fatalf("expected Decision.Roles [a b], got %v", d.Roles)
	}

	// Re-auth with the REAL names (Decision.Roles) resolves the roles — no
	// "role no active" block, regardless of the tool's own verdict.
	good, err := eng.AuthorizeToolCall(ctx, &ToolCallRequest{Identity: id, RoleNames: d.Roles, Tool: "kb.search"})
	if err != nil {
		t.Fatal(err)
	}
	if contains(good.ReasonCodes, ReasonRoleNoActive) {
		t.Fatalf("re-auth with Decision.Roles failed to resolve the roles: %+v", good)
	}

	// Re-auth with the synthetic DISPLAY name fails role resolution — the exact
	// bug this field exists to avoid.
	bad, err := eng.AuthorizeToolCall(ctx, &ToolCallRequest{Identity: id, RoleNames: []string{d.Role}, Tool: "kb.search"})
	if err != nil {
		t.Fatal(err)
	}
	if bad.Verdict != VerdictBlock || !contains(bad.ReasonCodes, ReasonRoleNoActive) {
		t.Fatalf("expected synthetic display name to block with role-no-active, got %+v", bad)
	}
}
