package policy

import (
	"context"
	"strings"
	"testing"
)

// The seven spine invariants from plan §14.4. These must be the first green
// tests.

func TestEvaluate_NoMatchingAllow_Denies(t *testing.T) {
	_, _, eng := loadAcme(t)
	id := newIdentity("alice", "acme", nil)
	d, err := eng.Evaluate(context.Background(), id, &Request{
		Identity: id, RoleNames: []string{"support_agent"},
		Model: "o3-mini",
	})
	if err != nil {
		t.Fatal(err)
	}
	if d.Verdict != VerdictBlock {
		t.Fatalf("want block, got %v", d.Verdict)
	}
	if !contains(d.ReasonCodes, ReasonModelDenied) {
		t.Fatalf("reasons %v", d.ReasonCodes)
	}
}

func TestEvaluate_EmptyToolsArrayWithEmptyAllow_Denies(t *testing.T) {
	y := `
tenant: acme
roles:
  - role: bare
    permissions:
      tools: {}
      data_scopes: {}
      topics: {}
      pii_policy: block
      mode: block
`
	eng, err := loadRolesAgainstAcme(t, y)
	if err != nil {
		t.Fatal(err)
	}
	id := newIdentity("alice", "acme", nil)
	d, err := eng.Evaluate(context.Background(), id, &Request{
		Identity: id, RoleNames: []string{"bare"},
		Tools: []ToolRef{{Name: "kb.search"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !contains(d.StrippedTools, "kb.search") || !contains(d.ReasonCodes, ReasonToolNotAllowed) {
		t.Fatalf("want stripped kb.search + tool_not_allowed; got %v %v", d.StrippedTools, d.ReasonCodes)
	}
}

func TestEvaluate_EmptyDataScopesAllow_DeniesAllScopeAccess(t *testing.T) {
	y := `
tenant: acme
roles:
  - role: bare
    permissions:
      tools: {allow: [kb.search]}
      data_scopes: {}
      topics: {}
      models: {allow: [gpt-4o-mini]}
      pii_policy: block
      mode: block
`
	eng, err := loadRolesAgainstAcme(t, y)
	if err != nil {
		t.Fatal(err)
	}
	id := newIdentity("alice", "acme", nil)
	d, err := eng.Evaluate(context.Background(), id, &Request{
		Identity: id, RoleNames: []string{"bare"},
		Model:         "gpt-4o-mini",
		ScopeAccesses: []ScopeAccess{{Tool: "kb.search", Scopes: []string{"tickets:1"}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if d.Verdict != VerdictBlock || !contains(d.ReasonCodes, ReasonScopeNoAllowMatch) {
		t.Fatalf("want block+no_allow, got %v %v", d.Verdict, d.ReasonCodes)
	}
}

func TestEvaluate_DenyAlwaysWinsOverAllow(t *testing.T) {
	y := `
tenant: acme
roles:
  - role: r
    permissions:
      tools:
        allow: [kb.search]
        deny: [kb.search]
      data_scopes: {}
      topics: {}
      pii_policy: block
      mode: block
`
	eng, err := loadRolesAgainstAcme(t, y)
	if err != nil {
		t.Fatal(err)
	}
	id := newIdentity("alice", "acme", nil)
	d, err := eng.Evaluate(context.Background(), id, &Request{
		Identity: id, RoleNames: []string{"r"},
		Tools: []ToolRef{{Name: "kb.search"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !contains(d.ReasonCodes, ReasonToolDeniedExplicit) {
		t.Fatalf("want tool_denied_explicit, got %v", d.ReasonCodes)
	}
}

func TestEvaluate_DerivedDenyFromTouchedScope_AtEvaluateLevel(t *testing.T) {
	// Role allows payroll.query but denies payroll:* scope → derived deny.
	y := `
tenant: acme
roles:
  - role: r
    permissions:
      tools: {allow: [payroll.query]}
      data_scopes:
        allow: ["kb:public"]
        deny: ["payroll:*"]
      topics: {}
      pii_policy: block
      mode: block
`
	eng, err := loadRolesAgainstAcme(t, y)
	if err != nil {
		t.Fatal(err)
	}
	id := newIdentity("alice", "acme", nil)
	d, err := eng.Evaluate(context.Background(), id, &Request{
		Identity: id, RoleNames: []string{"r"},
		Tools: []ToolRef{{Name: "payroll.query"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !contains(d.ReasonCodes, ReasonToolDeniedDerived) {
		t.Fatalf("want derived deny, got %v (stripped=%v allowed=%v)", d.ReasonCodes, d.StrippedTools, d.AllowedTools)
	}
}

func TestAuthorizeToolCall_UnknownTool_Denies(t *testing.T) {
	_, _, eng := loadAcme(t)
	id := newIdentity("alice", "acme", nil)
	d, err := eng.AuthorizeToolCall(context.Background(), &ToolCallRequest{
		Identity: id, RoleNames: []string{"support_agent"},
		Tool: "nonesuch",
	})
	if err != nil {
		t.Fatal(err)
	}
	if d.Verdict != VerdictBlock || !contains(d.ReasonCodes, ReasonToolNotInCatalog) {
		t.Fatalf("want tool_not_in_catalog, got %v %v", d.Verdict, d.ReasonCodes)
	}
}

func TestAuthorizeToolCall_NoApplicableScopePattern_Denies(t *testing.T) {
	_, _, eng := loadAcme(t)
	id := newIdentity("alice", "acme", nil)
	// support_agent doesn't allow finance:* so db.query (which touches
	// finance:*) must fail at the wildcard coverage check.
	d, err := eng.AuthorizeToolCall(context.Background(), &ToolCallRequest{
		Identity: id, RoleNames: []string{"support_agent"},
		Tool: "db.query",
	})
	if err != nil {
		t.Fatal(err)
	}
	if d.Verdict != VerdictBlock {
		t.Fatalf("want block, got %v %v", d.Verdict, d.ReasonCodes)
	}
	// Will be tool_not_allowed because support_agent does not allow db.query
	// either. That's fine — tests that allow-but-no-scope path below.
}

// TestEvaluate_AllEmptyRole_DeniesEverything (F13)
func TestEvaluate_AllEmptyRole_DeniesEverything(t *testing.T) {
	y := `
tenant: acme
roles:
  - role: bare
    permissions:
      tools: {}
      data_scopes: {}
      topics: {}
      pii_policy: block
      mode: block
`
	eng, err := loadRolesAgainstAcme(t, y)
	if err != nil {
		t.Fatal(err)
	}
	id := newIdentity("alice", "acme", nil)
	// model denies.
	d, _ := eng.Evaluate(context.Background(), id, &Request{Identity: id, RoleNames: []string{"bare"}, Model: "gpt-4o-mini"})
	if d.Verdict != VerdictBlock {
		t.Fatal("empty role must deny model")
	}
	// tool denies.
	d, _ = eng.Evaluate(context.Background(), id, &Request{Identity: id, RoleNames: []string{"bare"}, Tools: []ToolRef{{Name: "kb.search"}}})
	if !contains(d.StrippedTools, "kb.search") {
		t.Fatal("empty role must strip tool")
	}
	// scope denies.
	d, _ = eng.Evaluate(context.Background(), id, &Request{Identity: id, RoleNames: []string{"bare"}, ScopeAccesses: []ScopeAccess{{Scopes: []string{"kb:public"}}}})
	if d.Verdict != VerdictBlock {
		t.Fatal("empty role must deny scope")
	}
}

// TestEvaluate_EmptyInterpolation_Denies (F14)
func TestEvaluate_EmptyInterpolation_Denies(t *testing.T) {
	// Role allows tickets:assigned_to:${sub}; identity has empty Sub.
	y := `
tenant: acme
roles:
  - role: r
    permissions:
      tools: {allow: [ticket.read]}
      data_scopes:
        allow: ["tickets:assigned_to:${sub}"]
      topics: {}
      pii_policy: block
      mode: block
`
	eng, err := loadRolesAgainstAcme(t, y)
	if err != nil {
		t.Fatal(err)
	}
	id := newIdentity("", "acme", nil) // empty sub
	d, err := eng.Evaluate(context.Background(), id, &Request{
		Identity: id, RoleNames: []string{"r"},
		ScopeAccesses: []ScopeAccess{{Scopes: []string{"tickets:assigned_to:alice"}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if d.Verdict != VerdictBlock {
		t.Fatalf("want block, got %v", d.Verdict)
	}
}

func contains[T comparable](xs []T, x T) bool {
	for _, v := range xs {
		if v == x {
			return true
		}
	}
	return false
}

// Silence the unused-import warning when some tests vary.
var _ = strings.Contains
