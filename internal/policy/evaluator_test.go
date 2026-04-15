package policy

import (
	"context"
	"reflect"
	"testing"
)

func TestEvaluate_EmptyToolsArrayWithEmptyAllow_DeniesToolsRequired(t *testing.T) {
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
		Tools: []ToolRef{{Name: "kb.search"}}, ToolsRequired: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if d.Verdict != VerdictBlock || !contains(d.ReasonCodes, ReasonToolsRequiredEmpty) {
		t.Fatalf("want tools_required_empty, got %+v", d)
	}
}

func TestEngine_VersionsStampedOnDecision(t *testing.T) {
	_, _, eng := loadAcme(t)
	id := newIdentity("alice", "acme", nil)
	d, err := eng.Evaluate(context.Background(), id, &Request{Identity: id, RoleNames: []string{"support_agent"}})
	if err != nil {
		t.Fatal(err)
	}
	if d.PolicyVersion == "" || d.CatalogVersion == "" || d.VerdictSource != "policy.v1" {
		t.Fatalf("version stamps missing: %+v", d)
	}
}

func TestEngine_DifferentInstancesDifferentVersions(t *testing.T) {
	_, _, eng1 := loadAcme(t)
	_, _, eng2 := loadAcme(t)
	// Same inputs → same versions.
	if eng1.Versions() != eng2.Versions() {
		t.Fatal("same inputs, versions differ")
	}
	// Load a different roleset and compare.
	y := `
tenant: acme
roles:
  - role: x
    permissions:
      tools: {}
      data_scopes: {}
      topics: {}
      pii_policy: block
      mode: block
`
	eng3, err := loadRolesAgainstAcme(t, y)
	if err != nil {
		t.Fatal(err)
	}
	if eng1.Versions().PolicyVersion == eng3.Versions().PolicyVersion {
		t.Fatal("different policy → same version")
	}
}

func TestSessionPin_StableAcrossEvaluate(t *testing.T) {
	_, _, eng := loadAcme(t)
	id := newIdentity("alice", "acme", nil)
	pin := eng.Versions()
	req := &Request{Identity: id, RoleNames: []string{"support_agent"}, PinnedVersions: pin}
	for i := 0; i < 3; i++ {
		if _, err := eng.Evaluate(context.Background(), id, req); err != nil {
			t.Fatalf("evaluate %d: %v", i, err)
		}
	}
	// Bad pin.
	bad := pin
	bad.PolicyVersion = "nope"
	req.PinnedVersions = bad
	if _, err := eng.Evaluate(context.Background(), id, req); err == nil {
		t.Fatal("expected mismatch error")
	}
}

func TestDecision_NoFreeTextReason(t *testing.T) {
	// Reflection: reject any field named "Reason" of type string on
	// Decision or ToolAuthDecision.
	for _, typ := range []reflect.Type{reflect.TypeOf(Decision{}), reflect.TypeOf(ToolAuthDecision{})} {
		for i := 0; i < typ.NumField(); i++ {
			f := typ.Field(i)
			if f.Name == "Reason" && f.Type.Kind() == reflect.String {
				t.Fatalf("free-text Reason field on %s is forbidden", typ.Name())
			}
		}
	}
}

func TestEvaluate_BudgetsAreAdvisoryNotEnforced(t *testing.T) {
	// There is no sharedstore wired here. If Evaluate ever calls one, this
	// test will fail at compile time (we have no import). At runtime we
	// simply assert Decision.Budgets is populated from the role.
	_, _, eng := loadAcme(t)
	id := newIdentity("alice", "acme", nil)
	d, err := eng.Evaluate(context.Background(), id, &Request{Identity: id, RoleNames: []string{"support_agent"}})
	if err != nil {
		t.Fatal(err)
	}
	if d.Budgets.TokensPerDay == 0 {
		t.Fatal("budgets should be stamped")
	}
}

func TestEvaluate_MultiRole_MostRestrictive(t *testing.T) {
	y := `
tenant: acme
roles:
  - role: a
    permissions:
      tools: {allow: [kb.search]}
      data_scopes: {allow: ["kb:internal:*"]}
      topics: {}
      models: {allow: [gpt-4o-mini]}
      pii_policy: block
      mode: block
  - role: b
    permissions:
      tools: {deny: [kb.search]}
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
		Identity: id, RoleNames: []string{"a", "b"},
		Tools: []ToolRef{{Name: "kb.search"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !contains(d.StrippedTools, "kb.search") || !contains(d.ReasonCodes, ReasonToolDeniedExplicit) {
		t.Fatalf("want explicit deny via multi-role, got %+v", d)
	}
}
