package policy

import (
	"context"
	"testing"
)

func TestSanity_LoadAcmeEngine(t *testing.T) {
	_, _, eng := loadAcme(t)
	v := eng.Versions()
	if v.PolicyVersion == "" || v.CatalogVersion == "" {
		t.Fatalf("versions empty: %+v", v)
	}
	if _, ok := eng.ResolveRole("support_agent"); !ok {
		t.Fatal("support_agent missing")
	}
}

func TestSanity_EvaluateAllowsKBSearch(t *testing.T) {
	_, _, eng := loadAcme(t)
	id := newIdentity("alice@acme.com", "acme", nil)
	d, err := eng.Evaluate(context.Background(), id, &Request{
		Identity:  id,
		RoleNames: []string{"support_agent"},
		Model:     "gpt-4o-mini",
		Tools:     []ToolRef{{Name: "kb.search"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if d.Verdict != VerdictAllow {
		t.Fatalf("want allow, got %v (%v)", d.Verdict, d.ReasonCodes)
	}
	if len(d.AllowedTools) != 1 || d.AllowedTools[0] != "kb.search" {
		t.Fatalf("allowed tools %v", d.AllowedTools)
	}
}
