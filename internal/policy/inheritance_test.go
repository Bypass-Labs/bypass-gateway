package policy

import (
	"context"
	"testing"

	"github.com/aifw/aifw/internal/tenant"
)

func TestInheritance_MonotoneDenyAndAllowIntersect(t *testing.T) {
	y := `
tenant: acme
roles:
  - role: parent
    permissions:
      tools:
        allow: [kb.search, ticket.read]
        deny: [user.list]
      data_scopes:
        allow: ["kb:public", "kb:internal:*"]
        deny: ["payroll:*"]
      topics:
        deny: [compensation]
      models:
        allow: [gpt-4o-mini]
      budgets:
        tokens_per_day: 5000
        requests_per_minute: 30
      pii_policy: redact
      mode: monitor
  - role: child
    extends: [parent]
    permissions:
      tools:
        allow: [ticket.update]
      data_scopes: {}
      topics: {}
      models: {}
      budgets:
        tokens_per_day: 10000
      pii_policy: block
      mode: block
`
	eng, err := loadRolesAgainstAcme(t, y)
	if err != nil {
		t.Fatal(err)
	}
	r, ok := eng.ResolveRole("child")
	if !ok {
		t.Fatal("child missing")
	}
	// Parent deny carried over (monotone).
	if _, denied := r.toolDeny["user.list"]; !denied {
		t.Fatal("user.list should be inherited deny")
	}
	// Parent allow + self allow both present.
	if _, ok := r.toolAllow["kb.search"]; !ok {
		t.Fatal("kb.search from parent lost")
	}
	if _, ok := r.toolAllow["ticket.update"]; !ok {
		t.Fatal("ticket.update from self lost")
	}
	// Budgets: min over nonzero.
	if r.budgets.TokensPerDay != 5000 {
		t.Fatalf("tokens_per_day min: %d", r.budgets.TokensPerDay)
	}
	if r.budgets.RequestsPerMinute != 30 {
		t.Fatalf("requests_per_minute inherit: %d", r.budgets.RequestsPerMinute)
	}
	// PII: strictest (block > redact).
	if r.effectivePII != tenant.PIIBlock {
		t.Fatalf("pii: %v", r.effectivePII)
	}
	// Mode: strictest (block > monitor).
	if r.effectiveMode != tenant.ModeBlock {
		t.Fatalf("mode: %v", r.effectiveMode)
	}
	// Topic deny inherited.
	if _, ok := r.topicDeny["compensation"]; !ok {
		t.Fatal("compensation topic deny lost")
	}
	// Scope allow inherited.
	if len(r.scopeAllow) == 0 {
		t.Fatal("scope allow lost")
	}
}

func TestInheritance_ChildCannotUnlockParentDeny(t *testing.T) {
	y := `
tenant: acme
roles:
  - role: parent
    permissions:
      tools:
        deny: [kb.search]
      data_scopes: {}
      topics: {}
      pii_policy: block
      mode: block
  - role: child
    extends: [parent]
    permissions:
      tools:
        allow: [kb.search]
      data_scopes: {}
      topics: {}
      pii_policy: block
      mode: block
`
	eng, err := loadRolesAgainstAcme(t, y)
	if err != nil {
		t.Fatal(err)
	}
	r, _ := eng.ResolveRole("child")
	if _, denied := r.toolDeny["kb.search"]; !denied {
		t.Fatal("parent deny should win")
	}
	if _, allowed := r.toolAllow["kb.search"]; allowed {
		t.Fatal("allow should be stripped by deny")
	}
}

func TestInheritance_WhenConjunctive(t *testing.T) {
	y := `
tenant: acme
roles:
  - role: parent
    when: 'identity.attributes.region == "eu"'
    permissions:
      tools: {}
      data_scopes: {}
      topics: {}
      pii_policy: block
      mode: block
  - role: child
    extends: [parent]
    when: 'identity.attributes.clearance == "confidential"'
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
	// Region=us → role filtered out (parent clause false).
	id := newIdentity("alice", "acme", map[string]string{"region": "us", "clearance": "confidential"})
	d, err := eng.Evaluate(context.Background(), id, &Request{
		Identity: id, RoleNames: []string{"child"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if d.Verdict != VerdictBlock {
		t.Fatal("parent's when-clause should filter role out")
	}
	// Both conditions true → allow (child clause also true).
	id2 := newIdentity("alice", "acme", map[string]string{"region": "eu", "clearance": "confidential"})
	d2, err := eng.Evaluate(context.Background(), id2, &Request{
		Identity: id2, RoleNames: []string{"child"},
		Model: "gpt-4o-mini",
		Tools: []ToolRef{{Name: "kb.search"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if d2.Verdict != VerdictAllow {
		t.Fatalf("want allow, got %+v", d2)
	}
}

func TestEvaluate_RoleWithWhenClauseFiltersUnmetIdentity(t *testing.T) {
	// eu_region role requires identity.attributes.region == "eu".
	_, _, eng := loadAcme(t)
	id := newIdentity("alice", "acme", map[string]string{"region": "us"})
	d, err := eng.Evaluate(context.Background(), id, &Request{
		Identity: id, RoleNames: []string{"eu_region"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if d.Verdict != VerdictBlock || !contains(d.ReasonCodes, ReasonRoleNoActive) {
		t.Fatalf("want role_no_active, got %+v", d)
	}
}

func TestDecision_LogValue(t *testing.T) {
	d := &Decision{Verdict: VerdictAllow, Role: "r", PolicyVersion: "v1", CatalogVersion: "c1", VerdictSource: "policy.v1"}
	_ = d.LogValue()
	_ = VerdictBlock.String()
	_ = VerdictAllow.String()
	td := &ToolAuthDecision{Verdict: VerdictBlock, Role: "r"}
	_ = td.LogValue()
}

func TestReasonCode_Validate(t *testing.T) {
	if err := ReasonAllow.Validate(); err != nil {
		t.Fatal(err)
	}
	if err := ReasonCode("not-a-thing").Validate(); err == nil {
		t.Fatal("want invalid")
	}
}
