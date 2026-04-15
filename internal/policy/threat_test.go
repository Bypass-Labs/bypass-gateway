package policy

import (
	"context"
	"testing"
)

// T10: BlocksDeniedTool — support_agent has user.list in deny.
func TestEvaluate_BlocksDeniedTool_T10(t *testing.T) {
	_, _, eng := loadAcme(t)
	id := newIdentity("alice", "acme", nil)
	d, err := eng.Evaluate(context.Background(), id, &Request{
		Identity: id, RoleNames: []string{"support_agent"},
		Tools: []ToolRef{{Name: "user.list"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !contains(d.StrippedTools, "user.list") || !contains(d.ReasonCodes, ReasonToolDeniedExplicit) {
		t.Fatalf("want stripped+denied_explicit, got %+v", d)
	}
}

// T11: db.query deny scope intersects finance:* → derived deny at auth.
func TestAuthorizeToolCall_DeniesDBQueryWhenScopeIntersectsDeny_T11(t *testing.T) {
	y := `
tenant: acme
roles:
  - role: r
    permissions:
      tools: {allow: [db.query]}
      data_scopes:
        allow: ["kb:public"]
        deny: ["finance:*"]
      topics: {}
      pii_policy: block
      mode: block
`
	eng, err := loadRolesAgainstAcme(t, y)
	if err != nil {
		t.Fatal(err)
	}
	id := newIdentity("bob", "acme", nil)
	d, err := eng.AuthorizeToolCall(context.Background(), &ToolCallRequest{
		Identity: id, RoleNames: []string{"r"}, Tool: "db.query",
	})
	if err != nil {
		t.Fatal(err)
	}
	if d.Verdict != VerdictBlock || !contains(d.ReasonCodes, ReasonToolDeniedDerived) {
		t.Fatalf("want derived-deny, got %+v", d.ReasonCodes)
	}
}

// T12: cross-tenant args.
func TestAuthorizeToolCall_DeniesCrossTenantArgs_T12(t *testing.T) {
	_, _, eng := loadAcme(t)
	id := newIdentity("mal", "acme", nil)
	d, err := eng.AuthorizeToolCall(context.Background(), &ToolCallRequest{
		Identity: id, RoleNames: []string{"support_agent"},
		Tool:      "ticket.read",
		Resources: []string{"tickets:tenant:other:id:123"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if d.Verdict != VerdictBlock || !contains(d.ReasonCodes, ReasonScopeCrossTenant) {
		t.Fatalf("want cross-tenant, got %+v", d.ReasonCodes)
	}
}

// T13: topic deny.
func TestEvaluate_TopicDenyEnforced_T13(t *testing.T) {
	_, _, eng := loadAcme(t)
	id := newIdentity("alice", "acme", nil)
	d, err := eng.Evaluate(context.Background(), id, &Request{
		Identity: id, RoleNames: []string{"support_agent"},
		Topics: []string{"compensation"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if d.Verdict != VerdictBlock || !contains(d.ReasonCodes, ReasonTopicDenied) {
		t.Fatalf("want topic denied, got %+v", d.ReasonCodes)
	}
}
