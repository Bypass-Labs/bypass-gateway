package policy

import (
	"context"
	"testing"
)

func TestAuth_EnumArgumentRejected(t *testing.T) {
	_, _, eng := loadAcme(t)
	id := newIdentity("alice", "acme", nil)
	d, err := eng.AuthorizeToolCall(context.Background(), &ToolCallRequest{
		Identity: id, RoleNames: []string{"support_agent"},
		Tool: "ticket.update",
		Args: map[string]string{"id": "7", "state": "archived"}, // not in enum
	})
	if err != nil {
		t.Fatal(err)
	}
	if d.Verdict != VerdictBlock || !contains(d.ReasonCodes, ReasonEnumArgRejected) {
		t.Fatalf("want enum_arg_rejected, got %+v", d.ReasonCodes)
	}
}

func TestAuth_MatchedScopesPopulated(t *testing.T) {
	// support_agent has scopeAllow ["tickets:*", "kb:internal:*"]; ticket.read
	// touches_scopes [tickets:*] — this is a wildcard-on-wildcard coverage.
	_, _, eng := loadAcme(t)
	id := newIdentity("alice", "acme", nil)
	d, err := eng.AuthorizeToolCall(context.Background(), &ToolCallRequest{
		Identity: id, RoleNames: []string{"support_agent"},
		Tool: "ticket.read",
	})
	if err != nil {
		t.Fatal(err)
	}
	if d.Verdict != VerdictAllow {
		t.Fatalf("want allow, got %v %v", d.Verdict, d.ReasonCodes)
	}
	if len(d.MatchedScopes) == 0 {
		t.Fatal("expected MatchedScopes to be populated")
	}
}
