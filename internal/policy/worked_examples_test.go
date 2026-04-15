package policy

import (
	"context"
	"testing"
)

// The six §6.9 worked examples as a table test. Each row is a minimal
// fixture-driven scenario.
func TestEvaluate_WorkedExamples(t *testing.T) {
	_, _, eng := loadAcme(t)
	type row struct {
		name string
		run  func(t *testing.T)
	}
	rows := []row{
		{
			name: "1-support-agent-kb-search",
			run: func(t *testing.T) {
				id := newIdentity("alice@acme.com", "acme", nil)
				d, err := eng.Evaluate(context.Background(), id, &Request{
					Identity: id, RoleNames: []string{"support_agent"},
					Model: "gpt-4o-mini",
					Tools: []ToolRef{{Name: "kb.search"}},
				})
				if err != nil {
					t.Fatal(err)
				}
				if d.Verdict != VerdictAllow || !contains(d.AllowedTools, "kb.search") {
					t.Fatalf("want allow kb.search, got %+v", d)
				}
			},
		},
		{
			name: "2-support-agent-strips-user-list",
			run: func(t *testing.T) {
				id := newIdentity("alice@acme.com", "acme", nil)
				d, err := eng.Evaluate(context.Background(), id, &Request{
					Identity: id, RoleNames: []string{"support_agent"},
					Tools: []ToolRef{{Name: "kb.search"}, {Name: "user.list"}},
				})
				if err != nil {
					t.Fatal(err)
				}
				if !contains(d.AllowedTools, "kb.search") || !contains(d.StrippedTools, "user.list") {
					t.Fatalf("want kb.search allow + user.list stripped, got %+v", d)
				}
				if !contains(d.ReasonCodes, ReasonToolDeniedExplicit) {
					t.Fatalf("want tool_denied_explicit, got %v", d.ReasonCodes)
				}
			},
		},
		{
			name: "3-support-agent-compensation-topic",
			run: func(t *testing.T) {
				id := newIdentity("alice@acme.com", "acme", nil)
				d, err := eng.Evaluate(context.Background(), id, &Request{
					Identity: id, RoleNames: []string{"support_agent"},
					Topics: []string{"compensation"},
				})
				if err != nil {
					t.Fatal(err)
				}
				if d.Verdict != VerdictBlock || !contains(d.ReasonCodes, ReasonTopicDenied) {
					t.Fatalf("want block+topic_denied, got %+v", d)
				}
			},
		},
		{
			name: "4-finance-analyst-db-query",
			run: func(t *testing.T) {
				id := newIdentity("bob@acme.com", "acme", nil)
				d, err := eng.AuthorizeToolCall(context.Background(), &ToolCallRequest{
					Identity: id, RoleNames: []string{"finance_analyst"},
					Tool: "db.query",
				})
				if err != nil {
					t.Fatal(err)
				}
				if d.Verdict != VerdictAllow {
					t.Fatalf("want allow, got %+v", d)
				}
				if !contains(d.MatchedScopes, "finance:*") {
					t.Fatalf("want MatchedScopes contain finance:*, got %v", d.MatchedScopes)
				}
			},
		},
		{
			name: "5-cross-tenant-ticket-read",
			run: func(t *testing.T) {
				id := newIdentity("mallory@acme.com", "acme", nil)
				d, err := eng.AuthorizeToolCall(context.Background(), &ToolCallRequest{
					Identity: id, RoleNames: []string{"support_agent"},
					Tool:      "ticket.read",
					Resources: []string{"tickets:tenant:other:id:123"},
				})
				if err != nil {
					t.Fatal(err)
				}
				if d.Verdict != VerdictBlock || !contains(d.ReasonCodes, ReasonScopeCrossTenant) {
					t.Fatalf("want cross-tenant block, got %+v", d)
				}
			},
		},
		{
			name: "6-anonymous-kb-public-search",
			run: func(t *testing.T) {
				id := newIdentity("anon", "acme", nil)
				d, err := eng.Evaluate(context.Background(), id, &Request{
					Identity: id, RoleNames: []string{"anonymous"},
					Model: "gpt-4o-mini",
					Tools: []ToolRef{{Name: "kb.public_search"}},
				})
				if err != nil {
					t.Fatal(err)
				}
				if d.Verdict != VerdictAllow || !contains(d.AllowedTools, "kb.public_search") {
					t.Fatalf("want allow kb.public_search, got %+v", d)
				}
			},
		},
	}
	for _, r := range rows {
		t.Run(r.name, r.run)
	}
}
