package policy

import (
	"context"
	"testing"
)

func BenchmarkEngine_Evaluate_Parallel(b *testing.B) {
	if testing.Short() {
		b.Skip("short")
	}
	_, _, eng := loadAcme(b)
	id := newIdentity("alice", "acme", nil)
	req := &Request{
		Identity: id, RoleNames: []string{"support_agent"},
		Model: "gpt-4o-mini",
		Tools: []ToolRef{{Name: "kb.search"}},
	}
	ctx := context.Background()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			_, _ = eng.Evaluate(ctx, id, req)
		}
	})
}

func BenchmarkAuthorizeToolCall_Parallel(b *testing.B) {
	if testing.Short() {
		b.Skip("short")
	}
	_, _, eng := loadAcme(b)
	id := newIdentity("alice", "acme", nil)
	req := &ToolCallRequest{
		Identity: id, RoleNames: []string{"support_agent"},
		Tool: "kb.search",
	}
	ctx := context.Background()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			_, _ = eng.AuthorizeToolCall(ctx, req)
		}
	})
}

func BenchmarkScopeMatch(b *testing.B) {
	_, _, eng := loadAcme(b)
	cat := eng.cat
	p, err := compileScopePattern("tickets:*", cat)
	if err != nil {
		b.Fatal(err)
	}
	segs, err := tokenizeResource("tickets:assigned_to:alice")
	if err != nil {
		b.Fatal(err)
	}
	id := newIdentity("alice", "acme", nil)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = p.Match(segs, id, cat)
	}
}
