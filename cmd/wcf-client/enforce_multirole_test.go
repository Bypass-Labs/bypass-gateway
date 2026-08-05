package main

import "testing"

// TestEvaluateProvider_UnionOfAllowsOrderIndependent is the regression for the
// order-dependent block-role bug: with multiple model-restricting roles, a model
// allowed by ANY of them must be permitted, regardless of role order.
func TestEvaluateProvider_UnionOfAllowsOrderIndependent(t *testing.T) {
	roleA := ClientRole{Name: "a", Mode: "block", ModelsAllow: []string{"gpt-4*"}}
	roleB := ClientRole{Name: "b", Mode: "block", ModelsAllow: []string{"claude-*"}}
	path := "/v1/chat/completions"

	// claude-3 is allowed by role B only. It must be permitted in either order.
	for _, order := range [][]ClientRole{{roleA, roleB}, {roleB, roleA}} {
		pe := &PolicyEnforcer{assignedRole: "a", roles: order}
		if v := pe.EvaluateProvider("api.anthropic.com", "Anthropic", "claude-3-5-sonnet", path); v != nil {
			t.Fatalf("order %v/%v: claude-3 allowed by role b was blocked: %q", order[0].Name, order[1].Name, v.Reason)
		}
	}

	// An empty deny-all role must not override an explicit grant from another
	// applicable role: multiple roles still use union-of-allows semantics.
	denyAll := ClientRole{Name: "deny-all", Mode: "block", ModelsAllow: nil}
	for _, order := range [][]ClientRole{{denyAll, roleA}, {roleA, denyAll}} {
		pe := &PolicyEnforcer{assignedRole: "a", roles: order}
		if v := pe.EvaluateProvider("api.openai.com", "OpenAI", "gpt-4o", path); v != nil {
			t.Fatalf("order %v/%v: explicit grant was overridden by deny-all role: %q", order[0].Name, order[1].Name, v.Reason)
		}
	}

	// A model allowed by NEITHER role is blocked (deterministically).
	pe := &PolicyEnforcer{assignedRole: "a", roles: []ClientRole{roleA, roleB}}
	if v := pe.EvaluateProvider("api.mistral.ai", "Mistral", "mistral-large", path); v == nil {
		t.Fatal("a model allowed by no role should be blocked")
	}
}
