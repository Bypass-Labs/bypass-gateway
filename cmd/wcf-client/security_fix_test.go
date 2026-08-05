package main

import (
	"sync"
	"testing"
)

// TestConfigRace exercises concurrent SetAuth writes against Snapshot reads
// to verify the mutex guards are correct. Run with -race to confirm no races.
func TestConfigRace(t *testing.T) {
	cfg := &Config{}

	var wg sync.WaitGroup
	const goroutines = 20

	// Writers: call SetAuth concurrently.
	for i := 0; i < goroutines; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			cfg.SetAuth("tok"+string(rune('0'+n%10)), "ref", "user@example.com")
		}(i)
	}

	// Readers: call Snapshot and individual getters concurrently.
	for i := 0; i < goroutines; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			snap := cfg.Snapshot()
			_ = snap.AuthToken
			_ = cfg.GetEmail()
			_ = cfg.Authenticated()
			_ = cfg.IsOrg()
		}()
	}

	// Writers: SetMode concurrently.
	for i := 0; i < goroutines; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			modes := []string{"org", "selfserve", "guest", ""}
			cfg.SetMode(modes[n%len(modes)])
		}(i)
	}

	wg.Wait()
}

// TestEvaluateProviderFailClosedOnEmptyModel verifies that an applicable role
// always establishes a model rule. An empty models_allow is deny-all, matching
// the server evaluator and OPA policy semantics.
func TestEvaluateProviderFailClosedOnEmptyModel(t *testing.T) {
	pe := &PolicyEnforcer{
		assignedRole: "strict-policy",
		roles: []ClientRole{
			{
				Name:        "strict-policy",
				Mode:        "block",
				ModelsAllow: []string{"gpt-4", "claude-3*"},
			},
		},
	}

	// Empty model on a CHAT path fails closed (a completion request should carry
	// a model; an unparseable one is suspicious).
	verdict := pe.EvaluateProvider("api.openai.com", "OpenAI", "", "/v1/chat/completions")
	if verdict == nil {
		t.Fatal("expected block verdict for empty model on a chat path under models_allow, got nil")
	}
	if !verdict.Blocked {
		t.Fatalf("expected verdict.Blocked=true, got false; reason=%q", verdict.Reason)
	}
	if verdict.Type != "model_denied" {
		t.Fatalf("expected verdict.Type=model_denied, got %q", verdict.Type)
	}

	// Empty model on a NON-chat path (model listing, embeddings, uploads) is NOT
	// blocked — those endpoints legitimately carry no model.
	if v := pe.EvaluateProvider("api.openai.com", "OpenAI", "", "/v1/models"); v != nil {
		t.Fatalf("expected nil verdict for empty model on a non-chat path, got blocked: %q", v.Reason)
	}

	// A known-allowed model should pass.
	verdict2 := pe.EvaluateProvider("api.openai.com", "OpenAI", "gpt-4", "/v1/chat/completions")
	if verdict2 != nil {
		t.Fatalf("expected nil verdict for allowed model, got blocked: %q", verdict2.Reason)
	}

	// A role with no models_allow denies generation requests, whether the model
	// was parsed or not.
	pe2 := &PolicyEnforcer{
		assignedRole: "deny-all-policy",
		roles: []ClientRole{
			{Name: "deny-all-policy", Mode: "block", ModelsAllow: nil},
		},
	}
	for _, model := range []string{"", "gpt-4"} {
		verdict3 := pe2.EvaluateProvider("api.openai.com", "OpenAI", model, "/v1/chat/completions")
		if verdict3 == nil || !verdict3.Blocked || verdict3.Type != "model_denied" {
			t.Fatalf("model %q: expected model_denied block for an empty models_allow, got: %#v", model, verdict3)
		}
	}

	// Supporting endpoints without a generation model remain outside the model
	// allowlist so deny-all does not break model discovery or application assets.
	if v := pe2.EvaluateProvider("api.openai.com", "OpenAI", "", "/v1/models"); v != nil {
		t.Fatalf("expected nil verdict for a non-generation endpoint under deny-all, got: %q", v.Reason)
	}
}
