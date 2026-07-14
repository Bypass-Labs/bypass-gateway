package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aifw/aifw/internal/llmclient"
)

// newStubAnthropic returns a fake Anthropic Messages endpoint that
// always answers with a fixed text block and canned usage numbers the
// budget ledger can charge against.
func newStubAnthropic(t *testing.T, inTokens, outTokens int, text string) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Method != http.MethodPost {
			http.Error(w, "method", http.StatusMethodNotAllowed)
			return
		}
		if r.Header.Get("x-api-key") == "" {
			http.Error(w, "missing x-api-key", http.StatusUnauthorized)
			return
		}
		if r.Header.Get("anthropic-version") == "" {
			http.Error(w, "missing anthropic-version", 400)
			return
		}
		raw, _ := io.ReadAll(r.Body)
		var req anthropicRequest
		if err := json.Unmarshal(raw, &req); err != nil {
			http.Error(w, "bad json", 400)
			return
		}
		if req.Model != anthropicModel {
			http.Error(w, "bad model", 400)
			return
		}
		if len(req.Messages) == 0 {
			http.Error(w, "no messages", 400)
			return
		}
		resp := anthropicResponse{
			ID:    "msg_test",
			Type:  "message",
			Role:  "assistant",
			Model: anthropicModel,
		}
		resp.Content = append(resp.Content, anthropicContentBlock{
			Type: "text", Text: text,
		})
		resp.Usage.InputTokens = inTokens
		resp.Usage.OutputTokens = outTokens
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	}))
	t.Cleanup(srv.Close)
	return srv, &calls
}

func TestRealUpstream_Complete_HappyPath(t *testing.T) {
	srv, calls := newStubAnthropic(t, 100, 200, "Hello from Claude")
	up, err := newRealUpstream(realUpstreamConfig{
		APIKey:   "test-key",
		Endpoint: srv.URL,
	})
	if err != nil {
		t.Fatal(err)
	}
	text, err := up.complete(context.Background(), "1.2.3.4", "say hi", "")
	if err != nil {
		t.Fatal(err)
	}
	if text != "Hello from Claude" {
		t.Fatalf("text=%q", text)
	}
	if calls.Load() != 1 {
		t.Fatalf("calls=%d", calls.Load())
	}
	// Budget should have been charged: 100 * 3/1M + 200 * 15/1M = 0.0003 + 0.003 = 0.0033
	spent := up.budget.daily - up.budget.remaining()
	if spent < 0.0032 || spent > 0.0034 {
		t.Fatalf("spent=%.6f, expected ~0.0033", spent)
	}
}

func TestRealUpstream_BudgetExhausted(t *testing.T) {
	// Budget is tiny; one response at 1M in + 1M out (~$18) trips it.
	srv, _ := newStubAnthropic(t, 1_000_000, 1_000_000, "big")
	up, err := newRealUpstream(realUpstreamConfig{
		APIKey:         "test-key",
		Endpoint:       srv.URL,
		DailyBudgetUSD: 1.00,
	})
	if err != nil {
		t.Fatal(err)
	}
	// First call should succeed (pre-call headroom check only looks at
	// current balance; the big charge happens after the response lands).
	if _, err := up.complete(context.Background(), "1.1.1.1", "first", ""); err != nil {
		t.Fatalf("first call: %v", err)
	}
	// Second call must now see no headroom.
	_, err = up.complete(context.Background(), "1.1.1.1", "second", "")
	if !errors.Is(err, errBudgetExhausted) {
		t.Fatalf("want errBudgetExhausted, got %v", err)
	}
}

func TestRealUpstream_RateLimit(t *testing.T) {
	srv, _ := newStubAnthropic(t, 10, 10, "ok")
	up, err := newRealUpstream(realUpstreamConfig{
		APIKey:         "test-key",
		Endpoint:       srv.URL,
		PerIPPerMinute: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := up.complete(ctx, "9.9.9.9", "a", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := up.complete(ctx, "9.9.9.9", "b", ""); err != nil {
		t.Fatal(err)
	}
	_, err = up.complete(ctx, "9.9.9.9", "c", "")
	if !errors.Is(err, errRateLimited) {
		t.Fatalf("want errRateLimited, got %v", err)
	}
	// A different IP must still be allowed.
	if _, err := up.complete(ctx, "8.8.8.8", "a", ""); err != nil {
		t.Fatalf("other ip: %v", err)
	}
}

func TestRealUpstream_RequestShape(t *testing.T) {
	var gotBody []byte
	var gotHeaders http.Header
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotBody, _ = io.ReadAll(r.Body)
		gotHeaders = r.Header.Clone()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"x","type":"message","role":"assistant","model":"claude-sonnet-4-5","content":[{"type":"text","text":"pong"}],"usage":{"input_tokens":1,"output_tokens":1}}`))
	}))
	defer srv.Close()
	up, _ := newRealUpstream(realUpstreamConfig{APIKey: "sk-abc", Endpoint: srv.URL})
	_, err := up.complete(context.Background(), "1.1.1.1", "ping", "")
	if err != nil {
		t.Fatal(err)
	}
	if gotHeaders.Get("x-api-key") != "sk-abc" {
		t.Fatalf("x-api-key=%q", gotHeaders.Get("x-api-key"))
	}
	if gotHeaders.Get("anthropic-version") != "2023-06-01" {
		t.Fatalf("anthropic-version=%q", gotHeaders.Get("anthropic-version"))
	}
	var parsed anthropicRequest
	if err := json.Unmarshal(gotBody, &parsed); err != nil {
		t.Fatal(err)
	}
	if parsed.Model != "claude-sonnet-4-5" {
		t.Fatalf("model=%q", parsed.Model)
	}
	if !strings.Contains(parsed.System, "internal AI assistant") {
		t.Fatalf("system prompt missing expected phrase: %q", parsed.System)
	}
	if len(parsed.Messages) != 1 || parsed.Messages[0].Role != "user" || parsed.Messages[0].Content != "ping" {
		t.Fatalf("messages=%+v", parsed.Messages)
	}
}

func TestRealUpstream_RejectsOversizedResponse(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, strings.Repeat("x", maxRealUpstreamResponseBytes+1))
	}))
	defer srv.Close()
	up, err := newRealUpstream(realUpstreamConfig{APIKey: "test-key", Endpoint: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := up.completeWithSystem(context.Background(), "1.1.1.1", "system", "prompt", ""); err == nil ||
		!strings.Contains(err.Error(), "response exceeds") {
		t.Fatalf("oversized response error=%v", err)
	}
}

func TestRealUpstream_CompleteWithToolsPropagatesAuthorizationError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"x","type":"message","role":"assistant","model":"claude-sonnet-4-5","content":[{"type":"tool_use","id":"call_1","name":"loan_review","input":{"loan_id":"LOAN-3001"}}],"stop_reason":"tool_use","usage":{"input_tokens":1,"output_tokens":1}}`))
	}))
	defer srv.Close()
	up, err := newRealUpstream(realUpstreamConfig{APIKey: "test-key", Endpoint: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	var executed bool
	_, _, err = up.completeWithTools(
		context.Background(), "1.1.1.1", "review loan", []anthropicTool{{Name: "loan_review", CatalogName: "loan.review"}},
		func(string, map[string]any) toolAuthzResult {
			return toolAuthzResult{Err: fmt.Errorf("%w: evaluator unavailable", errDemoPolicyInternal)}
		},
		func(context.Context, string, string) (string, error) {
			executed = true
			return "", nil
		},
		"employee", "",
	)
	if !errors.Is(err, errDemoPolicyInternal) {
		t.Fatalf("authorization error = %v, want errDemoPolicyInternal", err)
	}
	if executed {
		t.Fatal("tool executed after an authorization subsystem error")
	}
}

func TestSpendLedger_MidnightReset(t *testing.T) {
	fakeNow := time.Date(2026, 4, 15, 23, 59, 59, 0, time.UTC)
	clock := func() time.Time { return fakeNow }
	l := newSpendLedger(1.00, clock)
	l.charge(0.80)
	if r := l.remaining(); r < 0.199 || r > 0.201 {
		t.Fatalf("remaining=%.6f, want ~0.20", r)
	}
	// Advance to the next day.
	fakeNow = fakeNow.Add(2 * time.Second) // now 2026-04-16 00:00:01 UTC
	if r := l.remaining(); r < 0.999 || r > 1.001 {
		t.Fatalf("post-midnight remaining=%.6f, want 1.00", r)
	}
}

func TestUsageCostUSD(t *testing.T) {
	// 1M input + 1M output = $3 + $15 = $18
	got := usageCostUSD(1_000_000, 1_000_000)
	if got < 17.99 || got > 18.01 {
		t.Fatalf("cost=%.4f, want ~18.00", got)
	}
}

// --- OpenAI upstream tests ---

func newStubOpenAI(t *testing.T, text string, status int) *httptest.Server {
	t.Helper()
	t.Setenv("AIFW_DEMO_ALLOW_PRIVATE_UPSTREAMS", "1")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method", http.StatusMethodNotAllowed)
			return
		}
		if !strings.HasSuffix(r.URL.Path, "/chat/completions") {
			http.Error(w, "wrong path", 404)
			return
		}
		if status >= 400 {
			http.Error(w, "upstream error", status)
			return
		}
		resp := openAIChatResponse{
			Choices: []struct {
				Message openAIChatMessage `json:"message"`
			}{
				{Message: openAIChatMessage{Role: "assistant", Content: text}},
			},
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestOpenAIUpstream_Complete_HappyPath(t *testing.T) {
	srv := newStubOpenAI(t, "Hello from GPT", 200)
	up := newOpenAIUpstream("test-key", srv.URL, "gpt-4o-mini")
	text, err := up.complete(context.Background(), "say hi", "")
	if err != nil {
		t.Fatal(err)
	}
	if text != "Hello from GPT" {
		t.Fatalf("text=%q", text)
	}
}

func TestOpenAIUpstream_Complete_ErrorStatus(t *testing.T) {
	srv := newStubOpenAI(t, "", 429)
	up := newOpenAIUpstream("test-key", srv.URL, "gpt-4o-mini")
	_, err := up.complete(context.Background(), "say hi", "")
	if err == nil {
		t.Fatal("expected error on 429")
	}
	if !strings.Contains(err.Error(), "status 429") {
		t.Fatalf("err=%v", err)
	}
}

func TestOpenAIUpstream_Complete_EmptyChoices(t *testing.T) {
	t.Setenv("AIFW_DEMO_ALLOW_PRIVATE_UPSTREAMS", "1")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"choices":[]}`))
	}))
	defer srv.Close()
	up := newOpenAIUpstream("key", srv.URL, "gpt-4o-mini")
	_, err := up.complete(context.Background(), "hi", "")
	if err == nil || !strings.Contains(err.Error(), "empty choices") {
		t.Fatalf("want empty choices error, got %v", err)
	}
}

func TestOpenAIUpstream_DefaultsApplied(t *testing.T) {
	up := newOpenAIUpstream("", "", "")
	if up.baseURL != "https://api.openai.com/v1" {
		t.Fatalf("baseURL=%q", up.baseURL)
	}
	if up.model != "gpt-4o-mini" {
		t.Fatalf("model=%q", up.model)
	}
}

func TestOpenAIUpstream_RequestShape(t *testing.T) {
	t.Setenv("AIFW_DEMO_ALLOW_PRIVATE_UPSTREAMS", "1")
	var gotBody []byte
	var gotHeaders http.Header
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotBody, _ = io.ReadAll(r.Body)
		gotHeaders = r.Header.Clone()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"choices":[{"message":{"role":"assistant","content":"pong"}}]}`))
	}))
	defer srv.Close()
	up := newOpenAIUpstream("sk-openai-test", srv.URL, "gpt-4o")
	_, err := up.complete(context.Background(), "ping", "")
	if err != nil {
		t.Fatal(err)
	}
	if gotHeaders.Get("Authorization") != "Bearer sk-openai-test" {
		t.Fatalf("Authorization=%q", gotHeaders.Get("Authorization"))
	}
	var parsed openAIChatRequest
	if err := json.Unmarshal(gotBody, &parsed); err != nil {
		t.Fatal(err)
	}
	if parsed.Model != "gpt-4o" {
		t.Fatalf("model=%q", parsed.Model)
	}
	if len(parsed.Messages) != 2 {
		t.Fatalf("messages count=%d, want 2 (system+user)", len(parsed.Messages))
	}
	if parsed.Messages[0].Role != "system" {
		t.Fatalf("messages[0].role=%q", parsed.Messages[0].Role)
	}
	if parsed.Messages[1].Content != "ping" {
		t.Fatalf("messages[1].content=%q", parsed.Messages[1].Content)
	}
}

func TestOpenAIUpstream_BlocksPrivateEndpointByDefault(t *testing.T) {
	t.Setenv("AIFW_DEMO_ALLOW_PRIVATE_UPSTREAMS", "")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatal("private upstream should not be reached")
	}))
	defer srv.Close()

	up := newOpenAIUpstream("secret", srv.URL, "gpt-4o-mini")
	_, err := up.complete(context.Background(), "hello", "")
	if !errors.Is(err, llmclient.ErrConfig) {
		t.Fatalf("expected insecure/private endpoint configuration block, got %v", err)
	}
}

func TestOpenAIUpstream_RefusesRedirectWithoutForwardingCredential(t *testing.T) {
	t.Setenv("AIFW_DEMO_ALLOW_PRIVATE_UPSTREAMS", "1")
	var targetCalls atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetCalls.Add(1)
	}))
	defer target.Close()
	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusTemporaryRedirect)
	}))
	defer source.Close()

	up := newOpenAIUpstream("secret", source.URL, "gpt-4o-mini")
	if _, err := up.complete(context.Background(), "hello", ""); err == nil {
		t.Fatal("expected redirect refusal")
	}
	if targetCalls.Load() != 0 {
		t.Fatal("credential-bearing request followed the redirect")
	}
}

func TestOpenAIUpstream_RejectsCredentialsInBaseURL(t *testing.T) {
	up := newOpenAIUpstream("secret", "https://user:pass@example.com/v1", "gpt-4o-mini")
	if _, err := up.complete(context.Background(), "hello", ""); err == nil {
		t.Fatal("expected base URL validation error")
	}
}

func TestOpenAIUpstream_Snapshot(t *testing.T) {
	up := newOpenAIUpstream("key", "", "gpt-4o-mini")
	s := up.snapshot()
	if s.BudgetRemainingUSD != -1 || s.BudgetDailyUSD != -1 {
		t.Fatalf("snapshot should signal not-tracked: %+v", s)
	}
}

func TestDemoRuntime_ReplacingOpenAIUpstreamClosesOldIdleConnections(t *testing.T) {
	t.Setenv("AIFW_DEMO_ALLOW_PRIVATE_UPSTREAMS", "1")
	closed := make(chan struct{}, 1)
	oldServer := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"choices":[{"message":{"role":"assistant","content":"old"}}]}`)
	}))
	oldServer.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateClosed {
			select {
			case closed <- struct{}{}:
			default:
			}
		}
	}
	oldServer.Start()
	defer oldServer.Close()

	oldUpstream := newOpenAIUpstream("old-key", oldServer.URL, "old-model")
	if _, err := oldUpstream.complete(context.Background(), "warm the idle pool", ""); err != nil {
		t.Fatal(err)
	}
	newServer := newStubOpenAI(t, "new", http.StatusOK)
	newUpstream := newOpenAIUpstream("new-key", newServer.URL, "new-model")
	t.Cleanup(func() { _ = newUpstream.client.Close() })
	runtime := &demoRuntime{}
	if !runtime.SetOpenAIUpstream(oldUpstream, modeCustom) || !runtime.SetOpenAIUpstream(newUpstream, modeCustom) {
		t.Fatal("failed to install test upstreams")
	}
	if runtime.OpenAIUpstream() != newUpstream || runtime.Mode() != modeCustom {
		t.Fatal("replacement was not published atomically")
	}
	select {
	case <-closed:
	case <-time.After(2 * time.Second):
		t.Fatal("replaced upstream retained its idle connection")
	}
}

func TestDemoRuntime_ReplacingOpenAIUpstreamDoesNotAbortInFlightAuthoring(t *testing.T) {
	t.Setenv("AIFW_DEMO_ALLOW_PRIVATE_UPSTREAMS", "1")
	started := make(chan struct{})
	release := make(chan struct{})
	oldServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		close(started)
		<-release
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"choices":[{"message":{"role":"assistant","content":"finished"}}]}`)
	}))
	defer oldServer.Close()
	oldUpstream := newOpenAIUpstream("old-key", oldServer.URL, "old-model")
	runtime := &demoRuntime{}
	if !runtime.SetOpenAIUpstream(oldUpstream, modeCustom) {
		t.Fatal("failed to install old upstream")
	}
	selected := runtime.policyAuthoringModel("1.1.1.1")
	result := make(chan error, 1)
	go func() {
		text, err := selected.complete(context.Background(), "system", "prompt")
		if err == nil && text != "finished" {
			err = fmt.Errorf("response=%q", text)
		}
		result <- err
	}()
	<-started

	newServer := newStubOpenAI(t, "new", http.StatusOK)
	newUpstream := newOpenAIUpstream("new-key", newServer.URL, "new-model")
	t.Cleanup(func() { _ = newUpstream.client.Close() })
	if !runtime.SetOpenAIUpstream(newUpstream, modeCustom) {
		t.Fatal("failed to replace upstream")
	}
	close(release)
	select {
	case err := <-result:
		if err != nil {
			t.Fatalf("in-flight authoring was aborted: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("in-flight authoring did not complete")
	}
}
