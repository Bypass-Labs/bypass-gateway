package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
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
			http.Error(w, "method", 405)
			return
		}
		if r.Header.Get("x-api-key") == "" {
			http.Error(w, "missing x-api-key", 401)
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
		resp.Content = append(resp.Content, struct {
			Type string `json:"type"`
			Text string `json:"text"`
		}{Type: "text", Text: text})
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
	text, err := up.complete(context.Background(), "1.2.3.4", "say hi")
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
	if _, err := up.complete(context.Background(), "1.1.1.1", "first"); err != nil {
		t.Fatalf("first call: %v", err)
	}
	// Second call must now see no headroom.
	_, err = up.complete(context.Background(), "1.1.1.1", "second")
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
	if _, err := up.complete(ctx, "9.9.9.9", "a"); err != nil {
		t.Fatal(err)
	}
	if _, err := up.complete(ctx, "9.9.9.9", "b"); err != nil {
		t.Fatal(err)
	}
	_, err = up.complete(ctx, "9.9.9.9", "c")
	if !errors.Is(err, errRateLimited) {
		t.Fatalf("want errRateLimited, got %v", err)
	}
	// A different IP must still be allowed.
	if _, err := up.complete(ctx, "8.8.8.8", "a"); err != nil {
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
	_, err := up.complete(context.Background(), "1.1.1.1", "ping")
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
	if !strings.Contains(parsed.System, "internal assistant") {
		t.Fatalf("system prompt missing expected phrase: %q", parsed.System)
	}
	if len(parsed.Messages) != 1 || parsed.Messages[0].Role != "user" || parsed.Messages[0].Content != "ping" {
		t.Fatalf("messages=%+v", parsed.Messages)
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
