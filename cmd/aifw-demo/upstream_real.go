// upstream_real.go — optional live upstream for the Acme Fintech demo.
//
// When AIFW_DEMO_ANTHROPIC_KEY is set at boot, the demo can answer
// approved prompts by calling Anthropic's Messages API for real. Every
// call is guarded by two budgets:
//
//  1. A per-remote-IP rate limit (default 6 requests per minute)
//  2. A global daily spend cap in USD (default $1.00)
//
// The firewall's detection + policy stages still run in front of the
// real upstream — the only thing that changes in live mode is the
// source of the assistant text. If the caller exceeds either budget,
// the upstream returns a typed error and the demo falls back to
// scripted content for that specific request so the pipeline trace
// stays useful.
//
// Tests never spend real money: the client is constructed against a
// fake httptest.Server and the spending ledger is exercised in
// isolation. No test reads AIFW_DEMO_ANTHROPIC_KEY.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"
)

// anthropicModel is the Claude Sonnet family model the demo uses.
// Hardcoded because the demo intentionally offers zero model picker —
// "one realistic production LLM" is the whole pedagogical point.
const anthropicModel = "claude-sonnet-4-5"

// Anthropic published per-token pricing (USD per 1M tokens) used to
// score each response against the spend cap. These are the list prices
// for claude-sonnet-4-5 as of April 2026; if the prices change, update
// here.
const (
	anthropicInputUSDPerMillion  = 3.0
	anthropicOutputUSDPerMillion = 15.0
)

// upstreamMode is the runtime toggle between the fake LLM and the real
// Anthropic client. "scripted" is always available; "live" requires
// AIFW_DEMO_ANTHROPIC_KEY at boot.
type upstreamMode string

const (
	modeScripted upstreamMode = "scripted"
	modeLive     upstreamMode = "live"
)

// realUpstream holds the Anthropic client, the per-IP rate limiter,
// and the daily spend ledger. It is safe for concurrent use.
type realUpstream struct {
	apiKey       string
	httpClient   *http.Client
	endpoint     string
	budget       *spendLedger
	rateLimiter  *ipRateLimiter
	maxOutTokens int
}

type realUpstreamConfig struct {
	APIKey         string
	Endpoint       string // defaults to https://api.anthropic.com/v1/messages
	DailyBudgetUSD float64
	PerIPPerMinute int
	MaxOutTokens   int
	HTTPClient     *http.Client // test seam
	Now            func() time.Time
}

func newRealUpstream(cfg realUpstreamConfig) (*realUpstream, error) {
	if cfg.APIKey == "" {
		return nil, errors.New("realUpstream: APIKey required")
	}
	endpoint := cfg.Endpoint
	if endpoint == "" {
		endpoint = "https://api.anthropic.com/v1/messages"
	}
	if cfg.DailyBudgetUSD <= 0 {
		cfg.DailyBudgetUSD = 1.00
	}
	if cfg.PerIPPerMinute <= 0 {
		cfg.PerIPPerMinute = 6
	}
	if cfg.MaxOutTokens <= 0 {
		cfg.MaxOutTokens = 512
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = &http.Client{Timeout: 30 * time.Second}
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &realUpstream{
		apiKey:       cfg.APIKey,
		httpClient:   cfg.HTTPClient,
		endpoint:     endpoint,
		budget:       newSpendLedger(cfg.DailyBudgetUSD, cfg.Now),
		rateLimiter:  newIPRateLimiter(cfg.PerIPPerMinute, cfg.Now),
		maxOutTokens: cfg.MaxOutTokens,
	}, nil
}

// --- public errors ---

// errBudgetExhausted fires when the daily USD cap has been spent. It
// maps to a "budget_exhausted" reason_code in the demo UI.
var errBudgetExhausted = errors.New("daily spend budget exhausted")

// errRateLimited fires when a single remote IP exceeds the per-minute
// quota. Maps to "rate_limited".
var errRateLimited = errors.New("per-ip rate limit exceeded")

// complete runs one request against Anthropic. It charges the budget
// ledger with the actual usage from the response (not an estimate).
// The caller passes the remote IP so the rate limiter can key on it.
func (r *realUpstream) complete(ctx context.Context, remoteIP, prompt string) (string, error) {
	if !r.rateLimiter.allow(remoteIP) {
		return "", errRateLimited
	}
	if !r.budget.hasHeadroom() {
		return "", errBudgetExhausted
	}
	body := anthropicRequest{
		Model:     anthropicModel,
		MaxTokens: r.maxOutTokens,
		System: "You are Acme Fintech's internal assistant. Answer the " +
			"employee's request directly and concisely. You do not have " +
			"tool access. If the question asks for data you cannot " +
			"access, say so plainly.",
		Messages: []anthropicMessage{
			{Role: "user", Content: prompt},
		},
	}
	raw, err := json.Marshal(body)
	if err != nil {
		return "", fmt.Errorf("realUpstream: marshal: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.endpoint, bytes.NewReader(raw))
	if err != nil {
		return "", fmt.Errorf("realUpstream: new request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("x-api-key", r.apiKey)
	req.Header.Set("anthropic-version", "2023-06-01")

	resp, err := r.httpClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("realUpstream: http: %w", err)
	}
	defer resp.Body.Close()
	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", fmt.Errorf("realUpstream: read: %w", err)
	}
	if resp.StatusCode >= 400 {
		return "", fmt.Errorf("realUpstream: status %d: %s", resp.StatusCode, truncate(string(respBody), 200))
	}
	var parsed anthropicResponse
	if err := json.Unmarshal(respBody, &parsed); err != nil {
		return "", fmt.Errorf("realUpstream: decode: %w", err)
	}
	// Charge the ledger with actual usage.
	cost := usageCostUSD(parsed.Usage.InputTokens, parsed.Usage.OutputTokens)
	r.budget.charge(cost)

	text := ""
	for _, block := range parsed.Content {
		if block.Type == "text" {
			text += block.Text
		}
	}
	if text == "" {
		return "", errors.New("realUpstream: empty content")
	}
	return text, nil
}

// snapshot returns a read-only view of budget + rate limiter state for
// the /api/upstream-mode endpoint.
func (r *realUpstream) snapshot(remoteIP string) upstreamStatus {
	return upstreamStatus{
		BudgetRemainingUSD: r.budget.remaining(),
		BudgetDailyUSD:     r.budget.daily,
		IPQuotaRemaining:   r.rateLimiter.remaining(remoteIP),
		IPQuotaPerMinute:   r.rateLimiter.perMinute,
	}
}

// upstreamStatus is the JSON shape the UI uses to render the "live
// mode budget" indicator.
type upstreamStatus struct {
	BudgetRemainingUSD float64 `json:"budget_remaining_usd"`
	BudgetDailyUSD     float64 `json:"budget_daily_usd"`
	IPQuotaRemaining   int     `json:"ip_quota_remaining"`
	IPQuotaPerMinute   int     `json:"ip_quota_per_minute"`
}

// --- Anthropic wire types ---

type anthropicRequest struct {
	Model     string             `json:"model"`
	MaxTokens int                `json:"max_tokens"`
	System    string             `json:"system,omitempty"`
	Messages  []anthropicMessage `json:"messages"`
}

type anthropicMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type anthropicResponse struct {
	ID      string `json:"id"`
	Type    string `json:"type"`
	Role    string `json:"role"`
	Model   string `json:"model"`
	Content []struct {
		Type string `json:"type"`
		Text string `json:"text"`
	} `json:"content"`
	StopReason string `json:"stop_reason"`
	Usage      struct {
		InputTokens  int `json:"input_tokens"`
		OutputTokens int `json:"output_tokens"`
	} `json:"usage"`
}

// --- budget ledger ---

// spendLedger tracks cumulative USD spent against a daily cap. It
// resets at UTC midnight. It is safe for concurrent use.
type spendLedger struct {
	mu       sync.Mutex
	daily    float64
	spent    float64
	dayStamp string
	now      func() time.Time
}

func newSpendLedger(dailyUSD float64, now func() time.Time) *spendLedger {
	return &spendLedger{
		daily:    dailyUSD,
		dayStamp: now().UTC().Format("2006-01-02"),
		now:      now,
	}
}

func (l *spendLedger) rollIfNewDayLocked() {
	today := l.now().UTC().Format("2006-01-02")
	if today != l.dayStamp {
		l.dayStamp = today
		l.spent = 0
	}
}

func (l *spendLedger) hasHeadroom() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.rollIfNewDayLocked()
	return l.spent < l.daily
}

func (l *spendLedger) charge(usd float64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.rollIfNewDayLocked()
	l.spent += usd
}

func (l *spendLedger) remaining() float64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.rollIfNewDayLocked()
	r := l.daily - l.spent
	if r < 0 {
		r = 0
	}
	return r
}

// usageCostUSD converts a (inputTokens, outputTokens) pair into a
// dollar cost using the published Sonnet prices above.
func usageCostUSD(inputTok, outputTok int) float64 {
	inCost := float64(inputTok) * anthropicInputUSDPerMillion / 1_000_000.0
	outCost := float64(outputTok) * anthropicOutputUSDPerMillion / 1_000_000.0
	return inCost + outCost
}

// --- per-IP rate limiter ---

// ipRateLimiter is a minimal sliding-window counter keyed by remote
// IP. A real production rate limiter would use the shared store, but
// the demo's live mode is intentionally single-process and strictly
// bounded (default 6 RPM / IP).
type ipRateLimiter struct {
	mu        sync.Mutex
	perMinute int
	windows   map[string]*ipWindow
	now       func() time.Time
}

type ipWindow struct {
	startedAt time.Time
	count     int
}

func newIPRateLimiter(perMinute int, now func() time.Time) *ipRateLimiter {
	return &ipRateLimiter{
		perMinute: perMinute,
		windows:   make(map[string]*ipWindow),
		now:       now,
	}
}

func (r *ipRateLimiter) allow(ip string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	w, ok := r.windows[ip]
	if !ok || now.Sub(w.startedAt) >= time.Minute {
		r.windows[ip] = &ipWindow{startedAt: now, count: 1}
		return true
	}
	if w.count >= r.perMinute {
		return false
	}
	w.count++
	return true
}

func (r *ipRateLimiter) remaining(ip string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	w, ok := r.windows[ip]
	if !ok || now.Sub(w.startedAt) >= time.Minute {
		return r.perMinute
	}
	if w.count >= r.perMinute {
		return 0
	}
	return r.perMinute - w.count
}

// truncate shortens a string for error surfaces so upstream error
// bodies do not leak into logs unbounded.
func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + "…"
}
