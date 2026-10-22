// upstream_real.go — optional live upstream for the Meridian Regional Bank demo.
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
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/aifw/aifw/internal/llmclient"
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
	maxRealUpstreamResponseBytes = 2 << 20
)

// upstreamMode is the runtime toggle between the fake LLM and the real
// Anthropic client. "scripted" is always available; "live" requires
// AIFW_DEMO_ANTHROPIC_KEY at boot.
type upstreamMode string

const (
	modeScripted upstreamMode = "scripted"
	modeLive     upstreamMode = "live"
	modeOpenAI   upstreamMode = "openai"
	modeCustom   upstreamMode = "custom"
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

// languageSystemSuffix adds a fixed requested-language instruction. Unknown
// locales cannot inject instructions; English keeps the existing default.
func languageSystemSuffix(lang string) string {
	if lang == "ru" {
		return "\n\nIMPORTANT: Respond entirely in Russian (Русский язык). " +
			"Every answer, explanation, and message you produce must be " +
			"written in natural, professional Russian."
	}
	if lang == "es" {
		return "\n\nIMPORTANT: Write human-readable answers, explanations and messages in natural, professional, neutral international Spanish. " +
			"Preserve product names, JSON keys, technical identifiers, code and opaque values exactly."
	}
	if lang == "ar" {
		return "\n\nIMPORTANT: Write human-readable answers, explanations and messages in clear, professional Modern Standard Arabic (العربية الفصحى), not a regional dialect. " +
			"Preserve product names, JSON keys, technical identifiers, code and opaque values exactly."
	}
	return ""
}

// complete runs one request against Anthropic with the default
// internal-assistant system prompt. It charges the budget ledger with
// the actual usage from the response (not an estimate). The caller
// passes the remote IP so the rate limiter can key on it.
func (r *realUpstream) complete(ctx context.Context, remoteIP, prompt, lang string) (string, error) {
	system := "You are Meridian Regional Bank's internal AI assistant. Answer the " +
		"employee's request directly and concisely. You do not have " +
		"tool access in this mode. If the question asks for data you cannot " +
		"access, say so plainly."
	return r.completeWithSystem(ctx, remoteIP, system, prompt, lang)
}

// completeWithSystem runs one request against Anthropic with a caller-
// supplied system prompt (e.g. the role-configuration assistant). The
// Russian-output instruction is appended automatically when lang=="ru".
func (r *realUpstream) completeWithSystem(ctx context.Context, remoteIP, system, prompt, lang string) (string, error) {
	if !r.rateLimiter.allow(remoteIP) {
		return "", errRateLimited
	}
	if !r.budget.hasHeadroom() {
		return "", errBudgetExhausted
	}
	system += languageSystemSuffix(lang)
	body := anthropicRequest{
		Model:     anthropicModel,
		MaxTokens: r.maxOutTokens,
		System:    system,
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
	respBody, err := readRealUpstreamResponse(resp.Body)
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

// toolAuthzResult is what the caller's authorization callback returns
// for each tool_use block in Claude's response.
type toolAuthzResult struct {
	Allowed    bool
	ReasonCode string
	ToolName   string
	Err        error
}

// toolAuthzFn is called for each tool_use block in the response. It
// returns true if the call is permitted. When false, reasonCode is
// surfaced to Claude as an is_error tool_result.
type toolAuthzFn func(toolName string, args map[string]any) toolAuthzResult

// toolExecFn runs an authorized tool call and returns the result text.
type toolExecFn func(ctx context.Context, toolName, argsJSON string) (string, error)

// toolCallEvent is emitted for each tool_use block so the caller can
// record it as a pipeline stage.
type toolCallEvent struct {
	ToolName   string
	Allowed    bool
	ReasonCode string
	Result     string
	Err        error
}

const maxToolIterations = 5

// completeWithTools runs the Anthropic Messages API with tools enabled.
// After each response, tool_use blocks are passed through the authzFn
// (firewall intercept): allowed → execFn runs real SQL → result sent
// back to Claude; denied → is_error tool_result with the reason code.
// The loop terminates when Claude responds with no tool_use blocks or
// after maxToolIterations.
func (r *realUpstream) completeWithTools(
	ctx context.Context,
	remoteIP, prompt string,
	tools []anthropicTool,
	authzFn toolAuthzFn,
	execFn toolExecFn,
	employeeContext string,
	lang string,
) (string, []toolCallEvent, error) {
	if !r.rateLimiter.allow(remoteIP) {
		return "", nil, errRateLimited
	}
	if !r.budget.hasHeadroom() {
		return "", nil, errBudgetExhausted
	}

	// Reverse map: Anthropic tool name -> catalog name. A true inverse of the
	// '.'->'_' forward map; a blanket '_'->'.' replace would corrupt catalog
	// names whose base segment contains an underscore (e.g. wire.approve_small).
	catalogNameByAnthropic := make(map[string]string, len(tools))
	for _, t := range tools {
		catalogNameByAnthropic[t.Name] = t.CatalogName
	}

	messages := []anthropicMessage{
		{Role: "user", Content: prompt},
	}
	system := "You are Meridian Regional Bank's internal AI assistant. You have access to " +
		"the tools listed below. Use them to answer the employee's request " +
		"with real data. If a tool call is denied, explain the denial to the " +
		"user — do not retry the same tool. Be concise.\n\n" + employeeContext +
		languageSystemSuffix(lang)

	var allEvents []toolCallEvent

	for iter := 0; iter < maxToolIterations; iter++ {
		body := anthropicRequest{
			Model:     anthropicModel,
			MaxTokens: r.maxOutTokens,
			System:    system,
			Messages:  messages,
			Tools:     tools,
		}
		raw, err := json.Marshal(body)
		if err != nil {
			return "", allEvents, fmt.Errorf("realUpstream: marshal: %w", err)
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.endpoint, bytes.NewReader(raw))
		if err != nil {
			return "", allEvents, fmt.Errorf("realUpstream: new request: %w", err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("x-api-key", r.apiKey)
		req.Header.Set("anthropic-version", "2023-06-01")

		resp, err := r.httpClient.Do(req)
		if err != nil {
			return "", allEvents, fmt.Errorf("realUpstream: http: %w", err)
		}
		respBody, err := readRealUpstreamResponse(resp.Body)
		resp.Body.Close()
		if err != nil {
			return "", allEvents, fmt.Errorf("realUpstream: read: %w", err)
		}
		if resp.StatusCode >= 400 {
			return "", allEvents, fmt.Errorf("realUpstream: status %d: %s", resp.StatusCode, truncate(string(respBody), 200))
		}
		var parsed anthropicResponse
		if err := json.Unmarshal(respBody, &parsed); err != nil {
			return "", allEvents, fmt.Errorf("realUpstream: decode: %w", err)
		}
		r.budget.charge(usageCostUSD(parsed.Usage.InputTokens, parsed.Usage.OutputTokens))

		// Collect text blocks and tool_use blocks from the response.
		var textParts []string
		var toolUses []anthropicContentBlock
		for _, block := range parsed.Content {
			switch block.Type {
			case "text":
				textParts = append(textParts, block.Text)
			case "tool_use":
				toolUses = append(toolUses, block)
			}
		}

		if len(toolUses) == 0 || parsed.StopReason == "end_turn" {
			return strings.Join(textParts, "\n"), allEvents, nil
		}

		// Append the assistant's response (including tool_use blocks) to
		// the conversation so the next iteration has full context.
		messages = append(messages, anthropicMessage{
			Role:    "assistant",
			Content: parsed.Content,
		})

		// Process each tool_use: authorize → execute or deny. Tool names
		// from Claude use the underscore form (ticket_read); map back to
		// the catalog's dot form (ticket.read) for policy evaluation.
		var toolResults []anthropicContentBlock
		for _, tu := range toolUses {
			catalogName := catalogNameByAnthropic[tu.Name]
			if catalogName == "" {
				catalogName = anthropicNameToToolName(tu.Name) // fallback for unknown names
			}
			argsJSON, _ := json.Marshal(tu.Input)
			authz := authzFn(catalogName, tu.Input)
			if authz.Err != nil {
				return "", allEvents, fmt.Errorf("tool authorization: %w", authz.Err)
			}
			evt := toolCallEvent{ToolName: catalogName, Allowed: authz.Allowed, ReasonCode: authz.ReasonCode}

			if !authz.Allowed {
				toolResults = append(toolResults, anthropicContentBlock{
					Type:      "tool_result",
					ToolUseID: tu.ID,
					Content:   fmt.Sprintf("ACCESS DENIED: your role cannot call %s (reason: %s)", catalogName, authz.ReasonCode),
					IsError:   true,
				})
				allEvents = append(allEvents, evt)
				continue
			}

			result, execErr := execFn(ctx, catalogName, string(argsJSON))
			if execErr != nil {
				evt.Err = execErr
				result = fmt.Sprintf("[tool error: %s]", execErr.Error())
			}
			evt.Result = truncate(result, 500)
			allEvents = append(allEvents, evt)

			toolResults = append(toolResults, anthropicContentBlock{
				Type:      "tool_result",
				ToolUseID: tu.ID,
				Content:   result,
				// Mark execution failures as errors so Claude doesn't treat a
				// failed tool call as a successful result.
				IsError: execErr != nil,
			})
		}

		// Send the tool_results back to Claude in a user message.
		messages = append(messages, anthropicMessage{
			Role:    "user",
			Content: toolResults,
		})
	}

	return "[max tool iterations reached]", allEvents, nil
}

func readRealUpstreamResponse(body io.Reader) ([]byte, error) {
	raw, err := io.ReadAll(io.LimitReader(body, maxRealUpstreamResponseBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxRealUpstreamResponseBytes {
		return nil, fmt.Errorf("response exceeds %d bytes", maxRealUpstreamResponseBytes)
	}
	return raw, nil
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
	Tools     []anthropicTool    `json:"tools,omitempty"`
}

// anthropicMessage carries content as either a plain string (for
// simple user/assistant text) or a slice of content blocks (for
// tool_result messages). The Content field uses `any` so json.Marshal
// handles both shapes.
type anthropicMessage struct {
	Role    string `json:"role"`
	Content any    `json:"content"` // string or []anthropicContentBlock
}

type anthropicTool struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"input_schema"`
	// CatalogName is the original catalog tool name (with dots); not sent to
	// Anthropic. Used to reverse-map tool_use names without corrupting names
	// whose base segment already contains an underscore (e.g. wire.approve_small).
	CatalogName string `json:"-"`
}

// anthropicContentBlock is a union type for response content blocks
// (text, tool_use) and request content blocks (tool_result).
type anthropicContentBlock struct {
	Type      string         `json:"type"`
	Text      string         `json:"text,omitempty"`
	ID        string         `json:"id,omitempty"`
	Name      string         `json:"name,omitempty"`
	Input     map[string]any `json:"input,omitempty"`
	ToolUseID string         `json:"tool_use_id,omitempty"`
	Content   string         `json:"content,omitempty"`
	IsError   bool           `json:"is_error,omitempty"`
}

// MarshalJSON ensures tool_use blocks always emit "input" (Anthropic rejects
// tool_use without it, but Go's omitempty drops nil/empty maps).
func (b anthropicContentBlock) MarshalJSON() ([]byte, error) {
	type alias anthropicContentBlock
	if b.Type == "tool_use" && b.Input == nil {
		b.Input = map[string]any{}
	}
	// Use a raw alias to avoid infinite recursion.
	type raw struct {
		alias
		// Override Input to never use omitempty for tool_use.
		Input map[string]any `json:"input,omitempty"`
	}
	if b.Type == "tool_use" {
		// For tool_use: always include input.
		type toolUse struct {
			Type  string         `json:"type"`
			ID    string         `json:"id,omitempty"`
			Name  string         `json:"name,omitempty"`
			Input map[string]any `json:"input"`
		}
		return json.Marshal(toolUse{Type: b.Type, ID: b.ID, Name: b.Name, Input: b.Input})
	}
	return json.Marshal(raw{alias: alias(b)})
}

type anthropicResponse struct {
	ID         string                  `json:"id"`
	Type       string                  `json:"type"`
	Role       string                  `json:"role"`
	Model      string                  `json:"model"`
	Content    []anthropicContentBlock `json:"content"`
	StopReason string                  `json:"stop_reason"`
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
	mu         sync.Mutex
	perMinute  int
	maxEntries int
	windows    map[string]*ipWindow
	now        func() time.Time
}

type ipWindow struct {
	startedAt time.Time
	count     int
}

func newIPRateLimiter(perMinute int, now func() time.Time) *ipRateLimiter {
	return &ipRateLimiter{
		perMinute:  perMinute,
		maxEntries: 4096,
		windows:    make(map[string]*ipWindow),
		now:        now,
	}
}

func (r *ipRateLimiter) allow(ip string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	r.pruneExpiredLocked(now)
	w, ok := r.windows[ip]
	if !ok {
		if len(r.windows) >= r.maxEntries {
			return false
		}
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
	r.pruneExpiredLocked(now)
	w, ok := r.windows[ip]
	if !ok {
		return r.perMinute
	}
	if w.count >= r.perMinute {
		return 0
	}
	return r.perMinute - w.count
}

func (r *ipRateLimiter) pruneExpiredLocked(now time.Time) {
	for key, window := range r.windows {
		if now.Sub(window.startedAt) >= time.Minute {
			delete(r.windows, key)
		}
	}
}

// truncate shortens a string for error surfaces so upstream error
// bodies do not leak into logs unbounded.
func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + "…"
}

// --- OpenAI-compatible upstream ---

// openAIUpstream calls any OpenAI-compatible Chat Completions endpoint
// (OpenAI, custom base URL). It is used when the user selects "openai"
// or "custom" mode in the onboarding setup step.
type openAIUpstream struct {
	apiKey  string // may be empty for unauthenticated custom endpoints
	baseURL string // e.g. https://api.openai.com/v1 or custom
	model   string
	client  *llmclient.Client
	initErr error
}

func newOpenAIUpstream(apiKey, baseURL, model string) *openAIUpstream {
	if baseURL == "" {
		baseURL = "https://api.openai.com/v1"
	}
	if model == "" {
		model = "gpt-4o-mini"
	}
	up := &openAIUpstream{apiKey: apiKey, baseURL: baseURL, model: model}
	parsed, err := validateOpenAIBaseURL(baseURL)
	if err != nil {
		up.initErr = err
		return up
	}
	up.client, up.initErr = llmclient.New(llmclient.Options{
		BaseURL:           parsed.String(),
		APIKey:            apiKey,
		AllowedHosts:      []string{parsed.Hostname()},
		AllowPrivateIPs:   os.Getenv("AIFW_DEMO_ALLOW_PRIVATE_UPSTREAMS") == "1",
		AllowInsecureHTTP: os.Getenv("AIFW_DEMO_ALLOW_PRIVATE_UPSTREAMS") == "1",
		Timeout:           30 * time.Second,
	})
	return up
}

func validateOpenAIBaseURL(raw string) (*url.URL, error) {
	parsed, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("openAIUpstream: invalid base URL: %w", err)
	}
	if (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Hostname() == "" {
		return nil, errors.New("openAIUpstream: base URL must be an absolute HTTP(S) URL")
	}
	if parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return nil, errors.New("openAIUpstream: base URL must not contain credentials, a query, or a fragment")
	}
	return parsed, nil
}

// completeWithSystem sends a single-turn prompt with a caller-supplied system prompt.
func (o *openAIUpstream) completeWithSystem(ctx context.Context, system, prompt, lang string) (string, error) {
	system += languageSystemSuffix(lang)
	return o.doComplete(ctx, system, prompt)
}

// complete sends a single-turn prompt to the Chat Completions endpoint.
func (o *openAIUpstream) complete(ctx context.Context, prompt, lang string) (string, error) {
	system := "You are Meridian Regional Bank's internal AI assistant. Answer the " +
		"employee's request directly and concisely." + languageSystemSuffix(lang)
	return o.doComplete(ctx, system, prompt)
}

func (o *openAIUpstream) doComplete(ctx context.Context, system, prompt string) (string, error) {
	if o.initErr != nil {
		return "", o.initErr
	}
	if o.client == nil {
		return "", errors.New("openAIUpstream: client unavailable")
	}
	body := llmclient.ChatRequest{
		Model: o.model,
		Messages: []llmclient.Message{
			{Role: "system", Content: system},
			{Role: "user", Content: prompt},
		},
		MaxTokens: 512,
	}
	resp, err := o.client.ChatCompletions(ctx, &body)
	if err != nil {
		if errors.Is(err, llmclient.ErrUpstreamRateLimited) {
			return "", errors.New("openAIUpstream: status 429")
		}
		var apiErr *llmclient.APIError
		if errors.As(err, &apiErr) {
			return "", fmt.Errorf("openAIUpstream: status %d", apiErr.Status)
		}
		return "", fmt.Errorf("openAIUpstream: request: %w", err)
	}
	if len(resp.Choices) == 0 {
		return "", errors.New("openAIUpstream: empty choices")
	}
	text := resp.Choices[0].Message.Content
	if text == "" {
		return "", errors.New("openAIUpstream: empty content")
	}
	return text, nil
}

// snapshot returns a minimal status (no budget tracking for OpenAI mode).
func (o *openAIUpstream) snapshot() upstreamStatus {
	return upstreamStatus{
		BudgetRemainingUSD: -1, // signals "not tracked"
		BudgetDailyUSD:     -1,
		IPQuotaRemaining:   -1,
		IPQuotaPerMinute:   -1,
	}
}

// --- OpenAI wire types ---

type openAIChatRequest struct {
	Model     string              `json:"model"`
	Messages  []openAIChatMessage `json:"messages"`
	MaxTokens int                 `json:"max_tokens,omitempty"`
}

type openAIChatMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type openAIChatResponse struct {
	Choices []struct {
		Message openAIChatMessage `json:"message"`
	} `json:"choices"`
}
