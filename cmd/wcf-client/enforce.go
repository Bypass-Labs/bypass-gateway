// enforce.go — client-side policy enforcement using the gateway's role-based
// policy language. Roles ARE policies. The admin configures enforcement via
// mode (block/monitor/shadow), models_allow, pii_policy, topics_deny, etc.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	neturl "net/url"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode"
)

// ClientRole mirrors adminRoleDTO from the gateway — same policy language
// the admin manages via the Roles & Policies views.
type ClientRole struct {
	Name        string   `json:"name"`
	Sensitive   bool     `json:"sensitive"`
	ToolsAllow  []string `json:"tools_allow"`
	ToolsDeny   []string `json:"tools_deny"`
	ScopesAllow []string `json:"scopes_allow"`
	ScopesDeny  []string `json:"scopes_deny"`
	TopicsDeny  []string `json:"topics_deny"`
	ModelsAllow []string `json:"models_allow"`
	TokensDay   int      `json:"tokens_per_day"`
	RPM         int      `json:"requests_per_minute"`
	PIIPolicy   string   `json:"pii_policy"` // block, redact, log, ""
	Mode        string   `json:"mode"`       // block, monitor, shadow, ""
}

// PolicyEnforcer evaluates requests against the org's role-based policies.
type PolicyEnforcer struct {
	mu           sync.RWMutex
	roles        []ClientRole
	synced       bool
	syncError    string
	lastSyncedAt time.Time
	cfg          *Config
	stopCh       chan struct{}
	stopOnce     sync.Once
}

type PolicyEnforcerStatus struct {
	Ready        bool
	SyncError    string
	LastSyncedAt time.Time
}

// NewPolicyEnforcer creates an enforcer that syncs roles from the gateway.
func NewPolicyEnforcer(cfg *Config) *PolicyEnforcer {
	return &PolicyEnforcer{
		cfg:    cfg,
		stopCh: make(chan struct{}),
	}
}

// Start begins periodic policy sync. Call after enrollment.
func (pe *PolicyEnforcer) Start() {
	pe.syncOnce()
	goSafe("policy_sync", pe.syncLoop)
}

// Stop halts the sync loop.
func (pe *PolicyEnforcer) Stop() {
	pe.stopOnce.Do(func() { close(pe.stopCh) })
}

// Policies returns the current role list (for the dashboard).
func (pe *PolicyEnforcer) Policies() []ClientRole {
	pe.mu.RLock()
	defer pe.mu.RUnlock()
	out := make([]ClientRole, len(pe.roles))
	copy(out, pe.roles)
	return out
}

// Status returns one coherent snapshot of policy synchronization state.
func (pe *PolicyEnforcer) Status() PolicyEnforcerStatus {
	pe.mu.RLock()
	defer pe.mu.RUnlock()
	return PolicyEnforcerStatus{
		Ready:        pe.synced,
		SyncError:    pe.syncError,
		LastSyncedAt: pe.lastSyncedAt,
	}
}

func (pe *PolicyEnforcer) recordSyncFailure(err error) {
	pe.mu.Lock()
	pe.syncError = err.Error()
	pe.mu.Unlock()
	slog.Warn("policy_sync_failed", "err", err)
}

// policySyncInterval is how often the client polls the gateway for policy
// changes. Kept short so an admin's rule/mode change propagates to agents
// within seconds rather than up to a minute.
const policySyncInterval = 15 * time.Second

const maxPolicyResponseBytes = 1 << 20

func (pe *PolicyEnforcer) syncLoop() {
	ticker := time.NewTicker(policySyncInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			pe.syncOnce()
		case <-pe.stopCh:
			return
		}
	}
}

func (pe *PolicyEnforcer) syncOnce() {
	snap := pe.cfg.Snapshot()
	if snap.Mode != "org" || snap.TenantURL == "" || snap.AppID == "" || snap.DeviceID == "" {
		pe.recordSyncFailure(errors.New("organization enrollment is incomplete"))
		return
	}
	// Include device_id so the gateway can return only the assigned role.
	// Escape query values — a space in a Windows username or an '&' would
	// otherwise corrupt the URL and make policy sync silently fail.
	q := neturl.Values{}
	q.Set("app_id", snap.AppID)
	q.Set("device_id", snap.DeviceID)
	baseURL, err := normalizeRemoteGatewayURL(snap.TenantURL)
	if err != nil {
		pe.recordSyncFailure(fmt.Errorf("invalid gateway URL: %w", err))
		return
	}
	url := baseURL + "/api/client/policies?" + q.Encode()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	// Use the refresh-aware client: org auth tokens expire hourly, so a bare
	// request would 401 and — without a refresh — policy sync would silently
	// freeze, leaving the agent on stale policy that never updates. On 401 this
	// refreshes the token and retries. Failures are logged at Warn so a broken
	// sync is visible, not swallowed.
	resp, err := doClientRequestWithRefresh(ctx, pe.cfg, http.MethodGet, url, nil, "")
	if err != nil {
		pe.recordSyncFailure(fmt.Errorf("request policies: %w", err))
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		pe.recordSyncFailure(fmt.Errorf("policy endpoint returned HTTP %d", resp.StatusCode))
		return
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxPolicyResponseBytes+1))
	if err != nil {
		pe.recordSyncFailure(fmt.Errorf("read policy response: %w", err))
		return
	}
	if len(raw) > maxPolicyResponseBytes {
		pe.recordSyncFailure(fmt.Errorf("policy response exceeds %d bytes", maxPolicyResponseBytes))
		return
	}
	var body struct {
		Policies []ClientRole `json:"policies"`
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&body); err != nil {
		pe.recordSyncFailure(fmt.Errorf("decode policy response: %w", err))
		return
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		pe.recordSyncFailure(fmt.Errorf("decode trailing policy data: %w", err))
		return
	}
	if err := validateClientRoles(body.Policies); err != nil {
		pe.recordSyncFailure(fmt.Errorf("validate policies: %w", err))
		return
	}
	pe.mu.Lock()
	pe.roles = body.Policies
	pe.synced = true
	pe.syncError = ""
	pe.lastSyncedAt = time.Now()
	pe.mu.Unlock()
	slog.Debug("policy_synced", "count", len(body.Policies))
}

func validateClientRoles(roles []ClientRole) error {
	if len(roles) > 256 {
		return fmt.Errorf("too many policies: %d", len(roles))
	}
	seen := make(map[string]struct{}, len(roles))
	for i := range roles {
		role := &roles[i]
		role.Name = strings.TrimSpace(role.Name)
		if role.Name == "" || len([]rune(role.Name)) > 128 || containsControl(role.Name) {
			return fmt.Errorf("policy %d has an invalid name", i)
		}
		if _, duplicate := seen[role.Name]; duplicate {
			return fmt.Errorf("duplicate policy name %q", role.Name)
		}
		seen[role.Name] = struct{}{}
		switch role.Mode {
		case "", "block", "monitor", "shadow":
		default:
			return fmt.Errorf("policy %q has invalid mode %q", role.Name, role.Mode)
		}
		switch role.PIIPolicy {
		case "", "block", "redact", "log":
		default:
			return fmt.Errorf("policy %q has invalid pii_policy %q", role.Name, role.PIIPolicy)
		}
		if role.TokensDay < 0 || role.TokensDay > 1_000_000_000 || role.RPM < 0 || role.RPM > 10_000_000 {
			return fmt.Errorf("policy %q has invalid budget", role.Name)
		}
		for _, list := range []struct {
			name   string
			values []string
		}{
			{name: "tools_allow", values: role.ToolsAllow},
			{name: "tools_deny", values: role.ToolsDeny},
			{name: "scopes_allow", values: role.ScopesAllow},
			{name: "scopes_deny", values: role.ScopesDeny},
			{name: "topics_deny", values: role.TopicsDeny},
			{name: "models_allow", values: role.ModelsAllow},
		} {
			if len(list.values) > 256 {
				return fmt.Errorf("policy %q has too many %s entries", role.Name, list.name)
			}
			for _, value := range list.values {
				if strings.TrimSpace(value) == "" || len([]rune(value)) > 256 || containsControl(value) {
					return fmt.Errorf("policy %q has an invalid %s entry", role.Name, list.name)
				}
				if list.name == "models_allow" && strings.Contains(strings.TrimSuffix(value, "*"), "*") {
					return fmt.Errorf("policy %q has an invalid model pattern", role.Name)
				}
			}
		}
	}
	return nil
}

func containsControl(value string) bool {
	for _, r := range value {
		if unicode.IsControl(r) {
			return true
		}
	}
	return false
}

// BlockVerdict is returned when a request is blocked by a policy.
type BlockVerdict struct {
	Blocked bool   `json:"blocked"`
	Mode    string `json:"mode"`   // block, monitor, shadow
	Rule    string `json:"rule"`   // role name
	Reason  string `json:"reason"` // human-readable reason
	Type    string `json:"type"`   // "model_denied", "pii_blocked"
	Label   string `json:"label"`  // e.g. role name, "SSN"
	Redact  string `json:"redact"` // redacted match for PII
}

// EvaluateProvider checks if a request to a given host/provider/model is blocked
// by any role with mode=block that restricts models. models_allow is a GLOBAL
// allowlist — ClientRole carries no per-provider field, so a role that lists
// models permits only those models regardless of which AI host is targeted.
// path is the request path, used to avoid blocking non-chat endpoints that
// legitimately carry no model.
func (pe *PolicyEnforcer) EvaluateProvider(host, provider, model, path string) *BlockVerdict {
	pe.mu.RLock()
	defer pe.mu.RUnlock()
	if pe.cfg != nil && !pe.synced {
		return policySyncUnavailableVerdict()
	}
	// Enforcing roles take precedence. Empty/unknown modes fail closed, matching
	// the gateway's enforcement adapter; monitor and shadow only observe.
	if verdict := evaluateProviderRoles(pe.roles, func(mode string) bool {
		return mode != "monitor" && mode != "shadow"
	}, model, path, true); verdict != nil {
		return verdict
	}
	if verdict := evaluateProviderRoles(pe.roles, func(mode string) bool { return mode == "monitor" }, model, path, false); verdict != nil {
		return verdict
	}
	return evaluateProviderRoles(pe.roles, func(mode string) bool { return mode == "shadow" }, model, path, false)
}

func evaluateProviderRoles(roles []ClientRole, include func(string) bool, model, path string, blocked bool) *BlockVerdict {
	// Union-of-allows across all applicable roles: a model permitted by ANY
	// model-restricting role is allowed. The previous per-role short-circuit
	// blocked on the FIRST role that didn't list the model, making the verdict
	// order-dependent when a device carried more than one such role.
	haveModelRule := false
	firstRuleName, firstMode := "", ""
	for _, r := range roles {
		if !include(r.Mode) || len(r.ModelsAllow) == 0 {
			continue
		}
		if !haveModelRule {
			firstRuleName = r.Name
			firstMode = r.Mode
		}
		haveModelRule = true

		if model == "" {
			// Non-conversation endpoints (model listing, embeddings, file/audio
			// uploads) legitimately carry no model — never block those. Empty
			// model on a chat path can't match any allowlist, so it stays blocked.
			continue
		}
		for _, m := range r.ModelsAllow {
			if matchModel(m, model) {
				return nil // allowed by at least one role
			}
		}
	}

	if !haveModelRule {
		return nil // no model-restricting role applies
	}
	// A model rule exists but nothing allowed this model.
	if model == "" {
		if !isConversationPath(path) {
			return nil // non-chat endpoint without a model — not subject to the allowlist
		}
		slog.Debug("policy_block_undetermined_model", "role", firstRuleName)
		return &BlockVerdict{
			Blocked: blocked, Mode: normalizedClientPolicyMode(firstMode), Rule: firstRuleName,
			Reason: "Model not allowed by policy (model undetermined — fail-closed)",
			Type:   "model_denied", Label: firstRuleName,
		}
	}
	return &BlockVerdict{
		Blocked: blocked, Mode: normalizedClientPolicyMode(firstMode), Rule: firstRuleName,
		Reason: "Model " + model + " not allowed by any policy role",
		Type:   "model_denied", Label: firstRuleName,
	}
}

// EvaluateContent checks if request body contains PII or sensitive content,
// based on roles with pii_policy=block.
func (pe *PolicyEnforcer) EvaluateContent(body string) *BlockVerdict {
	pe.mu.RLock()
	defer pe.mu.RUnlock()
	if pe.cfg != nil && !pe.synced {
		return policySyncUnavailableVerdict()
	}
	detection := detectClientPII(body)
	if detection == nil {
		return nil
	}
	if role := firstClientPIIRole(pe.roles, func(mode string) bool { return mode != "monitor" && mode != "shadow" }); role != nil {
		return clientPIIVerdict(*role, detection, true)
	}
	if role := firstClientPIIRole(pe.roles, func(mode string) bool { return mode == "monitor" }); role != nil {
		return clientPIIVerdict(*role, detection, false)
	}
	if role := firstClientPIIRole(pe.roles, func(mode string) bool { return mode == "shadow" }); role != nil {
		return clientPIIVerdict(*role, detection, false)
	}
	return nil
}

type clientPIIDetection struct {
	label  string
	redact string
}

func detectClientPII(body string) *clientPIIDetection {
	if match := findSSN(body); match != "" {
		return &clientPIIDetection{label: "SSN", redact: redactSSN(match)}
	}
	if match := findCreditCard(body); match != "" {
		return &clientPIIDetection{label: "Credit Card", redact: redactCard(match)}
	}
	if match := findAPIKey(body); match != "" {
		return &clientPIIDetection{label: "API Key", redact: redactKey(match)}
	}
	return nil
}

func firstClientPIIRole(roles []ClientRole, include func(string) bool) *ClientRole {
	for i := range roles {
		if roles[i].PIIPolicy == "block" && include(roles[i].Mode) {
			return &roles[i]
		}
	}
	return nil
}

func clientPIIVerdict(role ClientRole, detection *clientPIIDetection, blocked bool) *BlockVerdict {
	action := "Observed"
	if blocked {
		action = "Blocked"
	}
	return &BlockVerdict{
		Blocked: blocked,
		Mode:    normalizedClientPolicyMode(role.Mode),
		Rule:    role.Name,
		Type:    "pii_blocked",
		Reason:  action + ": " + detection.label + " detected (pii_policy: block, role: " + role.Name + ")",
		Label:   detection.label,
		Redact:  detection.redact,
	}
}

func normalizedClientPolicyMode(mode string) string {
	if mode == "monitor" || mode == "shadow" {
		return mode
	}
	return "block"
}

func policySyncUnavailableVerdict() *BlockVerdict {
	return &BlockVerdict{
		Blocked: true,
		Mode:    "block",
		Rule:    "policy-sync",
		Type:    "policy_unavailable",
		Label:   "Policy unavailable",
		Reason:  "Organization policy has not been synchronized; request denied to prevent an uninspected bypass",
	}
}

// --- Pattern matching (PII detection, implements pii_policy: block) ---

// SSN: 3-2-4 digits with dashes or spaces.
var ssnPattern = regexp.MustCompile(`\b(\d{3}[-\s]\d{2}[-\s]\d{4})\b`)

func findSSN(text string) string {
	m := ssnPattern.FindString(text)
	if m == "" {
		return ""
	}
	digits := extractDigits(m)
	if len(digits) != 9 {
		return ""
	}
	if digits[:3] == "000" || digits[3:5] == "00" || digits[5:] == "0000" {
		return ""
	}
	return m
}

func redactSSN(ssn string) string {
	digits := extractDigits(ssn)
	if len(digits) < 4 {
		return "***-**-****"
	}
	return "***-**-" + digits[len(digits)-4:]
}

// Credit card: 13-19 digit sequences that pass Luhn.
var cardPattern = regexp.MustCompile(`\b(\d[ -]?){13,19}\b`)

func findCreditCard(text string) string {
	matches := cardPattern.FindAllString(text, 10)
	for _, m := range matches {
		digits := extractDigits(m)
		if len(digits) >= 13 && len(digits) <= 19 && luhnCheck(digits) {
			return m
		}
	}
	return ""
}

func luhnCheck(digits string) bool {
	sum := 0
	alt := false
	for i := len(digits) - 1; i >= 0; i-- {
		n := int(digits[i] - '0')
		if alt {
			n *= 2
			if n > 9 {
				n -= 9
			}
		}
		sum += n
		alt = !alt
	}
	return sum%10 == 0
}

func redactCard(card string) string {
	digits := extractDigits(card)
	if len(digits) < 4 {
		return "****"
	}
	return "****-****-****-" + digits[len(digits)-4:]
}

// API keys: common patterns.
var apiKeyPatterns = []*regexp.Regexp{
	regexp.MustCompile(`sk-ant-[a-zA-Z0-9_-]{20,}`),               // Anthropic (sk-ant-...; dashes/underscores)
	regexp.MustCompile(`sk-[a-zA-Z0-9]{20,}`),                     // OpenAI (classic sk-...)
	regexp.MustCompile(`AKIA[0-9A-Z]{16}`),                        // AWS access key
	regexp.MustCompile(`ghp_[a-zA-Z0-9]{36}`),                     // GitHub PAT
	regexp.MustCompile(`gho_[a-zA-Z0-9]{36}`),                     // GitHub OAuth
	regexp.MustCompile(`glpat-[a-zA-Z0-9\-_]{20,}`),               // GitLab PAT
	regexp.MustCompile(`xoxb-[0-9]{10,}-[0-9]{10,}-[a-zA-Z0-9]+`), // Slack bot
	regexp.MustCompile(`AIza[a-zA-Z0-9_\-]{35}`),                  // Google API key
	regexp.MustCompile(`-----BEGIN (RSA |EC )?PRIVATE KEY-----`),  // Private keys
}

func findAPIKey(text string) string {
	for _, re := range apiKeyPatterns {
		if m := re.FindString(text); m != "" {
			return m
		}
	}
	return ""
}

func redactKey(key string) string {
	if len(key) <= 8 {
		return "****"
	}
	return key[:4] + "..." + key[len(key)-4:]
}

// matchModel checks if a model name matches a pattern (supports trailing *).
func matchModel(pattern, model string) bool {
	if pattern == "" || model == "" {
		return false
	}
	pattern = strings.ToLower(pattern)
	model = strings.ToLower(model)
	if strings.HasSuffix(pattern, "*") {
		return strings.HasPrefix(model, pattern[:len(pattern)-1])
	}
	return pattern == model
}

func extractDigits(s string) string {
	var b strings.Builder
	for _, r := range s {
		if unicode.IsDigit(r) {
			b.WriteRune(r)
		}
	}
	return b.String()
}
