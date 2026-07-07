// enforce.go — client-side policy enforcement using the gateway's role-based
// policy language. Roles ARE policies. The admin configures enforcement via
// mode (block/monitor/shadow), models_allow, pii_policy, topics_deny, etc.
package main

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	neturl "net/url"
	"os"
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
	mu       sync.RWMutex
	roles    []ClientRole
	cfg      *Config
	stopCh   chan struct{}
	stopOnce sync.Once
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

// policySyncInterval is how often the client polls the gateway for policy
// changes. Kept short so an admin's rule/mode change propagates to agents
// within seconds rather than up to a minute.
const policySyncInterval = 15 * time.Second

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
	if snap.Mode != "org" || snap.TenantURL == "" || snap.AppID == "" {
		return
	}
	// Include device_id so the gateway can return only the assigned role.
	hostname, _ := os.Hostname()
	username := os.Getenv("USER")
	if username == "" {
		username = os.Getenv("USERNAME")
	}
	deviceID := hostname + "/" + username
	// Escape query values — a space in a Windows username or an '&' would
	// otherwise corrupt the URL and make policy sync silently fail.
	q := neturl.Values{}
	q.Set("app_id", snap.AppID)
	q.Set("device_id", deviceID)
	url := strings.TrimRight(snap.TenantURL, "/") + "/api/client/policies?" + q.Encode()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	// Use the refresh-aware client: org auth tokens expire hourly, so a bare
	// request would 401 and — without a refresh — policy sync would silently
	// freeze, leaving the agent on stale policy that never updates. On 401 this
	// refreshes the token and retries. Failures are logged at Warn so a broken
	// sync is visible, not swallowed.
	resp, err := doClientRequestWithRefresh(ctx, pe.cfg, http.MethodGet, url, nil, "")
	if err != nil {
		slog.Warn("policy_sync_error", "err", err)
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		slog.Warn("policy_sync_status", "status", resp.StatusCode)
		return
	}
	var body struct {
		Policies []ClientRole `json:"policies"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		slog.Debug("policy_sync_decode_error", "err", err)
		return
	}
	pe.mu.Lock()
	pe.roles = body.Policies
	pe.mu.Unlock()
	slog.Debug("policy_synced", "count", len(body.Policies))
}

// BlockVerdict is returned when a request is blocked by a policy.
type BlockVerdict struct {
	Blocked bool   `json:"blocked"`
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
	// Union-of-allows across all applicable roles: a model permitted by ANY
	// model-restricting role is allowed. The previous per-role short-circuit
	// blocked on the FIRST role that didn't list the model, making the verdict
	// order-dependent when a device carried more than one such role.
	haveModelRule := false
	firstRuleName := ""
	for _, r := range pe.roles {
		if r.Mode != "block" || len(r.ModelsAllow) == 0 {
			continue
		}
		if !haveModelRule {
			firstRuleName = r.Name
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
			Blocked: true, Rule: firstRuleName,
			Reason: "Model not allowed by policy (model undetermined — fail-closed)",
			Type:   "model_denied", Label: firstRuleName,
		}
	}
	return &BlockVerdict{
		Blocked: true, Rule: firstRuleName,
		Reason: "Model " + model + " not allowed by any policy role",
		Type:   "model_denied", Label: firstRuleName,
	}
}

// EvaluateContent checks if request body contains PII or sensitive content,
// based on roles with pii_policy=block.
func (pe *PolicyEnforcer) EvaluateContent(body string) *BlockVerdict {
	pe.mu.RLock()
	defer pe.mu.RUnlock()
	for _, r := range pe.roles {
		if r.PIIPolicy != "block" {
			continue
		}
		// PII detection: SSN
		if m := findSSN(body); m != "" {
			return &BlockVerdict{
				Blocked: true, Rule: r.Name, Type: "pii_blocked",
				Reason: "Blocked: SSN detected (pii_policy: block, role: " + r.Name + ")",
				Label:  "SSN", Redact: redactSSN(m),
			}
		}
		// PII detection: credit card
		if m := findCreditCard(body); m != "" {
			return &BlockVerdict{
				Blocked: true, Rule: r.Name, Type: "pii_blocked",
				Reason: "Blocked: credit card number detected (pii_policy: block, role: " + r.Name + ")",
				Label:  "Credit Card", Redact: redactCard(m),
			}
		}
		// PII detection: API keys / secrets
		if m := findAPIKey(body); m != "" {
			return &BlockVerdict{
				Blocked: true, Rule: r.Name, Type: "pii_blocked",
				Reason: "Blocked: API key or secret detected (pii_policy: block, role: " + r.Name + ")",
				Label:  "API Key", Redact: redactKey(m),
			}
		}
		// One role with pii_policy=block is enough to trigger scanning.
		break
	}
	return nil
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
