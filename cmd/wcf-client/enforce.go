// enforce.go — client-side policy enforcement (provider blocks + content DLP).
package main

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode"
)

// EnforcementPolicy mirrors the gateway's OrgPolicy for client-side use.
type EnforcementPolicy struct {
	ID          string `json:"id"`
	Type        string `json:"type"` // "block_provider" or "block_content"
	Enabled     bool   `json:"enabled"`
	Provider    string `json:"provider,omitempty"`
	Host        string `json:"host,omitempty"`
	Model       string `json:"model,omitempty"`
	ContentRule string `json:"content_rule,omitempty"`
	Pattern     string `json:"pattern,omitempty"`
	Label       string `json:"label,omitempty"`
}

// PolicyEnforcer evaluates requests against org policies.
type PolicyEnforcer struct {
	mu       sync.RWMutex
	policies []EnforcementPolicy
	cfg      *Config
	stopCh   chan struct{}
}

// NewPolicyEnforcer creates an enforcer that syncs policies from the gateway.
func NewPolicyEnforcer(cfg *Config) *PolicyEnforcer {
	return &PolicyEnforcer{
		cfg:    cfg,
		stopCh: make(chan struct{}),
	}
}

// Start begins periodic policy sync. Call after enrollment.
func (pe *PolicyEnforcer) Start() {
	pe.syncOnce()
	go pe.syncLoop()
}

// Stop halts the sync loop.
func (pe *PolicyEnforcer) Stop() {
	close(pe.stopCh)
}

// Policies returns the current policy list (for the dashboard).
func (pe *PolicyEnforcer) Policies() []EnforcementPolicy {
	pe.mu.RLock()
	defer pe.mu.RUnlock()
	out := make([]EnforcementPolicy, len(pe.policies))
	copy(out, pe.policies)
	return out
}

func (pe *PolicyEnforcer) syncLoop() {
	ticker := time.NewTicker(60 * time.Second)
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
	if !pe.cfg.IsOrg() || pe.cfg.TenantURL == "" || pe.cfg.AppID == "" {
		return
	}
	url := strings.TrimRight(pe.cfg.TenantURL, "/") + "/api/client/policies?app_id=" + pe.cfg.AppID
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		slog.Debug("policy_sync_error", "err", err)
		return
	}
	if pe.cfg.AuthToken != "" {
		req.Header.Set("Authorization", "Bearer "+pe.cfg.AuthToken)
	}
	resp, err := directTransport.RoundTrip(req)
	if err != nil {
		slog.Debug("policy_sync_error", "err", err)
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		slog.Debug("policy_sync_status", "status", resp.StatusCode)
		return
	}
	var body struct {
		Policies []EnforcementPolicy `json:"policies"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		slog.Debug("policy_sync_decode_error", "err", err)
		return
	}
	pe.mu.Lock()
	pe.policies = body.Policies
	pe.mu.Unlock()
	slog.Debug("policy_synced", "count", len(body.Policies))
}

// BlockVerdict is returned when a request is blocked by a policy.
type BlockVerdict struct {
	Blocked bool   `json:"blocked"`
	Rule    string `json:"rule"`   // policy ID
	Reason  string `json:"reason"` // human-readable reason
	Type    string `json:"type"`   // "provider" or "content"
	Label   string `json:"label"`  // e.g. "Anthropic", "SSN"
	Redact  string `json:"redact"` // redacted match for content DLP
}

// EvaluateProvider checks if a request to a given host/provider/model is blocked.
func (pe *PolicyEnforcer) EvaluateProvider(host, provider, model string) *BlockVerdict {
	pe.mu.RLock()
	defer pe.mu.RUnlock()
	for _, p := range pe.policies {
		if p.Type != "block_provider" || !p.Enabled {
			continue
		}
		if p.Host != "" && !strings.EqualFold(p.Host, host) {
			continue
		}
		if p.Provider != "" && !strings.EqualFold(p.Provider, provider) {
			continue
		}
		if p.Model != "" && !matchModel(p.Model, model) {
			continue
		}
		// At least one field must match (not all empty).
		if p.Host == "" && p.Provider == "" && p.Model == "" {
			continue
		}
		return &BlockVerdict{
			Blocked: true,
			Rule:    p.ID,
			Reason:  "Blocked by org policy: " + p.Provider + " " + p.Host,
			Type:    "provider",
			Label:   p.Provider,
		}
	}
	return nil
}

// EvaluateContent checks if request body contains blocked content patterns.
func (pe *PolicyEnforcer) EvaluateContent(body string) *BlockVerdict {
	pe.mu.RLock()
	defer pe.mu.RUnlock()
	for _, p := range pe.policies {
		if p.Type != "block_content" || !p.Enabled {
			continue
		}
		switch p.ContentRule {
		case "ssn":
			if m := findSSN(body); m != "" {
				return &BlockVerdict{
					Blocked: true, Rule: p.ID, Type: "content",
					Reason: "Blocked: SSN detected in request",
					Label:  "SSN", Redact: redactSSN(m),
				}
			}
		case "credit_card":
			if m := findCreditCard(body); m != "" {
				return &BlockVerdict{
					Blocked: true, Rule: p.ID, Type: "content",
					Reason: "Blocked: credit card number detected",
					Label:  "Credit Card", Redact: redactCard(m),
				}
			}
		case "api_key":
			if m := findAPIKey(body); m != "" {
				return &BlockVerdict{
					Blocked: true, Rule: p.ID, Type: "content",
					Reason: "Blocked: API key or secret detected",
					Label:  "API Key", Redact: redactKey(m),
				}
			}
		case "custom":
			if p.Pattern != "" {
				re, err := regexp.Compile(p.Pattern)
				if err != nil {
					continue
				}
				if m := re.FindString(body); m != "" {
					return &BlockVerdict{
						Blocked: true, Rule: p.ID, Type: "content",
						Reason: "Blocked: content matches custom rule",
						Label:  p.Label, Redact: "***",
					}
				}
			}
		}
	}
	return nil
}

// --- Pattern matching ---

// SSN: 3-2-4 digits with dashes or spaces.
var ssnPattern = regexp.MustCompile(`\b(\d{3}[-\s]\d{2}[-\s]\d{4})\b`)

func findSSN(text string) string {
	m := ssnPattern.FindString(text)
	if m == "" {
		return ""
	}
	// Filter out obvious non-SSNs (all zeros, starts with 9xx, 000, etc.)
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
	return "***-**-" + digits[5:]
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
	regexp.MustCompile(`sk-[a-zA-Z0-9]{20,}`),                     // OpenAI / Anthropic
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
