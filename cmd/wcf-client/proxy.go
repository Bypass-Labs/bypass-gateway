// proxy.go — local HTTP proxy that intercepts AI-bound traffic.
package main

import (
	"bufio"
	"bytes"
	"compress/flate"
	"compress/gzip"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	neturl "net/url"
	"os"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/aifw/aifw/internal/applicationpolicy"
	"github.com/andybalholm/brotli"
	"github.com/google/uuid"
	"github.com/klauspost/compress/zstd"
)

// Known AI API hostnames whose traffic should be routed through the gateway.
var aiHosts = map[string]bool{
	"api.openai.com":                    true,
	"api.anthropic.com":                 true,
	"generativelanguage.googleapis.com": true,
	"api.cohere.ai":                     true,
	"api.mistral.ai":                    true,
	"api.groq.com":                      true,
	"api.x.ai":                          true,
	"grok.com":                          true,
	"openrouter.ai":                     true,
	"api.openrouter.ai":                 true,
	"api.perplexity.ai":                 true,
	"api.deepseek.com":                  true,
	"api.poe.com":                       true,
	"api.moonshot.ai":                   true,
	"chatgpt.com":                       true,
	"claude.ai":                         true,
}

// productionControlPlaneHosts are the fixed first-party origins a user must
// be able to reach to sign in, recover an account, onboard, or replace a stale
// enrollment. Keep this list deliberately narrow: these hosts bypass the data
// plane even while an enrolled client is fail-closed without a usable policy.
var productionControlPlaneHosts = []string{
	"gateway.webcook.app", // Retained for existing enrollments during the hostname transition.
	"gateway.bypasslabs.ai",
}

// aiProviders maps AI hosts to display names for the dashboard.
var aiProviders = map[string]string{
	"api.openai.com":                    "OpenAI",
	"api.anthropic.com":                 "Anthropic",
	"generativelanguage.googleapis.com": "Google AI",
	"api.cohere.ai":                     "Cohere",
	"api.mistral.ai":                    "Mistral",
	"api.groq.com":                      "Groq",
	"api.x.ai":                          "xAI",
	"grok.com":                          "Grok",
	"openrouter.ai":                     "OpenRouter",
	"api.openrouter.ai":                 "OpenRouter",
	"api.perplexity.ai":                 "Perplexity",
	"api.deepseek.com":                  "DeepSeek",
	"api.poe.com":                       "Poe",
	"api.moonshot.ai":                   "Kimi",
	"chatgpt.com":                       "ChatGPT",
	"claude.ai":                         "Claude",
	"bridge.claudeusercontent.com":      "Claude",
}

// opaqueCONNECTDomains use TLS for a protocol or trust model that is not
// compatible with local HTTP interception. They still traverse WCF and are
// retained as successful CONNECT metadata in full-capture modes.
var opaqueCONNECTDomains = []string{
	"ls.apple.com",
	"mtalk.google.com",
}

// pacScript builds the default selective proxy auto-config (PAC). Organization
// policy may instead request full application coverage through
// pacScriptForPolicy. WinINET fetches this from AutoConfigURL. Proxied traffic
// is intentionally fail-closed (no "; DIRECT" fallback) so it cannot silently
// bypass inspection while the proxy is down.
func pacScript(proxyAddr string) string {
	hosts := make([]string, 0, len(aiHosts))
	for h := range aiHosts {
		hosts = append(hosts, h)
	}
	return pacScriptForDomains(proxyAddr, hosts)
}

func pacScriptForDomains(proxyAddr string, domains []string) string {
	return pacScriptForPolicy(proxyAddr, domains, nil, false)
}

func pacScriptForPolicy(proxyAddr string, domains, infrastructure []string, fullCoverage bool) string {
	return pacScriptForRoutingPolicy(proxyAddr, domains, infrastructure, nil, fullCoverage)
}

func pacScriptForRoutingPolicy(
	proxyAddr string,
	domains, infrastructure []string,
	exclusions []clientTrafficExclusion,
	fullCoverage bool,
) string {
	seen := make(map[string]struct{}, len(domains))
	hosts := make([]string, 0, len(domains))
	for _, raw := range domains {
		host, err := applicationpolicy.NormalizeHost(raw)
		if err != nil {
			continue
		}
		if _, duplicate := seen[host]; duplicate {
			continue
		}
		seen[host] = struct{}{}
		hosts = append(hosts, host)
	}
	sort.Strings(hosts) // deterministic output

	var conds strings.Builder
	for i, h := range hosts {
		if i > 0 {
			conds.WriteString(" ||\n      ")
		}
		conds.WriteString(`host == "` + h + `" || dnsDomainIs(host, ".` + h + `")`)
	}
	infraSeen := make(map[string]struct{}, len(infrastructure))
	infraHosts := make([]string, 0, len(infrastructure))
	for _, raw := range infrastructure {
		host := strings.ToLower(strings.Trim(strings.TrimSpace(raw), "[]"))
		if host == "" {
			continue
		}
		if host != "::1" && host != "localhost" {
			if normalized, err := applicationpolicy.NormalizeHost(host); err == nil {
				host = normalized
			} else if net.ParseIP(host) == nil {
				continue
			}
		}
		if _, duplicate := infraSeen[host]; duplicate {
			continue
		}
		infraSeen[host] = struct{}{}
		infraHosts = append(infraHosts, host)
	}
	sort.Strings(infraHosts)
	var bypass strings.Builder
	for i, host := range infraHosts {
		if i > 0 {
			bypass.WriteString(" || ")
		}
		bypass.WriteString(`host == "` + host + `"`)
	}
	bypassClause := ""
	if bypass.Len() > 0 {
		bypassClause = "  if (" + bypass.String() + ") {\n    return \"DIRECT\";\n  }\n"
	}
	exclusionList := append([]clientTrafficExclusion(nil), exclusions...)
	sort.Slice(exclusionList, func(i, j int) bool {
		if exclusionList[i].Type != exclusionList[j].Type {
			return exclusionList[i].Type < exclusionList[j].Type
		}
		return exclusionList[i].Value < exclusionList[j].Value
	})
	seenExclusions := make(map[string]struct{}, len(exclusionList))
	var exclusionConditions strings.Builder
	hasPathExclusion := false
	hasRegexExclusion := false
	for _, exclusion := range exclusionList {
		typ := strings.TrimSpace(exclusion.Type)
		value := strings.TrimSpace(exclusion.Value)
		if value == "" {
			continue
		}
		key := typ + "\x00" + value
		if _, duplicate := seenExclusions[key]; duplicate {
			continue
		}
		var condition string
		switch typ {
		case "host":
			host, err := applicationpolicy.NormalizeHost(value)
			if err != nil {
				continue
			}
			literal, _ := json.Marshal(host)
			condition = "host == " + string(literal) + " || dnsDomainIs(host, \"." + host + "\")"
		case "path":
			hasPathExclusion = true
			literal, _ := json.Marshal(value)
			condition = "path.indexOf(" + string(literal) + ") >= 0"
		case "contains":
			literal, _ := json.Marshal(value)
			condition = "url.indexOf(" + string(literal) + ") >= 0"
		case "regex":
			hasRegexExclusion = true
			literal, _ := json.Marshal(value)
			condition = "wcfRegexMatch(" + string(literal) + ", url)"
		default:
			continue
		}
		seenExclusions[key] = struct{}{}
		if exclusionConditions.Len() > 0 {
			exclusionConditions.WriteString(" ||\n      ")
		}
		exclusionConditions.WriteString(condition)
	}
	pathSetup := ""
	if hasPathExclusion {
		pathSetup = "  var pathStart = url.indexOf(\"://\");\n" +
			"  pathStart = url.indexOf(\"/\", pathStart < 0 ? 0 : pathStart + 3);\n" +
			"  var pathEnd = url.length;\n" +
			"  var queryStart = url.indexOf(\"?\", pathStart < 0 ? 0 : pathStart);\n" +
			"  var fragmentStart = url.indexOf(\"#\", pathStart < 0 ? 0 : pathStart);\n" +
			"  if (queryStart >= 0 && queryStart < pathEnd) pathEnd = queryStart;\n" +
			"  if (fragmentStart >= 0 && fragmentStart < pathEnd) pathEnd = fragmentStart;\n" +
			"  var path = pathStart < 0 ? \"/\" : url.substring(pathStart, pathEnd);\n"
	}
	regexHelper := ""
	if hasRegexExclusion {
		// A malformed expression must never abort FindProxyForURL. Returning
		// false means the exclusion does not apply, so full coverage below
		// returns PROXY (the fail-closed routing result).
		regexHelper = `function wcfRegexMatch(pattern, value) {
  try {
    return new RegExp(pattern).test(value);
  } catch (error) {
    return false;
  }
}
`
	}
	exclusionClause := ""
	if exclusionConditions.Len() > 0 {
		exclusionClause = "  if (" + exclusionConditions.String() + ") {\n    return \"DIRECT\";\n  }\n"
	}
	fullCoverageClause := ""
	if fullCoverage {
		fullCoverageClause = "  if (url.substring(0, 5) == \"http:\" || url.substring(0, 6) == \"https:\" || " +
			"url.substring(0, 3) == \"ws:\" || url.substring(0, 4) == \"wss:\") {\n    return \"PROXY " + proxyAddr + "\";\n  }\n"
	}
	domainClause := ""
	if conds.Len() > 0 {
		domainClause = `  if (` + conds.String() + `) {
    return "PROXY ` + proxyAddr + `";
  }
`
	}

	return regexHelper + `function FindProxyForURL(url, host) {
  host = host.toLowerCase();
	while (host.length > 0 && host.charAt(host.length - 1) == ".") {
		host = host.substring(0, host.length - 1);
	}
` + pathSetup + bypassClause + exclusionClause + fullCoverageClause + domainClause + `  return "DIRECT";
}
`
}

// Proxy is a local HTTP proxy that intercepts AI-bound requests for local
// inspection and optional organization-policy enforcement.
type Proxy struct {
	cfg          *Config
	ca           *WFCA // nil = TLS inspection disabled (opaque tunnels)
	tlsInitError string
	quota        *roleQuotaManager
	server       *http.Server
	stats        ProxyStats
	reqLog       RequestLog
	providers    ProviderTracker
	timeline     HourlyTimeline
	activity     HourlyTimeline
	started      time.Time
	enforcer     atomic.Pointer[PolicyEnforcer] // nil when not in org mode; published/read concurrently
	update       atomic.Pointer[UpdateInfo]     // latest update-check result; nil until first check
}

// Enforcer returns the active policy enforcer, or nil. Safe for concurrent use.
func (p *Proxy) Enforcer() *PolicyEnforcer { return p.enforcer.Load() }

func (p *Proxy) systemProxyPolicy() systemProxyPolicy {
	if enforcer := p.Enforcer(); enforcer != nil {
		return enforcer.SystemProxyPolicy()
	}
	if p.cfg.IsGuest() {
		return systemProxyPolicy{TrafficMode: "all"}
	}
	return systemProxyPolicy{TrafficMode: "ai_only"}
}

// SetEnforcer publishes the policy enforcer for concurrent readers and stops
// any previously active sync loop.
func (p *Proxy) SetEnforcer(e *PolicyEnforcer) { p.ReplaceEnforcer(e) }

// ReplaceEnforcer publishes e and stops the previously active enforcer. The
// swap happens before Stop so new requests can never evaluate a stale tenant's
// policies while its background sync loop is winding down.
func (p *Proxy) ReplaceEnforcer(e *PolicyEnforcer) {
	previous := p.enforcer.Swap(e)
	if previous != nil && previous != e {
		previous.Stop()
	}
}

// ClearEnforcer removes and stops the active organization policy enforcer.
func (p *Proxy) ClearEnforcer() { p.ReplaceEnforcer(nil) }

// PolicyDomains returns the complete, normalized set of destinations that
// must be routed through the local proxy. Tenant-added applications become
// enforceable without requiring a desktop binary update.
func (p *Proxy) PolicyDomains() []string {
	domains := make([]string, 0, len(aiHosts)+16)
	for host := range aiHosts {
		domains = append(domains, host)
	}
	if enforcer := p.enforcer.Load(); enforcer != nil {
		domains = append(domains, enforcer.ApplicationDomains()...)
	}
	seen := make(map[string]struct{}, len(domains))
	out := make([]string, 0, len(domains))
	for _, raw := range domains {
		host, err := applicationpolicy.NormalizeHost(raw)
		if err != nil {
			continue
		}
		if _, duplicate := seen[host]; duplicate {
			continue
		}
		seen[host] = struct{}{}
		out = append(out, host)
	}
	sort.Strings(out)
	return out
}

func (p *Proxy) RequiresFullApplicationCoverage() bool {
	enforcer := p.enforcer.Load()
	return enforcer != nil && enforcer.RequiresFullApplicationCoverage()
}

// RequiresFullInterceptionScope reports whether every web destination (not just
// AI hosts) must be routed to the proxy. True when the application mode forces
// full coverage OR the admin selected a broad traffic-routing mode (all /
// all_plus_exclusions). The PAC uses this so the OS actually sends the wider
// traffic to the proxy; isAIHost then decides per-host interception.
func (p *Proxy) RequiresFullInterceptionScope() bool {
	if p.RequiresFullApplicationCoverage() {
		return true
	}
	switch p.trafficMode() {
	case "all", "all_plus_exclusions":
		return true
	}
	return false
}

// InfrastructureDomains bypass application enforcement so Allowlist cannot
// cut off policy refresh, token rotation, telemetry, or the local dashboard.
func (p *Proxy) InfrastructureDomains() []string {
	snap := p.cfg.Snapshot()
	domains := []string{"localhost", "127.0.0.1", "::1"}
	domains = append(domains, productionControlPlaneHosts...)
	for _, raw := range []string{snap.GatewayURL, snap.TenantURL} {
		if parsed, err := neturl.Parse(raw); err == nil && parsed.Hostname() != "" {
			domains = append(domains, parsed.Hostname())
		}
	}
	for _, addr := range []string{snap.DashboardAddr, snap.ProxyAddr} {
		if host := hostOnly(addr); host != "" {
			domains = append(domains, host)
		}
	}
	if base, err := downloadBase(); err == nil {
		if parsed, parseErr := neturl.Parse(base); parseErr == nil && parsed.Hostname() != "" {
			domains = append(domains, parsed.Hostname())
		}
	}
	seen := make(map[string]struct{}, len(domains))
	out := make([]string, 0, len(domains))
	for _, raw := range domains {
		host := strings.ToLower(strings.Trim(strings.TrimSpace(raw), "[]"))
		if host == "" {
			continue
		}
		if _, duplicate := seen[host]; duplicate {
			continue
		}
		seen[host] = struct{}{}
		out = append(out, host)
	}
	sort.Strings(out)
	return out
}

// trafficMode returns the admin-selected routing posture for this client's OS
// (all | ai_only | all_plus_exclusions). Absent => ai_only.
func (p *Proxy) trafficMode() string {
	if enforcer := p.enforcer.Load(); enforcer != nil {
		return enforcer.TrafficMode()
	}
	if p.cfg.IsGuest() {
		return "all"
	}
	return "ai_only"
}

// isExcludedHost reports whether a host is on the client-side exclusion list used
// by the all_plus_exclusions routing mode. Infrastructure domains (gateway,
// dashboard, update host, localhost) are always excluded by the caller. Host
// exclusion matching is suffix-based so a signed parent domain also
// covers its subdomains. URL/path/regex exclusions are evaluated by the PAC,
// before traffic reaches the proxy.
func (p *Proxy) isExcludedHost(candidate string) bool {
	for _, exclusion := range p.trafficExclusions() {
		if exclusion.Type != "host" {
			continue
		}
		host := strings.TrimSuffix(strings.ToLower(strings.Trim(strings.TrimSpace(exclusion.Value), "[]")), ".")
		if host == "" {
			continue
		}
		if candidate == host || strings.HasSuffix(candidate, "."+host) {
			return true
		}
	}
	return false
}

// trafficExclusions returns the signed per-OS carve-outs used under
// all_plus_exclusions.
func (p *Proxy) trafficExclusions() []clientTrafficExclusion {
	if p.trafficMode() != "all_plus_exclusions" {
		return nil
	}
	if enforcer := p.enforcer.Load(); enforcer != nil {
		return enforcer.TrafficExclusions()
	}
	return nil
}

// isAIHost reports whether a host is within the gateway's interception scope for
// this request. Beyond the AI catalog, the admin-selected traffic-routing mode
// widens the scope: "all" routes every web destination through the gateway,
// "all_plus_exclusions" routes everything except operator-excluded hosts, and
// "ai_only" (default) limits interception to AI/policy destinations. Application
// mode allowlist/monitor still forces full coverage independently.
func (p *Proxy) isAIHost(rawHost string) bool {
	candidate := strings.TrimSuffix(strings.ToLower(strings.Trim(strings.TrimSpace(rawHost), "[]")), ".")
	for _, infrastructure := range p.InfrastructureDomains() {
		if candidate == infrastructure {
			return false
		}
	}
	switch p.trafficMode() {
	case "all":
		return candidate != ""
	case "all_plus_exclusions":
		return candidate != "" && !p.isExcludedHost(candidate)
	}
	if p.RequiresFullApplicationCoverage() {
		return candidate != ""
	}
	host, err := applicationpolicy.NormalizeHost(candidate)
	if err != nil {
		return false
	}
	for _, domain := range p.PolicyDomains() {
		if host == domain || strings.HasSuffix(host, "."+domain) {
			return true
		}
	}
	return false
}

func (p *Proxy) providerForHost(rawHost string) string {
	host, err := applicationpolicy.NormalizeHost(rawHost)
	if err != nil {
		return ""
	}
	bestDomain, provider := "", ""
	for domain, name := range aiProviders {
		if (host == domain || strings.HasSuffix(host, "."+domain)) && len(domain) > len(bestDomain) {
			bestDomain, provider = domain, name
		}
	}
	if provider != "" {
		return provider
	}
	if enforcer := p.enforcer.Load(); enforcer != nil {
		return enforcer.applicationID(host)
	}
	return ""
}

// isRoleQuotaDestination limits role budgets to known AI providers and
// applications in the signed tenant inventory. Full-coverage policy modes
// inspect unknown web destinations too, but a prompt-shaped payload on an
// unrelated site must never consume an AI role budget.
func (p *Proxy) isRoleQuotaDestination(rawHost string) bool {
	return p.providerForHost(rawHost) != ""
}

// Update returns the latest update-check result, or nil. Safe for concurrent use.
func (p *Proxy) Update() *UpdateInfo { return p.update.Load() }

// SetUpdate publishes the latest update-check result for concurrent readers.
func (p *Proxy) SetUpdate(u *UpdateInfo) { p.update.Store(u) }

// ProxyStats tracks request counters.
type ProxyStats struct {
	Proxied atomic.Int64
	Direct  atomic.Int64
	Blocked atomic.Int64
	Errors  atomic.Int64
	// Recorded counts completed entries retained by the effective local
	// capture scope.
	Recorded atomic.Int64
	// AIRequests counts completed requests for recognized providers or
	// tenant-managed applications. The transport counters above also include
	// policy-scope traffic, so they cannot be presented as AI activity.
	AIRequests atomic.Int64
	// Flagged counts policy-relevant AI generation or application-access
	// decisions. Raw support-resource blocks remain in captured traffic without
	// inflating the operator-facing flagged count.
	Flagged atomic.Int64
}

// ProxySnapshot is a JSON-serializable stats snapshot.
type ProxySnapshot struct {
	Proxied    int64 `json:"proxied"`
	Direct     int64 `json:"direct"`
	Blocked    int64 `json:"blocked"`
	Errors     int64 `json:"errors"`
	Recorded   int64 `json:"recorded_requests"`
	AIRequests int64 `json:"ai_requests"`
	Flagged    int64 `json:"flagged_requests"`
}

func (s *ProxyStats) Snapshot() ProxySnapshot {
	return ProxySnapshot{
		Proxied:    s.Proxied.Load(),
		Direct:     s.Direct.Load(),
		Blocked:    s.Blocked.Load(),
		Errors:     s.Errors.Load(),
		Recorded:   s.Recorded.Load(),
		AIRequests: s.AIRequests.Load(),
		Flagged:    s.Flagged.Load(),
	}
}

// RequestEntry records a single proxied/direct request for the dashboard.
type RequestEntry struct {
	HistoryMetadataOnly      bool                 `json:"history_metadata_only,omitempty"`
	logHandle                string               `json:"-"`
	Timestamp                time.Time            `json:"timestamp"`
	Host                     string               `json:"host"`
	Method                   string               `json:"method"`
	Path                     string               `json:"path"`
	Action                   string               `json:"action"` // "pending", "proxied", "direct", "blocked", "error"
	Provider                 string               `json:"provider,omitempty"`
	StatusCode               int                  `json:"status_code,omitempty"`
	DurationMs               int64                `json:"duration_ms,omitempty"`
	TTFBMs                   int64                `json:"ttfb_ms,omitempty"`
	BytesIn                  int64                `json:"bytes_in,omitempty"`
	Verdict                  string               `json:"verdict,omitempty"`
	Detection                string               `json:"detection,omitempty"`
	ContentHandling          string               `json:"content_handling,omitempty"`
	RedactionCount           int                  `json:"redaction_count,omitempty"`
	RedactionCategories      []string             `json:"redaction_categories,omitempty"`
	MatchedRules             []string             `json:"matched_rules,omitempty"`
	PolicyVersion            string               `json:"policy_version,omitempty"`
	BundleVersion            string               `json:"bundle_version,omitempty"`
	PolicyRole               string               `json:"policy_role,omitempty"`
	EvidenceProof            *clientEvidenceProof `json:"-"`
	RuleOutcomes             []PolicyRuleOutcome  `json:"rule_outcomes,omitempty"`
	ApplicationID            string               `json:"application_id,omitempty"`
	ApplicationIntent        string               `json:"application_intent,omitempty"`
	ApplicationDisposition   string               `json:"application_disposition,omitempty"`
	ApplicationReason        string               `json:"application_reason,omitempty"`
	ApplicationPolicyVersion string               `json:"application_policy_version,omitempty"`
	ShadowAI                 bool                 `json:"shadow_ai,omitempty"`
	ShadowAIReason           string               `json:"shadow_ai_reason,omitempty"`
	RequestID                string               `json:"request_id,omitempty"`
	Model                    string               `json:"model,omitempty"`
	RequestBody              string               `json:"request_body,omitempty"`
	ResponseBody             string               `json:"response_body,omitempty"`
	Streaming                bool                 `json:"streaming,omitempty"`

	// Parsed conversation fields.
	UserPrompt     string `json:"user_prompt,omitempty"`
	AIResponse     string `json:"ai_response,omitempty"`
	IsConversation bool   `json:"is_conversation,omitempty"`

	// Token usage from API response.
	InputTokens  int `json:"input_tokens,omitempty"`
	OutputTokens int `json:"output_tokens,omitempty"`
	TotalTokens  int `json:"total_tokens,omitempty"`
	// TokenUsageEstimated is true only when a supported browser transport did
	// not return usage and the visible counts were derived from captured text.
	TokenUsageEstimated bool `json:"token_usage_estimated,omitempty"`

	// Local budget evidence. QuotaTokensEstimated distinguishes provider
	// usage from the bounded fallback used by web-chat APIs that omit usage.
	QuotaRole            string `json:"quota_role,omitempty"`
	QuotaReason          string `json:"quota_reason,omitempty"`
	QuotaReasonCode      string `json:"quota_reason_code,omitempty"`
	QuotaRequestsPerMin  int    `json:"quota_requests_per_minute,omitempty"`
	QuotaTokensPerDay    int    `json:"quota_tokens_per_day,omitempty"`
	QuotaRetryAfterSecs  int64  `json:"quota_retry_after_seconds,omitempty"`
	QuotaTokensCharged   int    `json:"quota_tokens_charged,omitempty"`
	QuotaTokensEstimated bool   `json:"quota_tokens_estimated,omitempty"`

	// Full transaction detail (Charles Proxy parity).
	FullURL         string            `json:"full_url,omitempty"`
	QueryParams     map[string]string `json:"query_params,omitempty"`
	RequestHeaders  map[string]string `json:"request_headers,omitempty"`
	ResponseHeaders map[string]string `json:"response_headers,omitempty"`
	HTTPVersion     string            `json:"http_version,omitempty"`
	RemoteAddr      string            `json:"remote_addr,omitempty"`
	TLSVersion      string            `json:"tls_version,omitempty"`
	TLSCipher       string            `json:"tls_cipher,omitempty"`
	ReqHeaderSize   int64             `json:"req_header_size,omitempty"`
	ReqBodySize     int64             `json:"req_body_size,omitempty"`
	RespHeaderSize  int64             `json:"resp_header_size,omitempty"`
	RespBodySize    int64             `json:"resp_body_size,omitempty"`
}

type clientRoleBudgetEvidence struct {
	Role              string `json:"role"`
	ReasonCode        string `json:"reason_code"`
	RequestsPerMinute int    `json:"requests_per_minute,omitempty"`
	TokensPerDay      int    `json:"tokens_per_day,omitempty"`
	RetryAfterSeconds int64  `json:"retry_after_seconds,omitempty"`
}

func applyRoleQuotaBlockEvidence(entry *RequestEntry, quota roleQuotaPolicy, block *roleQuotaBlock) {
	if entry == nil || block == nil || block.Verdict == nil {
		return
	}
	entry.QuotaRole = quota.Role
	entry.QuotaReason = block.Verdict.Reason
	entry.QuotaReasonCode = block.Verdict.Type
	entry.QuotaRequestsPerMin = quota.RPM
	entry.QuotaTokensPerDay = quota.TokensPerDay
	entry.QuotaRetryAfterSecs = roundedUpSeconds(block.RetryAfter)
}

func usageRoleBudgetEvidence(entry RequestEntry) *clientRoleBudgetEvidence {
	if entry.Verdict != "block" || entry.QuotaRole == "" || entry.QuotaReasonCode == "" {
		return nil
	}
	return &clientRoleBudgetEvidence{
		Role:              entry.QuotaRole,
		ReasonCode:        entry.QuotaReasonCode,
		RequestsPerMinute: entry.QuotaRequestsPerMin,
		TokensPerDay:      entry.QuotaTokensPerDay,
		RetryAfterSeconds: entry.QuotaRetryAfterSecs,
	}
}

func applyClientRedaction(entry *RequestEntry, redaction *clientContentRedaction) {
	if entry == nil || redaction == nil || redaction.Summary.Count == 0 {
		return
	}
	entry.ContentHandling = "redacted"
	entry.RedactionCount = redaction.Summary.Count
	entry.RedactionCategories = append([]string(nil), redaction.Summary.Categories...)
	if entry.Detection == "" {
		entry.Detection = redaction.Description
	}
}

const maxBodyCapture = 256 * 1024 // 256 KB per request/response body (capture only)

// maxInspectedRequestBody bounds the body that the local proxy buffers for
// model extraction and DLP. The forwarding path must never allocate based on
// an untrusted Content-Length or an unbounded chunked request.
const maxInspectedRequestBody int64 = 4 * 1024 * 1024

var errRequestBodyTooLarge = errors.New("request body too large")

const maxRequestLog = 200

// RequestLog is a thread-safe ring buffer of recent requests.
type RequestLog struct {
	mu             sync.Mutex
	entries        []RequestEntry
	historyConfig  *Config
	historyPath    string
	historyScope   string
	historyTimer   *time.Timer
	historyWriteMu sync.Mutex
}

func (l *RequestLog) Add(e RequestEntry) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.addLocked(e)
}

func (l *RequestLog) addLocked(e RequestEntry) {
	l.syncHistoryScopeLocked()
	l.scheduleHistoryLocked()
	if len(l.entries) >= maxRequestLog {
		l.entries = l.entries[1:]
	}
	l.entries = append(l.entries, e)
}

// Begin publishes an in-flight request immediately so long-running streaming
// responses remain visible in the dashboard. The returned handle is local to
// the process and is never exposed in request telemetry.
func (l *RequestLog) Begin(e RequestEntry) string {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.syncHistoryScopeLocked()
	handle := l.historyScope + ":" + uuid.NewString()
	e.logHandle = handle
	l.addLocked(e)
	return handle
}

// Complete replaces an in-flight entry without changing its position in the
// recent-request ordering. If a busy log evicted the pending entry before the
// response completed, the final entry is appended so the result is not lost.
func (l *RequestLog) Complete(handle string, e RequestEntry) {
	e.logHandle = handle
	l.mu.Lock()
	defer l.mu.Unlock()
	l.syncHistoryScopeLocked()
	if l.historyConfig != nil && !strings.HasPrefix(handle, l.historyScope+":") {
		return
	}
	l.scheduleHistoryLocked()
	for i := len(l.entries) - 1; i >= 0; i-- {
		if handle != "" && l.entries[i].logHandle == handle {
			l.entries[i] = e
			return
		}
	}
	l.addLocked(e)
}

// Recent returns up to n most recent entries, newest first.
func (l *RequestLog) Recent(n int) []RequestEntry {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.syncHistoryScopeLocked()
	total := len(l.entries)
	if n > total {
		n = total
	}
	out := make([]RequestEntry, n)
	for i := 0; i < n; i++ {
		out[i] = l.entries[total-1-i]
	}
	return out
}

// ProviderEntry tracks per-provider usage stats.
type ProviderEntry struct {
	Name     string    `json:"name"`
	Host     string    `json:"host"`
	Requests int64     `json:"requests"`
	Errors   int64     `json:"errors"`
	LastSeen time.Time `json:"last_seen"`
}

// ProviderTracker aggregates stats per AI provider.
type ProviderTracker struct {
	mu    sync.Mutex
	stats map[string]*ProviderEntry
}

func (t *ProviderTracker) Track(host, name string, isError bool) {
	name = strings.TrimSpace(name)
	if name == "" {
		return
	}
	key := strings.ToLower(name)
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.stats == nil {
		t.stats = make(map[string]*ProviderEntry)
	}
	e, ok := t.stats[key]
	if !ok {
		e = &ProviderEntry{Name: name, Host: host}
		t.stats[key] = e
	} else if e.Host == "" && host != "" {
		e.Host = host
	}
	e.Requests++
	e.LastSeen = time.Now()
	if isError {
		e.Errors++
	}
}

// MarkError annotates a request that was already counted when dispatch began.
// Plain HTTP requests are tracked before local enforcement so blocked requests
// remain visible; an upstream failure must not increment the request twice.
func (t *ProviderTracker) MarkError(host, name string) {
	name = strings.TrimSpace(name)
	if name == "" {
		return
	}
	key := strings.ToLower(name)
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.stats == nil {
		t.stats = make(map[string]*ProviderEntry)
	}
	e, ok := t.stats[key]
	if !ok {
		e = &ProviderEntry{Name: name, Host: host}
		t.stats[key] = e
	}
	e.Errors++
	e.LastSeen = time.Now()
}

func (t *ProviderTracker) Breakdown() []ProviderEntry {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := make([]ProviderEntry, 0, len(t.stats))
	for _, e := range t.stats {
		out = append(out, *e)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Requests != out[j].Requests {
			return out[i].Requests > out[j].Requests
		}
		return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name)
	})
	return out
}

// TimelineBucket is a single hour in the activity timeline.
type TimelineBucket struct {
	Hour  time.Time `json:"hour"`
	Count int64     `json:"count"`
}

// HourlyTimeline tracks request volume per hour for the last 24 hours.
type HourlyTimeline struct {
	mu      sync.Mutex
	buckets [24]int64
	baseTs  time.Time // start of the hour for buckets[0]
}

func (h *HourlyTimeline) Record() {
	h.mu.Lock()
	defer h.mu.Unlock()
	now := time.Now().UTC()
	currentHour := now.Truncate(time.Hour)

	if h.baseTs.IsZero() {
		h.baseTs = currentHour.Add(-23 * time.Hour)
	}

	// Advance the base if needed, zeroing expired buckets.
	for currentHour.Sub(h.baseTs) >= 24*time.Hour {
		// Shift: drop oldest bucket, add a new zero bucket.
		copy(h.buckets[:], h.buckets[1:])
		h.buckets[23] = 0
		h.baseTs = h.baseTs.Add(time.Hour)
	}

	idx := int(currentHour.Sub(h.baseTs) / time.Hour)
	if idx >= 0 && idx < 24 {
		h.buckets[idx]++
	}
}

func (h *HourlyTimeline) Buckets() []TimelineBucket {
	h.mu.Lock()
	defer h.mu.Unlock()
	now := time.Now().UTC()
	currentHour := now.Truncate(time.Hour)

	if h.baseTs.IsZero() {
		h.baseTs = currentHour.Add(-23 * time.Hour)
	}

	// Advance stale buckets.
	for currentHour.Sub(h.baseTs) >= 24*time.Hour {
		copy(h.buckets[:], h.buckets[1:])
		h.buckets[23] = 0
		h.baseTs = h.baseTs.Add(time.Hour)
	}

	out := make([]TimelineBucket, 24)
	for i := 0; i < 24; i++ {
		out[i] = TimelineBucket{
			Hour:  h.baseTs.Add(time.Duration(i) * time.Hour),
			Count: h.buckets[i],
		}
	}
	return out
}

// directTransport is used for upstream forwarding. It MUST NOT use the
// ambient proxy (HTTPS_PROXY) because WCF sets that to point at itself,
// which would cause a self-loop. Proxy: nil means "connect directly."
var directTransport = &http.Transport{
	Proxy:                 nil,
	TLSHandshakeTimeout:   10 * time.Second,
	ResponseHeaderTimeout: 30 * time.Second,
	MaxIdleConns:          100,
	IdleConnTimeout:       90 * time.Second,
	// DisableCompression prevents the Transport from transparently
	// decompressing gzip/deflate responses. Without this, the transport
	// may auto-decompress the body while leaving Content-Encoding: gzip
	// in the headers — the client then tries to gunzip plaintext.
	DisableCompression: true,
	// Force HTTP/1.1 to upstream — disable HTTP/2 negotiation. The MITM
	// speaks HTTP/1.1 to the client, so relaying an HTTP/2 response
	// requires h2→h1 framing conversion (Content-Length, Transfer-Encoding,
	// etc.) which causes subtle mismatches. Using HTTP/1.1 end-to-end
	// means the upstream response is already properly framed.
	TLSNextProto: make(map[string]func(authority string, c *tls.Conn) http.RoundTripper),
}

// NewProxy creates a new local proxy bound to cfg.ProxyAddr.
func NewProxy(cfg *Config, ca *WFCA) *Proxy {
	snap := cfg.Snapshot()
	p := &Proxy{cfg: cfg, ca: ca, quota: newRoleQuotaManager(cfg.roleQuotaStatePath()), started: time.Now()}
	p.reqLog.initHistory(cfg)
	for _, entry := range p.reqLog.entries {
		p.recordCompletedDashboardActivity(entry)
	}
	p.server = &http.Server{
		Addr:              safeProxyListenAddr(snap.ProxyAddr),
		Handler:           p,
		ReadHeaderTimeout: 10 * time.Second,
	}
	return p
}

// TLSEnabled reports whether TLS interception is available.
func (p *Proxy) TLSEnabled() bool { return p.ca != nil }

// SetTLSInitializationError records why the local inspection CA could not load.
// It is called during startup before the proxy and dashboard begin serving.
func (p *Proxy) SetTLSInitializationError(err error) {
	if err != nil {
		p.tlsInitError = err.Error()
	}
}

func (p *Proxy) TLSInitializationError() string { return p.tlsInitError }

// Uptime returns how long the proxy has been running.
func (p *Proxy) Uptime() time.Duration { return time.Since(p.started) }

// RecentRequests returns up to n most recent request log entries.
func (p *Proxy) RecentRequests(n int) []RequestEntry { return p.reqLog.Recent(n) }

func isProviderSupportTrafficPath(path string) bool {
	lowerPath := strings.ToLower(strings.TrimSpace(path))
	if cut := strings.IndexAny(lowerPath, "?#"); cut >= 0 {
		lowerPath = lowerPath[:cut]
	}
	for _, marker := range []string{
		"/_/bardchatui/jserror",
		"/generate_204",
		"/ces/v1/rgstr",
	} {
		if strings.Contains(lowerPath, marker) {
			return true
		}
	}
	return false
}

func generationUsageRelevant(entry RequestEntry) bool {
	if isProviderSupportTrafficPath(entry.Path) || isNonGenerationMutationPath(strings.ToLower(entry.Path)) {
		return false
	}
	method := strings.ToUpper(strings.TrimSpace(entry.Method))
	switch method {
	case "", http.MethodPost, http.MethodPut, http.MethodPatch, "WEBSOCKET":
	default:
		return false
	}
	if entry.IsConversation || captureProtocolForPath(entry.Path) != "" ||
		strings.TrimSpace(entry.UserPrompt) != "" || len(entry.RuleOutcomes) != 0 ||
		strings.TrimSpace(entry.QuotaReasonCode) != "" {
		return true
	}
	return entry.InputTokens > 0 || entry.OutputTokens > 0 || entry.TotalTokens > 0
}

func applicationAccessUsageRelevant(entry RequestEntry) bool {
	if entry.Action != "blocked" {
		return false
	}
	// An unlisted destination has no provider identity, so its explicit policy
	// decision is the only durable application evidence. For known providers,
	// retain the CONNECT-level access decision while suppressing the many
	// provider support-resource requests that fail behind the same decision.
	return strings.TrimSpace(entry.Provider) == "" || strings.EqualFold(entry.Method, http.MethodConnect)
}

// usageReportRelevant prevents provider support resources and broad local
// capture scopes from turning network requests into organization AI usage.
func usageReportRelevant(entry RequestEntry) bool {
	return generationUsageRelevant(entry) || applicationAccessUsageRelevant(entry)
}

// dashboardRequestRelevant follows the effective local capture scope. Guest
// mode retains every routed web request. Organization mode retains exactly the
// destinations selected by the signed administrator policy.
func (p *Proxy) dashboardRequestRelevant(entry RequestEntry) bool {
	return usageReportRelevant(entry) || p.isAIHost(entry.Host)
}

func (p *Proxy) recordCompletedDashboardActivity(entry RequestEntry) {
	p.stats.Recorded.Add(1)
	if strings.TrimSpace(entry.Provider) != "" && usageReportRelevant(entry) {
		p.stats.AIRequests.Add(1)
	}
	if usageReportRelevant(entry) && (strings.TrimSpace(entry.Verdict) != "" ||
		strings.TrimSpace(entry.Detection) != "" || len(entry.MatchedRules) != 0 || len(entry.RuleOutcomes) != 0) {
		p.stats.Flagged.Add(1)
	}
}

func (p *Proxy) recordDashboardRequest(entry RequestEntry) {
	entry.MatchedRules = currentUsageMatchedRules(entry)
	classifyShadowAIRequest(&entry)
	if !p.dashboardRequestRelevant(entry) {
		return
	}
	p.reqLog.Add(entry)
	p.activity.Record()
	p.recordCompletedDashboardActivity(entry)
}

func (p *Proxy) beginDashboardRequest(entry RequestEntry) string {
	entry.MatchedRules = currentUsageMatchedRules(entry)
	classifyShadowAIRequest(&entry)
	if !p.dashboardRequestRelevant(entry) {
		return ""
	}
	p.activity.Record()
	return p.reqLog.Begin(entry)
}

func (p *Proxy) completeDashboardRequest(handle string, entry RequestEntry) {
	entry.MatchedRules = currentUsageMatchedRules(entry)
	classifyShadowAIRequest(&entry)
	if handle == "" {
		p.recordDashboardRequest(entry)
		return
	}
	p.reqLog.Complete(handle, entry)
	p.recordCompletedDashboardActivity(entry)
}

// ProviderBreakdown returns per-provider usage stats sorted by request count.
func (p *Proxy) ProviderBreakdown() []ProviderEntry { return p.providers.Breakdown() }

// TimelineBuckets returns 24 hourly buckets of locally recorded activity.
func (p *Proxy) TimelineBuckets() []TimelineBucket { return p.activity.Buckets() }

// Start begins accepting connections. Blocks until the server is shut down.
func (p *Proxy) Start() error {
	slog.Info("proxy_listening", "addr", p.server.Addr)
	err := p.server.ListenAndServe()
	if err == http.ErrServerClosed {
		return nil
	}
	return err
}

func (p *Proxy) prebind() (net.Listener, error) {
	return net.Listen("tcp", p.server.Addr)
}

func (p *Proxy) serve(listener net.Listener) error {
	slog.Info("proxy_listening", "addr", listener.Addr().String())
	err := p.server.Serve(listener)
	if err == http.ErrServerClosed {
		return nil
	}
	return err
}

// Shutdown gracefully stops the proxy.
func (p *Proxy) Shutdown(ctx context.Context) error {
	err := p.server.Shutdown(ctx)
	return errors.Join(err, p.reqLog.flushHistory())
}

// goSafe runs fn in a goroutine with panic recovery. Background goroutines run
// OUTSIDE net/http's per-request recover boundary, so an unhandled panic in one
// would crash the whole process — which leaves the system proxy pointed at a
// now-dead localhost port and cuts all internet on the machine. Recovering here
// keeps a background failure from becoming a machine-wide outage.
func goSafe(task string, fn func()) {
	go func() {
		defer func() {
			if r := recover(); r != nil {
				slog.Error("goroutine_panic_recovered", "task", task, "panic", r)
			}
		}()
		fn()
	}()
}

// reportUsageAsync sends recognized AI activity and explicit policy blocks to
// the gateway in the background. Successful unrelated proxy traffic is never
// usage telemetry. Only fires in org mode when a TenantURL is configured.
const (
	clientUsageSchemaVersion         = 2
	maxUsageFallbackBodyRunes        = 8192
	unlistedApplicationUsageProvider = "unlisted-application"
	shadowAIUsageProvider            = "Shadow AI"
	shadowAIUnregisteredReason       = "unregistered_ai_application"
)

// usageFallbackBody retains the client-captured wire body only when the
// protocol-specific extractor could not produce the structured Activity
// field. Keeping this as a bounded fallback avoids duplicating every prompt
// and response in usage telemetry while still making parser gaps diagnosable.
func usageFallbackBody(body, extracted string) (string, bool) {
	if strings.TrimSpace(extracted) != "" || strings.TrimSpace(body) == "" {
		return "", false
	}
	runes := []rune(body)
	if len(runes) <= maxUsageFallbackBodyRunes {
		return body, false
	}
	return string(runes[:maxUsageFallbackBodyRunes]), true
}

// classifyShadowAIRequest promotes only structured generation traffic from an
// otherwise unknown destination. Broad routing modes decrypt many ordinary web
// requests; a host visit, a JSON response, or a prompt-shaped field on its own
// must never become organization AI telemetry.
func classifyShadowAIRequest(entry *RequestEntry) {
	if entry == nil || strings.TrimSpace(entry.Provider) != "" ||
		strings.TrimSpace(entry.ApplicationID) != "" || entry.ShadowAI {
		return
	}
	switch strings.ToUpper(strings.TrimSpace(entry.Method)) {
	case http.MethodPost, http.MethodPut, http.MethodPatch:
	default:
		return
	}
	protocol := captureProtocolForPath(entry.Path)
	if protocol == "" {
		return
	}
	prompt := strings.TrimSpace(entry.UserPrompt)
	if prompt == "" {
		prompt = strings.TrimSpace(extractUserPrompt([]byte(entry.RequestBody)))
	}
	if prompt == "" {
		return
	}
	entry.Provider = shadowAIUsageProvider
	entry.ShadowAI = true
	entry.ShadowAIReason = shadowAIUnregisteredReason
	entry.UserPrompt = prompt
	entry.IsConversation = true
}

func captureProtocolForUsage(entry RequestEntry) string {
	protocol := captureProtocolForPath(entry.Path)
	if entry.ShadowAI && protocol == "cohere_chat" {
		// /chat is a common custom web-app endpoint. It is Cohere-specific only
		// when the destination itself was identified as Cohere.
		return "generic_web_chat"
	}
	return protocol
}

func usageReportProvider(entry RequestEntry) string {
	if provider := strings.TrimSpace(entry.Provider); provider != "" {
		return provider
	}
	if strings.TrimSpace(entry.ApplicationPolicyVersion) != "" &&
		strings.TrimSpace(entry.ApplicationID) == "" {
		// Closed-world Allowlist decisions intentionally have no application ID
		// when the destination is absent from the signed inventory. The gateway
		// still requires a bounded provider label, so use the same canonical
		// sentinel shown by the local policy decision. Keep this normalization at
		// the reporting boundary: treating the sentinel as a detected provider
		// would promote arbitrary sites into AI interception and local AI metrics.
		return unlistedApplicationUsageProvider
	}
	return ""
}

func (p *Proxy) reportUsageAsync(e RequestEntry) {
	classifyShadowAIRequest(&e)
	// Shadow classification is a current-schema claim. An unsynchronized
	// client has no signed application snapshot against which the gateway can
	// interpret "unregistered", so retain it locally until policy is ready.
	if e.ShadowAI && strings.TrimSpace(e.PolicyVersion) == "" {
		return
	}
	if !usageReportRelevant(e) {
		return
	}
	snap := p.cfg.Snapshot()
	if snap.Mode != "org" || snap.TenantURL == "" || snap.AppID == "" || snap.DeviceID == "" {
		return
	}
	if e.PolicyVersion != "" && e.BundleVersion != "" && e.EvidenceProof == nil {
		if enforcer := p.enforcer.Load(); enforcer != nil {
			e.EvidenceProof = enforcer.EvidenceProof(e.PolicyVersion, e.BundleVersion)
		}
	}
	goSafe("usage_report", func() {
		hostname, _ := os.Hostname()
		username := os.Getenv("USER")
		if username == "" {
			username = os.Getenv("USERNAME")
		}
		requestID := normalizedUsageRequestID(e.RequestID)
		payload := map[string]any{
			"request_id":    requestID,
			"device_id":     snap.DeviceID,
			"hostname":      hostname,
			"username":      username,
			"app_id":        snap.AppID,
			"version":       version,
			"provider":      usageReportProvider(e),
			"model":         e.Model,
			"host":          e.Host,
			"path":          e.Path,
			"status_code":   e.StatusCode,
			"duration_ms":   e.DurationMs,
			"input_tokens":  e.InputTokens,
			"output_tokens": e.OutputTokens,
			"total_tokens":  e.TotalTokens,
			"user_prompt":   truncateStr(e.UserPrompt, 500),
			"ai_response":   truncateStr(e.AIResponse, 500),
			"streaming":     e.Streaming,
			"verdict":       e.Verdict,
			"detection":     e.Detection,
			"matched_rules": e.MatchedRules,
		}
		// Policy evidence predates the explicit usage schema, so it belongs to
		// both the current and legacy payloads.
		if e.PolicyVersion != "" {
			payload["policy_version"] = e.PolicyVersion
			payload["rule_outcomes"] = e.RuleOutcomes
			payload["matched_rules"] = legacyUsageMatchedRules(e)
		}
		if e.BundleVersion != "" {
			payload["bundle_version"] = e.BundleVersion
		}
		if e.EvidenceProof != nil {
			payload["evidence_proof"] = e.EvidenceProof
		}
		legacyBody, _ := json.Marshal(payload)
		// Every current desktop report carries its producer identity. The body
		// captured above intentionally remains available for the narrow v1.0.14
		// strict-decoder fallback, where unknown fields must be omitted.
		payload["source"] = desktopUsageSource()
		usesCurrentSchema := e.PolicyVersion != ""
		if usesCurrentSchema {
			payload["usage_schema_version"] = clientUsageSchemaVersion
			if strings.TrimSpace(e.PolicyRole) != "" {
				payload["policy_role"] = e.PolicyRole
			}
			payload["matched_rules"] = currentUsageMatchedRules(e)
			if e.TokenUsageEstimated {
				payload["token_usage_estimated"] = true
			}
			if e.ShadowAI {
				payload["shadow_ai"] = true
				payload["shadow_ai_reason"] = e.ShadowAIReason
			}
			if roleBudget := usageRoleBudgetEvidence(e); roleBudget != nil {
				payload["role_budget"] = roleBudget
			}
			if protocol := captureProtocolForUsage(e); protocol != "" {
				payload["capture_protocol"] = protocol
				if e.UserPrompt != "" {
					payload["capture_request_status"] = "parsed"
				} else {
					payload["capture_request_status"] = "missing"
					if requestBody, truncated := usageFallbackBody(e.RequestBody, e.UserPrompt); requestBody != "" {
						payload["request_body"] = requestBody
						if truncated {
							payload["request_body_truncated"] = true
						}
					}
				}
				if e.StatusCode < http.StatusOK || e.StatusCode >= http.StatusBadRequest {
					payload["capture_response_status"] = "http_error"
					if responseBody, truncated := usageFallbackBody(e.ResponseBody, e.AIResponse); responseBody != "" {
						payload["response_body"] = responseBody
						if truncated {
							payload["response_body_truncated"] = true
						}
					}
				} else if e.AIResponse != "" {
					payload["capture_response_status"] = "parsed"
				} else {
					payload["capture_response_status"] = "missing"
					if responseBody, truncated := usageFallbackBody(e.ResponseBody, e.AIResponse); responseBody != "" {
						payload["response_body"] = responseBody
						if truncated {
							payload["response_body_truncated"] = true
						}
					}
				}
			}
			if e.ContentHandling != "" {
				payload["content_handling"] = e.ContentHandling
				payload["redaction_count"] = e.RedactionCount
				payload["redaction_categories"] = e.RedactionCategories
			}
		}
		if usesCurrentSchema && e.ApplicationPolicyVersion != "" {
			// Keep all five keys present, including an empty application_id for an
			// unlisted destination. The v2 gateway distinguishes a complete,
			// verifiable decision from omitted or partially forged evidence.
			payload["application_policy_version"] = e.ApplicationPolicyVersion
			payload["application_id"] = e.ApplicationID
			payload["application_intent"] = e.ApplicationIntent
			payload["application_disposition"] = e.ApplicationDisposition
			payload["application_reason"] = e.ApplicationReason
		}
		body, _ := json.Marshal(payload)
		url, err := remoteGatewayEndpoint(snap.TenantURL, "/api/client/usage")
		if err != nil {
			slog.Warn("usage_report_gateway_url", "err", err)
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		resp, err := doClientRequestWithRefresh(ctx, p.cfg, http.MethodPost, url, body, "application/json")
		if err != nil {
			slog.Debug("usage_report_failed", "err", err)
			return
		}
		legacyFallback := usesCurrentSchema && legacyUsageSchemaRejection(resp)
		resp.Body.Close()
		if legacyFallback {
			// v1.0.14 rejects unknown JSON fields before persistence with this
			// exact error. Retry only that compatibility signal; policy/evidence
			// conflicts must never trigger a downgrade.
			resp, err = doClientRequestWithRefresh(ctx, p.cfg, http.MethodPost, url, legacyBody, "application/json")
			if err != nil {
				slog.Debug("usage_report_legacy_fallback_failed", "err", err)
				return
			}
			resp.Body.Close()
		}
		if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
			slog.Warn("usage_report_rejected", "status", resp.StatusCode, "host", e.Host, "request_id", requestID)
			return
		}
		slog.Debug("usage_reported", "status", resp.StatusCode, "host", e.Host, "request_id", requestID)
	})
}

func legacyUsageSchemaRejection(resp *http.Response) bool {
	if resp == nil || resp.StatusCode != http.StatusBadRequest || resp.Body == nil {
		return false
	}
	const maxCompatibilityErrorBytes = 4 << 10
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxCompatibilityErrorBytes+1))
	if err != nil || len(body) > maxCompatibilityErrorBytes {
		return false
	}
	var value map[string]json.RawMessage
	if err := json.Unmarshal(body, &value); err != nil || len(value) != 1 {
		return false
	}
	var message string
	if err := json.Unmarshal(value["error"], &message); err != nil {
		return false
	}
	return message == "bad json"
}

func desktopUsageSource() string {
	switch runtime.GOOS {
	case "darwin":
		return "macos"
	case "linux", "windows":
		return runtime.GOOS
	default:
		return ""
	}
}

func normalizedUsageRequestID(raw string) string {
	id, err := uuid.Parse(strings.TrimSpace(raw))
	if err == nil && id != uuid.Nil {
		return id.String()
	}
	return uuid.NewString()
}

func recordObservedPolicy(v *BlockVerdict, verdict, detection *string, matchedRules *[]string) {
	if v == nil || v.Blocked {
		return
	}
	nextVerdict := "would_block"
	if v.Mode == "shadow" || (v.Type == "application_policy" && v.ApplicationIntent != string(applicationpolicy.IntentBlock)) {
		nextVerdict = "observe"
	}
	// A monitor finding is stronger than a shadow observation when both match.
	if *verdict == "" || (*verdict == "observe" && nextVerdict == "would_block") {
		*verdict = nextVerdict
	}
	if *detection == "" {
		*detection = v.Label
		if v.Redact != "" {
			*detection += " (" + v.Redact + ")"
		}
	}
	appendMatchedRule(matchedRules, v.Rule)
}

const maxClientRuleEvidence = 64

func appendMatchedRule(matchedRules *[]string, ruleID string) {
	if ruleID == "" {
		return
	}
	for _, existing := range *matchedRules {
		if existing == ruleID {
			return
		}
	}
	limit := maxClientRuleEvidence
	if ruleID == "application-policy" {
		limit++
	} else {
		for _, existing := range *matchedRules {
			if existing == "application-policy" {
				limit++
				break
			}
		}
	}
	if len(*matchedRules) >= limit {
		return
	}
	*matchedRules = append(*matchedRules, ruleID)
}

func currentUsageMatchedRules(entry RequestEntry) []string {
	matchedRules := make([]string, 0, len(entry.RuleOutcomes)+1)
	if entry.ApplicationPolicyVersion != "" {
		matchedRules = append(matchedRules, "application-policy")
	}
	ruleCount := 0
	for _, outcome := range entry.RuleOutcomes {
		if ruleCount >= maxClientRuleEvidence {
			break
		}
		duplicate := false
		for _, existing := range matchedRules {
			if existing == outcome.RuleID {
				duplicate = true
				break
			}
		}
		if outcome.RuleID != "" && !duplicate {
			matchedRules = append(matchedRules, outcome.RuleID)
			ruleCount++
		}
	}
	return matchedRules
}

func legacyUsageMatchedRules(entry RequestEntry) []string {
	matchedRules := currentUsageMatchedRules(entry)
	if len(matchedRules) > maxClientRuleEvidence {
		matchedRules = matchedRules[:maxClientRuleEvidence]
	}
	return matchedRules
}

func recordRuntimeRuleVerdicts(verdicts []*BlockVerdict, verdict, detection *string, matchedRules *[]string, outcomes *[]PolicyRuleOutcome, policyVersion *string) *BlockVerdict {
	// EvaluateRuntimeRules returns precedence order: lowest numeric priority
	// first, with Block ahead of Monitor only at equal priority. The first match
	// decides whether the request is blocked; every match is still recorded as
	// evidence below.
	var winner *BlockVerdict
	for _, item := range verdicts {
		if item == nil {
			continue
		}
		if winner == nil {
			winner = item
		}
		if *policyVersion == "" {
			*policyVersion = item.PolicyVersion
		}
		configured := clientRuleAction(item.ConfiguredAction)
		effective := clientRuleAction(item.EffectiveAction)
		hasSignedOutcome := item.RuleVersion != "" && validClientRuleAction(configured) && validClientRuleAction(effective)
		if !hasSignedOutcome {
			recordUnsignedRuntimeVerdict(item, verdict, detection)
			continue
		}
		if len(*outcomes) < maxClientRuleEvidence {
			appendMatchedRule(matchedRules, item.Rule)
			*outcomes = append(*outcomes, PolicyRuleOutcome{
				RuleID: item.Rule, RuleVersion: item.RuleVersion,
				ConfiguredAction: configured, EffectiveAction: effective, Outcome: item.Mode,
				OverrideApplied: item.OverrideApplied,
			})
		}
		if item.Blocked {
			continue
		}
		recordObservedPolicy(item, verdict, detection, matchedRules)
	}
	if winner != nil && winner.Blocked {
		return winner
	}
	return nil
}

func recordUnsignedRuntimeVerdict(item *BlockVerdict, verdict, detection *string) {
	if item == nil {
		return
	}
	if item.Blocked {
		*verdict = "block"
		if *detection == "" {
			*detection = item.Label
			if item.Redact != "" {
				*detection += " (" + item.Redact + ")"
			}
		}
		return
	}
	var discarded []string
	recordObservedPolicy(item, verdict, detection, &discarded)
}

func hasManagedPIIRuleOutcome(outcomes []PolicyRuleOutcome) bool {
	for _, outcome := range outcomes {
		switch outcome.RuleID {
		case "R-EN-PII-001", "R-EN-PII-002", "R-EN-PII-003":
			return true
		}
	}
	return false
}

type applicationPolicyEvidence struct {
	PolicyVersion            string
	BundleVersion            string
	PolicyRole               string
	ID                       string
	Intent                   string
	Disposition              string
	Reason                   string
	ApplicationPolicyVersion string
	EvidenceProof            *clientEvidenceProof
}

func applicationEvidence(v *BlockVerdict) applicationPolicyEvidence {
	if v == nil || v.Type != "application_policy" {
		return applicationPolicyEvidence{}
	}
	disposition := "monitor"
	if v.Blocked {
		disposition = "block"
	}
	return applicationPolicyEvidence{
		PolicyVersion: v.PolicyVersion, BundleVersion: v.BundleVersion, ID: v.ApplicationID, Intent: v.ApplicationIntent,
		PolicyRole:  v.PolicyRole,
		Disposition: disposition, Reason: v.ApplicationReason, ApplicationPolicyVersion: v.ApplicationPolicyVersion,
		EvidenceProof: v.EvidenceProof,
	}
}

func applicationEvidenceWithIdentity(
	v *BlockVerdict,
	policyVersion, bundleVersion string,
	evidenceProof *clientEvidenceProof,
	policyRole ...string,
) applicationPolicyEvidence {
	evidence := applicationEvidence(v)
	if evidence.PolicyVersion == "" {
		evidence.PolicyVersion = policyVersion
	}
	if evidence.BundleVersion == "" {
		evidence.BundleVersion = bundleVersion
	}
	if evidence.PolicyRole == "" && len(policyRole) > 0 {
		evidence.PolicyRole = strings.TrimSpace(policyRole[0])
	}
	if evidence.EvidenceProof == nil && evidenceProof != nil {
		proof := *evidenceProof
		evidence.EvidenceProof = &proof
	}
	return evidence
}

func applyApplicationEvidence(entry *RequestEntry, evidence applicationPolicyEvidence) {
	if evidence.PolicyVersion == "" {
		return
	}
	entry.PolicyVersion = evidence.PolicyVersion
	entry.BundleVersion = evidence.BundleVersion
	entry.PolicyRole = evidence.PolicyRole
	entry.ApplicationID = evidence.ID
	entry.ApplicationIntent = evidence.Intent
	entry.ApplicationDisposition = evidence.Disposition
	entry.ApplicationReason = evidence.Reason
	entry.ApplicationPolicyVersion = evidence.ApplicationPolicyVersion
	if evidence.EvidenceProof != nil {
		proof := *evidence.EvidenceProof
		entry.EvidenceProof = &proof
	}
}

// ServeHTTP handles both CONNECT tunnels and plain HTTP requests.
func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		p.handleConnect(w, r)
		return
	}
	p.handleHTTP(w, r)
}

// handleConnect handles HTTPS CONNECT tunnels. Destinations in the effective
// guest or administrator capture scope are inspected when TLS is available.
// Everything outside that scope tunnels opaquely.
func (p *Proxy) handleConnect(w http.ResponseWriter, r *http.Request) {
	host := hostOnly(r.Host)
	provider := p.providerForHost(host)
	inPolicyScope := p.isAIHost(host)
	if !inPolicyScope {
		provider = ""
	}
	policyEvaluation := p.currentPolicyEvaluation(inPolicyScope)
	applicationVerdict, policyVersion, bundleVersion := evaluateApplicationDecision(policyEvaluation, host)
	if applicationVerdict != nil && applicationVerdict.Blocked {
		p.blockDestinationPolicy(w, r, host, provider, applicationVerdict)
		return
	}

	// AI model and content policy cannot be evaluated inside an opaque TLS
	// tunnel. Fail closed when inspection material is unavailable instead of
	// silently bypassing those controls.
	if inPolicyScope && p.ca == nil && p.cfg.IsOrg() {
		p.blockUnavailableInspection(
			w, r, host, provider, applicationVerdict, policyVersion, bundleVersion, policyEvaluationEvidenceProof(policyEvaluation),
			policyEvaluationAssignedRole(policyEvaluation),
		)
		return
	}

	// A recognized provider controls AI metrics, not capture eligibility.
	// Broad guest/admin scope also includes non-HTTP TLS and pinned system
	// services; tunnel those opaquely so full capture does not break them or
	// manufacture a 502 while still retaining CONNECT metadata.
	if inPolicyScope && p.ca != nil && connectSupportsHTTPInspection(r.Host, host, provider) {
		p.handleConnectMITM(w, r, host, provider)
		return
	}

	// Opaque tunnel (no inspection).
	p.handleConnectTunnel(
		w, r, host, provider, applicationVerdict, policyVersion, bundleVersion, policyEvaluationEvidenceProof(policyEvaluation),
	)
}

func connectSupportsHTTPInspection(authority, rawHost, provider string) bool {
	host := strings.TrimSuffix(strings.ToLower(strings.Trim(strings.TrimSpace(rawHost), "[]")), ".")
	for _, domain := range opaqueCONNECTDomains {
		if host == domain || strings.HasSuffix(host, "."+domain) {
			return false
		}
	}
	if provider != "" {
		return true
	}
	_, port, err := net.SplitHostPort(authority)
	return err != nil || port == "" || port == "443"
}

// currentApplicationDecision always reads the currently published enforcer.
// CONNECT sessions can outlive a policy refresh, so callers inside a decrypted
// tunnel must invoke this for every request rather than retaining the verdict
// that was current when the tunnel opened.
func (p *Proxy) currentApplicationDecision(host string, inScope bool) (*BlockVerdict, string, string) {
	return evaluateApplicationDecision(p.currentPolicyEvaluation(inScope), host)
}

func (p *Proxy) currentPolicyEvaluation(inScope bool) *policyEvaluationSnapshot {
	if !inScope {
		return nil
	}
	enforcer := p.enforcer.Load()
	if enforcer == nil {
		return nil
	}
	snapshot := enforcer.evaluationSnapshot()
	return &snapshot
}

func evaluateApplicationDecision(snapshot *policyEvaluationSnapshot, host string) (*BlockVerdict, string, string) {
	if snapshot == nil {
		return nil, "", ""
	}
	return snapshot.EvaluateApplicationWithIdentity(host)
}

func policyEvaluationEvidenceProof(snapshot *policyEvaluationSnapshot) *clientEvidenceProof {
	if snapshot == nil {
		return nil
	}
	return snapshot.EvidenceProof()
}

func policyEvaluationAssignedRole(snapshot *policyEvaluationSnapshot) string {
	if snapshot == nil {
		return ""
	}
	return strings.TrimSpace(snapshot.assignedRole)
}

func (p *Proxy) blockDestinationPolicy(w http.ResponseWriter, r *http.Request, host, provider string, verdict *BlockVerdict) {
	status := http.StatusForbidden
	if verdict.Type == "policy_unavailable" || verdict.Type == "application_policy_invalid" {
		status = http.StatusServiceUnavailable
	}
	p.stats.Blocked.Add(1)
	if provider != "" {
		p.providers.Track(host, provider, false)
		p.timeline.Record()
	}
	entry := RequestEntry{
		Timestamp: time.Now(), Host: host, Method: r.Method, Path: r.URL.Path,
		Action: "blocked", Provider: provider, StatusCode: status, Verdict: "block",
		Detection: verdict.Label, MatchedRules: []string{verdict.Rule}, RequestID: uuid.NewString(),
		PolicyVersion: verdict.PolicyVersion, BundleVersion: verdict.BundleVersion,
		PolicyRole:    verdict.PolicyRole,
		EvidenceProof: verdict.EvidenceProof,
	}
	applyApplicationEvidence(&entry, applicationEvidence(verdict))
	p.recordDashboardRequest(entry)
	p.reportUsageAsync(entry)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-WCF-Blocked", "true")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{
		"error": verdict.Reason, "rule": verdict.Rule, "type": verdict.Type,
		"policy_version": verdict.PolicyVersion, "bundle_version": verdict.BundleVersion,
	})
}

func (p *Proxy) blockUnavailableInspection(
	w http.ResponseWriter,
	r *http.Request,
	host, provider string,
	applicationVerdict *BlockVerdict,
	policyVersion, bundleVersion string,
	evidenceProof *clientEvidenceProof,
	policyRoles ...string,
) {
	const rule = "tls-inspection-unavailable"
	const reason = "TLS inspection is unavailable; organization policy cannot evaluate this AI request"
	p.stats.Blocked.Add(1)
	if provider != "" {
		p.providers.Track(host, provider, false)
		p.timeline.Record()
	}
	entry := RequestEntry{
		Timestamp:     time.Now(),
		Host:          host,
		Method:        r.Method,
		Action:        "blocked",
		Provider:      provider,
		StatusCode:    http.StatusServiceUnavailable,
		Verdict:       "block",
		Detection:     reason,
		MatchedRules:  []string{rule},
		RequestID:     uuid.NewString(),
		PolicyVersion: policyVersion,
		BundleVersion: bundleVersion,
	}
	if applicationVerdict != nil {
		recordObservedPolicy(applicationVerdict, &entry.Verdict, &entry.Detection, &entry.MatchedRules)
	}
	applyApplicationEvidence(&entry, applicationEvidenceWithIdentity(applicationVerdict, policyVersion, bundleVersion, evidenceProof, policyRoles...))
	p.recordDashboardRequest(entry)
	p.reportUsageAsync(entry)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-WCF-Blocked", "true")
	w.WriteHeader(http.StatusServiceUnavailable)
	_ = json.NewEncoder(w).Encode(map[string]string{
		"error":  reason,
		"rule":   rule,
		"type":   "policy_unavailable",
		"detail": "Restore the local inspection CA and trust configuration before retrying.",
	})
}

// handleConnectMITM intercepts TLS for AI hosts: terminates TLS with the
// client using a leaf cert from the WCF CA, reads the HTTP request in
// cleartext, and forwards it to the upstream (or gateway).
func (p *Proxy) handleConnectMITM(w http.ResponseWriter, r *http.Request, host, provider string) {
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijack not supported", http.StatusInternalServerError)
		return
	}

	// Hijack BEFORE WriteHeader to avoid Go injecting extra headers
	// (Content-Type, Date) into the CONNECT response. Some HTTP clients
	// misinterpret those as a response body and consume TLS bytes.
	clientConn, bufrw, err := hj.Hijack()
	if err != nil {
		return
	}
	defer clientConn.Close()
	bufrw.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n")
	if err := bufrw.Flush(); err != nil {
		return
	}

	// Wrap the connection so any bytes already buffered in the reader
	// (e.g. a pipelined TLS ClientHello) are drained before reading
	// from the raw socket. Discarding the bufio.Reader loses those
	// bytes and causes a TLS handshake deadlock for eager clients.
	var tlsRaw net.Conn = clientConn
	if bufrw.Reader.Buffered() > 0 {
		tlsRaw = &peekedConn{Conn: clientConn, r: bufrw.Reader}
	}

	// Generate a leaf cert for this host and do the TLS handshake.
	leafCert, err := p.ca.LeafCert(host)
	if err != nil {
		slog.Warn("mitm_leaf_cert_failed", "host", host, "err", err)
		p.recordMITMTransportError(host, provider, "TLS interception certificate could not be created")
		return
	}

	tlsConn := tls.Server(tlsRaw, &tls.Config{
		Certificates: []tls.Certificate{*leafCert},
		// Force HTTP/1.1 via ALPN — without this, clients may negotiate
		// h2 and send HTTP/2 frames that http.ReadRequest cannot parse.
		NextProtos: []string{"http/1.1"},
	})
	if err := tlsConn.HandshakeContext(context.Background()); err != nil {
		slog.Debug("mitm_handshake_failed", "host", host, "err", err)
		p.recordMITMTransportError(host, provider, "Client TLS handshake failed; verify WCF CA trust and restart the application")
		return
	}
	defer tlsConn.Close()

	// Read decrypted HTTP requests from the client.
	br := bufio.NewReader(tlsConn)
	for {
		req, err := http.ReadRequest(br)
		if err != nil {
			if !expectedMITMRequestStreamEnd(err) {
				slog.Debug("mitm_request_read_failed", "host", host, "err", err)
				p.recordMITMTransportError(host, provider, "TLS interception received an invalid HTTP request")
			}
			break
		}

		// A keep-alive TLS tunnel may span several policy synchronizations.
		// Re-evaluate the destination before every inner request so a newly
		// blocked application cannot continue through an already-open tunnel.
		policyEvaluation := p.currentPolicyEvaluation(true)
		applicationVerdict, policyVersion, bundleVersion := evaluateApplicationDecision(policyEvaluation, host)
		if applicationVerdict != nil && applicationVerdict.Blocked {
			p.blockMITMDestinationPolicy(tlsConn, req, host, provider, applicationVerdict)
			return
		}
		enforcedWebSocket, webSocketErr := p.prepareEnforcedWebSocketUpgrade(req, true, policyEvaluation)
		if webSocketErr != nil {
			entry := p.recordWebSocketHandshakeFailure(host, provider, req.Method, req.URL.Path, webSocketErr, policyEvaluation)
			writeMITMError(tlsConn, entry.StatusCode, entry.Detection)
			return
		}
		webSocketModelSelection, webSocketModelRequired := webSocketHandshakeModel(req)
		if enforcedWebSocket && webSocketModelSelection.present && !webSocketModelSelection.valid {
			failure := &webSocketHandshakeError{Status: http.StatusBadRequest, Reason: "Invalid or ambiguous WebSocket query model"}
			entry := p.recordWebSocketHandshakeFailure(host, provider, req.Method, req.URL.Path, failure, policyEvaluation)
			writeMITMError(tlsConn, entry.StatusCode, entry.Detection)
			return
		}
		webSocketModel := webSocketModelSelection.value
		var webSocketHandshakeProviderVerdict *BlockVerdict
		if enforcedWebSocket && webSocketModelSelection.present {
			webSocketHandshakeProviderVerdict = policyEvaluation.EvaluateProvider(host, provider, webSocketModel, req.URL.Path)
			if webSocketHandshakeProviderVerdict != nil && webSocketHandshakeProviderVerdict.Blocked {
				failure := &webSocketHandshakeError{
					Status: http.StatusForbidden, Reason: webSocketHandshakeProviderVerdict.Reason,
					Model: webSocketModel, Verdict: webSocketHandshakeProviderVerdict,
				}
				entry := p.recordWebSocketHandshakeFailure(host, provider, req.Method, req.URL.Path, failure, policyEvaluation)
				writeMITMError(tlsConn, entry.StatusCode, entry.Detection)
				return
			}
		}

		// Always forward directly to the real upstream (visibility mode).
		// Usage is reported to the gateway asynchronously after capture.
		req.URL.Host = host
		req.URL.Scheme = "https"
		req.RequestURI = ""

		// Capture request headers + body. Inspection is bounded independently
		// from the smaller dashboard capture retained after the request.
		reqHeaders := captureHeaders(req.Header)
		if enforcedWebSocket {
			reqHeaders = safeWebSocketActivityHeaders(reqHeaders)
		}
		reqHdrSize := headerSize(req.Header)
		fullURL := "https://" + host + req.URL.RequestURI()
		qp := parseQueryParams(req.URL.RequestURI())
		if enforcedWebSocket {
			fullURL = safeWebSocketActivityURL(req, "https", host)
			qp = nil
		}

		var reqBodyStr, reqBodyFull, model string
		var reqBodySize int64
		if req.Body != nil && req.Body != http.NoBody {
			// Handle Expect: 100-continue — the client won't send the body
			// until it receives an interim 100 response. Without this,
			// io.ReadAll blocks forever (client waits for 100, we wait for body).
			if strings.EqualFold(req.Header.Get("Expect"), "100-continue") &&
				req.ContentLength <= maxInspectedRequestBody {
				tlsConn.Write([]byte("HTTP/1.1 100 Continue\r\n\r\n"))
			}
			reqBytes, err := readInspectedRequestBody(req.Body, req.ContentLength)
			if err != nil {
				status := http.StatusBadRequest
				message := "failed to read request body"
				detection := "TLS interception could not read the decrypted request body"
				if errors.Is(err, errRequestBodyTooLarge) {
					status = http.StatusRequestEntityTooLarge
					message = errRequestBodyTooLarge.Error()
					detection = "TLS interception rejected an oversized decrypted request body"
				}
				slog.Warn("mitm_read_body_rejected", "host", host, "status", status, "err", err)
				p.recordMITMRequestError(host, provider, req.Method, status, detection)
				writeMITMError(tlsConn, status, message)
				return
			}
			reqBodySize = int64(len(reqBytes))
			reqBodyStr = capturedBodyString(reqBytes, req.Header.Get("Content-Type"))
			reqBodyFull = string(reqBytes) // full body for DLP — display uses the truncated copy
			req.Body = io.NopCloser(bytes.NewReader(reqBytes))
			req.ContentLength = int64(len(reqBytes))
			req.TransferEncoding = nil
			req.Header.Del("Transfer-Encoding")
			req.Header.Del("Expect")
			model = extractModel(reqBytes)
		}
		if enforcedWebSocket {
			model = webSocketModel
		}

		// --- Enforcement: evaluate policies before forwarding ---
		var localVerdict, localDetection string
		var localMatchedRules []string
		var localRuleOutcomes []PolicyRuleOutcome
		var localRedaction *clientContentRedaction
		appEvidence := applicationEvidenceWithIdentity(
			applicationVerdict, policyVersion, bundleVersion, policyEvaluationEvidenceProof(policyEvaluation),
			policyEvaluationAssignedRole(policyEvaluation),
		)
		localPolicyVersion := appEvidence.PolicyVersion
		localBundleVersion := bundleVersion
		if applicationVerdict != nil {
			recordObservedPolicy(applicationVerdict, &localVerdict, &localDetection, &localMatchedRules)
		}
		if webSocketHandshakeProviderVerdict != nil {
			recordObservedPolicy(webSocketHandshakeProviderVerdict, &localVerdict, &localDetection, &localMatchedRules)
		}
		if policyEvaluation != nil && !enforcedWebSocket {
			inspectPromptContent := isRoleQuotaRequest(req.Method, req.URL.Path, []byte(reqBodyFull))
			var runtimeRuleBlock *BlockVerdict
			geminiRuntimePreEvaluated := inspectPromptContent && isGeminiWebStreamGeneratePath(req.URL.Path)
			if geminiRuntimePreEvaluated {
				// StreamGenerate can be denied by an empty model grant before the
				// provider check reaches content enforcement. Evaluate its decoded
				// prompt first so the final model denial retains complete managed-
				// rule evidence without allowing the request upstream.
				runtimeRuleBlock = recordRuntimeRuleVerdicts(
					policyEvaluation.EvaluateRuntimeRules(host, reqBodyFull),
					&localVerdict, &localDetection, &localMatchedRules, &localRuleOutcomes, &localPolicyVersion,
				)
			}
			// Check provider block.
			if v := policyEvaluation.EvaluateProvider(host, provider, model, req.URL.Path); v != nil {
				if !v.Blocked {
					recordObservedPolicy(v, &localVerdict, &localDetection, &localMatchedRules)
				} else {
					appendMatchedRule(&localMatchedRules, v.Rule)
					p.stats.Blocked.Add(1)
					blockedPrompt := extractUserPrompt([]byte(reqBodyStr))
					blockedBody, _ := json.Marshal(map[string]string{
						"error":  v.Reason,
						"rule":   v.Rule,
						"type":   "policy_block",
						"detail": "Request blocked by WCF organization policy",
					})
					blockedResp := fmt.Sprintf("HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: %d\r\nX-WCF-Blocked: true\r\n\r\n%s", len(blockedBody), blockedBody)
					entry := RequestEntry{
						Timestamp: time.Now(), Host: host, Method: req.Method,
						Path: req.URL.Path, Action: "blocked", Provider: provider,
						Model: model, StatusCode: 403, Verdict: "block",
						Detection: v.Label, MatchedRules: localMatchedRules,
						PolicyVersion: localPolicyVersion, BundleVersion: localBundleVersion, RuleOutcomes: localRuleOutcomes,
						RequestID:      uuid.NewString(),
						UserPrompt:     blockedPrompt,
						IsConversation: isConversationPath(req.URL.Path) && blockedPrompt != "",
					}
					applyApplicationEvidence(&entry, appEvidence)
					applyClientRedaction(&entry, localRedaction)
					p.recordDashboardRequest(entry)
					_, _ = tlsConn.Write([]byte(blockedResp))
					p.reportUsageAsync(entry)
					continue
				}
			}
			if inspectPromptContent {
				if !geminiRuntimePreEvaluated {
					runtimeRuleBlock = recordRuntimeRuleVerdicts(
						policyEvaluation.EvaluateRuntimeRules(host, reqBodyFull),
						&localVerdict, &localDetection, &localMatchedRules, &localRuleOutcomes, &localPolicyVersion,
					)
				}
				if v := runtimeRuleBlock; v != nil {
					p.stats.Blocked.Add(1)
					blockedBody, _ := json.Marshal(map[string]string{
						"error": v.Reason, "rule": v.Rule, "type": "content_rule_block",
						"detail": "Request blocked by WCF organization policy", "policy_version": v.PolicyVersion,
						"bundle_version": v.BundleVersion,
					})
					blockedResp := fmt.Sprintf("HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: %d\r\nX-WCF-Blocked: true\r\n\r\n%s", len(blockedBody), blockedBody)
					entry := RequestEntry{
						Timestamp: time.Now(), Host: host, Method: req.Method, Path: req.URL.Path,
						Action: "blocked", Provider: provider, Model: model, StatusCode: http.StatusForbidden,
						Verdict: "block", Detection: v.Label, MatchedRules: localMatchedRules,
						PolicyVersion: localPolicyVersion, BundleVersion: localBundleVersion, RuleOutcomes: localRuleOutcomes,
						RequestID: uuid.NewString(), UserPrompt: extractUserPrompt([]byte(reqBodyStr)),
					}
					applyApplicationEvidence(&entry, appEvidence)
					p.recordDashboardRequest(entry)
					_, _ = tlsConn.Write([]byte(blockedResp))
					p.reportUsageAsync(entry)
					continue
				}
				// A signed managed PII outcome is authoritative for the
				// inspected current prompt. Do not run the legacy role DLP over
				// the same PII after a governed Monitor outcome, which would
				// silently turn Monitor into Block.
				if !hasManagedPIIRuleOutcome(localRuleOutcomes) {
					if v := policyEvaluation.EvaluateRequestContent(host, reqBodyFull); v != nil {
						if !v.Blocked {
							recordObservedPolicy(v, &localVerdict, &localDetection, &localMatchedRules)
						} else {
							appendMatchedRule(&localMatchedRules, v.Rule)
							p.stats.Blocked.Add(1)
							blockedBody, _ := json.Marshal(map[string]string{
								"error":  v.Reason,
								"rule":   v.Rule,
								"type":   "content_block",
								"detail": "Request blocked: sensitive content detected (" + v.Label + ")",
							})
							blockedResp := fmt.Sprintf("HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: %d\r\nX-WCF-Blocked: true\r\n\r\n%s", len(blockedBody), blockedBody)
							entry := RequestEntry{
								Timestamp: time.Now(), Host: host, Method: req.Method,
								Path: req.URL.Path, Action: "blocked", Provider: provider,
								Model: model, StatusCode: 403, Verdict: "block",
								Detection:     v.Label + " (" + v.Redact + ")",
								MatchedRules:  localMatchedRules,
								PolicyVersion: localPolicyVersion, BundleVersion: localBundleVersion, RuleOutcomes: localRuleOutcomes,
								RequestID:  uuid.NewString(),
								UserPrompt: extractUserPrompt([]byte(reqBodyStr)),
							}
							applyApplicationEvidence(&entry, appEvidence)
							p.recordDashboardRequest(entry)
							_, _ = tlsConn.Write([]byte(blockedResp))
							p.reportUsageAsync(entry)
							continue
						}
					}
				}
				var redactErr error
				localRedaction, redactErr = policyEvaluation.RedactRequestContent(host, []byte(reqBodyFull))
				if redactErr != nil {
					p.stats.Blocked.Add(1)
					const message = "Sensitive content could not be safely redacted"
					blockedBody, _ := json.Marshal(map[string]string{
						"error": message, "type": "content_redaction_failed",
						"detail": "Request blocked before upstream forwarding",
					})
					blockedResp := fmt.Sprintf("HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: %d\r\nX-WCF-Blocked: true\r\n\r\n%s", len(blockedBody), blockedBody)
					entry := RequestEntry{
						Timestamp: time.Now(), Host: host, Method: req.Method, Path: req.URL.Path,
						Action: "blocked", Provider: provider, Model: model, StatusCode: http.StatusForbidden,
						Verdict: "block", Detection: message, MatchedRules: localMatchedRules,
						PolicyVersion: localPolicyVersion, BundleVersion: localBundleVersion, RuleOutcomes: localRuleOutcomes,
						RequestID: uuid.NewString(), UserPrompt: extractUserPrompt([]byte(reqBodyStr)),
					}
					applyApplicationEvidence(&entry, appEvidence)
					p.recordDashboardRequest(entry)
					_, _ = tlsConn.Write([]byte(blockedResp))
					p.reportUsageAsync(entry)
					continue
				}
				if localRedaction != nil {
					reqBodyFull = string(localRedaction.Body)
					reqBodyStr = capturedBodyString(localRedaction.Body, req.Header.Get("Content-Type"))
					reqBodySize = int64(len(localRedaction.Body))
					req.Body = io.NopCloser(bytes.NewReader(localRedaction.Body))
					req.ContentLength = int64(len(localRedaction.Body))
					req.TransferEncoding = nil
					req.Header.Del("Content-Length")
					appendMatchedRule(&localMatchedRules, localRedaction.Rule)
					if localDetection == "" {
						localDetection = localRedaction.Description
					}
				}
			}
		}

		// Role budgets are enforced even when the role's content policy is
		// monitor/shadow. Count only generation calls, not page assets or
		// supporting API traffic from browser-based AI applications.
		var quotaLease *roleQuotaLease
		var activeQuota roleQuotaPolicy
		quotaApplied := false
		if !enforcedWebSocket && policyEvaluation != nil && p.isRoleQuotaDestination(host) && isRoleQuotaRequest(req.Method, req.URL.Path, []byte(reqBodyFull)) {
			activeQuota = policyEvaluation.EffectiveRoleQuota()
			if activeQuota.active() {
				quotaApplied = true
				var quotaBlock *roleQuotaBlock
				quotaLease, quotaBlock = p.quota.AdmitRequest(p.cfg.Snapshot(), activeQuota, time.Now(), []byte(reqBodyFull))
				if quotaBlock != nil {
					v := quotaBlock.Verdict
					p.stats.Blocked.Add(1)
					p.providers.Track(host, provider, false)
					p.timeline.Record()
					blockedBody, _ := json.Marshal(map[string]string{
						"error": v.Reason, "rule": v.Rule, "type": v.Type,
						"detail": "Request blocked by WCF role budget", "policy_version": v.PolicyVersion,
						"bundle_version": v.BundleVersion,
					})
					retryHeader := ""
					if retry := roundedUpSeconds(quotaBlock.RetryAfter); retry > 0 {
						retryHeader = fmt.Sprintf("Retry-After: %d\r\n", retry)
					}
					entry := RequestEntry{
						Timestamp: time.Now(), Host: host, Method: req.Method, Path: req.URL.Path,
						Action: "blocked", Provider: provider, Model: model, StatusCode: quotaBlock.StatusCode,
						Verdict: "block", Detection: v.Reason, MatchedRules: localMatchedRules,
						PolicyVersion: v.PolicyVersion, BundleVersion: v.BundleVersion, RuleOutcomes: localRuleOutcomes,
						RequestID: uuid.NewString(), UserPrompt: extractUserPrompt([]byte(reqBodyStr)),
					}
					applyRoleQuotaBlockEvidence(&entry, activeQuota, quotaBlock)
					applyApplicationEvidence(&entry, appEvidence)
					applyClientRedaction(&entry, localRedaction)
					p.recordDashboardRequest(entry)
					_, _ = fmt.Fprintf(tlsConn, "HTTP/1.1 %d %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\n%sX-WCF-Blocked: true\r\n\r\n%s", quotaBlock.StatusCode, http.StatusText(quotaBlock.StatusCode), len(blockedBody), retryHeader, blockedBody)
					p.reportUsageAsync(entry)
					continue
				}
			}
		}

		start := time.Now()
		localRequestID := uuid.NewString()
		pendingPrompt := extractUserPrompt([]byte(reqBodyStr))
		pendingEntry := RequestEntry{
			Timestamp: start, Host: host, Method: req.Method, Path: req.URL.Path,
			Action: "pending", Provider: provider, Model: model,
			Verdict: localVerdict, Detection: localDetection, MatchedRules: localMatchedRules,
			PolicyVersion: localPolicyVersion, BundleVersion: localBundleVersion, RuleOutcomes: localRuleOutcomes,
			RequestID: localRequestID, RequestBody: reqBodyStr, UserPrompt: pendingPrompt,
			IsConversation: isConversationPath(req.URL.Path) && pendingPrompt != "",
			FullURL:        fullURL, QueryParams: qp, RequestHeaders: reqHeaders,
			ReqHeaderSize: reqHdrSize, ReqBodySize: reqBodySize,
		}
		if quotaApplied {
			pendingEntry.QuotaRole = activeQuota.Role
		}
		applyApplicationEvidence(&pendingEntry, appEvidence)
		applyClientRedaction(&pendingEntry, localRedaction)
		logHandle := p.beginDashboardRequest(pendingEntry)
		requestMeasurableQuotaResponse(req, quotaLease)
		resp, err := directTransport.RoundTrip(req)
		if err != nil {
			quotaCharge := quotaLease.CompleteUncertain()
			p.stats.Errors.Add(1)
			p.providers.Track(host, provider, true)
			entry := RequestEntry{
				Timestamp: start, Host: host, Method: req.Method, Path: req.URL.Path,
				Action: "error", Provider: provider, Model: model, StatusCode: http.StatusBadGateway,
				DurationMs: time.Since(start).Milliseconds(), RequestID: localRequestID,
				Verdict: localVerdict, Detection: localDetection, MatchedRules: localMatchedRules,
				PolicyVersion: localPolicyVersion, BundleVersion: localBundleVersion, RuleOutcomes: localRuleOutcomes,
				RequestBody: reqBodyStr, UserPrompt: pendingPrompt,
				IsConversation: isConversationPath(req.URL.Path) && pendingPrompt != "",
				FullURL:        fullURL, QueryParams: qp, RequestHeaders: reqHeaders,
				ReqHeaderSize: reqHdrSize, ReqBodySize: reqBodySize,
				QuotaTokensCharged: quotaCharge.Tokens, QuotaTokensEstimated: quotaCharge.Estimated,
			}
			if quotaApplied {
				entry.QuotaRole = activeQuota.Role
				if quotaCharge.Tokens > 0 {
					entry.QuotaReason = "Upstream outcome was unknown; the reserved daily budget was retained."
				}
			}
			applyApplicationEvidence(&entry, appEvidence)
			applyClientRedaction(&entry, localRedaction)
			p.completeDashboardRequest(logHandle, entry)
			p.reportUsageAsync(entry)
			tlsConn.Write([]byte("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n"))
			break
		}
		ttfbMs := time.Since(start).Milliseconds()

		// Verdict headers are internal gateway metadata. Capture them for the
		// local log and telemetry, then remove them before relaying the response.
		verdict := resp.Header.Get("X-AIFW-Verdict")
		detection := resp.Header.Get("X-AIFW-Detection")
		requestID := resp.Header.Get("X-AIFW-Request-Id")
		var matchedRules []string
		if mr := resp.Header.Get("X-AIFW-Matched-Rules"); mr != "" {
			matchedRules = strings.Split(mr, ",")
		}
		resp.Header.Del("X-AIFW-Verdict")
		resp.Header.Del("X-AIFW-Detection")
		resp.Header.Del("X-AIFW-Matched-Rules")
		resp.Header.Del("X-AIFW-Request-Id")
		if verdict == "" {
			verdict = localVerdict
		} else if localVerdict == "would_block" && verdict != "block" {
			verdict = localVerdict
		}
		if detection == "" {
			detection = localDetection
		}
		for _, ruleID := range localMatchedRules {
			appendMatchedRule(&matchedRules, ruleID)
		}
		if strings.TrimSpace(requestID) == "" {
			requestID = localRequestID
		} else {
			requestID = normalizedUsageRequestID(requestID)
		}

		// Capture response headers.
		respHeaders := captureHeaders(resp.Header)
		respHdrSize := headerSize(resp.Header)

		// TLS info from upstream connection.
		var tlsVer, tlsCipher, remoteAddr string
		if resp.TLS != nil {
			tlsVer = tlsVersionName(resp.TLS.Version)
			tlsCipher = tls.CipherSuiteName(resp.TLS.CipherSuite)
			remoteAddr = resp.TLS.ServerName
		}

		// A successful protocol switch hands ownership of the upstream
		// connection to the response body. HTTP response copying is one-way and
		// therefore cannot carry WebSocket frames sent by the client. Relay both
		// directions until either peer closes, while retaining the request's
		// bounded handshake evidence in Activity.
		if responseSwitchesProtocol(resp) || (enforcedWebSocket && resp.StatusCode == http.StatusSwitchingProtocols) {
			if enforcedWebSocket {
				if err := validateWebSocketServerHandshake(resp, req); err != nil {
					_ = resp.Body.Close()
					_ = quotaLease.Complete(roleQuotaCharge{}, false)
					p.stats.Blocked.Add(1)
					entry := RequestEntry{
						Timestamp: start, Host: host, Method: req.Method, Path: req.URL.Path,
						Action: "blocked", Provider: provider, StatusCode: http.StatusBadGateway,
						DurationMs: time.Since(start).Milliseconds(), TTFBMs: ttfbMs,
						Verdict: "block", Detection: err.Error(), MatchedRules: matchedRules,
						PolicyVersion: localPolicyVersion, BundleVersion: localBundleVersion, RuleOutcomes: localRuleOutcomes,
						RequestID: requestID, Streaming: true, FullURL: fullURL, QueryParams: qp,
						RequestHeaders: reqHeaders, HTTPVersion: resp.Proto, ReqHeaderSize: reqHdrSize,
					}
					applyApplicationEvidence(&entry, appEvidence)
					applyClientRedaction(&entry, localRedaction)
					p.completeDashboardRequest(logHandle, entry)
					p.reportUsageAsync(entry)
					writeMITMError(tlsConn, http.StatusBadGateway, "upstream WebSocket handshake rejected")
					return
				}
				session := webSocketPolicySession{
					proxy: p, host: host, provider: provider, path: req.URL.Path, fullURL: fullURL,
					requestHeaders: reqHeaders, httpVersion: resp.Proto, remoteAddr: remoteAddr,
					tlsVersion: tlsVer, tlsCipher: tlsCipher, model: webSocketModel, modelRequired: webSocketModelRequired,
				}
				relay := relayMITMEnforcedWebSocketResponse(tlsConn, br, resp, &session)
				durationMs := time.Since(start).Milliseconds()
				_ = quotaLease.Complete(roleQuotaCharge{}, false)
				action := "direct"
				if relay.Err != nil {
					action = "error"
					p.stats.Errors.Add(1)
					p.providers.Track(host, provider, true)
					if detection == "" {
						detection = "WebSocket relay failed"
					}
					slog.Debug("mitm_websocket_policy_relay_failed", "host", host, "err", relay.Err)
				} else {
					p.stats.Direct.Add(1)
					p.providers.Track(host, provider, false)
				}
				entry := RequestEntry{
					Timestamp: start, Host: host, Method: req.Method, Path: req.URL.Path,
					Action: action, Provider: provider, StatusCode: resp.StatusCode,
					DurationMs: durationMs, TTFBMs: ttfbMs, BytesIn: relay.UpstreamToClient,
					Verdict: verdict, Detection: detection, MatchedRules: matchedRules,
					PolicyVersion: localPolicyVersion, BundleVersion: localBundleVersion, RuleOutcomes: localRuleOutcomes,
					RequestID: requestID, Model: model, RequestBody: reqBodyStr,
					Streaming: true, UserPrompt: pendingPrompt,
					IsConversation: isConversationPath(req.URL.Path) && pendingPrompt != "",
					FullURL:        fullURL, QueryParams: qp, RequestHeaders: reqHeaders, ResponseHeaders: respHeaders,
					HTTPVersion: resp.Proto, RemoteAddr: remoteAddr, TLSVersion: tlsVer, TLSCipher: tlsCipher,
					ReqHeaderSize: reqHdrSize, ReqBodySize: reqBodySize,
					RespHeaderSize: respHdrSize, RespBodySize: relay.UpstreamToClient,
				}
				applyApplicationEvidence(&entry, appEvidence)
				applyClientRedaction(&entry, localRedaction)
				p.completeDashboardRequest(logHandle, entry)
				p.timeline.Record()
				p.reportUsageAsync(entry)
				return
			}
			relay := relayProtocolSwitchResponse(tlsConn, br, resp)
			durationMs := time.Since(start).Milliseconds()
			_ = quotaLease.Complete(roleQuotaCharge{}, false)
			action := "direct"
			if relay.Err != nil {
				action = "error"
				p.stats.Errors.Add(1)
				p.providers.Track(host, provider, true)
				if detection == "" {
					detection = "Protocol upgrade relay failed"
				}
				slog.Debug("mitm_protocol_switch_relay_failed", "host", host, "err", relay.Err)
			} else {
				p.stats.Direct.Add(1)
				p.providers.Track(host, provider, false)
			}
			entry := RequestEntry{
				Timestamp: start, Host: host, Method: req.Method, Path: req.URL.Path,
				Action: action, Provider: provider, StatusCode: resp.StatusCode,
				DurationMs: durationMs, TTFBMs: ttfbMs, BytesIn: relay.UpstreamToClient,
				Verdict: verdict, Detection: detection, MatchedRules: matchedRules,
				PolicyVersion: localPolicyVersion, BundleVersion: localBundleVersion, RuleOutcomes: localRuleOutcomes,
				RequestID: requestID, Model: model, RequestBody: reqBodyStr,
				Streaming: true, UserPrompt: pendingPrompt,
				IsConversation: isConversationPath(req.URL.Path) && pendingPrompt != "",
				FullURL:        fullURL, QueryParams: qp, RequestHeaders: reqHeaders, ResponseHeaders: respHeaders,
				HTTPVersion: resp.Proto, RemoteAddr: remoteAddr, TLSVersion: tlsVer, TLSCipher: tlsCipher,
				ReqHeaderSize: reqHdrSize, ReqBodySize: reqBodySize,
				RespHeaderSize: respHdrSize, RespBodySize: relay.UpstreamToClient,
			}
			if quotaApplied {
				entry.QuotaRole = activeQuota.Role
			}
			applyApplicationEvidence(&entry, appEvidence)
			applyClientRedaction(&entry, localRedaction)
			p.completeDashboardRequest(logHandle, entry)
			p.timeline.Record()
			p.reportUsageAsync(entry)
			return
		}

		// Capture response body: tee into a buffer while writing to client.
		ct := resp.Header.Get("Content-Type")
		isSSE := strings.HasPrefix(ct, "text/event-stream")

		respCapture := newCaptureWriter(maxBodyCapture)

		// Force HTTP/1.1 — the MITM speaks HTTP/1.1 with the client even
		// if the upstream responded with HTTP/2.
		resp.ProtoMajor = 1
		resp.ProtoMinor = 1
		resp.Proto = "HTTP/1.1"

		// Write the complete response back to the decrypted client stream.
		// Unknown-length bodies are converted to HTTP/1.1 chunked framing. The
		// capture writer retains only a bounded prefix without changing or
		// pre-reading the relayed body.
		relayErr := writeCapturedHTTPResponse(tlsConn, resp, respCapture)
		if relayErr != nil {
			slog.Debug("mitm_write_failed", "host", host, "err", relayErr)
		}
		resp.Body.Close()
		durationMs := time.Since(start).Milliseconds()

		// Decode captured response body.
		compressedSize := respCapture.Total()
		relayComplete := relayErr == nil
		responseComplete := relayComplete && respCapture.Complete()
		respBody, decodedComplete := decompressBodyForCapture(respCapture.Bytes(), resp.Header.Get("Content-Encoding"))
		quotaResponseComplete := responseComplete && decodedComplete
		var respBodyStr string
		if isSSE {
			respBodyStr = reassembleSSE(respBody)
		} else {
			respBodyStr = capturedResponseBodyString(
				respBody, resp.Header.Get("Content-Type"),
				resp.Header.Get("Content-Encoding"), decodedComplete,
			)
		}

		action := "direct"
		p.stats.Direct.Add(1)

		// Extract conversation fields.
		userPrompt := extractUserPrompt([]byte(reqBodyStr))
		var aiResponse string
		if isSSE {
			aiResponse = truncateStr(respBodyStr, 4000)
		} else {
			aiResponse = extractAIResponse([]byte(respBodyStr))
		}
		isConv := isConversationPath(req.URL.Path) && userPrompt != ""
		inputTok, outputTok, totalTok := extractTokenUsage(respBody)
		quotaCharge := roleQuotaCharge{}
		if quotaLease != nil {
			successful := resp.StatusCode >= http.StatusOK && resp.StatusCode < http.StatusMultipleChoices
			candidate := roleQuotaCharge{}
			if successful {
				candidate = quotaChargeForResponse(inputTok, outputTok, totalTok, roleQuotaObservation{
					RequestBody:       reqBodyFull,
					ResponseBody:      respBody,
					ResponseWireBytes: compressedSize,
					ResponseComplete:  quotaResponseComplete,
					RetainReservation: !relayComplete || quotaResponseNeedsReservation(resp.Header.Get("Content-Encoding"), quotaResponseComplete),
					ReservedTokens:    quotaLease.reservedTokens,
				})
			}
			quotaCharge = quotaLease.Complete(candidate, successful)
		}
		reportedTotalTok := totalTok
		if reportedTotalTok == 0 && quotaCharge.Estimated {
			reportedTotalTok = quotaCharge.Tokens
		}

		slog.Debug("mitm_capture", "host", host, "method", req.Method,
			"status", resp.StatusCode, "reqBodyLen", len(reqBodyStr), "respBodyLen", len(respBodyStr))

		entry := RequestEntry{
			Timestamp:            start,
			Host:                 host,
			Method:               req.Method,
			Path:                 req.URL.Path,
			Action:               action,
			Provider:             provider,
			StatusCode:           resp.StatusCode,
			DurationMs:           durationMs,
			TTFBMs:               ttfbMs,
			BytesIn:              compressedSize,
			Verdict:              verdict,
			Detection:            detection,
			MatchedRules:         matchedRules,
			PolicyVersion:        localPolicyVersion,
			BundleVersion:        localBundleVersion,
			RuleOutcomes:         localRuleOutcomes,
			RequestID:            requestID,
			Model:                model,
			RequestBody:          reqBodyStr,
			ResponseBody:         respBodyStr,
			Streaming:            isSSE,
			UserPrompt:           userPrompt,
			AIResponse:           aiResponse,
			IsConversation:       isConv,
			InputTokens:          inputTok,
			OutputTokens:         outputTok,
			TotalTokens:          reportedTotalTok,
			QuotaTokensCharged:   quotaCharge.Tokens,
			QuotaTokensEstimated: quotaCharge.Estimated,
			FullURL:              fullURL,
			QueryParams:          qp,
			RequestHeaders:       reqHeaders,
			ResponseHeaders:      respHeaders,
			HTTPVersion:          resp.Proto,
			RemoteAddr:           remoteAddr,
			TLSVersion:           tlsVer,
			TLSCipher:            tlsCipher,
			ReqHeaderSize:        reqHdrSize,
			ReqBodySize:          reqBodySize,
			RespHeaderSize:       respHdrSize,
			RespBodySize:         compressedSize,
		}
		if quotaApplied {
			entry.QuotaRole = activeQuota.Role
		}
		applyApplicationEvidence(&entry, appEvidence)
		applyClientRedaction(&entry, localRedaction)
		p.completeDashboardRequest(logHandle, entry)
		p.providers.Track(host, provider, false)
		p.timeline.Record()
		p.reportUsageAsync(entry)
	}
}

// recordMITMTransportError makes failures before a decrypted HTTP request is
// available visible in Recent Requests. Raw TLS and certificate errors can
// contain implementation details, so dashboard evidence is intentionally
// limited to a fixed stage description and destination metadata.
func (p *Proxy) recordMITMTransportError(host, provider, detection string) {
	p.stats.Errors.Add(1)
	if provider != "" {
		p.providers.Track(host, provider, true)
		p.timeline.Record()
	}
	p.recordDashboardRequest(RequestEntry{
		Timestamp:  time.Now(),
		Host:       host,
		Method:     http.MethodConnect,
		Action:     "error",
		Provider:   provider,
		StatusCode: http.StatusBadGateway,
		Detection:  detection,
		RequestID:  uuid.NewString(),
	})
}

// recordMITMRequestError records failures after the decrypted request line is
// available but before a body can be inspected. Never retain the body, headers,
// query string, or raw read error on this path.
func (p *Proxy) recordMITMRequestError(host, provider, method string, status int, detection string) {
	p.stats.Errors.Add(1)
	if provider != "" {
		p.providers.Track(host, provider, true)
		p.timeline.Record()
	}
	p.recordDashboardRequest(RequestEntry{
		Timestamp:  time.Now(),
		Host:       host,
		Method:     method,
		Action:     "error",
		Provider:   provider,
		StatusCode: status,
		Detection:  detection,
		RequestID:  uuid.NewString(),
	})
}

func (p *Proxy) blockMITMDestinationPolicy(conn net.Conn, req *http.Request, host, provider string, verdict *BlockVerdict) {
	status := http.StatusForbidden
	if verdict.Type == "policy_unavailable" || verdict.Type == "application_policy_invalid" {
		status = http.StatusServiceUnavailable
	}
	body, _ := json.Marshal(map[string]string{
		"error": verdict.Reason, "rule": verdict.Rule, "type": verdict.Type,
		"policy_version": verdict.PolicyVersion, "bundle_version": verdict.BundleVersion,
	})
	p.stats.Blocked.Add(1)
	p.providers.Track(host, provider, false)
	p.timeline.Record()
	entry := RequestEntry{
		Timestamp: time.Now(), Host: host, Method: req.Method, Path: req.URL.Path,
		Action: "blocked", Provider: provider, StatusCode: status, Verdict: "block",
		Detection: verdict.Label, MatchedRules: []string{verdict.Rule}, RequestID: uuid.NewString(),
		PolicyVersion: verdict.PolicyVersion, BundleVersion: verdict.BundleVersion,
		EvidenceProof: verdict.EvidenceProof,
	}
	applyApplicationEvidence(&entry, applicationEvidence(verdict))
	p.recordDashboardRequest(entry)
	_, _ = fmt.Fprintf(conn, "HTTP/1.1 %d %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\nX-WCF-Blocked: true\r\n\r\n%s", status, http.StatusText(status), len(body), body)
	p.reportUsageAsync(entry)
}

// handleConnectTunnel does a plain opaque TCP tunnel (no TLS inspection).
func (p *Proxy) handleConnectTunnel(
	w http.ResponseWriter,
	r *http.Request,
	host, provider string,
	applicationVerdict *BlockVerdict,
	policyVersion, bundleVersion string,
	evidenceProof *clientEvidenceProof,
) {
	targetAddr := r.Host
	if !strings.Contains(targetAddr, ":") {
		targetAddr += ":443"
	}

	isAI := p.isAIHost(host) && strings.TrimSpace(provider) != ""
	if !isAI {
		provider = ""
	}
	start := time.Now()
	entry := RequestEntry{
		Timestamp: start, Host: host, Method: http.MethodConnect, Action: "pending",
		Provider: provider, RequestID: uuid.NewString(), PolicyVersion: policyVersion, BundleVersion: bundleVersion,
	}
	if applicationVerdict != nil {
		recordObservedPolicy(applicationVerdict, &entry.Verdict, &entry.Detection, &entry.MatchedRules)
	}
	applyApplicationEvidence(&entry, applicationEvidenceWithIdentity(applicationVerdict, policyVersion, bundleVersion, evidenceProof))
	logHandle := p.beginDashboardRequest(entry)
	if isAI {
		p.providers.Track(host, provider, false)
		p.timeline.Record()
	}
	finalize := func(action string, statusCode int) {
		entry.Action = action
		entry.StatusCode = statusCode
		entry.DurationMs = time.Since(start).Milliseconds()
		if action == "error" {
			p.stats.Errors.Add(1)
			if isAI {
				p.providers.MarkError(host, provider)
			}
		} else {
			p.stats.Direct.Add(1)
		}
		p.completeDashboardRequest(logHandle, entry)
		if isAI {
			p.reportUsageAsync(entry)
		}
	}

	dest, err := net.DialTimeout("tcp", targetAddr, 10*time.Second)
	if err != nil {
		finalize("error", http.StatusBadGateway)
		http.Error(w, "gateway unreachable", http.StatusBadGateway)
		return
	}

	hj, ok := w.(http.Hijacker)
	if !ok {
		dest.Close()
		finalize("error", http.StatusInternalServerError)
		http.Error(w, "hijack not supported", http.StatusInternalServerError)
		return
	}

	// Hijack BEFORE writing the response so Go doesn't inject extra headers
	// (Date, Content-Length) into the CONNECT reply — some clients misread
	// those as body and corrupt the tunnel. Mirrors handleConnectMITM.
	client, bufrw, err := hj.Hijack()
	if err != nil {
		dest.Close()
		finalize("error", http.StatusInternalServerError)
		return
	}
	if _, err := bufrw.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		client.Close()
		dest.Close()
		finalize("error", http.StatusBadGateway)
		return
	}
	if err := bufrw.Flush(); err != nil {
		client.Close()
		dest.Close()
		finalize("error", http.StatusBadGateway)
		return
	}
	finalize("direct", http.StatusOK)
	if isAI {
		slog.Debug("connect_direct_ai", "host", host)
	} else {
		slog.Debug("connect_direct", "host", host)
	}

	go transfer(dest, client)
	go transfer(client, dest)
}

// handleHTTP handles plain HTTP (non-CONNECT) requests in the effective guest
// or administrator capture scope.
func (p *Proxy) handleHTTP(w http.ResponseWriter, r *http.Request) {
	host := hostOnly(r.Host)
	provider := p.providerForHost(host)
	inPolicyScope := p.isAIHost(host)
	if !inPolicyScope {
		provider = ""
	}
	isAI := strings.TrimSpace(provider) != ""
	var applicationVerdict *BlockVerdict
	policyEvaluation := p.currentPolicyEvaluation(inPolicyScope)
	policyVersion, bundleVersion := "", ""
	if policyEvaluation != nil {
		applicationVerdict, policyVersion, bundleVersion = policyEvaluation.EvaluateApplicationWithIdentity(host)
		if applicationVerdict != nil && applicationVerdict.Blocked {
			p.blockDestinationPolicy(w, r, host, provider, applicationVerdict)
			return
		}
	}
	enforcedWebSocket, webSocketErr := p.prepareEnforcedWebSocketUpgrade(r, inPolicyScope, policyEvaluation)
	if webSocketErr != nil {
		entry := p.recordWebSocketHandshakeFailure(host, provider, r.Method, r.URL.Path, webSocketErr, policyEvaluation)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-WCF-Blocked", "true")
		w.WriteHeader(entry.StatusCode)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": entry.Detection, "type": "websocket_handshake_denied"})
		return
	}
	webSocketModelSelection, webSocketModelRequired := webSocketHandshakeModel(r)
	if enforcedWebSocket && webSocketModelSelection.present && !webSocketModelSelection.valid {
		failure := &webSocketHandshakeError{Status: http.StatusBadRequest, Reason: "Invalid or ambiguous WebSocket query model"}
		entry := p.recordWebSocketHandshakeFailure(host, provider, r.Method, r.URL.Path, failure, policyEvaluation)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-WCF-Blocked", "true")
		w.WriteHeader(entry.StatusCode)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": entry.Detection, "type": "websocket_handshake_denied"})
		return
	}
	webSocketModel := webSocketModelSelection.value
	var webSocketHandshakeProviderVerdict *BlockVerdict
	if enforcedWebSocket && webSocketModelSelection.present {
		webSocketHandshakeProviderVerdict = policyEvaluation.EvaluateProvider(host, provider, webSocketModel, r.URL.Path)
		if webSocketHandshakeProviderVerdict != nil && webSocketHandshakeProviderVerdict.Blocked {
			failure := &webSocketHandshakeError{
				Status: http.StatusForbidden, Reason: webSocketHandshakeProviderVerdict.Reason,
				Model: webSocketModel, Verdict: webSocketHandshakeProviderVerdict,
			}
			entry := p.recordWebSocketHandshakeFailure(host, provider, r.Method, r.URL.Path, failure, policyEvaluation)
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("X-WCF-Blocked", "true")
			w.WriteHeader(entry.StatusCode)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": failure.Reason, "type": "websocket_model_denied"})
			return
		}
	}

	// Always forward directly to the real upstream (visibility mode).
	if r.URL.Host == "" {
		r.URL.Host = r.Host
	}
	if r.URL.Scheme == "" {
		r.URL.Scheme = "http"
	}
	// Track provider + timeline for AI hosts.
	if isAI {
		p.providers.Track(host, provider, false)
		p.timeline.Record()
	}

	// Capture request headers and body for every destination selected by the
	// effective guest or administrator scope.
	var reqHeaders map[string]string
	var reqHdrSize, reqBodySize int64
	var reqBodyStr, reqBodyFull, model string
	var qp map[string]string
	fullURL := r.URL.String()

	if inPolicyScope {
		reqHeaders = captureHeaders(r.Header)
		if enforcedWebSocket {
			reqHeaders = safeWebSocketActivityHeaders(reqHeaders)
		}
		reqHdrSize = headerSize(r.Header)
		qp = parseQueryParams(r.URL.RequestURI())
		if r.Body != nil && r.Body != http.NoBody {
			reqBytes, err := readInspectedRequestBody(r.Body, r.ContentLength)
			if err != nil {
				status := http.StatusBadRequest
				message := "failed to read request body"
				if errors.Is(err, errRequestBodyTooLarge) {
					status = http.StatusRequestEntityTooLarge
					message = errRequestBodyTooLarge.Error()
				}
				slog.Warn("http_read_body_rejected", "host", host, "status", status, "err", err)
				w.Header().Set("Connection", "close")
				http.Error(w, message, status)
				return
			}
			reqBodySize = int64(len(reqBytes))
			reqBodyStr = capturedBodyString(reqBytes, r.Header.Get("Content-Type"))
			reqBodyFull = string(reqBytes) // full body for DLP — display uses the truncated copy
			r.Body = io.NopCloser(bytes.NewReader(reqBytes))
			r.ContentLength = int64(len(reqBytes))
			r.TransferEncoding = nil
			r.Header.Del("Transfer-Encoding")
			r.Header.Del("Expect")
			model = extractModel(reqBytes)
		}
	}
	if enforcedWebSocket {
		model = webSocketModel
		fullURL = safeWebSocketActivityURL(r, "http", host)
		qp = nil
	}

	// --- Enforcement: evaluate policies before forwarding ---
	var localVerdict, localDetection string
	var localMatchedRules []string
	var localRuleOutcomes []PolicyRuleOutcome
	var localRedaction *clientContentRedaction
	appEvidence := applicationEvidenceWithIdentity(
		applicationVerdict, policyVersion, bundleVersion, policyEvaluationEvidenceProof(policyEvaluation),
		policyEvaluationAssignedRole(policyEvaluation),
	)
	localPolicyVersion := appEvidence.PolicyVersion
	localBundleVersion := bundleVersion
	if applicationVerdict != nil {
		recordObservedPolicy(applicationVerdict, &localVerdict, &localDetection, &localMatchedRules)
	}
	if webSocketHandshakeProviderVerdict != nil {
		recordObservedPolicy(webSocketHandshakeProviderVerdict, &localVerdict, &localDetection, &localMatchedRules)
	}
	if inPolicyScope && policyEvaluation != nil && !enforcedWebSocket {
		inspectPromptContent := isRoleQuotaRequest(r.Method, r.URL.Path, []byte(reqBodyFull))
		var runtimeRuleBlock *BlockVerdict
		geminiRuntimePreEvaluated := inspectPromptContent && isGeminiWebStreamGeneratePath(r.URL.Path)
		if geminiRuntimePreEvaluated {
			runtimeRuleBlock = recordRuntimeRuleVerdicts(
				policyEvaluation.EvaluateRuntimeRules(host, reqBodyFull),
				&localVerdict, &localDetection, &localMatchedRules, &localRuleOutcomes, &localPolicyVersion,
			)
		}
		if v := policyEvaluation.EvaluateProvider(host, provider, model, r.URL.Path); v != nil {
			if !v.Blocked {
				recordObservedPolicy(v, &localVerdict, &localDetection, &localMatchedRules)
			} else {
				appendMatchedRule(&localMatchedRules, v.Rule)
				p.stats.Blocked.Add(1)
				blockedPrompt := extractUserPrompt([]byte(reqBodyStr))
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("X-WCF-Blocked", "true")
				entry := RequestEntry{
					Timestamp: time.Now(), Host: host, Method: r.Method,
					Path: r.URL.Path, Action: "blocked", Provider: provider,
					Model: model, StatusCode: 403, Verdict: "block", Detection: v.Label,
					MatchedRules: localMatchedRules, RequestID: uuid.NewString(),
					PolicyVersion: localPolicyVersion, BundleVersion: localBundleVersion, RuleOutcomes: localRuleOutcomes,
					UserPrompt: blockedPrompt, IsConversation: isConversationPath(r.URL.Path) && blockedPrompt != "",
				}
				applyApplicationEvidence(&entry, appEvidence)
				p.recordDashboardRequest(entry)
				w.WriteHeader(403)
				_ = json.NewEncoder(w).Encode(map[string]string{
					"error": v.Reason, "rule": v.Rule, "type": "policy_block",
				})
				p.reportUsageAsync(entry)
				return
			}
		}
		if inspectPromptContent {
			if !geminiRuntimePreEvaluated {
				runtimeRuleBlock = recordRuntimeRuleVerdicts(
					policyEvaluation.EvaluateRuntimeRules(host, reqBodyFull),
					&localVerdict, &localDetection, &localMatchedRules, &localRuleOutcomes, &localPolicyVersion,
				)
			}
			if v := runtimeRuleBlock; v != nil {
				p.stats.Blocked.Add(1)
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("X-WCF-Blocked", "true")
				entry := RequestEntry{
					Timestamp: time.Now(), Host: host, Method: r.Method, Path: r.URL.Path,
					Action: "blocked", Provider: provider, Model: model, StatusCode: http.StatusForbidden,
					Verdict: "block", Detection: v.Label, MatchedRules: localMatchedRules,
					PolicyVersion: localPolicyVersion, BundleVersion: localBundleVersion, RuleOutcomes: localRuleOutcomes,
					RequestID:  uuid.NewString(),
					UserPrompt: extractUserPrompt([]byte(reqBodyStr)),
				}
				applyApplicationEvidence(&entry, appEvidence)
				p.recordDashboardRequest(entry)
				w.WriteHeader(403)
				_ = json.NewEncoder(w).Encode(map[string]string{
					"error": v.Reason, "rule": v.Rule, "type": "content_rule_block", "policy_version": v.PolicyVersion,
					"bundle_version": v.BundleVersion,
				})
				p.reportUsageAsync(entry)
				return
			}
			// A signed managed PII outcome is authoritative for the inspected
			// current prompt. Do not let legacy role DLP override its action.
			if !hasManagedPIIRuleOutcome(localRuleOutcomes) {
				if v := policyEvaluation.EvaluateRequestContent(host, reqBodyFull); v != nil {
					if !v.Blocked {
						recordObservedPolicy(v, &localVerdict, &localDetection, &localMatchedRules)
					} else {
						appendMatchedRule(&localMatchedRules, v.Rule)
						p.stats.Blocked.Add(1)
						w.Header().Set("Content-Type", "application/json")
						w.Header().Set("X-WCF-Blocked", "true")
						entry := RequestEntry{
							Timestamp: time.Now(), Host: host, Method: r.Method,
							Path: r.URL.Path, Action: "blocked", Provider: provider,
							Model: model, StatusCode: 403, Verdict: "block",
							Detection: v.Label + " (" + v.Redact + ")", MatchedRules: localMatchedRules, RequestID: uuid.NewString(),
							PolicyVersion: localPolicyVersion, BundleVersion: localBundleVersion, RuleOutcomes: localRuleOutcomes,
							UserPrompt: extractUserPrompt([]byte(reqBodyStr)),
						}
						applyApplicationEvidence(&entry, appEvidence)
						p.recordDashboardRequest(entry)
						w.WriteHeader(403)
						_ = json.NewEncoder(w).Encode(map[string]string{
							"error": v.Reason, "rule": v.Rule, "type": "content_block",
						})
						p.reportUsageAsync(entry)
						return
					}
				}
			}
			var redactErr error
			localRedaction, redactErr = policyEvaluation.RedactRequestContent(host, []byte(reqBodyFull))
			if redactErr != nil {
				p.stats.Blocked.Add(1)
				const message = "Sensitive content could not be safely redacted"
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("X-WCF-Blocked", "true")
				entry := RequestEntry{
					Timestamp: time.Now(), Host: host, Method: r.Method, Path: r.URL.Path,
					Action: "blocked", Provider: provider, Model: model, StatusCode: http.StatusForbidden,
					Verdict: "block", Detection: message, MatchedRules: localMatchedRules,
					PolicyVersion: localPolicyVersion, BundleVersion: localBundleVersion, RuleOutcomes: localRuleOutcomes,
					RequestID: uuid.NewString(), UserPrompt: extractUserPrompt([]byte(reqBodyStr)),
				}
				applyApplicationEvidence(&entry, appEvidence)
				p.recordDashboardRequest(entry)
				w.WriteHeader(http.StatusForbidden)
				_ = json.NewEncoder(w).Encode(map[string]string{
					"error": message, "type": "content_redaction_failed",
				})
				p.reportUsageAsync(entry)
				return
			}
			if localRedaction != nil {
				reqBodyFull = string(localRedaction.Body)
				reqBodyStr = capturedBodyString(localRedaction.Body, r.Header.Get("Content-Type"))
				reqBodySize = int64(len(localRedaction.Body))
				r.Body = io.NopCloser(bytes.NewReader(localRedaction.Body))
				r.ContentLength = int64(len(localRedaction.Body))
				r.TransferEncoding = nil
				r.Header.Del("Content-Length")
				appendMatchedRule(&localMatchedRules, localRedaction.Rule)
				if localDetection == "" {
					localDetection = localRedaction.Description
				}
			}
		}
	}

	var quotaLease *roleQuotaLease
	var activeQuota roleQuotaPolicy
	quotaApplied := false
	if !enforcedWebSocket && isAI && policyEvaluation != nil && p.isRoleQuotaDestination(host) && isRoleQuotaRequest(r.Method, r.URL.Path, []byte(reqBodyFull)) {
		activeQuota = policyEvaluation.EffectiveRoleQuota()
		if activeQuota.active() {
			quotaApplied = true
			var quotaBlock *roleQuotaBlock
			quotaLease, quotaBlock = p.quota.AdmitRequest(p.cfg.Snapshot(), activeQuota, time.Now(), []byte(reqBodyFull))
			if quotaBlock != nil {
				v := quotaBlock.Verdict
				p.stats.Blocked.Add(1)
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("X-WCF-Blocked", "true")
				if retry := roundedUpSeconds(quotaBlock.RetryAfter); retry > 0 {
					w.Header().Set("Retry-After", fmt.Sprintf("%d", retry))
				}
				entry := RequestEntry{
					Timestamp: time.Now(), Host: host, Method: r.Method, Path: r.URL.Path,
					Action: "blocked", Provider: provider, Model: model, StatusCode: quotaBlock.StatusCode,
					Verdict: "block", Detection: v.Reason, MatchedRules: localMatchedRules,
					PolicyVersion: v.PolicyVersion, BundleVersion: v.BundleVersion, RuleOutcomes: localRuleOutcomes,
					RequestID: uuid.NewString(), UserPrompt: extractUserPrompt([]byte(reqBodyStr)),
				}
				applyRoleQuotaBlockEvidence(&entry, activeQuota, quotaBlock)
				applyApplicationEvidence(&entry, appEvidence)
				applyClientRedaction(&entry, localRedaction)
				p.recordDashboardRequest(entry)
				w.WriteHeader(quotaBlock.StatusCode)
				_ = json.NewEncoder(w).Encode(map[string]string{
					"error": v.Reason, "rule": v.Rule, "type": v.Type,
					"policy_version": v.PolicyVersion, "bundle_version": v.BundleVersion,
				})
				p.reportUsageAsync(entry)
				return
			}
		}
	}

	r.RequestURI = ""
	start := time.Now()
	localRequestID := uuid.NewString()
	pendingPrompt := extractUserPrompt([]byte(reqBodyStr))
	pendingEntry := RequestEntry{
		Timestamp: start, Host: host, Method: r.Method, Path: r.URL.Path,
		Action: "pending", Provider: provider, Model: model,
		Verdict: localVerdict, Detection: localDetection, MatchedRules: localMatchedRules,
		PolicyVersion: localPolicyVersion, BundleVersion: localBundleVersion, RuleOutcomes: localRuleOutcomes,
		RequestID: localRequestID, RequestBody: reqBodyStr, UserPrompt: pendingPrompt,
		IsConversation: isConversationPath(r.URL.Path) && pendingPrompt != "",
		FullURL:        fullURL, QueryParams: qp, RequestHeaders: reqHeaders,
		ReqHeaderSize: reqHdrSize, ReqBodySize: reqBodySize,
	}
	if quotaApplied {
		pendingEntry.QuotaRole = activeQuota.Role
	}
	applyApplicationEvidence(&pendingEntry, appEvidence)
	applyClientRedaction(&pendingEntry, localRedaction)
	logHandle := p.beginDashboardRequest(pendingEntry)
	requestMeasurableQuotaResponse(r, quotaLease)
	resp, err := directTransport.RoundTrip(r)
	if err != nil {
		quotaCharge := quotaLease.CompleteUncertain()
		p.stats.Errors.Add(1)
		if isAI {
			p.providers.MarkError(host, provider)
		}
		entry := RequestEntry{
			Timestamp: start, Host: host, Method: r.Method,
			Path: r.URL.Path, Action: "error", Provider: provider, Model: model,
			StatusCode: http.StatusBadGateway, DurationMs: time.Since(start).Milliseconds(), RequestID: localRequestID,
			Verdict: localVerdict, Detection: localDetection, MatchedRules: localMatchedRules,
			PolicyVersion: localPolicyVersion, BundleVersion: localBundleVersion, RuleOutcomes: localRuleOutcomes,
			RequestBody: reqBodyStr, UserPrompt: pendingPrompt,
			IsConversation: isConversationPath(r.URL.Path) && pendingPrompt != "",
			FullURL:        fullURL, QueryParams: qp, RequestHeaders: reqHeaders,
			ReqHeaderSize: reqHdrSize, ReqBodySize: reqBodySize,
			QuotaTokensCharged: quotaCharge.Tokens, QuotaTokensEstimated: quotaCharge.Estimated,
		}
		if quotaApplied {
			entry.QuotaRole = activeQuota.Role
			if quotaCharge.Tokens > 0 {
				entry.QuotaReason = "Upstream outcome was unknown; the reserved daily budget was retained."
			}
		}
		applyApplicationEvidence(&entry, appEvidence)
		applyClientRedaction(&entry, localRedaction)
		p.completeDashboardRequest(logHandle, entry)
		if isAI {
			p.reportUsageAsync(entry)
		}
		http.Error(w, "upstream error: "+err.Error(), http.StatusBadGateway)
		return
	}
	ttfbMs := time.Since(start).Milliseconds()

	// Extract gateway verdict headers before forwarding (present when enforcement mode is active).
	verdict := resp.Header.Get("X-AIFW-Verdict")
	detection := resp.Header.Get("X-AIFW-Detection")
	requestID := resp.Header.Get("X-AIFW-Request-Id")
	var matchedRules []string
	if mr := resp.Header.Get("X-AIFW-Matched-Rules"); mr != "" {
		matchedRules = strings.Split(mr, ",")
	}
	resp.Header.Del("X-AIFW-Verdict")
	resp.Header.Del("X-AIFW-Detection")
	resp.Header.Del("X-AIFW-Matched-Rules")
	resp.Header.Del("X-AIFW-Request-Id")
	if verdict == "" {
		verdict = localVerdict
	} else if localVerdict == "would_block" && verdict != "block" {
		verdict = localVerdict
	}
	if detection == "" {
		detection = localDetection
	}
	for _, ruleID := range localMatchedRules {
		appendMatchedRule(&matchedRules, ruleID)
	}
	if strings.TrimSpace(requestID) == "" {
		requestID = localRequestID
	} else {
		requestID = normalizedUsageRequestID(requestID)
	}

	if responseSwitchesProtocol(resp) || (enforcedWebSocket && resp.StatusCode == http.StatusSwitchingProtocols) {
		if enforcedWebSocket {
			if err := validateWebSocketServerHandshake(resp, r); err != nil {
				_ = resp.Body.Close()
				_ = quotaLease.Complete(roleQuotaCharge{}, false)
				p.stats.Blocked.Add(1)
				entry := RequestEntry{
					Timestamp: start, Host: host, Method: r.Method, Path: r.URL.Path,
					Action: "blocked", Provider: provider, StatusCode: http.StatusBadGateway,
					DurationMs: time.Since(start).Milliseconds(), TTFBMs: ttfbMs,
					Verdict: "block", Detection: err.Error(), MatchedRules: matchedRules,
					PolicyVersion: localPolicyVersion, BundleVersion: localBundleVersion, RuleOutcomes: localRuleOutcomes,
					RequestID: requestID, Streaming: true, FullURL: fullURL, QueryParams: qp,
					RequestHeaders: reqHeaders, HTTPVersion: resp.Proto, ReqHeaderSize: reqHdrSize,
				}
				applyApplicationEvidence(&entry, appEvidence)
				applyClientRedaction(&entry, localRedaction)
				p.completeDashboardRequest(logHandle, entry)
				if isAI {
					p.reportUsageAsync(entry)
				}
				http.Error(w, "upstream WebSocket handshake rejected", http.StatusBadGateway)
				return
			}
			respHeaders := captureHeaders(resp.Header)
			respHdrSize := headerSize(resp.Header)
			session := webSocketPolicySession{
				proxy: p, host: host, provider: provider, path: r.URL.Path, fullURL: fullURL,
				requestHeaders: reqHeaders, httpVersion: resp.Proto, model: webSocketModel, modelRequired: webSocketModelRequired,
			}
			if resp.TLS != nil {
				session.tlsVersion = tlsVersionName(resp.TLS.Version)
				session.tlsCipher = tls.CipherSuiteName(resp.TLS.CipherSuite)
			}
			relay := relayHTTPEnforcedWebSocketResponse(w, resp, &session)
			durationMs := time.Since(start).Milliseconds()
			_ = quotaLease.Complete(roleQuotaCharge{}, false)
			action := "direct"
			if relay.Err != nil {
				action = "error"
				p.stats.Errors.Add(1)
				if isAI {
					p.providers.MarkError(host, provider)
				}
				if detection == "" {
					detection = "WebSocket relay failed"
				}
				slog.Debug("http_websocket_policy_relay_failed", "host", host, "err", relay.Err)
			} else {
				p.stats.Direct.Add(1)
			}
			entry := RequestEntry{
				Timestamp: start, Host: host, Method: r.Method, Path: r.URL.Path,
				Action: action, Provider: provider, StatusCode: resp.StatusCode,
				DurationMs: durationMs, TTFBMs: ttfbMs, BytesIn: relay.UpstreamToClient,
				Verdict: verdict, Detection: detection, MatchedRules: matchedRules,
				PolicyVersion: localPolicyVersion, BundleVersion: localBundleVersion, RuleOutcomes: localRuleOutcomes,
				RequestID: requestID, Model: model, RequestBody: reqBodyStr,
				Streaming: true, UserPrompt: pendingPrompt,
				IsConversation: isConversationPath(r.URL.Path) && pendingPrompt != "",
				FullURL:        fullURL, QueryParams: qp, RequestHeaders: reqHeaders, ResponseHeaders: respHeaders,
				HTTPVersion: resp.Proto, ReqHeaderSize: reqHdrSize, ReqBodySize: reqBodySize,
				RespHeaderSize: respHdrSize, RespBodySize: relay.UpstreamToClient,
			}
			if resp.TLS != nil {
				entry.TLSVersion = tlsVersionName(resp.TLS.Version)
				entry.TLSCipher = tls.CipherSuiteName(resp.TLS.CipherSuite)
			}
			applyApplicationEvidence(&entry, appEvidence)
			applyClientRedaction(&entry, localRedaction)
			p.completeDashboardRequest(logHandle, entry)
			if isAI {
				p.reportUsageAsync(entry)
			}
			return
		}
		respHeaders := captureHeaders(resp.Header)
		respHdrSize := headerSize(resp.Header)
		relay := relayHTTPProtocolSwitchResponse(w, resp)
		durationMs := time.Since(start).Milliseconds()
		_ = quotaLease.Complete(roleQuotaCharge{}, false)
		action := "direct"
		if relay.Err != nil {
			action = "error"
			p.stats.Errors.Add(1)
			if isAI {
				p.providers.MarkError(host, provider)
			}
			if detection == "" {
				detection = "Protocol upgrade relay failed"
			}
			slog.Debug("http_protocol_switch_relay_failed", "host", host, "err", relay.Err)
		} else {
			p.stats.Direct.Add(1)
		}
		entry := RequestEntry{
			Timestamp: start, Host: host, Method: r.Method, Path: r.URL.Path,
			Action: action, Provider: provider, StatusCode: resp.StatusCode,
			DurationMs: durationMs, TTFBMs: ttfbMs, BytesIn: relay.UpstreamToClient,
			Verdict: verdict, Detection: detection, MatchedRules: matchedRules,
			PolicyVersion: localPolicyVersion, BundleVersion: localBundleVersion, RuleOutcomes: localRuleOutcomes,
			RequestID: requestID, Model: model, RequestBody: reqBodyStr,
			Streaming: true, UserPrompt: pendingPrompt,
			IsConversation: isConversationPath(r.URL.Path) && pendingPrompt != "",
			FullURL:        fullURL, QueryParams: qp, RequestHeaders: reqHeaders, ResponseHeaders: respHeaders,
			HTTPVersion: resp.Proto, ReqHeaderSize: reqHdrSize, ReqBodySize: reqBodySize,
			RespHeaderSize: respHdrSize, RespBodySize: relay.UpstreamToClient,
		}
		if resp.TLS != nil {
			entry.TLSVersion = tlsVersionName(resp.TLS.Version)
			entry.TLSCipher = tls.CipherSuiteName(resp.TLS.CipherSuite)
		}
		if quotaApplied {
			entry.QuotaRole = activeQuota.Role
		}
		applyApplicationEvidence(&entry, appEvidence)
		applyClientRedaction(&entry, localRedaction)
		p.completeDashboardRequest(logHandle, entry)
		if isAI {
			p.reportUsageAsync(entry)
		}
		return
	}
	defer resp.Body.Close()

	// Capture response headers and body for every in-scope request.
	var respHeaders map[string]string
	var respHdrSize int64
	if inPolicyScope {
		respHeaders = captureHeaders(resp.Header)
		respHdrSize = headerSize(resp.Header)
	}

	ct := resp.Header.Get("Content-Type")
	isSSE := strings.HasPrefix(ct, "text/event-stream")
	respCapture := newCaptureWriter(maxBodyCapture)
	var bodyReader io.Reader = resp.Body
	if inPolicyScope {
		bodyReader = io.TeeReader(resp.Body, respCapture)
	}

	for k, vs := range resp.Header {
		for _, v := range vs {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, relayErr := io.Copy(w, bodyReader)
	durationMs := time.Since(start).Milliseconds()

	// Build response body string.
	var respBodyStr string
	var respBodySize int64
	var respBodyRaw []byte // decompressed body with SSE framing intact (for token usage)
	compressedSize := respCapture.Total()
	relayComplete := relayErr == nil
	responseComplete := relayComplete && respCapture.Complete()
	if inPolicyScope {
		var decodedComplete bool
		respBodyRaw, decodedComplete = decompressBodyForCapture(respCapture.Bytes(), resp.Header.Get("Content-Encoding"))
		responseComplete = responseComplete && decodedComplete
		respBodySize = compressedSize
		if isSSE {
			respBodyStr = reassembleSSE(respBodyRaw)
		} else {
			respBodyStr = capturedResponseBodyString(
				respBodyRaw, resp.Header.Get("Content-Type"),
				resp.Header.Get("Content-Encoding"), decodedComplete,
			)
		}
	}

	// TLS info from upstream.
	var tlsVer, tlsCipher string
	if resp.TLS != nil {
		tlsVer = tlsVersionName(resp.TLS.Version)
		tlsCipher = tls.CipherSuiteName(resp.TLS.CipherSuite)
	}

	// Extract conversation fields.
	userPrompt := extractUserPrompt([]byte(reqBodyStr))
	var aiResponse string
	if isSSE {
		aiResponse = truncateStr(respBodyStr, 4000)
	} else {
		aiResponse = extractAIResponse([]byte(respBodyStr))
	}
	isConv := isConversationPath(r.URL.Path) && userPrompt != ""
	// Use the raw body (SSE framing intact); respBodyStr has had "data:" lines stripped.
	inputTok, outputTok, totalTok := extractTokenUsage(respBodyRaw)
	reportedInputTok, reportedOutputTok, reportedTotalTok := inputTok, outputTok, totalTok
	tokenUsageEstimated := false
	if inputTok == 0 && outputTok == 0 && totalTok == 0 && isGeminiWebStreamGeneratePath(r.URL.Path) {
		reportedInputTok = estimateCapturedTextTokens(userPrompt)
		reportedOutputTok = estimateCapturedTextTokens(aiResponse)
		reportedTotalTok = reportedInputTok + reportedOutputTok
		tokenUsageEstimated = reportedTotalTok > 0
	}
	quotaCharge := roleQuotaCharge{}
	if quotaLease != nil {
		successful := resp.StatusCode >= http.StatusOK && resp.StatusCode < http.StatusMultipleChoices
		candidate := roleQuotaCharge{}
		if successful {
			candidate = quotaChargeForResponse(inputTok, outputTok, totalTok, roleQuotaObservation{
				RequestBody:       reqBodyFull,
				ResponseBody:      respBodyRaw,
				ResponseWireBytes: compressedSize,
				ResponseComplete:  responseComplete,
				RetainReservation: !relayComplete || quotaResponseNeedsReservation(resp.Header.Get("Content-Encoding"), responseComplete),
				ReservedTokens:    quotaLease.reservedTokens,
			})
		}
		quotaCharge = quotaLease.Complete(candidate, successful)
	}
	if reportedTotalTok == 0 && quotaCharge.Estimated {
		reportedTotalTok = quotaCharge.Tokens
	}

	action := "direct"
	p.stats.Direct.Add(1)
	entry := RequestEntry{
		Timestamp:            start,
		Host:                 host,
		Method:               r.Method,
		Path:                 r.URL.Path,
		Action:               action,
		Provider:             provider,
		StatusCode:           resp.StatusCode,
		DurationMs:           durationMs,
		TTFBMs:               ttfbMs,
		BytesIn:              compressedSize,
		Verdict:              verdict,
		Detection:            detection,
		MatchedRules:         matchedRules,
		PolicyVersion:        localPolicyVersion,
		BundleVersion:        localBundleVersion,
		RuleOutcomes:         localRuleOutcomes,
		RequestID:            requestID,
		Model:                model,
		RequestBody:          reqBodyStr,
		ResponseBody:         respBodyStr,
		Streaming:            isSSE,
		UserPrompt:           userPrompt,
		AIResponse:           aiResponse,
		IsConversation:       isConv,
		InputTokens:          reportedInputTok,
		OutputTokens:         reportedOutputTok,
		TotalTokens:          reportedTotalTok,
		TokenUsageEstimated:  tokenUsageEstimated,
		QuotaTokensCharged:   quotaCharge.Tokens,
		QuotaTokensEstimated: quotaCharge.Estimated,
		FullURL:              fullURL,
		QueryParams:          qp,
		RequestHeaders:       reqHeaders,
		ResponseHeaders:      respHeaders,
		HTTPVersion:          resp.Proto,
		TLSVersion:           tlsVer,
		TLSCipher:            tlsCipher,
		ReqHeaderSize:        reqHdrSize,
		ReqBodySize:          reqBodySize,
		RespHeaderSize:       respHdrSize,
		RespBodySize:         respBodySize,
	}
	if quotaApplied {
		entry.QuotaRole = activeQuota.Role
	}
	applyApplicationEvidence(&entry, appEvidence)
	applyClientRedaction(&entry, localRedaction)
	p.completeDashboardRequest(logHandle, entry)
	if isAI {
		p.reportUsageAsync(entry)
	}
}

func estimateCapturedTextTokens(text string) int {
	count := utf8.RuneCountInString(strings.TrimSpace(text))
	if count == 0 {
		return 0
	}
	// A tokenizer-independent display estimate. Four Unicode code points per
	// token is intentionally approximate; the explicit estimated flag prevents
	// these counts from being represented as provider-supplied billing usage.
	return max(1, (count+3)/4)
}

// transfer copies data between two connections and closes dst when done.
func transfer(dst, src net.Conn) {
	defer dst.Close()
	io.Copy(dst, src)
}

type protocolSwitchRelayResult struct {
	ClientToUpstream int64
	UpstreamToClient int64
	Err              error
}

type protocolSwitchCopyResult struct {
	direction string
	written   int64
	err       error
}

// responseSwitchesProtocol recognizes a complete HTTP/1.1 protocol-switch
// handshake. Status 101 without both Upgrade tokens is an ordinary malformed
// response and must not take ownership of the transport connection.
func responseSwitchesProtocol(resp *http.Response) bool {
	return resp != nil && resp.StatusCode == http.StatusSwitchingProtocols &&
		strings.TrimSpace(resp.Header.Get("Upgrade")) != "" &&
		headerValuesContainToken(resp.Header.Values("Connection"), "upgrade")
}

func headerValuesContainToken(values []string, token string) bool {
	for _, value := range values {
		for _, candidate := range strings.Split(value, ",") {
			if strings.EqualFold(strings.TrimSpace(candidate), token) {
				return true
			}
		}
	}
	return false
}

// writeProtocolSwitchResponse writes only the HTTP handshake. A 101 response's
// Body is the live, writable upstream connection; passing it to a normal body
// copier would omit the client-to-upstream half of the upgraded protocol.
func writeProtocolSwitchResponse(dst io.Writer, resp *http.Response) error {
	clone := *resp
	clone.Header = resp.Header.Clone()
	clone.Header.Del("Content-Length")
	clone.Header.Del("Transfer-Encoding")
	clone.Body = nil
	clone.ContentLength = 0
	clone.TransferEncoding = nil
	clone.Close = false
	return clone.Write(dst)
}

func relayHTTPProtocolSwitchResponse(w http.ResponseWriter, resp *http.Response) protocolSwitchRelayResult {
	upstream, ok := resp.Body.(io.ReadWriteCloser)
	if !ok {
		_ = resp.Body.Close()
		return protocolSwitchRelayResult{Err: errors.New("protocol-switch response body is not writable")}
	}
	hijacker, ok := w.(http.Hijacker)
	if !ok {
		_ = upstream.Close()
		return protocolSwitchRelayResult{Err: errors.New("protocol-switch client does not support hijacking")}
	}
	client, buffered, err := hijacker.Hijack()
	if err != nil {
		_ = upstream.Close()
		return protocolSwitchRelayResult{Err: fmt.Errorf("hijack protocol-switch client: %w", err)}
	}
	if err := writeProtocolSwitchResponse(buffered, resp); err != nil {
		_ = client.Close()
		_ = upstream.Close()
		return protocolSwitchRelayResult{Err: fmt.Errorf("write protocol-switch response: %w", err)}
	}
	if err := buffered.Flush(); err != nil {
		_ = client.Close()
		_ = upstream.Close()
		return protocolSwitchRelayResult{Err: fmt.Errorf("flush protocol-switch response: %w", err)}
	}
	return relayProtocolSwitch(client, buffered.Reader, upstream)
}

func relayProtocolSwitchResponse(client io.ReadWriteCloser, clientReader io.Reader, resp *http.Response) protocolSwitchRelayResult {
	upstream, ok := resp.Body.(io.ReadWriteCloser)
	if !ok {
		_ = resp.Body.Close()
		return protocolSwitchRelayResult{Err: errors.New("protocol-switch response body is not writable")}
	}
	if err := writeProtocolSwitchResponse(client, resp); err != nil {
		_ = upstream.Close()
		return protocolSwitchRelayResult{Err: fmt.Errorf("write protocol-switch response: %w", err)}
	}
	return relayProtocolSwitch(client, clientReader, upstream)
}

// relayProtocolSwitch pumps an upgraded connection in both directions. The
// first completed direction owns shutdown: closing both peers unblocks the
// other copy before this function returns, preventing a stranded goroutine when
// a browser, upstream, or proxy disappears without a graceful close exchange.
func relayProtocolSwitch(client io.ReadWriteCloser, clientReader io.Reader, upstream io.ReadWriteCloser) protocolSwitchRelayResult {
	results := make(chan protocolSwitchCopyResult, 2)
	go func() {
		written, err := io.Copy(upstream, clientReader)
		results <- protocolSwitchCopyResult{direction: "client_to_upstream", written: written, err: err}
	}()
	go func() {
		written, err := io.Copy(client, upstream)
		results <- protocolSwitchCopyResult{direction: "upstream_to_client", written: written, err: err}
	}()

	first := <-results
	_ = client.Close()
	_ = upstream.Close()
	second := <-results

	result := protocolSwitchRelayResult{}
	for _, copied := range []protocolSwitchCopyResult{first, second} {
		switch copied.direction {
		case "client_to_upstream":
			result.ClientToUpstream = copied.written
		case "upstream_to_client":
			result.UpstreamToClient = copied.written
		}
	}
	if !expectedProtocolSwitchEnd(first.err) {
		result.Err = fmt.Errorf("%s relay: %w", first.direction, first.err)
	}
	return result
}

func expectedProtocolSwitchEnd(err error) bool {
	return err == nil || errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) ||
		errors.Is(err, io.ErrClosedPipe) || errors.Is(err, syscall.ECONNRESET) ||
		errors.Is(err, syscall.EPIPE)
}

// expectedMITMRequestStreamEnd distinguishes normal socket teardown from a
// malformed decrypted HTTP request. Node clients commonly close a completed
// keep-alive tunnel with an RST when the process exits; http.ReadRequest wraps
// that as ECONNRESET even though every request on the tunnel was valid.
func expectedMITMRequestStreamEnd(err error) bool {
	return errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) ||
		errors.Is(err, io.ErrClosedPipe) || errors.Is(err, syscall.ECONNRESET)
}

// peekedConn wraps a net.Conn, draining buffered bytes from r before
// reading from the underlying connection. Handles the case where
// Hijack's bufio.Reader already consumed bytes from the socket
// (e.g. a pipelined TLS ClientHello).
type peekedConn struct {
	net.Conn
	r io.Reader
}

func (c *peekedConn) Read(b []byte) (int, error) {
	return c.r.Read(b)
}

// hostOnly strips the port from a host:port string.
func hostOnly(addr string) string {
	h, _, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}
	return h
}

// readCloser wraps a Reader with a separate Closer.
type readCloser struct {
	io.Reader
	io.Closer
}

// captureWriter retains a bounded prefix while counting every byte written.
// Reporting the full write length keeps the tee transparent to the relay.
type captureWriter struct {
	buf   bytes.Buffer
	limit int
	total int64
}

func newCaptureWriter(limit int) *captureWriter {
	if limit < 0 {
		limit = 0
	}
	return &captureWriter{limit: limit}
}

func (cw *captureWriter) Write(p []byte) (int, error) {
	written := len(p)
	cw.total += int64(written)
	if remaining := cw.limit - cw.buf.Len(); remaining > 0 {
		if len(p) > remaining {
			p = p[:remaining]
		}
		_, _ = cw.buf.Write(p)
	}
	return written, nil
}

func (cw *captureWriter) Bytes() []byte { return cw.buf.Bytes() }
func (cw *captureWriter) Total() int64  { return cw.total }
func (cw *captureWriter) Complete() bool {
	return cw.total == int64(cw.buf.Len())
}

// readInspectedRequestBody bounds both known-length and chunked request bodies.
func readInspectedRequestBody(body io.ReadCloser, contentLength int64) ([]byte, error) {
	defer body.Close()
	if contentLength > maxInspectedRequestBody {
		return nil, errRequestBodyTooLarge
	}

	data, err := io.ReadAll(io.LimitReader(body, maxInspectedRequestBody+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxInspectedRequestBody {
		return nil, errRequestBodyTooLarge
	}
	return data, nil
}

func capturedBodyString(body []byte, contentType ...string) string {
	if len(body) > maxBodyCapture {
		body = body[:maxBodyCapture]
	}
	mediaType := ""
	if len(contentType) > 0 {
		mediaType = strings.TrimSpace(strings.Split(contentType[0], ";")[0])
	}
	if !utf8.Valid(body) || !textualCaptureMediaType(mediaType) {
		if mediaType == "" {
			mediaType = "application/octet-stream"
		}
		return fmt.Sprintf("[Binary body: %s; %d captured bytes]", mediaType, len(body))
	}
	return string(body)
}

func capturedResponseBodyString(body []byte, contentType, contentEncoding string, decodedComplete bool) string {
	encoding := strings.ToLower(strings.TrimSpace(contentEncoding))
	if encoding != "" && encoding != "identity" && !decodedComplete {
		return fmt.Sprintf("[Compressed %s body: preview unavailable; %d captured bytes]", encoding, len(body))
	}
	return capturedBodyString(body, contentType)
}

func textualCaptureMediaType(mediaType string) bool {
	mediaType = strings.ToLower(strings.TrimSpace(mediaType))
	if mediaType == "" || strings.HasPrefix(mediaType, "text/") {
		return true
	}
	return strings.Contains(mediaType, "json") ||
		strings.Contains(mediaType, "xml") ||
		strings.Contains(mediaType, "javascript") ||
		strings.Contains(mediaType, "graphql") ||
		mediaType == "application/x-www-form-urlencoded"
}

// writeCapturedHTTPResponse relays the entire response while retaining only a
// bounded capture. Unknown-length bodies are explicitly chunked so the client
// can distinguish the body boundary without waiting for the connection close.
func writeCapturedHTTPResponse(dst io.Writer, resp *http.Response, capture *captureWriter) error {
	body := resp.Body
	resp.Body = readCloser{
		Reader: io.TeeReader(body, capture),
		Closer: body,
	}
	if resp.ContentLength < 0 && responseBodyAllowedForRelay(resp) {
		resp.TransferEncoding = []string{"chunked"}
		resp.Close = false
		resp.Header.Del("Content-Length")
	}
	return resp.Write(dst)
}

func responseBodyAllowedForRelay(resp *http.Response) bool {
	if resp.Request != nil && resp.Request.Method == http.MethodHead {
		return false
	}
	return resp.StatusCode >= 200 && resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusNotModified
}

func writeMITMError(dst io.Writer, status int, message string) {
	body, _ := json.Marshal(map[string]string{"error": message})
	statusText := http.StatusText(status)
	if statusText == "" {
		statusText = "Error"
	}
	_, _ = fmt.Fprintf(dst,
		"HTTP/1.1 %d %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		status, statusText, len(body), body)
}

// extractModel pulls the "model" field from a JSON request body.
func extractModel(body []byte) string {
	var m struct {
		Model string `json:"model"`
	}
	if json.Unmarshal(body, &m) == nil {
		return m.Model
	}
	return ""
}

// extractUserPrompt pulls the last user message from a chat-style request body.
// Handles Anthropic/OpenAI/Grok messages[], and Gemini contents[].parts[] formats.
func extractUserPrompt(body []byte) string {
	if prompt, recognized := extractGeminiWebPrompt(body); recognized {
		return truncateStr(string(prompt), 2000)
	}

	// Try messages[] format (Anthropic, OpenAI, Grok, Mistral, OpenRouter, Perplexity).
	var req struct {
		Messages []struct {
			Role    string          `json:"role"`
			Content json.RawMessage `json:"content"`
		} `json:"messages"`
	}
	if json.Unmarshal(body, &req) == nil && len(req.Messages) > 0 {
		for i := len(req.Messages) - 1; i >= 0; i-- {
			if req.Messages[i].Role != "user" {
				continue
			}
			raw := req.Messages[i].Content
			var s string
			if json.Unmarshal(raw, &s) == nil {
				if !strings.HasPrefix(strings.TrimSpace(s), "<system-reminder>") {
					return truncateStr(s, 2000)
				}
				continue
			}
			var parts []struct {
				Type string `json:"type"`
				Text string `json:"text"`
			}
			if json.Unmarshal(raw, &parts) == nil {
				for j := len(parts) - 1; j >= 0; j-- {
					p := parts[j]
					if p.Type == "text" && p.Text != "" && !strings.HasPrefix(strings.TrimSpace(p.Text), "<system-reminder>") {
						return truncateStr(p.Text, 2000)
					}
				}
			}
			return ""
		}
	}

	// Try Gemini contents[] format: {contents: [{role:"user", parts:[{text:"..."}]}]}
	var gem struct {
		Contents []struct {
			Role  string `json:"role"`
			Parts []struct {
				Text string `json:"text"`
			} `json:"parts"`
		} `json:"contents"`
	}
	if json.Unmarshal(body, &gem) == nil && len(gem.Contents) > 0 {
		for i := len(gem.Contents) - 1; i >= 0; i-- {
			if gem.Contents[i].Role != "user" {
				continue
			}
			for j := len(gem.Contents[i].Parts) - 1; j >= 0; j-- {
				if t := gem.Contents[i].Parts[j].Text; t != "" {
					return truncateStr(t, 2000)
				}
			}
		}
	}

	// OpenAI-compatible Responses format. Reuse the enforcement decoder so
	// string input, message content arrays, and input_text items have identical
	// user-boundary semantics in policy evaluation and Activity logging.
	var responses struct {
		Input json.RawMessage `json:"input"`
	}
	if json.Unmarshal(body, &responses) == nil && len(responses.Input) > 0 {
		var text strings.Builder
		appendRuntimeRuleCurrentInput(&text, responses.Input)
		if text.Len() > 0 {
			return truncateStr(text.String(), 2000)
		}
	}

	// Cohere v1 Chat uses a top-level message for the current user turn.
	var cohere struct {
		Message string `json:"message"`
	}
	if json.Unmarshal(body, &cohere) == nil && cohere.Message != "" {
		return truncateStr(cohere.Message, 2000)
	}

	// Claude's browser API and several legacy completion APIs use a top-level
	// prompt instead of messages[]. Keep this last so structured chat payloads
	// retain their more precise last-user-message behavior.
	if prompt := extractQuotaPrompt(body); prompt != "" {
		return truncateStr(prompt, 2000)
	}

	return ""
}

// extractAIResponse pulls assistant text from a non-streaming response body.
// Handles Anthropic (content[].text), OpenAI (choices[].message.content),
// and Gemini (candidates[].content.parts[].text) formats.
func extractAIResponse(body []byte) string {
	if text := extractGeminiWebResponse(body); text != "" {
		return text
	}

	// Anthropic format: {content: [{type:"text", text:"..."}]}
	var ant struct {
		Content []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
	}
	if json.Unmarshal(body, &ant) == nil && len(ant.Content) > 0 {
		var sb strings.Builder
		for _, c := range ant.Content {
			if c.Type == "text" {
				sb.WriteString(c.Text)
			}
		}
		if sb.Len() > 0 {
			return truncateStr(sb.String(), 4000)
		}
	}
	// OpenAI format: {choices: [{message: {content:"..."}}]}
	var oai struct {
		Choices []struct {
			Message struct {
				Content json.RawMessage `json:"content"`
			} `json:"message"`
		} `json:"choices"`
	}
	if json.Unmarshal(body, &oai) == nil && len(oai.Choices) > 0 {
		if text := extractResponseTextContent(oai.Choices[0].Message.Content); text != "" {
			return truncateStr(text, 4000)
		}
	}
	// Gemini format: {candidates: [{content: {parts: [{text:"..."}]}}]}
	var gem struct {
		Candidates []struct {
			Content struct {
				Parts []struct {
					Text string `json:"text"`
				} `json:"parts"`
			} `json:"content"`
		} `json:"candidates"`
	}
	if json.Unmarshal(body, &gem) == nil && len(gem.Candidates) > 0 {
		var sb strings.Builder
		for _, p := range gem.Candidates[0].Content.Parts {
			sb.WriteString(p.Text)
		}
		if sb.Len() > 0 {
			return truncateStr(sb.String(), 4000)
		}
	}
	// xAI /v1/responses format: {output: [{type:"message", content:[{type:"output_text", text:"..."}]}]}
	var xai struct {
		Output []struct {
			Type    string `json:"type"`
			Content []struct {
				Type string `json:"type"`
				Text string `json:"text"`
			} `json:"content"`
		} `json:"output"`
	}
	if json.Unmarshal(body, &xai) == nil && len(xai.Output) > 0 {
		var sb strings.Builder
		for _, o := range xai.Output {
			if o.Type != "message" {
				continue
			}
			for _, c := range o.Content {
				if c.Text != "" {
					sb.WriteString(c.Text)
				}
			}
		}
		if sb.Len() > 0 {
			return truncateStr(sb.String(), 4000)
		}
	}
	// Cohere v1: {text:"..."}; v2: {message:{content:[{type:"text",text:"..."}]}}.
	var cohere struct {
		Text    string `json:"text"`
		Message struct {
			Content json.RawMessage `json:"content"`
		} `json:"message"`
	}
	if json.Unmarshal(body, &cohere) == nil {
		if cohere.Text != "" {
			return truncateStr(cohere.Text, 4000)
		}
		if text := extractResponseTextContent(cohere.Message.Content); text != "" {
			return truncateStr(text, 4000)
		}
	}
	// Gemini Interactions: steps[].type=model_output with text content blocks.
	var interaction struct {
		Steps []struct {
			Type    string          `json:"type"`
			Content json.RawMessage `json:"content"`
		} `json:"steps"`
	}
	if json.Unmarshal(body, &interaction) == nil {
		for i := len(interaction.Steps) - 1; i >= 0; i-- {
			if interaction.Steps[i].Type != "model_output" {
				continue
			}
			if text := extractResponseTextContent(interaction.Steps[i].Content); text != "" {
				return truncateStr(text, 4000)
			}
		}
	}
	return ""
}

func extractResponseTextContent(raw json.RawMessage) string {
	var direct string
	if json.Unmarshal(raw, &direct) == nil {
		return direct
	}
	var parts []struct {
		Type string `json:"type"`
		Text string `json:"text"`
	}
	if json.Unmarshal(raw, &parts) != nil {
		return ""
	}
	var text strings.Builder
	for _, part := range parts {
		switch strings.ToLower(strings.TrimSpace(part.Type)) {
		case "text", "output_text":
			text.WriteString(part.Text)
		}
	}
	return text.String()
}

// extractTokenUsage pulls token counts from an API response body.
// Handles Anthropic (usage.input_tokens), OpenAI (usage.prompt_tokens),
// and Gemini (usageMetadata.promptTokenCount) formats.
// For SSE streams, scans individual data: lines for the usage event.
func extractTokenUsage(body []byte) (input, output, total int) {
	// Try parsing as a single JSON object first (non-streaming).
	if in, out, tot := parseTokenUsageJSON(body); tot > 0 {
		return in, out, tot
	}
	// For SSE streams, scan data: lines for usage (typically in the final events).
	if bytes.Contains(body, []byte("data:")) {
		scanner := bufio.NewScanner(bytes.NewReader(body))
		scanner.Buffer(make([]byte, 0, 64*1024), 256*1024)
		for scanner.Scan() {
			line := scanner.Text()
			if !strings.HasPrefix(line, "data:") {
				continue
			}
			payload := []byte(strings.TrimSpace(strings.TrimPrefix(line, "data:")))
			if in, out, tot := parseTokenUsageJSON(payload); tot > 0 {
				// Anthropic splits usage across message_start.message.usage and
				// message_delta.usage. Other providers generally report cumulative
				// values, so component-wise maxima work for both formats.
				input = max(input, in)
				output = max(output, out)
				total = max(total, tot)
			}
		}
		total = max(total, input+output)
	}
	return input, output, total
}

func parseTokenUsageJSON(body []byte) (input, output, total int) {
	// Anthropic non-streaming responses use usage directly. Streaming
	// message_start events put the input count under message.usage, while the
	// final message_delta carries output usage at the top level.
	var ant struct {
		Usage struct {
			InputTokens  int `json:"input_tokens"`
			OutputTokens int `json:"output_tokens"`
		} `json:"usage"`
		Message struct {
			Usage struct {
				InputTokens  int `json:"input_tokens"`
				OutputTokens int `json:"output_tokens"`
			} `json:"usage"`
		} `json:"message"`
		Response struct {
			Usage struct {
				InputTokens  int `json:"input_tokens"`
				OutputTokens int `json:"output_tokens"`
			} `json:"usage"`
		} `json:"response"`
	}
	if json.Unmarshal(body, &ant) == nil {
		input = max(ant.Usage.InputTokens, ant.Message.Usage.InputTokens, ant.Response.Usage.InputTokens)
		output = max(ant.Usage.OutputTokens, ant.Message.Usage.OutputTokens, ant.Response.Usage.OutputTokens)
		if input > 0 || output > 0 {
			return input, output, input + output
		}
	}
	// OpenAI/Grok/Mistral/OpenRouter: {usage: {prompt_tokens, completion_tokens, total_tokens}}
	var oai struct {
		Usage struct {
			PromptTokens     int `json:"prompt_tokens"`
			CompletionTokens int `json:"completion_tokens"`
			TotalTokens      int `json:"total_tokens"`
		} `json:"usage"`
	}
	if json.Unmarshal(body, &oai) == nil && (oai.Usage.PromptTokens > 0 || oai.Usage.CompletionTokens > 0) {
		total = oai.Usage.TotalTokens
		if total == 0 {
			total = oai.Usage.PromptTokens + oai.Usage.CompletionTokens
		}
		return oai.Usage.PromptTokens, oai.Usage.CompletionTokens, total
	}
	// Gemini: {usageMetadata: {promptTokenCount, candidatesTokenCount, totalTokenCount}}
	var gem struct {
		UsageMetadata struct {
			PromptTokenCount     int `json:"promptTokenCount"`
			CandidatesTokenCount int `json:"candidatesTokenCount"`
			TotalTokenCount      int `json:"totalTokenCount"`
		} `json:"usageMetadata"`
	}
	if json.Unmarshal(body, &gem) == nil && (gem.UsageMetadata.PromptTokenCount > 0 || gem.UsageMetadata.CandidatesTokenCount > 0) {
		total = gem.UsageMetadata.TotalTokenCount
		if total == 0 {
			total = gem.UsageMetadata.PromptTokenCount + gem.UsageMetadata.CandidatesTokenCount
		}
		return gem.UsageMetadata.PromptTokenCount, gem.UsageMetadata.CandidatesTokenCount, total
	}
	// Cohere v1/v2: usage.billed_units or usage.tokens.
	var cohere struct {
		Usage struct {
			BilledUnits struct {
				InputTokens  int `json:"input_tokens"`
				OutputTokens int `json:"output_tokens"`
			} `json:"billed_units"`
			Tokens struct {
				InputTokens  int `json:"input_tokens"`
				OutputTokens int `json:"output_tokens"`
			} `json:"tokens"`
		} `json:"usage"`
	}
	if json.Unmarshal(body, &cohere) == nil {
		input = max(cohere.Usage.BilledUnits.InputTokens, cohere.Usage.Tokens.InputTokens)
		output = max(cohere.Usage.BilledUnits.OutputTokens, cohere.Usage.Tokens.OutputTokens)
		if input > 0 || output > 0 {
			return input, output, input + output
		}
	}
	// Gemini Interactions uses total_input_tokens / total_output_tokens, and
	// streaming completion events nest the usage under interaction.
	type interactionUsage struct {
		TotalInputTokens  int `json:"total_input_tokens"`
		TotalOutputTokens int `json:"total_output_tokens"`
		TotalTokens       int `json:"total_tokens"`
	}
	var interaction struct {
		Usage       interactionUsage `json:"usage"`
		Interaction struct {
			Usage interactionUsage `json:"usage"`
		} `json:"interaction"`
	}
	if json.Unmarshal(body, &interaction) == nil {
		input = max(interaction.Usage.TotalInputTokens, interaction.Interaction.Usage.TotalInputTokens)
		output = max(interaction.Usage.TotalOutputTokens, interaction.Interaction.Usage.TotalOutputTokens)
		total = max(interaction.Usage.TotalTokens, interaction.Interaction.Usage.TotalTokens, input+output)
		if input > 0 || output > 0 {
			return input, output, total
		}
	}
	return 0, 0, 0
}

// isConversationPath recognizes generation endpoints without treating nearby
// feedback, rename, archive, token-count, or batch mutations as conversations.
func isConversationPath(path string) bool {
	lowerPath := strings.ToLower(strings.TrimSpace(path))
	if cut := strings.IndexAny(lowerPath, "?#"); cut >= 0 {
		lowerPath = lowerPath[:cut]
	}
	lowerPath = strings.TrimSuffix(lowerPath, "/")
	if isNonGenerationMutationPath(lowerPath) {
		return false
	}
	if isGeminiWebStreamGeneratePath(lowerPath) {
		return true
	}
	for _, suffix := range []string{
		"/messages",
		"/chat/completions",
		"/completions",
		"/completion",
		"/suggestions/stream",
		"/responses",
		"/sonar",
		"/interactions",
		"/conversation",
		"/generate",
		":generatecontent",
		":streamgeneratecontent",
	} {
		if strings.HasSuffix(lowerPath, suffix) {
			return true
		}
	}
	return false
}

func captureProtocolForPath(path string) string {
	lowerPath := strings.ToLower(strings.TrimSpace(path))
	if cut := strings.IndexAny(lowerPath, "?#"); cut >= 0 {
		lowerPath = lowerPath[:cut]
	}
	lowerPath = strings.TrimSuffix(lowerPath, "/")
	if isNonGenerationMutationPath(lowerPath) {
		return ""
	}
	switch {
	case isGeminiWebStreamGeneratePath(lowerPath):
		return "gemini_web"
	case strings.HasSuffix(lowerPath, "/chat/completions"):
		return "openai_chat_completions"
	case strings.HasSuffix(lowerPath, "/responses"):
		return "openai_responses"
	case strings.HasSuffix(lowerPath, "/messages"):
		return "anthropic_messages"
	case strings.HasSuffix(lowerPath, "/sonar"):
		return "perplexity_sonar"
	case strings.HasSuffix(lowerPath, "/interactions"):
		return "gemini_interactions"
	case strings.HasSuffix(lowerPath, ":generatecontent"),
		strings.HasSuffix(lowerPath, ":streamgeneratecontent"):
		return "gemini_generate_content"
	case strings.HasSuffix(lowerPath, "/chat"):
		return "cohere_chat"
	case strings.Contains(lowerPath, "/backend-api/") && strings.HasSuffix(lowerPath, "/conversation"):
		return "chatgpt_web"
	case strings.Contains(lowerPath, "/chat_conversations/") && strings.HasSuffix(lowerPath, "/completion"):
		return "claude_web"
	case strings.HasSuffix(lowerPath, "/suggestions/stream"):
		return "grok_web"
	case isConversationPath(lowerPath):
		return "generic_web_chat"
	default:
		return ""
	}
}

func isNonGenerationMutationPath(path string) bool {
	for _, marker := range []string{
		"/feedback", "/rename", "/archive", "/unarchive", "/title", "/delete",
		"/count_tokens", "/count-tokens", "/batches", "/cancel",
		// Browser telemetry remains non-generation even when its serialized
		// payload happens to contain prompt-shaped keys.
		"/monitoring", "/cdn-cgi/rum", "/api/analytics",
	} {
		if strings.Contains(path, marker) {
			return true
		}
	}
	return false
}

// decompressBody handles the content encodings used by supported AI clients.
func decompressBody(data []byte, encoding string) []byte {
	decoded, _ := decompressBodyForCapture(data, encoding)
	return decoded
}

// decompressBodyForCapture reports whether the returned bytes contain the
// complete decoded representation. Quota accounting must retain its admission
// reservation when decoding fails, is unsupported, or exceeds the display
// capture; estimating from that bounded prefix could undercharge the request.
func decompressBodyForCapture(data []byte, encoding string) ([]byte, bool) {
	switch strings.ToLower(strings.TrimSpace(encoding)) {
	case "gzip":
		r, err := gzip.NewReader(bytes.NewReader(data))
		if err != nil {
			return data, false
		}
		return readDecodedCapture(r)
	case "deflate":
		r := flate.NewReader(bytes.NewReader(data))
		return readDecodedCapture(r)
	case "br":
		return readDecodedCaptureOrRaw(
			io.NopCloser(brotli.NewReader(bytes.NewReader(data))), data,
		)
	case "zstd":
		r, err := zstd.NewReader(
			bytes.NewReader(data),
			zstd.WithDecoderConcurrency(1),
			zstd.WithDecoderMaxMemory(8<<20),
			zstd.WithDecoderMaxWindow(8<<20),
		)
		if err != nil {
			return data, false
		}
		return readDecodedCaptureOrRaw(zstdCaptureReader{Decoder: r}, data)
	case "", "identity":
		return data, true
	default:
		return data, false
	}
}

func readDecodedCaptureOrRaw(reader io.ReadCloser, raw []byte) ([]byte, bool) {
	decoded, complete := readDecodedCapture(reader)
	if !complete && len(decoded) == 0 && len(raw) > 0 {
		return raw, false
	}
	return decoded, complete
}

type zstdCaptureReader struct {
	*zstd.Decoder
}

func (r zstdCaptureReader) Close() error {
	r.Decoder.Close()
	return nil
}

func readDecodedCapture(reader io.ReadCloser) ([]byte, bool) {
	out, readErr := io.ReadAll(io.LimitReader(reader, maxBodyCapture+1))
	closeErr := reader.Close()
	if len(out) > maxBodyCapture {
		return out[:maxBodyCapture], false
	}
	return out, readErr == nil && closeErr == nil
}

// reassembleSSE extracts content text from Server-Sent Events (streaming
// AI responses). It handles both OpenAI and Anthropic SSE formats.
func reassembleSSE(data []byte) string {
	var sb strings.Builder
	var responsesText strings.Builder
	var responsesFinal string
	var cohereText strings.Builder
	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 0, 256*1024), 256*1024) // SSE events can be large
	for scanner.Scan() {
		line := scanner.Text()
		if !strings.HasPrefix(line, "data:") {
			continue
		}
		payload := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
		if payload == "[DONE]" {
			break
		}
		// Try OpenAI format: choices[0].delta.content
		var oai struct {
			Choices []struct {
				Delta struct {
					Content string `json:"content"`
				} `json:"delta"`
			} `json:"choices"`
		}
		if json.Unmarshal([]byte(payload), &oai) == nil && len(oai.Choices) > 0 {
			sb.WriteString(oai.Choices[0].Delta.Content)
			continue
		}
		// Try Anthropic format: content_block_delta.delta.text
		var ant struct {
			Type  string `json:"type"`
			Delta struct {
				Text string `json:"text"`
			} `json:"delta"`
		}
		if json.Unmarshal([]byte(payload), &ant) == nil && ant.Type == "content_block_delta" {
			sb.WriteString(ant.Delta.Text)
			continue
		}
		// OpenAI Responses streaming events.
		var responses struct {
			Type     string          `json:"type"`
			Delta    string          `json:"delta"`
			Text     string          `json:"text"`
			Response json.RawMessage `json:"response"`
		}
		if json.Unmarshal([]byte(payload), &responses) == nil {
			switch responses.Type {
			case "response.output_text.delta":
				responsesText.WriteString(responses.Delta)
				continue
			case "response.output_text.done":
				responsesFinal = responses.Text
				continue
			case "response.completed":
				if text := extractAIResponse(responses.Response); text != "" {
					responsesFinal = text
				}
			}
		}
		// Gemini Interactions terminal streaming event.
		var interaction struct {
			EventType   string          `json:"event_type"`
			Type        string          `json:"type"`
			Interaction json.RawMessage `json:"interaction"`
		}
		if json.Unmarshal([]byte(payload), &interaction) == nil &&
			(interaction.EventType == "interaction.completed" || interaction.Type == "interaction.completed") {
			if text := extractAIResponse(interaction.Interaction); text != "" {
				responsesFinal = text
			}
			continue
		}
		// Cohere v2 content-delta events.
		var cohere struct {
			Type  string `json:"type"`
			Delta struct {
				Message struct {
					Content struct {
						Text string `json:"text"`
					} `json:"content"`
				} `json:"message"`
			} `json:"delta"`
		}
		if json.Unmarshal([]byte(payload), &cohere) == nil && cohere.Type == "content-delta" {
			cohereText.WriteString(cohere.Delta.Message.Content.Text)
			continue
		}
		// Try Gemini format: candidates[0].content.parts[0].text
		var gem struct {
			Candidates []struct {
				Content struct {
					Parts []struct {
						Text string `json:"text"`
					} `json:"parts"`
				} `json:"content"`
			} `json:"candidates"`
		}
		if json.Unmarshal([]byte(payload), &gem) == nil && len(gem.Candidates) > 0 {
			for _, p := range gem.Candidates[0].Content.Parts {
				sb.WriteString(p.Text)
			}
			continue
		}
	}
	if responsesFinal != "" {
		return truncateStr(responsesFinal, maxBodyCapture)
	}
	if responsesText.Len() > 0 {
		return truncateStr(responsesText.String(), maxBodyCapture)
	}
	if cohereText.Len() > 0 {
		return truncateStr(cohereText.String(), maxBodyCapture)
	}
	return truncateStr(sb.String(), maxBodyCapture)
}

// truncateStr caps a string to n bytes.
func truncateStr(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

// sensitiveHeaders are masked to show presence without exposing values.
var sensitiveHeaders = map[string]bool{
	"authorization":       true,
	"x-api-key":           true,
	"api-key":             true,
	"cookie":              true,
	"set-cookie":          true,
	"x-wcf-auth-token":    true,
	"proxy-authorization": true,
}

// captureHeaders flattens http.Header into a map, masking sensitive values.
func captureHeaders(h http.Header) map[string]string {
	out := make(map[string]string, len(h))
	for k, vs := range h {
		val := strings.Join(vs, ", ")
		if sensitiveHeaders[strings.ToLower(k)] {
			if len(val) > 8 {
				out[k] = val[:4] + "..." + strings.Repeat("*", 4)
			} else {
				out[k] = strings.Repeat("*", len(val))
			}
		} else {
			out[k] = val
		}
	}
	return out
}

// headerSize estimates the byte size of HTTP headers.
func headerSize(h http.Header) int64 {
	var n int64
	for k, vs := range h {
		for _, v := range vs {
			n += int64(len(k) + len(v) + 4) // "Key: Value\r\n"
		}
	}
	return n
}

// parseQueryParams extracts query parameters from a URL path.
func parseQueryParams(rawURL string) map[string]string {
	idx := strings.IndexByte(rawURL, '?')
	if idx < 0 {
		return nil
	}
	out := make(map[string]string)
	for _, pair := range strings.Split(rawURL[idx+1:], "&") {
		k, v, _ := strings.Cut(pair, "=")
		out[k] = v
	}
	return out
}

// tlsVersionName returns a human-readable TLS version string.
func tlsVersionName(v uint16) string {
	switch v {
	case 0x0301:
		return "TLS 1.0"
	case 0x0302:
		return "TLS 1.1"
	case 0x0303:
		return "TLS 1.2"
	case 0x0304:
		return "TLS 1.3"
	default:
		return ""
	}
}
