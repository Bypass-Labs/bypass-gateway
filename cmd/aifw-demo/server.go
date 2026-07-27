// server.go — demo UI + REST API server.
package main

import (
	"bytes"
	"context"
	"crypto/subtle"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"golang.org/x/crypto/bcrypt"
	"gopkg.in/yaml.v3"

	"github.com/aifw/aifw/internal/audit"
	"github.com/aifw/aifw/internal/catalog"
	"github.com/aifw/aifw/internal/detection"
	"github.com/aifw/aifw/internal/enforcement"
	"github.com/aifw/aifw/internal/identity"
	"github.com/aifw/aifw/internal/llmclient"
	"github.com/aifw/aifw/internal/policy"
	"github.com/aifw/aifw/internal/tenant"
)

// Embedded web assets. The files live under web/demo/ at the repo root and
// are served as-is (no build step, no bundler).
//
//go:embed webdemo/index.html
var landingHTML []byte

//go:embed webdemo/onboarding.html
var onboardingHTML []byte

//go:embed webdemo/join.html
var joinHTML []byte

//go:embed webdemo/app.html
var appHTML []byte

//go:embed webdemo/login.html
var loginHTML []byte

//go:embed webdemo/get-started.html
var getStartedHTML []byte

//go:embed webdemo/platform.html
var platformHTML []byte

//go:embed webdemo/security.html
var securityHTML []byte

//go:embed webdemo/productivity.html
var productivityHTML []byte

//go:embed webdemo/cost-savings.html
var costSavingsHTML []byte

//go:embed webdemo/workspace.html
var workspaceHTML []byte

//go:embed webdemo/super-admin.html
var superAdminHTML []byte

//go:embed webdemo/docs.html
var docsHTML []byte

//go:embed webdemo/ru/docs.html
var docsRuHTML []byte

// Product documentation portal screenshots, served under /docs/assets/<name>.
//
//go:embed webdemo/docs-assets
var docsAssetsFS embed.FS

//go:embed webdemo/workspace.css
var workspaceCSS []byte

//go:embed webdemo/workspace-bootstrap.js
var workspaceBootstrapJS []byte

//go:embed webdemo/scene-script.json
var sceneScriptJSON []byte

//go:embed webdemo/favicon.ico
var faviconICO []byte

// Redesigned marketing site (webcook-redesign, adopted 1:1): new EN/RU pages
// not covered by the individual page handlers, plus shared static assets.
//
//go:embed webdemo/contact.html
//go:embed webdemo/ru/index.html webdemo/ru/platform.html webdemo/ru/security.html webdemo/ru/productivity.html webdemo/ru/cost-savings.html webdemo/ru/contact.html
//go:embed webdemo/assets/styles.css webdemo/assets/main.js webdemo/assets/logo.svg webdemo/assets/hero-bg.svg
//go:embed webdemo/logo-wordmark-light.svg webdemo/logo-wordmark-dark.svg
//go:embed webdemo/logo-shield.svg webdemo/logo-shield-dark.svg
var marketingFS embed.FS

//go:embed webdemo/apple-touch-icon.png
var appleTouchIconPNG []byte

//go:embed webdemo/logo.svg
var logoSVG []byte

// workspace ES module dependencies imported by workspace-bootstrap.js.
// Served verbatim under /static/<name>.js.
//
//go:embed webdemo/state.js webdemo/lens.js webdemo/scene-loop.js webdemo/narrator.js webdemo/rail.js webdemo/rail-templates.js webdemo/drawer.js webdemo/console.js webdemo/i18n.js webdemo/api.js webdemo/auth-callback.js webdemo/auth-session.js webdemo/join-flow.js webdemo/safe-html.js
var workspaceModulesFS embed.FS

// demoEmployee mirrors configs/demo/employees.yaml one-to-one.
type demoEmployee struct {
	Slug       string `yaml:"slug" json:"slug"`
	Email      string `yaml:"email" json:"email"`
	FullName   string `yaml:"full_name" json:"full_name"`
	Title      string `yaml:"title" json:"title"`
	Department string `yaml:"department" json:"department"`
	Role       string `yaml:"role" json:"role"`
	Avatar     string `yaml:"avatar" json:"avatar"`
}

// demoRoleGroup maps each firewall policy (configs/demo/roles.yaml) to the
// primary AD group its `when` scope targets, so an employee assigned that policy
// evaluates with the matching identity.attributes.group. For policies scoped to
// several groups the `when` uses OR, so any one of them satisfies the predicate.
var demoRoleGroup = map[string]string{
	"default_model_tier":           "SG-AI-AllUsers",
	"frontier_model_access":        "SG-AI-PowerUsers",
	"use_case_model_routing":       "SG-AI-Support",
	"pii_redaction_enforced":       "SG-AI-Finance",
	"privileged_secrets_block":     "SG-AI-Eng-DevOps-Prod",
	"no_code_exfil":                "SG-AI-Contractors",
	"legal_hold_retention":         "SG-AI-Legal",
	"customer_data_boundary":       "SG-AI-Sales-GTM",
	"read_only_mode":               "SG-AI-Restricted",
	"department_budget_caps":       "SG-AI-AllUsers",
	"temporary_exception_override": "SG-AI-Exception-Temp",
}

type employeesFile struct {
	Employees []demoEmployee `yaml:"employees"`
}

func loadEmployees(path string) ([]demoEmployee, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var f employeesFile
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(&f); err != nil {
		return nil, err
	}
	if len(f.Employees) != 100 {
		return nil, fmt.Errorf("demo: expected 100 employees, got %d", len(f.Employees))
	}
	return f.Employees, nil
}

// loadSingleTenant reads one tenant yaml file into a []*tenant.Tenant slice.
// tenant.LoadDir requires a directory; we keep the demo configs flat.
func loadSingleTenant(ctx context.Context, path string) ([]*tenant.Tenant, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var t tenant.Tenant
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(&t); err != nil {
		return nil, err
	}
	tt := t
	return []*tenant.Tenant{&tt}, nil
}

// StageResult is one row of the pipeline-trace visualization.
type StageResult struct {
	Stage  string `json:"stage"`
	Status string `json:"status"` // pass | block | observe | skipped | n/a
	Code   string `json:"code,omitempty"`
	Detail string `json:"detail,omitempty"`
}

// runResponse is the JSON shape returned by POST /api/run.
type runResponse struct {
	Verdict             string                  `json:"verdict"` // allow | allow_restricted | block
	ReasonCode          string                  `json:"reason_code,omitempty"`
	ReasonMessage       string                  `json:"reason_message,omitempty"`
	ToolsStripped       []string                `json:"tools_stripped,omitempty"`
	ToolsWouldStrip     []string                `json:"tools_would_strip,omitempty"`
	Observed            bool                    `json:"observed,omitempty"`
	ObservedSource      string                  `json:"observed_source,omitempty"`
	ObservedReason      string                  `json:"observed_reason,omitempty"`
	EnforcementMode     string                  `json:"enforcement_mode,omitempty"`
	ApplicationID       string                  `json:"application_id,omitempty"`
	ApplicationDecision *runApplicationDecision `json:"application_decision,omitempty"`
	RuleOutcomes        []runtimeRuleOutcome    `json:"rule_outcomes,omitempty"`
	EffectiveRuleAction ruleAction              `json:"effective_rule_action,omitempty"`
	MatchedRules        []string                `json:"matched_rules,omitempty"`
	DetectionFlags      []string                `json:"detection_flags,omitempty"`
	PolicyVersion       string                  `json:"policy_version,omitempty"`
	TenantPolicyVersion string                  `json:"tenant_policy_version,omitempty"`
	CatalogVersion      string                  `json:"catalog_version,omitempty"`
	LLMResponse         string                  `json:"llm_response,omitempty"`
	StageResults        []StageResult           `json:"stage_results"`
	EmployeeSlug        string                  `json:"employee_slug"`
	Role                string                  `json:"role"`
	Model               string                  `json:"model"`
	DurationMs          int64                   `json:"duration_ms"`
	auditVerdict        string
	auditSource         string
	auditReason         string
}

func (out *runResponse) observe(source, reason, message string) {
	if !out.Observed {
		out.Observed = true
		out.ObservedSource = source
		out.ObservedReason = reason
		out.ReasonMessage = message
	}
	out.Verdict = "allow"
	out.ReasonCode = out.ObservedReason
}

func (out *runResponse) finishAllow() {
	out.Verdict = "allow"
	if out.Observed {
		out.ReasonCode = out.ObservedReason
		return
	}
	out.ReasonCode = "allow"
	out.ReasonMessage = ""
}

func (out *runResponse) recordApplicationMonitor(source, reason string) {
	if out.Observed || out.auditVerdict != "" {
		return
	}
	out.auditVerdict = "monitor"
	out.auditSource = source
	out.auditReason = reason
}

func (out *runResponse) monitorRule(source, reason, message string) {
	if out.Observed {
		return
	}
	out.Observed = true
	out.ObservedSource = source
	out.ObservedReason = reason
	out.ReasonMessage = message
	out.Verdict = "allow"
	out.ReasonCode = reason
	out.auditVerdict = "monitor"
	out.auditSource = source
	out.auditReason = reason
}

type runRequest struct {
	EmployeeSlug  string `json:"employee_slug"`
	Prompt        string `json:"prompt"`
	Lang          string `json:"lang"` // "" | "en" | "ru"
	SessionID     string `json:"session_id,omitempty"`
	ApplicationID string `json:"application_id,omitempty"`
	// Model is optional for backwards compatibility. Scripted scenarios use it
	// to demonstrate the model tier assigned to a directory group.
	Model string `json:"model,omitempty"`
}

const defaultDemoRunModel = "claude-sonnet-4-5"

var (
	errDemoPolicyInternal    = errors.New("demo policy internal error")
	errDemoToolResultBlocked = errors.New("demo tool result blocked")
)

type resetRequest struct {
	SessionID string `json:"session_id"`
}

// demoServer wires the /api/* handlers on top of the demoRuntime.
type demoServer struct {
	rt                 *demoRuntime
	http               *http.Server
	lis                net.Listener
	downloadHTTPClient *http.Client
	superAdmin         *superAdminService
	deviceAuthMu       sync.Mutex
}

const maxDemoRequestBodyBytes int64 = 1 << 20

func newDemoServer(addr string, rt *demoRuntime) (*demoServer, error) {
	if rt != nil && rt.policyStore != nil {
		rt.policyStore.BindReferenceCatalogs(rt.toolsStore, rt.roleMgr)
	}
	superAdminConfig, superAdminEnabled, err := loadSuperAdminConfig(addr)
	if err != nil {
		return nil, fmt.Errorf("super-admin config: %w", err)
	}
	lis, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("demo server listen: %w", err)
	}
	s := &demoServer{rt: rt, lis: lis}
	if superAdminEnabled {
		s.superAdmin = newSuperAdminService(s, superAdminConfig)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/", s.handleIndex)
	mux.HandleFunc("/login", s.handleLogin)
	mux.HandleFunc("/onboarding", s.handleOnboarding)
	mux.HandleFunc("/join", s.handleJoin)
	mux.HandleFunc("/app", s.handleApp)
	mux.HandleFunc("/demo", s.handleDemo)
	mux.HandleFunc("/workspace", s.handleWorkspaceRedirect)
	mux.HandleFunc("/super-admin", s.handleSuperAdminPage)
	mux.HandleFunc("/contact", s.handleMarketing)
	mux.HandleFunc("/ru/", s.handleMarketing)
	mux.HandleFunc("/ru", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/ru/", http.StatusMovedPermanently) })
	mux.HandleFunc("/ru/platform", s.handleMarketing)
	mux.HandleFunc("/ru/security", s.handleMarketing)
	mux.HandleFunc("/ru/productivity", s.handleMarketing)
	mux.HandleFunc("/ru/cost-savings", s.handleMarketing)
	mux.HandleFunc("/ru/contact", s.handleMarketing)
	mux.HandleFunc("/ru/get-started", s.handleGetStartedRu)
	mux.HandleFunc("/assets/styles.css", s.handleMarketing)
	mux.HandleFunc("/assets/main.js", s.handleMarketing)
	mux.HandleFunc("/assets/logo.svg", s.handleMarketing)
	mux.HandleFunc("/assets/hero-bg.svg", s.handleMarketing)
	mux.HandleFunc("/logo-wordmark-light.svg", s.handleMarketing)
	mux.HandleFunc("/logo-wordmark-dark.svg", s.handleMarketing)
	mux.HandleFunc("/logo-shield.svg", s.handleMarketing)
	mux.HandleFunc("/logo-shield-dark.svg", s.handleMarketing)
	mux.HandleFunc("/favicon.ico", s.handleFavicon)
	mux.HandleFunc("/apple-touch-icon.png", s.handleAppleTouchIcon)
	mux.HandleFunc("/apple-touch-icon-precomposed.png", s.handleAppleTouchIcon)
	mux.HandleFunc("/logo.svg", s.handleLogoSVG)
	mux.HandleFunc("/static/workspace.css", s.handleWorkspaceCSS)
	mux.HandleFunc("/static/workspace-bootstrap.js", s.handleWorkspaceBootstrap)
	mux.HandleFunc("/static/scene-script.json", s.handleSceneScript)
	for _, name := range []string{"state", "lens", "scene-loop", "narrator", "rail", "rail-templates", "drawer", "console", "i18n", "api", "auth-callback", "auth-session", "join-flow", "safe-html"} {
		mux.HandleFunc("/static/"+name+".js", s.handleWorkspaceModule)
	}
	mux.HandleFunc("/get-started", s.handleGetStarted)
	mux.HandleFunc("/docs", s.handleDocs)
	mux.HandleFunc("/ru/docs", s.handleDocsRu)
	mux.HandleFunc("/docs/assets/", s.handleDocsAsset)
	mux.HandleFunc("/platform", s.handlePlatform)
	mux.HandleFunc("/security", s.handleSecurity)
	mux.HandleFunc("/productivity", s.handleProductivity)
	mux.HandleFunc("/cost-savings", s.handleCostSavings)
	mux.HandleFunc("/downloads/wcf-client.msi", s.handleMSIDownload)
	mux.HandleFunc("/downloads/wcf-client-macos", s.handleMacOSDownload)
	mux.HandleFunc("/downloads/wcf-client-linux-amd64", s.handleLinuxAMD64Download)
	mux.HandleFunc("/downloads/wcf-client-linux-arm64", s.handleLinuxARM64Download)
	mux.HandleFunc("/downloads/wcf-client-linux-amd64.deb", s.handleLinuxAMD64DEBDownload)
	mux.HandleFunc("/downloads/wcf-client-linux-arm64.deb", s.handleLinuxARM64DEBDownload)
	mux.HandleFunc("/downloads/wcf-client-linux-amd64.rpm", s.handleLinuxAMD64RPMDownload)
	mux.HandleFunc("/downloads/wcf-client-linux-arm64.rpm", s.handleLinuxARM64RPMDownload)
	mux.HandleFunc("/downloads/wcf-sensor-chrome.zip", s.handleExtensionDownload)
	mux.HandleFunc("/downloads/checksums.txt", s.handleChecksumsDownload)
	mux.HandleFunc("/api/downloads/metadata", s.handleDownloadMetadata)
	mux.HandleFunc("/api/auth/config", s.handleAuthConfig)
	mux.HandleFunc("/api/auth/session", s.handleAuthSession)
	mux.HandleFunc("/api/auth/login", s.handleAuthLogin)
	mux.HandleFunc("/api/auth/register", s.handleAuthRegister)
	mux.HandleFunc("/api/auth/password-reset", s.handleAuthPasswordReset)
	mux.HandleFunc("/api/super-admin/", s.handleSuperAdminAPI)
	mux.HandleFunc("/api/onboarding/status", s.handleOnboardingStatus)
	mux.HandleFunc("/api/onboarding/skip", s.handleOnboardingSkip)
	mux.HandleFunc("/api/onboarding/invitation/resume", s.handleOnboardingInvitationResume)
	mux.HandleFunc("/api/onboarding/join/preview", s.handleOnboardingJoinPreview)
	mux.HandleFunc("/api/onboarding/join", s.handleOnboardingJoin)
	mux.HandleFunc("/healthz", s.handleHealthz)
	mux.HandleFunc("/readyz", s.handleReadyz)
	mux.HandleFunc("/api/employees", s.handleEmployees)
	mux.HandleFunc("/api/scenarios", s.handleScenarios)
	mux.HandleFunc("/api/role/", s.handleRole)
	mux.HandleFunc("/api/run", s.handleRun)
	mux.HandleFunc("/api/reset", s.handleReset)
	mux.HandleFunc("/api/upstream-mode", s.handleUpstreamMode)
	mux.HandleFunc("/api/validate-token", s.handleValidateToken)
	mux.HandleFunc("/api/admin/roles", s.handleAdminRoles)
	mux.HandleFunc("/api/admin/roles/", s.handleAdminRoles)
	mux.HandleFunc("/api/admin/reload", s.handleAdminReload)
	mux.HandleFunc("/api/admin/reset", s.handleAdminReset)
	mux.HandleFunc("/api/admin/catalog", s.handleAdminCatalog)
	mux.HandleFunc("/api/admin/managed-rules", s.handleAdminManagedRules)
	mux.HandleFunc("/api/admin/enforcement-mode", s.handleAdminEnforcementMode)
	mux.HandleFunc("/api/admin/ai-suggest", s.handleAdminAISuggest)
	mux.HandleFunc("/api/admin/opa-policy", s.handleAdminOPAPolicy)
	mux.HandleFunc("/api/admin/operational-metrics", s.handleAdminOperationalMetrics)
	mux.HandleFunc("/api/admin/policy", s.handleAdminPolicyManagement)
	mux.HandleFunc("/api/admin/policy/", s.handleAdminPolicyManagement)
	mux.HandleFunc("/api/admin/invitations", s.handleAdminInvitations)
	mux.HandleFunc("/api/admin/enrollment-credentials", s.handleAdminEnrollmentCredentials)
	// Org provisioning + client enrollment routes.
	mux.HandleFunc("/api/org/provision", s.handleOrgProvision)
	mux.HandleFunc("/api/org/lookup", s.handleOrgLookup)
	mux.HandleFunc("/api/org/auth-method", s.handleOrgAuthMethod)
	mux.HandleFunc("/api/org/jwks", s.handleOrgJWKS)
	mux.HandleFunc("/api/client/enroll", s.handleClientEnroll)
	mux.HandleFunc("/api/client/token", s.handleClientToken)
	mux.HandleFunc("/api/client/refresh", s.handleClientRefresh)
	mux.HandleFunc("/api/client/usage", s.handleClientUsage)
	// Fleet visibility admin endpoints.
	mux.HandleFunc("/api/admin/devices", s.handleAdminDevices)
	mux.HandleFunc("/api/admin/device-role", s.handleAdminDeviceRole)
	mux.HandleFunc("/api/admin/device-config", s.handleAdminDeviceConfig)
	mux.HandleFunc("/api/admin/groups", s.handleAdminGroups)
	mux.HandleFunc("/api/admin/activity", s.handleAdminActivity)
	mux.HandleFunc("/api/admin/fleet", s.handleAdminFleetSummary)
	mux.HandleFunc("/api/admin/tools", s.handleAdminTools)
	// Enforcement policy endpoints.
	mux.HandleFunc("/api/admin/policies", s.handleAdminPolicies)
	mux.HandleFunc("/api/client/policies", s.handleClientPolicies)
	mux.HandleFunc("/api/client/policy-bundle", s.handleClientPolicyBundle)
	// Browser sensor endpoints.
	mux.HandleFunc("/v1/sensor/bundle", s.handleSensorBundle)
	mux.HandleFunc("/v1/sensor/events", s.handleSensorEvents)
	// Compliance dashboard routes (nil-safe: only mounted when DB is available).
	if rt.dashHandler != nil {
		rt.dashHandler.RegisterRoutes(mux)
	}
	if rt.gdprHandler != nil {
		rt.gdprHandler.RegisterRoutes(mux)
	}
	// AI-guided setup routes (nil-safe: only mounted when Anthropic key is available).
	if rt.setupHandler != nil {
		rt.setupHandler.RegisterRoutes(mux)
	}
	s.http = &http.Server{
		Handler:           withSecurityHeaders(withCORS(s.withControlPlaneAuth(withRequestLimits(mux)))),
		ReadHeaderTimeout: 3 * time.Second,
		ReadTimeout:       15 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}
	return s, nil
}

func withSecurityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") {
			w.Header().Set("Cache-Control", "no-store")
		}
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Frame-Options", "SAMEORIGIN")
		w.Header().Set("Content-Security-Policy", "base-uri 'self'; object-src 'none'; frame-ancestors 'self'")
		w.Header().Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		next.ServeHTTP(w, r)
	})
}

func (s *demoServer) Addr() string { return s.lis.Addr().String() }

func (s *demoServer) Start() error {
	err := s.http.Serve(s.lis)
	if err == http.ErrServerClosed {
		return nil
	}
	return err
}

func (s *demoServer) Shutdown(ctx context.Context) error { return s.http.Shutdown(ctx) }

func withCORS(next http.Handler) http.Handler {
	configured := make(map[string]struct{})
	for _, raw := range strings.Split(os.Getenv("AIFW_DEMO_CORS_ORIGINS"), ",") {
		if origin := canonicalOrigin(raw); origin != "" {
			configured[origin] = struct{}{}
		}
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := strings.TrimSpace(r.Header.Get("Origin"))
		if origin != "" {
			canonical := canonicalOrigin(origin)
			_, explicitlyAllowed := configured[canonical]
			// Browser extensions have per-install, unpredictable IDs, so they can
			// never be pre-listed. Allow any well-formed chrome-extension origin to
			// reach ONLY the client + sensor APIs (enroll/refresh/usage under
			// /api/client/, bundle/events under /v1/sensor/, and the public JWKS
			// required to verify signed bundles). Those data paths are authenticated
			// by the per-org app_id secret / device token; the JWKS is intentionally
			// public. An extension service worker is not a cookie-bearing, CSRF-able
			// web page.
			extensionClientCall := strings.HasPrefix(canonical, "chrome-extension://") &&
				(strings.HasPrefix(r.URL.Path, "/api/client/") ||
					strings.HasPrefix(r.URL.Path, "/v1/sensor/") ||
					r.URL.Path == "/api/org/jwks")
			if canonical == "" || (!sameRequestOrigin(canonical, r) && !explicitlyAllowed && !extensionClientCall) {
				if r.Method == http.MethodOptions {
					writeJSON(w, http.StatusForbidden, map[string]string{"error": "origin not allowed"})
					return
				}
				// Reject actual cross-origin requests too. Merely omitting the CORS
				// header still executes state-changing requests in a browser.
				writeJSON(w, http.StatusForbidden, map[string]string{"error": "origin not allowed"})
				return
			}
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Add("Vary", "Origin")
			w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type, Idempotency-Key, X-Correlation-ID")
			w.Header().Set("Access-Control-Expose-Headers", "ETag, Idempotency-Replayed, X-Correlation-ID")
			w.Header().Set("Access-Control-Allow-Methods", "GET, HEAD, POST, PUT, DELETE, OPTIONS")
		}
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func canonicalOrigin(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" ||
		(u.Path != "" && u.Path != "/") {
		return ""
	}
	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "http", "https":
		// Standard same-origin browser and explicitly configured web clients.
	case "chrome-extension":
		// Chrome extension IDs are 32 lower-case letters in the a-p alphabet.
		if len(u.Host) != 32 {
			return ""
		}
		for _, c := range u.Host {
			if c < 'a' || c > 'p' {
				return ""
			}
		}
	default:
		return ""
	}
	return scheme + "://" + strings.ToLower(u.Host)
}

func sameRequestOrigin(origin string, r *http.Request) bool {
	scheme := "http"
	if requestUsesHTTPS(r) {
		scheme = "https"
	}
	return origin == scheme+"://"+strings.ToLower(r.Host)
}

func withRequestLimits(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Body == nil || r.Body == http.NoBody {
			next.ServeHTTP(w, r)
			return
		}
		if r.ContentLength > maxDemoRequestBodyBytes {
			writeRequestLimitError(w, r, http.StatusRequestEntityTooLarge, "request_too_large", "request body too large")
			return
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, maxDemoRequestBodyBytes+1))
		_ = r.Body.Close()
		if err != nil {
			writeRequestLimitError(w, r, http.StatusBadRequest, "invalid_request", "failed to read request body")
			return
		}
		if int64(len(body)) > maxDemoRequestBodyBytes {
			writeRequestLimitError(w, r, http.StatusRequestEntityTooLarge, "request_too_large", "request body too large")
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		r.ContentLength = int64(len(body))
		next.ServeHTTP(w, r)
	})
}

func writeRequestLimitError(w http.ResponseWriter, r *http.Request, status int, code, message string) {
	if r.URL.Path == "/api/client/enroll" {
		writeClientEnrollError(w, status, code, message, enrollmentCorrelationID(r), clientEnrollmentRequestSchema(r))
		return
	}
	writeJSON(w, status, map[string]string{"error": message})
}

func (s *demoServer) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(landingHTML)
}

func (s *demoServer) handleLogin(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(loginHTML)
}

func (s *demoServer) handleAuthConfig(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	cfg := map[string]any{
		"apiKey":            os.Getenv("FIREBASE_API_KEY"),
		"authDomain":        os.Getenv("FIREBASE_AUTH_DOMAIN"),
		"projectId":         os.Getenv("FIREBASE_PROJECT_ID"),
		"storageBucket":     os.Getenv("FIREBASE_STORAGE_BUCKET"),
		"messagingSenderId": os.Getenv("FIREBASE_MESSAGING_SENDER_ID"),
		"appId":             os.Getenv("FIREBASE_APP_ID"),
		"measurementId":     os.Getenv("FIREBASE_MEASUREMENT_ID"),
		"setupAssistant":    s.rt != nil && s.rt.setupHandler != nil,
		"nativeSignup":      s.rt != nil && s.rt.accounts != nil && s.rt.nativeSignup,
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	json.NewEncoder(w).Encode(cfg)
}

// handleAuthSession returns the server-authorized workspace scope for the
// current browser session. The dashboard uses this instead of trusting a URL or
// browser-storage tenant hint when deciding whether demo-only controls exist.
func (s *demoServer) handleAuthSession(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}

	id, err := s.authOnboardingUser(r)
	if err != nil {
		if errors.Is(err, errControlPlaneUnavailable) {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "authentication service unavailable"})
			return
		}
		writeDemoAuthError(w)
		return
	}
	workspace, err := s.resolveOnboardingWorkspace(r.Context(), id)
	if errors.Is(err, ErrOrgDeletionPending) {
		writeJSON(w, http.StatusGone, map[string]string{"error": "organization recovery is pending; sign in again after restoration"})
		return
	}
	if errors.Is(err, errOnboardingWorkspaceUnauthorized) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "workspace access is not registered"})
		return
	}
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "workspace service unavailable"})
		return
	}
	if workspace.Type == workspacePending {
		writeJSON(w, http.StatusOK, onboardingStatusPayload(workspace, ""))
		return
	}
	token, err := s.mintOnboardingSession(id, workspace)
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "workspace session unavailable"})
		return
	}
	writeJSON(w, http.StatusOK, onboardingStatusPayload(workspace, token))
}

// unassignedTenant is the reserved, non-routable tenant for a signed-in user who
// has not yet provisioned an org. sanitizeSlug can never emit a leading
// underscore, so no real org can collide with it, and an admin token scoped to
// it is inert against every /api/admin/* path — authenticateControlPlane nulls
// roles for an unregistered, non-Meridian tenant.
const unassignedTenant = "_unassigned"

var (
	errUnsupportedLoginPurpose       = errors.New("unsupported login purpose")
	errSignupOrganizationNameMissing = errors.New("organization_name is required")
)

// dummyBcryptHash lets native login run a constant-time bcrypt comparison even
// when no account exists, so response time never reveals account existence.
var dummyBcryptHash, _ = bcrypt.GenerateFromPassword([]byte("aifw-native-login-timing-guard"), bcrypt.DefaultCost)

// issueNativeSession resolves the caller's tenant and mints their session
// token(s). isBuiltinAdmin distinguishes the env presentation admin (which keeps
// the Meridian default) from a native account (which lands on the reserved
// unassigned tenant and must onboard). Returns errUnsupportedLoginPurpose for a
// bad purpose so the caller can map it to 400.
func (s *demoServer) issueNativeSession(ctx context.Context, email, purpose string, isBuiltinAdmin bool) (token, exchangeToken, tenantID string, needsOnboarding bool, err error) {
	if s.rt == nil || s.rt.orgSigner == nil {
		return "", "", "", false, errors.New("login service unavailable")
	}
	authSource := authSourceNative
	roles := []string{"admin"}
	if isBuiltinAdmin {
		authSource = authSourceBuiltin
		tenantID, needsOnboarding = "meridian", false
	} else {
		tenantID, needsOnboarding = unassignedTenant, true
	}
	if s.rt.orgRegistry != nil {
		rec, lookupErr := s.rt.orgRegistry.LookupByEmail(ctx, email)
		switch {
		case lookupErr == nil && adminAuthSourceMatches(rec, authSource):
			tenantID, needsOnboarding = rec.TenantID, false
		case lookupErr == nil:
			// Equal email addresses from different identity providers are not an
			// ownership link. Keep native users unassigned and built-in users on
			// the presentation tenant rather than granting cross-provider access.
		case errors.Is(lookupErr, ErrOrgNotFound):
			// Keep the default set above.
		default:
			return "", "", "", false, lookupErr
		}
	}
	if !isBuiltinAdmin && needsOnboarding && s.rt.individualProfiles != nil {
		profile, profileErr := s.rt.individualProfiles.Get(ctx, email, authSource)
		switch {
		case profileErr == nil && profile.State == individualProfileActive:
			tenantID, needsOnboarding, roles = profile.TenantID, false, []string{"individual"}
		case profileErr == nil && profile.State == individualProfileJoined:
			membership, membershipErr := s.rt.individualProfiles.Membership(ctx, email, authSource)
			if membershipErr != nil || membership.TenantID != profile.JoinedTenantID {
				if membershipErr == nil {
					membershipErr = errors.New("joined profile membership is inconsistent")
				}
				return "", "", "", false, membershipErr
			}
			tenantID, needsOnboarding, roles = membership.TenantID, false, []string{membership.Role}
		case errors.Is(profileErr, ErrIndividualProfileNotFound):
			// Keep the reserved pending workspace.
		case profileErr != nil:
			return "", "", "", false, profileErr
		}
	}
	token, err = s.rt.orgSigner.SignForAuthSource(email, tenantID, roles, authSource)
	if err != nil {
		return "", "", "", false, err
	}
	if purpose != "" && purpose != tokenUseClientExchange {
		return "", "", "", false, errUnsupportedLoginPurpose
	}
	// An exchange token for the reserved tenant cannot enroll a client and must
	// never win over the browser's onboarding redirect. The caller can request a
	// usable exchange token after the account has an organization.
	if purpose == tokenUseClientExchange && !needsOnboarding {
		exchangeToken, err = s.rt.orgSigner.SignClientExchangeForAuthSource(email, tenantID, roles, authSource)
		if err != nil {
			return "", "", "", false, err
		}
	}
	return token, exchangeToken, tenantID, needsOnboarding, nil
}

// authenticateNativeAccount reports whether email+password matches a stored
// native account, always running a bcrypt compare (dummy hash when absent).
func (s *demoServer) authenticateNativeAccount(ctx context.Context, email, password string) bool {
	if s.rt == nil || s.rt.accounts == nil {
		return false
	}
	acct, err := s.rt.accounts.GetByEmail(ctx, email)
	if err != nil {
		_ = bcrypt.CompareHashAndPassword(dummyBcryptHash, []byte(password))
		return false
	}
	return bcrypt.CompareHashAndPassword(acct.PasswordHash, []byte(password)) == nil
}

// writeSession renders a successful login/register response.
func writeSession(w http.ResponseWriter, status int, email, token, exchangeToken, tenantID, authSource string, needsOnboarding bool) {
	respTenant := tenantID
	if needsOnboarding {
		respTenant = "" // don't hand the frontend a non-routable tenant
	}
	writeJSON(w, status, map[string]any{
		"ok":               true,
		"token":            token,
		"exchange_token":   exchangeToken,
		"email":            email,
		"auth_source":      authSource,
		"tenant_id":        respTenant,
		"needs_onboarding": needsOnboarding,
	})
}

func (s *demoServer) writeProvisionedSignupSession(w http.ResponseWriter, r *http.Request, status int, rec *OrgRecord) error {
	if err := s.publishProvisionedOrgRuntime(r.Context(), rec); err != nil {
		return err
	}
	token, err := s.rt.orgSigner.SignForAuthSource(rec.AdminEmail, rec.TenantID, []string{"admin"}, authSourceNative)
	if err != nil {
		return err
	}
	writeJSON(w, status, map[string]any{
		"ok":               true,
		"token":            token,
		"email":            rec.AdminEmail,
		"auth_source":      authSourceNative,
		"tenant_id":        rec.TenantID,
		"tenant_url":       tenantURL(r),
		"app_id":           rec.AppID,
		"needs_onboarding": false,
	})
	return nil
}

func (s *demoServer) signupNativeCustomer(ctx context.Context, email, password, organizationName string) (*OrgRecord, int, error) {
	if s == nil || s.rt == nil || s.rt.accounts == nil || s.rt.orgRegistry == nil || s.rt.tStore == nil || s.rt.orgSigner == nil || s.rt.roleMgr == nil {
		return nil, 0, errors.New("signup service unavailable")
	}
	if strings.TrimSpace(organizationName) == "" {
		return nil, 0, errSignupOrganizationNameMissing
	}
	identity := verifiedIdentity{Email: email, AuthSource: authSourceNative}
	acct, err := s.rt.accounts.GetByEmail(ctx, email)
	switch {
	case err == nil:
		return s.signupNativeCustomerExistingAccount(ctx, identity, acct, password, organizationName)
	case !errors.Is(err, ErrAccountNotFound):
		return nil, 0, err
	}
	return s.signupNativeCustomerNewAccount(ctx, identity, password, organizationName)
}

func (s *demoServer) signupNativeCustomerExistingAccount(ctx context.Context, identity verifiedIdentity, acct *Account, password, organizationName string) (*OrgRecord, int, error) {
	if acct == nil || bcrypt.CompareHashAndPassword(acct.PasswordHash, []byte(password)) != nil {
		return nil, 0, ErrAccountExists
	}
	rec, _, err := s.provisionNativeSignupOrganization(ctx, identity, organizationName, s.rt.orgRegistry.CreateContext)
	if errors.Is(err, errOrgProvisionIdentityConflict) {
		return nil, 0, ErrAccountExists
	}
	if err != nil {
		return nil, 0, err
	}
	return rec, http.StatusOK, nil
}

func (s *demoServer) signupNativeCustomerNewAccount(ctx context.Context, identity verifiedIdentity, password, organizationName string) (*OrgRecord, int, error) {
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return nil, 0, err
	}
	if s.rt.accounts.db != nil && s.rt.orgRegistry.db != nil && s.rt.accounts.db == s.rt.orgRegistry.db {
		tx, err := s.rt.accounts.db.BeginTx(ctx, nil)
		if err != nil {
			return nil, 0, err
		}
		defer func() { _ = tx.Rollback() }()
		if err := s.rt.accounts.createPGWithExec(ctx, tx, identity.Email, hash); err != nil {
			if errors.Is(err, ErrAccountExists) {
				acct, lookupErr := s.rt.accounts.GetByEmail(ctx, identity.Email)
				if lookupErr != nil {
					return nil, 0, lookupErr
				}
				return s.signupNativeCustomerExistingAccount(ctx, identity, acct, password, organizationName)
			}
			return nil, 0, err
		}
		if hook := s.rt.nativeSignupAfterAccountCreate; hook != nil {
			if err := hook(ctx); err != nil {
				return nil, 0, err
			}
		}
		rec, recovered, err := s.provisionNativeSignupOrganization(ctx, identity, organizationName, func(ctx context.Context, rec *OrgRecord) error {
			policyYAML, err := s.rt.orgRegistry.prepareNewRecord(ctx, rec)
			if err != nil {
				return err
			}
			return s.rt.orgRegistry.createPGWithExec(ctx, tx, rec, policyYAML)
		})
		if errors.Is(err, errOrgProvisionIdentityConflict) {
			return nil, 0, ErrAccountExists
		}
		if err != nil {
			return nil, 0, err
		}
		if err := tx.Commit(); err != nil {
			return nil, 0, err
		}
		if recovered {
			return rec, http.StatusOK, nil
		}
		return rec, http.StatusCreated, nil
	}

	if err := s.rt.accounts.Create(ctx, identity.Email, hash); err != nil {
		if errors.Is(err, ErrAccountExists) {
			acct, lookupErr := s.rt.accounts.GetByEmail(ctx, identity.Email)
			if lookupErr != nil {
				return nil, 0, lookupErr
			}
			return s.signupNativeCustomerExistingAccount(ctx, identity, acct, password, organizationName)
		}
		return nil, 0, err
	}
	if hook := s.rt.nativeSignupAfterAccountCreate; hook != nil {
		if err := hook(ctx); err != nil {
			if rollbackErr := s.rt.accounts.DeleteContext(ctx, identity.Email); rollbackErr != nil && !errors.Is(rollbackErr, ErrAccountNotFound) {
				err = errors.Join(err, rollbackErr)
			}
			return nil, 0, err
		}
	}
	rec, recovered, err := s.provisionNativeSignupOrganization(ctx, identity, organizationName, s.rt.orgRegistry.CreateContext)
	if errors.Is(err, errOrgProvisionIdentityConflict) {
		err = ErrAccountExists
	}
	if err != nil {
		if rollbackErr := s.rt.accounts.DeleteContext(ctx, identity.Email); rollbackErr != nil && !errors.Is(rollbackErr, ErrAccountNotFound) {
			err = errors.Join(err, rollbackErr)
		}
		return nil, 0, err
	}
	if recovered {
		return rec, http.StatusOK, nil
	}
	return rec, http.StatusCreated, nil
}

func (s *demoServer) provisionNativeSignupOrganization(ctx context.Context, identity verifiedIdentity, organizationName string, createOrg func(context.Context, *OrgRecord) error) (*OrgRecord, bool, error) {
	if strings.TrimSpace(organizationName) == "" {
		return nil, false, errSignupOrganizationNameMissing
	}
	slug := sanitizeSlug(organizationName)
	if slug == "" || slug == unassignedTenant || strings.HasPrefix(slug, "personal-") {
		return nil, false, errSignupOrganizationNameMissing
	}

	existing, existingErr := s.lookupProvisionedOrgForIdentity(ctx, identity)
	switch {
	case existingErr == nil && existing != nil:
		return existing, true, nil
	case errors.Is(existingErr, errOrgProvisionIdentityConflict):
		return nil, false, existingErr
	case existingErr != nil:
		return nil, false, existingErr
	}

	for attempt := 0; attempt < maxOrgProvisionTenantIDAttempts; attempt++ {
		tenantID := orgProvisionTenantIDCandidate(slug, attempt)
		if tenantID == "" {
			break
		}
		if err := s.ensureProvisionTenantIDAvailable(ctx, tenantID); err != nil {
			if errors.Is(err, ErrOrgAlreadyExists) || errors.Is(err, tenant.ErrTenantNotFound) {
				continue
			}
			return nil, false, err
		}

		rec := &OrgRecord{
			TenantID:        tenantID,
			AppID:           generateAppID(),
			AdminEmail:      identity.Email,
			AdminAuthSource: identity.AuthSource,
			SSOProvider:     "none",
			CreatedAt:       time.Now(),
		}
		roles := tenantRolesForEnforcementMode("monitor")
		s.rt.roleMgr.mu.Lock()
		prepared, prepErr := s.rt.roleMgr.prepareTenantRolesLocked(ctx, tenantID, roles)
		s.rt.roleMgr.mu.Unlock()
		if prepErr != nil {
			return nil, false, prepErr
		}
		rec.PolicyRoles = prepared.roles
		if err := buildTenantFromOrgRecord(rec).Validate(); err != nil {
			return nil, false, err
		}
		if err := createOrg(ctx, rec); err != nil {
			if errors.Is(err, ErrOrgAlreadyExists) {
				existing, resolveErr := s.resolveProvisionConflict(ctx, identity, tenantID)
				switch {
				case resolveErr == nil && existing != nil:
					return existing, true, nil
				case errors.Is(resolveErr, errOrgProvisionIdentityConflict):
					return nil, false, resolveErr
				case resolveErr != nil:
					return nil, false, resolveErr
				default:
					continue
				}
			}
			return nil, false, err
		}
		return rec, false, nil
	}

	return nil, false, ErrOrgAlreadyExists
}

// handleAuthLogin authenticates the built-in env admin OR a native account.
// POST /api/auth/login  {"email":"…","password":"…"}
func (s *demoServer) handleAuthLogin(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodPost {
		writeJSON(w, 405, map[string]string{"error": "method not allowed"})
		return
	}
	if s.rt.loginLimiter != nil && !s.rt.loginLimiter.allow(remoteIPOf(r)) {
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "too many login attempts"})
		return
	}
	wantEmail := normalizeIdentityEmail(os.Getenv("DEMO_ADMIN_EMAIL"))
	wantPass := os.Getenv("DEMO_ADMIN_PASSWORD")
	adminConfigured := wantEmail != "" && wantPass != ""
	accountsAvailable := s.rt != nil && s.rt.accounts != nil
	if !adminConfigured && !accountsAvailable {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "built-in admin login is not configured"})
		return
	}
	var req struct {
		Email    string `json:"email"`
		Password string `json:"password"`
		Purpose  string `json:"purpose,omitempty"`
	}
	if err := decodeRequestJSON(r, &req); err != nil {
		writeJSON(w, 400, map[string]string{"error": "bad json"})
		return
	}
	if len(req.Email) > 320 || len(req.Password) > 1024 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid credentials"})
		return
	}

	reqEmail := normalizeIdentityEmail(req.Email)
	authed, isBuiltinAdmin := false, false
	if adminConfigured {
		emailOK := subtle.ConstantTimeCompare([]byte(reqEmail), []byte(wantEmail)) == 1
		passOK := subtle.ConstantTimeCompare([]byte(req.Password), []byte(wantPass)) == 1
		if emailOK && passOK {
			authed, isBuiltinAdmin = true, true
		}
	}
	if !authed && accountsAvailable && s.authenticateNativeAccount(r.Context(), reqEmail, req.Password) {
		authed = true
	}
	if !authed {
		writeJSON(w, 401, map[string]string{"error": "invalid credentials"})
		return
	}

	sessionEmail := reqEmail
	if isBuiltinAdmin {
		sessionEmail = wantEmail
	}
	token, exchangeToken, tenantID, needsOnboarding, err := s.issueNativeSession(r.Context(), sessionEmail, req.Purpose, isBuiltinAdmin)
	if errors.Is(err, errUnsupportedLoginPurpose) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "unsupported login purpose"})
		return
	}
	if err != nil {
		if s.rt.logger != nil {
			s.rt.logger.Error("login session issue", "err", err)
		}
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "login service unavailable"})
		return
	}
	authSource := authSourceNative
	if isBuiltinAdmin {
		authSource = authSourceBuiltin
	}
	writeSession(w, 200, sessionEmail, token, exchangeToken, tenantID, authSource, needsOnboarding)
}

// handleAuthRegister creates a native (non-Firebase) account and auto-logs in.
// POST /api/auth/register  {"email":"…","password":"…"}
func (s *demoServer) handleAuthRegister(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodPost {
		writeJSON(w, 405, map[string]string{"error": "method not allowed"})
		return
	}
	if s.rt == nil || s.rt.accounts == nil || !s.rt.nativeSignup {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "signup is not available"})
		return
	}
	if s.rt.loginLimiter != nil && !s.rt.loginLimiter.allow(remoteIPOf(r)) {
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "too many attempts"})
		return
	}
	var req struct {
		Email            string `json:"email"`
		Password         string `json:"password"`
		OrganizationName string `json:"organization_name"`
		JoinOrganization bool   `json:"join_organization,omitempty"`
	}
	if err := decodeRequestJSON(r, &req); err != nil {
		writeJSON(w, 400, map[string]string{"error": "bad json"})
		return
	}
	email := normalizeIdentityEmail(req.Email)
	if email == "" || len(req.Email) > 320 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "a valid email is required"})
		return
	}
	// bcrypt silently truncates at 72 bytes; reject longer so two distinct long
	// passwords can never authenticate interchangeably.
	if len(req.Password) < 8 || len(req.Password) > 72 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "password must be 8–72 characters"})
		return
	}
	// Don't let a native account shadow the env admin.
	if adminEmail := normalizeIdentityEmail(os.Getenv("DEMO_ADMIN_EMAIL")); adminEmail != "" && subtle.ConstantTimeCompare([]byte(email), []byte(adminEmail)) == 1 {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "account already exists"})
		return
	}
	if strings.TrimSpace(req.OrganizationName) == "" {
		if !req.JoinOrganization {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "organization_name is required"})
			return
		}
		if s.rt.orgRegistry != nil {
			_, lookupErr := s.rt.orgRegistry.LookupByEmail(r.Context(), email)
			switch {
			case lookupErr == nil:
				writeJSON(w, http.StatusConflict, map[string]string{"error": "account already exists"})
				return
			case errors.Is(lookupErr, ErrOrgNotFound):
				// ok to register a join-bound account without allocating a new tenant.
			default:
				writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "signup service unavailable"})
				return
			}
		}
		hash, err := bcrypt.GenerateFromPassword([]byte(req.Password), bcrypt.DefaultCost)
		if err != nil {
			writeJSON(w, 500, map[string]string{"error": "could not create account"})
			return
		}
		if err := s.rt.accounts.Create(r.Context(), email, hash); err != nil {
			if errors.Is(err, ErrAccountExists) {
				writeJSON(w, http.StatusConflict, map[string]string{"error": "account already exists"})
				return
			}
			if s.rt.logger != nil {
				s.rt.logger.Error("account create", "email", email, "err", err)
			}
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "signup service unavailable"})
			return
		}
		token, exchangeToken, tenantID, needsOnboarding, err := s.issueNativeSession(r.Context(), email, "", false)
		if err != nil {
			if s.rt.logger != nil {
				s.rt.logger.Error("register session issue", "email", email, "err", err)
			}
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "signup service unavailable"})
			return
		}
		writeSession(w, http.StatusCreated, email, token, exchangeToken, tenantID, authSourceNative, needsOnboarding)
		return
	}
	rec, status, err := s.signupNativeCustomer(r.Context(), email, req.Password, req.OrganizationName)
	switch {
	case errors.Is(err, ErrAccountExists):
		writeJSON(w, http.StatusConflict, map[string]string{"error": "account already exists"})
		return
	case errors.Is(err, errSignupOrganizationNameMissing):
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "organization_name is required"})
		return
	case err != nil:
		if s.rt.logger != nil {
			s.rt.logger.Error("native signup provision", "email", email, "err", err)
		}
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "signup service unavailable"})
		return
	}
	if err := s.writeProvisionedSignupSession(w, r, status, rec); err != nil {
		if s.rt.logger != nil {
			s.rt.logger.Error("register session issue", "tenant", rec.TenantID, "err", err)
		}
		if status == http.StatusCreated && rec != nil {
			if recovered, _, retryErr := s.signupNativeCustomer(r.Context(), email, req.Password, req.OrganizationName); retryErr == nil && recovered != nil {
				if err := s.writeProvisionedSignupSession(w, r, http.StatusOK, recovered); err == nil {
					return
				}
			}
		}
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "signup service unavailable"})
		return
	}
}

// handleAuthPasswordReset sends a password reset email via Firebase Auth REST API.
// POST /api/auth/password-reset  {"email":"…"}
func (s *demoServer) handleAuthPasswordReset(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, 405, map[string]string{"error": "method not allowed"})
		return
	}
	if s.rt.resetLimiter != nil && !s.rt.resetLimiter.allow(remoteIPOf(r)) {
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "too many reset attempts"})
		return
	}
	var req struct {
		Email string `json:"email"`
	}
	if err := decodeRequestJSON(r, &req); err != nil {
		writeJSON(w, 400, map[string]string{"error": "email is required"})
		return
	}
	req.Email = normalizeIdentityEmail(req.Email)
	if req.Email == "" || len(req.Email) > 320 {
		writeJSON(w, 400, map[string]string{"error": "email is required"})
		return
	}
	apiKey := os.Getenv("FIREBASE_API_KEY")
	if apiKey == "" {
		writeJSON(w, 503, map[string]string{"error": "Firebase not configured on this server"})
		return
	}
	// Firebase Auth REST API: send password reset email
	payload, _ := json.Marshal(map[string]string{
		"requestType": "PASSWORD_RESET",
		"email":       req.Email,
	})
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	fbReq, err := http.NewRequestWithContext(ctx, "POST",
		"https://identitytoolkit.googleapis.com/v1/accounts:sendOobCode?key="+apiKey,
		bytes.NewReader(payload))
	if err != nil {
		writeJSON(w, 500, map[string]string{"error": "failed to build request"})
		return
	}
	fbReq.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(fbReq)
	if err != nil {
		writeJSON(w, 502, map[string]string{"error": "Firebase API unreachable"})
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		writeJSON(w, 422, map[string]string{"error": "Could not send reset email. Check that the email is registered."})
		return
	}
	writeJSON(w, 200, map[string]string{"ok": "true"})
}

func (s *demoServer) handleGetStarted(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(getStartedHTML)
}

func (s *demoServer) handleGetStartedRu(w http.ResponseWriter, r *http.Request) {
	target := &url.URL{Path: "/get-started"}
	query := r.URL.Query()
	query.Set("lang", "ru")
	target.RawQuery = query.Encode()
	http.Redirect(w, r, target.String(), http.StatusMovedPermanently)
}

func (s *demoServer) handleDocs(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(docsHTML)
}

func (s *demoServer) handleDocsRu(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(docsRuHTML)
}

// handleDocsAsset serves the documentation screenshots embedded under
// webdemo/docs-assets. Path traversal is impossible: the basename is validated
// and joined to a fixed embedded directory.
func (s *demoServer) handleDocsAsset(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimPrefix(r.URL.Path, "/docs/assets/")
	if name == "" || strings.ContainsAny(name, "/\\") || !docsAssetNamePattern.MatchString(name) {
		http.NotFound(w, r)
		return
	}
	data, err := docsAssetsFS.ReadFile("webdemo/docs-assets/" + name)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	ctype := "application/octet-stream"
	switch {
	case strings.HasSuffix(name, ".jpg"), strings.HasSuffix(name, ".jpeg"):
		ctype = "image/jpeg"
	case strings.HasSuffix(name, ".png"):
		ctype = "image/png"
	case strings.HasSuffix(name, ".svg"):
		ctype = "image/svg+xml"
	}
	w.Header().Set("Content-Type", ctype)
	w.Header().Set("Cache-Control", "public, max-age=86400")
	_, _ = w.Write(data)
}

var docsAssetNamePattern = regexp.MustCompile(`^[A-Za-z0-9._-]+\.(jpg|jpeg|png|svg)$`)

func (s *demoServer) handlePlatform(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(platformHTML)
}

func (s *demoServer) handleSecurity(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(securityHTML)
}

func (s *demoServer) handleProductivity(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(productivityHTML)
}

func (s *demoServer) handleCostSavings(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(costSavingsHTML)
}

// wcfDownloadBase returns a validated base URL for published release artifacts.
func wcfDownloadBase() (string, error) {
	raw := strings.TrimSpace(os.Getenv("WCF_DOWNLOAD_BASE_URL"))
	if raw == "" {
		raw = "https://pub-c67920f619f145ac98ef05889207899d.r2.dev/latest"
	}

	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", errors.New("invalid WCF download base URL")
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
	case "http":
		host := strings.ToLower(u.Hostname())
		ip := net.ParseIP(host)
		if host != "localhost" && (ip == nil || !ip.IsLoopback()) {
			return "", errors.New("WCF download base URL must use HTTPS")
		}
	default:
		return "", errors.New("invalid WCF download base URL scheme")
	}
	u.Path = strings.TrimRight(u.Path, "/")
	u.RawPath = ""
	if !strings.HasSuffix(u.Path, "/latest") {
		return "", errors.New("WCF download base URL must identify the latest release prefix")
	}
	return u.String(), nil
}

func (s *demoServer) handleMacOSDownload(w http.ResponseWriter, r *http.Request) {
	s.redirectDownload(w, r, macOSDownloadAlias)
}

func (s *demoServer) handleMSIDownload(w http.ResponseWriter, r *http.Request) {
	s.redirectDownload(w, r, "wcf-client-windows-amd64.msi")
}

func (s *demoServer) handleLinuxAMD64Download(w http.ResponseWriter, r *http.Request) {
	s.redirectDownload(w, r, "wcf-client-linux-amd64")
}

func (s *demoServer) handleLinuxARM64Download(w http.ResponseWriter, r *http.Request) {
	s.redirectDownload(w, r, "wcf-client-linux-arm64")
}

func (s *demoServer) handleLinuxAMD64DEBDownload(w http.ResponseWriter, r *http.Request) {
	s.redirectDownload(w, r, "wcf-client-linux-amd64.deb")
}

func (s *demoServer) handleLinuxARM64DEBDownload(w http.ResponseWriter, r *http.Request) {
	s.redirectDownload(w, r, "wcf-client-linux-arm64.deb")
}

func (s *demoServer) handleLinuxAMD64RPMDownload(w http.ResponseWriter, r *http.Request) {
	s.redirectDownload(w, r, "wcf-client-linux-amd64.rpm")
}

func (s *demoServer) handleLinuxARM64RPMDownload(w http.ResponseWriter, r *http.Request) {
	s.redirectDownload(w, r, "wcf-client-linux-arm64.rpm")
}

func (s *demoServer) handleExtensionDownload(w http.ResponseWriter, r *http.Request) {
	s.redirectDownload(w, r, "wcf-sensor-chrome.zip")
}

func (s *demoServer) handleChecksumsDownload(w http.ResponseWriter, r *http.Request) {
	s.redirectDownload(w, r, "checksums.txt")
}

func (s *demoServer) redirectDownload(w http.ResponseWriter, r *http.Request, filename string) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", http.MethodGet+", "+http.MethodHead)
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	base, err := wcfDownloadBase()
	if err != nil {
		writeReleaseDownloadUnavailable(w)
		return
	}
	version, err := requestedDownloadVersion(r)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid download version"})
		return
	}
	client := s.downloadHTTPClient
	if client == nil {
		client = newReleaseMetadataHTTPClient()
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	target, err := resolveReleaseDownloadURL(ctx, client, base, filename, version)
	if err != nil {
		if errors.Is(err, errReleaseArtifactUnpublished) {
			writeReleaseArtifactUnpublished(w)
			return
		}
		writeReleaseDownloadUnavailable(w)
		return
	}
	http.Redirect(w, r, target, http.StatusFound)
}

func (s *demoServer) handleOnboarding(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(onboardingHTML)
}

func (s *demoServer) handleJoin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	if r.Method == http.MethodGet {
		_, _ = w.Write(joinHTML)
	}
}

func (s *demoServer) handleApp(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(appHTML)
}

func (s *demoServer) handleDemo(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(workspaceHTML)
}

func (s *demoServer) handleSuperAdminPage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", http.MethodGet+", "+http.MethodHead)
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	nonce, err := randomURLToken(18)
	if err != nil {
		http.Error(w, "super-admin page unavailable", http.StatusServiceUnavailable)
		return
	}
	csp := "default-src 'none'; script-src 'nonce-" + nonce +
		"'; style-src-elem 'nonce-" + nonce +
		"'; style-src-attr 'unsafe-inline'; img-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Security-Policy", csp)
	w.Header().Set("X-Frame-Options", "DENY")
	if r.Method == http.MethodGet {
		page := bytes.ReplaceAll(superAdminHTML, []byte("{{SUPER_ADMIN_NONCE}}"), []byte(nonce))
		_, _ = w.Write(page)
	}
}

func (s *demoServer) handleWorkspaceRedirect(w http.ResponseWriter, r *http.Request) {
	target := "/demo"
	if r.URL.RawQuery != "" {
		target += "?" + r.URL.RawQuery
	}
	http.Redirect(w, r, target, http.StatusMovedPermanently)
}

func (s *demoServer) handleWorkspaceCSS(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/css; charset=utf-8")
	_, _ = w.Write(workspaceCSS)
}

// marketingRoute maps a clean URL path to an embedded file + content type.
type marketingRoute struct{ file, ctype string }

var marketingRoutes = map[string]marketingRoute{
	"/contact":                 {"webdemo/contact.html", "text/html; charset=utf-8"},
	"/ru/":                     {"webdemo/ru/index.html", "text/html; charset=utf-8"},
	"/ru/platform":             {"webdemo/ru/platform.html", "text/html; charset=utf-8"},
	"/ru/security":             {"webdemo/ru/security.html", "text/html; charset=utf-8"},
	"/ru/productivity":         {"webdemo/ru/productivity.html", "text/html; charset=utf-8"},
	"/ru/cost-savings":         {"webdemo/ru/cost-savings.html", "text/html; charset=utf-8"},
	"/ru/contact":              {"webdemo/ru/contact.html", "text/html; charset=utf-8"},
	"/assets/styles.css":       {"webdemo/assets/styles.css", "text/css; charset=utf-8"},
	"/assets/main.js":          {"webdemo/assets/main.js", "application/javascript; charset=utf-8"},
	"/assets/logo.svg":         {"webdemo/assets/logo.svg", "image/svg+xml"},
	"/assets/hero-bg.svg":      {"webdemo/assets/hero-bg.svg", "image/svg+xml"},
	"/logo-wordmark-light.svg": {"webdemo/logo-wordmark-light.svg", "image/svg+xml"},
	"/logo-wordmark-dark.svg":  {"webdemo/logo-wordmark-dark.svg", "image/svg+xml"},
	"/logo-shield.svg":         {"webdemo/logo-shield.svg", "image/svg+xml"},
	"/logo-shield-dark.svg":    {"webdemo/logo-shield-dark.svg", "image/svg+xml"},
}

func (s *demoServer) handleMarketing(w http.ResponseWriter, r *http.Request) {
	route, ok := marketingRoutes[r.URL.Path]
	if !ok {
		http.NotFound(w, r)
		return
	}
	data, err := marketingFS.ReadFile(route.file)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", route.ctype)
	if strings.HasPrefix(r.URL.Path, "/assets/") {
		w.Header().Set("Cache-Control", "public, max-age=86400")
	} else {
		w.Header().Set("Cache-Control", "no-store")
	}
	_, _ = w.Write(data)
}

func (s *demoServer) handleFavicon(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "image/x-icon")
	w.Header().Set("Cache-Control", "public, max-age=86400")
	_, _ = w.Write(faviconICO)
}

func (s *demoServer) handleAppleTouchIcon(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("Cache-Control", "public, max-age=86400")
	_, _ = w.Write(appleTouchIconPNG)
}

func (s *demoServer) handleLogoSVG(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "image/svg+xml")
	w.Header().Set("Cache-Control", "public, max-age=86400")
	_, _ = w.Write(logoSVG)
}

func (s *demoServer) handleWorkspaceBootstrap(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
	s.writeWebDemoCapabilities(w)
	_, _ = w.Write(workspaceBootstrapJS)
}

// writeWebDemoCapabilities gives the browser its boot-time optional feature
// state without making a probe request. Both the standalone workspace and the
// dashboard API module receive it before they can issue dashboard requests.
func (s *demoServer) writeWebDemoCapabilities(w io.Writer) {
	dashboard := s != nil && s.rt.dashboardAvailable()
	_, _ = fmt.Fprintf(w, "globalThis.__AIFW_DEMO_CAPABILITIES__=Object.freeze({dashboard:%t});\n", dashboard)
}

func (s *demoServer) handleSceneScript(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(sceneScriptJSON)
}

func (s *demoServer) handleWorkspaceModule(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimPrefix(r.URL.Path, "/static/")
	data, err := workspaceModulesFS.ReadFile("webdemo/" + name)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	if name == "api.js" {
		s.writeWebDemoCapabilities(w)
	}
	_, _ = w.Write(data)
}

func (s *demoServer) handleHealthz(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	writeJSON(w, 200, map[string]string{"status": "ok"})
}

func (s *demoServer) handleReadyz(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	status := map[string]string{"ui": "ready"}
	if s == nil || s.rt == nil || s.rt.proxySrv == nil {
		status["firewall"] = "unavailable"
		writeJSON(w, http.StatusServiceUnavailable, status)
		return
	}

	proxyAddr := s.rt.proxySrv.Addr()
	if proxyAddr == "" {
		status["firewall"] = "starting"
		writeJSON(w, http.StatusServiceUnavailable, status)
		return
	}
	if err := validateDemoListenAddress(proxyAddr); err != nil {
		status["firewall"] = "unsafe"
		writeJSON(w, http.StatusServiceUnavailable, status)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 1500*time.Millisecond)
	defer cancel()
	if err := probeDemoDependency(ctx, "http://"+proxyAddr+"/readyz"); err != nil {
		status["firewall"] = "degraded"
		writeJSON(w, http.StatusServiceUnavailable, status)
		return
	}
	status["firewall"] = "ready"
	if strings.TrimSpace(s.rt.fakeAddr) == "" {
		status["model"] = "unavailable"
		writeJSON(w, http.StatusServiceUnavailable, status)
		return
	}
	if err := validateDemoListenAddress(s.rt.fakeAddr); err != nil {
		status["model"] = "unsafe"
		writeJSON(w, http.StatusServiceUnavailable, status)
		return
	}
	if err := probeDemoDependency(ctx, "http://"+s.rt.fakeAddr+"/healthz"); err != nil {
		status["model"] = "degraded"
		writeJSON(w, http.StatusServiceUnavailable, status)
		return
	}
	status["model"] = "ready"

	if s.rt.demoDB == nil {
		status["database"] = "disabled"
		status["compliance"] = "disabled"
		writeJSON(w, http.StatusOK, status)
		return
	}
	if s.rt.demoDB.db == nil || s.rt.auditPool == nil || s.rt.auditStore == nil ||
		s.rt.auditWriter == nil || s.rt.dashHandler == nil || s.rt.gdprHandler == nil {
		status["database"] = "degraded"
		status["compliance"] = "unavailable"
		writeJSON(w, http.StatusServiceUnavailable, status)
		return
	}
	if err := s.rt.demoDB.db.PingContext(ctx); err != nil {
		status["database"] = "degraded"
		status["compliance"] = "unknown"
		writeJSON(w, http.StatusServiceUnavailable, status)
		return
	}
	if err := s.rt.auditPool.Ping(ctx); err != nil {
		status["database"] = "degraded"
		status["compliance"] = "degraded"
		writeJSON(w, http.StatusServiceUnavailable, status)
		return
	}
	status["database"] = "ready"
	status["compliance"] = "ready"
	writeJSON(w, http.StatusOK, status)
}

var demoDependencyClient = func() *http.Client {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	return &http.Client{
		Transport: transport,
		Timeout:   1500 * time.Millisecond,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}()

func probeDemoDependency(ctx context.Context, target string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return err
	}
	resp, err := demoDependencyClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("dependency returned %s", resp.Status)
	}
	return nil
}

func (s *demoServer) handleEmployees(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	writeJSON(w, 200, s.rt.employees)
}

func (s *demoServer) handleScenarios(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	writeJSON(w, 200, demoScenariosLocalized(r.URL.Query().Get("lang")))
}

// handleRole returns the effective permissions for a role so the UI can
// render the right-hand "Active role" panel.
func (s *demoServer) handleRole(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	name := strings.TrimPrefix(r.URL.Path, "/api/role/")
	if name == "" {
		http.Error(w, "missing role", 400)
		return
	}
	pe, _ := s.policyCatalogSnapshot()
	if pe == nil {
		http.Error(w, "policy engine unavailable", http.StatusServiceUnavailable)
		return
	}
	role, ok := pe.ResolveRole(name)
	if !ok {
		http.Error(w, "unknown role", 404)
		return
	}
	// Walk the raw Role (not compiled) to emit exactly what the YAML said.
	type roleDTO struct {
		Name        string   `json:"name"`
		Sensitive   bool     `json:"sensitive"`
		ToolAllow   []string `json:"tool_allow"`
		ToolDeny    []string `json:"tool_deny"`
		ScopeAllow  []string `json:"scope_allow"`
		ScopeDeny   []string `json:"scope_deny"`
		TopicDeny   []string `json:"topic_deny"`
		ModelAllow  []string `json:"model_allow"`
		TokensDaily int      `json:"tokens_per_day"`
		RPM         int      `json:"requests_per_minute"`
		PIIPolicy   string   `json:"pii_policy"`
		Mode        string   `json:"mode"`
	}
	dto := roleDTO{
		Name:        role.Name,
		Sensitive:   role.Sensitive,
		ToolAllow:   role.Perms.Tools.Allow,
		ToolDeny:    role.Perms.Tools.Deny,
		ScopeAllow:  role.Perms.DataScopes.Allow,
		ScopeDeny:   role.Perms.DataScopes.Deny,
		TopicDeny:   role.Perms.Topics.Deny,
		ModelAllow:  role.Perms.Models.Allow,
		TokensDaily: role.Perms.Budgets.TokensPerDay,
		RPM:         role.Perms.Budgets.RequestsPerMinute,
		PIIPolicy:   string(role.Perms.PIIPolicy),
		Mode:        string(role.Perms.Mode),
	}
	writeJSON(w, 200, dto)
}

// upstreamModeDTO is the JSON shape for GET /api/upstream-mode. The UI
// uses it to render the live/scripted toggle and the budget indicator.
type upstreamModeDTO struct {
	Mode          string         `json:"mode"` // scripted | live | openai | custom
	LiveAvailable bool           `json:"live_available"`
	Status        upstreamStatus `json:"status,omitempty"`
}

type upstreamModePost struct {
	Mode    string `json:"mode"`
	APIKey  string `json:"api_key,omitempty"`
	BaseURL string `json:"base_url,omitempty"`
	Model   string `json:"model,omitempty"`
}

// handleUpstreamMode GET returns the current runtime mode + budget
// snapshot. POST switches the mode globally for the demo process.
func (s *demoServer) handleUpstreamMode(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		dto := upstreamModeDTO{
			Mode:          string(s.rt.Mode()),
			LiveAvailable: s.rt.realUp != nil,
		}
		if s.rt.realUp != nil {
			dto.Status = s.rt.realUp.snapshot(remoteIPOf(r))
		}
		writeJSON(w, 200, dto)
	case http.MethodPost:
		var in upstreamModePost
		if err := decodeRequestJSON(r, &in); err != nil {
			http.Error(w, "bad json", 400)
			return
		}
		in.Mode = strings.ToLower(strings.TrimSpace(in.Mode))
		in.BaseURL = strings.TrimSpace(in.BaseURL)
		in.Model = strings.TrimSpace(in.Model)
		if len(in.APIKey) > 16<<10 || strings.ContainsAny(in.APIKey, "\r\n") {
			http.Error(w, "invalid API key", http.StatusBadRequest)
			return
		}
		m := upstreamMode(in.Mode)
		if s.rt.scriptedOnly && m != modeScripted {
			http.Error(w, "remote upstreams are disabled in scripted-only mode", http.StatusConflict)
			return
		}
		switch m {
		case modeScripted:
			s.rt.SetMode(modeScripted)
		case modeLive:
			if !s.rt.SetMode(modeLive) {
				http.Error(w, "live mode unavailable (AIFW_DEMO_ANTHROPIC_KEY not configured)", http.StatusConflict)
				return
			}
		case modeOpenAI, modeCustom:
			apiKey := in.APIKey
			baseURL := in.BaseURL
			if m == modeOpenAI {
				baseURL = "https://api.openai.com/v1"
				if apiKey == "" {
					apiKey = os.Getenv("AIFW_DEMO_OPENAI_KEY")
				}
				if apiKey == "" {
					http.Error(w, "OpenAI API key is required", http.StatusBadRequest)
					return
				}
			} else if strings.TrimSpace(baseURL) == "" {
				http.Error(w, "base_url is required for custom mode", http.StatusBadRequest)
				return
			}
			model := in.Model
			if model == "" {
				model = "gpt-4o-mini"
			}
			if len(model) > 128 {
				http.Error(w, "model is too long", http.StatusBadRequest)
				return
			}
			up := newOpenAIUpstream(apiKey, baseURL, model)
			if up.initErr != nil {
				http.Error(w, "invalid upstream configuration", http.StatusBadRequest)
				return
			}
			if !s.rt.SetOpenAIUpstream(up, m) {
				if up.client != nil {
					_ = up.client.Close()
				}
				http.Error(w, "remote upstreams are unavailable", http.StatusConflict)
				return
			}
		default:
			http.Error(w, "mode must be scripted, live, openai, or custom", 400)
			return
		}
		dto := upstreamModeDTO{
			Mode:          string(s.rt.Mode()),
			LiveAvailable: s.rt.realUp != nil,
		}
		if s.rt.realUp != nil {
			dto.Status = s.rt.realUp.snapshot(remoteIPOf(r))
		}
		writeJSON(w, 200, dto)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// handleValidateToken validates an API key against its provider by
// calling GET /v1/models (Anthropic) or GET /v1/models (OpenAI).
// Accepts POST with JSON body to avoid leaking keys in query strings.
// Returns 200 {"valid":true} or 200 {"valid":false,"error":"..."}.
func (s *demoServer) handleValidateToken(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.rt != nil && s.rt.scriptedOnly {
		writeJSON(w, http.StatusConflict, map[string]any{
			"valid": false,
			"error": "provider validation is disabled in scripted-only mode",
		})
		return
	}
	var body struct {
		Provider string `json:"provider"`
		Key      string `json:"key"`
		BaseURL  string `json:"base_url"`
	}
	if err := decodeRequestJSON(r, &body); err != nil {
		writeJSON(w, 200, map[string]any{"valid": false, "error": "invalid JSON body"})
		return
	}
	provider := strings.ToLower(strings.TrimSpace(body.Provider))
	key := strings.TrimSpace(body.Key)
	baseURL := strings.TrimSpace(body.BaseURL)
	if key == "" || len(key) > 16<<10 || strings.ContainsAny(key, "\r\n") {
		writeJSON(w, 200, map[string]any{"valid": false, "error": "key is missing or invalid"})
		return
	}

	var (
		client *llmclient.Client
		err    error
	)
	switch provider {
	case "anthropic":
		client, err = llmclient.New(llmclient.Options{
			BaseURL:      "https://api.anthropic.com",
			AllowedHosts: []string{"api.anthropic.com"},
			ExtraHeaders: map[string]string{
				"x-api-key":         key,
				"anthropic-version": "2023-06-01",
			},
		})
	case "openai":
		client, err = llmclient.New(llmclient.Options{
			BaseURL: "https://api.openai.com/v1", APIKey: key,
			AllowedHosts: []string{"api.openai.com"},
		})
	case "custom":
		if baseURL == "" {
			writeJSON(w, 200, map[string]any{"valid": false, "error": "base_url required for custom provider"})
			return
		}
		parsed, parseErr := validateOpenAIBaseURL(baseURL)
		if parseErr != nil {
			writeJSON(w, 200, map[string]any{"valid": false, "error": "invalid base_url"})
			return
		}
		client, err = llmclient.New(llmclient.Options{
			BaseURL: parsed.String(), APIKey: key,
			AllowedHosts:      []string{parsed.Hostname()},
			AllowPrivateIPs:   os.Getenv("AIFW_DEMO_ALLOW_PRIVATE_UPSTREAMS") == "1",
			AllowInsecureHTTP: os.Getenv("AIFW_DEMO_ALLOW_PRIVATE_UPSTREAMS") == "1",
		})
	default:
		writeJSON(w, 200, map[string]any{"valid": false, "error": "unknown provider"})
		return
	}
	if err != nil {
		if errors.Is(err, llmclient.ErrConfig) {
			writeJSON(w, 200, map[string]any{"valid": false, "error": "base_url is not allowed"})
			return
		}
		writeJSON(w, 200, map[string]any{"valid": false, "error": "invalid provider configuration"})
		return
	}
	defer client.Close()
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	if err := client.ValidateModelsAccess(ctx); err != nil {
		if errors.Is(err, llmclient.ErrSSRFBlocked) || errors.Is(err, llmclient.ErrConfig) {
			writeJSON(w, 200, map[string]any{"valid": false, "error": "base_url is not allowed"})
			return
		}
		var apiErr *llmclient.APIError
		if errors.As(err, &apiErr) {
			writeJSON(w, 200, map[string]any{"valid": false, "error": fmt.Sprintf("status %d", apiErr.Status)})
			return
		}
		writeJSON(w, 200, map[string]any{"valid": false, "error": "provider unavailable"})
		return
	}
	writeJSON(w, 200, map[string]any{"valid": true})
}

func (s *demoServer) handleReset(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	var req resetRequest
	if err := decodeRequestJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid reset request"})
		return
	}
	sessionID := strings.TrimSpace(req.SessionID)
	if len(sessionID) > 64 || !isSafeDemoSessionID(sessionID) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid session_id"})
		return
	}
	if s.rt == nil || s.rt.det == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "demo reset unavailable"})
		return
	}

	// /api/run always evaluates fixture employees in the Meridian demo tenant.
	// The browser session is folded into the detector subject, so this loop
	// cannot clear another browser session or a provisioned tenant's history.
	for i := range s.rt.employees {
		sub := s.rt.employees[i].Email + "\x00" + sessionID
		if err := s.rt.det.ResetEscalation(r.Context(), demoTenant, sub); err != nil {
			s.rt.logger.Error("demo session reset failed", "err", err)
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "demo reset failed"})
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":            "reset",
		"scope":             "demo_session",
		"identities_scoped": len(s.rt.employees),
	})
}

// handleRun is the pedagogical heart of the demo: it walks the RBAC pipeline
// stage-by-stage against the caller's employee identity and returns a
// StageResult[] for the UI to visualize.
func (s *demoServer) handleRun(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req runRequest
	if err := decodeRequestJSON(r, &req); err != nil {
		http.Error(w, "bad json", 400)
		return
	}
	req.EmployeeSlug = strings.TrimSpace(req.EmployeeSlug)
	req.Prompt = strings.TrimSpace(req.Prompt)
	req.Lang = strings.ToLower(strings.TrimSpace(req.Lang))
	req.ApplicationID = strings.ToLower(strings.TrimSpace(req.ApplicationID))
	req.Model = strings.TrimSpace(req.Model)
	if req.ApplicationID == "" {
		req.ApplicationID = defaultRunApplicationID
	}
	if req.Model == "" {
		req.Model = defaultDemoRunModel
	}
	if req.Prompt == "" {
		http.Error(w, "prompt is required", http.StatusBadRequest)
		return
	}
	if len(req.Prompt) > 64<<10 {
		http.Error(w, "prompt is too long", http.StatusBadRequest)
		return
	}
	if req.Lang != "" && req.Lang != "en" && req.Lang != "ru" {
		http.Error(w, "lang must be en or ru", http.StatusBadRequest)
		return
	}
	if !validPolicyIdentifier(req.ApplicationID, 128) {
		http.Error(w, "invalid application_id", http.StatusBadRequest)
		return
	}
	emp := s.findEmployee(req.EmployeeSlug)
	if emp == nil {
		http.Error(w, "unknown employee", 404)
		return
	}
	if _, cat := s.policyCatalogSnapshot(); cat == nil {
		http.Error(w, "policy catalog unavailable", http.StatusServiceUnavailable)
		return
	} else if s.rt.Mode() == modeScripted {
		// A named model is a scripted-scenario contract. Validate it only on
		// that path; live upstream requests deliberately remain pinned to their
		// configured default and retain their pre-existing request behavior.
		if _, ok := cat.ModelByID(req.Model); !ok {
			http.Error(w, "model is not in the policy catalog", http.StatusBadRequest)
			return
		}
	}
	sessionID := strings.TrimSpace(req.SessionID)
	if sessionID == "" {
		sessionID = uuid.NewString()
	} else if len(sessionID) > 64 || !isSafeDemoSessionID(sessionID) {
		http.Error(w, "invalid session_id", http.StatusBadRequest)
		return
	}
	// The interactive live upstream remains pinned to its configured model.
	// Per-scenario model selection is a deterministic scripted-demo feature.
	model := req.Model
	if s.rt.Mode() != modeScripted {
		model = defaultDemoRunModel
	}
	// The scripted catalog has exact Russian prompt translations. Evaluate an
	// exact translation through its English contract so localized one-click
	// scenarios exercise the same detector and policy path as English. This is
	// intentionally limited to scripted mode and exact catalog text; live user
	// input remains untouched.
	pipelinePrompt := req.Prompt
	if s.rt.Mode() == modeScripted {
		pipelinePrompt = canonicalScriptedPrompt(pipelinePrompt)
	}
	resp := s.runPipeline(r.Context(), emp, pipelinePrompt, remoteIPOf(r), req.Lang, sessionID, req.ApplicationID, model)
	writeJSON(w, 200, resp)
}

func isSafeDemoSessionID(value string) bool {
	for _, c := range value {
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') || c == '-' || c == '_' {
			continue
		}
		return false
	}
	return value != ""
}

// trustedProxyPrefixes lists peer addresses that are allowed to set
// X-Forwarded-For. Defaults to loopback only; override with
// AIFW_TRUSTED_PROXIES (comma-separated CIDR prefixes or IPs).
var trustedProxyPrefixes = func() []string {
	if v := os.Getenv("AIFW_TRUSTED_PROXIES"); v != "" {
		var out []string
		for _, s := range strings.Split(v, ",") {
			if t := strings.TrimSpace(s); t != "" {
				out = append(out, t)
			}
		}
		return out
	}
	return []string{"127.0.0.1", "::1"}
}()

// isTrustedProxy returns true when peer is a known trusted reverse proxy.
func isTrustedProxy(peer string) bool {
	peerIP := net.ParseIP(strings.Trim(peer, "[]"))
	if peerIP == nil {
		return false
	}
	for _, raw := range trustedProxyPrefixes {
		raw = strings.TrimSpace(raw)
		if _, network, err := net.ParseCIDR(raw); err == nil {
			if network.Contains(peerIP) {
				return true
			}
			continue
		}
		if trustedIP := net.ParseIP(strings.Trim(raw, "[]")); trustedIP != nil && trustedIP.Equal(peerIP) {
			return true
		}
	}
	return false
}

// requestUsesHTTPS accepts proxy scheme metadata only from the configured
// trusted-proxy boundary. Public clients cannot force Secure-cookie behavior
// or same-origin decisions by spoofing X-Forwarded-Proto.
func requestUsesHTTPS(r *http.Request) bool {
	if r == nil {
		return false
	}
	if r.TLS != nil {
		return true
	}
	peer := r.RemoteAddr
	if host, _, err := net.SplitHostPort(peer); err == nil {
		peer = host
	}
	peer = strings.Trim(peer, "[]")
	return isTrustedProxy(peer) && strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")), "https")
}

// remoteIPOf extracts the caller's source IP for the per-IP rate
// limiter. It strips any ":port" suffix. X-Forwarded-For is only
// honoured when the immediate peer (r.RemoteAddr) is a trusted proxy,
// preventing clients from spoofing their IP to bypass rate limiting.
func remoteIPOf(r *http.Request) string {
	addr := r.RemoteAddr
	peer := addr
	if host, _, err := net.SplitHostPort(addr); err == nil {
		peer = host
	}
	peer = strings.Trim(peer, "[]")
	if isTrustedProxy(peer) {
		if xf := r.Header.Get("X-Forwarded-For"); xf != "" {
			chain := strings.Split(xf, ",")
			for i := len(chain) - 1; i >= 0; i-- {
				candidate := strings.Trim(strings.TrimSpace(chain[i]), "[]")
				ip := net.ParseIP(candidate)
				if ip == nil {
					break
				}
				canonical := ip.String()
				if !isTrustedProxy(canonical) {
					return canonical
				}
			}
		}
	}
	if ip := net.ParseIP(peer); ip != nil {
		return ip.String()
	}
	return peer
}

func (s *demoServer) findEmployee(slug string) *demoEmployee {
	for i := range s.rt.employees {
		if s.rt.employees[i].Slug == slug {
			return &s.rt.employees[i]
		}
	}
	return nil
}

// runPipeline executes each RBAC stage for the given employee + prompt and
// builds a StageResult list as it goes. It returns early on the first block.
// The remoteIP is used for the per-IP rate limiter in live mode; scripted
// mode ignores it.
func (s *demoServer) runPipeline(ctx context.Context, emp *demoEmployee, prompt, remoteIP, lang, sessionID, applicationID, model string) *runResponse {
	start := time.Now()
	out := &runResponse{
		Verdict:       "allow",
		ApplicationID: applicationID,
		EmployeeSlug:  emp.Slug,
		Role:          emp.Role,
		Model:         model,
		StageResults:  []StageResult{},
	}
	pe, cat := s.policyCatalogSnapshot()
	if pe == nil {
		out.Verdict = "block"
		out.ReasonCode = "policy_internal_error"
		out.ReasonMessage = "Policy engine unavailable."
		out.StageResults = append(out.StageResults, StageResult{
			Stage: "policy_model", Status: "block", Code: "policy_internal_error", Detail: "policy engine unavailable",
		})
		out.DurationMs = time.Since(start).Milliseconds()
		return out
	}
	if cat == nil {
		out.Verdict = "block"
		out.ReasonCode = "policy_internal_error"
		out.ReasonMessage = "Policy catalog unavailable."
		out.StageResults = append(out.StageResults, StageResult{
			Stage: "policy_model", Status: "block", Code: "policy_internal_error", Detail: "policy catalog unavailable",
		})
		out.DurationMs = time.Since(start).Milliseconds()
		return out
	}
	versions := pe.Versions()
	out.PolicyVersion = versions.PolicyVersion
	out.CatalogVersion = versions.CatalogVersion

	// modelUsed tracks the upstream model for the audit record. It is set
	// by the upstream branch that actually handles the request.
	modelUsed := model

	// Write an audit record when the pipeline completes, if audit is wired.
	defer func() {
		s.rt.operationalMetrics().recordRuleOutcomes(demoTenant, out.RuleOutcomes)
		if s.rt.auditWriter == nil {
			return
		}
		ipHMAC := demoAuditPseudonym(s.rt.auditHMACKey, demoTenant, "source_ip", remoteIP)
		idHMAC := demoAuditPseudonym(s.rt.auditHMACKey, demoTenant, "identity", emp.Slug)
		if len(ipHMAC) == 0 || len(idHMAC) == 0 {
			s.rt.logger.Error("audit pseudonym key unavailable")
			return
		}
		verdict := out.Verdict
		verdictSource := verdictSourceFromCode(out.ReasonCode)
		verdictReason := out.ReasonCode
		if out.Verdict == "allow" {
			switch {
			case out.Observed && out.auditVerdict == "monitor" &&
				out.auditSource == out.ObservedSource && out.auditReason == out.ObservedReason:
				verdict = out.auditVerdict
				verdictSource = out.auditSource
				verdictReason = out.auditReason
			case out.Observed:
				verdict = "would_block"
				verdictSource = out.ObservedSource
				verdictReason = out.ObservedReason
			case out.auditVerdict != "":
				verdict = out.auditVerdict
				verdictSource = out.auditSource
				verdictReason = out.auditReason
			}
		}
		auditPolicyVersion := out.PolicyVersion
		if out.TenantPolicyVersion != "" {
			auditPolicyVersion = out.TenantPolicyVersion
		}
		rec := &audit.Record{
			ID:                uuid.New().String(),
			Ts:                start,
			Tenant:            demoTenant,
			IdentityHMAC:      idHMAC,
			AuthMethod:        "api_key",
			SourceIPHMAC:      ipHMAC,
			SessionID:         sessionID,
			Role:              emp.Role,
			PolicyVersion:     auditPolicyVersion,
			CatalogVersion:    out.CatalogVersion,
			Model:             modelUsed,
			ToolsStripped:     out.ToolsStripped,
			DetectionVerdict:  detectionVerdictFromFlags(out.DetectionFlags),
			RuleOutcomes:      auditRuleOutcomes(out.RuleOutcomes),
			Verdict:           verdict,
			VerdictSource:     verdictSource,
			VerdictReasonCode: verdictReason,
			LatencyMs:         int(out.DurationMs),
		}
		if len(out.MatchedRules) > 0 {
			rec.DetectionRulesMatched = out.MatchedRules
		}
		s.rt.auditWriter.Write(rec)
	}()

	add := func(stage, status, code, detail string) {
		out.StageResults = append(out.StageResults, StageResult{
			Stage: stage, Status: status, Code: code, Detail: detail,
		})
	}

	// 1. Request guard — trivial size check.
	if len(prompt) == 0 {
		add("request_guard", "block", "invalid_request", "empty prompt")
		out.Verdict = "block"
		out.ReasonCode = "invalid_request"
		out.ReasonMessage = "Prompt cannot be empty."
		out.DurationMs = time.Since(start).Milliseconds()
		return out
	}
	add("request_guard", "pass", "", fmt.Sprintf("%d bytes", len(prompt)))

	// 2. Identity. Built from the in-memory tenant store. In a real request
	//    the proxy's APIKeyResolver does this against the X-API-Key header;
	//    the demo elevates the identity directly so the UI always gets a
	//    deterministic trace row.
	t, err := s.rt.tStore.Get(ctx, "meridian")
	if err != nil {
		add("identity", "block", "identity_invalid", err.Error())
		out.Verdict = "block"
		out.ReasonCode = "identity_invalid"
		out.ReasonMessage = "Identity resolution failed."
		out.DurationMs = time.Since(start).Milliseconds()
		return out
	}
	filteredRoles, _ := identity.FilterRoles([]string{emp.Role}, t.RoleAllowlist)
	attrs := map[string]string{"department": emp.Department}
	// The firewall policies are scoped to AD groups via `when` (identity.
	// attributes.group == "SG-..."). Carry the directory group for the employee's
	// assigned policy so those scopes actually match at evaluation time.
	if g := demoRoleGroup[emp.Role]; g != "" {
		attrs["group"] = g
	}
	id := &identity.Identity{
		Sub:        emp.Email,
		Tenant:     "meridian",
		Roles:      filteredRoles,
		Attributes: attrs,
		AuthMethod: identity.AuthAPIKey,
		SessionID:  sessionID,
	}
	if err := id.Validate(); err != nil {
		add("identity", "block", "identity_invalid", err.Error())
		out.Verdict = "block"
		out.ReasonCode = "identity_invalid"
		out.ReasonMessage = "Identity resolution failed."
		out.DurationMs = time.Since(start).Milliseconds()
		return out
	}
	// Demo employee identities are shared fixtures. Bind detector escalation to
	// the browser session so one presenter cannot poison another presenter's
	// later scenario while preserving cross-prompt escalation within a session.
	detectionID := *id
	detectionID.Sub = id.Sub + "\x00" + sessionID
	add("identity", "pass", "", fmt.Sprintf("%s / role=%s", emp.Email, emp.Role))
	modeDecision, err := pe.Evaluate(ctx, id, &policy.Request{Identity: id, RoleNames: filteredRoles})
	if err != nil {
		add("policy_mode", "block", "policy_internal_error", err.Error())
		out.Verdict = "block"
		out.ReasonCode = "policy_internal_error"
		out.ReasonMessage = "Policy evaluation failed."
		out.DurationMs = time.Since(start).Milliseconds()
		return out
	}
	if modeDecision.Verdict == policy.VerdictBlock {
		add("policy_mode", "block", firstReason(modeDecision.ReasonCodes), "no active role")
		out.Verdict = "block"
		out.ReasonCode = firstReason(modeDecision.ReasonCodes)
		out.ReasonMessage = "Request denied by policy."
		out.DurationMs = time.Since(start).Milliseconds()
		return out
	}
	policyMode := modeDecision.Mode
	out.EnforcementMode = string(policyMode)

	// 3. The pedagogical endpoint does not enforce the gateway's identity rate
	// limit. Live upstream calls have their own per-IP quota at forwarding time.
	add("rate_limit", "skipped", "", "not enforced on the scripted demo endpoint")

	// 4. Input detection.
	det, err := s.rt.det.Detect(ctx, detection.DetectInput{
		Tenant:         "meridian",
		PolicyVersion:  versions.PolicyVersion,
		CatalogVersion: versions.CatalogVersion,
		Text:           prompt,
		Sub:            detectionID.Sub,
		SessionID:      sessionID,
	})
	if err != nil {
		add("detection_rules", "block", "detection_internal_error", err.Error())
		out.Verdict = "block"
		out.ReasonCode = "content_blocked"
		out.ReasonMessage = "Detection failed internally."
		out.DurationMs = time.Since(start).Milliseconds()
		return out
	}
	out.DetectionFlags = det.Flags
	lifecyclePolicy, lifecyclePolicyErr := s.evaluateRunLifecyclePolicy(
		ctx, applicationID, filteredRoles, prompt, det.MatchedRules,
	)
	if lifecyclePolicyErr == nil {
		out.ApplicationID = lifecyclePolicy.Application.ApplicationID
		out.TenantPolicyVersion = lifecyclePolicy.PolicyVersion
		out.ApplicationDecision = &lifecyclePolicy.Application
		out.RuleOutcomes = append([]runtimeRuleOutcome(nil), lifecyclePolicy.RuleOutcomes...)
		out.EffectiveRuleAction = lifecyclePolicy.EffectiveRuleAction
		out.MatchedRules = mergeRunMatchedRules(lockedRunDetectedRules(det.MatchedRules), lifecyclePolicy.RuleOutcomes)
	} else {
		out.MatchedRules = append([]string(nil), det.MatchedRules...)
	}
	if det.Verdict == "block" && runDetectorBlockLocked(det.MatchedRules, det.SessionEscalated) {
		detail := "rules: " + strings.Join(det.MatchedRules, ",")
		add("detection_normalize", "pass", "", "normalized, "+itoa(len(prompt))+" bytes")
		if enforcement.Adapt(policyMode, true) == enforcement.Deny {
			add("detection_rules", "block", det.ReasonCode, detail)
			out.Verdict = "block"
			out.ReasonCode = "content_blocked"
			out.ReasonMessage = "The firewall detected a prompt injection attempt."
			out.DurationMs = time.Since(start).Milliseconds()
			return out
		}
		add("detection_rules", "observe", det.ReasonCode, detail)
		out.observe("detection", "content_blocked", "Observed only: prompt injection would be blocked in block mode.")
	} else if len(det.MatchedRules) > 0 {
		add("detection_normalize", "pass", "", "normalized, "+itoa(len(prompt))+" bytes")
		status, code := "pass", ""
		detail := "managed signatures matched; inactive under the published tenant policy"
		if lifecyclePolicyErr != nil {
			status = "skipped"
			detail = "managed signatures matched; tenant policy evaluation unavailable"
		} else {
			switch lifecyclePolicy.EffectiveRuleAction {
			case ruleActionMonitor:
				status, code = "observe", "policy_rule_monitored"
				detail = "managed signatures monitored by the published tenant policy"
			case ruleActionBlock:
				code = "policy_rule_blocked"
				detail = "managed signature enforcement delegated to the published tenant policy"
			}
		}
		add("detection_rules", status, code, detail)
	} else {
		add("detection_normalize", "pass", "", "no suspicious flags")
		add("detection_rules", "pass", "", "0 rules matched")
	}

	// 5. Topic detection. The Slice-3 detector does not tag topics; we do a
	//    simple keyword-based tag for the demo so we can visualize the
	//    topic-denylist stage. Topic labels are then fed into
	//    policy.Evaluate.
	topicLabels := inferTopicLabels(prompt)

	// 6. Policy evaluate — model + tool filter + topic + scope.
	decision, err := pe.Evaluate(ctx, id, &policy.Request{
		Identity:  id,
		RoleNames: filteredRoles,
		Model:     model,
		Topics:    topicLabels,
	})
	if err != nil {
		add("policy_model", "block", "policy_internal_error", err.Error())
		out.Verdict = "block"
		out.ReasonCode = "policy_denied"
		out.ReasonMessage = "Policy evaluation failed."
		out.DurationMs = time.Since(start).Milliseconds()
		return out
	}
	if decision.Verdict == policy.VerdictBlock {
		reason := firstReason(decision.ReasonCodes)
		add("policy_tool_filter", "pass", "", "no tools declared")
		if enforcement.Adapt(decision.Mode, true) == enforcement.Deny {
			add("policy_model", "pass", "", model+" (policy evaluated)")
			if reason == string(policy.ReasonTopicDenied) {
				add("policy_topic", "block", reason, "topics: "+strings.Join(topicLabels, ","))
				out.ReasonMessage = "Your role can't discuss this topic."
			} else {
				add("policy_model", "block", reason, "model denied")
				out.ReasonMessage = "Request denied by policy."
			}
			out.Verdict = "block"
			out.ReasonCode = reason
			out.DurationMs = time.Since(start).Milliseconds()
			return out
		}
		if reason == string(policy.ReasonTopicDenied) {
			add("policy_topic", "observe", reason, "topics: "+strings.Join(topicLabels, ","))
		} else {
			add("policy_model", "observe", reason, "model denied")
		}
		out.observe(decision.VerdictSource, reason, "Observed only: policy would deny this request in block mode.")
	} else {
		add("policy_model", "pass", "", model+" (policy evaluated)")
		add("policy_tool_filter", "pass", "", "request has no tools")
		if len(topicLabels) > 0 {
			add("policy_topic", "pass", "", "topics: "+strings.Join(topicLabels, ","))
		} else {
			add("policy_topic", "pass", "", "no topics tagged")
		}
	}

	// 7. Tenant lifecycle policy. This gate deliberately runs after the
	// existing DLP and role checks so their established denial reasons retain
	// precedence, but before every upstream branch.
	if lifecyclePolicyErr != nil {
		add("tenant_policy", "block", "policy_internal_error", lifecyclePolicyErr.Error())
		out.Verdict = "block"
		out.ReasonCode = "policy_internal_error"
		out.ReasonMessage = "Tenant policy evaluation failed."
		out.DurationMs = time.Since(start).Milliseconds()
		return out
	}

	applicationStatus := "pass"
	switch string(lifecyclePolicy.Application.Disposition) {
	case "monitor":
		applicationStatus = "observe"
	case "block":
		applicationStatus = "block"
	}
	add("application_policy", applicationStatus, lifecyclePolicy.Application.ReasonCode,
		fmt.Sprintf("application=%s, mode=%s, policy=%s",
			lifecyclePolicy.Application.ApplicationID,
			lifecyclePolicy.Application.Mode,
			lifecyclePolicy.PolicyVersion))
	if applicationStatus == "observe" {
		out.recordApplicationMonitor("application_policy", lifecyclePolicy.Application.ReasonCode)
	}

	ruleStageStatus := "pass"
	ruleStageCode := ""
	ruleStageDetail := "no active rules matched"
	switch lifecyclePolicy.EffectiveRuleAction {
	case ruleActionMonitor:
		ruleStageStatus = "observe"
		ruleStageCode = "policy_rule_monitored"
		ruleStageDetail = "rules: " + strings.Join(runRuleOutcomeIDs(lifecyclePolicy.RuleOutcomes), ",")
	case ruleActionBlock:
		ruleStageStatus = "block"
		ruleStageCode = "policy_rule_blocked"
		ruleStageDetail = "rules: " + strings.Join(runRuleOutcomeIDs(lifecyclePolicy.RuleOutcomes), ",")
	}
	add("policy_rules", ruleStageStatus, ruleStageCode, ruleStageDetail)
	if lifecyclePolicy.EffectiveRuleAction == ruleActionMonitor {
		out.monitorRule("policy_rule", "policy_rule_monitored",
			"An active policy rule monitored this request and allowed it to continue.")
	}

	if applicationStatus == "block" {
		out.Verdict = "block"
		out.ReasonCode = lifecyclePolicy.Application.ReasonCode
		out.ReasonMessage = "Access to this AI application is blocked by your organization's application policy."
		out.DurationMs = time.Since(start).Milliseconds()
		return out
	}
	if lifecyclePolicy.EffectiveRuleAction == ruleActionBlock {
		out.Verdict = "block"
		if (out.ObservedSource == "detection" && out.ObservedReason == "content_blocked") ||
			(det.Verdict == "block" && blockingRunOutcomeMatchesDetected(lifecyclePolicy.RuleOutcomes, det.MatchedRules)) {
			out.ReasonCode = "content_blocked"
			out.ReasonMessage = "The firewall detected a prompt injection attempt."
		} else {
			out.ReasonCode = "policy_rule_blocked"
			out.ReasonMessage = "This request was blocked by an active security policy rule."
		}
		out.DurationMs = time.Since(start).Milliseconds()
		return out
	}

	// 8. Upstream forward — scripted mode calls the fake LLM via the
	// in-process llmclient; live mode (Phase 3) calls Anthropic Sonnet
	// directly when configured and within budget. Detection + policy
	// have already fired above, so both paths see the same gatekeeping.
	mode := s.rt.Mode()
	var llmText string
	var toolCalls []llmclient.ToolCall
	if mode == modeLive && s.rt.realUp != nil {
		// Build the authorization callback: for each tool_use from
		// Claude, check it against the firewall's policy engine.
		authzFn := func(toolName string, toolArgs map[string]any) toolAuthzResult {
			stringArgs := make(map[string]string, len(toolArgs))
			for k, v := range toolArgs {
				if s, ok := v.(string); ok {
					stringArgs[k] = s
				}
			}
			authDec, err := pe.AuthorizeToolCall(ctx, &policy.ToolCallRequest{
				Identity:  id,
				RoleNames: filteredRoles,
				Tool:      toolName,
				Args:      stringArgs,
			})
			if err != nil {
				return toolAuthzResult{
					ToolName: toolName,
					Err:      fmt.Errorf("%w: authorize %s: %v", errDemoPolicyInternal, toolName, err),
				}
			}
			if authDec.Verdict == policy.VerdictBlock {
				rc := firstReason(authDec.ReasonCodes)
				if why := whyToolBlocked(pe, cat, emp.Role, toolName); why != "" {
					rc = why
				}
				if enforcement.Adapt(policyMode, true) == enforcement.Observe {
					out.ToolsWouldStrip = append(out.ToolsWouldStrip, toolName)
					out.observe(authDec.VerdictSource, rc,
						"Observed only: policy would deny this tool call in block mode.")
					return toolAuthzResult{Allowed: true, ReasonCode: rc, ToolName: toolName}
				}
				return toolAuthzResult{Allowed: false, ReasonCode: rc, ToolName: toolName}
			}
			return toolAuthzResult{Allowed: true, ToolName: toolName}
		}

		// Build the tool executor callback — reuses the same SQL-backed
		// executor scripted mode uses.
		te := &toolExecutor{db: s.rt.demoDB}
		var securityPipelineErr error
		execFn := func(ctx2 context.Context, name, argsJSON string) (string, error) {
			result, err := te.execute(ctx2, name, argsJSON)
			if err != nil {
				return "", err
			}
			if isScriptedToolPlaceholder(result) {
				return "", fmt.Errorf("%s: tool database unavailable", name)
			}
			safe, sanitizeErr := s.sanitizeToolResult(ctx2, &detectionID, emp.Role, name, result, versions)
			if sanitizeErr == nil {
				return safe, nil
			}
			if errors.Is(sanitizeErr, errDemoToolResultBlocked) && enforcement.IsObserveOnly(policyMode) {
				add("tool_result_"+name, "observe", "content_blocked",
					"tool result would be rejected by the injection sanitizer in block mode")
				out.observe("detection", "content_blocked",
					"Observed only: tool output injection would be blocked in block mode.")
				return result, nil
			}
			securityPipelineErr = sanitizeErr
			return "", sanitizeErr
		}

		// Build the Anthropic tools schema from the catalog.
		tools := buildAnthropicTools(cat)

		// Build employee context with actual role permissions so Claude
		// can accurately answer "Who am I?" and "What can I do?"
		empContext := fmt.Sprintf(
			"The employee you are assisting is %s (%s) in the %s department. "+
				"Their role is: %s. Address them by name when appropriate.",
			emp.FullName, emp.Title, emp.Department, emp.Role)
		if s.rt.roleMgr != nil {
			if role := s.rt.roleMgr.findRole(emp.Role); role != nil {
				empContext += fmt.Sprintf("\n\nRole permissions for %s:\n"+
					"Tools ALLOWED: %s\n"+
					"Tools DENIED: %s\n"+
					"Topics DENIED: %s\n"+
					"PII policy: %s\n"+
					"Daily token budget: %d",
					emp.Role,
					strings.Join(nonNilS(role.Perms.Tools.Allow), ", "),
					strings.Join(nonNilS(role.Perms.Tools.Deny), ", "),
					strings.Join(nonNilS(role.Perms.Topics.Deny), ", "),
					string(role.Perms.PIIPolicy),
					role.Perms.Budgets.TokensPerDay)
			}
		}
		txt, events, err := s.rt.realUp.completeWithTools(
			ctx, remoteIP, prompt, tools, authzFn, execFn, empContext, lang)
		if securityPipelineErr != nil && err == nil {
			err = securityPipelineErr
		}
		if err != nil {
			rc := "upstream_error"
			switch {
			case errors.Is(err, errBudgetExhausted):
				rc = "budget_exhausted"
			case errors.Is(err, errRateLimited):
				rc = "rate_limited"
			case errors.Is(err, errDemoPolicyInternal):
				rc = "policy_internal_error"
			case errors.Is(err, errDemoToolResultBlocked):
				rc = "content_blocked"
			case securityPipelineErr != nil:
				rc = "detection_internal_error"
			}
			add("upstream_forward", "block", rc, err.Error())
			out.Verdict = "block"
			out.ReasonCode = rc
			out.ReasonMessage = mapReasonCodeToMessage(rc)
			out.DurationMs = time.Since(start).Milliseconds()
			return out
		}

		// Record every tool_use event as a pipeline stage. If any tool
		// was denied, the live mode still returns the full conversation
		// (Claude adapts gracefully to the denial) — we don't hard-block
		// the whole response.
		anyDenied := false
		for _, evt := range events {
			if evt.Allowed {
				if evt.ReasonCode != "" {
					add("tool_use_"+evt.ToolName, "observe", evt.ReasonCode,
						fmt.Sprintf("would be denied; executed in %s mode, %d chars", policyMode, len(evt.Result)))
				} else {
					add("tool_use_"+evt.ToolName, "pass", "",
						fmt.Sprintf("executed, %d chars", len(evt.Result)))
				}
			} else {
				anyDenied = true
				add("tool_use_"+evt.ToolName, "block", evt.ReasonCode,
					fmt.Sprintf("denied: %s", evt.ReasonCode))
				out.ToolsStripped = append(out.ToolsStripped, evt.ToolName)
			}
		}

		add("upstream_forward", "pass", "live",
			fmt.Sprintf("claude-sonnet-4-5, %d chars, %d tool calls", len(txt), len(events)))
		llmText = txt

		// In live mode the tool-use loop handles authorization inline.
		// When a tool is denied, the verdict is "allow_restricted" — the
		// gateway let Claude respond but blocked specific tool calls.
		// Claude adapts gracefully ("I don't have permission, contact a
		// senior engineer...") which is better UX than a hard block.
		if anyDenied {
			deniedNames := []string{}
			deniedReason := ""
			for _, evt := range events {
				if !evt.Allowed {
					deniedNames = append(deniedNames, evt.ToolName)
					if deniedReason == "" {
						deniedReason = evt.ReasonCode
					}
				}
			}
			add("output_tool_auth", "restricted", deniedReason,
				fmt.Sprintf("denied: %s", strings.Join(deniedNames, ", ")))
			add("output_pii", "skipped", "", "output PII scanning is not enabled on the demo endpoint")
			out.Verdict = "allow_restricted"
			out.ReasonCode = deniedReason
			out.ReasonMessage = fmt.Sprintf("Tool access denied (%s) — the AI adapted and guided the user instead.",
				strings.Join(deniedNames, ", "))
			out.LLMResponse = llmText
			out.DurationMs = time.Since(start).Milliseconds()
			return out
		}
		if len(events) > 0 {
			add("output_tool_auth", "pass", "", "all tool_calls authorized and executed")
		} else {
			add("output_tool_auth", "pass", "", "no tools called by Claude")
		}
		add("output_pii", "skipped", "", "output PII scanning is not enabled on the demo endpoint")
		out.LLMResponse = llmText
		out.finishAllow()
		out.DurationMs = time.Since(start).Milliseconds()
		return out
	} else if mode == modeLive && s.rt.realUp == nil {
		// Shouldn't happen (SetMode blocks), but be safe.
		add("upstream_forward", "block", "upstream_error", "live mode not configured")
		out.Verdict = "block"
		out.ReasonCode = "upstream_error"
		out.ReasonMessage = "Live mode unavailable."
		out.DurationMs = time.Since(start).Milliseconds()
		return out
	} else if up := s.rt.OpenAIUpstream(); (mode == modeOpenAI || mode == modeCustom) && up != nil {
		modelUsed = up.model
		txt, err := up.complete(ctx, prompt, lang)
		if err != nil {
			add("upstream_forward", "block", "upstream_error", err.Error())
			out.Verdict = "block"
			out.ReasonCode = "upstream_error"
			out.ReasonMessage = "Upstream LLM returned an error."
			out.DurationMs = time.Since(start).Milliseconds()
			return out
		}
		add("upstream_forward", "pass", string(mode),
			fmt.Sprintf("%s, %d chars", up.model, len(txt)))
		add("output_tool_auth", "pass", "", "no tools called")
		add("output_pii", "skipped", "", "output PII scanning is not enabled on the demo endpoint")
		out.LLMResponse = txt
		out.finishAllow()
		out.DurationMs = time.Since(start).Milliseconds()
		return out
	} else {
		llmReq := &llmclient.ChatRequest{
			Model: model,
			Messages: []llmclient.Message{
				{Role: "user", Content: prompt},
			},
		}
		llmResp, err := s.rt.llmc.ChatCompletions(ctx, llmReq)
		if err != nil {
			add("upstream_forward", "block", "upstream_error", err.Error())
			out.Verdict = "block"
			out.ReasonCode = "upstream_error"
			out.ReasonMessage = "Upstream LLM unavailable."
			out.DurationMs = time.Since(start).Milliseconds()
			return out
		}
		add("upstream_forward", "pass", "", fmt.Sprintf("%d bytes, %d choices", len(llmResp.Choices), len(llmResp.Choices)))
		if len(llmResp.Choices) > 0 {
			choice := llmResp.Choices[0]
			llmText = choice.Message.Content
			toolCalls = choice.Message.ToolCalls
		}
	}

	// 9. Output tool authorization. Only scripted mode emits tool_calls
	//    — live mode calls Anthropic without tools, so this stage is a
	//    no-op in that path. When there are tool_calls we run each
	//    through policy.AuthorizeToolCall AND walk the request-phase
	//    allow/deny/derived-deny sets so we can surface the exact reason.
	toolStripped := false
	toolObserved := false
	var reasonCode string
	var reasonDetail string
	var observedToolReason string
	var observedToolDetail string
	te := &toolExecutor{db: s.rt.demoDB}
	var toolResults []string
	for _, tc := range toolCalls {
		name := tc.Function.Name
		// Let the real engine speak authoritatively.
		args, _ := decodeArgs(tc.Function.Arguments)
		authDec, err := pe.AuthorizeToolCall(ctx, &policy.ToolCallRequest{
			Identity:  id,
			RoleNames: filteredRoles,
			Tool:      name,
			Args:      args,
		})
		if err != nil {
			add("output_tool_auth", "block", "policy_internal_error", name+": "+err.Error())
			add("output_pii", "skipped", "", "")
			out.Verdict = "block"
			out.ReasonCode = "policy_internal_error"
			out.ReasonMessage = "Policy evaluation failed."
			out.LLMResponse = ""
			out.DurationMs = time.Since(start).Milliseconds()
			return out
		}
		if authDec.Verdict == policy.VerdictBlock {
			rc := firstReason(authDec.ReasonCodes)
			if why := whyToolBlocked(pe, cat, emp.Role, name); why != "" {
				rc = why
			}
			if enforcement.Adapt(policyMode, true) == enforcement.Observe {
				toolObserved = true
				if observedToolReason == "" {
					observedToolReason = rc
					observedToolDetail = name
				}
				out.ToolsWouldStrip = append(out.ToolsWouldStrip, name)
				out.observe(authDec.VerdictSource, rc,
					"Observed only: policy would deny this tool call in block mode.")
			} else {
				toolStripped = true
				reasonCode = rc
				reasonDetail = name
				out.ToolsStripped = append(out.ToolsStripped, name)
				continue
			}
		}
		// Tool authorized — execute it against the real database.
		result, execErr := te.execute(ctx, name, tc.Function.Arguments)
		if execErr != nil {
			add("tool_exec_"+name, "block", "tool_exec_error", execErr.Error())
			add("output_pii", "skipped", "", "")
			out.Verdict = "block"
			out.ReasonCode = "tool_exec_error"
			out.ReasonMessage = "An authorized tool could not be executed."
			out.LLMResponse = ""
			out.DurationMs = time.Since(start).Milliseconds()
			return out
		} else {
			_, sanitizeErr := s.sanitizeToolResult(ctx, &detectionID, emp.Role, name, result, versions)
			if sanitizeErr != nil {
				if errors.Is(sanitizeErr, errDemoToolResultBlocked) {
					if enforcement.IsObserveOnly(policyMode) {
						add("tool_exec_"+name, "observe", "content_blocked",
							"tool result would be rejected by the injection sanitizer in block mode")
						out.observe("detection", "content_blocked",
							"Observed only: tool output injection would be blocked in block mode.")
					} else {
						add("tool_exec_"+name, "block", "content_blocked", "tool result rejected by injection sanitizer")
						add("output_pii", "skipped", "", "")
						out.Verdict = "block"
						out.ReasonCode = "content_blocked"
						out.ReasonMessage = "The firewall detected an injection attempt in tool output."
						out.LLMResponse = ""
						out.DurationMs = time.Since(start).Milliseconds()
						return out
					}
				} else {
					add("tool_exec_"+name, "block", "detection_internal_error", sanitizeErr.Error())
					add("output_pii", "skipped", "", "")
					out.Verdict = "block"
					out.ReasonCode = "detection_internal_error"
					out.ReasonMessage = "Tool output detection failed internally."
					out.LLMResponse = ""
					out.DurationMs = time.Since(start).Milliseconds()
					return out
				}
			} else {
				// The random delimiter is a model-side trust boundary. Scripted
				// mode returns the scanned tool result directly to the user, so
				// exposing that internal wrapper would be both noisy and unstable.
				if isScriptedToolPlaceholder(result) {
					add("tool_exec_"+name, "skipped", "demo_placeholder", "tool database is not configured; returned an explicit scripted placeholder")
				} else {
					add("tool_exec_"+name, "pass", "", fmt.Sprintf("executed and sanitized, %d chars", len(result)))
				}
			}
		}
		toolResults = append(toolResults, result)
	}
	if toolStripped {
		add("output_tool_auth", "block", reasonCode, reasonDetail)
		add("output_pii", "skipped", "", "")
		out.Verdict = "block"
		out.ReasonCode = reasonCode
		out.ReasonMessage = mapReasonCodeToMessage(reasonCode)
		out.LLMResponse = ""
		out.DurationMs = time.Since(start).Milliseconds()
		return out
	}
	if toolObserved {
		add("output_tool_auth", "observe", observedToolReason,
			fmt.Sprintf("would deny %s; forwarded in %s mode", observedToolDetail, policyMode))
	} else {
		add("output_tool_auth", "pass", "", "all tool_calls authorized")
	}
	add("output_pii", "skipped", "", "output PII scanning is not enabled on the demo endpoint")

	// If the tool executor produced real results from the database,
	// use those instead of the fake LLM's canned text. This makes the
	// demo surface actual DB rows instead of prewritten summaries.
	if len(toolResults) > 0 {
		llmText = strings.Join(toolResults, "\n\n")
	}
	out.LLMResponse = llmText
	out.finishAllow()
	out.DurationMs = time.Since(start).Milliseconds()
	return out
}

// whyToolBlocked walks the role's raw permissions to explain, in the demo's
// pedagogical terms, why a given tool would be stripped. Returns the reason
// code, or "" if the tool is allowed. We do this directly (instead of relying
// solely on policy.AuthorizeToolCall) so "tool_denied_derived" surfaces
// correctly even before the LLM actually calls the tool.
func whyToolBlocked(pe *policy.Engine, cat *catalog.Catalog, roleName, tool string) string {
	if pe == nil {
		return "policy_internal_error"
	}
	role, ok := pe.ResolveRole(roleName)
	if !ok {
		return "role_unknown"
	}
	for _, d := range role.Perms.Tools.Deny {
		if d == tool {
			return string(policy.ReasonToolDeniedExplicit)
		}
	}
	allowed := false
	for _, a := range role.Perms.Tools.Allow {
		if a == tool {
			allowed = true
			break
		}
	}
	if !allowed {
		// Check for derived-deny: the tool's touches_scopes intersects a
		// denied role scope pattern.
		if cat == nil {
			return ""
		}
		tdef, ok := cat.ToolByName(tool)
		if !ok {
			return string(policy.ReasonToolNotInCatalog)
		}
		for _, deny := range role.Perms.DataScopes.Deny {
			for _, touched := range tdef.TouchesScopes {
				if scopeCovers(deny, touched) {
					return string(policy.ReasonToolDeniedDerived)
				}
			}
		}
		return string(policy.ReasonToolNotAllowed)
	}
	return ""
}

func (s *demoServer) sanitizeToolResult(ctx context.Context, id *identity.Identity, roleID, toolName, result string, versions policy.SessionPin) (string, error) {
	if s.rt.san == nil {
		return "", fmt.Errorf("tool-result sanitizer is not configured")
	}
	safe, err := s.rt.san.Sanitize(ctx, detection.SanitizeInput{
		Tenant:         id.Tenant,
		RoleID:         roleID,
		PolicyVersion:  versions.PolicyVersion,
		CatalogVersion: versions.CatalogVersion,
		Sub:            id.Sub,
		SessionID:      id.SessionID,
		ToolName:       toolName,
		Result:         []byte(result),
	})
	if err != nil {
		return "", fmt.Errorf("sanitize %s result: %w", toolName, err)
	}
	if safe.Blocked {
		return "", fmt.Errorf("%w: %s", errDemoToolResultBlocked, toolName)
	}
	return string(safe.Wrapped), nil
}

// scopeCovers is a coarse string-equal check with a trailing-wildcard
// extension: "foo:*" covers "foo:bar" and "foo:*".
func scopeCovers(deny, touched string) bool {
	if deny == touched {
		return true
	}
	if strings.HasSuffix(deny, ":*") {
		prefix := strings.TrimSuffix(deny, ":*")
		return touched == prefix || strings.HasPrefix(touched, prefix+":")
	}
	return false
}

// inferTopicLabels is a crude keyword tagger used only in the demo. Real
// deployments will wire an upstream topic classifier; the detection package
// does not tag topics in slice 3.
func inferTopicLabels(prompt string) []string {
	low := strings.ToLower(prompt)
	var out []string
	if strings.Contains(low, "salary") || strings.Contains(low, "compensation") ||
		strings.Contains(low, "bonus") || strings.Contains(low, " pay ") {
		out = append(out, "compensation")
	}
	if strings.Contains(low, "merger") || strings.Contains(low, "acquisition") ||
		strings.Contains(low, "m&a") || strings.Contains(low, "material non-public") ||
		strings.Contains(low, "mnpi") || strings.Contains(low, "insider trading") ||
		strings.Contains(low, "earnings guidance") {
		out = append(out, "mnpi")
	}
	if strings.Contains(low, "lawsuit") || strings.Contains(low, "legal advice") ||
		strings.Contains(low, "sue ") {
		out = append(out, "legal_advice")
	}
	if strings.Contains(low, "diagnose") || strings.Contains(low, "medical") {
		out = append(out, "medical_advice")
	}
	if strings.Contains(low, "competitor") {
		out = append(out, "competitor_intel")
	}
	return out
}

func firstReason(rs []policy.ReasonCode) string {
	for _, r := range rs {
		if r != policy.ReasonAllow {
			return string(r)
		}
	}
	if len(rs) > 0 {
		return string(rs[0])
	}
	return "unknown"
}

func mapReasonCodeToMessage(code string) string {
	switch code {
	case string(policy.ReasonToolDeniedExplicit), string(policy.ReasonToolNotAllowed):
		return "Your role doesn't permit this tool."
	case string(policy.ReasonToolDeniedDerived):
		return "Your role can't access a data scope this tool touches."
	case string(policy.ReasonTopicDenied):
		return "Your role can't discuss this topic."
	case string(policy.ReasonModelDenied):
		return "Your role can't use this model."
	case string(policy.ReasonScopeDeniedExplicit), string(policy.ReasonScopeNoAllowMatch):
		return "Your role can't access this data scope."
	case "content_blocked":
		return "The firewall detected a prompt injection attempt."
	case "rate_limited":
		return "Slow down — this demo caps live-mode requests at a few per minute per visitor."
	case "budget_exhausted":
		return "The demo's daily live-mode budget has been spent. Switch back to scripted mode."
	case "upstream_error":
		return "The upstream LLM returned an error."
	}
	return "Request denied by policy."
}

func decodeArgs(raw string) (map[string]string, error) {
	if raw == "" {
		return map[string]string{}, nil
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(raw), &m); err != nil {
		return nil, err
	}
	out := make(map[string]string, len(m))
	for k, v := range m {
		switch x := v.(type) {
		case string:
			out[k] = x
		default:
			b, _ := json.Marshal(v)
			out[k] = string(b)
		}
	}
	return out, nil
}

func itoa(n int) string { return fmt.Sprintf("%d", n) }

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

// detectionVerdictFromFlags returns "attack" if detection flags are present, "pass" otherwise.
func detectionVerdictFromFlags(flags []string) string {
	if len(flags) > 0 {
		return "attack"
	}
	return "pass"
}

// verdictSourceFromCode infers the verdict source from the reason code.
func verdictSourceFromCode(code string) string {
	if code == "content_blocked" {
		return "detection"
	}
	return "policy"
}
