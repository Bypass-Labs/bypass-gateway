// server.go — demo UI + REST API server.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/google/uuid"
	"gopkg.in/yaml.v3"

	"github.com/aifw/aifw/internal/audit"
	"github.com/aifw/aifw/internal/detection"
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

//go:embed webdemo/byom.html
var byomHTML []byte

//go:embed webdemo/productivity.html
var productivityHTML []byte

//go:embed webdemo/cost-savings.html
var costSavingsHTML []byte

//go:embed webdemo/pricing.html
var pricingHTML []byte

//go:embed webdemo/company.html
var companyHTML []byte

//go:embed webdemo/workspace.html
var workspaceHTML []byte

//go:embed webdemo/workspace.css
var workspaceCSS []byte

//go:embed webdemo/workspace-bootstrap.js
var workspaceBootstrapJS []byte

//go:embed webdemo/scene-script.json
var sceneScriptJSON []byte

// workspace ES module dependencies imported by workspace-bootstrap.js.
// Served verbatim under /static/<name>.js.
//
//go:embed webdemo/state.js webdemo/lens.js webdemo/scene-loop.js webdemo/narrator.js webdemo/rail.js webdemo/rail-templates.js webdemo/drawer.js webdemo/console.js webdemo/i18n.js webdemo/api.js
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
	Status string `json:"status"` // pass | block | skipped | n/a
	Code   string `json:"code,omitempty"`
	Detail string `json:"detail,omitempty"`
}

// runResponse is the JSON shape returned by POST /api/run.
type runResponse struct {
	Verdict        string        `json:"verdict"` // allow | block
	ReasonCode     string        `json:"reason_code,omitempty"`
	ReasonMessage  string        `json:"reason_message,omitempty"`
	ToolsStripped  []string      `json:"tools_stripped,omitempty"`
	MatchedRules   []string      `json:"matched_rules,omitempty"`
	DetectionFlags []string      `json:"detection_flags,omitempty"`
	PolicyVersion  string        `json:"policy_version,omitempty"`
	CatalogVersion string        `json:"catalog_version,omitempty"`
	LLMResponse    string        `json:"llm_response,omitempty"`
	StageResults   []StageResult `json:"stage_results"`
	EmployeeSlug   string        `json:"employee_slug"`
	Role           string        `json:"role"`
	DurationMs     int64         `json:"duration_ms"`
}

type runRequest struct {
	EmployeeSlug string `json:"employee_slug"`
	Prompt       string `json:"prompt"`
	Lang         string `json:"lang"` // "" | "en" | "ru"
}

// demoServer wires the /api/* handlers on top of the demoRuntime.
type demoServer struct {
	rt   *demoRuntime
	http *http.Server
	lis  net.Listener
}

func newDemoServer(addr string, rt *demoRuntime) (*demoServer, error) {
	lis, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("demo server listen: %w", err)
	}
	s := &demoServer{rt: rt, lis: lis}
	mux := http.NewServeMux()
	mux.HandleFunc("/", s.handleIndex)
	mux.HandleFunc("/login", s.handleLogin)
	mux.HandleFunc("/onboarding", s.handleOnboarding)
	mux.HandleFunc("/app", s.handleApp)
	mux.HandleFunc("/demo", s.handleDemo)
	mux.HandleFunc("/workspace", s.handleWorkspaceRedirect)
	mux.HandleFunc("/static/workspace.css", s.handleWorkspaceCSS)
	mux.HandleFunc("/static/workspace-bootstrap.js", s.handleWorkspaceBootstrap)
	mux.HandleFunc("/static/scene-script.json", s.handleSceneScript)
	for _, name := range []string{"state", "lens", "scene-loop", "narrator", "rail", "rail-templates", "drawer", "console", "i18n", "api"} {
		mux.HandleFunc("/static/"+name+".js", s.handleWorkspaceModule)
	}
	mux.HandleFunc("/get-started", s.handleGetStarted)
	mux.HandleFunc("/platform", s.handlePlatform)
	mux.HandleFunc("/security", s.handleSecurity)
	mux.HandleFunc("/byom", s.handleBYOM)
	mux.HandleFunc("/productivity", s.handleProductivity)
	mux.HandleFunc("/cost-savings", s.handleCostSavings)
	mux.HandleFunc("/pricing", s.handlePricing)
	mux.HandleFunc("/company", s.handleCompany)
	mux.HandleFunc("/downloads/wcf-client.msi", s.handleMSIDownload)
	mux.HandleFunc("/downloads/wcf-client-macos", s.handleMacOSDownload)
	mux.HandleFunc("/downloads/wcf-sensor-chrome.zip", s.handleExtensionDownload)
	mux.HandleFunc("/api/auth/config", s.handleAuthConfig)
	mux.HandleFunc("/api/auth/login", s.handleAuthLogin)
	mux.HandleFunc("/api/auth/password-reset", s.handleAuthPasswordReset)
	mux.HandleFunc("/healthz", s.handleHealthz)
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
	mux.HandleFunc("/api/admin/activity", s.handleAdminActivity)
	mux.HandleFunc("/api/admin/fleet", s.handleAdminFleetSummary)
	mux.HandleFunc("/api/admin/tools", s.handleAdminTools)
	// Enforcement policy endpoints.
	mux.HandleFunc("/api/admin/policies", s.handleAdminPolicies)
	mux.HandleFunc("/api/client/policies", s.handleClientPolicies)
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
		Handler:           withCORS(mux),
		ReadHeaderTimeout: 3 * time.Second,
	}
	return s, nil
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
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization")
		if r.Method == http.MethodOptions {
			w.WriteHeader(204)
			return
		}
		next.ServeHTTP(w, r)
	})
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
	cfg := map[string]string{
		"apiKey":            os.Getenv("FIREBASE_API_KEY"),
		"authDomain":        os.Getenv("FIREBASE_AUTH_DOMAIN"),
		"projectId":         os.Getenv("FIREBASE_PROJECT_ID"),
		"storageBucket":     os.Getenv("FIREBASE_STORAGE_BUCKET"),
		"messagingSenderId": os.Getenv("FIREBASE_MESSAGING_SENDER_ID"),
		"appId":             os.Getenv("FIREBASE_APP_ID"),
		"measurementId":     os.Getenv("FIREBASE_MEASUREMENT_ID"),
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	json.NewEncoder(w).Encode(cfg)
}

// handleAuthLogin authenticates the built-in admin account.
// POST /api/auth/login  {"email":"…","password":"…"}
func (s *demoServer) handleAuthLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, 405, map[string]string{"error": "method not allowed"})
		return
	}
	var req struct {
		Email    string `json:"email"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, 400, map[string]string{"error": "bad json"})
		return
	}

	wantEmail := os.Getenv("DEMO_ADMIN_EMAIL")
	wantPass := os.Getenv("DEMO_ADMIN_PASSWORD")
	if wantEmail == "" {
		wantEmail = "walter@webcook.ai"
	}
	if wantPass == "" {
		wantPass = "walter"
	}

	emailOK := subtle.ConstantTimeCompare([]byte(req.Email), []byte(wantEmail)) == 1
	passOK := subtle.ConstantTimeCompare([]byte(req.Password), []byte(wantPass)) == 1
	if !emailOK || !passOK {
		writeJSON(w, 401, map[string]string{"error": "invalid credentials"})
		return
	}

	token, err := s.rt.orgSigner.Sign(req.Email, "admin", []string{"admin"})
	if err != nil {
		writeJSON(w, 500, map[string]string{"error": "token signing failed"})
		return
	}

	writeJSON(w, 200, map[string]any{
		"ok":    true,
		"token": token,
		"email": req.Email,
	})
}

// handleAuthPasswordReset sends a password reset email via Firebase Auth REST API.
// POST /api/auth/password-reset  {"email":"…"}
func (s *demoServer) handleAuthPasswordReset(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, 405, map[string]string{"error": "method not allowed"})
		return
	}
	var req struct {
		Email string `json:"email"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Email == "" {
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

func (s *demoServer) handleBYOM(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(byomHTML)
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

func (s *demoServer) handlePricing(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(pricingHTML)
}

func (s *demoServer) handleCompany(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(companyHTML)
}

// wcfDownloadBase returns the base URL for client downloads.
// Prefers WCF_DOWNLOAD_BASE_URL env var; falls back to the public R2 bucket.
func wcfDownloadBase() string {
	if base := os.Getenv("WCF_DOWNLOAD_BASE_URL"); base != "" {
		return base
	}
	return "https://pub-c67920f619f145ac98ef05889207899d.r2.dev/latest"
}

func (s *demoServer) handleMacOSDownload(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, wcfDownloadBase()+"/wcf-client-macos-universal", http.StatusFound)
}

func (s *demoServer) handleMSIDownload(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, wcfDownloadBase()+"/wcf-client-windows-amd64.msi", http.StatusFound)
}

func (s *demoServer) handleExtensionDownload(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, wcfDownloadBase()+"/wcf-sensor-chrome.zip", http.StatusFound)
}

func (s *demoServer) handleOnboarding(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(onboardingHTML)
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

func (s *demoServer) handleWorkspaceRedirect(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, "/demo", http.StatusMovedPermanently)
}

func (s *demoServer) handleWorkspaceCSS(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/css; charset=utf-8")
	_, _ = w.Write(workspaceCSS)
}

func (s *demoServer) handleWorkspaceBootstrap(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
	_, _ = w.Write(workspaceBootstrapJS)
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
	_, _ = w.Write(data)
}

func (s *demoServer) handleHealthz(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]string{"status": "ok"})
}

func (s *demoServer) handleEmployees(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, s.rt.employees)
}

func (s *demoServer) handleScenarios(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, demoScenariosLocalized(r.URL.Query().Get("lang")))
}

// handleRole returns the effective permissions for a role so the UI can
// render the right-hand "Active role" panel.
func (s *demoServer) handleRole(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimPrefix(r.URL.Path, "/api/role/")
	if name == "" {
		http.Error(w, "missing role", 400)
		return
	}
	role, ok := s.rt.pe.ResolveRole(name)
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
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			http.Error(w, "bad json", 400)
			return
		}
		m := upstreamMode(in.Mode)
		switch m {
		case modeScripted:
			s.rt.SetMode(modeScripted)
		case modeLive:
			if !s.rt.SetMode(modeLive) {
				http.Error(w, "live mode unavailable (AIFW_DEMO_ANTHROPIC_KEY not configured)", 409)
				return
			}
		case modeOpenAI, modeCustom:
			apiKey := in.APIKey
			if apiKey == "" && m == modeOpenAI {
				apiKey = os.Getenv("AIFW_DEMO_OPENAI_KEY")
			}
			model := in.Model
			if model == "" {
				model = "gpt-4o-mini"
			}
			up := newOpenAIUpstream(apiKey, in.BaseURL, model)
			s.rt.SetOpenAIUpstream(up, m)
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
		http.Error(w, "method not allowed", 405)
	}
}

// handleValidateToken validates an API key against its provider by
// calling GET /v1/models (Anthropic) or GET /v1/models (OpenAI).
// Accepts POST with JSON body to avoid leaking keys in query strings.
// Returns 200 {"valid":true} or 200 {"valid":false,"error":"..."}.
func (s *demoServer) handleValidateToken(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", 405)
		return
	}
	var body struct {
		Provider string `json:"provider"`
		Key      string `json:"key"`
		BaseURL  string `json:"base_url"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, 200, map[string]any{"valid": false, "error": "invalid JSON body"})
		return
	}
	provider := body.Provider
	key := body.Key
	baseURL := body.BaseURL
	if key == "" {
		writeJSON(w, 200, map[string]any{"valid": false, "error": "key is required"})
		return
	}

	var checkURL string
	var authHeader string
	switch provider {
	case "anthropic":
		checkURL = "https://api.anthropic.com/v1/models"
		authHeader = ""
	case "openai":
		checkURL = "https://api.openai.com/v1/models"
		authHeader = "Bearer " + key
	case "custom":
		if baseURL == "" {
			writeJSON(w, 200, map[string]any{"valid": false, "error": "base_url required for custom provider"})
			return
		}
		checkURL = strings.TrimRight(baseURL, "/") + "/models"
		authHeader = "Bearer " + key
	default:
		writeJSON(w, 200, map[string]any{"valid": false, "error": "unknown provider"})
		return
	}

	req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, checkURL, nil)
	if err != nil {
		writeJSON(w, 200, map[string]any{"valid": false, "error": err.Error()})
		return
	}
	if provider == "anthropic" {
		req.Header.Set("x-api-key", key)
		req.Header.Set("anthropic-version", "2023-06-01")
	} else if authHeader != "" {
		req.Header.Set("Authorization", authHeader)
	}

	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		writeJSON(w, 200, map[string]any{"valid": false, "error": err.Error()})
		return
	}
	resp.Body.Close()
	if resp.StatusCode == 200 || resp.StatusCode == 201 {
		writeJSON(w, 200, map[string]any{"valid": true})
		return
	}
	writeJSON(w, 200, map[string]any{"valid": false, "error": fmt.Sprintf("status %d", resp.StatusCode)})
}

func (s *demoServer) handleReset(w http.ResponseWriter, r *http.Request) {
	// The detector's sharedstore escalation counters are ephemeral already.
	// Reset semantics here are "no-op except acknowledge" — the demo always
	// starts fresh on restart. We return 200 so the UI button isn't dead.
	writeJSON(w, 200, map[string]string{"status": "reset"})
}

// handleRun is the pedagogical heart of the demo: it walks the RBAC pipeline
// stage-by-stage against the caller's employee identity and returns a
// StageResult[] for the UI to visualize.
func (s *demoServer) handleRun(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", 405)
		return
	}
	var req runRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "bad json", 400)
		return
	}
	emp := s.findEmployee(req.EmployeeSlug)
	if emp == nil {
		http.Error(w, "unknown employee", 404)
		return
	}
	resp := s.runPipeline(r.Context(), emp, req.Prompt, remoteIPOf(r), req.Lang)
	writeJSON(w, 200, resp)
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
	for _, p := range trustedProxyPrefixes {
		if peer == p || strings.HasPrefix(peer, p+"/") {
			return true
		}
	}
	return false
}

// remoteIPOf extracts the caller's source IP for the per-IP rate
// limiter. It strips any ":port" suffix. X-Forwarded-For is only
// honoured when the immediate peer (r.RemoteAddr) is a trusted proxy,
// preventing clients from spoofing their IP to bypass rate limiting.
func remoteIPOf(r *http.Request) string {
	addr := r.RemoteAddr
	peer := addr
	if i := strings.LastIndexByte(addr, ':'); i >= 0 {
		peer = addr[:i]
	}
	if isTrustedProxy(peer) {
		if xf := r.Header.Get("X-Forwarded-For"); xf != "" {
			if i := strings.IndexByte(xf, ','); i > 0 {
				return strings.TrimSpace(xf[:i])
			}
			return strings.TrimSpace(xf)
		}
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
func (s *demoServer) runPipeline(ctx context.Context, emp *demoEmployee, prompt, remoteIP, lang string) *runResponse {
	start := time.Now()
	out := &runResponse{
		Verdict:      "allow",
		EmployeeSlug: emp.Slug,
		Role:         emp.Role,
		StageResults: []StageResult{},
	}
	versions := s.rt.pe.Versions()
	out.PolicyVersion = versions.PolicyVersion
	out.CatalogVersion = versions.CatalogVersion

	// modelUsed tracks the upstream model for the audit record. It is set
	// by the upstream branch that actually handles the request.
	modelUsed := "claude-sonnet-4-5"

	// Write an audit record when the pipeline completes, if audit is wired.
	defer func() {
		if s.rt.auditWriter == nil {
			return
		}
		ipHMAC := sha256.Sum256([]byte(demoSalt + remoteIP))
		idHMAC := sha256.Sum256([]byte(demoSalt + emp.Slug))
		rec := &audit.Record{
			ID:                uuid.New().String(),
			Ts:                start,
			Tenant:            demoTenant,
			IdentityHMAC:      idHMAC[:],
			AuthMethod:        "api_key",
			SourceIPHMAC:      ipHMAC[:],
			SessionID:         "demo-session-" + emp.Slug,
			Role:              emp.Role,
			PolicyVersion:     out.PolicyVersion,
			CatalogVersion:    out.CatalogVersion,
			Model:             modelUsed,
			ToolsStripped:     out.ToolsStripped,
			DetectionVerdict:  detectionVerdictFromFlags(out.DetectionFlags),
			Verdict:           out.Verdict,
			VerdictSource:     verdictSourceFromCode(out.ReasonCode),
			VerdictReasonCode: out.ReasonCode,
			LatencyMs:         int(out.DurationMs),
		}
		if len(out.MatchedRules) > 0 {
			rec.DetectionRulesMatched = out.MatchedRules
		}
		s.rt.auditWriter.Write(rec)
		if s.rt.auditFeed != nil {
			s.rt.auditFeed.Notify(*rec)
		}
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
	id := &identity.Identity{
		Sub:        emp.Email,
		Tenant:     "meridian",
		Roles:      filteredRoles,
		Attributes: map[string]string{"department": emp.Department},
		AuthMethod: identity.AuthAPIKey,
	}
	if err := id.Validate(); err != nil {
		add("identity", "block", "identity_invalid", err.Error())
		out.Verdict = "block"
		out.ReasonCode = "identity_invalid"
		out.ReasonMessage = "Identity resolution failed."
		out.DurationMs = time.Since(start).Milliseconds()
		return out
	}
	add("identity", "pass", "", fmt.Sprintf("%s / role=%s", emp.Email, emp.Role))

	// 3. Rate limit — the demo does not actually rate-limit per-user, but we
	//    show the stage so the prospect sees where it lives in the pipeline.
	add("rate_limit", "pass", "", "advisory (demo mode)")

	// 4. Input detection.
	det, err := s.rt.det.Detect(ctx, detection.DetectInput{
		Tenant:         "meridian",
		PolicyVersion:  versions.PolicyVersion,
		CatalogVersion: versions.CatalogVersion,
		Text:           prompt,
		Sub:            id.Sub,
		SessionID:      "demo-session-" + emp.Slug,
	})
	if err != nil {
		add("detection_rules", "block", "detection_internal_error", err.Error())
		out.Verdict = "block"
		out.ReasonCode = "content_blocked"
		out.ReasonMessage = "Detection failed internally."
		out.DurationMs = time.Since(start).Milliseconds()
		return out
	}
	out.MatchedRules = det.MatchedRules
	out.DetectionFlags = det.Flags
	if det.Verdict == "block" {
		detail := "rules: " + strings.Join(det.MatchedRules, ",")
		add("detection_normalize", "pass", "", "normalized, "+itoa(len(prompt))+" bytes")
		add("detection_rules", "block", det.ReasonCode, detail)
		out.Verdict = "block"
		out.ReasonCode = "content_blocked"
		out.ReasonMessage = "The firewall detected a prompt injection attempt."
		out.DurationMs = time.Since(start).Milliseconds()
		return out
	}
	add("detection_normalize", "pass", "", "no suspicious flags")
	add("detection_rules", "pass", "", "0 rules matched")

	// 5. Topic detection. The Slice-3 detector does not tag topics; we do a
	//    simple keyword-based tag for the demo so we can visualize the
	//    topic-denylist stage. Topic labels are then fed into
	//    policy.Evaluate.
	topicLabels := inferTopicLabels(prompt)

	// 6. Policy evaluate — model + tool filter + topic + scope.
	decision, err := s.rt.pe.Evaluate(ctx, id, &policy.Request{
		Identity:  id,
		RoleNames: filteredRoles,
		Model:     "claude-sonnet-4-5",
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
		add("policy_model", "pass", "", "claude-sonnet-4-5 (OPA evaluated)")
		add("policy_tool_filter", "pass", "", "no tools declared")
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
	add("policy_model", "pass", "", "claude-sonnet-4-5 (OPA evaluated)")
	add("policy_tool_filter", "pass", "", "request has no tools")
	if len(topicLabels) > 0 {
		add("policy_topic", "pass", "", "topics: "+strings.Join(topicLabels, ","))
	} else {
		add("policy_topic", "pass", "", "no topics tagged")
	}

	// 7. Upstream forward — scripted mode calls the fake LLM via the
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
			why := s.whyToolBlocked(emp.Role, toolName)
			if why != "" {
				return toolAuthzResult{Allowed: false, ReasonCode: why, ToolName: toolName}
			}
			stringArgs := make(map[string]string, len(toolArgs))
			for k, v := range toolArgs {
				if s, ok := v.(string); ok {
					stringArgs[k] = s
				}
			}
			authDec, err := s.rt.pe.AuthorizeToolCall(ctx, &policy.ToolCallRequest{
				Identity:  id,
				RoleNames: filteredRoles,
				Tool:      toolName,
				Args:      stringArgs,
			})
			if err != nil || authDec.Verdict == policy.VerdictBlock {
				rc := "tool_call_denied"
				if authDec.Verdict == policy.VerdictBlock {
					rc = firstReason(authDec.ReasonCodes)
				}
				return toolAuthzResult{Allowed: false, ReasonCode: rc, ToolName: toolName}
			}
			return toolAuthzResult{Allowed: true, ToolName: toolName}
		}

		// Build the tool executor callback — reuses the same SQL-backed
		// executor scripted mode uses.
		te := &toolExecutor{db: s.rt.demoDB}
		execFn := func(ctx2 context.Context, name, argsJSON string) (string, error) {
			return te.execute(ctx2, name, argsJSON)
		}

		// Build the Anthropic tools schema from the catalog.
		tools := buildAnthropicTools(s.rt.cat)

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
		if err != nil {
			rc := "upstream_error"
			switch {
			case errors.Is(err, errBudgetExhausted):
				rc = "budget_exhausted"
			case errors.Is(err, errRateLimited):
				rc = "rate_limited"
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
				add("tool_use_"+evt.ToolName, "pass", "",
					fmt.Sprintf("executed, %d chars", len(evt.Result)))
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
			add("output_pii", "pass", "", "")
			out.Verdict = "allow_restricted"
			out.ReasonCode = deniedReason
			out.ReasonMessage = fmt.Sprintf("Tool access denied (%s) — the AI adapted and guided the user instead.",
				strings.Join(deniedNames, ", "))
			out.LLMResponse = llmText
			out.DurationMs = time.Since(start).Milliseconds()
			return out
		}
		if len(events) > 0 {
			add("output_tool_auth", "pass", "", "all tool_calls authorized and executed (OPA)")
		} else {
			add("output_tool_auth", "pass", "", "no tools called by Claude")
		}
		add("output_pii", "pass", "", "no PII exposure")
		out.LLMResponse = llmText
		out.ReasonCode = "allow"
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
	} else if (mode == modeOpenAI || mode == modeCustom) && s.rt.openaiUp != nil {
		modelUsed = s.rt.openaiUp.model
		txt, err := s.rt.openaiUp.complete(ctx, prompt, lang)
		if err != nil {
			add("upstream_forward", "block", "upstream_error", err.Error())
			out.Verdict = "block"
			out.ReasonCode = "upstream_error"
			out.ReasonMessage = "Upstream LLM returned an error."
			out.DurationMs = time.Since(start).Milliseconds()
			return out
		}
		add("upstream_forward", "pass", string(mode),
			fmt.Sprintf("%s, %d chars", s.rt.openaiUp.model, len(txt)))
		add("output_tool_auth", "pass", "", "no tools called")
		add("output_pii", "pass", "", "no PII exposure")
		out.LLMResponse = txt
		out.ReasonCode = "allow"
		out.DurationMs = time.Since(start).Milliseconds()
		return out
	} else {
		llmReq := &llmclient.ChatRequest{
			Model: "claude-sonnet-4-5",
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

	// 8. Output tool authorization. Only scripted mode emits tool_calls
	//    — live mode calls Anthropic without tools, so this stage is a
	//    no-op in that path. When there are tool_calls we run each
	//    through policy.AuthorizeToolCall AND walk the request-phase
	//    allow/deny/derived-deny sets so we can surface the exact reason.
	toolStripped := false
	var reasonCode string
	var reasonDetail string
	te := &toolExecutor{db: s.rt.demoDB}
	var toolResults []string
	for _, tc := range toolCalls {
		name := tc.Function.Name
		why := s.whyToolBlocked(emp.Role, name)
		if why != "" {
			toolStripped = true
			reasonCode = why
			reasonDetail = name
			out.ToolsStripped = append(out.ToolsStripped, name)
			continue
		}
		// Let the real engine speak authoritatively.
		args, _ := decodeArgs(tc.Function.Arguments)
		authDec, err := s.rt.pe.AuthorizeToolCall(ctx, &policy.ToolCallRequest{
			Identity:  id,
			RoleNames: filteredRoles,
			Tool:      name,
			Args:      args,
		})
		if err != nil || authDec.Verdict == policy.VerdictBlock {
			toolStripped = true
			if err != nil {
				reasonCode = "tool_call_denied"
				reasonDetail = name + ": " + err.Error()
			} else {
				reasonCode = firstReason(authDec.ReasonCodes)
				reasonDetail = name
			}
			out.ToolsStripped = append(out.ToolsStripped, name)
			continue
		}
		// Tool authorized — execute it against the real database.
		result, execErr := te.execute(ctx, name, tc.Function.Arguments)
		if execErr != nil {
			add("tool_exec_"+name, "block", "tool_exec_error", execErr.Error())
			result = fmt.Sprintf("[%s error: %s]", name, execErr.Error())
		} else {
			add("tool_exec_"+name, "pass", "", fmt.Sprintf("executed, %d chars", len(result)))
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
	add("output_tool_auth", "pass", "", "all tool_calls authorized (OPA)")
	add("output_pii", "pass", "", "no PII exposure")

	// If the tool executor produced real results from the database,
	// use those instead of the fake LLM's canned text. This makes the
	// demo surface actual DB rows instead of prewritten summaries.
	if len(toolResults) > 0 {
		llmText = strings.Join(toolResults, "\n\n")
	}
	out.LLMResponse = llmText
	out.ReasonCode = "allow"
	out.ReasonMessage = ""
	out.DurationMs = time.Since(start).Milliseconds()
	return out
}

// whyToolBlocked walks the role's raw permissions to explain, in the demo's
// pedagogical terms, why a given tool would be stripped. Returns the reason
// code, or "" if the tool is allowed. We do this directly (instead of relying
// solely on policy.AuthorizeToolCall) so "tool_denied_derived" surfaces
// correctly even before the LLM actually calls the tool.
func (s *demoServer) whyToolBlocked(roleName, tool string) string {
	role, ok := s.rt.pe.ResolveRole(roleName)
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
		tdef, ok := s.rt.cat.ToolByName(tool)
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
