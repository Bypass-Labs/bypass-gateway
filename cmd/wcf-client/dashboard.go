// dashboard.go — embedded web dashboard for WCF Client.
package main

import (
	"context"
	_ "embed"
	"encoding/json"
	"html/template"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"
)

//go:embed dashboard.html
var dashboardHTML []byte

//go:embed setup.html
var setupHTML []byte

// Dashboard serves the client's local web UI on cfg.DashboardAddr.
type Dashboard struct {
	cfg      *Config
	proxy    *Proxy
	server   *http.Server
	shutdown chan struct{} // closed when /api/shutdown is called

	csrfToken  string              // per-process double-submit CSRF token
	stateMu    sync.Mutex          // guards authStates
	authStates map[string]struct{} // outstanding single-use login states
}

// NewDashboard creates a new dashboard server.
func NewDashboard(cfg *Config, proxy *Proxy) *Dashboard {
	d := &Dashboard{cfg: cfg, proxy: proxy, shutdown: make(chan struct{}), csrfToken: newCSRFToken()}
	mux := http.NewServeMux()
	mux.HandleFunc("/", d.handleIndex)
	mux.HandleFunc("/setup", d.handleSetup)
	mux.HandleFunc("/proxy.pac", d.handlePAC)
	mux.HandleFunc("/api/health", d.handleHealth)
	mux.HandleFunc("/api/shutdown", d.handleShutdown)
	mux.HandleFunc("/api/status", d.handleStatus)
	mux.HandleFunc("/api/mode", d.handleMode)
	mux.HandleFunc("/api/enroll", d.handleEnroll)
	mux.HandleFunc("/api/login", d.handleLogin)
	mux.HandleFunc("/api/selfserve-login", d.handleSelfServeLogin)
	mux.HandleFunc("/api/logout", d.handleLogout)
	mux.HandleFunc("/api/requests", d.handleRequests)
	mux.HandleFunc("/api/stats/providers", d.handleProviderStats)
	mux.HandleFunc("/api/stats/timeline", d.handleTimeline)
	mux.HandleFunc("/api/connect-gateway", d.handleConnectGateway)
	mux.HandleFunc("/api/proxy-env", d.handleProxyEnv)
	mux.HandleFunc("/api/tls-inspect", d.handleTLSInspect)
	mux.HandleFunc("/api/gateway-url", d.handleGatewayURL)
	mux.HandleFunc("/api/firebase-config", d.handleFirebaseConfig)
	mux.HandleFunc("/api/policies", d.handlePolicies)
	mux.HandleFunc("/api/update-dismiss", d.handleUpdateDismiss)
	mux.HandleFunc("/auth/callback", d.handleAuthCallback)
	d.server = &http.Server{
		Addr:              safeDashboardListenAddr(cfg.DashboardAddr),
		Handler:           d.withLocalDashboardSecurity(withDashCORS(mux)),
		ReadHeaderTimeout: 5 * time.Second,
	}
	return d
}

// Start begins serving. Blocks until shut down.
func (d *Dashboard) Start() error {
	slog.Info("dashboard_listening", "addr", d.cfg.DashboardAddr)
	err := d.server.ListenAndServe()
	if err == http.ErrServerClosed {
		return nil
	}
	return err
}

// Shutdown gracefully stops the dashboard.
func (d *Dashboard) Shutdown(ctx context.Context) error {
	return d.server.Shutdown(ctx)
}

func withDashCORS(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type")
		w.Header().Set("Access-Control-Allow-Methods", "GET,POST,OPTIONS")
		if r.Method == http.MethodOptions {
			w.WriteHeader(204)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// ShutdownCh returns a channel that is closed when /api/shutdown is called.
func (d *Dashboard) ShutdownCh() <-chan struct{} { return d.shutdown }

func (d *Dashboard) handleShutdown(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", 405)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]bool{"ok": true})
	// Signal main goroutine to begin graceful shutdown.
	select {
	case <-d.shutdown:
	default:
		close(d.shutdown)
	}
}

func (d *Dashboard) handleHealth(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{
		"status":  "ok",
		"version": version,
		"uptime":  int64(d.proxy.Uptime().Seconds()),
	})
}

func (d *Dashboard) handleIndex(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	// First run: redirect to setup wizard (skip for guest mode).
	if !d.cfg.Authenticated() && !d.cfg.IsGuest() && d.cfg.GetMode() == "" {
		http.Redirect(w, r, "/setup", http.StatusFound)
		return
	}
	_, _ = w.Write(dashboardHTML)
}

func (d *Dashboard) handleSetup(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(setupHTML)
}

// statusResponse is the JSON shape for GET /api/status.
type statusResponse struct {
	Mode             string        `json:"mode"`
	Enrolled         bool          `json:"enrolled"`
	Authenticated    bool          `json:"authenticated"`
	Email            string        `json:"email,omitempty"`
	TenantURL        string        `json:"tenant_url,omitempty"`
	GatewayURL       string        `json:"gateway_url,omitempty"`
	AppID            string        `json:"app_id,omitempty"`
	ProxyAddr        string        `json:"proxy_addr"`
	ProxyActive      bool          `json:"proxy_active"`
	GatewayConnected bool          `json:"gateway_connected"`
	SystemProxySet   bool          `json:"system_proxy_set"`
	TLSInspect       bool          `json:"tls_inspect"`
	TLSTrusted       bool          `json:"tls_trusted"`
	UptimeSeconds    int64         `json:"uptime_seconds"`
	Stats            ProxySnapshot `json:"stats"`
	Version          string        `json:"version"`
	EnforcementOn    bool          `json:"enforcement_on"`
	ActivePolicies   int           `json:"active_policies"`
	UpdateAvailable  bool          `json:"update_available"`
	LatestVersion    string        `json:"latest_version,omitempty"`
	UpdateNotes      string        `json:"update_notes,omitempty"`
	UpdateURL        string        `json:"update_url,omitempty"`
}

func (d *Dashboard) handleStatus(w http.ResponseWriter, r *http.Request) {
	snap := d.cfg.Snapshot()
	resp := statusResponse{
		Mode:             snap.Mode,
		Enrolled:         d.cfg.Enrolled(),
		Authenticated:    snap.AuthToken != "",
		Email:            snap.Email,
		TenantURL:        snap.TenantURL,
		GatewayURL:       snap.GatewayURL,
		AppID:            snap.AppID,
		ProxyAddr:        d.cfg.ProxyAddr,
		ProxyActive:      true,
		GatewayConnected: d.cfg.ProxyTarget() != "",
		SystemProxySet:   isSystemProxySet(d.cfg.ProxyAddr),
		TLSInspect:       d.proxy.TLSEnabled(),
		TLSTrusted:       isCATrusted(),
		UptimeSeconds:    int64(d.proxy.Uptime().Seconds()),
		Stats:            d.proxy.stats.Snapshot(),
		Version:          version,
		EnforcementOn:    d.proxy.Enforcer() != nil,
		ActivePolicies:   countActivePolicies(d.proxy.Enforcer()),
	}
	if u := d.proxy.Update(); u != nil && u.Available && u.Latest != d.cfg.DismissedVer() {
		resp.UpdateAvailable = true
		resp.LatestVersion = u.Latest
		resp.UpdateNotes = u.Notes
		resp.UpdateURL = u.DownloadURL
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(resp)
}

// handleMode sets the client mode: "selfserve" or "org".
func (d *Dashboard) handleMode(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", 405)
		return
	}
	var body struct {
		Mode string `json:"mode"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "bad json")
		return
	}
	if body.Mode != "selfserve" && body.Mode != "org" && body.Mode != "guest" {
		writeErr(w, 400, "mode must be 'selfserve', 'org', or 'guest'")
		return
	}
	d.cfg.SetMode(body.Mode)
	if err := d.cfg.Save(); err != nil {
		writeErr(w, 500, "failed to save config: "+err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]bool{"ok": true})
}

func (d *Dashboard) handleEnroll(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", 405)
		return
	}
	var body struct {
		TenantURL string `json:"tenant_url"`
		AppID     string `json:"app_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "bad json")
		return
	}
	if body.TenantURL == "" || body.AppID == "" {
		writeErr(w, 400, "tenant_url and app_id are required")
		return
	}

	d.cfg.SetEnrollment(body.TenantURL, body.AppID)

	// Enroll gathers device info, sends it to the server, and receives
	// auth + refresh tokens. No separate browser login step is needed.
	if err := Enroll(d.cfg); err != nil {
		writeErr(w, 502, err.Error())
		return
	}
	// Auto-upgrade to org on successful enrollment.
	if d.cfg.GetMode() != "org" {
		d.cfg.SetMode("org")
	}
	if err := d.cfg.Save(); err != nil {
		writeErr(w, 500, "failed to save config: "+err.Error())
		return
	}
	// Start policy enforcer if not already running.
	if d.proxy.Enforcer() == nil {
		enforcer := NewPolicyEnforcer(d.cfg)
		d.proxy.SetEnforcer(enforcer)
		enforcer.Start()
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{
		"ok":            true,
		"authenticated": d.cfg.Authenticated(),
		"email":         d.cfg.GetEmail(),
	})
}

// handleLogin triggers org-mode login via the gateway.
func (d *Dashboard) handleLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", 405)
		return
	}
	if !d.cfg.Enrolled() {
		writeErr(w, 400, "not enrolled — configure Tenant URL and App ID first")
		return
	}
	if err := LoginViaGateway(d.cfg, d.issueAuthState()); err != nil {
		writeErr(w, 500, "failed to open browser: "+err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]bool{"ok": true})
}

// handleSelfServeLogin triggers self-serve Firebase login.
func (d *Dashboard) handleSelfServeLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", 405)
		return
	}
	if err := LoginSelfServe(d.cfg, d.issueAuthState()); err != nil {
		writeErr(w, 500, "failed to open browser: "+err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]bool{"ok": true})
}

// handleLogout clears auth state and resets to mode selection.
func (d *Dashboard) handleLogout(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", 405)
		return
	}
	d.cfg.ClearSession()
	if err := d.cfg.Save(); err != nil {
		writeErr(w, 500, "failed to save config: "+err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]bool{"ok": true})
}

// handleRequests returns recent proxy request log entries.
func (d *Dashboard) handleRequests(w http.ResponseWriter, r *http.Request) {
	entries := d.proxy.RecentRequests(100)
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(entries)
}

// handleProviderStats returns per-provider usage breakdown.
func (d *Dashboard) handleProviderStats(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(d.proxy.ProviderBreakdown())
}

// handleTimeline returns 24 hourly buckets of AI request volume.
func (d *Dashboard) handleTimeline(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(d.proxy.TimelineBuckets())
}

// handleProxyEnv enables or disables system-level HTTPS_PROXY env var.
func (d *Dashboard) handleProxyEnv(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]bool{"enabled": isSystemProxySet(d.cfg.ProxyAddr)})
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", 405)
		return
	}
	var body struct {
		Enable bool `json:"enable"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "bad json")
		return
	}
	if body.Enable {
		var caCertPath string
		if d.proxy.TLSEnabled() {
			caCertPath = d.proxy.ca.CertPath()
		}
		if err := setSystemProxy(d.cfg.ProxyAddr, d.cfg.DashboardAddr, caCertPath); err != nil {
			writeErr(w, 500, "failed to set proxy: "+err.Error())
			return
		}
	} else {
		if err := clearSystemProxy(d.cfg.ProxyAddr); err != nil {
			writeErr(w, 500, "failed to clear proxy: "+err.Error())
			return
		}
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]bool{"ok": true, "enabled": body.Enable})
}

// handlePAC serves the proxy auto-config that routes ONLY AI hosts through the
// local proxy and sends everything else DIRECT. WinINET fetches this from the
// AutoConfigURL set by setSystemProxy. It is intentionally unauthenticated and
// contains no secrets — the OS must be able to fetch it without a session.
func (d *Dashboard) handlePAC(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/x-ns-proxy-autoconfig")
	w.Header().Set("Cache-Control", "no-store")
	io.WriteString(w, pacScript(d.cfg.ProxyAddr))
}

// handleTLSInspect reports TLS inspection status. POST with {"action":"install"}
// installs the CA into the user's trust store.
func (d *Dashboard) handleTLSInspect(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{
			"enabled": d.proxy.TLSEnabled(),
			"trusted": isCATrusted(),
		})
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", 405)
		return
	}
	var body struct {
		Action string `json:"action"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "bad json")
		return
	}
	switch body.Action {
	case "install":
		if !d.proxy.TLSEnabled() {
			writeErr(w, 400, "TLS inspection CA not available")
			return
		}
		if err := installCATrust(d.proxy.ca.CertPath()); err != nil {
			writeErr(w, 500, "failed to install CA: "+err.Error())
			return
		}
	case "remove":
		if err := removeCATrust(); err != nil {
			writeErr(w, 500, "failed to remove CA: "+err.Error())
			return
		}
	default:
		writeErr(w, 400, "action must be 'install' or 'remove'")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{"ok": true, "trusted": isCATrusted()})
}

// handleConnectGateway allows self-serve users to connect to a gateway.
func (d *Dashboard) handleConnectGateway(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", 405)
		return
	}
	var body struct {
		TenantURL string `json:"tenant_url"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "bad json")
		return
	}
	if body.TenantURL == "" {
		writeErr(w, 400, "tenant_url is required")
		return
	}
	d.cfg.SetTenantURL(strings.TrimRight(body.TenantURL, "/"))
	if err := d.cfg.Save(); err != nil {
		writeErr(w, 500, "failed to save config: "+err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]bool{"ok": true})
}

// handleFirebaseConfig serves Firebase config for inline auth.
// Tries to fetch from the configured gateway; falls back to empty.
func (d *Dashboard) handleFirebaseConfig(w http.ResponseWriter, r *http.Request) {
	gw := d.cfg.GetGatewayURL()
	if gw != "" {
		// Try fetching from gateway.
		client := &http.Client{Timeout: 5 * time.Second}
		resp, err := client.Get(gw + "/api/auth/config")
		if err == nil {
			defer resp.Body.Close()
			if resp.StatusCode == 200 {
				w.Header().Set("Content-Type", "application/json")
				io.Copy(w, resp.Body)
				return
			}
		}
	}
	// Serve empty — wizard will show an error if no config available.
	w.Header().Set("Content-Type", "application/json")
	w.Write([]byte(`{}`))
}

// handleGatewayURL sets the gateway URL for self-serve mode auth.
func (d *Dashboard) handleGatewayURL(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", 405)
		return
	}
	var body struct {
		GatewayURL string `json:"gateway_url"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "bad json")
		return
	}
	if body.GatewayURL == "" {
		writeErr(w, 400, "gateway_url is required")
		return
	}
	d.cfg.SetGatewayURL(strings.TrimRight(body.GatewayURL, "/"))
	if err := d.cfg.Save(); err != nil {
		writeErr(w, 500, "failed to save config: "+err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]bool{"ok": true})
}

// handleAuthCallback receives the redirect from the gateway after Firebase
// login. The gateway appends ?token=<firebase_id_token>&email=<email> to the callback URL.
func (d *Dashboard) handleAuthCallback(w http.ResponseWriter, r *http.Request) {
	// Single-use state guards the callback against CSRF/replay: only a state
	// this dashboard issued (via the login redirect) and has not yet consumed
	// is accepted.
	if !d.consumeAuthState(r.URL.Query().Get("state")) {
		http.Error(w, "invalid or missing state", http.StatusBadRequest)
		return
	}
	token := r.URL.Query().Get("token")
	email := r.URL.Query().Get("email")
	if token == "" {
		writeCallbackError(w, "No token received", "The sign-in didn't return a token. Please try again from the dashboard.", d.cfg.DashboardAddr)
		return
	}

	if d.cfg.IsSelfServe() {
		// Self-serve: store Firebase token + email directly.
		d.cfg.SetAuth(token, "", email)
		if err := d.cfg.Save(); err != nil {
			slog.Error("selfserve_auth_save_failed", "err", err)
			writeCallbackError(w, "Failed to save credentials", err.Error(), d.cfg.DashboardAddr)
			return
		}
		slog.Info("selfserve_authenticated", "email", email)
	} else {
		// Org mode: exchange Firebase token for WCF auth token.
		if err := ExchangeToken(d.cfg, token); err != nil {
			slog.Error("token_exchange_failed", "err", err)
			writeCallbackError(w, "Authentication failed", err.Error(), d.cfg.DashboardAddr)
			return
		}
		slog.Info("org_authenticated", "email", d.cfg.GetEmail())
	}

	dashURL := "http://" + d.cfg.DashboardAddr

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Write([]byte(`<!DOCTYPE html>
<html><head>
<meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Authenticated — WCF Client</title>
<style>
  :root { --bg: #faf9f5; --surface: #fff; --text: #1a1a1a; --text-2: #5F5E5A; --text-3: #888780; --border: rgba(0,0,0,0.06); --accent: #1a1a1a; --success: #1D9E75; --radius: 12px; --font: -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif; }
  @media (prefers-color-scheme:dark) { :root { --bg:#161614; --surface:#1f1f1c; --text:#f5f4ef; --text-2:#b4b2a9; --text-3:#888780; --border:rgba(255,255,255,0.06); --accent:#f5f4ef; } }
  * { box-sizing:border-box; margin:0; }
  body { font-family:var(--font); background:var(--bg); color:var(--text); display:flex; align-items:center; justify-content:center; min-height:100vh; padding:24px; }
  .card { background:var(--surface); border:0.5px solid var(--border); border-radius:var(--radius); padding:40px; max-width:420px; width:100%; text-align:center; box-shadow:0 4px 12px rgba(0,0,0,0.06); }
  .icon { width:56px; height:56px; border-radius:50%; background:var(--success); display:inline-flex; align-items:center; justify-content:center; margin-bottom:16px; }
  .icon svg { width:28px; height:28px; color:#fff; }
  h1 { font-size:20px; font-weight:600; margin-bottom:6px; }
  .sub { font-size:14px; color:var(--text-2); margin-bottom:24px; line-height:1.5; }
  .email { display:inline-block; font-size:13px; color:var(--text-3); background:var(--bg); border:0.5px solid var(--border); border-radius:6px; padding:4px 12px; margin-bottom:20px; }
  .btn { display:inline-flex; align-items:center; justify-content:center; gap:8px; height:44px; padding:0 24px; background:var(--accent); color:var(--bg); border:none; border-radius:8px; font-size:14px; font-weight:500; font-family:var(--font); cursor:pointer; text-decoration:none; transition:opacity .15s; width:100%; }
  .btn:hover { opacity:0.85; }
  .hint { font-size:12px; color:var(--text-3); margin-top:16px; line-height:1.5; }
</style>
</head>
<body>
<div class="card">
  <div class="icon"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round"><polyline points="20 6 9 17 4 12"/></svg></div>
  <h1>You're signed in</h1>
  <div class="sub">WebCook Firewall is ready to protect your AI traffic.</div>
  <div class="email">` + template.HTMLEscapeString(email) + `</div>
  <a class="btn" href="` + dashURL + `">Open Dashboard</a>
  <div class="hint">This window will close automatically. If it doesn't, click the button above or return to the WCF Client.</div>
</div>
<script>
  // Try to close after a short delay to let the user see the success state.
  // If the window was opened by the setup wizard, it will close.
  // If not (manual navigation), the button provides a fallback.
  setTimeout(function() { try { window.close(); } catch(e) {} }, 2000);
</script>
</body></html>`))
}

func writeCallbackError(w http.ResponseWriter, title, detail, dashAddr string) {
	dashURL := "http://" + dashAddr
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Write([]byte(`<!DOCTYPE html>
<html><head>
<meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Error — WCF Client</title>
<style>
  :root { --bg:#faf9f5; --surface:#fff; --text:#1a1a1a; --text-2:#5F5E5A; --text-3:#888780; --border:rgba(0,0,0,0.06); --accent:#1a1a1a; --danger:#C9372C; --radius:12px; --font:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif; }
  @media (prefers-color-scheme:dark) { :root { --bg:#161614; --surface:#1f1f1c; --text:#f5f4ef; --text-2:#b4b2a9; --text-3:#888780; --border:rgba(255,255,255,0.06); --accent:#f5f4ef; } }
  * { box-sizing:border-box; margin:0; }
  body { font-family:var(--font); background:var(--bg); color:var(--text); display:flex; align-items:center; justify-content:center; min-height:100vh; padding:24px; }
  .card { background:var(--surface); border:0.5px solid var(--border); border-radius:var(--radius); padding:40px; max-width:420px; width:100%; text-align:center; box-shadow:0 4px 12px rgba(0,0,0,0.06); }
  .icon { width:56px; height:56px; border-radius:50%; background:var(--danger); display:inline-flex; align-items:center; justify-content:center; margin-bottom:16px; }
  .icon svg { width:28px; height:28px; color:#fff; }
  h1 { font-size:20px; font-weight:600; margin-bottom:6px; }
  .sub { font-size:14px; color:var(--text-2); margin-bottom:24px; line-height:1.5; }
  .detail { font-size:12px; color:var(--text-3); background:var(--bg); border:0.5px solid var(--border); border-radius:6px; padding:8px 12px; margin-bottom:20px; word-break:break-word; }
  .btn { display:inline-flex; align-items:center; justify-content:center; height:44px; padding:0 24px; background:var(--accent); color:var(--bg); border:none; border-radius:8px; font-size:14px; font-weight:500; font-family:var(--font); cursor:pointer; text-decoration:none; transition:opacity .15s; width:100%; }
  .btn:hover { opacity:0.85; }
</style>
</head>
<body>
<div class="card">
  <div class="icon"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg></div>
  <h1>` + template.HTMLEscapeString(title) + `</h1>
  <div class="sub">Something went wrong during sign-in.</div>
  <div class="detail">` + template.HTMLEscapeString(detail) + `</div>
  <a class="btn" href="` + dashURL + `/setup">Try Again</a>
</div>
</body></html>`))
}

// handleUpdateDismiss records the update version the user dismissed so the banner
// stops showing until a newer version is published.
func (d *Dashboard) handleUpdateDismiss(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", 405)
		return
	}
	var body struct {
		Version string `json:"version"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "bad json")
		return
	}
	d.cfg.SetDismissedVer(body.Version)
	if err := d.cfg.Save(); err != nil {
		writeErr(w, 500, "failed to save config: "+err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]bool{"ok": true})
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

func countActivePolicies(e *PolicyEnforcer) int {
	if e == nil {
		return 0
	}
	count := 0
	for _, r := range e.Policies() {
		if r.Mode == "block" {
			count++
		}
	}
	return count
}

// handlePolicies returns the currently active enforcement policies (roles).
func (d *Dashboard) handlePolicies(w http.ResponseWriter, r *http.Request) {
	var roles []ClientRole
	enf := d.proxy.Enforcer()
	if enf != nil {
		roles = enf.Policies()
	}
	if roles == nil {
		roles = []ClientRole{}
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{
		"policies":       roles,
		"enforcement_on": enf != nil,
	})
}
