// dashboard.go — embedded web dashboard for WCF Client.
package main

import (
	"context"
	_ "embed"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"strings"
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
}

// NewDashboard creates a new dashboard server.
func NewDashboard(cfg *Config, proxy *Proxy) *Dashboard {
	d := &Dashboard{cfg: cfg, proxy: proxy, shutdown: make(chan struct{})}
	mux := http.NewServeMux()
	mux.HandleFunc("/", d.handleIndex)
	mux.HandleFunc("/setup", d.handleSetup)
	mux.HandleFunc("/api/health", d.handleHealth)
	mux.HandleFunc("/api/shutdown", d.handleShutdown)
	mux.HandleFunc("/api/status", d.handleStatus)
	mux.HandleFunc("/api/mode", d.handleMode)
	mux.HandleFunc("/api/enroll", d.handleEnroll)
	mux.HandleFunc("/api/login", d.handleLogin)
	mux.HandleFunc("/api/selfserve-login", d.handleSelfServeLogin)
	mux.HandleFunc("/api/logout", d.handleLogout)
	mux.HandleFunc("/api/requests", d.handleRequests)
	mux.HandleFunc("/api/connect-gateway", d.handleConnectGateway)
	mux.HandleFunc("/api/gateway-url", d.handleGatewayURL)
	mux.HandleFunc("/api/firebase-config", d.handleFirebaseConfig)
	mux.HandleFunc("/auth/callback", d.handleAuthCallback)
	d.server = &http.Server{
		Addr:              cfg.DashboardAddr,
		Handler:           withDashCORS(mux),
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
	if !d.cfg.Authenticated() && !d.cfg.IsGuest() && d.cfg.Mode == "" {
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
	Mode          string        `json:"mode"`
	Enrolled      bool          `json:"enrolled"`
	Authenticated bool          `json:"authenticated"`
	Email         string        `json:"email,omitempty"`
	TenantURL     string        `json:"tenant_url,omitempty"`
	GatewayURL    string        `json:"gateway_url,omitempty"`
	AppID         string        `json:"app_id,omitempty"`
	ProxyAddr     string        `json:"proxy_addr"`
	ProxyActive   bool          `json:"proxy_active"`
	UptimeSeconds int64         `json:"uptime_seconds"`
	Stats         ProxySnapshot `json:"stats"`
	Version       string        `json:"version"`
}

func (d *Dashboard) handleStatus(w http.ResponseWriter, r *http.Request) {
	resp := statusResponse{
		Mode:          d.cfg.Mode,
		Enrolled:      d.cfg.Enrolled(),
		Authenticated: d.cfg.Authenticated(),
		Email:         d.cfg.Email,
		TenantURL:     d.cfg.TenantURL,
		GatewayURL:    d.cfg.GatewayURL,
		AppID:         d.cfg.AppID,
		ProxyAddr:     d.cfg.ProxyAddr,
		ProxyActive:   true,
		UptimeSeconds: int64(d.proxy.Uptime().Seconds()),
		Stats:         d.proxy.stats.Snapshot(),
		Version:       version,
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
	d.cfg.Mode = body.Mode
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

	d.cfg.TenantURL = body.TenantURL
	d.cfg.AppID = body.AppID

	// Enroll gathers device info, sends it to the server, and receives
	// auth + refresh tokens. No separate browser login step is needed.
	if err := Enroll(d.cfg); err != nil {
		writeErr(w, 502, err.Error())
		return
	}
	if err := d.cfg.Save(); err != nil {
		writeErr(w, 500, "failed to save config: "+err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{
		"ok":            true,
		"authenticated": d.cfg.Authenticated(),
		"email":         d.cfg.Email,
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
	if err := LoginViaGateway(d.cfg); err != nil {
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
	if err := LoginSelfServe(d.cfg); err != nil {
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
	d.cfg.AuthToken = ""
	d.cfg.RefreshToken = ""
	d.cfg.Email = ""
	d.cfg.Mode = ""
	if err := d.cfg.Save(); err != nil {
		writeErr(w, 500, "failed to save config: "+err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]bool{"ok": true})
}

// handleRequests returns recent proxy request log entries.
func (d *Dashboard) handleRequests(w http.ResponseWriter, r *http.Request) {
	entries := d.proxy.RecentRequests(30)
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(entries)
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
	d.cfg.TenantURL = strings.TrimRight(body.TenantURL, "/")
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
	gw := d.cfg.GatewayURL
	if gw != "" {
		// Try fetching from gateway.
		client := &http.Client{Timeout: 5 * time.Second}
		resp, err := client.Get(gw + "/api/auth/config")
		if err == nil && resp.StatusCode == 200 {
			defer resp.Body.Close()
			w.Header().Set("Content-Type", "application/json")
			io.Copy(w, resp.Body)
			return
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
	d.cfg.GatewayURL = strings.TrimRight(body.GatewayURL, "/")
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
	token := r.URL.Query().Get("token")
	email := r.URL.Query().Get("email")
	if token == "" {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write([]byte(`<html><body><h3>Authentication failed</h3><p>No token received. Please try again.</p></body></html>`))
		return
	}

	if d.cfg.IsSelfServe() {
		// Self-serve: store Firebase token + email directly.
		d.cfg.AuthToken = token
		d.cfg.Email = email
		if err := d.cfg.Save(); err != nil {
			slog.Error("selfserve_auth_save_failed", "err", err)
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Write([]byte(`<html><body><h3>Failed to save credentials</h3><p>` + err.Error() + `</p></body></html>`))
			return
		}
		slog.Info("selfserve_authenticated", "email", email)
	} else {
		// Org mode: exchange Firebase token for WCF auth token.
		if err := ExchangeToken(d.cfg, token); err != nil {
			slog.Error("token_exchange_failed", "err", err)
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Write([]byte(`<html><body><h3>Authentication failed</h3><p>` + err.Error() + `</p></body></html>`))
			return
		}
		slog.Info("org_authenticated", "email", d.cfg.Email)
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Write([]byte(`<html><body><script>window.close();</script><h3>Authenticated!</h3><p>You can close this window and return to the WCF Client dashboard.</p></body></html>`))
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(map[string]string{"error": msg})
}
