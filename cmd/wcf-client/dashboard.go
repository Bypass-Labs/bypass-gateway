// dashboard.go — embedded web dashboard for WCF Client.
package main

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"html/template"
	"io"
	"log/slog"
	"net/http"
	"runtime"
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
	routingMu  sync.Mutex          // serializes proxy and trust-store mutations
}

// NewDashboard creates a new dashboard server.
func NewDashboard(cfg *Config, proxy *Proxy) *Dashboard {
	snap := cfg.Snapshot()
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
	mux.HandleFunc("/api/proxy-env", d.handleProxyEnv)
	mux.HandleFunc("/api/tls-inspect", d.handleTLSInspect)
	mux.HandleFunc("/api/gateway-url", d.handleGatewayURL)
	mux.HandleFunc("/api/firebase-config", d.handleFirebaseConfig)
	mux.HandleFunc("/api/policies", d.handlePolicies)
	mux.HandleFunc("/api/update-dismiss", d.handleUpdateDismiss)
	mux.HandleFunc("/auth/callback", d.handleAuthCallback)
	d.server = &http.Server{
		Addr:              safeDashboardListenAddr(snap.DashboardAddr),
		Handler:           withDashboardRequestLimits(d.withLocalDashboardSecurity(withDashCORS(mux))),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}
	return d
}

const maxDashboardRequestBodyBytes int64 = 64 << 10

func withDashboardRequestLimits(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Body != nil && r.Body != http.NoBody {
			r.Body = http.MaxBytesReader(w, r.Body, maxDashboardRequestBodyBytes)
		}
		next.ServeHTTP(w, r)
	})
}

func decodeDashboardJSON(r *http.Request, dst any) error {
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		if err == nil {
			return io.ErrUnexpectedEOF
		}
		return err
	}
	return nil
}

// Start begins serving. Blocks until shut down.
func (d *Dashboard) Start() error {
	slog.Info("dashboard_listening", "addr", d.server.Addr)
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
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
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
	snap := d.cfg.Snapshot()
	if snap.AuthToken == "" && snap.Mode == "" {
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
	Mode             string           `json:"mode"`
	Enrolled         bool             `json:"enrolled"`
	Authenticated    bool             `json:"authenticated"`
	Email            string           `json:"email,omitempty"`
	TenantURL        string           `json:"tenant_url,omitempty"`
	GatewayURL       string           `json:"gateway_url,omitempty"`
	AppID            string           `json:"app_id,omitempty"`
	ProxyAddr        string           `json:"proxy_addr"`
	ProxyActive      bool             `json:"proxy_active"`
	GatewayConnected bool             `json:"gateway_connected"`
	SystemProxySet   bool             `json:"system_proxy_set"`
	SystemProxyAuto  bool             `json:"system_proxy_auto_supported"`
	RoutingState     string           `json:"routing_state"`
	RoutingCode      string           `json:"routing_code"`
	RoutingDetail    string           `json:"routing_detail"`
	RoutingPartial   bool             `json:"routing_partial"`
	TLSInspect       bool             `json:"tls_inspect"`
	TLSTrusted       bool             `json:"tls_trusted"`
	TLSInspectError  string           `json:"tls_inspection_error,omitempty"`
	CACertPath       string           `json:"ca_cert_path,omitempty"`
	UptimeSeconds    int64            `json:"uptime_seconds"`
	Stats            ProxySnapshot    `json:"stats"`
	Version          string           `json:"version"`
	Platform         string           `json:"platform"`
	EnforcementOn    bool             `json:"enforcement_on"`
	PolicySyncReady  bool             `json:"policy_sync_ready"`
	EnforcementReady bool             `json:"enforcement_ready"`
	PolicySyncError  string           `json:"policy_sync_error,omitempty"`
	PolicySyncedAt   string           `json:"policy_synced_at,omitempty"`
	PolicyVersion    string           `json:"policy_version,omitempty"`
	BundleVersion    string           `json:"bundle_version,omitempty"`
	PolicySource     string           `json:"policy_source,omitempty"`
	ActivePolicies   int              `json:"active_policies"`
	RoleQuota        *roleQuotaStatus `json:"role_quota,omitempty"`
	UpdateAvailable  bool             `json:"update_available"`
	LatestVersion    string           `json:"latest_version,omitempty"`
	UpdateNotes      string           `json:"update_notes,omitempty"`
	UpdateURL        string           `json:"update_url,omitempty"`
}

func (d *Dashboard) handleStatus(w http.ResponseWriter, r *http.Request) {
	snap := d.cfg.Snapshot()
	enforcer := d.proxy.Enforcer()
	var policyStatus PolicyEnforcerStatus
	if enforcer != nil {
		policyStatus = enforcer.Status()
	}
	routing := inspectSystemProxy(snap.ProxyAddr, snap.DashboardAddr)
	systemProxySet := routing.Ready
	tlsInspect := d.proxy.TLSEnabled()
	caCertPath := localCACertPath()
	if d.proxy.ca != nil {
		caCertPath = d.proxy.ca.CertPath()
	}
	tlsTrusted := isCATrusted(caCertPath)
	policySyncReady := enforcer != nil && policyStatus.Ready
	resp := statusResponse{
		Mode:             snap.Mode,
		Enrolled:         snap.Enrolled(),
		Authenticated:    snap.AuthToken != "",
		Email:            snap.Email,
		TenantURL:        snap.TenantURL,
		GatewayURL:       snap.GatewayURL,
		AppID:            snap.AppID,
		ProxyAddr:        snap.ProxyAddr,
		ProxyActive:      true,
		GatewayConnected: snap.Mode == "org" && snap.AuthToken != "" && policySyncReady,
		SystemProxySet:   systemProxySet,
		SystemProxyAuto:  systemProxySupported(),
		RoutingState:     string(routing.State),
		RoutingCode:      routing.Code,
		RoutingDetail:    routing.Detail,
		RoutingPartial:   routing.Partial,
		TLSInspect:       tlsInspect,
		TLSTrusted:       tlsTrusted,
		TLSInspectError:  d.proxy.TLSInitializationError(),
		UptimeSeconds:    int64(d.proxy.Uptime().Seconds()),
		Stats:            d.proxy.stats.Snapshot(),
		Version:          version,
		Platform:         runtime.GOOS,
		EnforcementOn:    enforcer != nil,
		PolicySyncReady:  policySyncReady,
		EnforcementReady: protectionReady(policySyncReady, tlsInspect, tlsTrusted, systemProxySet),
		PolicySyncError:  policyStatus.SyncError,
		PolicyVersion:    policyStatus.PolicyVersion,
		BundleVersion:    policyStatus.BundleVersion,
		PolicySource:     policyStatus.PolicySource,
		ActivePolicies:   countActivePolicies(enforcer),
	}
	if !policyStatus.LastSyncedAt.IsZero() {
		resp.PolicySyncedAt = policyStatus.LastSyncedAt.UTC().Format(time.RFC3339)
	}
	if enforcer != nil {
		if quota := enforcer.EffectiveRoleQuota(); quota.Role != "" {
			status := d.proxy.quota.Status(snap, quota, time.Now())
			resp.RoleQuota = &status
		}
	}
	if d.proxy.ca != nil {
		resp.CACertPath = d.proxy.ca.CertPath()
	}
	if u := d.proxy.Update(); u != nil && u.Available && u.Latest != snap.DismissedVersion {
		resp.UpdateAvailable = true
		resp.LatestVersion = u.Latest
		resp.UpdateNotes = u.Notes
		resp.UpdateURL = u.DownloadURL
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(resp)
}

func protectionReady(policyReady, tlsInspect, tlsTrusted, routingReady bool) bool {
	return policyReady && tlsInspect && tlsTrusted && routingReady
}

// handleMode sets the client mode: "selfserve" or "org".
func (d *Dashboard) handleMode(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var body struct {
		Mode string `json:"mode"`
	}
	if err := decodeDashboardJSON(r, &body); err != nil {
		writeErr(w, 400, "bad json")
		return
	}
	if body.Mode != "selfserve" && body.Mode != "org" && body.Mode != "guest" {
		writeErr(w, 400, "mode must be 'selfserve', 'org', or 'guest'")
		return
	}
	previous := d.cfg.Snapshot()
	d.cfg.SelectMode(body.Mode)
	if err := d.cfg.Save(); err != nil {
		d.cfg.Restore(previous)
		writeErr(w, 500, "failed to save config: "+err.Error())
		return
	}
	if body.Mode != "org" {
		d.proxy.ClearEnforcer()
		if err := removeClientPolicyBundle(d.cfg); err != nil {
			slog.Warn("policy_cache_remove_failed", "reason", "mode_change", "err", err)
		}
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]bool{"ok": true})
}

func (d *Dashboard) handleEnroll(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var body struct {
		TenantURL string `json:"tenant_url"`
		AppID     string `json:"app_id"`
	}
	if err := decodeDashboardJSON(r, &body); err != nil {
		writeErr(w, 400, "bad json")
		return
	}
	if body.TenantURL == "" || body.AppID == "" {
		writeErr(w, 400, "tenant_url and app_id are required")
		return
	}
	tenantURL, err := normalizeRemoteGatewayURL(body.TenantURL)
	if err != nil {
		writeEnrollmentDashboardError(w,
			newEnrollmentFailure("invalid_url", enrollmentURLAdvice(err), "", 0, false))
		return
	}

	// Enroll gathers device info, sends it to the server, and receives
	// auth + refresh tokens. No separate browser login step is needed.
	result, err := requestEnrollment(d.cfg, tenantURL, body.AppID)
	if err != nil {
		writeEnrollmentDashboardError(w, err)
		return
	}
	previous := d.cfg.Snapshot()
	// Publish an unsynchronized enforcer before changing the shared tenant. It
	// fails closed while the new configuration is persisted and prevents either
	// the previous tenant's rules or a nil-enforcer window from being used.
	pendingEnforcer := NewPolicyEnforcer(d.cfg)
	d.proxy.SetEnforcer(pendingEnforcer)
	d.cfg.CompleteOrgEnrollment(tenantURL, result.ProjectID, body.AppID, result.AuthToken, result.RefreshToken, result.Email)
	if err := d.cfg.Save(); err != nil {
		d.cfg.Restore(previous)
		if previous.Mode == "org" && previous.Enrolled() {
			recoveryEnforcer := NewPolicyEnforcer(d.cfg)
			if restoreErr := recoveryEnforcer.RestoreLastKnownGood(); restoreErr != nil && !errors.Is(restoreErr, errNoPersistedPolicyBundle) {
				slog.Warn("policy_cache_restore_failed", "reason", "enrollment_rollback", "err", restoreErr)
			}
			d.proxy.SetEnforcer(recoveryEnforcer)
			goSafe("policy_recovery", recoveryEnforcer.Start)
		} else {
			d.proxy.ClearEnforcer()
		}
		writeErr(w, 500, "failed to save config: "+err.Error())
		return
	}
	if err := removeClientPolicyBundle(d.cfg); err != nil {
		slog.Warn("policy_cache_remove_failed", "reason", "new_enrollment", "err", err)
	}
	pendingEnforcer.Start()
	snap := d.cfg.Snapshot()
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{
		"ok":              true,
		"authenticated":   snap.AuthToken != "",
		"email":           snap.Email,
		"schema_version":  result.SchemaVersion,
		"gateway_version": result.GatewayVersion,
		"correlation_id":  result.CorrelationID,
	})
}

func writeEnrollmentDashboardError(w http.ResponseWriter, err error) {
	failure := &enrollmentFailure{
		Code:      "enrollment_failed",
		Advice:    "enrollment could not be completed; verify the Tenant URL and App ID, then retry",
		Retryable: true,
	}
	var typed *enrollmentFailure
	if errors.As(err, &typed) && typed != nil {
		failure = typed
	}
	status := http.StatusBadGateway
	if failure.HTTPStatus >= http.StatusBadRequest && failure.HTTPStatus < http.StatusInternalServerError {
		status = failure.HTTPStatus
	} else if failure.Code == "invalid_url" || failure.Code == "invalid_request" {
		status = http.StatusBadRequest
	} else if failure.HTTPStatus >= http.StatusInternalServerError {
		status = http.StatusServiceUnavailable
	}
	payload := map[string]any{
		"ok":        false,
		"code":      failure.Code,
		"error":     failure.Advice,
		"retryable": failure.Retryable,
	}
	if failure.CorrelationID != "" {
		payload["correlation_id"] = failure.CorrelationID
	}
	writeJSONResponse(w, status, payload)
}

// handleLogin triggers org-mode login via the gateway.
func (d *Dashboard) handleLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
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
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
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
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	previous := d.cfg.Snapshot()
	d.cfg.ClearSession()
	if err := d.cfg.Save(); err != nil {
		d.cfg.Restore(previous)
		writeErr(w, 500, "failed to save config: "+err.Error())
		return
	}
	d.proxy.ClearEnforcer()
	if err := removeClientPolicyBundle(d.cfg); err != nil {
		slog.Warn("policy_cache_remove_failed", "reason", "logout", "err", err)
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
	snap := d.cfg.Snapshot()
	if r.Method == http.MethodGet {
		routing := inspectSystemProxy(snap.ProxyAddr, snap.DashboardAddr)
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{
			"enabled": routing.Ready, "routing_state": routing.State,
			"routing_code": routing.Code, "routing_detail": routing.Detail,
			"routing_partial": routing.Partial,
		})
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var body struct {
		Enable bool `json:"enable"`
	}
	if err := decodeDashboardJSON(r, &body); err != nil {
		writeErr(w, 400, "bad json")
		return
	}
	d.routingMu.Lock()
	defer d.routingMu.Unlock()
	// The request may have waited for another routing transaction. Use current
	// enrollment and addresses rather than the stale snapshot taken for GET.
	snap = d.cfg.Snapshot()
	if body.Enable {
		// An enrolled organization client fails closed when no authenticated
		// policy has been accepted. Do not install trust or steer traffic into
		// that state: the resulting 503s look like a TLS outage and leave the
		// user without a recovery path. A last-known-good policy remains Ready
		// while a later refresh is delayed, so it is safe to keep routing.
		if policyStatus, required := routingPolicySyncRequired(body.Enable, snap, d.proxy); required {
			writeJSONResponse(w, http.StatusConflict, map[string]any{
				"error":             "Organization policy must finish synchronizing before routing can be enabled.",
				"code":              "policy_sync_required",
				"policy_sync_error": policyStatus.SyncError,
			})
			return
		}
		if snap.Mode == "org" && !d.proxy.TLSEnabled() {
			writeJSONResponse(w, http.StatusConflict, map[string]any{
				"error": "TLS inspection could not start, so organization routing was left disabled to preserve direct access.",
				"code":  "tls_inspection_unavailable", "tls_inspection_error": d.proxy.TLSInitializationError(),
			})
			return
		}
		if !systemProxySupported() {
			writeErr(w, http.StatusNotImplemented, "automatic system proxy configuration is not supported on this platform; use the Setup Guide")
			return
		}
		var caCertPath string
		installedTrust := false
		if d.proxy.TLSEnabled() {
			caCertPath = d.proxy.ca.CertPath()
			if !isCATrusted(caCertPath) {
				if err := installCATrust(caCertPath); err != nil {
					writeErr(w, 500, "failed to install CA trust: "+err.Error())
					return
				}
				installedTrust = true
			}
		}
		if err := setSystemProxy(snap.ProxyAddr, snap.DashboardAddr, caCertPath); err != nil {
			cleanupErr := clearSystemProxy(snap.ProxyAddr, snap.DashboardAddr, caCertPath)
			if installedTrust {
				cleanupErr = errors.Join(cleanupErr, removeCATrust(caCertPath))
			}
			status := http.StatusInternalServerError
			state := routingStateError
			code := "routing_configuration_failed"
			var setupErr *systemProxySetupError
			if errors.As(err, &setupErr) {
				state, code = setupErr.State, setupErr.Code
				if setupErr.State == routingStateDeploymentBlocked || setupErr.State == routingStatePartial {
					status = http.StatusConflict
				}
			}
			detail := err.Error()
			if cleanupErr != nil {
				detail += "; WCF could not completely roll back partial routing: " + cleanupErr.Error()
			}
			writeJSONResponse(w, status, map[string]any{
				"error": detail, "code": code, "routing_state": state,
			})
			return
		}
		routing := inspectSystemProxy(snap.ProxyAddr, snap.DashboardAddr)
		if !routing.Ready {
			cleanupErr := clearSystemProxy(snap.ProxyAddr, snap.DashboardAddr, caCertPath)
			if installedTrust {
				cleanupErr = errors.Join(cleanupErr, removeCATrust(caCertPath))
			}
			postRollback := inspectSystemProxy(snap.ProxyAddr, snap.DashboardAddr)
			detail := routing.Detail + " WCF rolled back the routing attempt."
			if cleanupErr != nil {
				detail = routing.Detail + " WCF could not completely roll back partial routing: " + cleanupErr.Error()
			}
			writeJSONResponse(w, http.StatusConflict, map[string]any{
				"error": detail, "code": routing.Code, "routing_state": postRollback.State,
				"routing_partial": postRollback.Partial,
			})
			return
		}
	} else {
		if err := clearSystemProxy(snap.ProxyAddr, snap.DashboardAddr, localCACertPath()); err != nil {
			writeErr(w, 500, "failed to clear proxy: "+err.Error())
			return
		}
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]bool{"ok": true, "enabled": body.Enable})
}

func routingPolicySyncRequired(enable bool, snap ConfigSnapshot, proxy *Proxy) (PolicyEnforcerStatus, bool) {
	if !enable || snap.Mode != "org" || !snap.Enrolled() {
		return PolicyEnforcerStatus{}, false
	}
	if proxy == nil {
		return PolicyEnforcerStatus{}, true
	}
	enforcer := proxy.Enforcer()
	if enforcer == nil {
		return PolicyEnforcerStatus{}, true
	}
	status := enforcer.Status()
	return status, !status.Ready
}

func writeJSONResponse(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

// handlePAC serves the proxy auto-config for the active application policy.
// WinINET fetches this from the AutoConfigURL set by setSystemProxy. It is
// intentionally unauthenticated and contains no secrets because the OS must be
// able to fetch it without a session.
func (d *Dashboard) handlePAC(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/x-ns-proxy-autoconfig")
	w.Header().Set("Cache-Control", "no-store")
	io.WriteString(w, pacScriptForPolicy(
		d.cfg.GetProxyAddr(),
		d.proxy.PolicyDomains(),
		d.proxy.InfrastructureDomains(),
		d.proxy.RequiresFullApplicationCoverage(),
	))
}

// handleTLSInspect reports TLS inspection status. POST with {"action":"install"}
// installs the CA into the user's trust store.
func (d *Dashboard) handleTLSInspect(w http.ResponseWriter, r *http.Request) {
	caCertPath := localCACertPath()
	if d.proxy.ca != nil {
		caCertPath = d.proxy.ca.CertPath()
	}
	if r.Method == http.MethodGet {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{
			"enabled": d.proxy.TLSEnabled(),
			"trusted": isCATrusted(caCertPath),
		})
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var body struct {
		Action string `json:"action"`
	}
	if err := decodeDashboardJSON(r, &body); err != nil {
		writeErr(w, 400, "bad json")
		return
	}
	d.routingMu.Lock()
	defer d.routingMu.Unlock()
	switch body.Action {
	case "install":
		if !systemProxySupported() {
			writeErr(w, http.StatusNotImplemented, "automatic CA trust installation requires an interactive supported user session; use the Setup Guide")
			return
		}
		if !d.proxy.TLSEnabled() {
			writeErr(w, 400, "TLS inspection CA not available")
			return
		}
		if err := installCATrust(d.proxy.ca.CertPath()); err != nil {
			writeErr(w, 500, "failed to install CA: "+err.Error())
			return
		}
	case "remove":
		if err := removeCATrust(caCertPath); err != nil {
			writeErr(w, 500, "failed to remove CA: "+err.Error())
			return
		}
	default:
		writeErr(w, 400, "action must be 'install' or 'remove'")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{"ok": true, "trusted": isCATrusted(caCertPath)})
}

// handleFirebaseConfig serves Firebase config for inline auth.
// Tries to fetch from the configured gateway; falls back to empty.
func (d *Dashboard) handleFirebaseConfig(w http.ResponseWriter, r *http.Request) {
	gw := d.cfg.GetGatewayURL()
	if gw != "" {
		validated, validateErr := normalizeRemoteGatewayURL(gw)
		if validateErr != nil {
			writeErr(w, http.StatusBadGateway, validateErr.Error())
			return
		}
		// Try fetching from gateway.
		client := remoteGatewayHTTPClient(5 * time.Second)
		resp, err := client.Get(validated + "/api/auth/config")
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
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var body struct {
		GatewayURL string `json:"gateway_url"`
	}
	if err := decodeDashboardJSON(r, &body); err != nil {
		writeErr(w, 400, "bad json")
		return
	}
	if body.GatewayURL == "" {
		writeErr(w, 400, "gateway_url is required")
		return
	}
	gatewayURL, err := normalizeRemoteGatewayURL(body.GatewayURL)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	d.cfg.SetGatewayURL(gatewayURL)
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
	snap := d.cfg.Snapshot()
	if token == "" {
		writeCallbackError(w, "No token received", "The sign-in didn't return a token. Please try again from the dashboard.", snap.DashboardAddr)
		return
	}

	if snap.Mode == "selfserve" {
		if err := validateGatewayCredentials(token, "", email, false); err != nil {
			writeCallbackError(w, "Invalid credentials", err.Error(), snap.DashboardAddr)
			return
		}
		// Self-serve: store Firebase token + email directly.
		d.cfg.SetAuth(token, "", email)
		if err := d.cfg.Save(); err != nil {
			slog.Error("selfserve_auth_save_failed", "err", err)
			writeCallbackError(w, "Failed to save credentials", err.Error(), snap.DashboardAddr)
			return
		}
		slog.Info("selfserve_authenticated", "email", email)
	} else {
		// Org mode: exchange Firebase token for WCF auth token.
		if err := ExchangeToken(d.cfg, token); err != nil {
			slog.Error("token_exchange_failed", "err", err)
			writeCallbackError(w, "Authentication failed", err.Error(), snap.DashboardAddr)
			return
		}
		slog.Info("org_authenticated", "email", d.cfg.GetEmail())
	}

	dashURL := "http://" + snap.DashboardAddr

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
  <div class="sub">Sign-in is complete. Open the dashboard to verify policy, routing, and inspection readiness.</div>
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
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var body struct {
		Version string `json:"version"`
	}
	if err := decodeDashboardJSON(r, &body); err != nil {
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
		"ready":          enf != nil && enf.Status().Ready,
	})
}
