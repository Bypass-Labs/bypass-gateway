// dashboard.go — embedded web dashboard for WCF Client.
package main

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"time"
)

//go:embed dashboard.html
var dashboardHTML []byte

//go:embed setup.html
var setupHTML []byte

//go:embed webcook-shield.svg
var webcookShieldSVG []byte

//go:embed webcook-shield-white.svg
var webcookShieldWhiteSVG []byte

//go:embed brand-fonts/space-grotesk-latin.woff2
var brandSansFont []byte

//go:embed brand-fonts/jetbrains-mono-latin.woff2
var brandMonoFont []byte

//go:embed brand-fonts/space-grotesk-OFL.txt
var brandSansLicense []byte

//go:embed brand-fonts/jetbrains-mono-OFL.txt
var brandMonoLicense []byte

// Dashboard serves the client's local web UI on cfg.DashboardAddr.
type Dashboard struct {
	cfg            *Config
	proxy          *Proxy
	server         *http.Server
	shutdown       chan struct{} // closed when /api/shutdown is called
	serviceInstall chan struct{} // closed after Linux dashboard enrollment commits

	serviceInstallOnce             sync.Once
	autoInstallServiceOnEnrollment bool

	csrfToken            string              // per-process double-submit CSRF token
	stateMu              sync.Mutex          // guards authStates
	authStates           map[string]struct{} // outstanding single-use login states
	routingMu            sync.Mutex          // serializes proxy and trust-store mutations
	routingStatusMu      sync.RWMutex
	routingStatus        dashboardRoutingStatus
	routingHooks         *dashboardRoutingHooks
	nativePolicyMu       sync.RWMutex
	pendingPolicy        *systemProxyPolicy
	pacSnapshotMu        sync.RWMutex
	pacSnapshots         map[string]string
	pacSnapshotOrder     []string
	pacCurrentRevision   string
	pacCandidateRevision string
	pacActiveRevision    string
}

const (
	dashboardTrustStateAbsent          = "absent"
	dashboardTrustStateTrusted         = "trusted"
	dashboardTrustStateCleanupRequired = "cleanup_required"
)

type dashboardRoutingStatus struct {
	Busy                 bool
	Operation            string
	TrustCode            string
	TrustDetail          string
	TrustCleanupRequired bool
}

// dashboardRoutingHooks keep the transaction testable without mutating the
// developer machine's proxy or certificate stores.
type dashboardRoutingHooks struct {
	supported    func() bool
	inspect      func(string, string) systemProxyHealth
	setProxy     func(string, string, string) error
	clearProxy   func(string, string, string) error
	installTrust func(string) error
	removeTrust  func(string) error
	isTrusted    func(string) bool
	cleanupTrust func() bool
}

func (d *Dashboard) resolvedRoutingHooks() dashboardRoutingHooks {
	hooks := dashboardRoutingHooks{
		supported: systemProxySupported,
		inspect: func(proxyAddr, dashboardAddr string) systemProxyHealth {
			return inspectSystemProxyForPolicy(proxyAddr, dashboardAddr, d.systemProxyPolicySnapshot())
		},
		setProxy: func(proxyAddr, dashboardAddr, certPath string) error {
			return d.activatePACSnapshot(d.systemProxyPolicySnapshot(), func(policy systemProxyPolicy) error {
				return setSystemProxyForPolicy(proxyAddr, dashboardAddr, certPath, policy)
			})
		},
		clearProxy:   clearSystemProxy,
		installTrust: installCATrust, removeTrust: removeCATrust,
		isTrusted: isCATrusted, cleanupTrust: isCATrustCleanupRequired,
	}
	if d.routingHooks == nil {
		return hooks
	}
	if d.routingHooks.supported != nil {
		hooks.supported = d.routingHooks.supported
	}
	if d.routingHooks.inspect != nil {
		hooks.inspect = d.routingHooks.inspect
	}
	if d.routingHooks.setProxy != nil {
		hooks.setProxy = d.routingHooks.setProxy
	}
	if d.routingHooks.clearProxy != nil {
		hooks.clearProxy = d.routingHooks.clearProxy
	}
	if d.routingHooks.installTrust != nil {
		hooks.installTrust = d.routingHooks.installTrust
	}
	if d.routingHooks.removeTrust != nil {
		hooks.removeTrust = d.routingHooks.removeTrust
	}
	if d.routingHooks.isTrusted != nil {
		hooks.isTrusted = d.routingHooks.isTrusted
	}
	if d.routingHooks.cleanupTrust != nil {
		hooks.cleanupTrust = d.routingHooks.cleanupTrust
	}
	return hooks
}

func (d *Dashboard) caCertPath() string {
	if d.proxy != nil && d.proxy.ca != nil {
		return d.proxy.ca.CertPath()
	}
	return localCACertPath()
}

// resolvedPolicyReconciliationHooks is used only while routingMu is held.
// Keep ordinary dashboard polling on the nonblocking inspection path.
func (d *Dashboard) resolvedPolicyReconciliationHooks() dashboardRoutingHooks {
	hooks := d.resolvedRoutingHooks()
	if d.routingHooks == nil || d.routingHooks.inspect == nil {
		hooks.inspect = func(proxyAddr, dashboardAddr string) systemProxyHealth {
			return inspectSystemProxyForPolicyMutation(proxyAddr, dashboardAddr, d.systemProxyPolicySnapshot())
		}
	}
	return hooks
}

func (d *Dashboard) writeRoutingOperationInProgress(w http.ResponseWriter, snap ConfigSnapshot,
	hooks dashboardRoutingHooks, caCertPath string,
) {
	routing := hooks.inspect(snap.ProxyAddr, snap.DashboardAddr)
	writeDashboardMutationError(w, http.StatusConflict, "routing_operation_in_progress",
		"Another routing, CA trust, or identity operation is still in progress.", routing,
		hooks.isTrusted(caCertPath), d.routingStatusSnapshot().TrustCleanupRequired || hooks.cleanupTrust())
}

func (d *Dashboard) routingStatusSnapshot() dashboardRoutingStatus {
	d.routingStatusMu.RLock()
	defer d.routingStatusMu.RUnlock()
	return d.routingStatus
}

func (d *Dashboard) beginRoutingOperation(operation string) bool {
	if !d.routingMu.TryLock() {
		return false
	}
	d.markRoutingOperationLocked(operation)
	return true
}

// markRoutingOperationLocked publishes a mutation only after the caller has
// acquired routingMu. Read-only policy reconciliation keeps the lock without
// claiming that inactive native routing is being changed.
func (d *Dashboard) markRoutingOperationLocked(operation string) {
	d.routingStatusMu.Lock()
	d.routingStatus.Busy = true
	d.routingStatus.Operation = operation
	d.routingStatus.TrustCode = ""
	d.routingStatus.TrustDetail = ""
	d.routingStatusMu.Unlock()
}

func (d *Dashboard) finishRoutingOperation() {
	d.routingStatusMu.Lock()
	d.routingStatus.Busy = false
	d.routingStatus.Operation = ""
	d.routingStatusMu.Unlock()
	d.routingMu.Unlock()
}

func (d *Dashboard) recordTrustResult(code, detail string, cleanupRequired bool) {
	d.routingStatusMu.Lock()
	d.routingStatus.TrustCode = code
	d.routingStatus.TrustDetail = detail
	d.routingStatus.TrustCleanupRequired = cleanupRequired
	d.routingStatusMu.Unlock()
}

// NewDashboard creates a new dashboard server.
func NewDashboard(cfg *Config, proxy *Proxy) *Dashboard {
	snap := cfg.Snapshot()
	d := &Dashboard{
		cfg: cfg, proxy: proxy, shutdown: make(chan struct{}), serviceInstall: make(chan struct{}),
		csrfToken:                      newCSRFToken(),
		autoInstallServiceOnEnrollment: runtime.GOOS == "linux" && !runningAsBackgroundService(),
	}
	d.bindSystemProxyPolicyReconciler(proxy.Enforcer())
	mux := http.NewServeMux()
	mux.HandleFunc("/", d.handleIndex)
	mux.HandleFunc("/setup", d.handleSetup)
	mux.HandleFunc("/bypass-mark.svg", d.handleBrandShield)
	mux.HandleFunc("/bypass-favicon.svg", d.handleBrandShieldWhite)
	// Preserve asset URLs used by cached pre-rebrand pages.
	mux.HandleFunc("/webcook-shield.svg", d.handleBrandShield)
	mux.HandleFunc("/webcook-shield-white.svg", d.handleBrandShieldWhite)
	mux.HandleFunc("/fonts/space-grotesk-latin.woff2", d.handleBrandSansFont)
	mux.HandleFunc("/fonts/jetbrains-mono-latin.woff2", d.handleBrandMonoFont)
	mux.HandleFunc("/fonts/space-grotesk-OFL.txt", d.handleBrandSansLicense)
	mux.HandleFunc("/fonts/jetbrains-mono-OFL.txt", d.handleBrandMonoLicense)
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
	mux.HandleFunc("/api/stats", d.handleStats)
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

func (d *Dashboard) bindSystemProxyPolicyReconciler(enforcer *PolicyEnforcer) {
	if enforcer != nil && systemProxyPolicyReconciliationRequired() {
		enforcer.SetSystemProxyPolicyReconciler(d.reconcileSystemProxyPolicy)
	}
}

func (d *Dashboard) systemProxyPolicySnapshot() systemProxyPolicy {
	d.nativePolicyMu.RLock()
	pending := d.pendingPolicy
	if pending != nil {
		policy := pending.clone()
		d.nativePolicyMu.RUnlock()
		return policy
	}
	d.nativePolicyMu.RUnlock()
	if d.proxy == nil {
		return d.stageCurrentPACPolicy(systemProxyPolicy{TrafficMode: "ai_only"})
	}
	return d.stageCurrentPACPolicy(d.proxy.systemProxyPolicy())
}

func (d *Dashboard) setPendingSystemProxyPolicy(policy *systemProxyPolicy) {
	d.nativePolicyMu.Lock()
	if policy == nil {
		d.pendingPolicy = nil
	} else {
		clone := policy.clone()
		d.pendingPolicy = &clone
	}
	d.nativePolicyMu.Unlock()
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

func (d *Dashboard) prebind() (net.Listener, error) {
	return net.Listen("tcp", d.server.Addr)
}

func (d *Dashboard) serve(listener net.Listener) error {
	slog.Info("dashboard_listening", "addr", listener.Addr().String())
	err := d.server.Serve(listener)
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

// ServiceInstallCh is closed after an interactive Linux enrollment commits.
// Main uses the signal to stop the interactive listeners, release the
// per-profile instance lock, and only then start the systemd user service.
func (d *Dashboard) ServiceInstallCh() <-chan struct{} { return d.serviceInstall }

func (d *Dashboard) requestServiceInstallAfterEnrollment() bool {
	if !d.autoInstallServiceOnEnrollment || d.serviceInstall == nil {
		return false
	}
	d.serviceInstallOnce.Do(func() { close(d.serviceInstall) })
	return true
}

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

func (d *Dashboard) handleBrandShield(w http.ResponseWriter, r *http.Request) {
	writeBrandShield(w, webcookShieldSVG)
}

func (d *Dashboard) handleBrandShieldWhite(w http.ResponseWriter, r *http.Request) {
	writeBrandShield(w, webcookShieldWhiteSVG)
}

func writeBrandShield(w http.ResponseWriter, asset []byte) {
	w.Header().Set("Content-Type", "image/svg+xml")
	w.Header().Set("Cache-Control", "public, max-age=86400")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_, _ = w.Write(asset)
}

func (d *Dashboard) handleBrandSansFont(w http.ResponseWriter, r *http.Request) {
	writeBrandFont(w, brandSansFont)
}

func (d *Dashboard) handleBrandMonoFont(w http.ResponseWriter, r *http.Request) {
	writeBrandFont(w, brandMonoFont)
}

func (d *Dashboard) handleBrandSansLicense(w http.ResponseWriter, r *http.Request) {
	writeBrandLicense(w, brandSansLicense)
}

func (d *Dashboard) handleBrandMonoLicense(w http.ResponseWriter, r *http.Request) {
	writeBrandLicense(w, brandMonoLicense)
}

func writeBrandLicense(w http.ResponseWriter, asset []byte) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=86400")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_, _ = w.Write(asset)
}

func writeBrandFont(w http.ResponseWriter, asset []byte) {
	w.Header().Set("Content-Type", "font/woff2")
	w.Header().Set("Cache-Control", "public, max-age=86400")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_, _ = w.Write(asset)
}

// statusResponse is the JSON shape for GET /api/status.
type statusResponse struct {
	Mode             string           `json:"mode"`
	Enrolled         bool             `json:"enrolled"`
	Authenticated    bool             `json:"authenticated"`
	AuthRejected     bool             `json:"auth_rejected"`
	Email            string           `json:"email,omitempty"`
	TenantURL        string           `json:"tenant_url,omitempty"`
	GatewayURL       string           `json:"gateway_url,omitempty"`
	ProxyAddr        string           `json:"proxy_addr"`
	ProxyActive      bool             `json:"proxy_active"`
	GatewayConnected bool             `json:"gateway_connected"`
	SystemProxySet   bool             `json:"system_proxy_set"`
	SystemProxyAuto  bool             `json:"system_proxy_auto_supported"`
	RoutingState     string           `json:"routing_state"`
	RoutingCode      string           `json:"routing_code"`
	RoutingDetail    string           `json:"routing_detail"`
	RoutingPartial   bool             `json:"routing_partial"`
	RoutingBusy      bool             `json:"routing_busy"`
	RoutingOperation string           `json:"routing_operation,omitempty"`
	TLSInspect       bool             `json:"tls_inspect"`
	TLSTrusted       bool             `json:"tls_trusted"`
	TLSTrustState    string           `json:"tls_trust_state"`
	TLSTrustCode     string           `json:"tls_trust_code,omitempty"`
	TLSTrustDetail   string           `json:"tls_trust_detail,omitempty"`
	TLSTrustCleanup  bool             `json:"tls_trust_cleanup_required"`
	TLSInspectError  string           `json:"tls_inspection_error,omitempty"`
	CACertPath       string           `json:"ca_cert_path,omitempty"`
	UptimeSeconds    int64            `json:"uptime_seconds"`
	Stats            ProxySnapshot    `json:"stats"`
	Version          string           `json:"version"`
	Platform         string           `json:"platform"`
	EnforcementOn    bool             `json:"enforcement_on"`
	PolicySyncReady  bool             `json:"policy_sync_ready"`
	PolicyReady      bool             `json:"policy_ready"`
	ProxyReady       bool             `json:"proxy_ready"`
	EnforcementReady bool             `json:"enforcement_ready"`
	CoverageMode     string           `json:"coverage_mode"`
	ProcessReady     bool             `json:"process_enforcement_ready"`
	HostRoutingReady bool             `json:"host_routing_ready"`
	HostSupported    bool             `json:"host_routing_supported"`
	Ready            bool             `json:"ready"`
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
	hooks := d.resolvedRoutingHooks()
	enforcer := d.proxy.Enforcer()
	var policyStatus PolicyEnforcerStatus
	if enforcer != nil {
		policyStatus = enforcer.Status()
	}
	routing := hooks.inspect(snap.ProxyAddr, snap.DashboardAddr)
	systemProxySet := routing.Ready
	tlsInspect := d.proxy.TLSEnabled()
	caCertPath := localCACertPath()
	if d.proxy.ca != nil {
		caCertPath = d.proxy.ca.CertPath()
	}
	tlsTrusted := hooks.isTrusted(caCertPath)
	operationStatus := d.routingStatusSnapshot()
	tlsTrustState := dashboardTrustStateAbsent
	if tlsTrusted {
		tlsTrustState = dashboardTrustStateTrusted
	}
	cleanupRequired := operationStatus.TrustCleanupRequired || hooks.cleanupTrust()
	if cleanupRequired {
		tlsTrustState = dashboardTrustStateCleanupRequired
	}
	policySyncReady := enforcer != nil && policyStatus.Ready
	hostSupported := hooks.supported()
	processReady := processProtectionReady(policySyncReady, tlsInspect, caCertPath)
	desktopReady := protectionReady(policySyncReady, tlsInspect, tlsTrusted, systemProxySet)
	coverageMode, ready := coverageReadiness(hostSupported, desktopReady, processReady)
	resp := statusResponse{
		Mode:             snap.Mode,
		Enrolled:         snap.Enrolled(),
		Authenticated:    snap.AuthToken != "" && !snap.AuthRejected,
		AuthRejected:     snap.AuthRejected,
		Email:            snap.Email,
		TenantURL:        snap.TenantURL,
		GatewayURL:       snap.GatewayURL,
		ProxyAddr:        snap.ProxyAddr,
		ProxyActive:      true,
		GatewayConnected: snap.Mode == "org" && snap.AuthToken != "" && !snap.AuthRejected && policySyncReady,
		SystemProxySet:   systemProxySet,
		SystemProxyAuto:  hooks.supported(),
		RoutingState:     string(routing.State),
		RoutingCode:      routing.Code,
		RoutingDetail:    routing.Detail,
		RoutingPartial:   routing.Partial,
		RoutingBusy:      operationStatus.Busy,
		RoutingOperation: operationStatus.Operation,
		TLSInspect:       tlsInspect,
		TLSTrusted:       tlsTrusted,
		TLSTrustState:    tlsTrustState,
		TLSTrustCode:     operationStatus.TrustCode,
		TLSTrustDetail:   operationStatus.TrustDetail,
		TLSTrustCleanup:  cleanupRequired,
		TLSInspectError:  d.proxy.TLSInitializationError(),
		UptimeSeconds:    int64(d.proxy.Uptime().Seconds()),
		Stats:            d.proxy.stats.Snapshot(),
		Version:          version,
		Platform:         runtime.GOOS,
		EnforcementOn:    enforcer != nil,
		PolicySyncReady:  policySyncReady,
		PolicyReady:      policySyncReady,
		ProxyReady:       true,
		EnforcementReady: desktopReady,
		CoverageMode:     coverageMode,
		ProcessReady:     processReady,
		HostRoutingReady: systemProxySet,
		HostSupported:    hostSupported,
		Ready:            ready,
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

func processProtectionReady(policyReady, tlsInspect bool, caCertPath string) bool {
	if !policyReady || !tlsInspect || !filepath.IsAbs(caCertPath) {
		return false
	}
	info, err := os.Stat(caCertPath)
	return err == nil && info.Mode().IsRegular()
}

func coverageReadiness(hostSupported, desktopReady, processReady bool) (string, bool) {
	if hostSupported {
		return "desktop", desktopReady
	}
	return "process", processReady
}

// handleMode sets the client mode and activates the default guest route as one
// serialized identity/routing transaction.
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
	needsRoutingTransaction := previous.Mode != body.Mode || body.Mode == "guest"
	var hooks dashboardRoutingHooks
	caCertPath := d.caCertPath()
	if needsRoutingTransaction {
		hooks = d.resolvedRoutingHooks()
		if !d.beginRoutingOperation("disabling_routing") {
			d.writeRoutingOperationInProgress(w, previous, hooks, caCertPath)
			return
		}
		defer d.finishRoutingOperation()
		// Re-read after taking the identity/routing boundary lock. Every dashboard
		// identity mutation uses this same lock, so no enabled route can cross from
		// one mode or tenant into another.
		previous = d.cfg.Snapshot()
		if previous.Mode != body.Mode {
			if _, ok := d.disableDashboardRoutingAndTrust(w, previous, caCertPath, hooks); !ok {
				return
			}
		}
	}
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
	routingEnabled := false
	routingError := ""
	if body.Mode == "guest" {
		enabled, err := d.activateStartupRoutingLocked(
			d.cfg.GetProxyAddr(), d.cfg.GetDashboardAddr(), caCertPath, true, hooks,
		)
		routingEnabled = enabled
		if err != nil {
			routingError = err.Error()
			slog.Warn("guest_default_routing_failed", "err", err)
		} else {
			d.recordTrustResult("", "", false)
		}
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{
		"ok": true, "routing_enabled": routingEnabled, "routing_error": routingError,
	})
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
	requestState := d.cfg.Snapshot()
	result, err := requestEnrollment(d.cfg, tenantURL, body.AppID)
	if err != nil {
		writeEnrollmentDashboardError(w, err)
		return
	}
	validatedState := d.cfg.Snapshot()
	requestState.DeviceID = validatedState.DeviceID // requestEnrollment may create the stable ID.
	if requestState != validatedState {
		writeJSONResponse(w, http.StatusConflict, map[string]any{
			"error": "Client identity changed while enrollment was being verified. Retry with the current session.",
			"code":  "enrollment_state_changed", "retryable": true,
		})
		return
	}

	hooks := d.resolvedRoutingHooks()
	caCertPath := d.caCertPath()
	if !d.beginRoutingOperation("disabling_routing") {
		d.writeRoutingOperationInProgress(w, validatedState, hooks, caCertPath)
		return
	}
	locked := true
	defer func() {
		if locked {
			d.finishRoutingOperation()
		}
	}()
	previous := d.cfg.Snapshot()
	if previous != validatedState {
		writeJSONResponse(w, http.StatusConflict, map[string]any{
			"error": "Client identity changed while enrollment was being verified. Retry with the current session.",
			"code":  "enrollment_state_changed", "retryable": true,
		})
		return
	}
	if _, ok := d.disableDashboardRoutingAndTrust(w, previous, caCertPath, hooks); !ok {
		return
	}
	// Publish an unsynchronized enforcer before changing the shared tenant. It
	// fails closed while the new configuration is persisted and prevents either
	// the previous tenant's rules or a nil-enforcer window from being used.
	pendingEnforcer := NewPolicyEnforcer(d.cfg)
	d.bindSystemProxyPolicyReconciler(pendingEnforcer)
	d.proxy.SetEnforcer(pendingEnforcer)
	d.cfg.CompleteOrgEnrollment(tenantURL, result.ProjectID, body.AppID, result.AuthToken, result.RefreshToken, result.Email)
	if err := d.cfg.Save(); err != nil {
		d.cfg.Restore(previous)
		if previous.Mode == "org" && previous.Enrolled() {
			recoveryEnforcer := NewPolicyEnforcer(d.cfg)
			d.bindSystemProxyPolicyReconciler(recoveryEnforcer)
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
	// Policy synchronization is another remote operation. The new identity is
	// committed and routing is off, so release the boundary lock before waiting.
	d.finishRoutingOperation()
	locked = false
	pendingEnforcer.Start()
	snap := d.cfg.Snapshot()
	routingEnabled := false
	routingError := ""
	if pendingEnforcer.Status().Ready && d.proxy.TLSEnabled() && systemProxySupported() {
		var activateErr error
		routingEnabled, activateErr = d.activateStartupRouting(
			snap.ProxyAddr, snap.DashboardAddr, d.caCertPath(), true,
		)
		if activateErr != nil {
			routingError = activateErr.Error()
			slog.Warn("enrollment_default_routing_failed", "err", activateErr)
		}
	}
	autoPersistence := d.autoInstallServiceOnEnrollment && d.serviceInstall != nil
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(map[string]any{
		"ok":                            true,
		"authenticated":                 snap.AuthToken != "",
		"email":                         snap.Email,
		"schema_version":                result.SchemaVersion,
		"gateway_version":               result.GatewayVersion,
		"correlation_id":                result.CorrelationID,
		"routing_enabled":               routingEnabled,
		"routing_error":                 routingError,
		"background_service_installing": autoPersistence,
	}); err == nil && autoPersistence {
		d.requestServiceInstallAfterEnrollment()
	}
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
	hooks := d.resolvedRoutingHooks()
	caCertPath := d.caCertPath()
	if !d.beginRoutingOperation("disabling_routing") {
		d.writeRoutingOperationInProgress(w, previous, hooks, caCertPath)
		return
	}
	defer d.finishRoutingOperation()
	previous = d.cfg.Snapshot()
	if _, ok := d.disableDashboardRoutingAndTrust(w, previous, caCertPath, hooks); !ok {
		return
	}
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

// handleStats preserves the original local watcher endpoint while the UI uses
// the more focused provider and timeline routes below.
func (d *Dashboard) handleStats(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{
		"providers": d.proxy.ProviderBreakdown(),
		"timeline":  d.proxy.TimelineBuckets(),
	})
}

// handleProviderStats returns per-provider usage breakdown.
func (d *Dashboard) handleProviderStats(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(d.proxy.ProviderBreakdown())
}

// handleTimeline returns 24 hourly buckets of locally recorded request activity.
func (d *Dashboard) handleTimeline(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(d.proxy.TimelineBuckets())
}

func dashboardTrustState(trusted, cleanupRequired bool) string {
	if cleanupRequired {
		return dashboardTrustStateCleanupRequired
	}
	if trusted {
		return dashboardTrustStateTrusted
	}
	return dashboardTrustStateAbsent
}

func dashboardMutationPayload(routing systemProxyHealth, trusted, cleanupRequired bool) map[string]any {
	return map[string]any{
		"routing_state": routing.State, "routing_code": routing.Code,
		"routing_detail": routing.Detail, "routing_partial": routing.Partial,
		"tls_trusted":                trusted,
		"tls_trust_state":            dashboardTrustState(trusted, cleanupRequired),
		"tls_trust_cleanup_required": cleanupRequired,
	}
}

func trustOperationFailure(err error, action string, trusted, cleanupObserved bool) (int, string, string, bool) {
	code := caTrustOperationErrorCode(err)
	cleanupRequired := code == caTrustCleanupRequiredCode || trusted || cleanupObserved
	// A generic mutation error does not prove absence. The platform trust layer
	// uses the explicit cancel/timeout/install-failed codes only after it has
	// reached a conclusive no-residue state; everything else requires cleanup.
	if !cleanupRequired && code == "" {
		cleanupRequired = true
	}
	if code == caTrustApprovalCanceledCode {
		approval := "Administrator approval"
		if runtime.GOOS == "darwin" {
			approval = "login-Keychain confirmation"
			if action == "remove" {
				approval = "Keychain or administrator confirmation"
			}
		}
		if cleanupRequired {
			return http.StatusConflict, code,
				approval + " was canceled. Routing is off, but client CA trust still requires cleanup.", true
		}
		return http.StatusConflict, code,
			approval + " was canceled. Routing remains off and no CA trust was installed.", false
	}
	if cleanupRequired {
		if runtime.GOOS == "linux" {
			return http.StatusConflict, caTrustCleanupRequiredCode,
				dashboardTrustCleanupRequiredMessage("Routing is off"), true
		}
		cleanup := "Administrator cleanup is required."
		if runtime.GOOS == "darwin" {
			cleanup = "Keychain cleanup or administrator confirmation is required."
		}
		return http.StatusConflict, caTrustCleanupRequiredCode,
			"Routing is off, but the operating system could not finish removing client CA trust. " + cleanup, true
	}
	if code == caTrustHelperTimeoutCode {
		return http.StatusGatewayTimeout, code,
			"The operating system did not complete CA trust setup in time. Routing remains off; retry the operation.", false
	}
	if action == "remove" {
		return http.StatusInternalServerError, "ca_trust_remove_failed",
			"The operating system could not remove client CA trust. Routing remains off.", false
	}
	if code == "" {
		code = caTrustInstallFailedCode
	}
	return http.StatusInternalServerError, code,
		"The operating system could not install client CA trust. Routing remains off.", false
}

func dashboardTrustCleanupRequiredMessage(prefix string) string {
	return dashboardTrustCleanupRequiredMessageForPlatform(prefix, runtime.GOOS)
}

func dashboardTrustCleanupRequiredMessageForPlatform(prefix, platform string) string {
	if platform == "linux" {
		return prefix + ", but client CA trust or its root-owned /var/lib/wcf-client/ca-trust-ownership.json record still requires cleanup. Choose Disable and approve the administrator (PolicyKit) prompt."
	}
	if platform == "darwin" {
		return prefix + ", but client CA trust in the Keychain recorded by WCF still requires cleanup. Keychain or administrator confirmation may be required."
	}
	return prefix + ", but client CA trust still requires administrator cleanup."
}

func dashboardRoutingAndTrustCleanupRequiredMessage() string {
	return dashboardRoutingAndTrustCleanupRequiredMessageForPlatform(runtime.GOOS)
}

func dashboardRoutingAndTrustCleanupRequiredMessageForPlatform(platform string) string {
	if platform == "darwin" {
		return "Routing setup failed; WCF-owned routing and CA trust in the Keychain recorded by WCF both require cleanup. Keychain or administrator confirmation may be required; use Disable before retrying."
	}
	return "Routing setup failed; WCF-owned routing and device CA trust both require cleanup. Use Disable before retrying."
}

func writeDashboardMutationError(w http.ResponseWriter, status int, code, message string,
	routing systemProxyHealth, trusted, cleanupRequired bool,
) {
	payload := dashboardMutationPayload(routing, trusted, cleanupRequired)
	payload["error"] = message
	payload["code"] = code
	writeJSONResponse(w, status, payload)
}

func routingMustStayTrusted(routing systemProxyHealth) bool {
	return !routingIsConclusiveWCFInactive(routing)
}

func routingIsInactive(routing systemProxyHealth) bool {
	return routing.State == routingStateInactive && !routing.Ready && !routing.Partial
}

// routingIsConclusiveWCFInactive distinguishes WCF coverage from unrelated
// deployment conflicts. A foreign PAC/proxy can block future WCF setup without
// steering any traffic through WCF, so it is safe to remove WCF trust once all
// Ready/Partial coverage is gone. Unknown/error states remain fail-closed.
func routingIsConclusiveWCFInactive(routing systemProxyHealth) bool {
	if routing.Ready || routing.Partial {
		return false
	}
	switch routing.State {
	case routingStateInactive, routingStateDeploymentBlocked, routingStateUnsupported:
		return true
	default:
		return false
	}
}

type dashboardTrustRemovalOutcome struct {
	Trusted         bool
	CleanupRequired bool
	Status          int
	Code            string
	Message         string
	Err             error
}

func (o dashboardTrustRemovalOutcome) failed() bool {
	return o.Err != nil || o.Trusted || o.CleanupRequired
}

// removeDashboardCATrust preserves typed failures and the platform's durable
// cleanup marker. isCATrusted is intentionally false while that marker exists,
// so a boolean trust check alone must never be interpreted as successful
// removal.
func (d *Dashboard) removeDashboardCATrust(caCertPath string, hooks dashboardRoutingHooks) dashboardTrustRemovalOutcome {
	err := hooks.removeTrust(caCertPath)
	trusted := hooks.isTrusted(caCertPath)
	cleanupObserved := hooks.cleanupTrust()
	if err != nil {
		cleanupObserved = cleanupObserved || d.routingStatusSnapshot().TrustCleanupRequired
		status, code, message, cleanupRequired := trustOperationFailure(
			err, "remove", trusted, cleanupObserved,
		)
		return dashboardTrustRemovalOutcome{
			Trusted: trusted, CleanupRequired: cleanupRequired,
			Status: status, Code: code, Message: message, Err: err,
		}
	}
	if trusted || cleanupObserved {
		err = fmt.Errorf("the exact client CA or its cleanup marker remains after removal")
		return dashboardTrustRemovalOutcome{
			Trusted: trusted, CleanupRequired: true,
			Status: http.StatusConflict, Code: caTrustCleanupRequiredCode,
			Message: dashboardTrustCleanupRequiredMessage("Routing is off"), Err: err,
		}
	}
	return dashboardTrustRemovalOutcome{}
}

func (d *Dashboard) recordAndWriteTrustRemovalFailure(w http.ResponseWriter, routing systemProxyHealth, outcome dashboardTrustRemovalOutcome) {
	d.recordTrustResult(outcome.Code, outcome.Message, outcome.CleanupRequired)
	writeDashboardMutationError(w, outcome.Status, outcome.Code, outcome.Message,
		routing, outcome.Trusted, outcome.CleanupRequired)
}

// handleProxyEnv applies routing and CA trust as one fail-safe transaction.
func (d *Dashboard) handleProxyEnv(w http.ResponseWriter, r *http.Request) {
	snap := d.cfg.Snapshot()
	hooks := d.resolvedRoutingHooks()
	if r.Method == http.MethodGet {
		routing := hooks.inspect(snap.ProxyAddr, snap.DashboardAddr)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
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
		writeErr(w, http.StatusBadRequest, "bad json")
		return
	}
	operation := "disabling_routing"
	if body.Enable {
		operation = "preparing_routing"
	}
	if !d.beginRoutingOperation(operation) {
		routing := hooks.inspect(snap.ProxyAddr, snap.DashboardAddr)
		writeDashboardMutationError(w, http.StatusConflict, "routing_operation_in_progress",
			"Another routing or CA trust operation is still in progress.", routing,
			hooks.isTrusted(localCACertPath()), d.routingStatusSnapshot().TrustCleanupRequired)
		return
	}
	defer d.finishRoutingOperation()

	// Re-read addresses and enrollment after acquiring the transaction lock.
	snap = d.cfg.Snapshot()
	caCertPath := localCACertPath()
	if d.proxy.ca != nil {
		caCertPath = d.proxy.ca.CertPath()
	}

	if body.Enable {
		d.handleRoutingEnable(w, snap, caCertPath, hooks)
		return
	}
	d.handleRoutingDisable(w, snap, caCertPath, hooks)
}

func (d *Dashboard) handleRoutingEnable(w http.ResponseWriter, snap ConfigSnapshot, caCertPath string, hooks dashboardRoutingHooks) {
	if policyStatus, required := routingPolicySyncRequired(true, snap, d.proxy); required {
		writeJSONResponse(w, http.StatusConflict, map[string]any{
			"error": "Organization policy must finish synchronizing before routing can be enabled.",
			"code":  "policy_sync_required", "policy_sync_error": policyStatus.SyncError,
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
	if !hooks.supported() {
		writeJSONResponse(w, http.StatusNotImplemented, map[string]any{
			"error": "Automatic system proxy configuration is not supported on this platform; use the Setup Guide.",
			"code":  "routing_unsupported",
		})
		return
	}

	routing := hooks.inspect(snap.ProxyAddr, snap.DashboardAddr)
	trustedBefore := !d.proxy.TLSEnabled() || hooks.isTrusted(caCertPath)
	if d.routingStatusSnapshot().TrustCleanupRequired || hooks.cleanupTrust() {
		writeDashboardMutationError(w, http.StatusConflict, caTrustCleanupRequiredCode,
			"Finish client CA trust cleanup before enabling routing again.", routing,
			trustedBefore && d.proxy.TLSEnabled(), true)
		return
	}
	if routing.State == routingStateDeploymentBlocked || routing.State == routingStateUnsupported {
		status := http.StatusConflict
		if routing.State == routingStateUnsupported {
			status = http.StatusNotImplemented
		}
		writeDashboardMutationError(w, status, routing.Code, routing.Detail, routing,
			trustedBefore && d.proxy.TLSEnabled(), false)
		return
	}
	if routing.State == routingStateError {
		writeDashboardMutationError(w, http.StatusInternalServerError, routing.Code, routing.Detail,
			routing, trustedBefore && d.proxy.TLSEnabled(), false)
		return
	}
	if routing.Ready && trustedBefore {
		d.recordTrustResult("", "", false)
		payload := dashboardMutationPayload(routing, d.proxy.TLSEnabled(), false)
		payload["ok"], payload["enabled"] = true, true
		writeJSONResponse(w, http.StatusOK, payload)
		return
	}
	if routing.Ready || routing.Partial {
		clearErr := hooks.clearProxy(snap.ProxyAddr, snap.DashboardAddr, caCertPath)
		routing = hooks.inspect(snap.ProxyAddr, snap.DashboardAddr)
		if clearErr != nil {
			slog.Warn("routing_preflight_cleanup_reported_error", "err", clearErr, "state", routing.State)
		}
		if !routingIsConclusiveWCFInactive(routing) {
			slog.Warn("routing_preflight_cleanup_failed", "err", clearErr, "state", routing.State)
			writeDashboardMutationError(w, http.StatusConflict, "routing_cleanup_required",
				"Existing WCF routing could not be fully cleared before setup. Use Disable, then retry.",
				routing, hooks.isTrusted(caCertPath), false)
			return
		}
	}
	if !routingIsInactive(routing) {
		writeDashboardMutationError(w, http.StatusConflict, routing.Code, routing.Detail,
			routing, hooks.isTrusted(caCertPath), false)
		return
	}

	installedTrust := false
	if d.proxy.TLSEnabled() && !trustedBefore {
		d.routingStatusMu.Lock()
		d.routingStatus.Operation = "awaiting_administrator"
		d.routingStatusMu.Unlock()
		if err := hooks.installTrust(caCertPath); err != nil {
			trusted := hooks.isTrusted(caCertPath)
			status, code, message, cleanupRequired := trustOperationFailure(
				err, "install", trusted, hooks.cleanupTrust(),
			)
			slog.Warn("ca_trust_install_failed", "code", code, "err", err)
			d.recordTrustResult(code, message, cleanupRequired)
			writeDashboardMutationError(w, status, code, message, routing, trusted, cleanupRequired)
			return
		}
		installedTrust = true
	}

	// The helper exit code is never authoritative. Verify the exact CA through
	// the normal trust view immediately before publishing any PAC or proxy env.
	trustedNow := !d.proxy.TLSEnabled() || hooks.isTrusted(caCertPath)
	if !trustedNow {
		var cleanupOutcome dashboardTrustRemovalOutcome
		if installedTrust {
			cleanupOutcome = d.removeDashboardCATrust(caCertPath, hooks)
		}
		cleanupRequired := cleanupOutcome.CleanupRequired
		code := caTrustInstallFailedCode
		message := "The operating system completed CA setup without trusting the exact client certificate. Routing remains off."
		if cleanupRequired {
			code = caTrustCleanupRequiredCode
			message = dashboardTrustCleanupRequiredMessage("Routing remains off")
		}
		if cleanupOutcome.Err != nil {
			slog.Warn("ca_trust_install_verification_cleanup_failed", "err", cleanupOutcome.Err,
				"cleanup_required", cleanupRequired)
		}
		d.recordTrustResult(code, message, cleanupRequired)
		status := http.StatusInternalServerError
		if cleanupRequired {
			status = http.StatusConflict
		}
		writeDashboardMutationError(w, status, code, message,
			routing, cleanupOutcome.Trusted, cleanupRequired)
		return
	}

	d.routingStatusMu.Lock()
	d.routingStatus.Operation = "configuring_routing"
	d.routingStatusMu.Unlock()
	if err := hooks.setProxy(snap.ProxyAddr, snap.DashboardAddr, caCertPath); err != nil {
		d.rollbackRoutingEnable(w, snap, caCertPath, hooks, installedTrust, err)
		return
	}
	routing = hooks.inspect(snap.ProxyAddr, snap.DashboardAddr)
	trustedNow = !d.proxy.TLSEnabled() || hooks.isTrusted(caCertPath)
	if !routing.Ready || !trustedNow {
		d.rollbackRoutingEnable(w, snap, caCertPath, hooks, installedTrust,
			fmt.Errorf("routing postcondition failed: %s", routing.Detail))
		return
	}

	d.recordTrustResult("", "", false)
	payload := dashboardMutationPayload(routing, d.proxy.TLSEnabled() && trustedNow, false)
	payload["ok"], payload["enabled"] = true, true
	writeJSONResponse(w, http.StatusOK, payload)
}

func (d *Dashboard) rollbackRoutingEnable(w http.ResponseWriter, snap ConfigSnapshot, caCertPath string,
	hooks dashboardRoutingHooks, installedTrust bool, setupErr error,
) {
	clearErr := hooks.clearProxy(snap.ProxyAddr, snap.DashboardAddr, caCertPath)
	routing := hooks.inspect(snap.ProxyAddr, snap.DashboardAddr)
	routingInactive := routingIsConclusiveWCFInactive(routing)
	var trustOutcome dashboardTrustRemovalOutcome
	if installedTrust && routingInactive {
		trustOutcome = d.removeDashboardCATrust(caCertPath, hooks)
	}
	trusted := hooks.isTrusted(caCertPath)
	if installedTrust && routingInactive {
		trusted = trustOutcome.Trusted
	}
	trustCleanupRequired := installedTrust && (trustOutcome.CleanupRequired ||
		(!routingInactive && (trusted || hooks.cleanupTrust())))
	if trustCleanupRequired {
		code := caTrustCleanupRequiredCode
		message := dashboardTrustCleanupRequiredMessage("Routing setup failed and is off")
		if !routingInactive {
			code = "routing_and_trust_cleanup_required"
			message = dashboardRoutingAndTrustCleanupRequiredMessage()
		}
		d.recordTrustResult(code, message, true)
		writeDashboardMutationError(w, http.StatusConflict, code, message,
			routing, trusted, true)
		return
	}
	status := http.StatusInternalServerError
	code := "routing_configuration_failed"
	var typed *systemProxySetupError
	if errors.As(setupErr, &typed) {
		code = typed.Code
		if typed.State == routingStateDeploymentBlocked || typed.State == routingStatePartial {
			status = http.StatusConflict
		}
	}
	if !routingInactive {
		status = http.StatusConflict
		code = "routing_cleanup_required"
	}
	slog.Warn("routing_enable_rolled_back", "setup_err", setupErr, "routing_cleanup_err", clearErr,
		"trust_cleanup_err", trustOutcome.Err, "state", routing.State)
	message := "Automatic routing could not be enabled. WCF rolled back the setup attempt."
	if code == "routing_cleanup_required" {
		message = "Automatic routing could not be enabled, and WCF-owned routing still requires cleanup. Use Disable before retrying."
	}
	d.recordTrustResult("", "", false)
	writeDashboardMutationError(w, status, code, message, routing, trusted, false)
}

func (d *Dashboard) handleRoutingDisable(w http.ResponseWriter, snap ConfigSnapshot, caCertPath string, hooks dashboardRoutingHooks) {
	routing, ok := d.disableDashboardRoutingAndTrust(w, snap, caCertPath, hooks)
	if !ok {
		return
	}
	payload := dashboardMutationPayload(routing, false, false)
	payload["ok"], payload["enabled"] = true, false
	writeJSONResponse(w, http.StatusOK, payload)
}

// disableDashboardRoutingAndTrust is the single identity-boundary cleanup
// transaction used by explicit Disable, logout, mode changes, and enrollment.
// Callers must hold routingMu through beginRoutingOperation.
func (d *Dashboard) disableDashboardRoutingAndTrust(w http.ResponseWriter, snap ConfigSnapshot,
	caCertPath string, hooks dashboardRoutingHooks,
) (systemProxyHealth, bool) {
	clearErr := hooks.clearProxy(snap.ProxyAddr, snap.DashboardAddr, caCertPath)
	routing := hooks.inspect(snap.ProxyAddr, snap.DashboardAddr)
	if !routingIsConclusiveWCFInactive(routing) {
		slog.Warn("routing_disable_incomplete", "err", clearErr, "state", routing.State)
		cleanupRequired := d.routingStatusSnapshot().TrustCleanupRequired || hooks.cleanupTrust()
		writeDashboardMutationError(w, http.StatusConflict, "routing_cleanup_required",
			"WCF-owned routing could not be fully disabled. CA trust was retained so active HTTPS routing cannot lose trust.",
			routing, hooks.isTrusted(caCertPath), cleanupRequired)
		return routing, false
	}

	d.routingStatusMu.Lock()
	d.routingStatus.Operation = "removing_trust"
	d.routingStatusMu.Unlock()
	outcome := d.removeDashboardCATrust(caCertPath, hooks)
	if outcome.failed() {
		slog.Warn("ca_trust_remove_failed", "code", outcome.Code, "err", outcome.Err)
		d.recordAndWriteTrustRemovalFailure(w, routing, outcome)
		return routing, false
	}
	d.recordTrustResult("", "", false)
	return routing, true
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
	if r.URL.RawQuery != "" || r.URL.ForceQuery {
		revision, valid := pacRevisionQuery(r.URL.RawQuery)
		if !valid || revision == "" {
			http.Error(w, "invalid PAC revision", http.StatusBadRequest)
			return
		}
		d.pacSnapshotMu.RLock()
		script, exists := d.pacSnapshots[revision]
		d.pacSnapshotMu.RUnlock()
		if !exists {
			http.Error(w, "PAC revision is unavailable", http.StatusServiceUnavailable)
			return
		}
		io.WriteString(w, script)
		return
	}
	io.WriteString(w, pacScriptForRoutingPolicy(
		d.cfg.GetProxyAddr(),
		d.proxy.PolicyDomains(),
		d.proxy.InfrastructureDomains(),
		d.proxy.trafficExclusions(),
		d.proxy.RequiresFullInterceptionScope(),
	))
}

// handleTLSInspect reports TLS inspection status. Trust removal is allowed only
// after WCF routing is conclusively inactive.
func (d *Dashboard) handleTLSInspect(w http.ResponseWriter, r *http.Request) {
	hooks := d.resolvedRoutingHooks()
	caCertPath := localCACertPath()
	if d.proxy.ca != nil {
		caCertPath = d.proxy.ca.CertPath()
	}
	if r.Method == http.MethodGet {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{
			"enabled": d.proxy.TLSEnabled(),
			"trusted": hooks.isTrusted(caCertPath),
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
	operation := "installing_trust"
	if body.Action == "remove" {
		operation = "removing_trust"
	}
	if !d.beginRoutingOperation(operation) {
		snap := d.cfg.Snapshot()
		routing := hooks.inspect(snap.ProxyAddr, snap.DashboardAddr)
		writeDashboardMutationError(w, http.StatusConflict, "routing_operation_in_progress",
			"Another routing or CA trust operation is still in progress.", routing,
			hooks.isTrusted(caCertPath), d.routingStatusSnapshot().TrustCleanupRequired)
		return
	}
	defer d.finishRoutingOperation()
	snap := d.cfg.Snapshot()
	routing := hooks.inspect(snap.ProxyAddr, snap.DashboardAddr)
	switch body.Action {
	case "install":
		if !hooks.supported() {
			writeJSONResponse(w, http.StatusNotImplemented, map[string]any{
				"error": "Automatic CA trust installation requires an interactive supported user session; use the Setup Guide.",
				"code":  "routing_unsupported",
			})
			return
		}
		if !d.proxy.TLSEnabled() {
			writeJSONResponse(w, http.StatusBadRequest, map[string]any{
				"error": "TLS inspection CA is not available.", "code": "tls_inspection_unavailable",
			})
			return
		}
		if err := hooks.installTrust(d.proxy.ca.CertPath()); err != nil {
			trusted := hooks.isTrusted(caCertPath)
			status, code, message, cleanupRequired := trustOperationFailure(
				err, "install", trusted, hooks.cleanupTrust(),
			)
			d.recordTrustResult(code, message, cleanupRequired)
			writeDashboardMutationError(w, status, code, message, routing, trusted, cleanupRequired)
			return
		}
		if !hooks.isTrusted(caCertPath) {
			message := "The operating system completed CA setup without trusting the exact client certificate."
			d.recordTrustResult(caTrustInstallFailedCode, message, false)
			writeDashboardMutationError(w, http.StatusInternalServerError, caTrustInstallFailedCode,
				message, routing, false, false)
			return
		}
		d.recordTrustResult("", "", false)
	case "remove":
		if routingMustStayTrusted(routing) {
			writeDashboardMutationError(w, http.StatusConflict, "routing_must_be_disabled",
				"Disable WCF-owned routing completely before removing CA trust.", routing,
				hooks.isTrusted(caCertPath), d.routingStatusSnapshot().TrustCleanupRequired)
			return
		}
		outcome := d.removeDashboardCATrust(caCertPath, hooks)
		if outcome.failed() {
			slog.Warn("ca_trust_remove_failed", "code", outcome.Code, "err", outcome.Err)
			d.recordAndWriteTrustRemovalFailure(w, routing, outcome)
			return
		}
		d.recordTrustResult("", "", false)
	default:
		writeErr(w, 400, "action must be 'install' or 'remove'")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{
		"ok": true, "trusted": hooks.isTrusted(caCertPath),
		"tls_trust_state": dashboardTrustState(hooks.isTrusted(caCertPath), false),
	})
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
	authenticated := d.cfg.Snapshot()
	if shouldAutoActivateRouting(authenticated) && d.proxy != nil &&
		d.proxy.TLSEnabled() && systemProxySupported() {
		if _, err := d.activateStartupRouting(
			authenticated.ProxyAddr, authenticated.DashboardAddr, d.caCertPath(), true,
		); err != nil {
			slog.Warn("authentication_default_routing_failed", "err", err)
		}
	}

	dashURL := "http://" + snap.DashboardAddr

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Write([]byte(`<!DOCTYPE html>
<html><head>
<meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Authenticated — Bypass Gateway Client</title>
<style>
  @font-face { font-family: "Space Grotesk"; src: url("/fonts/space-grotesk-latin.woff2") format("woff2"); font-style: normal; font-weight: 300 700; font-display: swap; }
  @font-face { font-family: "JetBrains Mono"; src: url("/fonts/jetbrains-mono-latin.woff2") format("woff2"); font-style: normal; font-weight: 100 800; font-display: swap; }

  :root { --bg: #f5f4f0; --surface: #fff; --text: #161311; --text-2: #5F5E5A; --text-3: #888780; --border: rgba(0,0,0,0.06); --accent: #b92b17; --success: #1D9E75; --radius: 12px; --font: "Space Grotesk",-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif; }
  @media (prefers-color-scheme:dark) { :root { --bg:#161311; --surface:#211c19; --text:#f5f4ef; --text-2:#b4b2a9; --text-3:#888780; --border:rgba(255,255,255,0.06); --accent:#b92b17; } }
  * { box-sizing:border-box; margin:0; }
  body { font-family:var(--font); background:var(--bg); color:var(--text); display:flex; align-items:center; justify-content:center; min-height:100vh; padding:24px; }
  .card { background:var(--surface); border:0.5px solid var(--border); border-radius:var(--radius); padding:40px; max-width:420px; width:100%; text-align:center; box-shadow:0 4px 12px rgba(0,0,0,0.06); }
  .icon { width:56px; height:56px; border-radius:50%; background:var(--success); display:inline-flex; align-items:center; justify-content:center; margin-bottom:16px; }
  .icon svg { width:28px; height:28px; color:#fff; }
  h1 { font-size:20px; font-weight:600; margin-bottom:6px; }
  .sub { font-size:14px; color:var(--text-2); margin-bottom:24px; line-height:1.5; }
  .email { display:inline-block; font-size:13px; color:var(--text-3); background:var(--bg); border:0.5px solid var(--border); border-radius:6px; padding:4px 12px; margin-bottom:20px; }
  .btn { display:inline-flex; align-items:center; justify-content:center; gap:8px; height:44px; padding:0 24px; background:var(--accent); color:#fff; border:none; border-radius:8px; font-size:14px; font-weight:500; font-family:var(--font); cursor:pointer; text-decoration:none; transition:opacity .15s; width:100%; }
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
  <div class="hint">This window will close automatically. If it doesn't, click the button above or return to Bypass Gateway Client.</div>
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
<title>Error — Bypass Gateway Client</title>
<style>
  @font-face { font-family: "Space Grotesk"; src: url("/fonts/space-grotesk-latin.woff2") format("woff2"); font-style: normal; font-weight: 300 700; font-display: swap; }
  @font-face { font-family: "JetBrains Mono"; src: url("/fonts/jetbrains-mono-latin.woff2") format("woff2"); font-style: normal; font-weight: 100 800; font-display: swap; }

  :root { --bg:#f5f4f0; --surface:#fff; --text:#161311; --text-2:#5F5E5A; --text-3:#888780; --border:rgba(0,0,0,0.06); --accent:#b92b17; --danger:#C9372C; --radius:12px; --font:"Space Grotesk",-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif; }
  @media (prefers-color-scheme:dark) { :root { --bg:#161311; --surface:#211c19; --text:#f5f4ef; --text-2:#b4b2a9; --text-3:#888780; --border:rgba(255,255,255,0.06); --accent:#b92b17; } }
  * { box-sizing:border-box; margin:0; }
  body { font-family:var(--font); background:var(--bg); color:var(--text); display:flex; align-items:center; justify-content:center; min-height:100vh; padding:24px; }
  .card { background:var(--surface); border:0.5px solid var(--border); border-radius:var(--radius); padding:40px; max-width:420px; width:100%; text-align:center; box-shadow:0 4px 12px rgba(0,0,0,0.06); }
  .icon { width:56px; height:56px; border-radius:50%; background:var(--danger); display:inline-flex; align-items:center; justify-content:center; margin-bottom:16px; }
  .icon svg { width:28px; height:28px; color:#fff; }
  h1 { font-size:20px; font-weight:600; margin-bottom:6px; }
  .sub { font-size:14px; color:var(--text-2); margin-bottom:24px; line-height:1.5; }
  .detail { font-size:12px; color:var(--text-3); background:var(--bg); border:0.5px solid var(--border); border-radius:6px; padding:8px 12px; margin-bottom:20px; word-break:break-word; }
  .btn { display:inline-flex; align-items:center; justify-content:center; height:44px; padding:0 24px; background:var(--accent); color:#fff; border:none; border-radius:8px; font-size:14px; font-weight:500; font-family:var(--font); cursor:pointer; text-decoration:none; transition:opacity .15s; width:100%; }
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
