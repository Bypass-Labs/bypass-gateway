// main.go — WCF Client entry point.
//
// The WCF Client is a local proxy agent that routes AI API traffic through
// the WCF Gateway for policy enforcement. It runs on end-user workstations
// and is configured via App ID + Tenant URL (HYPR-style enrollment).
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"
)

var version = "dev"

func main() {
	mode := flag.String("mode", "", "Client mode: 'selfserve' or 'org'")
	gatewayURL := flag.String("gateway-url", "", "WCF gateway URL for self-serve login (default http://localhost:8081)")
	tenantURL := flag.String("tenant-url", "", "Organization gateway URL (e.g. https://wcf.company.com)")
	appID := flag.String("app-id", "", "Organization App ID")
	authToken := flag.String("auth-token", "", "Pre-provisioned auth token (optional)")
	listen := flag.String("listen", "", "Local proxy address (default localhost:8400)")
	dashboard := flag.String("dashboard", "", "Dashboard address (default localhost:8401)")
	install := flag.Bool("install", false, "Install as Windows service")
	remove := flag.Bool("remove", false, "Remove Windows service")
	clearProxy := flag.Bool("clear-proxy", false, "Undo any system proxy this client set, then exit (used by the uninstaller)")
	ver := flag.Bool("version", false, "Print version and exit")
	flag.Parse()

	if *ver {
		fmt.Println("wcf-client", version)
		return
	}

	// Set up logging: stderr + log file in config directory.
	logWriter := setupLogFile()
	slog.SetDefault(slog.New(slog.NewTextHandler(logWriter, &slog.HandlerOptions{Level: slog.LevelInfo})))

	slog.Info("wcf_client_starting", "version", version, "pid", os.Getpid())

	// --clear-proxy: revert any system proxy this client configured, then exit.
	// The MSI uninstaller runs this (impersonated, as the logged-in user) before
	// removing the binary — otherwise uninstalling leaves the OS pointed at a
	// dead localhost proxy and the machine loses all internet. Handled before
	// RunAsService / proxy startup since it neither runs as a service nor binds.
	if *clearProxy {
		cfg, err := LoadConfig()
		if err != nil {
			slog.Warn("clear_proxy_config_load_failed", "err", err)
			cfg = &Config{}
		}
		cfg.ApplyDefaults()
		applyRegistryConfig(cfg)
		proxyAddr := cfg.GetProxyAddr()
		if err := clearSystemProxy(proxyAddr); err != nil {
			slog.Error("clear_proxy_failed", "err", err)
			os.Exit(1)
		}
		slog.Info("system_proxy_cleared_via_flag", "addr", proxyAddr)
		return
	}

	// If launched by the Windows Service Control Manager, run under the
	// service control loop and return when it stops. No-op on other platforms.
	if RunAsService() {
		return
	}

	// Load config from disk.
	cfg, err := LoadConfig()
	if err != nil {
		slog.Error("config_load_failed", "err", err)
		showFatalError("Failed to load configuration: " + err.Error())
		os.Exit(1)
	}
	cfg.ApplyDefaults()

	// CLI flags override config file values.
	if *mode != "" {
		cfg.SetMode(*mode)
	}
	if *gatewayURL != "" {
		cfg.SetGatewayURL(*gatewayURL)
	}
	if *tenantURL != "" {
		cfg.SetTenantURL(*tenantURL)
	}
	if *appID != "" {
		cfg.SetAppID(*appID)
	}
	if *authToken != "" {
		cfg.SetAuthToken(*authToken)
	}
	if *listen != "" {
		cfg.SetProxyAddr(*listen)
	}
	if *dashboard != "" {
		cfg.SetDashboardAddr(*dashboard)
	}

	// Auto-detect org mode when tenant-url + app-id are provided.
	snap := cfg.Snapshot()
	if snap.Mode == "" && snap.TenantURL != "" && snap.AppID != "" {
		cfg.SetMode("org")
	}

	// Also read from Windows registry (admin-pushed values) if available.
	applyRegistryConfig(cfg)

	// Service management.
	if *install {
		if err := InstallService(cfg); err != nil {
			slog.Error("service_install_failed", "err", err)
			showFatalError("Failed to install service: " + err.Error())
			os.Exit(1)
		}
		fmt.Println("WCF Client service installed successfully.")
		return
	}
	if *remove {
		if err := RemoveService(); err != nil {
			slog.Error("service_remove_failed", "err", err)
			showFatalError("Failed to remove service: " + err.Error())
			os.Exit(1)
		}
		fmt.Println("WCF Client service removed successfully.")
		return
	}

	// Single-instance guard: if a WCF Client is already running on this
	// dashboard address, don't start a second one (which would fail to bind
	// the ports and show a scary error). Just open the existing dashboard.
	runtimeCfg := cfg.Snapshot()
	if anotherInstanceRunning(runtimeCfg.DashboardAddr) {
		slog.Info("already_running", "dashboard", runtimeCfg.DashboardAddr)
		_ = openBrowser("http://" + runtimeCfg.DashboardAddr)
		return
	}

	// Persist any CLI-provided config values.
	if err := cfg.Save(); err != nil {
		slog.Warn("config_save_failed", "err", err)
	}

	// Load or generate the TLS inspection CA.
	var ca *WFCA
	wfca, err := LoadOrCreateCA(configDir())
	if err != nil {
		slog.Warn("tls_inspection_disabled", "err", err)
	} else {
		ca = wfca
		// Auto-install CA into user trust store if not already trusted.
		if !isCATrusted() {
			if err := installCATrust(ca.CertPath()); err != nil {
				slog.Warn("ca_trust_install_failed", "err", err)
			}
		}
	}

	// Auto-set system proxy so apps route through WCF.
	if !isSystemProxySet(runtimeCfg.ProxyAddr) {
		var caCertPath string
		if ca != nil {
			caCertPath = ca.CertPath()
		}
		if err := setSystemProxy(runtimeCfg.ProxyAddr, runtimeCfg.DashboardAddr, caCertPath); err != nil {
			slog.Warn("auto_proxy_setup_failed", "err", err)
		} else {
			slog.Info("auto_proxy_enabled", "addr", runtimeCfg.ProxyAddr)
		}
	}

	// Start proxy and dashboard.
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	proxy := NewProxy(cfg, ca)

	// Start policy enforcer for org-mode clients.
	if cfg.IsOrg() && cfg.Enrolled() {
		enforcer := NewPolicyEnforcer(cfg)
		proxy.SetEnforcer(enforcer)
		enforcer.Start()
		defer enforcer.Stop()
		slog.Info("enforcement_enabled", "tenant", cfg.GetTenantURL())
	}

	dash := NewDashboard(cfg, proxy)

	errCh := make(chan error, 2)
	go func() {
		if err := proxy.Start(); err != nil {
			slog.Error("proxy_start_failed", "addr", runtimeCfg.ProxyAddr, "err", err)
			errCh <- err
		}
	}()
	go func() {
		if err := dash.Start(); err != nil {
			slog.Error("dashboard_start_failed", "addr", runtimeCfg.DashboardAddr, "err", err)
			errCh <- err
		}
	}()

	// Wait briefly for startup errors before opening the browser.
	time.Sleep(300 * time.Millisecond)

	// Check if either component failed immediately.
	select {
	case err := <-errCh:
		// We may have already pointed the system proxy at ourselves above;
		// undo that so a failed start doesn't break the user's networking.
		// clearSystemProxy only touches settings that point at THIS proxy, so
		// it's safe to call unconditionally.
		_ = clearSystemProxy(runtimeCfg.ProxyAddr)
		msg := fmt.Sprintf("WCF Client failed to start:\n\n%s\n\nCheck if port %s or %s is already in use.\nLog file: %s",
			err.Error(), runtimeCfg.ProxyAddr, runtimeCfg.DashboardAddr, logFilePath())
		slog.Error("startup_failed", "err", err)
		showFatalError(msg)
		os.Exit(1)
	default:
		// No immediate error — startup OK.
	}

	slog.Info("wcf_client_up",
		"proxy", runtimeCfg.ProxyAddr,
		"dashboard", runtimeCfg.DashboardAddr,
		"enrolled", cfg.Enrolled(),
		"authenticated", cfg.Authenticated(),
	)

	// Auto-open browser only on first launch (no mode chosen yet) or
	// when already authenticated. Unauthenticated users with a mode set
	// should click Sign In from the dashboard — don't auto-open a
	// browser tab that may land on a 401 gateway wall.
	go func() {
		time.Sleep(200 * time.Millisecond)
		snap := cfg.Snapshot()
		if snap.Mode == "" {
			slog.Info("browser_autolaunch", "target", "setup", "reason", "first_launch")
			_ = openBrowser("http://" + snap.DashboardAddr + "/setup")
		} else if snap.AuthToken != "" || snap.Mode == "guest" {
			slog.Info("browser_autolaunch", "target", "dashboard", "reason", "authenticated_or_guest")
			_ = openBrowser("http://" + snap.DashboardAddr)
		} else {
			slog.Info("browser_autolaunch_skipped", "mode", snap.Mode, "reason", "not_authenticated")
		}
	}()

	// Background update check (no-op for dev builds / when opted out).
	startUpdateChecker(cfg, proxy, ctx.Done())

	select {
	case <-ctx.Done():
		slog.Info("shutting_down")
	case <-dash.ShutdownCh():
		slog.Info("shutdown_requested_via_api")
	case err := <-errCh:
		if err != nil {
			slog.Error("component_failed", "err", err)
		}
	}

	shutCtx, shutCancel := context.WithTimeout(context.Background(), 5_000_000_000) // 5s
	defer shutCancel()
	proxy.Shutdown(shutCtx)
	dash.Shutdown(shutCtx)

	// Restore the user's networking: clear the system proxy. clearSystemProxy
	// only clears settings that point at THIS proxy (and our own env vars), so
	// it is safe to call unconditionally — and unlike a gate on isSystemProxySet,
	// it still clears a dangling HTTPS_PROXY env var when the networksetup proxy
	// was turned off independently. Leaving it pointed at a dead localhost proxy
	// would break all apps.
	if err := clearSystemProxy(runtimeCfg.ProxyAddr); err != nil {
		slog.Warn("system_proxy_clear_failed", "err", err)
	} else {
		slog.Info("system_proxy_cleared")
	}
}

// anotherInstanceRunning reports whether a WCF Client is already serving on
// the given dashboard address. It probes the local health endpoint; a valid
// WCF health response means an instance is up. A port held by some unrelated
// service won't answer with WCF's health JSON, so genuine port conflicts still
// surface as a normal startup error.
func anotherInstanceRunning(dashboardAddr string) bool {
	client := &http.Client{Timeout: 500 * time.Millisecond}
	resp, err := client.Get("http://" + dashboardAddr + "/api/health")
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return false
	}
	var h struct {
		Status string `json:"status"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&h); err != nil {
		return false
	}
	return h.Status == "ok"
}

// logFilePath returns the path to the log file.
func logFilePath() string {
	return filepath.Join(configDir(), "wcf-client.log")
}

// setupLogFile creates a log writer that writes to both stderr and a log file.
func setupLogFile() io.Writer {
	dir := configDir()
	_ = os.MkdirAll(dir, 0o700)
	logPath := filepath.Join(dir, "wcf-client.log")
	f, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return os.Stderr
	}
	// File first: on Windows GUI subsystem (-H windowsgui), os.Stderr may
	// be invalid/NUL.  io.MultiWriter stops on first error, so writing
	// the file before stderr ensures logs are persisted.
	return io.MultiWriter(f, os.Stderr)
}
