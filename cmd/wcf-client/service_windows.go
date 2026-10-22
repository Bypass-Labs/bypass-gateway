//go:build windows

package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

const serviceName = "WCFClient"
const serviceDesc = "Bypass Gateway Client — local AI traffic visibility and gateway connection"

// wcfService implements svc.Handler.
type wcfService struct{}

func (s *wcfService) Execute(args []string, r <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	status <- svc.Status{State: svc.StartPending}

	cfg, err := LoadConfig()
	if err != nil {
		slog.Error("service_config_load", "err", err)
		return true, 1
	}
	cfg.ApplyDefaults()
	applyRegistryConfig(cfg)
	if snap := cfg.Snapshot(); snap.Mode == "" && snap.TenantURL != "" && snap.AppID != "" {
		cfg.SetMode("org")
	}
	applySafeClientListenAddresses(cfg)
	snap := cfg.Snapshot()

	caStartup := initializeTLSCA(configDir(), snap, clearSystemProxy, removeCATrust)
	ca, caInitErr := caStartup.CA, caStartup.Err
	if caStartup.RecoveredFrom != nil && caStartup.Err == nil {
		slog.Warn("service_tls_ca_repaired", "previous_error", caStartup.RecoveredFrom)
	}
	if caInitErr != nil {
		// Without a CA, HTTPS runs as plain CONNECT passthrough with no
		// inspection — surface it instead of silently degrading.
		slog.Error("service_ca_load_failed", "err", caInitErr)
	}
	caCertPath := localCACertPath()
	trustCheck := func(string) bool { return false }
	if ca != nil {
		caCertPath = ca.CertPath()
		trustCheck = isCATrusted
	}
	cleared, reconcileErr := reconcileStartupRoutingTrust(
		snap.ProxyAddr, snap.DashboardAddr, caCertPath,
		inspectSystemProxy, clearSystemProxy, trustCheck,
	)
	if reconcileErr != nil {
		caInitErr = errors.Join(caInitErr, fmt.Errorf("disable untrusted startup routing: %w", reconcileErr))
		ca = nil
		slog.Error("service_startup_routing_trust_reconciliation_failed", "err", reconcileErr)
	} else if cleared {
		slog.Warn("service_startup_routing_cleared_without_ca_trust")
	}

	proxy := NewProxy(cfg, ca)
	proxy.SetTLSInitializationError(caInitErr)
	var startupEnforcer *PolicyEnforcer
	if cfg.IsOrg() && cfg.Enrolled() {
		enforcer := NewPolicyEnforcer(cfg)
		if restoreErr := enforcer.RestoreLastKnownGood(); restoreErr != nil && !errors.Is(restoreErr, errNoPersistedPolicyBundle) {
			slog.Warn("policy_cache_restore_failed", "err", restoreErr)
		}
		proxy.SetEnforcer(enforcer)
		startupEnforcer = enforcer
	}
	dash := NewDashboard(cfg, proxy)

	// Update checker, tied to service stop.
	updStop := make(chan struct{})
	defer close(updStop)
	startUpdateChecker(cfg, proxy, updStop)

	errCh := make(chan error, 2)
	go func() { errCh <- proxy.Start() }()
	go func() { errCh <- dash.Start() }()
	if startupEnforcer != nil {
		goSafe("initial_policy_sync", startupEnforcer.Start)
	}

	status <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	slog.Info("service_running", "proxy", snap.ProxyAddr, "dashboard", snap.DashboardAddr)

	for {
		select {
		case c := <-r:
			switch c.Cmd {
			case svc.Stop, svc.Shutdown:
				status <- svc.Status{State: svc.StopPending}
				slog.Info("service_stopping")
				ctx, cancel := contextWithTimeout(5 * time.Second)
				proxy.Shutdown(ctx)
				dash.Shutdown(ctx)
				proxy.ClearEnforcer()
				cancel()
				// Clear every WCF-owned routing layer, including partial coverage.
				if clearErr := clearSystemProxy(snap.ProxyAddr, snap.DashboardAddr, localCACertPath()); clearErr != nil {
					slog.Error("service_stop_routing_cleanup_failed", "err", clearErr)
				}
				return false, 0
			}
		case err := <-errCh:
			if err != nil {
				slog.Error("service_component_failed", "err", err)
				// Restore networking before exiting. Proxy settings can outlive
				// the process after the user explicitly enables them.
				if clearErr := clearSystemProxy(snap.ProxyAddr, snap.DashboardAddr, localCACertPath()); clearErr != nil {
					slog.Error("service_failure_routing_cleanup_failed", "err", clearErr)
				}
				return true, 1
			}
		}
	}
}

// InstallService deliberately refuses new LocalSystem services. Proxy routing,
// CA trust, and interactive credentials are per-user on Windows; running them
// under LocalSystem would report success while configuring the wrong profile.
func InstallService(_ *Config) error {
	return windowsServiceInstallError()
}

// RemoveService stops and deletes the Windows service.
func RemoveService() error {
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("connect to service manager: %w", err)
	}
	defer m.Disconnect()

	s, err := m.OpenService(serviceName)
	if err != nil {
		return fmt.Errorf("open service: %w", err)
	}
	defer s.Close()

	// Best-effort stop.
	s.Control(svc.Stop)
	time.Sleep(2 * time.Second)

	if err := s.Delete(); err != nil {
		return fmt.Errorf("delete service: %w", err)
	}
	slog.Info("service_removed", "name", serviceName)
	return nil
}

// applyRegistryConfig reads admin-pushed values from HKLM\SOFTWARE\WCF.
func applyRegistryConfig(cfg *Config) {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\WCF`, registry.READ)
	if err != nil {
		return
	}
	defer k.Close()

	snap := cfg.Snapshot()
	tenantURL, appID := snap.TenantURL, snap.AppID
	if v, _, err := k.GetStringValue("TenantURL"); err == nil && v != "" && tenantURL == "" {
		tenantURL = v
	}
	if v, _, err := k.GetStringValue("AppID"); err == nil && v != "" && appID == "" {
		appID = v
	}
	cfg.SetEnrollment(tenantURL, appID)
	if v, _, err := k.GetIntegerValue("UpdateCheck"); err == nil && v == 0 {
		cfg.SetUpdateChecksDisabled(true)
	}
}

func writeRegistryConfig(cfg *Config) {
	k, _, err := registry.CreateKey(registry.LOCAL_MACHINE, `SOFTWARE\WCF`, registry.SET_VALUE)
	if err != nil {
		slog.Warn("registry_write_failed", "err", err)
		return
	}
	defer k.Close()
	snap := cfg.Snapshot()
	if snap.TenantURL != "" {
		k.SetStringValue("TenantURL", snap.TenantURL)
	}
	if snap.AppID != "" {
		k.SetStringValue("AppID", snap.AppID)
	}
}

// contextWithTimeout wraps context.Background with a timeout.
func contextWithTimeout(d time.Duration) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), d)
}

// RunAsService checks if we're running as a Windows service and handles it.
func RunAsService() bool {
	isService, err := svc.IsWindowsService()
	if err != nil || !isService {
		return false
	}
	svc.Run(serviceName, &wcfService{})
	return true
}

// init for Windows: auto-detect service mode.
func init() {
	// Register a deferred check that main() can call.
}

// msiProperties reads TENANT_URL and APP_ID from the MSI install location
// (they get written to registry by the MSI custom actions).
func msiProperties() (tenantURL, appID string) {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\WCF`, registry.READ)
	if err != nil {
		return "", ""
	}
	defer k.Close()
	tenantURL, _, _ = k.GetStringValue("TenantURL")
	appID, _, _ = k.GetStringValue("AppID")
	return
}

// installDir returns the directory where the WCF client is installed.
func installDir() string {
	exe, err := os.Executable()
	if err != nil {
		return `C:\Program Files\WCF`
	}
	return filepath.Dir(exe)
}

// buildServiceArgs joins tenant-url and app-id flags for the service command line.
func buildServiceArgs(cfg *Config) string {
	snap := cfg.Snapshot()
	var parts []string
	if snap.TenantURL != "" {
		parts = append(parts, "--tenant-url", snap.TenantURL)
	}
	if snap.AppID != "" {
		parts = append(parts, "--app-id", snap.AppID)
	}
	return strings.Join(parts, " ")
}
