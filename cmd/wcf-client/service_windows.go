//go:build windows

package main

import (
	"context"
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
const serviceDesc = "WebCook Firewall Client — local AI traffic proxy"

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
	snap := cfg.Snapshot()

	var ca *WFCA
	if wfca, err := LoadOrCreateCA(configDir()); err == nil {
		ca = wfca
		if !isCATrusted() {
			if err := installCATrust(ca.CertPath()); err != nil {
				slog.Warn("service_ca_trust_install_failed", "err", err)
			}
		}
	} else {
		// Without a CA, HTTPS runs as plain CONNECT passthrough with no
		// inspection — surface it instead of silently degrading.
		slog.Error("service_ca_load_failed", "err", err)
	}

	// Auto-set system proxy.
	if !isSystemProxySet(snap.ProxyAddr) {
		var caCertPath string
		if ca != nil {
			caCertPath = ca.CertPath()
		}
		_ = setSystemProxy(snap.ProxyAddr, snap.DashboardAddr, caCertPath)
	}

	proxy := NewProxy(cfg, ca)
	dash := NewDashboard(cfg, proxy)

	// Update checker, tied to service stop.
	updStop := make(chan struct{})
	defer close(updStop)
	startUpdateChecker(cfg, proxy, updStop)

	errCh := make(chan error, 2)
	go func() { errCh <- proxy.Start() }()
	go func() { errCh <- dash.Start() }()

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
				cancel()
				// Restore networking: clear the system proxy if we set it
				// (mirrors the foreground shutdown path in main.go).
				if isSystemProxySet(snap.ProxyAddr) {
					_ = clearSystemProxy(snap.ProxyAddr)
				}
				return false, 0
			}
		case err := <-errCh:
			if err != nil {
				slog.Error("service_component_failed", "err", err)
				// Restore networking before exiting. setSystemProxy ran at
				// startup (line ~51), so without this the system proxy is left
				// pointing at a now-dead localhost:8400 and the machine loses
				// all internet. clearSystemProxy only reverts settings that
				// point at this proxy, so it is safe to call unconditionally.
				_ = clearSystemProxy(snap.ProxyAddr)
				return true, 1
			}
		}
	}
}

// InstallService registers the WCF Client as a Windows service.
func InstallService(cfg *Config) error {
	exePath, err := os.Executable()
	if err != nil {
		return fmt.Errorf("get executable path: %w", err)
	}

	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("connect to service manager: %w", err)
	}
	defer m.Disconnect()

	// Build service args with baked-in config (match darwin/linux: persist the
	// full effective config, not just tenant/app, so service restarts honor it).
	snap := cfg.Snapshot()
	var args []string
	if snap.Mode != "" {
		args = append(args, "--mode", snap.Mode)
	}
	if snap.GatewayURL != "" {
		args = append(args, "--gateway-url", snap.GatewayURL)
	}
	if snap.TenantURL != "" {
		args = append(args, "--tenant-url", snap.TenantURL)
	}
	if snap.AppID != "" {
		args = append(args, "--app-id", snap.AppID)
	}
	if snap.ProxyAddr != "" {
		args = append(args, "--listen", snap.ProxyAddr)
	}
	if snap.DashboardAddr != "" {
		args = append(args, "--dashboard", snap.DashboardAddr)
	}

	s, err := m.CreateService(serviceName, exePath, mgr.Config{
		DisplayName:  "WCF Client",
		Description:  serviceDesc,
		StartType:    mgr.StartAutomatic,
		ErrorControl: mgr.ErrorNormal,
	}, args...)
	if err != nil {
		return fmt.Errorf("create service: %w", err)
	}
	defer s.Close()

	// Write config to registry so it persists across service restarts.
	if snap.TenantURL != "" || snap.AppID != "" {
		writeRegistryConfig(cfg)
	}

	slog.Info("service_installed", "name", serviceName)
	return nil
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
