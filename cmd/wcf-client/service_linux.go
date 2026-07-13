//go:build linux

package main

import (
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"text/template"
)

const systemdUnit = "wcf-client.service"

var clientUnitTmpl = template.Must(template.New("unit").Parse(`[Unit]
Description=WebCook Firewall Client — local AI traffic proxy
After=network.target

[Service]
ExecStart={{.Binary}}{{if .Mode}} --mode {{.Mode}}{{end}}{{if .GatewayURL}} --gateway-url {{.GatewayURL}}{{end}}{{if .TenantURL}} --tenant-url {{.TenantURL}}{{end}}{{if .AppID}} --app-id {{.AppID}}{{end}}{{if .Listen}} --listen {{.Listen}}{{end}}{{if .Dashboard}} --dashboard {{.Dashboard}}{{end}}
Restart=on-failure
RestartSec=5

[Install]
WantedBy=default.target
`))

// InstallService registers the WCF Client as a systemd user service.
func InstallService(cfg *Config) error {
	if err := persistServiceConfig(cfg); err != nil {
		return err
	}
	exePath, err := os.Executable()
	if err != nil {
		return fmt.Errorf("get executable path: %w", err)
	}

	// Write as user service (~/.config/systemd/user/)
	home, _ := os.UserHomeDir()
	unitDir := home + "/.config/systemd/user"
	if err := os.MkdirAll(unitDir, 0755); err != nil {
		return fmt.Errorf("mkdir systemd user dir: %w", err)
	}

	unitPath := unitDir + "/" + systemdUnit
	f, err := os.Create(unitPath)
	if err != nil {
		return fmt.Errorf("create unit: %w", err)
	}
	defer f.Close()

	snap := cfg.Snapshot()
	data := map[string]string{
		"Binary":     exePath,
		"Mode":       snap.Mode,
		"GatewayURL": snap.GatewayURL,
		"TenantURL":  snap.TenantURL,
		"AppID":      snap.AppID,
		"Listen":     snap.ProxyAddr,
		"Dashboard":  snap.DashboardAddr,
	}
	if err := clientUnitTmpl.Execute(f, data); err != nil {
		return fmt.Errorf("write unit: %w", err)
	}

	_ = exec.Command("systemctl", "--user", "daemon-reload").Run()
	if err := exec.Command("systemctl", "--user", "enable", "--now", systemdUnit).Run(); err != nil {
		return fmt.Errorf("enable and start service: %w", err)
	}

	slog.Info("service_installed", "unit", systemdUnit)
	return nil
}

// RemoveService stops and removes the systemd user service.
func RemoveService() error {
	_ = exec.Command("systemctl", "--user", "stop", systemdUnit).Run()
	_ = exec.Command("systemctl", "--user", "disable", systemdUnit).Run()

	home, _ := os.UserHomeDir()
	unitPath := home + "/.config/systemd/user/" + systemdUnit
	if err := os.Remove(unitPath); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove unit: %w", err)
	}

	_ = exec.Command("systemctl", "--user", "daemon-reload").Run()
	slog.Info("service_removed", "unit", systemdUnit)
	return nil
}

// applyRegistryConfig is a no-op on Linux (no registry).
func applyRegistryConfig(_ *Config) {}

// RunAsService is Windows-only; on Linux the binary runs in the foreground
// under systemd, so this is a no-op.
func RunAsService() bool { return false }
