//go:build darwin

package main

import (
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"text/template"
)

const launchAgentLabel = "ai.webcook.wcf-client"

func launchAgentPath() string {
	home, _ := os.UserHomeDir()
	return filepath.Join(home, "Library", "LaunchAgents", launchAgentLabel+".plist")
}

var clientPlistTmpl = template.Must(template.New("plist").Parse(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>             <string>{{.Label}}</string>
  <key>ProgramArguments</key>
  <array>
    <string>{{.Binary}}</string>
    {{- if .TenantURL}}
    <string>--tenant-url</string> <string>{{.TenantURL}}</string>
    {{- end}}
    {{- if .AppID}}
    <string>--app-id</string>     <string>{{.AppID}}</string>
    {{- end}}
    {{- if .Mode}}
    <string>--mode</string>       <string>{{.Mode}}</string>
    {{- end}}
    {{- if .GatewayURL}}
    <string>--gateway-url</string><string>{{.GatewayURL}}</string>
    {{- end}}
    {{- if .Listen}}
    <string>--listen</string>     <string>{{.Listen}}</string>
    {{- end}}
    {{- if .Dashboard}}
    <string>--dashboard</string>  <string>{{.Dashboard}}</string>
    {{- end}}
  </array>
  <key>RunAtLoad</key>          <true/>
  <key>KeepAlive</key>          <true/>
  <key>StandardOutPath</key>    <string>{{.LogDir}}/wcf-client.log</string>
  <key>StandardErrorPath</key>  <string>{{.LogDir}}/wcf-client.err</string>
</dict>
</plist>
`))

// InstallService registers the WCF Client as a macOS LaunchAgent.
func InstallService(cfg *Config) error {
	exePath, err := os.Executable()
	if err != nil {
		return fmt.Errorf("get executable path: %w", err)
	}

	home, _ := os.UserHomeDir()
	logDir := filepath.Join(home, ".wcf", "logs")
	if err := os.MkdirAll(logDir, 0755); err != nil {
		return fmt.Errorf("mkdir logs: %w", err)
	}

	plistPath := launchAgentPath()
	if err := os.MkdirAll(filepath.Dir(plistPath), 0755); err != nil {
		return fmt.Errorf("mkdir LaunchAgents: %w", err)
	}

	f, err := os.Create(plistPath)
	if err != nil {
		return fmt.Errorf("create plist: %w", err)
	}
	defer f.Close()

	data := map[string]string{
		"Label":      launchAgentLabel,
		"Binary":     exePath,
		"LogDir":     logDir,
		"Mode":       cfg.Mode,
		"GatewayURL": cfg.GatewayURL,
		"TenantURL":  cfg.TenantURL,
		"AppID":      cfg.AppID,
		"Listen":     cfg.ProxyAddr,
		"Dashboard":  cfg.DashboardAddr,
	}
	if err := clientPlistTmpl.Execute(f, data); err != nil {
		return fmt.Errorf("write plist: %w", err)
	}

	slog.Info("service_installed", "label", launchAgentLabel, "plist", plistPath)
	return nil
}

// RemoveService stops and removes the LaunchAgent.
func RemoveService() error {
	_ = exec.Command("launchctl", "unload", launchAgentPath()).Run()
	if err := os.Remove(launchAgentPath()); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove plist: %w", err)
	}
	slog.Info("service_removed", "label", launchAgentLabel)
	return nil
}

// applyRegistryConfig is a no-op on macOS (no registry).
func applyRegistryConfig(_ *Config) {}

// RunAsService is Windows-only; on macOS the binary runs in the foreground
// under launchd, so this is a no-op.
func RunAsService() bool { return false }
