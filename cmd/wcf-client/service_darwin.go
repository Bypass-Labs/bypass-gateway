//go:build darwin

package main

import (
	"encoding/xml"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"text/template"
)

const launchAgentLabel = "ai.webcook.wcf-client"

func launchAgentPath() string {
	home, _ := os.UserHomeDir()
	return filepath.Join(home, "Library", "LaunchAgents", launchAgentLabel+".plist")
}

// xmlEscape escapes a value for safe inclusion in plist XML <string> elements.
// text/template does no escaping, so a path or URL containing &, <, or > would
// otherwise produce an unparseable plist.
func xmlEscape(s string) string {
	var b strings.Builder
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

var clientPlistTmpl = template.Must(template.New("plist").Funcs(template.FuncMap{
	"x": xmlEscape,
}).Parse(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>             <string>{{x .Label}}</string>
  <key>ProgramArguments</key>
  <array>
    <string>{{x .Binary}}</string>
    {{- if .TenantURL}}
    <string>--tenant-url</string> <string>{{x .TenantURL}}</string>
    {{- end}}
    {{- if .AppID}}
    <string>--app-id</string>     <string>{{x .AppID}}</string>
    {{- end}}
    {{- if .Mode}}
    <string>--mode</string>       <string>{{x .Mode}}</string>
    {{- end}}
    {{- if .GatewayURL}}
    <string>--gateway-url</string><string>{{x .GatewayURL}}</string>
    {{- end}}
    {{- if .Listen}}
    <string>--listen</string>     <string>{{x .Listen}}</string>
    {{- end}}
    {{- if .Dashboard}}
    <string>--dashboard</string>  <string>{{x .Dashboard}}</string>
    {{- end}}
  </array>
  <key>RunAtLoad</key>          <true/>
  <key>KeepAlive</key>          <true/>
  <key>ThrottleInterval</key>   <integer>30</integer>
  <key>StandardOutPath</key>    <string>{{x .LogDir}}/wcf-client.log</string>
  <key>StandardErrorPath</key>  <string>{{x .LogDir}}/wcf-client.err</string>
</dict>
</plist>
`))

// InstallService registers the WCF Client as a macOS LaunchAgent.
func InstallService(cfg *Config) error {
	if err := persistServiceConfig(cfg); err != nil {
		return err
	}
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

	snap := cfg.Snapshot()
	data := map[string]string{
		"Label":      launchAgentLabel,
		"Binary":     exePath,
		"LogDir":     logDir,
		"Mode":       snap.Mode,
		"GatewayURL": snap.GatewayURL,
		"TenantURL":  snap.TenantURL,
		"AppID":      snap.AppID,
		"Listen":     snap.ProxyAddr,
		"Dashboard":  snap.DashboardAddr,
	}
	if err := clientPlistTmpl.Execute(f, data); err != nil {
		return fmt.Errorf("write plist: %w", err)
	}
	f.Close() // flush before launchctl reads it

	// Load the agent into the current GUI session so --install starts it now;
	// otherwise it would only run after the next login (RunAtLoad). Unload
	// first so re-install is idempotent.
	_ = exec.Command("launchctl", "unload", plistPath).Run()
	if err := exec.Command("launchctl", "load", "-w", plistPath).Run(); err != nil {
		slog.Warn("service_launchctl_load_failed", "plist", plistPath, "err", err)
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
