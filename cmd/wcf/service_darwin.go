//go:build darwin

package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"text/template"
)

const launchAgentLabel = "ai.webcook.wcf"

func newServicer() servicer { return &darwinService{} }

type darwinService struct{}

func launchAgentPath() string {
	home, _ := os.UserHomeDir()
	return filepath.Join(home, "Library", "LaunchAgents", launchAgentLabel+".plist")
}

var plistTmpl = template.Must(template.New("plist").Parse(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>             <string>{{.Label}}</string>
  <key>ProgramArguments</key>
  <array>
    <string>{{.Binary}}</string>
    <string>--addr</string>    <string>{{.Addr}}</string>
  </array>
  <key>EnvironmentVariables</key>
  <dict>
    {{- if .AnthropicKey}}
    <key>AIFW_DEMO_ANTHROPIC_KEY</key><string>{{.AnthropicKey}}</string>
    {{- end}}
    {{- if .GroqKey}}
    <key>AIFW_JUDGE_GROQ_KEY</key><string>{{.GroqKey}}</string>
    {{- end}}
    {{- if .DatabaseURL}}
    <key>AIFW_DEMO_DATABASE_URL</key><string>{{.DatabaseURL}}</string>
    {{- end}}
  </dict>
  <key>RunAtLoad</key>    <true/>
  <key>KeepAlive</key>   <true/>
  <key>StandardOutPath</key> <string>{{.LogDir}}/wcf.log</string>
  <key>StandardErrorPath</key><string>{{.LogDir}}/wcf.err</string>
</dict>
</plist>
`))

func (s *darwinService) Install(binaryPath string, cfg *wcfConfig) error {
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

	addr := cfg.ListenAddr
	if addr == "" {
		addr = "127.0.0.1:8081"
	}

	return plistTmpl.Execute(f, map[string]string{
		"Label":        launchAgentLabel,
		"Binary":       binaryPath,
		"Addr":         addr,
		"AnthropicKey": cfg.AnthropicKey,
		"GroqKey":      cfg.GroqKey,
		"DatabaseURL":  cfg.DatabaseURL,
		"LogDir":       logDir,
	})
}

func (s *darwinService) Start() error {
	return exec.Command("launchctl", "load", "-w", launchAgentPath()).Run()
}

func (s *darwinService) Stop() error {
	return exec.Command("launchctl", "unload", launchAgentPath()).Run()
}

func (s *darwinService) Status() (string, error) {
	out, err := exec.Command("launchctl", "list", launchAgentLabel).CombinedOutput()
	if err != nil {
		return "not running", nil
	}
	return strings.TrimSpace(string(out)), nil
}

func (s *darwinService) Logs() error {
	home, _ := os.UserHomeDir()
	logFile := filepath.Join(home, ".wcf", "logs", "wcf.log")
	cmd := exec.Command("tail", "-f", logFile)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd.Run()
}

func (s *darwinService) Uninstall() error {
	_ = exec.Command("launchctl", "unload", launchAgentPath()).Run()
	return os.Remove(launchAgentPath())
}
