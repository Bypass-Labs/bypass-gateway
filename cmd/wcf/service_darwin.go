//go:build darwin

package main

import (
	"bytes"
	"errors"
	"fmt"
	"html/template"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

const launchAgentLabel = "ai.webcook.wcf"

func newServicer() servicer { return &darwinService{} }

type darwinService struct{}

func launchAgentPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("determine home directory: %w", err)
	}
	return filepath.Join(home, "Library", "LaunchAgents", launchAgentLabel+".plist"), nil
}

var plistTmpl = template.Must(template.New("plist").Option("missingkey=error").Parse(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>             <string>{{.Label}}</string>
  <key>ProgramArguments</key>
  <array>
    <string>{{.Binary}}</string>
    <string>--addr</string>    <string>{{.Addr}}</string>
    <string>--configs</string> <string>{{.ConfigsDir}}</string>
  </array>
  <key>EnvironmentVariables</key>
  <dict>
    <key>AIFW_DEMO_IGNORE_ENV_FILE</key><string>1</string>
    <key>AIFW_DEMO_SCRIPTED_ONLY</key><string>{{.ScriptedOnly}}</string>
    <key>AIFW_DEMO_ANTHROPIC_KEY</key><string>{{.AnthropicKey}}</string>
    <key>AIFW_JUDGE_GROQ_KEY</key><string>{{.GroqKey}}</string>
    <key>AIFW_DEMO_DATABASE_URL</key><string>{{.DatabaseURL}}</string>
    <key>AIFW_DEMO_AUDIT_HMAC_KEY_FILE</key><string>{{.AuditHMACKeyFile}}</string>
    <key>DEMO_ADMIN_EMAIL</key><string>{{.AdminEmail}}</string>
    <key>DEMO_ADMIN_PASSWORD</key><string>{{.AdminPassword}}</string>
    {{range .ClearedEnvironment -}}
    <key>{{.}}</key><string></string>
    {{end}}
  </dict>
  <key>RunAtLoad</key>    <true/>
  <key>KeepAlive</key>   <true/>
  <key>Umask</key>       <integer>63</integer>
  <key>StandardOutPath</key> <string>{{.LogDir}}/wcf.log</string>
  <key>StandardErrorPath</key><string>{{.LogDir}}/wcf.err</string>
</dict>
</plist>
`))

func (s *darwinService) Install(binaryPath string, cfg *wcfConfig) error {
	if err := validateConfig(cfg); err != nil {
		return err
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return fmt.Errorf("determine home directory: %w", err)
	}
	logDir := filepath.Join(home, ".wcf", "logs")
	if err := os.MkdirAll(logDir, 0o700); err != nil {
		return fmt.Errorf("mkdir logs: %w", err)
	}
	if err := os.Chmod(logDir, 0o700); err != nil {
		return fmt.Errorf("secure log directory: %w", err)
	}

	plistPath, err := launchAgentPath()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(plistPath), 0o700); err != nil {
		return fmt.Errorf("mkdir LaunchAgents: %w", err)
	}
	absBinary, err := filepath.Abs(binaryPath)
	if err != nil {
		return fmt.Errorf("resolve gateway binary: %w", err)
	}
	info, err := os.Stat(absBinary)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&0o111 == 0 {
		return fmt.Errorf("gateway binary is not an executable regular file: %s", absBinary)
	}

	addr := cfg.ListenAddr
	if addr == "" {
		addr = "127.0.0.1:8081"
	}

	var rendered bytes.Buffer
	if err := plistTmpl.Execute(&rendered, map[string]any{
		"Label":              launchAgentLabel,
		"Binary":             absBinary,
		"Addr":               addr,
		"ConfigsDir":         cfg.ConfigsDir,
		"ScriptedOnly":       envFlag(cfg.scriptedOnly()),
		"AnthropicKey":       cfg.AnthropicKey,
		"GroqKey":            cfg.GroqKey,
		"DatabaseURL":        cfg.DatabaseURL,
		"AuditHMACKeyFile":   cfg.AuditHMACKeyFile,
		"AdminEmail":         cfg.AdminEmail,
		"AdminPassword":      cfg.AdminPassword,
		"ClearedEnvironment": clearedDemoEnvironment,
		"LogDir":             logDir,
	}); err != nil {
		return fmt.Errorf("render launch agent: %w", err)
	}
	if err := writePrivateAtomic(plistPath, rendered.Bytes()); err != nil {
		return fmt.Errorf("write launch agent: %w", err)
	}
	return nil
}

func (s *darwinService) Start() error {
	path, err := launchAgentPath()
	if err != nil {
		return err
	}
	return runLaunchctl("load", "-w", path)
}

func (s *darwinService) Stop() error {
	if _, err := s.Status(); errors.Is(err, errServiceInactive) {
		return nil
	} else if err != nil {
		return err
	}
	return runLaunchctl("remove", launchAgentLabel)
}

func (s *darwinService) Status() (string, error) {
	out, err := exec.Command("launchctl", "list", launchAgentLabel).CombinedOutput()
	if err != nil {
		detail := strings.TrimSpace(string(out))
		if launchctlServiceMissing(detail, err) {
			return "not running", errServiceInactive
		}
		if detail == "" {
			detail = err.Error()
		}
		return "", fmt.Errorf("launchctl list %s: %s", launchAgentLabel, detail)
	}
	return strings.TrimSpace(string(out)), nil
}

func (s *darwinService) Logs() error {
	home, err := os.UserHomeDir()
	if err != nil {
		return fmt.Errorf("determine home directory: %w", err)
	}
	logDir := filepath.Join(home, ".wcf", "logs")
	cmd := exec.Command("tail", "-f", filepath.Join(logDir, "wcf.log"), filepath.Join(logDir, "wcf.err"))
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd.Run()
}

func (s *darwinService) Uninstall() error {
	path, err := launchAgentPath()
	if err != nil {
		return err
	}
	if err := s.Stop(); err != nil {
		return fmt.Errorf("stop service: %w", err)
	}
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	return os.Remove(path)
}

func runLaunchctl(args ...string) error {
	out, err := exec.Command("launchctl", args...).CombinedOutput()
	if err == nil {
		return nil
	}
	detail := strings.TrimSpace(string(out))
	if detail == "" {
		detail = err.Error()
	}
	return fmt.Errorf("launchctl %s: %s", strings.Join(args, " "), detail)
}

func launchctlServiceMissing(detail string, err error) bool {
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) {
		return false
	}
	if exitErr.ExitCode() == 113 {
		return true
	}
	detail = strings.ToLower(detail)
	return strings.Contains(detail, "could not find service") ||
		strings.Contains(detail, "could not find specified service") ||
		strings.Contains(detail, "no such process")
}
