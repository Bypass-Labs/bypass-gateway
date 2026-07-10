//go:build linux

package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"text/template"
)

const systemdUnit = "wcf.service"

func newServicer() servicer { return &linuxService{} }

type linuxService struct{}

var unitTmpl = template.Must(template.New("unit").Option("missingkey=error").Parse(`[Unit]
Description=WebCook AI-Firewall gateway
After=network.target

[Service]
ExecStart={{.Binary}} --addr {{.Addr}} --configs {{.ConfigsDir}}
Restart=on-failure
RestartSec=5
UMask=0077
NoNewPrivileges=true
Environment="AIFW_DEMO_IGNORE_ENV_FILE=1"
Environment={{.ScriptedOnly}}
Environment={{.AnthropicKey}}
Environment={{.GroqKey}}
Environment={{.DatabaseURL}}
Environment={{.AuditHMACKeyFile}}
Environment={{.AdminEmail}}
Environment={{.AdminPassword}}
{{range .ClearedEnvironment -}}
Environment={{.}}
{{end}}

[Install]
WantedBy=default.target
`))

func (s *linuxService) Install(binaryPath string, cfg *wcfConfig) error {
	if err := validateConfig(cfg); err != nil {
		return err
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

	unitPath, err := linuxUnitPath()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(unitPath), 0o700); err != nil {
		return fmt.Errorf("create systemd user directory: %w", err)
	}
	if err := os.Chmod(filepath.Dir(unitPath), 0o700); err != nil {
		return fmt.Errorf("secure systemd user directory: %w", err)
	}
	var rendered bytes.Buffer
	if err := unitTmpl.Execute(&rendered, map[string]any{
		"Binary":             systemdQuote(absBinary),
		"Addr":               systemdQuote(addr),
		"ConfigsDir":         systemdQuote(cfg.ConfigsDir),
		"ScriptedOnly":       envAssignment("AIFW_DEMO_SCRIPTED_ONLY", envFlag(cfg.scriptedOnly())),
		"AnthropicKey":       envAssignment("AIFW_DEMO_ANTHROPIC_KEY", cfg.AnthropicKey),
		"GroqKey":            envAssignment("AIFW_JUDGE_GROQ_KEY", cfg.GroqKey),
		"DatabaseURL":        envAssignment("AIFW_DEMO_DATABASE_URL", cfg.DatabaseURL),
		"AuditHMACKeyFile":   envAssignment("AIFW_DEMO_AUDIT_HMAC_KEY_FILE", cfg.AuditHMACKeyFile),
		"AdminEmail":         envAssignment("DEMO_ADMIN_EMAIL", cfg.AdminEmail),
		"AdminPassword":      envAssignment("DEMO_ADMIN_PASSWORD", cfg.AdminPassword),
		"ClearedEnvironment": clearedEnvironmentAssignments(),
	}); err != nil {
		return err
	}
	if err := writePrivateAtomic(unitPath, rendered.Bytes()); err != nil {
		return fmt.Errorf("write unit: %w", err)
	}
	if err := runSystemctl("daemon-reload"); err != nil {
		return err
	}
	if err := runSystemctl("enable", systemdUnit); err != nil {
		return err
	}
	return nil
}

func (s *linuxService) Start() error {
	return runSystemctl("start", systemdUnit)
}

func (s *linuxService) Stop() error {
	return runSystemctl("stop", systemdUnit)
}

func (s *linuxService) Status() (string, error) {
	out, err := exec.Command("systemctl", "--user", "status", systemdUnit).CombinedOutput()
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) && (exitErr.ExitCode() == 3 || exitErr.ExitCode() == 4) {
			status := strings.TrimSpace(string(out))
			if status == "" {
				status = "not running"
			}
			return status, errServiceInactive
		}
		detail := strings.TrimSpace(string(out))
		if detail == "" {
			detail = err.Error()
		}
		return "", fmt.Errorf("systemctl --user status %s: %s", systemdUnit, detail)
	}
	return strings.TrimSpace(string(out)), nil
}

func (s *linuxService) Logs() error {
	cmd := exec.Command("journalctl", "--user", "-u", systemdUnit, "-f", "--no-pager")
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd.Run()
}

func (s *linuxService) Uninstall() error {
	unitPath, err := linuxUnitPath()
	if err != nil {
		return err
	}
	unitExists := true
	if _, err := os.Lstat(unitPath); errors.Is(err, os.ErrNotExist) {
		unitExists = false
	} else if err != nil {
		return err
	}
	if _, err := s.Status(); err == nil {
		if err := runSystemctl("stop", systemdUnit); err != nil {
			return err
		}
	} else if !errors.Is(err, errServiceInactive) {
		return err
	}
	if !unitExists {
		return runSystemctl("daemon-reload")
	}
	if err := runSystemctl("disable", systemdUnit); err != nil {
		return err
	}
	if err := os.Remove(unitPath); err != nil {
		return err
	}
	if err := runSystemctl("daemon-reload"); err != nil {
		return err
	}
	return nil
}

func systemdQuote(value string) string {
	return strconv.Quote(strings.ReplaceAll(value, "%", "%%"))
}

func envAssignment(name, value string) string {
	return systemdQuote(name + "=" + value)
}

func clearedEnvironmentAssignments() []string {
	assignments := make([]string, 0, len(clearedDemoEnvironment))
	for _, name := range clearedDemoEnvironment {
		assignments = append(assignments, envAssignment(name, ""))
	}
	return assignments
}

func linuxUnitPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("determine home directory: %w", err)
	}
	return filepath.Join(home, ".config", "systemd", "user", systemdUnit), nil
}

func runSystemctl(args ...string) error {
	cmdArgs := append([]string{"--user"}, args...)
	out, err := exec.Command("systemctl", cmdArgs...).CombinedOutput()
	if err == nil {
		return nil
	}
	detail := strings.TrimSpace(string(out))
	if detail == "" {
		detail = err.Error()
	}
	return fmt.Errorf("systemctl --user %s: %s", strings.Join(args, " "), detail)
}
