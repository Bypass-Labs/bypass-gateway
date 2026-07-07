//go:build linux

package main

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
	"text/template"
)

const systemdUnit = "wcf.service"

func newServicer() servicer { return &linuxService{} }

type linuxService struct{}

var unitTmpl = template.Must(template.New("unit").Parse(`[Unit]
Description=WebCook AI-Firewall gateway
After=network.target

[Service]
ExecStart={{.Binary}} --addr {{.Addr}}
Restart=on-failure
RestartSec=5
{{- if .AnthropicKey}}
Environment=AIFW_DEMO_ANTHROPIC_KEY={{.AnthropicKey}}
{{- end}}
{{- if .GroqKey}}
Environment=AIFW_JUDGE_GROQ_KEY={{.GroqKey}}
{{- end}}
{{- if .DatabaseURL}}
Environment=AIFW_DEMO_DATABASE_URL={{.DatabaseURL}}
{{- end}}

[Install]
WantedBy=multi-user.target
`))

func (s *linuxService) Install(binaryPath string, cfg *wcfConfig) error {
	addr := cfg.ListenAddr
	if addr == "" {
		addr = "127.0.0.1:8081"
	}

	f, err := os.Create("/etc/systemd/system/" + systemdUnit)
	if err != nil {
		return fmt.Errorf("write unit (need root): %w", err)
	}
	defer f.Close()

	if err := unitTmpl.Execute(f, map[string]string{
		"Binary":       binaryPath,
		"Addr":         addr,
		"AnthropicKey": cfg.AnthropicKey,
		"GroqKey":      cfg.GroqKey,
		"DatabaseURL":  cfg.DatabaseURL,
	}); err != nil {
		return err
	}

	_ = exec.Command("systemctl", "daemon-reload").Run()
	return exec.Command("systemctl", "enable", systemdUnit).Run()
}

func (s *linuxService) Start() error {
	return exec.Command("systemctl", "start", systemdUnit).Run()
}

func (s *linuxService) Stop() error {
	return exec.Command("systemctl", "stop", systemdUnit).Run()
}

func (s *linuxService) Status() (string, error) {
	out, err := exec.Command("systemctl", "status", systemdUnit).CombinedOutput()
	// A non-zero exit WITH output is a normal "unit inactive/failed" state.
	// A non-zero exit with NO output means systemctl could not be invoked at all
	// (absent / permission denied) — surface that instead of printing an empty
	// line and pretending the status was queried.
	if err != nil && len(out) == 0 {
		return "", fmt.Errorf("query status: %w", err)
	}
	return strings.TrimSpace(string(out)), nil
}

func (s *linuxService) Logs() error {
	cmd := exec.Command("journalctl", "-u", systemdUnit, "-f", "--no-pager")
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd.Run()
}

func (s *linuxService) Uninstall() error {
	_ = exec.Command("systemctl", "stop", systemdUnit).Run()
	_ = exec.Command("systemctl", "disable", systemdUnit).Run()
	return os.Remove("/etc/systemd/system/" + systemdUnit)
}
