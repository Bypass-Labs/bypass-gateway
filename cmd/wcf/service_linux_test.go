//go:build linux

package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestSystemdQuoteEscapesSpecifierAndNewline(t *testing.T) {
	got := systemdQuote("value%with\nnewline")
	if got != `"value%%with\nnewline"` {
		t.Fatalf("systemdQuote = %q", got)
	}
}

func TestLinuxInstallWritesPrivateDeterministicUnit(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	installFakeSystemctl(t)

	configsDir := makeServiceConfigs(t)
	binaryPath := filepath.Join(t.TempDir(), "aifw-demo")
	if err := os.WriteFile(binaryPath, []byte("#!/bin/sh\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := &wcfConfig{
		ListenAddr:    "127.0.0.1:8081",
		ConfigsDir:    configsDir,
		ScriptedOnly:  boolPtr(true),
		AdminEmail:    "presenter@example.com",
		AdminPassword: `correct horse % battery " staple`,
	}

	if err := (&linuxService{}).Install(binaryPath, cfg); err != nil {
		t.Fatalf("Install: %v", err)
	}
	unitPath, err := linuxUnitPath()
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(unitPath)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0o600 {
		t.Fatalf("unit mode = %#o, want 0600", got)
	}
	dirInfo, err := os.Stat(filepath.Dir(unitPath))
	if err != nil {
		t.Fatal(err)
	}
	if got := dirInfo.Mode().Perm(); got != 0o700 {
		t.Fatalf("unit directory mode = %#o, want 0700", got)
	}

	raw, err := os.ReadFile(unitPath)
	if err != nil {
		t.Fatal(err)
	}
	unit := string(raw)
	for _, want := range []string{
		`ExecStart=` + systemdQuote(binaryPath) + ` --addr "127.0.0.1:8081" --configs ` + systemdQuote(configsDir),
		`Environment="AIFW_DEMO_IGNORE_ENV_FILE=1"`,
		`Environment="AIFW_DEMO_SCRIPTED_ONLY=1"`,
		`Environment="AIFW_DEMO_ANTHROPIC_KEY="`,
		`Environment="AIFW_JUDGE_GROQ_KEY="`,
		`Environment="AIFW_DEMO_DATABASE_URL="`,
		`Environment="AIFW_DEMO_AUDIT_HMAC_KEY_FILE="`,
		`Environment="AIFW_DEMO_AUDIT_HMAC_KEY="`,
		`Environment=` + envAssignment("DEMO_ADMIN_EMAIL", cfg.AdminEmail),
		`Environment=` + envAssignment("DEMO_ADMIN_PASSWORD", cfg.AdminPassword),
		`UMask=0077`,
	} {
		if !strings.Contains(unit, want) {
			t.Errorf("unit does not contain %q:\n%s", want, unit)
		}
	}
	for _, name := range clearedDemoEnvironment {
		want := `Environment=` + envAssignment(name, "")
		if !strings.Contains(unit, want) {
			t.Errorf("unit does not clear inherited %s", name)
		}
	}
	if analyzer, err := exec.LookPath("systemd-analyze"); err == nil {
		out, err := exec.Command(analyzer, "verify", unitPath).CombinedOutput()
		if err != nil {
			t.Fatalf("systemd-analyze verify: %v\n%s", err, out)
		}
	}
}

func TestLinuxStatusDistinguishesInactiveFromManagerFailure(t *testing.T) {
	installFakeSystemctl(t)
	t.Setenv("FAKE_SYSTEMCTL_CODE", "3")
	t.Setenv("FAKE_SYSTEMCTL_OUTPUT", "inactive")
	status, err := (&linuxService{}).Status()
	if !errors.Is(err, errServiceInactive) || status != "inactive" {
		t.Fatalf("inactive Status = %q, %v", status, err)
	}

	t.Setenv("FAKE_SYSTEMCTL_CODE", "1")
	t.Setenv("FAKE_SYSTEMCTL_OUTPUT", "Failed to connect to bus")
	status, err = (&linuxService{}).Status()
	if err == nil || errors.Is(err, errServiceInactive) {
		t.Fatalf("manager failure Status = %q, %v", status, err)
	}
	if !strings.Contains(err.Error(), "Failed to connect to bus") {
		t.Fatalf("manager failure lost diagnostic: %v", err)
	}
}

func installFakeSystemctl(t *testing.T) {
	t.Helper()
	binDir := t.TempDir()
	script := `#!/bin/sh
if [ "$2" = "status" ]; then
  printf '%s\n' "$FAKE_SYSTEMCTL_OUTPUT"
  exit "${FAKE_SYSTEMCTL_CODE:-0}"
fi
exit 0
`
	if err := os.WriteFile(filepath.Join(binDir, "systemctl"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
}

func makeServiceConfigs(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for _, name := range []string{"tenant.yaml", "catalog.yaml", "roles.yaml", "employees.yaml"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("{}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}
