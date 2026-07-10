//go:build darwin

package main

import (
	"bytes"
	"encoding/xml"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestPlistTemplateEscapesValuesAndPinsEnvironment(t *testing.T) {
	secret := `key<&>"'`
	adminSecret := `correct horse <&> " staple`
	var rendered bytes.Buffer
	if err := plistTmpl.Execute(&rendered, map[string]any{
		"Label":              launchAgentLabel,
		"Binary":             "/tmp/aifw<&>-demo",
		"Addr":               "127.0.0.1:8081",
		"ConfigsDir":         "/tmp/configs<&>",
		"ScriptedOnly":       "0",
		"AnthropicKey":       secret,
		"GroqKey":            "",
		"DatabaseURL":        "",
		"AuditHMACKeyFile":   "",
		"AdminEmail":         "presenter@example.com",
		"AdminPassword":      adminSecret,
		"ClearedEnvironment": clearedDemoEnvironment,
		"LogDir":             "/tmp/logs<&>",
	}); err != nil {
		t.Fatal(err)
	}
	raw := rendered.String()
	decoder := xml.NewDecoder(strings.NewReader(raw))
	for {
		if _, err := decoder.Token(); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			t.Fatalf("invalid plist XML: %v\n%s", err, raw)
		}
	}
	if strings.Contains(raw, secret) || strings.Contains(raw, adminSecret) {
		t.Fatalf("secret was inserted without XML escaping: %s", raw)
	}
	for _, want := range []string{
		"<key>AIFW_DEMO_SCRIPTED_ONLY</key><string>0</string>",
		"<key>AIFW_JUDGE_GROQ_KEY</key><string></string>",
		"<key>AIFW_DEMO_DATABASE_URL</key><string></string>",
		"<key>AIFW_DEMO_AUDIT_HMAC_KEY</key><string></string>",
		"<key>DEMO_ADMIN_EMAIL</key><string>presenter@example.com</string>",
		"<key>Umask</key>       <integer>63</integer>",
	} {
		if !strings.Contains(raw, want) {
			t.Errorf("plist does not contain %q", want)
		}
	}
	for _, name := range clearedDemoEnvironment {
		want := "<key>" + name + "</key><string></string>"
		if !strings.Contains(raw, want) {
			t.Errorf("plist does not clear inherited %s", name)
		}
	}
}

func TestDarwinInstallSecuresPlistAndLogs(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	configsDir := makeDarwinServiceConfigs(t)
	binaryPath := filepath.Join(t.TempDir(), "aifw-demo")
	if err := os.WriteFile(binaryPath, []byte("#!/bin/sh\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	logDir := filepath.Join(home, ".wcf", "logs")
	if err := os.MkdirAll(logDir, 0o755); err != nil {
		t.Fatal(err)
	}
	cfg := &wcfConfig{
		ListenAddr:    "127.0.0.1:8081",
		ConfigsDir:    configsDir,
		ScriptedOnly:  boolPtr(true),
		AdminEmail:    "presenter@example.com",
		AdminPassword: "correct horse battery staple",
	}
	if err := (&darwinService{}).Install(binaryPath, cfg); err != nil {
		t.Fatalf("Install: %v", err)
	}
	plistPath, err := launchAgentPath()
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(plistPath)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0o600 {
		t.Fatalf("plist mode = %#o, want 0600", got)
	}
	raw, err := os.ReadFile(plistPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"<key>DEMO_ADMIN_EMAIL</key><string>presenter@example.com</string>",
		"<key>DEMO_ADMIN_PASSWORD</key><string>correct horse battery staple</string>",
	} {
		if !strings.Contains(string(raw), want) {
			t.Errorf("plist does not contain configured admin environment %q", want)
		}
	}
	info, err = os.Stat(logDir)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0o700 {
		t.Fatalf("log directory mode = %#o, want 0700", got)
	}
}

func TestLaunchctlServiceMissingClassification(t *testing.T) {
	err := exec.Command("sh", "-c", "exit 1").Run()
	if !launchctlServiceMissing("Could not find service", err) {
		t.Fatal("expected missing-service output to be classified as inactive")
	}
	if launchctlServiceMissing("Could not find domain", err) {
		t.Fatal("domain failure must not be classified as inactive")
	}
}

func makeDarwinServiceConfigs(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for _, name := range []string{"tenant.yaml", "catalog.yaml", "roles.yaml", "employees.yaml"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("{}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}
