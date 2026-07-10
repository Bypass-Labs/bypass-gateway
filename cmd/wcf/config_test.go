package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func demoConfigsDir(t *testing.T) string {
	t.Helper()
	dir, err := filepath.Abs("../../configs/demo")
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestConfig_SaveAndLoad(t *testing.T) {
	tmp := t.TempDir()
	origHome := os.Getenv("HOME")
	t.Setenv("HOME", tmp)
	defer os.Setenv("HOME", origHome)

	// Verify configPath uses HOME
	expected := filepath.Join(tmp, ".wcf", "config.yaml")
	if got := configPath(); got != expected {
		t.Fatalf("configPath()=%q, want %q", got, expected)
	}

	cfg := &wcfConfig{
		ListenAddr:    "127.0.0.1:9090",
		ConfigsDir:    demoConfigsDir(t),
		ScriptedOnly:  boolPtr(true),
		DatabaseURL:   "postgres://user@localhost/db",
		AdminEmail:    "presenter@example.com",
		AdminPassword: "correct horse battery staple",
	}

	if err := saveConfig(cfg); err != nil {
		t.Fatalf("saveConfig: %v", err)
	}

	// Verify file exists with restricted permissions
	info, err := os.Stat(expected)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0600 {
		t.Fatalf("permissions=%o, want 0600", perm)
	}

	// Load it back
	loaded, err := loadConfig()
	if err != nil {
		t.Fatalf("loadConfig: %v", err)
	}
	if loaded.ListenAddr != cfg.ListenAddr {
		t.Fatalf("ListenAddr=%q", loaded.ListenAddr)
	}
	if loaded.DatabaseURL != cfg.DatabaseURL {
		t.Fatalf("DatabaseURL=%q", loaded.DatabaseURL)
	}
	if loaded.AdminEmail != cfg.AdminEmail || loaded.AdminPassword != cfg.AdminPassword {
		t.Fatal("built-in admin credentials did not survive private config round trip")
	}
	keyInfo, err := os.Stat(loaded.AuditHMACKeyFile)
	if err != nil {
		t.Fatalf("stat audit key: %v", err)
	}
	if perm := keyInfo.Mode().Perm(); perm != 0o600 {
		t.Fatalf("audit key permissions=%o, want 600", perm)
	}
}

func TestValidateAdminCredentials(t *testing.T) {
	tests := []struct {
		name     string
		email    string
		password string
		wantErr  bool
	}{
		{name: "backward compatible empty pair"},
		{name: "valid", email: "presenter@example.com", password: "correct horse battery staple"},
		{name: "missing password", email: "presenter@example.com", wantErr: true},
		{name: "missing email", password: "correct horse battery staple", wantErr: true},
		{name: "display name", email: "Presenter <presenter@example.com>", password: "correct horse battery staple", wantErr: true},
		{name: "surrounding email whitespace", email: " presenter@example.com", password: "correct horse battery staple", wantErr: true},
		{name: "oversized email", email: strings.Repeat("a", maxAdminEmailBytes) + "@example.com", password: "correct horse battery staple", wantErr: true},
		{name: "short password", email: "presenter@example.com", password: strings.Repeat("a", minAdminPasswordBytes-1), wantErr: true},
		{name: "oversized password", email: "presenter@example.com", password: strings.Repeat("a", maxAdminPasswordBytes+1), wantErr: true},
		{name: "control in password", email: "presenter@example.com", password: "correct horse\nbattery staple", wantErr: true},
		{name: "control in email", email: "presenter\n@example.com", password: "correct horse battery staple", wantErr: true},
		{name: "whitespace only password", email: "presenter@example.com", password: strings.Repeat(" ", minAdminPasswordBytes), wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateAdminCredentials(tt.email, tt.password)
			if (err != nil) != tt.wantErr {
				t.Fatalf("validateAdminCredentials() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestPrepareConfigDoesNotReadAdminEnvironment(t *testing.T) {
	t.Setenv("DEMO_ADMIN_EMAIL", "environment@example.com")
	t.Setenv("DEMO_ADMIN_PASSWORD", "environment password")
	cfg := &wcfConfig{
		ListenAddr:   "127.0.0.1:8081",
		ConfigsDir:   demoConfigsDir(t),
		ScriptedOnly: boolPtr(true),
	}
	if err := prepareConfig(cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.AdminEmail != "" || cfg.AdminPassword != "" {
		t.Fatal("prepareConfig implicitly imported admin credentials")
	}
}

func TestConfig_LoadMissing(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("HOME", tmp)

	_, err := loadConfig()
	if err == nil {
		t.Fatal("expected error loading non-existent config")
	}
}

func TestConfigRejectsPublicListenAddress(t *testing.T) {
	cfg := &wcfConfig{ListenAddr: "0.0.0.0:8081", ConfigsDir: demoConfigsDir(t), ScriptedOnly: boolPtr(true)}
	if err := validateConfig(cfg); err == nil {
		t.Fatal("expected public listen address to be rejected")
	}
}

func TestConfigStrictYAML(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	path := configPath()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("listen_addr: 127.0.0.1:8081\nunknown: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadConfig(); err == nil {
		t.Fatal("expected unknown config field to fail")
	}
}

func TestConfigRejectsMultipleDocuments(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	path := configPath()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	data := "listen_addr: 127.0.0.1:8081\n---\nlisten_addr: 127.0.0.1:8082\n"
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadConfig(); err == nil || !bytes.Contains([]byte(err.Error()), []byte("multiple YAML documents")) {
		t.Fatalf("error = %v, want multiple-document rejection", err)
	}
}

func TestConfigRejectsLoosePermissionsAndOversize(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	path := configPath()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("{}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := loadConfig(); err == nil || !bytes.Contains([]byte(err.Error()), []byte("private regular file")) {
		t.Fatalf("permissions error = %v", err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(path, maxWCFConfigBytes+1); err != nil {
		t.Fatal(err)
	}
	if _, err := loadConfig(); err == nil || !bytes.Contains([]byte(err.Error()), []byte("exceeds")) {
		t.Fatalf("size error = %v", err)
	}
}

func TestDeterministicDemoEnvClearsLiveConfiguration(t *testing.T) {
	env := deterministicDemoEnv([]string{
		"PATH=/bin", "AIFW_DEMO_DATABASE_URL=secret", "AIFW_DEMO_ANTHROPIC_KEY=secret",
		"AIFW_DEMO_CAPTURE_CONTENT=1", "AIFW_DEMO_CONFIGS_DIR=/tmp/wrong",
		"AIFW_JUDGE_EXPERIMENT=secret", "DEMO_ADMIN_EMAIL=presenter@example.com", "DEMO_ADMIN_PASSWORD=secret",
		"FIREBASE_API_KEY=secret", "AIFW_TRUSTED_PROXIES=0.0.0.0/0",
		"WCF_DOWNLOAD_BASE_URL=http://unsafe.invalid",
	})
	joined := bytes.Join(func() [][]byte {
		out := make([][]byte, len(env))
		for i := range env {
			out[i] = []byte(env[i])
		}
		return out
	}(), []byte("\n"))
	if bytes.Contains(joined, []byte("secret")) {
		t.Fatalf("deterministic env retained live secret: %s", joined)
	}
	if bytes.Contains(joined, []byte("DEMO_ADMIN_")) || bytes.Contains(joined, []byte("presenter@example.com")) {
		t.Fatalf("deterministic env retained built-in admin configuration: %s", joined)
	}
	if !bytes.Contains(joined, []byte("AIFW_DEMO_SCRIPTED_ONLY=1")) || !bytes.Contains(joined, []byte("AIFW_DEMO_IGNORE_ENV_FILE=1")) {
		t.Fatalf("deterministic env missing safety flags: %s", joined)
	}
	if !bytes.Contains(joined, []byte("PATH=/bin")) {
		t.Fatalf("deterministic env removed unrelated settings: %s", joined)
	}
}
