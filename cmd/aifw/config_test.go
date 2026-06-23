package main

import (
	"os"
	"path/filepath"
	"testing"
)

// writeConfig writes content to a temp file and returns the path.
func writeConfig(t *testing.T, content string) string {
	t.Helper()
	f, err := os.CreateTemp(t.TempDir(), "aifw-config-*.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(content); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	return f.Name()
}

// TestLoadDaemonConfig_StrictDecode verifies that an unknown YAML key causes
// an error (id1: non-strict YAML decode fix).
func TestLoadDaemonConfig_StrictDecode(t *testing.T) {
	path := writeConfig(t, `
listen_addr: ":8080"
typo_unknown_key: should-cause-error
`)
	_, err := loadDaemonConfig(path)
	if err == nil {
		t.Fatal("expected error for unknown YAML key, got nil")
	}
}

// TestLoadDaemonConfig_AuditExplicitDisable verifies that "enabled: false"
// is respected and audit is NOT defaulted back to true (id8 fix).
func TestLoadDaemonConfig_AuditExplicitDisable(t *testing.T) {
	root := findRepoRoot(t)
	// Use the smoke config as a base to supply required paths, then override audit.
	basePath := filepath.Join(root, "configs/examples/slice4-smoke.yaml")
	if _, err := os.Stat(basePath); err != nil {
		t.Skipf("smoke config not available: %v", err)
	}

	path := writeConfig(t, `
listen_addr: ":0"
tenants_dir: testdata/tenants
catalog_path: testdata/catalog.yaml
roles_path: testdata/roles.yaml
audit:
  enabled: false
`)
	cfg, err := loadDaemonConfig(path)
	if err != nil {
		t.Fatalf("loadDaemonConfig: %v", err)
	}
	if cfg.Audit.Enabled == nil {
		t.Fatal("Audit.Enabled is nil, want pointer to false")
	}
	if *cfg.Audit.Enabled {
		t.Fatal("Audit.Enabled is true after explicit 'enabled: false'")
	}
}

// TestLoadDaemonConfig_AuditAbsentDefaultsOn verifies that an absent audit
// block defaults Enabled to true (id8 fix).
func TestLoadDaemonConfig_AuditAbsentDefaultsOn(t *testing.T) {
	path := writeConfig(t, `listen_addr: ":0"`)
	cfg, err := loadDaemonConfig(path)
	if err != nil {
		t.Fatalf("loadDaemonConfig: %v", err)
	}
	if cfg.Audit.Enabled == nil {
		t.Fatal("Audit.Enabled is nil, want pointer to true")
	}
	if !*cfg.Audit.Enabled {
		t.Fatal("Audit.Enabled is false for absent audit block, want default true")
	}
	// Flush defaults must also be applied.
	if cfg.Audit.FlushInterval == 0 {
		t.Fatal("FlushInterval not defaulted")
	}
	if cfg.Audit.FlushSize == 0 {
		t.Fatal("FlushSize not defaulted")
	}
	if cfg.Audit.BufferSize == 0 {
		t.Fatal("BufferSize not defaulted")
	}
}
