package main

import (
	"os"
	"path/filepath"
	"testing"
)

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
		ListenAddr:   "127.0.0.1:9090",
		AnthropicKey: "sk-ant-test123",
		GroqKey:      "gsk_test456",
		DatabaseURL:  "postgres://user@localhost/db",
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
	if loaded.AnthropicKey != cfg.AnthropicKey {
		t.Fatalf("AnthropicKey=%q", loaded.AnthropicKey)
	}
	if loaded.GroqKey != cfg.GroqKey {
		t.Fatalf("GroqKey=%q", loaded.GroqKey)
	}
	if loaded.DatabaseURL != cfg.DatabaseURL {
		t.Fatalf("DatabaseURL=%q", loaded.DatabaseURL)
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
