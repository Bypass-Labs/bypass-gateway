package main

import (
	"fmt"
	"os"
	"path/filepath"

	"gopkg.in/yaml.v3"
)

// wcfConfig is the user-facing config written to ~/.wcf/config.yaml.
// It uses a simplified subset of the daemon's full config.
type wcfConfig struct {
	ListenAddr   string `yaml:"listen_addr"`
	AnthropicKey string `yaml:"anthropic_key,omitempty"`
	GroqKey      string `yaml:"groq_key,omitempty"`
	DatabaseURL  string `yaml:"database_url,omitempty"`
}

func configPath() string {
	home, err := os.UserHomeDir()
	if err != nil {
		// Do NOT silently fall back to a CWD-relative path: saveConfig writes
		// API keys and a DB URL, and a relative path would drop secrets into
		// whatever directory the CLI happened to run from. Fail closed.
		fatal("cannot determine home directory: %v", err)
	}
	return filepath.Join(home, ".wcf", "config.yaml")
}

func loadConfig() (*wcfConfig, error) {
	path := configPath()
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	var c wcfConfig
	if err := yaml.Unmarshal(data, &c); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	return &c, nil
}

func saveConfig(c *wcfConfig) error {
	path := configPath()
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return fmt.Errorf("mkdir %s: %w", filepath.Dir(path), err)
	}
	data, err := yaml.Marshal(c)
	if err != nil {
		return fmt.Errorf("marshal config: %w", err)
	}
	if err := os.WriteFile(path, data, 0600); err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	return nil
}
