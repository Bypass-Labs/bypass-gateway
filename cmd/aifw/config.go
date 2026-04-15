package main

import (
	"fmt"
	"os"
	"time"

	"gopkg.in/yaml.v3"
)

// daemonConfig is the cmd/aifw-only YAML configuration. The internal/config
// package handles the framework-level config; this struct adds the wiring
// fields the daemon needs (catalog/roles paths, per-tenant upstream URLs)
// without modifying internal/config.
type daemonConfig struct {
	ListenAddr           string                    `yaml:"listen_addr"`
	StateDir             string                    `yaml:"state_dir"`
	ShutdownGrace        time.Duration             `yaml:"shutdown_grace"`
	TenantsDir           string                    `yaml:"tenants_dir"`
	CatalogPath          string                    `yaml:"catalog_path"`
	RolesPath            string                    `yaml:"roles_path"`
	UpstreamAllowedHosts []string                  `yaml:"upstream_allowed_hosts"`
	Upstreams            map[string]upstreamConfig `yaml:"upstreams"`              // tenant id → upstream
	AllowPrivateUpstream bool                      `yaml:"allow_private_upstream"` // tests only
}

// upstreamConfig is the per-tenant upstream LLM endpoint.
type upstreamConfig struct {
	URL    string `yaml:"url"`
	APIKey string `yaml:"api_key"`
}

func loadDaemonConfig(path string) (*daemonConfig, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	var c daemonConfig
	if err := yaml.Unmarshal(raw, &c); err != nil {
		return nil, fmt.Errorf("decode %s: %w", path, err)
	}
	if c.ListenAddr == "" {
		c.ListenAddr = ":0"
	}
	if c.ShutdownGrace == 0 {
		c.ShutdownGrace = 30 * time.Second
	}
	return &c, nil
}
