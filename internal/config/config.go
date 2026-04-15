// Package config provides strict YAML loading and validation for the AI
// Firewall daemon's top-level configuration.
package config

import (
	"errors"
	"time"
)

// Config is the top-level firewall configuration.
type Config struct {
	ListenAddr  string            `yaml:"listen_addr"`
	TenantsPath string            `yaml:"tenants_path"`
	SharedStore SharedStoreConfig `yaml:"shared_store"`
	Identity    IdentityDefaults  `yaml:"identity"`
}

// SharedStoreConfig selects the shared-state backend.
type SharedStoreConfig struct {
	Type string `yaml:"type"` // "memory" | "redis"
	Addr string `yaml:"addr"` // required iff Type=="redis"
}

// IdentityDefaults carries tenant-independent identity-layer defaults.
type IdentityDefaults struct {
	MaxTokenAge  time.Duration `yaml:"max_token_age"`  // default 1h, min 60s, max 24h
	MaxClockSkew time.Duration `yaml:"max_clock_skew"` // default 60s, hard cap 60s
}

// Sentinel errors returned by Load/validate. All are errors.Is-comparable.
var (
	ErrMissingListenAddr      = errors.New("config: listen_addr required")
	ErrMissingTenantsPath     = errors.New("config: tenants_path required")
	ErrUnknownSharedStoreType = errors.New("config: shared_store.type must be memory|redis")
	ErrSharedStoreAddrMissing = errors.New("config: shared_store.addr required for redis")
	ErrInvalidMaxTokenAge     = errors.New("config: identity.max_token_age must be in [60s,24h]")
	ErrInvalidMaxClockSkew    = errors.New("config: identity.max_clock_skew must be in [0,60s]")
)

const (
	defaultMaxTokenAge  = time.Hour
	defaultMaxClockSkew = 60 * time.Second
	minMaxTokenAge      = 60 * time.Second
	maxMaxTokenAge      = 24 * time.Hour
	maxMaxClockSkew     = 60 * time.Second
)

func (c *Config) validate() error {
	if c.ListenAddr == "" {
		return ErrMissingListenAddr
	}
	if c.TenantsPath == "" {
		return ErrMissingTenantsPath
	}
	switch c.SharedStore.Type {
	case "":
		c.SharedStore.Type = "memory"
	case "memory":
	case "redis":
		if c.SharedStore.Addr == "" {
			return ErrSharedStoreAddrMissing
		}
	default:
		return ErrUnknownSharedStoreType
	}
	if c.Identity.MaxTokenAge == 0 {
		c.Identity.MaxTokenAge = defaultMaxTokenAge
	}
	if c.Identity.MaxTokenAge < minMaxTokenAge || c.Identity.MaxTokenAge > maxMaxTokenAge {
		return ErrInvalidMaxTokenAge
	}
	if c.Identity.MaxClockSkew == 0 {
		c.Identity.MaxClockSkew = defaultMaxClockSkew
	}
	if c.Identity.MaxClockSkew < 0 || c.Identity.MaxClockSkew > maxMaxClockSkew {
		return ErrInvalidMaxClockSkew
	}
	return nil
}
