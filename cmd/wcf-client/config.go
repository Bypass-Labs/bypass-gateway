// config.go — persistent client configuration.
package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"sync"
)

// Config holds the WCF client's persistent state.
type Config struct {
	Mode             string `json:"mode"`        // "selfserve" or "org" (empty = not chosen yet)
	GatewayURL       string `json:"gateway_url"` // WCF gateway for self-serve login page
	TenantURL        string `json:"tenant_url"`  // org's gateway URL (org mode)
	AppID            string `json:"app_id"`      // org's App ID (org mode)
	AuthToken        string `json:"auth_token"`  // WCF auth token (org) or Firebase token (selfserve)
	RefreshToken     string `json:"refresh_token"`
	Email            string `json:"email"`
	DismissedVersion string `json:"dismissed_version"`
	// UpdateCheckDisabled is derived at runtime from env/registry, not persisted.
	UpdateCheckDisabled bool   `json:"-"`
	ProxyAddr           string `json:"proxy_addr"`
	DashboardAddr       string `json:"dashboard_addr"`

	mu   sync.Mutex `json:"-"`
	path string     `json:"-"`
}

// configDir returns the platform-specific config directory.
func configDir() string {
	if runtime.GOOS == "windows" {
		if d := os.Getenv("APPDATA"); d != "" {
			return filepath.Join(d, "WCF")
		}
		return filepath.Join(os.Getenv("USERPROFILE"), "AppData", "Roaming", "WCF")
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".wcf")
}

// configPath returns the full path to the config file.
func configPath() string {
	return filepath.Join(configDir(), "client-config.json")
}

// LoadConfig reads the config from disk. If the file does not exist,
// a zero-value Config is returned with the path set.
func LoadConfig() (*Config, error) {
	p := configPath()
	c := &Config{path: p}
	data, err := os.ReadFile(p)
	if err != nil {
		if os.IsNotExist(err) {
			return c, nil
		}
		return nil, err
	}
	if err := json.Unmarshal(data, c); err != nil {
		return nil, err
	}
	c.path = p
	return c, nil
}

// Save persists the config to disk atomically.
func (c *Config) Save() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := os.MkdirAll(filepath.Dir(c.path), 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	tmp := c.path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, c.path)
}

// Enrolled returns true when enrollment is complete.
// Self-serve mode is "enrolled" once authenticated (no App ID needed).
// Org mode requires TenantURL + AppID.
func (c *Config) Enrolled() bool {
	if c.Mode == "selfserve" {
		return c.Authenticated()
	}
	return c.TenantURL != "" && c.AppID != ""
}

// Authenticated returns true when an auth token is present.
func (c *Config) Authenticated() bool {
	return c.AuthToken != ""
}

// IsSelfServe returns true when the client is in self-serve mode.
func (c *Config) IsSelfServe() bool {
	return c.Mode == "selfserve"
}

// IsOrg returns true when the client is in org mode.
func (c *Config) IsOrg() bool {
	return c.Mode == "org"
}

// IsGuest returns true when the client is in guest (no-account) mode.
func (c *Config) IsGuest() bool {
	return c.Mode == "guest"
}

// ModeChosen returns true when the user has selected a mode.
func (c *Config) ModeChosen() bool {
	return c.Mode == "selfserve" || c.Mode == "org" || c.Mode == "guest"
}

// EffectiveGateway returns the gateway URL to use for login.
// Org mode uses TenantURL; self-serve uses GatewayURL.
func (c *Config) EffectiveGateway() string {
	if c.IsOrg() && c.TenantURL != "" {
		return c.TenantURL
	}
	return c.GatewayURL
}

// ProxyTarget returns the URL to route AI traffic through, or "" if
// proxying is not active. In org mode this is TenantURL; in selfserve
// mode it falls back to GatewayURL (the server the user authenticated
// against). Guest mode returns "" until the user connects a server.
func (c *Config) ProxyTarget() string {
	if c.TenantURL != "" {
		return c.TenantURL
	}
	if c.IsSelfServe() && c.Authenticated() {
		return c.GatewayURL
	}
	return ""
}

// DismissedVer returns the last update version the user dismissed. Guarded by mu
// so the 5s status poll and the dismiss handler don't race on this field.
func (c *Config) DismissedVer() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.DismissedVersion
}

// SetDismissedVer records the dismissed version. Caller persists via Save().
func (c *Config) SetDismissedVer(v string) {
	c.mu.Lock()
	c.DismissedVersion = v
	c.mu.Unlock()
}

// ApplyDefaults fills in zero-value fields with sensible defaults.
func (c *Config) ApplyDefaults() {
	if c.ProxyAddr == "" {
		c.ProxyAddr = "localhost:8400"
	}
	if c.DashboardAddr == "" {
		c.DashboardAddr = "localhost:8401"
	}
	if c.GatewayURL == "" {
		c.GatewayURL = "https://gateway.webcook.app"
	}
}
