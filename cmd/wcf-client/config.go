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
	snap := c.Snapshot()
	if snap.Mode == "selfserve" {
		return snap.AuthToken != ""
	}
	return snap.TenantURL != "" && snap.AppID != ""
}

// Authenticated returns true when an auth token is present.
func (c *Config) Authenticated() bool {
	return c.GetAuthToken() != ""
}

// IsSelfServe returns true when the client is in self-serve mode.
func (c *Config) IsSelfServe() bool {
	return c.GetMode() == "selfserve"
}

// IsOrg returns true when the client is in org mode.
func (c *Config) IsOrg() bool {
	return c.GetMode() == "org"
}

// IsGuest returns true when the client is in guest (no-account) mode.
func (c *Config) IsGuest() bool {
	return c.GetMode() == "guest"
}

// ModeChosen returns true when the user has selected a mode.
func (c *Config) ModeChosen() bool {
	m := c.GetMode()
	return m == "selfserve" || m == "org" || m == "guest"
}

// EffectiveGateway returns the gateway URL to use for login.
// Org mode uses TenantURL; self-serve uses GatewayURL.
func (c *Config) EffectiveGateway() string {
	snap := c.Snapshot()
	if snap.Mode == "org" && snap.TenantURL != "" {
		return snap.TenantURL
	}
	return snap.GatewayURL
}

// ProxyTarget returns the URL to route AI traffic through, or "" if
// proxying is not active. In org mode this is TenantURL; in selfserve
// mode it falls back to GatewayURL (the server the user authenticated
// against). Guest mode returns "" until the user connects a server.
func (c *Config) ProxyTarget() string {
	snap := c.Snapshot()
	if snap.TenantURL != "" {
		return snap.TenantURL
	}
	if snap.Mode == "selfserve" && snap.AuthToken != "" {
		return snap.GatewayURL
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

// ---- Locked accessors for concurrently-mutated runtime fields ----
// All HTTP handlers and background goroutines (enforce.syncOnce, status poll,
// usage-reporting) MUST read/write these fields through these methods.
// Save() locks cfg.mu internally; callers must NOT hold cfg.mu when calling
// Save() — setters unlock before returning so Save() can acquire the lock.

// GetMode returns Mode under the lock.
func (c *Config) GetMode() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.Mode
}

// SetMode sets Mode under the lock. Caller persists via Save().
func (c *Config) SetMode(m string) {
	c.mu.Lock()
	c.Mode = m
	c.mu.Unlock()
}

// GetTenantURL returns TenantURL under the lock.
func (c *Config) GetTenantURL() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.TenantURL
}

// GetAppID returns AppID under the lock.
func (c *Config) GetAppID() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.AppID
}

// SetEnrollment atomically sets TenantURL and AppID. Caller persists via Save().
func (c *Config) SetEnrollment(tenantURL, appID string) {
	c.mu.Lock()
	c.TenantURL = tenantURL
	c.AppID = appID
	c.mu.Unlock()
}

// GetAuthToken returns AuthToken under the lock.
func (c *Config) GetAuthToken() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.AuthToken
}

// GetEmail returns Email under the lock.
func (c *Config) GetEmail() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.Email
}

// SetAuth atomically sets AuthToken, RefreshToken, and Email. Caller persists via Save().
func (c *Config) SetAuth(token, refresh, email string) {
	c.mu.Lock()
	c.AuthToken = token
	c.RefreshToken = refresh
	c.Email = email
	c.mu.Unlock()
}

// GetRefreshToken returns RefreshToken under the lock.
func (c *Config) GetRefreshToken() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.RefreshToken
}

// SetRefreshToken sets only the refresh token under the lock, leaving other auth fields unchanged.
func (c *Config) SetRefreshToken(r string) {
	c.mu.Lock()
	c.RefreshToken = r
	c.mu.Unlock()
}

// GetGatewayURL returns GatewayURL under the lock.
func (c *Config) GetGatewayURL() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.GatewayURL
}

// SetGatewayURL sets GatewayURL under the lock. Caller persists via Save().
func (c *Config) SetGatewayURL(u string) {
	c.mu.Lock()
	c.GatewayURL = u
	c.mu.Unlock()
}

// SetTenantURL sets only TenantURL under the lock. Caller persists via Save().
func (c *Config) SetTenantURL(u string) {
	c.mu.Lock()
	c.TenantURL = u
	c.mu.Unlock()
}

// ClearSession zeroes all auth fields and Mode atomically. Caller persists via Save().
func (c *Config) ClearSession() {
	c.mu.Lock()
	c.AuthToken = ""
	c.RefreshToken = ""
	c.Email = ""
	c.Mode = ""
	c.mu.Unlock()
}

// Snapshot returns a consistent copy of all status fields in a single lock acquisition.
// Used by handleStatus to avoid holding the lock across JSON encoding.
type ConfigSnapshot struct {
	Mode       string
	TenantURL  string
	GatewayURL string
	AppID      string
	AuthToken  string
	Email      string
}

func (c *Config) Snapshot() ConfigSnapshot {
	c.mu.Lock()
	defer c.mu.Unlock()
	return ConfigSnapshot{
		Mode:       c.Mode,
		TenantURL:  c.TenantURL,
		GatewayURL: c.GatewayURL,
		AppID:      c.AppID,
		AuthToken:  c.AuthToken,
		Email:      c.Email,
	}
}

// ApplyDefaults fills in zero-value fields with sensible defaults.
func (c *Config) ApplyDefaults() {
	if c.ProxyAddr == "" {
		c.ProxyAddr = "localhost:8400"
	}
	if c.DashboardAddr == "" {
		// Loopback IP (not "localhost") so the dashboard never binds a public
		// interface even if name resolution is unusual.
		c.DashboardAddr = "127.0.0.1:8401"
	}
	if c.GatewayURL == "" {
		c.GatewayURL = "https://gateway.webcook.app"
	}
}
