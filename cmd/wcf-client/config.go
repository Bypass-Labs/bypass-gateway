// config.go — persistent client configuration.
package main

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log/slog"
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
	TenantID         string `json:"tenant_id"`   // org identity returned by authenticated enrollment
	AppID            string `json:"app_id"`      // org's App ID (org mode)
	DeviceID         string `json:"device_id"`   // stable random enrollment identity
	AuthToken        string `json:"auth_token"`  // WCF auth token (org) or Firebase token (selfserve)
	RefreshToken     string `json:"refresh_token"`
	AuthRejected     bool   `json:"auth_rejected,omitempty"`
	Email            string `json:"email"`
	DismissedVersion string `json:"dismissed_version"`
	// UpdateCheckDisabled is derived at runtime from environment or
	// administrator-managed platform configuration, not persisted.
	UpdateCheckDisabled bool   `json:"-"`
	ProxyAddr           string `json:"proxy_addr"`
	DashboardAddr       string `json:"dashboard_addr"`

	mu            sync.RWMutex `json:"-"`
	saveMu        sync.Mutex   `json:"-"`
	authRefreshMu sync.Mutex   `json:"-"`
	path          string       `json:"-"`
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
	// Serialize saves separately from in-memory access. This prevents two HTTP
	// handlers from racing through the shared .tmp path while keeping slow disk
	// I/O from blocking status and enforcement reads.
	c.saveMu.Lock()
	defer c.saveMu.Unlock()

	c.mu.RLock()
	path := c.path
	snapshot := c.snapshotLocked()
	c.mu.RUnlock()

	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(snapshot, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// Enrolled returns true when enrollment is complete.
// Self-serve mode is "enrolled" once authenticated (no App ID needed).
// Org mode requires TenantURL + AppID.
func (c *Config) Enrolled() bool {
	return c.Snapshot().Enrolled()
}

// Authenticated reports a stored session that has not been rejected by the gateway.
func (c *Config) Authenticated() bool {
	s := c.Snapshot()
	return s.AuthToken != "" && !s.AuthRejected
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
	return c.Snapshot().EffectiveGateway()
}

// ProxyTarget returns the URL to route AI traffic through, or "" if
// proxying is not active. In org mode this is TenantURL; in selfserve
// mode it falls back to GatewayURL (the server the user authenticated
// against). Guest mode returns "" until the user connects a server.
func (c *Config) ProxyTarget() string {
	return c.Snapshot().ProxyTarget()
}

// DismissedVer returns the last update version the user dismissed. Guarded by mu
// so the 5s status poll and the dismiss handler don't race on this field.
func (c *Config) DismissedVer() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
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
// Save() takes its own coherent snapshot; setters unlock before returning so
// callers can persist without holding the state lock across disk I/O.

// GetMode returns Mode under the lock.
func (c *Config) GetMode() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.Mode
}

// SetMode sets Mode under the lock. Caller persists via Save().
func (c *Config) SetMode(m string) {
	c.mu.Lock()
	c.Mode = m
	c.mu.Unlock()
}

// SelectMode applies an interactive mode choice. Crossing mode boundaries
// invalidates the previous identity; leaving organization mode also removes
// its active enrollment target so it cannot influence a later session.
func (c *Config) SelectMode(m string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.Mode != m {
		c.AuthToken = ""
		c.AuthRejected = false
		c.RefreshToken = ""
		c.Email = ""
		if m != "org" {
			c.TenantURL = ""
			c.TenantID = ""
			c.AppID = ""
		}
	}
	c.Mode = m
}

// GetTenantURL returns TenantURL under the lock.
func (c *Config) GetTenantURL() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.TenantURL
}

// GetTenantID returns the organization identity established by enrollment.
func (c *Config) GetTenantID() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.TenantID
}

// SetTenantID records the tenant established by authenticated enrollment.
func (c *Config) SetTenantID(tenantID string) {
	c.mu.Lock()
	c.TenantID = tenantID
	c.mu.Unlock()
}

// GetAppID returns AppID under the lock.
func (c *Config) GetAppID() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.AppID
}

// SetEnrollment atomically sets TenantURL and AppID. Caller persists via Save().
func (c *Config) SetEnrollment(tenantURL, appID string) {
	c.mu.Lock()
	if c.TenantURL != tenantURL || c.AppID != appID {
		c.TenantID = ""
	}
	c.TenantURL = tenantURL
	c.AppID = appID
	c.mu.Unlock()
}

// ApplyManagedProvisioningDefaults atomically fills an enrollment target from
// one provenance and applies an administrator update-check opt-out. Managed
// provisioning never replaces a user's existing enrollment, and a policy that
// permits update checks does not override another opt-out.
func (c *Config) ApplyManagedProvisioningDefaults(tenantURL, appID string, disableUpdateChecks bool) {
	c.mu.Lock()
	defer c.mu.Unlock()

	// Never combine enrollment identifiers from different provenance. A blank
	// target can consume the managed tuple. A partial target can be completed
	// only when its populated identifier exactly matches the corresponding
	// managed identifier and no identity or credential has been established.
	// Otherwise an attacker-controlled local URL could receive the restricted
	// managed App ID (or a local App ID could be bound to a managed gateway).
	identityEstablished := c.TenantID != "" || c.AuthToken != "" ||
		c.RefreshToken != "" || c.Email != ""
	managedEnrollmentAllowed := c.Mode == "" || c.Mode == "org"
	if managedEnrollmentAllowed && !identityEstablished && tenantURL != "" && appID != "" {
		switch {
		case c.TenantURL == "" && c.AppID == "":
			c.TenantURL = tenantURL
			c.AppID = appID
		case c.TenantURL != "" && c.AppID == "" &&
			tenantURL != "" && c.TenantURL == tenantURL:
			c.AppID = appID
		case c.TenantURL == "" && c.AppID != "" &&
			appID != "" && c.AppID == appID:
			c.TenantURL = tenantURL
		}
	}
	if disableUpdateChecks {
		c.UpdateCheckDisabled = true
	}
}

// CompleteOrgEnrollment atomically switches the active organization target and
// credentials after the remote enrollment response has been fully validated.
func (c *Config) CompleteOrgEnrollment(tenantURL, tenantID, appID, authToken, refreshToken, email string) {
	c.mu.Lock()
	c.Mode = "org"
	c.TenantURL = tenantURL
	c.TenantID = tenantID
	c.AppID = appID
	c.AuthToken = authToken
	c.AuthRejected = false
	c.RefreshToken = refreshToken
	c.Email = email
	c.mu.Unlock()
}

// GetAuthToken returns AuthToken under the lock.
func (c *Config) GetAuthToken() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.AuthToken
}

// GetEmail returns Email under the lock.
func (c *Config) GetEmail() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.Email
}

// SetAuth atomically sets AuthToken, RefreshToken, and Email. Caller persists via Save().
func (c *Config) SetAuth(token, refresh, email string) {
	c.mu.Lock()
	c.AuthToken = token
	c.AuthRejected = false
	c.RefreshToken = refresh
	c.Email = email
	c.mu.Unlock()
}

// GetRefreshToken returns RefreshToken under the lock.
func (c *Config) GetRefreshToken() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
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
	c.mu.RLock()
	defer c.mu.RUnlock()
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
	if c.TenantURL != u {
		c.TenantID = ""
	}
	c.TenantURL = u
	c.mu.Unlock()
}

// SetAppID sets only the organization application ID. Caller persists via Save().
func (c *Config) SetAppID(appID string) {
	c.mu.Lock()
	if c.AppID != appID {
		c.TenantID = ""
	}
	c.AppID = appID
	c.mu.Unlock()
}

// SetAuthToken replaces only the access token. Caller persists via Save().
func (c *Config) SetAuthToken(token string) {
	c.mu.Lock()
	c.AuthToken = token
	c.AuthRejected = false
	c.mu.Unlock()
}

// GetProxyAddr returns the immutable-at-runtime proxy listen address.
func (c *Config) GetProxyAddr() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.ProxyAddr
}

// SetProxyAddr sets the proxy listen address during startup configuration.
func (c *Config) SetProxyAddr(addr string) {
	c.mu.Lock()
	c.ProxyAddr = addr
	c.mu.Unlock()
}

// GetDashboardAddr returns the immutable-at-runtime dashboard listen address.
func (c *Config) GetDashboardAddr() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.DashboardAddr
}

// SetDashboardAddr sets the dashboard listen address during startup configuration.
func (c *Config) SetDashboardAddr(addr string) {
	c.mu.Lock()
	c.DashboardAddr = addr
	c.mu.Unlock()
}

// UpdateChecksDisabled reports the runtime update-check override.
func (c *Config) UpdateChecksDisabled() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.UpdateCheckDisabled
}

// SetUpdateChecksDisabled updates the runtime-only update-check override.
func (c *Config) SetUpdateChecksDisabled(disabled bool) {
	c.mu.Lock()
	c.UpdateCheckDisabled = disabled
	c.mu.Unlock()
}

// lockAuthRefresh serializes refresh-token rotation. Gateway refresh tokens can
// be one-time credentials, so parallel 401 retries must not consume the same
// token concurrently and race to publish different replacements.
func (c *Config) lockAuthRefresh() func() {
	c.authRefreshMu.Lock()
	return c.authRefreshMu.Unlock
}

// ClearSession zeroes identity, active organization enrollment, and Mode
// atomically. Device identity and user preferences remain available for the
// next explicit enrollment. Caller persists via Save().
func (c *Config) ClearSession() {
	c.mu.Lock()
	c.AuthToken = ""
	c.AuthRejected = false
	c.RefreshToken = ""
	c.Email = ""
	c.TenantURL = ""
	c.TenantID = ""
	c.AppID = ""
	c.Mode = ""
	c.mu.Unlock()
}

// ConfigSnapshot is a coherent copy of every persisted or runtime config value.
// Multi-field operations use it to avoid combining values from different updates.
type ConfigSnapshot struct {
	Mode                string `json:"mode"`
	GatewayURL          string `json:"gateway_url"`
	TenantURL           string `json:"tenant_url"`
	TenantID            string `json:"tenant_id"`
	AppID               string `json:"app_id"`
	DeviceID            string `json:"device_id"`
	AuthToken           string `json:"auth_token"`
	RefreshToken        string `json:"refresh_token"`
	AuthRejected        bool   `json:"auth_rejected,omitempty"`
	Email               string `json:"email"`
	DismissedVersion    string `json:"dismissed_version"`
	UpdateCheckDisabled bool   `json:"-"`
	ProxyAddr           string `json:"proxy_addr"`
	DashboardAddr       string `json:"dashboard_addr"`
}

// Enrolled derives enrollment from one coherent configuration version.
func (s ConfigSnapshot) Enrolled() bool {
	if s.Mode == "selfserve" {
		return s.AuthToken != ""
	}
	return s.TenantURL != "" && s.AppID != ""
}

// EffectiveGateway derives the authentication gateway from one snapshot.
func (s ConfigSnapshot) EffectiveGateway() string {
	if s.Mode == "org" && s.TenantURL != "" {
		return s.TenantURL
	}
	return s.GatewayURL
}

// ProxyTarget derives the upstream proxy target from one snapshot.
func (s ConfigSnapshot) ProxyTarget() string {
	if s.TenantURL != "" {
		return s.TenantURL
	}
	if s.Mode == "selfserve" && s.AuthToken != "" {
		return s.GatewayURL
	}
	return ""
}

func (c *Config) Snapshot() ConfigSnapshot {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.snapshotLocked()
}

// Restore replaces all persisted and runtime values from a coherent snapshot.
// It is used to roll back multi-step configuration changes whose durable save
// failed after the in-memory state was updated.
func (c *Config) Restore(snapshot ConfigSnapshot) {
	c.mu.Lock()
	c.Mode = snapshot.Mode
	c.GatewayURL = snapshot.GatewayURL
	c.TenantURL = snapshot.TenantURL
	c.TenantID = snapshot.TenantID
	c.AppID = snapshot.AppID
	c.DeviceID = snapshot.DeviceID
	c.AuthToken = snapshot.AuthToken
	c.AuthRejected = snapshot.AuthRejected
	c.RefreshToken = snapshot.RefreshToken
	c.Email = snapshot.Email
	c.DismissedVersion = snapshot.DismissedVersion
	c.UpdateCheckDisabled = snapshot.UpdateCheckDisabled
	c.ProxyAddr = snapshot.ProxyAddr
	c.DashboardAddr = snapshot.DashboardAddr
	c.mu.Unlock()
}

func (c *Config) snapshotLocked() ConfigSnapshot {
	return ConfigSnapshot{
		Mode:                c.Mode,
		GatewayURL:          c.GatewayURL,
		TenantURL:           c.TenantURL,
		TenantID:            c.TenantID,
		AppID:               c.AppID,
		DeviceID:            c.DeviceID,
		AuthToken:           c.AuthToken,
		AuthRejected:        c.AuthRejected,
		RefreshToken:        c.RefreshToken,
		Email:               c.Email,
		DismissedVersion:    c.DismissedVersion,
		UpdateCheckDisabled: c.UpdateCheckDisabled,
		ProxyAddr:           c.ProxyAddr,
		DashboardAddr:       c.DashboardAddr,
	}
}

func (c *Config) policyCachePath() string {
	c.mu.RLock()
	path := c.path
	c.mu.RUnlock()
	if path == "" {
		path = configPath()
	}
	return filepath.Join(filepath.Dir(path), "policy-v2-lkg.json")
}

// EnsureDeviceID returns a stable random identifier used to bind gateway
// enrollment to this client installation.
func (c *Config) EnsureDeviceID() (string, error) {
	c.mu.RLock()
	existing := c.DeviceID
	c.mu.RUnlock()
	if existing != "" {
		return existing, nil
	}

	random := make([]byte, 24)
	if _, err := rand.Read(random); err != nil {
		return "", fmt.Errorf("generate device id: %w", err)
	}
	candidate := "wcf_" + base64.RawURLEncoding.EncodeToString(random)

	c.mu.Lock()
	if c.DeviceID == "" {
		c.DeviceID = candidate
	}
	existing = c.DeviceID
	c.mu.Unlock()
	return existing, nil
}

// ApplyDefaults fills in zero-value fields with sensible defaults.
func (c *Config) ApplyDefaults() {
	c.mu.Lock()
	defer c.mu.Unlock()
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

// rejectAuth records a rejected credential without destroying enrollment or the
// cached policy. A late response must never invalidate a newer session.
func (c *Config) rejectAuth(token string) {
	c.mu.Lock()
	changed := c.AuthToken == token && !c.AuthRejected
	if changed {
		c.AuthRejected = true
	}
	c.mu.Unlock()
	if changed {
		if err := c.Save(); err != nil {
			slog.Warn("auth_rejection_state_save_failed", "error", err)
		}
	}
}

func sameAuthEnrollment(a, b ConfigSnapshot) bool {
	return a.Mode == b.Mode && a.TenantURL == b.TenantURL && a.TenantID == b.TenantID && a.AppID == b.AppID && a.DeviceID == b.DeviceID
}

func (c *Config) commitAuthRefresh(before ConfigSnapshot, token, refresh string) error {
	c.mu.Lock()
	if !sameAuthEnrollment(before, c.snapshotLocked()) || c.AuthToken != before.AuthToken || c.RefreshToken != before.RefreshToken {
		c.mu.Unlock()
		return fmt.Errorf("session changed while refreshing credentials; retry with the current organization")
	}
	c.AuthToken, c.RefreshToken, c.AuthRejected = token, refresh, false
	c.mu.Unlock()
	return c.Save()
}
