package proxy

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/aifw/aifw/internal/audit"
	"github.com/aifw/aifw/internal/catalog"
	"github.com/aifw/aifw/internal/detection"
	"github.com/aifw/aifw/internal/identity"
	"github.com/aifw/aifw/internal/llmclient"
	"github.com/aifw/aifw/internal/policy"
	"github.com/aifw/aifw/internal/sharedstore"
	"github.com/aifw/aifw/internal/tenant"
	"github.com/aifw/aifw/internal/tools/scopetoken"
)

// Defaults for request limits.
const (
	DefaultMaxRequestBytes       = 1 * 1024 * 1024 // 1 MiB
	DefaultMaxMessages           = 256
	DefaultMaxMessageContentByte = 64 * 1024
	DefaultMaxResponseBytes      = 2 * 1024 * 1024
	DefaultMaxStreamBytes        = 4 * 1024 * 1024
	DefaultStreamIdleTimeout     = 15 * time.Second
	DefaultStreamWallClock       = 120 * time.Second
	DefaultShutdownGrace         = 30 * time.Second
)

// Limits bounds request/response sizes.
type Limits struct {
	MaxRequestBytes        int64
	MaxMessages            int
	MaxMessageContentBytes int
	MaxResponseBytes       int64
	MaxStreamBytes         int64
	StreamIdleTimeout      time.Duration
	StreamWallClock        time.Duration
}

// RateLimitConfig configures per-IP, per-tenant and per-user buckets.
type RateLimitConfig struct {
	PerIPRPS         int64
	PerTenantRPS     int64
	PerUserRPS       int64
	PerUserPerMinute int64
	HMACSalt         []byte
}

// ServerConfig wires every dependency the Server needs.
type ServerConfig struct {
	ListenAddr    string
	Catalog       *catalog.Catalog
	Tenants       tenant.Store
	Resolver      identity.Resolver
	Policy        *policy.Engine
	Detector      *detection.Detector
	Sanitizer     *detection.Sanitizer
	Upstreams     map[string]*llmclient.Client
	Issuers       map[string]*scopetoken.Issuer
	Keyrings      map[string]*scopetoken.Keyring
	Store         sharedstore.Store
	Limits        Limits
	RateLimit     RateLimitConfig
	ShutdownGrace time.Duration
	Logger        *slog.Logger
	NowFn         func() time.Time
	// AuditWriter, when non-nil, receives audit records after each
	// request completes. Nil when no database is configured.
	AuditWriter *audit.Writer
	// AuditSaltProvider supplies the per-tenant HMAC salt used to
	// pseudonymize sensitive fields in audit records (see loadAuditSalt).
	AuditSaltProvider AuditSaltProvider
	// ExtraRoutes, when non-nil, is called during mux construction to
	// register additional endpoints (dashboard, GDPR, etc.).
	ExtraRoutes func(mux *http.ServeMux)
	// PostgresProbe, when non-nil, is called by /readyz to report
	// the Postgres backing store's health. Nil in tests that do not
	// wire a database (memstore/YAML mode).
	PostgresProbe func(ctx context.Context) error
}

func (c *ServerConfig) defaultsAndValidate() error {
	if c.ListenAddr == "" {
		c.ListenAddr = ":8080"
	}
	if c.Tenants == nil {
		return fmt.Errorf("proxy: Tenants required")
	}
	if c.Resolver == nil {
		return fmt.Errorf("proxy: Resolver required")
	}
	if c.Policy == nil {
		return fmt.Errorf("proxy: Policy required")
	}
	if c.Detector == nil {
		return fmt.Errorf("proxy: Detector required")
	}
	if c.Sanitizer == nil {
		return fmt.Errorf("proxy: Sanitizer required")
	}
	if c.AuditWriter != nil && c.AuditSaltProvider == nil {
		return fmt.Errorf("proxy: AuditSaltProvider required when AuditWriter is configured")
	}
	if c.Store == nil {
		return fmt.Errorf("proxy: Store required")
	}
	if c.Upstreams == nil {
		c.Upstreams = map[string]*llmclient.Client{}
	}
	if c.Issuers == nil {
		c.Issuers = map[string]*scopetoken.Issuer{}
	}
	if c.Keyrings == nil {
		c.Keyrings = map[string]*scopetoken.Keyring{}
	}
	if c.Limits.MaxRequestBytes == 0 {
		c.Limits.MaxRequestBytes = DefaultMaxRequestBytes
	}
	if c.Limits.MaxMessages == 0 {
		c.Limits.MaxMessages = DefaultMaxMessages
	}
	if c.Limits.MaxMessageContentBytes == 0 {
		c.Limits.MaxMessageContentBytes = DefaultMaxMessageContentByte
	}
	if c.Limits.MaxResponseBytes == 0 {
		c.Limits.MaxResponseBytes = DefaultMaxResponseBytes
	}
	if c.Limits.MaxStreamBytes == 0 {
		c.Limits.MaxStreamBytes = DefaultMaxStreamBytes
	}
	if c.Limits.StreamIdleTimeout == 0 {
		c.Limits.StreamIdleTimeout = DefaultStreamIdleTimeout
	}
	if c.Limits.StreamWallClock == 0 {
		c.Limits.StreamWallClock = DefaultStreamWallClock
	}
	if c.ShutdownGrace == 0 {
		c.ShutdownGrace = DefaultShutdownGrace
	}
	if c.RateLimit.PerIPRPS == 0 {
		c.RateLimit.PerIPRPS = 50
	}
	if c.RateLimit.PerTenantRPS == 0 {
		c.RateLimit.PerTenantRPS = 200
	}
	if c.RateLimit.PerUserRPS == 0 {
		c.RateLimit.PerUserRPS = 20
	}
	if c.RateLimit.PerUserPerMinute == 0 {
		c.RateLimit.PerUserPerMinute = 600
	}
	if len(c.RateLimit.HMACSalt) == 0 {
		return fmt.Errorf("proxy: RateLimit.HMACSalt required")
	}
	if c.Logger == nil {
		c.Logger = slog.Default()
	}
	if c.NowFn == nil {
		c.NowFn = time.Now
	}
	return nil
}
