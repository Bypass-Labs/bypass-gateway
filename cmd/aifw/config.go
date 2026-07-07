package main

import (
	"bytes"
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
	Database             databaseConfig            `yaml:"database"`
	Judge                judgeConfig               `yaml:"judge"`
	Audit                auditConfig               `yaml:"audit"`
	// OperatorAuth gates the dashboard/GDPR/setup routes. A bearer token (or
	// AIFW_OPERATOR_TOKEN / AIFW_OPERATOR_TOKEN_SHA256) MUST be configured when
	// those routes are exposed — the daemon fails closed to start otherwise.
	OperatorAuth operatorAuthConfig `yaml:"operator_auth"`
}

// auditConfig controls the audit writer. The writer is only created when
// a database is configured AND Enabled is true (default: on).
// Enabled is a pointer so that an explicit "enabled: false" can be
// distinguished from an absent audit block (nil → default on).
type auditConfig struct {
	Enabled       *bool         `yaml:"enabled"`
	FlushInterval time.Duration `yaml:"flush_interval"`
	FlushSize     int           `yaml:"flush_size"`
	BufferSize    int           `yaml:"buffer_size"`
}

// judgeConfig is the Slice 7 Tier-2 LLM judge configuration. Disabled
// by default; when Enabled is true and APIKey resolves to a non-empty
// value, the daemon constructs a judge.Judge and wires it into the
// detection.Detector. A nil judge preserves Slice 3 behavior.
type judgeConfig struct {
	Enabled          bool          `yaml:"enabled"`
	BaseURL          string        `yaml:"base_url"`    // default https://api.groq.com/openai
	Model            string        `yaml:"model"`       // default llama-3.1-8b-instant
	APIKey           string        `yaml:"api_key"`     // or via env
	APIKeyEnv        string        `yaml:"api_key_env"` // default AIFW_JUDGE_GROQ_KEY
	Temperature      float64       `yaml:"temperature"`
	Seed             int64         `yaml:"seed"`
	MaxRPS           int           `yaml:"max_rps"`
	MaxDailyRequests int64         `yaml:"max_daily_requests"`
	MaxDailySpendUSD float64       `yaml:"max_daily_spend_usd"`
	PricePerCallUSD  float64       `yaml:"price_per_call_usd"`
	RequestTimeout   time.Duration `yaml:"request_timeout"`
	AllowedHosts     []string      `yaml:"allowed_hosts"`
}

// databaseConfig configures the Postgres-backed authoring store. The
// runtime daemon reads from a snapshot cache built on top of this
// store; sharedstore (Redis/memory) is unaffected.
type databaseConfig struct {
	URL                 string        `yaml:"url"`
	MigratorURL         string        `yaml:"migrator_url"`
	MaxConns            int32         `yaml:"max_conns"`
	MinConns            int32         `yaml:"min_conns"`
	ConnMaxLifetime     time.Duration `yaml:"conn_max_lifetime"`
	AutoMigrate         bool          `yaml:"auto_migrate"`
	ReadyTimeout        time.Duration `yaml:"ready_timeout"`
	AuthQueryTimeout    time.Duration `yaml:"auth_query_timeout"`
	ReadQueryTimeout    time.Duration `yaml:"read_query_timeout"`
	MigrateQueryTimeout time.Duration `yaml:"migrate_query_timeout"`
	PostgresCAFile      string        `yaml:"postgres_ca_file"`
	PostgresClientCert  string        `yaml:"postgres_client_cert"`
	PostgresClientKey   string        `yaml:"postgres_client_key"`
	SnapshotRefresh     time.Duration `yaml:"snapshot_refresh"`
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
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("decode %s: %w", path, err)
	}
	if c.ListenAddr == "" {
		c.ListenAddr = ":0"
	}
	if c.ShutdownGrace == 0 {
		c.ShutdownGrace = 30 * time.Second
	}
	// Audit defaults — enabled by default when not explicitly set.
	// A nil Enabled means the field was absent from the config; default to on.
	// An explicit "enabled: false" is respected (Enabled points to false).
	if c.Audit.Enabled == nil {
		on := true
		c.Audit.Enabled = &on
	}
	if c.Audit.FlushInterval == 0 {
		c.Audit.FlushInterval = 100 * time.Millisecond
	}
	if c.Audit.FlushSize == 0 {
		c.Audit.FlushSize = 100
	}
	if c.Audit.BufferSize == 0 {
		c.Audit.BufferSize = 1024
	}

	if c.Judge.Enabled {
		if c.Judge.BaseURL == "" {
			c.Judge.BaseURL = "https://api.groq.com/openai"
		}
		if c.Judge.Model == "" {
			c.Judge.Model = "llama-3.1-8b-instant"
		}
		if c.Judge.APIKeyEnv == "" {
			c.Judge.APIKeyEnv = "AIFW_JUDGE_GROQ_KEY"
		}
		if c.Judge.MaxRPS == 0 {
			c.Judge.MaxRPS = 50
		}
		if c.Judge.MaxDailyRequests == 0 {
			c.Judge.MaxDailyRequests = 100_000
		}
		if c.Judge.RequestTimeout == 0 {
			c.Judge.RequestTimeout = 800 * time.Millisecond
		}
		if len(c.Judge.AllowedHosts) == 0 {
			c.Judge.AllowedHosts = []string{"api.groq.com"}
		}
		if c.Judge.APIKey == "" && c.Judge.APIKeyEnv != "" {
			c.Judge.APIKey = os.Getenv(c.Judge.APIKeyEnv)
		}
	}
	return &c, nil
}
