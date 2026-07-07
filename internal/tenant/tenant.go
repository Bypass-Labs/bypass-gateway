// Package tenant defines the tenant directory types, validation rules,
// and the Store interface used by the identity layer to resolve JWT
// issuers, API keys, and header-authenticated principals to a tenant.
package tenant

import (
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"
)

// Mode controls how a tenant's proxy reacts to policy decisions.
type Mode string

const (
	ModeBlock   Mode = "block"
	ModeMonitor Mode = "monitor"
	ModeShadow  Mode = "shadow"
)

// Validate checks the mode enum.
func (m Mode) Validate() error {
	switch m {
	case ModeBlock, ModeMonitor, ModeShadow, "":
		return nil
	}
	return fmt.Errorf("%w: mode %q", ErrInvalidTenant, string(m))
}

// PIIPolicy controls how the proxy handles PII in app payloads.
type PIIPolicy string

const (
	PIIBlock  PIIPolicy = "block"
	PIIRedact PIIPolicy = "redact"
	PIILog    PIIPolicy = "log"
)

// Validate checks the PII policy enum.
func (p PIIPolicy) Validate() error {
	switch p {
	case PIIBlock, PIIRedact, PIILog, "":
		return nil
	}
	return fmt.Errorf("%w: pii_policy %q", ErrInvalidTenant, string(p))
}

// Tenant is a single tenant directory entry.
type Tenant struct {
	ID             string        `yaml:"id"`
	Issuers        []string      `yaml:"issuers"`
	Audience       string        `yaml:"audience"`
	RoleAllowlist  []string      `yaml:"role_allowlist"`
	MaxJWTLifetime time.Duration `yaml:"max_jwt_lifetime"`
	MaxClockSkew   time.Duration `yaml:"max_clock_skew"`
	AllowedAlgs    []string      `yaml:"allowed_algs"`
	RequireJTI     bool          `yaml:"require_jti"`
	JWKSURLs       []string      `yaml:"jwks_urls"`
	JWKSPins       []JWKSPin     `yaml:"jwks_pins"`
	Apps           []App         `yaml:"apps"`
	APIKeys        []APIKey      `yaml:"api_keys"`
	HeaderMode     HeaderMode    `yaml:"header_mode"`
}

// App is an application registered under a tenant.
type App struct {
	ID        string    `yaml:"id"`
	Mode      Mode      `yaml:"mode"`
	PIIPolicy PIIPolicy `yaml:"pii_policy"`
}

// JWKSPin pins an issuer's JWKS endpoint by SPKI SHA-256 hex.
type JWKSPin struct {
	Issuer        string `yaml:"issuer"`
	SPKISHA256Hex string `yaml:"spki_sha256"`
}

// APIKey is a hashed shared-secret credential.
type APIKey struct {
	ID         string            `yaml:"id"`
	HashSHA256 string            `yaml:"hash_sha256"`
	Sub        string            `yaml:"sub"`
	Roles      []string          `yaml:"roles"`
	Attributes map[string]string `yaml:"attributes"`
}

// HeaderMode allows a tenant to opt-in to header-based auth on an mTLS-pinned listener.
type HeaderMode struct {
	Enabled        bool   `yaml:"enabled"`
	PeerSPKISHA256 string `yaml:"peer_spki_sha256"`
}

// Sentinel errors.
var (
	ErrTenantNotFound   = errors.New("tenant: not found")
	ErrInvalidTenant    = errors.New("tenant: invalid")
	ErrDuplicateTenant  = errors.New("tenant: duplicate id")
	ErrAudienceMismatch = errors.New("tenant: audience must equal aifw://<id>")
	ErrAmbiguousIssuer  = errors.New("tenant: issuer resolves to multiple tenants")
	ErrUnknownAlg       = errors.New("tenant: allowed_algs contains unsupported algorithm")
)

// SupportedAlgs is the canonical set of JOSE algorithms the firewall will
// accept anywhere. HS* is intentionally absent — symmetric secrets risk
// alg-confusion attacks in a multi-tenant JWKS world.
var SupportedAlgs = map[string]struct{}{
	"RS256": {},
	"RS384": {},
	"RS512": {},
	"ES256": {},
	"ES384": {},
	"ES512": {},
	"EdDSA": {},
}

const (
	minJWTLifetime = 60 * time.Second
	maxJWTLifetime = 24 * time.Hour
	maxClockSkew   = 60 * time.Second
)

// Validate enforces every invariant the identity layer relies on.
// It also clamps MaxClockSkew downward to 60s and intersects AllowedAlgs
// with SupportedAlgs.
func (t *Tenant) Validate() error {
	if strings.TrimSpace(t.ID) == "" {
		return fmt.Errorf("%w: empty id", ErrInvalidTenant)
	}
	for _, r := range t.ID {
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			return fmt.Errorf("%w: id contains control/space", ErrInvalidTenant)
		}
	}
	if len(t.Issuers) == 0 {
		return fmt.Errorf("%w: issuers empty", ErrInvalidTenant)
	}
	seenIss := make(map[string]struct{}, len(t.Issuers))
	for _, iss := range t.Issuers {
		if strings.TrimSpace(iss) == "" {
			return fmt.Errorf("%w: empty issuer", ErrInvalidTenant)
		}
		for _, r := range iss {
			if unicode.IsControl(r) {
				return fmt.Errorf("%w: control char in issuer", ErrInvalidTenant)
			}
		}
		// Reject duplicate issuers within a tenant: the byIssuer index appends
		// one entry per occurrence, so a repeat makes ByIssuer return the same
		// tenant twice, which the identity layer reads as ErrAmbiguousIssuer —
		// a false lockout of a validly-configured tenant.
		if _, dup := seenIss[iss]; dup {
			return fmt.Errorf("%w: duplicate issuer %q", ErrInvalidTenant, iss)
		}
		seenIss[iss] = struct{}{}
	}
	wantAud := "aifw://" + t.ID
	if t.Audience != wantAud {
		return fmt.Errorf("%w: got %q want %q", ErrAudienceMismatch, t.Audience, wantAud)
	}
	if t.MaxJWTLifetime < minJWTLifetime || t.MaxJWTLifetime > maxJWTLifetime {
		return fmt.Errorf("%w: max_jwt_lifetime out of [60s,24h]", ErrInvalidTenant)
	}
	if t.MaxClockSkew < 0 {
		return fmt.Errorf("%w: negative max_clock_skew", ErrInvalidTenant)
	}
	if t.MaxClockSkew > maxClockSkew {
		t.MaxClockSkew = maxClockSkew
	}
	if len(t.AllowedAlgs) == 0 {
		return fmt.Errorf("%w: allowed_algs empty", ErrInvalidTenant)
	}
	for _, alg := range t.AllowedAlgs {
		if _, ok := SupportedAlgs[alg]; !ok {
			return fmt.Errorf("%w: %q", ErrUnknownAlg, alg)
		}
	}
	if len(t.JWKSURLs) != len(t.Issuers) {
		return fmt.Errorf("%w: jwks_urls must be index-aligned with issuers", ErrInvalidTenant)
	}
	for _, u := range t.JWKSURLs {
		if u == "" {
			return fmt.Errorf("%w: empty jwks_url", ErrInvalidTenant)
		}
	}
	seenApps := map[string]struct{}{}
	for _, a := range t.Apps {
		if a.ID == "" {
			return fmt.Errorf("%w: empty app id", ErrInvalidTenant)
		}
		if _, dup := seenApps[a.ID]; dup {
			return fmt.Errorf("%w: duplicate app id %q", ErrInvalidTenant, a.ID)
		}
		seenApps[a.ID] = struct{}{}
		if err := a.Mode.Validate(); err != nil {
			return err
		}
		if err := a.PIIPolicy.Validate(); err != nil {
			return err
		}
	}
	seenKeys := map[string]struct{}{}
	for _, k := range t.APIKeys {
		if k.ID == "" {
			return fmt.Errorf("%w: empty api_key id", ErrInvalidTenant)
		}
		if _, dup := seenKeys[k.ID]; dup {
			return fmt.Errorf("%w: duplicate api_key id %q", ErrInvalidTenant, k.ID)
		}
		seenKeys[k.ID] = struct{}{}
		if len(k.HashSHA256) != 64 {
			return fmt.Errorf("%w: api_key hash must be 32-byte hex", ErrInvalidTenant)
		}
	}
	return nil
}
