package identity

import (
	"fmt"
	"log/slog"
	"strings"
	"time"
)

// AuthMethod identifies how an Identity was authenticated.
type AuthMethod string

const (
	AuthOIDC      AuthMethod = "oidc"
	AuthHeader    AuthMethod = "header"
	AuthAPIKey    AuthMethod = "api_key"
	AuthAnonymous AuthMethod = "anonymous"
)

// Identity is the authenticated principal of a single request.
//
// Raw PII (Sub, SourceIP, UserAgent) MUST NOT be written to structured
// logs. The LogValue method implements slog.LogValuer to redact these
// fields, and the package-level CI lint (scripts/lint-identity.sh)
// prevents any slog call that uses the sub attribute key from being
// introduced.
type Identity struct {
	Sub        string
	Tenant     string
	Roles      []string // post-allowlist
	Attributes map[string]string
	AuthMethod AuthMethod
	SessionID  string
	IssuedAt   time.Time
	ExpiresAt  time.Time
	JTI        string
	SourceIP   string
	UserAgent  string

	// Audit provenance — populated by the resolver, consumed by the audit
	// pkg in slice 3. Never logged via slog directly.
	RawRolesBeforeAllowlist []string
	IssuerRaw               string
	Kid                     string
	AlgRaw                  string
}

// AuditFieldSet is the structured, redaction-aware view of an Identity
// that the audit package (slice 3) will HMAC-and-write. It intentionally
// contains the raw sub so the audit layer can apply a per-tenant salt.
type AuditFieldSet struct {
	Sub           string
	Tenant        string
	AuthMethod    string
	SessionID     string
	JTI           string
	Kid           string
	AlgRaw        string
	IssuerRaw     string
	SourceIP      string
	UserAgent     string
	IssuedAt      time.Time
	ExpiresAt     time.Time
	RolesAccepted []string
	RolesStripped []string
}

// Validate ensures Sub and Tenant are non-empty.
func (i *Identity) Validate() error {
	if strings.TrimSpace(i.Sub) == "" {
		return fmt.Errorf("%w: sub", ErrEmptySubject)
	}
	if i.Tenant == "" {
		return fmt.Errorf("%w: tenant", ErrUnknownTenant)
	}
	return nil
}

// AuditFields builds an AuditFieldSet including the role delta.
func (i *Identity) AuditFields() AuditFieldSet {
	stripped := diffStrings(i.RawRolesBeforeAllowlist, i.Roles)
	return AuditFieldSet{
		Sub:           i.Sub,
		Tenant:        i.Tenant,
		AuthMethod:    string(i.AuthMethod),
		SessionID:     i.SessionID,
		JTI:           i.JTI,
		Kid:           i.Kid,
		AlgRaw:        i.AlgRaw,
		IssuerRaw:     i.IssuerRaw,
		SourceIP:      i.SourceIP,
		UserAgent:     i.UserAgent,
		IssuedAt:      i.IssuedAt,
		ExpiresAt:     i.ExpiresAt,
		RolesAccepted: append([]string(nil), i.Roles...),
		RolesStripped: stripped,
	}
}

// LogValue implements slog.LogValuer. It deliberately omits Sub, SourceIP,
// UserAgent, and RawRolesBeforeAllowlist so that a stray
// slog.Info("auth", "identity", ident) cannot leak PII.
func (i *Identity) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("tenant", i.Tenant),
		slog.String("auth_method", string(i.AuthMethod)),
		slog.String("session_id", i.SessionID),
		slog.String("jti", i.JTI),
		slog.String("kid", i.Kid),
		slog.String("alg", i.AlgRaw),
		slog.String("issuer", i.IssuerRaw),
		slog.Time("iat", i.IssuedAt),
		slog.Time("exp", i.ExpiresAt),
		slog.Int("roles_count", len(i.Roles)),
	)
}

// diffStrings returns the elements of a not present in b.
func diffStrings(a, b []string) []string {
	if len(a) == 0 {
		return nil
	}
	bset := make(map[string]struct{}, len(b))
	for _, s := range b {
		bset[s] = struct{}{}
	}
	var out []string
	for _, s := range a {
		if _, ok := bset[s]; !ok {
			out = append(out, s)
		}
	}
	return out
}
