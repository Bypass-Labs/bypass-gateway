package identity

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"net/http"

	"github.com/aifw/aifw/internal/tenant"
)

// APIKeyResolver authenticates requests bearing an X-API-Key header
// against the per-tenant API key list. Comparison is constant-time and
// the loop ALWAYS runs over every key in the tenant, even after a
// match, so lookup time is independent of which key matched.
type APIKeyResolver struct {
	tenants tenant.Store
}

// NewAPIKeyResolver constructs an APIKeyResolver.
func NewAPIKeyResolver(ts tenant.Store) *APIKeyResolver {
	return &APIKeyResolver{tenants: ts}
}

// Resolve implements Resolver.
func (a *APIKeyResolver) Resolve(ctx context.Context, r *http.Request) (*Identity, error) {
	raw := r.Header.Get("X-API-Key")
	if raw == "" {
		return nil, ErrNoCredentials
	}
	tenantID := r.Header.Get("X-Tenant-ID")
	if tenantID == "" {
		return nil, ErrNoCredentials
	}
	t, err := a.tenants.Get(ctx, tenantID)
	if err != nil {
		// Do not leak which tenants exist — fold into ErrNoCredentials.
		return nil, ErrNoCredentials
	}
	sum := sha256.Sum256([]byte(raw))
	provided := sum[:]

	// Accumulator pattern: scan every key. matchIdx = index of matching
	// key (+1) when found, else 0. `found` is computed as the bitwise OR
	// of constant-time equality results. We never break early.
	var (
		matched int
		matches uint8
	)
	for idx, k := range t.APIKeys {
		expected, err := hex.DecodeString(k.HashSHA256)
		if err != nil || len(expected) != sha256.Size {
			// Keep iterating so bad config on key N doesn't short-circuit.
			continue
		}
		eq := subtle.ConstantTimeCompare(provided, expected)
		// If eq==1 and this is the first match, record idx+1.
		if eq == 1 && matches == 0 {
			matched = idx + 1
		}
		matches |= uint8(eq)
	}
	if matches == 0 {
		return nil, ErrNoCredentials
	}
	key := t.APIKeys[matched-1]
	filtered, _ := FilterRoles(key.Roles, t.RoleAllowlist)
	id := &Identity{
		Sub:                     key.Sub,
		Tenant:                  t.ID,
		Roles:                   filtered,
		Attributes:              key.Attributes,
		AuthMethod:              AuthAPIKey,
		SourceIP:                stripPort(r.RemoteAddr),
		UserAgent:               r.Header.Get("User-Agent"),
		RawRolesBeforeAllowlist: key.Roles,
	}
	if err := id.Validate(); err != nil {
		return nil, err
	}
	return id, nil
}
