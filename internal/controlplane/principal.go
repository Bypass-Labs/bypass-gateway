package controlplane

import (
	"context"
	"crypto/sha256"
	"strings"
)

type principalContextKey struct{}

// Principal describes an authenticated control-plane operator.
type Principal struct {
	Subject    string
	Roles      []string
	Tenants    []string
	AllTenants bool
}

// WithPrincipal attaches an authenticated operator principal to ctx.
func WithPrincipal(ctx context.Context, p Principal) context.Context {
	return context.WithValue(ctx, principalContextKey{}, p)
}

// PrincipalFromContext returns the authenticated operator principal, if any.
func PrincipalFromContext(ctx context.Context) (Principal, bool) {
	p, ok := ctx.Value(principalContextKey{}).(Principal)
	return p, ok
}

// AuthorizeTenant returns true when ctx has no control-plane principal, or when
// the authenticated principal is allowed to access tenant.
func AuthorizeTenant(ctx context.Context, tenant string) bool {
	p, ok := PrincipalFromContext(ctx)
	if !ok {
		return true
	}
	return p.AllowsTenant(tenant)
}

// AllowsTenant reports whether p has access to tenant.
func (p Principal) AllowsTenant(tenant string) bool {
	tenant = strings.TrimSpace(tenant)
	if tenant == "" {
		return false
	}
	if p.AllTenants {
		return true
	}
	for _, allowed := range p.Tenants {
		if strings.EqualFold(strings.TrimSpace(allowed), tenant) {
			return true
		}
	}
	return false
}

// HasAnyRole reports whether p has at least one required role. The admin role
// is intentionally treated as a superset for control-plane routes.
func (p Principal) HasAnyRole(required ...string) bool {
	for _, role := range p.Roles {
		role = strings.ToLower(strings.TrimSpace(role))
		if role == "admin" {
			return true
		}
		for _, want := range required {
			if role == strings.ToLower(strings.TrimSpace(want)) {
				return true
			}
		}
	}
	return false
}

// ActorHMAC returns a stable, non-plaintext actor identifier for admin audit
// rows. The audit table names this field actor_hmac; for operator bearer auth
// there is no tenant salt, so we store a domain-separated digest.
func (p Principal) ActorHMAC() []byte {
	subject := strings.TrimSpace(p.Subject)
	if subject == "" {
		subject = "unknown"
	}
	sum := sha256.Sum256([]byte("aifw-operator\x00" + subject))
	return sum[:]
}
