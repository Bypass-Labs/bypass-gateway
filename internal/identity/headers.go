package identity

import (
	"context"
	"net/http"
	"strings"

	"github.com/aifw/aifw/internal/tenant"
)

// forwardedHeaders is the canonical denylist of X-* headers that the
// firewall will either strip on untrusted listeners or consume as
// authoritative identity on a trusted (mTLS-pinned) listener. Matching
// TRD §6.2.2.
var forwardedHeaders = []string{
	"X-Forwarded-User",
	"X-Forwarded-Email",
	"X-Forwarded-Roles",
	"X-Forwarded-Groups",
	"X-Auth-Request-User",
	"X-Auth-Request-Email",
	"X-Auth-Request-Groups",
	"X-Auth-Request-Preferred-Username",
	"X-Remote-User",
	"X-Remote-Groups",
	"X-User",
	"X-Email",
	"X-Groups",
}

// StripUntrustedHeaders is an HTTP middleware that removes every header
// in forwardedHeaders from the incoming request. Use this as the
// outermost middleware on any listener that is NOT mTLS-pinned so that
// an upstream attacker cannot assert identity via header injection.
func StripUntrustedHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !IsTrustedListener(r.Context()) {
			for _, h := range forwardedHeaders {
				r.Header.Del(h)
			}
		}
		next.ServeHTTP(w, r)
	})
}

// HeaderResolver turns trusted X-Forwarded-* headers into an Identity.
// It REFUSES to operate on contexts that are not marked trusted by
// the proxy listener.
type HeaderResolver struct {
	tenants tenant.Store
}

// NewHeaderResolver constructs a HeaderResolver.
func NewHeaderResolver(ts tenant.Store) *HeaderResolver {
	return &HeaderResolver{tenants: ts}
}

// Resolve implements Resolver. It returns ErrUntrustedListener unless
// the request arrived on a trusted listener.
func (h *HeaderResolver) Resolve(ctx context.Context, r *http.Request) (*Identity, error) {
	if !IsTrustedListener(ctx) {
		// Probe: if none of the forwarded headers are set, this is "no
		// credentials", not "untrusted listener". A plain unauthenticated
		// request must not look like a header-auth attempt.
		for _, h := range forwardedHeaders {
			if r.Header.Get(h) != "" {
				return nil, ErrUntrustedListener
			}
		}
		return nil, ErrNoCredentials
	}
	user := firstNonEmpty(r.Header, "X-Forwarded-User", "X-Auth-Request-User", "X-Remote-User", "X-User")
	if user == "" {
		return nil, ErrNoCredentials
	}
	// Tenant is required to be set explicitly via X-Forwarded-Tenant so the
	// listener can't leak cross-tenant identity.
	tenantID := r.Header.Get("X-Forwarded-Tenant")
	if tenantID == "" {
		return nil, ErrUnknownTenant
	}
	t, err := h.tenants.Get(ctx, tenantID)
	if err != nil {
		return nil, ErrUnknownTenant
	}
	if !t.HeaderMode.Enabled {
		return nil, ErrUntrustedListener
	}
	rawRoles := splitHeaderList(firstNonEmpty(r.Header,
		"X-Forwarded-Roles", "X-Auth-Request-Groups", "X-Remote-Groups", "X-Groups"))
	filtered, _ := FilterRoles(rawRoles, t.RoleAllowlist)
	id := &Identity{
		Sub:                     user,
		Tenant:                  t.ID,
		Roles:                   filtered,
		AuthMethod:              AuthHeader,
		SourceIP:                stripPort(r.RemoteAddr),
		UserAgent:               r.Header.Get("User-Agent"),
		RawRolesBeforeAllowlist: rawRoles,
	}
	if err := id.Validate(); err != nil {
		return nil, err
	}
	return id, nil
}

func firstNonEmpty(h http.Header, keys ...string) string {
	for _, k := range keys {
		if v := h.Get(k); v != "" {
			return v
		}
	}
	return ""
}

func splitHeaderList(v string) []string {
	if v == "" {
		return nil
	}
	parts := strings.Split(v, ",")
	out := parts[:0]
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func stripPort(remote string) string {
	if i := strings.LastIndex(remote, ":"); i > 0 {
		return remote[:i]
	}
	return remote
}
