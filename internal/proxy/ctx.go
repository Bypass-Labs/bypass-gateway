package proxy

import (
	"context"

	"github.com/aifw/aifw/internal/identity"
)

type identityCtxKey struct{}
type requestIDCtxKey struct{}
type tenantCtxKey struct{}

// WithIdentity attaches an authenticated Identity to ctx.
func WithIdentity(ctx context.Context, id *identity.Identity) context.Context {
	return context.WithValue(ctx, identityCtxKey{}, id)
}

// IdentityFromContext returns the Identity stored on ctx, if any.
func IdentityFromContext(ctx context.Context) (*identity.Identity, bool) {
	id, ok := ctx.Value(identityCtxKey{}).(*identity.Identity)
	return id, ok
}

// WithRequestID attaches the proxy-issued request ID to ctx.
func WithRequestID(ctx context.Context, id string) context.Context {
	return context.WithValue(ctx, requestIDCtxKey{}, id)
}

// RequestIDFromContext returns the request ID stored on ctx, or "".
func RequestIDFromContext(ctx context.Context) string {
	v, _ := ctx.Value(requestIDCtxKey{}).(string)
	return v
}

// withTenantID attaches the resolved tenant ID to ctx (used by routing).
func withTenantID(ctx context.Context, id string) context.Context {
	return context.WithValue(ctx, tenantCtxKey{}, id)
}

// TenantIDFromContext returns the tenant ID stored on ctx, or "".
func TenantIDFromContext(ctx context.Context) string {
	v, _ := ctx.Value(tenantCtxKey{}).(string)
	return v
}
