package identity

import (
	"context"
	"errors"
	"net/http"
)

// Resolver turns an HTTP request into an authenticated Identity.
// Implementations must be goroutine-safe.
type Resolver interface {
	Resolve(ctx context.Context, r *http.Request) (*Identity, error)
}

// MultiResolver tries each resolver in order and returns the first
// Identity it finds. If every resolver returns ErrNoCredentials, the
// final error is ErrNoCredentials. Any other error short-circuits and is
// returned immediately.
type MultiResolver struct {
	rs []Resolver
}

// NewMultiResolver composes one or more resolvers.
func NewMultiResolver(rs ...Resolver) *MultiResolver {
	return &MultiResolver{rs: rs}
}

// Resolve implements Resolver.
func (m *MultiResolver) Resolve(ctx context.Context, r *http.Request) (*Identity, error) {
	for _, res := range m.rs {
		id, err := res.Resolve(ctx, r)
		if err == nil {
			return id, nil
		}
		if errors.Is(err, ErrNoCredentials) {
			continue
		}
		return nil, err
	}
	return nil, ErrNoCredentials
}

// trustedListenerKey is the unexported context key marking that the
// current request arrived on an mTLS-pinned internal listener. Only the
// proxy package (slice 4) may set this marker, via a build-tagged file
// that re-exports markTrustedListener.
type trustedListenerKey struct{}

// IsTrustedListener reports whether ctx has been marked by a trusted
// listener. Safe for any caller to invoke.
func IsTrustedListener(ctx context.Context) bool {
	v, _ := ctx.Value(trustedListenerKey{}).(bool)
	return v
}

// markTrustedListener is the package-private worker; MarkTrustedListener is
// the exported wrapper used by the proxy's mTLS-pinned internal listener.
func markTrustedListener(ctx context.Context) context.Context {
	return context.WithValue(ctx, trustedListenerKey{}, true)
}

// MarkTrustedListener marks ctx as having arrived on an mTLS-pinned internal
// listener. Only call this from a listener that has already pinned the peer
// certificate; callers on the public listener must NOT invoke this.
func MarkTrustedListener(ctx context.Context) context.Context {
	return markTrustedListener(ctx)
}
