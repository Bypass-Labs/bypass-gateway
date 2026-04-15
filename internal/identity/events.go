package identity

// EventSink is a fire-and-forget notification channel for interesting
// identity-layer events. Implementations must be goroutine-safe.
type EventSink interface {
	// RoleDeltaDetected fires when the role allowlist stripped one or more
	// roles from an otherwise-valid token.
	RoleDeltaDetected(tenant, sub string, stripped []string)
	// TokenRejected fires on every 4xx from the JWT resolver. reason is an
	// abstract tag suitable for metrics; err is the underlying sentinel.
	TokenRejected(tenant, reason string, err error)
	// JWKSRefreshForced fires when an unknown-kid lookup triggered a live
	// JWKS fetch (subject to the rate limiter).
	JWKSRefreshForced(tenant, iss, kid string)
}

// NopEventSink is the zero-cost default when the caller has not wired a sink.
type NopEventSink struct{}

func (NopEventSink) RoleDeltaDetected(string, string, []string) {}
func (NopEventSink) TokenRejected(string, string, error)        {}
func (NopEventSink) JWKSRefreshForced(string, string, string)   {}
