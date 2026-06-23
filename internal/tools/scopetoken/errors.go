// Package scopetoken implements the AI Firewall's per-tool-call Ed25519
// JWT scope-token issuer + verifier. Scope tokens bind a single
// authorized tool call to its iss/sub/aud/htm/htu/arg_hash so an
// attacker cannot replay or rebind the call.
//
// Slice 4 mints + stages tokens (sharedstore mailbox) and forensically
// logs minting metadata. Token DELIVERY to tools (proxy → tool dispatch
// over mTLS) lives in a later slice.
package scopetoken

import "errors"

// Sentinel errors.
var (
	ErrEmptyScopes      = errors.New("scopetoken: empty scopes rejected")
	ErrJTICollision     = errors.New("scopetoken: jti collision")
	ErrInvalidToken     = errors.New("scopetoken: invalid token")
	ErrAlgConfusion     = errors.New("scopetoken: alg confusion rejected")
	ErrAudienceMismatch = errors.New("scopetoken: audience mismatch")
	ErrIssuerMismatch   = errors.New("scopetoken: issuer mismatch")
	ErrHtmHtuMismatch   = errors.New("scopetoken: htm/htu mismatch")
	ErrArgHashMismatch  = errors.New("scopetoken: arg_hash mismatch")
	ErrTokenExpired     = errors.New("scopetoken: token expired")
	ErrUnknownKID       = errors.New("scopetoken: unknown kid")
	ErrKeyringInvalid   = errors.New("scopetoken: keyring invalid")
)
