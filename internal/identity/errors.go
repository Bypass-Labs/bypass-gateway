package identity

import "errors"

// Sentinel errors returned by the identity layer. All are errors.Is-comparable
// and intentionally opaque — callers should map them to 401/403 status codes
// and an abstract audit reason, never surface the underlying message to
// unauthenticated clients.
var (
	ErrNoCredentials       = errors.New("identity: no credentials")
	ErrInvalidToken        = errors.New("identity: invalid token")
	ErrUnknownTenant       = errors.New("identity: unknown tenant")
	ErrUntrustedListener   = errors.New("identity: untrusted listener")
	ErrKeyNotFound         = errors.New("identity: key not found")
	ErrAlgorithmNotAllowed = errors.New("identity: algorithm not allowed")
	ErrAlgorithmMismatch   = errors.New("identity: header alg does not match JWK alg")
	ErrIssuerNotTrusted    = errors.New("identity: issuer not trusted")
	ErrAudienceMismatch    = errors.New("identity: audience mismatch")
	ErrTokenExpired        = errors.New("identity: token expired")
	ErrTokenNotYetValid    = errors.New("identity: token not yet valid")
	ErrLifetimeTooLong     = errors.New("identity: token lifetime exceeds tenant cap")
	ErrMissingClaim        = errors.New("identity: missing required claim")
	ErrUnknownCrit         = errors.New("identity: unknown crit header parameter")
	ErrTypDisallowed       = errors.New("identity: typ header disallowed")
	ErrReplayDetected      = errors.New("identity: jti replay detected")
	ErrJWKSTLSPinMismatch  = errors.New("identity: JWKS TLS pin mismatch")
	ErrWeakKey             = errors.New("identity: JWKS key below strength floor")
	ErrJWEUnsupported      = errors.New("identity: JWE not supported in this slice")
	ErrEmptySubject        = errors.New("identity: empty sub claim")
	ErrControlCharInClaim  = errors.New("identity: control char in claim")
	ErrAmbiguousIssuer     = errors.New("identity: issuer resolves to multiple tenants")
)
