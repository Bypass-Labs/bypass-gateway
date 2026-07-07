package scopetoken

import (
	"crypto/ed25519"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// VerifyParams binds a verify call to its expected envelope. All fields
// are required; an empty value is treated as a verify failure.
type VerifyParams struct {
	Issuer   string
	Audience string
	Method   string
	URL      string
	ArgHash  string
}

// Verify decodes a compact JWS, looks up the signer in kr, checks the
// signature, then validates iss/aud/htm/htu/arg_hash/exp.
func Verify(token string, kr *Keyring, params VerifyParams, now time.Time) (*Claims, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, ErrInvalidToken
	}
	enc := base64.RawURLEncoding
	hb, err := enc.DecodeString(parts[0])
	if err != nil {
		return nil, ErrInvalidToken
	}
	var header map[string]string
	if err := json.Unmarshal(hb, &header); err != nil {
		return nil, ErrInvalidToken
	}
	alg := header["alg"]
	if alg != "EdDSA" {
		// alg=none, HS256, RS256 all rejected here.
		return nil, ErrAlgConfusion
	}
	kid := header["kid"]
	if kid == "" {
		return nil, ErrInvalidToken
	}
	pub, ok := kr.Verifier(kid)
	if !ok {
		return nil, ErrUnknownKID
	}
	signingInput := parts[0] + "." + parts[1]
	sig, err := enc.DecodeString(parts[2])
	if err != nil {
		return nil, ErrInvalidToken
	}
	if !ed25519.Verify(pub, []byte(signingInput), sig) {
		return nil, ErrInvalidToken
	}
	pb, err := enc.DecodeString(parts[1])
	if err != nil {
		return nil, ErrInvalidToken
	}
	var c Claims
	if err := json.Unmarshal(pb, &c); err != nil {
		return nil, ErrInvalidToken
	}
	if subtle.ConstantTimeCompare([]byte(c.Iss), []byte(params.Issuer)) != 1 {
		return nil, ErrIssuerMismatch
	}
	if subtle.ConstantTimeCompare([]byte(c.Aud), []byte(params.Audience)) != 1 {
		return nil, ErrAudienceMismatch
	}
	if c.Htm != params.Method {
		return nil, ErrHtmHtuMismatch
	}
	if c.Htu != params.URL {
		return nil, ErrHtmHtuMismatch
	}
	if subtle.ConstantTimeCompare([]byte(c.ArgHash), []byte(params.ArgHash)) != 1 {
		return nil, ErrArgHashMismatch
	}
	exp := time.Unix(c.Exp, 0)
	if now.After(exp.Add(MaxClockSkew)) {
		return nil, ErrTokenExpired
	}
	return &c, nil
}

// SelfVerify is a convenience wrapper used by aifw-admin: it parses the
// token without enforcing aud/htm/htu/arg_hash and returns the claims.
// Signature verification is still mandatory.
func SelfVerify(token string, kr *Keyring) (*Claims, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, ErrInvalidToken
	}
	enc := base64.RawURLEncoding
	hb, err := enc.DecodeString(parts[0])
	if err != nil {
		return nil, ErrInvalidToken
	}
	var header map[string]string
	if err := json.Unmarshal(hb, &header); err != nil {
		return nil, ErrInvalidToken
	}
	if header["alg"] != "EdDSA" {
		return nil, ErrAlgConfusion
	}
	pub, ok := kr.Verifier(header["kid"])
	if !ok {
		return nil, ErrUnknownKID
	}
	signingInput := parts[0] + "." + parts[1]
	sig, err := enc.DecodeString(parts[2])
	if err != nil {
		return nil, ErrInvalidToken
	}
	if !ed25519.Verify(pub, []byte(signingInput), sig) {
		return nil, ErrInvalidToken
	}
	pb, err := enc.DecodeString(parts[1])
	if err != nil {
		return nil, ErrInvalidToken
	}
	var c Claims
	if err := json.Unmarshal(pb, &c); err != nil {
		return nil, ErrInvalidToken
	}
	if c.Iss == "" {
		return nil, fmt.Errorf("%w: empty iss", ErrInvalidToken)
	}
	// Enforce expiry — SelfVerify relaxes aud/htm/htu/arg_hash but must not
	// accept an expired token, or the short TTL is defeated and stale tokens
	// replay. Mirrors Verify's exp check.
	if time.Now().After(time.Unix(c.Exp, 0).Add(MaxClockSkew)) {
		return nil, ErrTokenExpired
	}
	return &c, nil
}
