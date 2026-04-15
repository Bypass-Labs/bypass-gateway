package identity

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"testing"
	"time"

	"github.com/aifw/aifw/internal/tenant"
)

// b64 is raw-url-safe base64 without padding.
func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// baseTenant returns a canonical test tenant.
func baseTenant() *tenant.Tenant {
	return &tenant.Tenant{
		ID:             "acme",
		Issuers:        []string{"https://idp.example.com"},
		Audience:       "aifw://acme",
		RoleAllowlist:  []string{"admin", "user"},
		MaxJWTLifetime: time.Hour,
		MaxClockSkew:   30 * time.Second,
		AllowedAlgs:    []string{"RS256", "ES256", "EdDSA"},
		JWKSURLs:       []string{"https://idp.example.com/jwks"},
		RequireJTI:     false,
	}
}

// mintRSAToken signs claims with priv using RS256 and returns the compact JWS.
func mintRSAToken(t *testing.T, priv *rsa.PrivateKey, kid string, header, claims map[string]interface{}) string {
	t.Helper()
	if header == nil {
		header = map[string]interface{}{}
	}
	header["alg"] = "RS256"
	header["kid"] = kid
	header["typ"] = "JWT"
	h, _ := json.Marshal(header)
	c, _ := json.Marshal(claims)
	signingInput := b64(h) + "." + b64(c)
	sum := sha256.Sum256([]byte(signingInput))
	sig, err := rsa.SignPKCS1v15(rand.Reader, priv, 5, sum[:]) // 5 = crypto.SHA256
	if err != nil {
		t.Fatal(err)
	}
	return signingInput + "." + b64(sig)
}

// mintRawToken is used to inject malformed alg/typ/crit headers.
func mintRawToken(header, claims map[string]interface{}, sig []byte) string {
	h, _ := json.Marshal(header)
	c, _ := json.Marshal(claims)
	return b64(h) + "." + b64(c) + "." + b64(sig)
}

// newRSA returns a fresh 2048-bit RSA key.
func newRSA(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// newRSA1024 returns a 1024-bit RSA key (for the weak-key test).
func newRSA1024(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// newEd25519 returns a fresh Ed25519 keypair.
func newEd25519(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

// rsaJWK returns a JWK dict for pub under the given kid.
func rsaJWK(pub *rsa.PublicKey, kid string) map[string]interface{} {
	return map[string]interface{}{
		"kty": "RSA",
		"alg": "RS256",
		"use": "sig",
		"kid": kid,
		"n":   b64(pub.N.Bytes()),
		"e":   b64(big.NewInt(int64(pub.E)).Bytes()),
	}
}

// secp256k1JWK returns a JWK dict pointing at secp256k1 (not a JOSE curve).
func secp256k1JWK(kid string) map[string]interface{} {
	// Generate a point on P-256 but label the curve secp256k1 — parser must reject.
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	return map[string]interface{}{
		"kty": "EC",
		"crv": "secp256k1",
		"kid": kid,
		"x":   b64(priv.PublicKey.X.Bytes()),
		"y":   b64(priv.PublicKey.Y.Bytes()),
	}
}
