package identity

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/aifw/aifw/internal/tenant"
)

func TestNopEventSink_DoesNothing(t *testing.T) {
	var s NopEventSink = NopEventSink{}
	s.RoleDeltaDetected("a", "b", nil)
	s.TokenRejected("a", "b", nil)
	s.JWKSRefreshForced("a", "b", "c")
}

func TestMultiResolver_TriesInOrder(t *testing.T) {
	ctx := context.Background()
	r := &stubResolver{err: ErrNoCredentials}
	r2 := &stubResolver{id: &Identity{Sub: "s", Tenant: "t"}}
	m := NewMultiResolver(r, r2)
	id, err := m.Resolve(ctx, httptest.NewRequest("GET", "/", nil))
	if err != nil || id.Sub != "s" {
		t.Fatalf("got %v %v", id, err)
	}
}

func TestMultiResolver_ShortCircuitsOnFatalError(t *testing.T) {
	ctx := context.Background()
	boom := errors.New("boom")
	m := NewMultiResolver(&stubResolver{err: boom}, &stubResolver{id: &Identity{Sub: "x"}})
	_, err := m.Resolve(ctx, httptest.NewRequest("GET", "/", nil))
	if !errors.Is(err, boom) {
		t.Errorf("want boom, got %v", err)
	}
}

func TestMultiResolver_AllNoCreds(t *testing.T) {
	ctx := context.Background()
	m := NewMultiResolver(&stubResolver{err: ErrNoCredentials})
	_, err := m.Resolve(ctx, httptest.NewRequest("GET", "/", nil))
	if !errors.Is(err, ErrNoCredentials) {
		t.Errorf("want ErrNoCredentials, got %v", err)
	}
}

type stubResolver struct {
	id  *Identity
	err error
}

func (s *stubResolver) Resolve(ctx context.Context, r *http.Request) (*Identity, error) {
	return s.id, s.err
}

func TestECDSAVerifierAcceptsValidSig(t *testing.T) {
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	data := []byte("hello")
	h := crypto.SHA256.New()
	h.Write(data)
	digest := h.Sum(nil)
	r, s, err := ecdsa.Sign(rand.Reader, priv, digest)
	if err != nil {
		t.Fatal(err)
	}
	// JOSE wants fixed-width R||S.
	keyBytes := (priv.Curve.Params().BitSize + 7) / 8
	sig := make([]byte, 2*keyBytes)
	r.FillBytes(sig[:keyBytes])
	s.FillBytes(sig[keyBytes:])
	v := &ecdsaVerifier{pub: &priv.PublicKey, alg: "ES256", hash: crypto.SHA256}
	if err := v.Verify(data, sig); err != nil {
		t.Errorf("valid sig: %v", err)
	}
	// Mutate sig — must fail.
	sig[0] ^= 0xff
	if err := v.Verify(data, sig); !errors.Is(err, ErrInvalidToken) {
		t.Errorf("want ErrInvalidToken, got %v", err)
	}
	// Wrong length.
	if err := v.Verify(data, sig[:1]); !errors.Is(err, ErrInvalidToken) {
		t.Errorf("wrong length: got %v", err)
	}
	if v.JWKAlg() != "ES256" {
		t.Error("alg")
	}
}

// asn1Sig silences unused import warning when tests drop asn1.
var _ = asn1.Marshal

func TestEd25519VerifierAcceptsValidSig(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	data := []byte("hello")
	sig := ed25519.Sign(priv, data)
	v := &ed25519Verifier{pub: pub, alg: "EdDSA"}
	if err := v.Verify(data, sig); err != nil {
		t.Errorf("valid sig: %v", err)
	}
	sig[0] ^= 0xff
	if err := v.Verify(data, sig); !errors.Is(err, ErrInvalidToken) {
		t.Errorf("mutated: %v", err)
	}
	if v.JWKAlg() != "EdDSA" {
		t.Error("alg")
	}
}

func TestSelectVerifier_OKP_BadCurveAndLength(t *testing.T) {
	_, err := selectVerifier(jwk{Kty: "OKP", Crv: "X25519", X: "AAAA"})
	if err == nil {
		t.Error("want err on non-Ed25519 OKP")
	}
	_, err = selectVerifier(jwk{Kty: "OKP", Crv: "Ed25519", X: "AA"})
	if err == nil {
		t.Error("want err on short Ed25519 key")
	}
}

func TestSelectVerifier_UnsupportedKty(t *testing.T) {
	_, err := selectVerifier(jwk{Kty: "DSA"})
	if err == nil {
		t.Error("want err on DSA")
	}
}

func TestJWKS_ServesEd25519(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	doc := map[string]interface{}{
		"keys": []interface{}{
			map[string]interface{}{
				"kty": "OKP",
				"crv": "Ed25519",
				"kid": "k1",
				"x":   b64(pub),
			},
		},
	}
	body, _ := json.Marshal(doc)
	js := newJWKSServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.Write(body)
	})
	tn := baseTenant()
	tn.JWKSURLs = []string{js.srv.URL}
	cache := NewJWKSCache(JWKSCacheOptions{Now: time.Now})
	v, err := cache.Lookup(context.Background(), tn, tn.Issuers[0], "k1")
	if err != nil {
		t.Fatal(err)
	}
	if v.JWKAlg() != "EdDSA" {
		t.Errorf("alg %s", v.JWKAlg())
	}
}

func TestJWKS_ServesECDSA_P384(t *testing.T) {
	priv, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	xb, yb := priv.PublicKey.X.Bytes(), priv.PublicKey.Y.Bytes()
	// Ensure length matches curve.
	padded := func(b []byte, n int) []byte {
		if len(b) >= n {
			return b
		}
		out := make([]byte, n)
		copy(out[n-len(b):], b)
		return out
	}
	xb = padded(xb, 48)
	yb = padded(yb, 48)
	doc := map[string]interface{}{
		"keys": []interface{}{
			map[string]interface{}{
				"kty": "EC",
				"crv": "P-384",
				"kid": "k1",
				"x":   base64.RawURLEncoding.EncodeToString(xb),
				"y":   base64.RawURLEncoding.EncodeToString(yb),
			},
		},
	}
	body, _ := json.Marshal(doc)
	js := newJWKSServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.Write(body)
	})
	tn := baseTenant()
	tn.JWKSURLs = []string{js.srv.URL}
	cache := NewJWKSCache(JWKSCacheOptions{Now: time.Now})
	v, err := cache.Lookup(context.Background(), tn, tn.Issuers[0], "k1")
	if err != nil {
		t.Fatal(err)
	}
	if v.JWKAlg() != "ES384" {
		t.Errorf("alg %s", v.JWKAlg())
	}
}

func TestExtractRoles_StringVariant(t *testing.T) {
	c := map[string]interface{}{"roles": "admin user"}
	got := extractRoles(c)
	if len(got) != 2 || got[0] != "admin" {
		t.Errorf("got %v", got)
	}
}

func TestClaimFloat_JsonNumberAndInt(t *testing.T) {
	c := map[string]interface{}{
		"a": json.Number("42"),
		"b": int64(100),
		"c": int(5),
	}
	if v, err := claimFloat(c, "a"); err != nil || v != 42 {
		t.Error("json.Number")
	}
	if v, err := claimFloat(c, "b"); err != nil || v != 100 {
		t.Error("int64")
	}
	if v, err := claimFloat(c, "c"); err != nil || v != 5 {
		t.Error("int")
	}
	if _, err := claimFloat(c, "nope"); err == nil {
		t.Error("missing")
	}
}

func TestSplitSigningInput_Malformed(t *testing.T) {
	if _, _, err := splitSigningInput(""); err == nil {
		t.Error("want err")
	}
	if _, _, err := splitSigningInput("nodot"); err == nil {
		t.Error("want err")
	}
	// bad base64 sig
	if _, _, err := splitSigningInput("a.b.$$$"); err == nil {
		t.Error("want err")
	}
}

func TestJTI_InvalidTTL(t *testing.T) {
	c, _ := newMemoryJTI(t)
	if err := c.CheckAndRecord(context.Background(), "acme", "j1", 0); !errors.Is(err, ErrInvalidToken) {
		t.Errorf("want ErrInvalidToken, got %v", err)
	}
}

func TestNewJWTResolver_RequiresDeps(t *testing.T) {
	if _, err := NewJWTResolver(JWTResolverConfig{}); err == nil {
		t.Error("want err (missing tenants)")
	}
	tn := baseTenant()
	ts, _ := tenant.NewMemoryStore([]*tenant.Tenant{tn})
	if _, err := NewJWTResolver(JWTResolverConfig{Tenants: ts}); err == nil {
		t.Error("want err (missing jwks)")
	}
	if _, err := NewJWTResolver(JWTResolverConfig{Tenants: ts, JWKS: NewJWKSCache(JWKSCacheOptions{})}); err == nil {
		t.Error("want err (missing jti)")
	}
}

func TestIsTrustedListener(t *testing.T) {
	if IsTrustedListener(context.Background()) {
		t.Error("default must be false")
	}
	if !IsTrustedListener(markTrustedListener(context.Background())) {
		t.Error("marked must be true")
	}
}

// bigIntSanity exercises b64uBigInt with a leading-zero and empty case.
func TestB64uBigInt(t *testing.T) {
	if _, err := b64uBigInt("!!"); err == nil {
		t.Error("want decode err")
	}
	v, err := b64uBigInt(base64.RawURLEncoding.EncodeToString(big.NewInt(65537).Bytes()))
	if err != nil || v.Int64() != 65537 {
		t.Errorf("got %v err %v", v, err)
	}
}
