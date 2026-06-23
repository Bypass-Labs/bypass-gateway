package scopetoken

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/aifw/aifw/internal/identity"
	"github.com/aifw/aifw/internal/sharedstore"
)

func TestNewIssuer_Validation(t *testing.T) {
	store := sharedstore.NewMemoryStore(sharedstore.MemoryOptions{})
	defer store.Close()
	kr, _ := NewKeyringFromEntropy()
	if _, err := NewIssuer("", kr, store); err == nil {
		t.Fatal("want error")
	}
	if _, err := NewIssuer("acme", nil, store); err == nil {
		t.Fatal("want error")
	}
	if _, err := NewIssuer("acme", kr, nil); err == nil {
		t.Fatal("want error")
	}
}

func TestMint_NilIdentity(t *testing.T) {
	iss, _, _ := newIssuer(t)
	in := mintInput()
	in.Identity = nil
	if _, _, err := iss.Mint(context.Background(), in); err == nil {
		t.Fatal("want error")
	}
}

func TestMint_EmptyToolURI(t *testing.T) {
	iss, _, _ := newIssuer(t)
	in := mintInput()
	in.ToolURI = ""
	if _, _, err := iss.Mint(context.Background(), in); err == nil {
		t.Fatal("want error")
	}
}

func TestMint_ZeroTTLUsesDefault(t *testing.T) {
	iss, kr, _ := newIssuer(t)
	in := mintInput()
	in.TTL = 0
	jws, _, err := iss.Mint(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := SelfVerify(jws, kr)
	got := time.Duration(c.Exp-c.Iat) * time.Second
	if got != DefaultTTL {
		t.Fatalf("ttl=%v want %v", got, DefaultTTL)
	}
}

func TestVerify_InvalidStructure(t *testing.T) {
	_, kr, _ := newIssuer(t)
	cases := []string{"", "a", "a.b", "not.three.segments.x", "....."}
	for _, tc := range cases {
		if _, err := Verify(tc, kr, VerifyParams{}, time.Now()); !errors.Is(err, ErrInvalidToken) && !errors.Is(err, ErrAlgConfusion) {
			t.Errorf("case %q: %v", tc, err)
		}
	}
}

func TestVerify_BadSignature(t *testing.T) {
	iss, kr, _ := newIssuer(t)
	jws, _, _ := iss.Mint(context.Background(), mintInput())
	parts := strings.Split(jws, ".")
	parts[2] = base64.RawURLEncoding.EncodeToString([]byte("not-the-signature"))
	bad := strings.Join(parts, ".")
	argHash, _ := ArgHash(map[string]string{"q": "hello"})
	_, err := Verify(bad, kr, VerifyParams{Issuer: "aifw://acme", Audience: "aifw://tool/search", Method: "POST", URL: "aifw://tool/search", ArgHash: argHash}, time.Now())
	if !errors.Is(err, ErrInvalidToken) {
		t.Fatal(err)
	}
}

func TestVerify_UnknownKID(t *testing.T) {
	iss, _, _ := newIssuer(t)
	jws, _, _ := iss.Mint(context.Background(), mintInput())
	// Build a fresh keyring that doesn't know this kid.
	other, _ := NewKeyringFromEntropy()
	_, err := Verify(jws, other, VerifyParams{Issuer: "aifw://acme", Audience: "aifw://tool/search", Method: "POST", URL: "aifw://tool/search", ArgHash: "x"}, time.Now())
	if !errors.Is(err, ErrUnknownKID) {
		t.Fatal(err)
	}
}

func TestVerify_HtmHtuMismatch(t *testing.T) {
	iss, kr, _ := newIssuer(t)
	jws, _, _ := iss.Mint(context.Background(), mintInput())
	argHash, _ := ArgHash(map[string]string{"q": "hello"})
	if _, err := Verify(jws, kr, VerifyParams{Issuer: "aifw://acme", Audience: "aifw://tool/search", Method: "GET", URL: "aifw://tool/search", ArgHash: argHash}, time.Now()); !errors.Is(err, ErrHtmHtuMismatch) {
		t.Fatal(err)
	}
	if _, err := Verify(jws, kr, VerifyParams{Issuer: "aifw://acme", Audience: "aifw://tool/search", Method: "POST", URL: "different", ArgHash: argHash}, time.Now()); !errors.Is(err, ErrHtmHtuMismatch) {
		t.Fatal(err)
	}
}

func TestKeyring_Rotate_BadSize(t *testing.T) {
	kr, _ := NewKeyringFromEntropy()
	if err := kr.Rotate(ed25519.PrivateKey{1, 2, 3}); err == nil {
		t.Fatal("want error")
	}
}

func TestPublishJWKS_NilKeyring(t *testing.T) {
	if _, _, err := PublishJWKS(nil); err == nil {
		t.Fatal("want error")
	}
}

func TestCanonicalJSON_Empty(t *testing.T) {
	got, _ := CanonicalJSON(nil)
	if got != "{}" {
		t.Fatal(got)
	}
}

func TestArgHash_Stable(t *testing.T) {
	a, _ := ArgHash(map[string]string{"a": "1", "b": "2"})
	b, _ := ArgHash(map[string]string{"b": "2", "a": "1"})
	if a != b {
		t.Fatal("not stable")
	}
}

func TestSelfVerify_Empty(t *testing.T) {
	_, kr, _ := newIssuer(t)
	if _, err := SelfVerify("", kr); err == nil {
		t.Fatal("want error")
	}
}

func TestSelfVerify_AlgNone(t *testing.T) {
	_, kr, _ := newIssuer(t)
	hb, _ := json.Marshal(map[string]string{"alg": "none", "kid": "x"})
	pb, _ := json.Marshal(Claims{Iss: "x"})
	enc := base64.RawURLEncoding
	bad := enc.EncodeToString(hb) + "." + enc.EncodeToString(pb) + ".x"
	if _, err := SelfVerify(bad, kr); !errors.Is(err, ErrAlgConfusion) {
		t.Fatal(err)
	}
}

func TestMint_RandSourceProducesUniqueJTI(t *testing.T) {
	iss, _, _ := newIssuer(t)
	seen := map[string]struct{}{}
	for i := 0; i < 64; i++ {
		_, jti, err := iss.Mint(context.Background(), mintInput())
		if err != nil {
			t.Fatal(err)
		}
		if _, dup := seen[jti]; dup {
			t.Fatal("dup jti")
		}
		seen[jti] = struct{}{}
	}
}

func TestKeyringEntropySource(t *testing.T) {
	// Just exercise rand.Reader path used by NewKeyringFromEntropy.
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if len(pub) != ed25519.PublicKeySize {
		t.Fatal("pub size")
	}
	// Identity is unused but referenced by issuer tests.
	_ = identity.Identity{Sub: "x", Tenant: "y"}
}

func TestVerify_IssuerMismatch(t *testing.T) {
	iss, kr, _ := newIssuer(t)
	jws, _, err := iss.Mint(context.Background(), mintInput())
	if err != nil {
		t.Fatal(err)
	}
	argHash, _ := ArgHash(map[string]string{"q": "hello"})
	// Wrong issuer must be rejected.
	_, err = Verify(jws, kr, VerifyParams{
		Issuer: "aifw://wrong-tenant", Audience: "aifw://tool/search", Method: "POST", URL: "aifw://tool/search", ArgHash: argHash,
	}, time.Now())
	if !errors.Is(err, ErrIssuerMismatch) {
		t.Fatalf("want ErrIssuerMismatch, got %v", err)
	}
	// Empty issuer also rejected.
	_, err = Verify(jws, kr, VerifyParams{
		Issuer: "", Audience: "aifw://tool/search", Method: "POST", URL: "aifw://tool/search", ArgHash: argHash,
	}, time.Now())
	if !errors.Is(err, ErrIssuerMismatch) {
		t.Fatalf("want ErrIssuerMismatch for empty issuer, got %v", err)
	}
	// Correct issuer is accepted.
	if _, err = Verify(jws, kr, VerifyParams{
		Issuer: "aifw://acme", Audience: "aifw://tool/search", Method: "POST", URL: "aifw://tool/search", ArgHash: argHash,
	}, time.Now()); err != nil {
		t.Fatalf("correct issuer rejected: %v", err)
	}
}
