package scopetoken

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/aifw/aifw/internal/identity"
	"github.com/aifw/aifw/internal/sharedstore"
)

func newIssuer(t *testing.T) (*Issuer, *Keyring, sharedstore.Store) {
	t.Helper()
	store := sharedstore.NewMemoryStore(sharedstore.MemoryOptions{})
	t.Cleanup(func() { _ = store.Close() })
	kr, err := NewKeyringFromEntropy()
	if err != nil {
		t.Fatal(err)
	}
	iss, err := NewIssuer("acme", kr, store)
	if err != nil {
		t.Fatal(err)
	}
	return iss, kr, store
}

func mintInput() MintInput {
	return MintInput{
		Identity:        &identity.Identity{Sub: "user-1", Tenant: "acme"},
		ToolName:        "search",
		ToolURI:         "aifw://tool/search",
		Method:          "POST",
		Args:            map[string]string{"q": "hello"},
		Scopes:          []string{"data:public"},
		PolicyVersion:   "pv1",
		ParentRequestID: "req1",
	}
}

func TestScopeToken_MintAndVerify(t *testing.T) {
	iss, kr, _ := newIssuer(t)
	jws, jti, err := iss.Mint(context.Background(), mintInput())
	if err != nil {
		t.Fatal(err)
	}
	if jti == "" || strings.Count(jws, ".") != 2 {
		t.Fatalf("bad mint output: jws=%q jti=%q", jws, jti)
	}
	argHash, _ := ArgHash(map[string]string{"q": "hello"})
	c, err := Verify(jws, kr, VerifyParams{
		Issuer:   "aifw://acme",
		Audience: "aifw://tool/search",
		Method:   "POST",
		URL:      "aifw://tool/search",
		ArgHash:  argHash,
	}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if c.Sub != "user-1" || c.Tenant != "acme" || len(c.Scopes) != 1 {
		t.Fatalf("bad claims: %+v", c)
	}
}

func TestScopeToken_AudienceBinding(t *testing.T) {
	iss, kr, _ := newIssuer(t)
	jws, _, err := iss.Mint(context.Background(), mintInput())
	if err != nil {
		t.Fatal(err)
	}
	argHash, _ := ArgHash(map[string]string{"q": "hello"})
	_, err = Verify(jws, kr, VerifyParams{
		Issuer: "aifw://acme", Audience: "aifw://tool/different", Method: "POST", URL: "aifw://tool/search", ArgHash: argHash,
	}, time.Now())
	if !errors.Is(err, ErrAudienceMismatch) {
		t.Fatalf("want ErrAudienceMismatch, got %v", err)
	}
}

func TestScopeToken_ArgHashBinding(t *testing.T) {
	iss, kr, _ := newIssuer(t)
	jws, _, err := iss.Mint(context.Background(), mintInput())
	if err != nil {
		t.Fatal(err)
	}
	otherHash, _ := ArgHash(map[string]string{"q": "tampered"})
	_, err = Verify(jws, kr, VerifyParams{
		Issuer: "aifw://acme", Audience: "aifw://tool/search", Method: "POST", URL: "aifw://tool/search", ArgHash: otherHash,
	}, time.Now())
	if !errors.Is(err, ErrArgHashMismatch) {
		t.Fatalf("want ErrArgHashMismatch, got %v", err)
	}
}

func TestScopeToken_ReplayRejected(t *testing.T) {
	iss, _, store := newIssuer(t)
	// Pre-seed a jti collision by inserting the key SetNX would use.
	// We can't predict the jti, so instead we mint twice and verify the
	// store has both jti entries (jti recorded BEFORE mint returns).
	_, jti1, err := iss.Mint(context.Background(), mintInput())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Get(context.Background(), "stk:jti:acme:"+jti1); err != nil {
		t.Fatalf("jti not recorded synchronously: %v", err)
	}
	// Replay the same jti via SetNX to confirm it's rejected.
	created, err := store.SetNX(context.Background(), "stk:jti:acme:"+jti1, []byte{1}, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if created {
		t.Fatalf("expected jti slot to already exist")
	}
}

func TestScopeToken_ExpiryEnforced(t *testing.T) {
	iss, kr, _ := newIssuer(t)
	in := mintInput()
	in.TTL = time.Second
	jws, _, err := iss.Mint(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	argHash, _ := ArgHash(in.Args)
	future := time.Now().Add(1 * time.Hour)
	_, err = Verify(jws, kr, VerifyParams{
		Issuer: "aifw://acme", Audience: in.ToolURI, Method: "POST", URL: in.ToolURI, ArgHash: argHash,
	}, future)
	if !errors.Is(err, ErrTokenExpired) {
		t.Fatalf("want ErrTokenExpired, got %v", err)
	}
}

func TestScopeToken_KeyRotation(t *testing.T) {
	iss, kr, _ := newIssuer(t)
	jws, _, err := iss.Mint(context.Background(), mintInput())
	if err != nil {
		t.Fatal(err)
	}
	// Rotate.
	_, newPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := kr.Rotate(newPriv); err != nil {
		t.Fatal(err)
	}
	// Old jws still verifies via prev kid.
	argHash, _ := ArgHash(map[string]string{"q": "hello"})
	if _, err := Verify(jws, kr, VerifyParams{
		Issuer: "aifw://acme", Audience: "aifw://tool/search", Method: "POST", URL: "aifw://tool/search", ArgHash: argHash,
	}, time.Now()); err != nil {
		t.Fatalf("post-rotation verify failed: %v", err)
	}
	// New jws also verifies.
	jws2, _, err := iss.Mint(context.Background(), mintInput())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(jws2, kr, VerifyParams{
		Issuer: "aifw://acme", Audience: "aifw://tool/search", Method: "POST", URL: "aifw://tool/search", ArgHash: argHash,
	}, time.Now()); err != nil {
		t.Fatalf("new-key verify failed: %v", err)
	}
}

func TestScopeToken_JWKSHasETag(t *testing.T) {
	_, kr, _ := newIssuer(t)
	body, etag, err := PublishJWKS(kr)
	if err != nil {
		t.Fatal(err)
	}
	if etag == "" {
		t.Fatalf("empty etag")
	}
	var doc jwksDoc
	if err := json.Unmarshal(body, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Keys) != 1 || doc.Keys[0].Kty != "OKP" {
		t.Fatalf("unexpected jwks: %+v", doc)
	}
	// Stable etag for same body.
	body2, etag2, _ := PublishJWKS(kr)
	if string(body) != string(body2) || etag != etag2 {
		t.Fatalf("etag/body unstable")
	}
}

func TestScopeToken_JWKSPerTenant(t *testing.T) {
	// Two tenants with two different keyrings publish two distinct JWKS.
	_, krA, _ := newIssuer(t)
	_, krB, _ := newIssuer(t)
	bodyA, etagA, _ := PublishJWKS(krA)
	bodyB, etagB, _ := PublishJWKS(krB)
	if string(bodyA) == string(bodyB) || etagA == etagB {
		t.Fatalf("expected distinct per-keyring JWKS")
	}
}

func TestScopeToken_AlgConfusion(t *testing.T) {
	_, kr, _ := newIssuer(t)
	// Forge a token with alg=none.
	bad := "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.e30.AAAA"
	_, err := Verify(bad, kr, VerifyParams{Audience: "x", Method: "POST", URL: "x", ArgHash: ""}, time.Now())
	if !errors.Is(err, ErrAlgConfusion) {
		t.Fatalf("want ErrAlgConfusion, got %v", err)
	}
}

func TestScopeToken_EmptyScopesRejected(t *testing.T) {
	iss, _, _ := newIssuer(t)
	in := mintInput()
	in.Scopes = nil
	if _, _, err := iss.Mint(context.Background(), in); !errors.Is(err, ErrEmptyScopes) {
		t.Fatalf("want ErrEmptyScopes, got %v", err)
	}
}

func TestScopeToken_HardCapTTL(t *testing.T) {
	iss, kr, _ := newIssuer(t)
	in := mintInput()
	in.TTL = 1 * time.Hour // should clamp
	jws, _, err := iss.Mint(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	c, err := SelfVerify(jws, kr)
	if err != nil {
		t.Fatal(err)
	}
	if c.Exp-c.Iat > int64(HardCapTTL.Seconds()) {
		t.Fatalf("TTL not clamped: exp-iat=%d", c.Exp-c.Iat)
	}
}

func TestScopeToken_CanonicalJSON(t *testing.T) {
	a := map[string]string{"b": "2", "a": "1"}
	canon, err := CanonicalJSON(a)
	if err != nil {
		t.Fatal(err)
	}
	if canon != `{"a":"1","b":"2"}` {
		t.Fatalf("canonical not sorted: %q", canon)
	}
}

func TestScopeToken_Mailbox_StageAndFetch(t *testing.T) {
	store := sharedstore.NewMemoryStore(sharedstore.MemoryOptions{})
	defer store.Close()
	key := MailboxKey("acme", "req1", "call_1")
	if err := Stage(context.Background(), store, key, "abc.def.ghi", time.Minute); err != nil {
		t.Fatal(err)
	}
	got, err := Fetch(context.Background(), store, key)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "abc.def.ghi" {
		t.Fatalf("got %q", got)
	}
}
