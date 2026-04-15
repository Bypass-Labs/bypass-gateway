package identity

import (
	"context"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aifw/aifw/internal/sharedstore"
	"github.com/aifw/aifw/internal/tenant"
)

type spyEvents struct {
	roleDeltaN   atomic.Int64
	tokenRejN    atomic.Int64
	jwksRefrN    atomic.Int64
	lastStripped atomic.Value
}

func (s *spyEvents) RoleDeltaDetected(tenant, sub string, stripped []string) {
	s.roleDeltaN.Add(1)
	s.lastStripped.Store(stripped)
}
func (s *spyEvents) TokenRejected(tenant, reason string, err error) { s.tokenRejN.Add(1) }
func (s *spyEvents) JWKSRefreshForced(tenant, iss, kid string)      { s.jwksRefrN.Add(1) }

// buildFixture creates a resolver + priv key + matching primed JWKS cache
// for the canonical test tenant.
type fixture struct {
	priv     *rsa.PrivateKey
	tenant   *tenant.Tenant
	resolver *JWTResolver
	store    *sharedstore.MemoryStore
	jwks     *JWKSCache
	jti      *JTICache
	events   *spyEvents
	now      func() time.Time
}

func newFixture(t *testing.T, reqJTI bool) *fixture {
	t.Helper()
	priv := newRSA(t)
	tn := baseTenant()
	tn.RequireJTI = reqJTI
	if err := tn.Validate(); err != nil {
		t.Fatal(err)
	}
	ts, err := tenant.NewMemoryStore([]*tenant.Tenant{tn})
	if err != nil {
		t.Fatal(err)
	}
	now := func() time.Time { return time.Unix(1_700_000_000, 0) }
	jwks := NewJWKSCache(JWKSCacheOptions{Now: now})
	v := &rsaVerifier{pub: &priv.PublicKey, alg: "RS256", hash: 5}
	jwks.primeKey(tn, tn.Issuers[0], "k1", v, time.Hour)

	store := sharedstore.NewMemoryStore(sharedstore.MemoryOptions{Now: now})
	t.Cleanup(func() { _ = store.Close() })
	jti := NewJTICache(store)
	ev := &spyEvents{}
	r, err := NewJWTResolver(JWTResolverConfig{
		Tenants: ts, JWKS: jwks, JTI: jti, Now: now, Events: ev,
	})
	if err != nil {
		t.Fatal(err)
	}
	return &fixture{
		priv: priv, tenant: tn, resolver: r, store: store,
		jwks: jwks, jti: jti, events: ev, now: now,
	}
}

func (f *fixture) baseClaims() map[string]interface{} {
	n := f.now().Unix()
	return map[string]interface{}{
		"iss": "https://idp.example.com",
		"aud": "aifw://acme",
		"sub": "user-123",
		"exp": n + 600,
		"iat": n - 10,
		"nbf": n - 10,
	}
}

func (f *fixture) request(t *testing.T, tok string) *http.Request {
	t.Helper()
	r := httptest.NewRequest("GET", "/", nil)
	r.Header.Set("Authorization", "Bearer "+tok)
	return r
}

func (f *fixture) resolve(t *testing.T, claims map[string]interface{}) (*Identity, error) {
	t.Helper()
	tok := mintRSAToken(t, f.priv, "k1", nil, claims)
	return f.resolver.Resolve(context.Background(), f.request(t, tok))
}

func TestValidate_Happy(t *testing.T) {
	f := newFixture(t, false)
	id, err := f.resolve(t, f.baseClaims())
	if err != nil {
		t.Fatalf("want ok, got %v", err)
	}
	if id.Sub != "user-123" || id.Tenant != "acme" {
		t.Errorf("bad identity %+v", id)
	}
}

func TestValidate_RejectsNoneAlg(t *testing.T) {
	f := newFixture(t, false)
	tok := mintRawToken(
		map[string]interface{}{"alg": "none", "kid": "k1", "typ": "JWT"},
		f.baseClaims(),
		nil,
	)
	_, err := f.resolver.Resolve(context.Background(), f.request(t, tok))
	if !errors.Is(err, ErrAlgorithmNotAllowed) {
		t.Errorf("want ErrAlgorithmNotAllowed, got %v", err)
	}
}

func TestValidate_RejectsNoneAlg_BeforeJWKSFetch(t *testing.T) {
	// The JWKS URL is bogus; any fetch attempt would produce a network
	// error which we'd observe. Alg check must short-circuit before fetch.
	f := newFixture(t, false)
	// Force lookup to fail loudly if called.
	f.jwks = NewJWKSCache(JWKSCacheOptions{
		HTTPClient: &http.Client{Transport: failingRoundTripper{}},
		Now:        f.now,
	})
	// Note: our resolver holds the old jwks by value; rebuild resolver.
	r, _ := NewJWTResolver(JWTResolverConfig{
		Tenants: dummyStoreFromTenant(t, f.tenant),
		JWKS:    f.jwks, JTI: f.jti, Now: f.now, Events: f.events,
	})
	tok := mintRawToken(
		map[string]interface{}{"alg": "none", "kid": "k1", "typ": "JWT"},
		f.baseClaims(),
		nil,
	)
	_, err := r.Resolve(context.Background(), f.request(t, tok))
	if !errors.Is(err, ErrAlgorithmNotAllowed) {
		t.Errorf("want ErrAlgorithmNotAllowed, got %v", err)
	}
	if f.events.jwksRefrN.Load() != 0 {
		t.Errorf("no JWKS fetch should have been triggered")
	}
}

func TestValidate_RejectsHS256WhenJWKIsRSA(t *testing.T) {
	f := newFixture(t, false)
	// Forge an HS256 header but with the RSA kid.
	tok := mintRawToken(
		map[string]interface{}{"alg": "HS256", "kid": "k1", "typ": "JWT"},
		f.baseClaims(),
		[]byte("fakesig"),
	)
	_, err := f.resolver.Resolve(context.Background(), f.request(t, tok))
	if !errors.Is(err, ErrAlgorithmNotAllowed) {
		t.Errorf("want ErrAlgorithmNotAllowed, got %v", err)
	}
}

func TestValidate_RejectsUnknownAlg(t *testing.T) {
	f := newFixture(t, false)
	tok := mintRawToken(
		map[string]interface{}{"alg": "XYZ", "kid": "k1", "typ": "JWT"},
		f.baseClaims(),
		nil,
	)
	_, err := f.resolver.Resolve(context.Background(), f.request(t, tok))
	if !errors.Is(err, ErrAlgorithmNotAllowed) {
		t.Errorf("want ErrAlgorithmNotAllowed, got %v", err)
	}
}

func assertMissingClaim(t *testing.T, err error, field string) {
	t.Helper()
	if !errors.Is(err, ErrMissingClaim) {
		t.Fatalf("%s: want ErrMissingClaim, got %v", field, err)
	}
}

func TestValidate_RejectsMissingClaim_iss(t *testing.T) {
	f := newFixture(t, false)
	c := f.baseClaims()
	delete(c, "iss")
	_, err := f.resolve(t, c)
	assertMissingClaim(t, err, "iss")
}
func TestValidate_RejectsMissingClaim_aud(t *testing.T) {
	f := newFixture(t, false)
	c := f.baseClaims()
	delete(c, "aud")
	_, err := f.resolve(t, c)
	assertMissingClaim(t, err, "aud")
}
func TestValidate_RejectsMissingClaim_exp(t *testing.T) {
	f := newFixture(t, false)
	c := f.baseClaims()
	delete(c, "exp")
	_, err := f.resolve(t, c)
	assertMissingClaim(t, err, "exp")
}
func TestValidate_RejectsMissingClaim_iat(t *testing.T) {
	f := newFixture(t, false)
	c := f.baseClaims()
	delete(c, "iat")
	_, err := f.resolve(t, c)
	assertMissingClaim(t, err, "iat")
}
func TestValidate_RejectsMissingClaim_nbf(t *testing.T) {
	f := newFixture(t, false)
	c := f.baseClaims()
	delete(c, "nbf")
	_, err := f.resolve(t, c)
	assertMissingClaim(t, err, "nbf")
}
func TestValidate_RejectsMissingClaim_sub(t *testing.T) {
	f := newFixture(t, false)
	c := f.baseClaims()
	delete(c, "sub")
	_, err := f.resolve(t, c)
	assertMissingClaim(t, err, "sub")
}
func TestValidate_RejectsMissingClaim_kid(t *testing.T) {
	f := newFixture(t, false)
	tok := mintRawToken(
		map[string]interface{}{"alg": "RS256", "typ": "JWT"},
		f.baseClaims(),
		[]byte("sig"),
	)
	_, err := f.resolver.Resolve(context.Background(), f.request(t, tok))
	assertMissingClaim(t, err, "kid")
}

func TestValidate_RejectsIssuerSuffixAttack(t *testing.T) {
	f := newFixture(t, false)
	c := f.baseClaims()
	c["iss"] = "https://idp.example.com.evil.com"
	_, err := f.resolve(t, c)
	if !errors.Is(err, ErrIssuerNotTrusted) {
		t.Errorf("want ErrIssuerNotTrusted, got %v", err)
	}
}

func TestValidate_RejectsAudiencePrefixAttack(t *testing.T) {
	f := newFixture(t, false)
	c := f.baseClaims()
	c["aud"] = "aifw://acme.evil"
	_, err := f.resolve(t, c)
	if !errors.Is(err, ErrAudienceMismatch) {
		t.Errorf("want ErrAudienceMismatch, got %v", err)
	}
}

func TestValidate_AcceptsAudArrayContainingExactMatch(t *testing.T) {
	f := newFixture(t, false)
	c := f.baseClaims()
	c["aud"] = []interface{}{"https://other.example", "aifw://acme"}
	if _, err := f.resolve(t, c); err != nil {
		t.Errorf("unexpected: %v", err)
	}
}

func TestValidate_RejectsExpiredBeyondSkew(t *testing.T) {
	f := newFixture(t, false)
	c := f.baseClaims()
	c["exp"] = f.now().Unix() - 120
	c["iat"] = f.now().Unix() - 600
	c["nbf"] = f.now().Unix() - 600
	_, err := f.resolve(t, c)
	if !errors.Is(err, ErrTokenExpired) {
		t.Errorf("want ErrTokenExpired, got %v", err)
	}
}

func TestValidate_AcceptsWithinSkew(t *testing.T) {
	f := newFixture(t, false)
	c := f.baseClaims()
	// exp 15s in the past; skew is 30s → accepted.
	c["exp"] = f.now().Unix() - 15
	c["iat"] = f.now().Unix() - 60
	c["nbf"] = f.now().Unix() - 60
	if _, err := f.resolve(t, c); err != nil {
		t.Errorf("expected accept within skew, got %v", err)
	}
}

func TestValidate_RejectsNbfFutureBeyondSkew(t *testing.T) {
	f := newFixture(t, false)
	c := f.baseClaims()
	c["nbf"] = f.now().Unix() + 120
	_, err := f.resolve(t, c)
	if !errors.Is(err, ErrTokenNotYetValid) {
		t.Errorf("want ErrTokenNotYetValid, got %v", err)
	}
}

func TestValidate_RejectsExcessiveLifetime(t *testing.T) {
	f := newFixture(t, false)
	c := f.baseClaims()
	// exp - iat > max_jwt_lifetime (1h).
	c["iat"] = f.now().Unix()
	c["nbf"] = f.now().Unix()
	c["exp"] = f.now().Unix() + 7200
	_, err := f.resolve(t, c)
	if !errors.Is(err, ErrLifetimeTooLong) {
		t.Errorf("want ErrLifetimeTooLong, got %v", err)
	}
}

func TestValidate_RejectsBackdatedIAT(t *testing.T) {
	// A token whose iat is further in the past than the tenant's max
	// JWT lifetime must be rejected. Combined with the prior expiry
	// check, the single `exp - iat > MaxJWTLifetime` inequality is
	// sufficient to catch this — see the step-8 comment block in jwt.go.
	f := newFixture(t, false)
	now := f.now().Unix()
	c := f.baseClaims()
	c["iat"] = now - 48*3600
	c["nbf"] = now - 48*3600
	c["exp"] = now + 600
	_, err := f.resolve(t, c)
	if !errors.Is(err, ErrLifetimeTooLong) {
		t.Errorf("want ErrLifetimeTooLong, got %v", err)
	}
}

func TestValidate_FiresTokenRejectedOnError(t *testing.T) {
	// Wiring regression: every error path through Resolve must invoke
	// EventSink.TokenRejected exactly once. Verifies the deferred wrapper
	// added in jwt.go.
	f := newFixture(t, false)
	startCount := f.events.tokenRejN.Load()

	// Trigger several distinct rejection paths and assert each increments
	// the spy by exactly one.
	bad := []struct {
		name string
		fn   func()
	}{
		{"no_credentials", func() {
			r := f.request(t, "")
			r.Header.Del("Authorization")
			_, _ = f.resolver.Resolve(context.Background(), r)
		}},
		{"bad_token", func() {
			_, _ = f.resolver.Resolve(context.Background(), f.request(t, "not-a-jwt"))
		}},
		{"expired", func() {
			c := f.baseClaims()
			c["exp"] = f.now().Add(-1 * time.Hour).Unix()
			c["iat"] = f.now().Add(-2 * time.Hour).Unix()
			c["nbf"] = c["iat"]
			_, _ = f.resolve(t, c)
		}},
	}
	for _, b := range bad {
		before := f.events.tokenRejN.Load()
		b.fn()
		after := f.events.tokenRejN.Load()
		if after-before != 1 {
			t.Errorf("%s: TokenRejected delta want 1, got %d", b.name, after-before)
		}
	}
	if got := f.events.tokenRejN.Load() - startCount; int(got) < len(bad) {
		t.Errorf("TokenRejected total fires want ≥%d, got %d", len(bad), got)
	}
}

func TestValidate_ClampsSkewAt60s(t *testing.T) {
	tn := baseTenant()
	tn.MaxClockSkew = 5 * time.Minute
	if err := tn.Validate(); err != nil {
		t.Fatal(err)
	}
	if tn.MaxClockSkew != 60*time.Second {
		t.Errorf("want 60s, got %v", tn.MaxClockSkew)
	}
}

func TestValidate_RejectsUnknownCrit(t *testing.T) {
	f := newFixture(t, false)
	tok := mintRawToken(
		map[string]interface{}{"alg": "RS256", "kid": "k1", "typ": "JWT", "crit": []interface{}{"b64"}},
		f.baseClaims(),
		[]byte("sig"),
	)
	_, err := f.resolver.Resolve(context.Background(), f.request(t, tok))
	if !errors.Is(err, ErrUnknownCrit) {
		t.Errorf("want ErrUnknownCrit, got %v", err)
	}
}

func TestValidate_RejectsBareJWTTypOnStatefulWhenConfigured(t *testing.T) {
	f := newFixture(t, false)
	// Toggle the flag.
	f.resolver.rejectTypJ = true
	c := f.baseClaims()
	_, err := f.resolve(t, c)
	if !errors.Is(err, ErrTypDisallowed) {
		t.Errorf("want ErrTypDisallowed, got %v", err)
	}
}

func TestValidate_AcceptsBareJWTTypWhenNotConfigured(t *testing.T) {
	f := newFixture(t, false)
	if _, err := f.resolve(t, f.baseClaims()); err != nil {
		t.Errorf("unexpected: %v", err)
	}
}

func TestValidate_RejectsJWEWithoutKey(t *testing.T) {
	f := newFixture(t, false)
	// 5-segment (JWE compact).
	tok := "aaa.bbb.ccc.ddd.eee"
	_, err := f.resolver.Resolve(context.Background(), f.request(t, tok))
	if !errors.Is(err, ErrJWEUnsupported) {
		t.Errorf("want ErrJWEUnsupported, got %v", err)
	}
}

func TestValidate_RejectsEmptySub(t *testing.T) {
	f := newFixture(t, false)
	c := f.baseClaims()
	c["sub"] = "   "
	_, err := f.resolve(t, c)
	if !errors.Is(err, ErrEmptySubject) {
		t.Errorf("want ErrEmptySubject, got %v", err)
	}
}

func TestValidate_RejectsIssWithControlChars(t *testing.T) {
	f := newFixture(t, false)
	c := f.baseClaims()
	c["iss"] = "https://idp.example.com\x00evil"
	_, err := f.resolve(t, c)
	if !errors.Is(err, ErrControlCharInClaim) {
		t.Errorf("want ErrControlCharInClaim, got %v", err)
	}
}

func TestValidate_AmbiguousIssuerFailsClosed(t *testing.T) {
	// Build a store with two tenants sharing an issuer AND an audience match.
	// Because audience is "aifw://<id>", the same aud can't match both, so
	// we construct two tenants whose audience exactly matches the token's
	// audience array.
	t1 := baseTenant()
	t1.ID = "a"
	t1.Audience = "aifw://a"
	t2 := baseTenant()
	t2.ID = "b"
	t2.Audience = "aifw://b"
	ts, err := tenant.NewMemoryStore([]*tenant.Tenant{t1, t2})
	if err != nil {
		t.Fatal(err)
	}
	priv := newRSA(t)
	now := func() time.Time { return time.Unix(1_700_000_000, 0) }
	jwks := NewJWKSCache(JWKSCacheOptions{Now: now})
	v := &rsaVerifier{pub: &priv.PublicKey, alg: "RS256", hash: 5}
	jwks.primeKey(t1, t1.Issuers[0], "k1", v, time.Hour)
	jwks.primeKey(t2, t2.Issuers[0], "k1", v, time.Hour)
	store := sharedstore.NewMemoryStore(sharedstore.MemoryOptions{Now: now})
	defer store.Close()
	r, _ := NewJWTResolver(JWTResolverConfig{
		Tenants: ts, JWKS: jwks, JTI: NewJTICache(store), Now: now,
	})
	c := map[string]interface{}{
		"iss": "https://idp.example.com",
		"aud": []interface{}{"aifw://a", "aifw://b"},
		"sub": "u",
		"exp": now().Unix() + 600,
		"iat": now().Unix(),
		"nbf": now().Unix(),
	}
	tok := mintRSAToken(t, priv, "k1", nil, c)
	req := httptest.NewRequest("GET", "/", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	_, err = r.Resolve(context.Background(), req)
	if !errors.Is(err, ErrAmbiguousIssuer) {
		t.Errorf("want ErrAmbiguousIssuer, got %v", err)
	}
}

// failingRoundTripper returns an error on every request.
type failingRoundTripper struct{}

func (failingRoundTripper) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("no network in test")
}

func dummyStoreFromTenant(t *testing.T, tn *tenant.Tenant) tenant.Store {
	t.Helper()
	s, err := tenant.NewMemoryStore([]*tenant.Tenant{tn})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// spyJTI wraps JTICache to count CheckAndRecord calls.
type spyJTI struct {
	inner *JTICache
	calls atomic.Int64
	ttl   atomic.Int64
}

func (s *spyJTI) CheckAndRecord(ctx context.Context, tenantID, jti string, ttl time.Duration) error {
	s.calls.Add(1)
	s.ttl.Store(ttl.Nanoseconds())
	return s.inner.CheckAndRecord(ctx, tenantID, jti, ttl)
}

// To inject a spy, we swap the resolver's jti via unexported field — done in-package.
func (j *JWTResolver) setJTI(c interface{}) {
	// Not used: we replace j.jti with a wrapper that has the same method set.
}

func TestValidate_FailedSigDoesNotPoisonJTICache(t *testing.T) {
	f := newFixture(t, true)
	// Token signed with a different key.
	bogus := newRSA(t)
	c := f.baseClaims()
	c["jti"] = "replay-candidate-1"
	tok := mintRSAToken(t, bogus, "k1", nil, c)
	_, err := f.resolver.Resolve(context.Background(), f.request(t, tok))
	if !errors.Is(err, ErrInvalidToken) {
		t.Errorf("want ErrInvalidToken, got %v", err)
	}
	// Now if we use the SAME jti in a well-signed token, it must succeed
	// (proving the failed sig did NOT write to the replay cache).
	tok2 := mintRSAToken(t, f.priv, "k1", nil, c)
	if _, err := f.resolver.Resolve(context.Background(), f.request(t, tok2)); err != nil {
		t.Errorf("well-signed reuse should succeed, got %v", err)
	}
	// A third attempt with the same jti MUST be rejected as replay.
	if _, err := f.resolver.Resolve(context.Background(), f.request(t, tok2)); !errors.Is(err, ErrReplayDetected) {
		t.Errorf("want ErrReplayDetected, got %v", err)
	}
}

func TestValidate_OrderOfOperations_AlgBeforeJWKS(t *testing.T) {
	// Identical in spirit to "BeforeJWKSFetch"; asserts ordering explicitly.
	f := newFixture(t, false)
	baseCount := f.events.jwksRefrN.Load()
	tok := mintRawToken(
		map[string]interface{}{"alg": "none", "kid": "k1", "typ": "JWT"},
		f.baseClaims(),
		nil,
	)
	_, _ = f.resolver.Resolve(context.Background(), f.request(t, tok))
	if f.events.jwksRefrN.Load() != baseCount {
		t.Errorf("JWKS fetch triggered despite alg reject")
	}
}

// ensure json encoding of mixed types works (sanity for helper).
func TestMintTokenSanity(t *testing.T) {
	c := map[string]interface{}{"x": 1}
	b, err := json.Marshal(c)
	if err != nil || !strings.Contains(string(b), `"x":1`) {
		t.Fatal("json helper")
	}
}

func FuzzJWTParse(f *testing.F) {
	// Seeds that are known to resemble JWS shapes.
	f.Add("aaa.bbb.ccc")
	f.Add("")
	f.Add("..")
	f.Add("ey.ey.ey")
	f.Add("ey.ey.ey.ey.ey") // JWE-shaped
	fx := newFixture(&testing.T{}, false)
	f.Fuzz(func(t *testing.T, tok string) {
		r := httptest.NewRequest("GET", "/", nil)
		r.Header.Set("Authorization", "Bearer "+tok)
		_, _ = fx.resolver.Resolve(context.Background(), r)
	})
}
