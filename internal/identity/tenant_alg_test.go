package identity

import (
	"context"
	"errors"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/aifw/aifw/internal/sharedstore"
	"github.com/aifw/aifw/internal/tenant"
)

// TestResolve_EnforcesPerTenantAllowedAlgs is the regression for the per-tenant
// alg gap: the alg check must consult the tenant's AllowedAlgs, not only the
// package-wide supported set. A tenant that restricts itself to EdDSA must
// reject an RS256 token even though RS256 is package-supported.
func TestResolve_EnforcesPerTenantAllowedAlgs(t *testing.T) {
	priv := newRSA(t)
	tn := baseTenant()
	tn.AllowedAlgs = []string{"EdDSA"} // RS256 NOT allowed for this tenant
	if err := tn.Validate(); err != nil {
		t.Fatal(err)
	}
	ts, err := tenant.NewMemoryStore([]*tenant.Tenant{tn})
	if err != nil {
		t.Fatal(err)
	}
	now := func() time.Time { return time.Unix(1_700_000_000, 0) }
	jwks := NewJWKSCache(JWKSCacheOptions{Now: now})
	jwks.primeKey(tn, tn.Issuers[0], "k1", &rsaVerifier{pub: &priv.PublicKey, alg: "RS256", hash: 5}, time.Hour)
	store := sharedstore.NewMemoryStore(sharedstore.MemoryOptions{Now: now})
	t.Cleanup(func() { _ = store.Close() })
	r, err := NewJWTResolver(JWTResolverConfig{
		Tenants: ts, JWKS: jwks, JTI: NewJTICache(store), Now: now, Events: &spyEvents{},
	})
	if err != nil {
		t.Fatal(err)
	}

	claims := map[string]interface{}{
		"iss": "https://idp.example.com", "aud": "aifw://acme", "sub": "user-1",
		"exp": now().Unix() + 600, "iat": now().Unix() - 10, "nbf": now().Unix() - 10,
	}
	tok := mintRSAToken(t, priv, "k1", nil, claims) // validly RS256-signed

	req := httptest.NewRequest("GET", "/", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	if _, err := r.Resolve(context.Background(), req); !errors.Is(err, ErrAlgorithmNotAllowed) {
		t.Fatalf("RS256 token under EdDSA-only tenant: got %v, want ErrAlgorithmNotAllowed", err)
	}
}
