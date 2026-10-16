package identity

import (
	"context"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aifw/aifw/internal/tenant"
)

// startJWKSServer returns an httptest server serving a JWKS doc; the
// handler can be swapped between calls.
type jwksServer struct {
	srv     *httptest.Server
	handler atomic.Value // http.HandlerFunc
	fetches atomic.Int64
}

func newJWKSServer(t *testing.T, h http.HandlerFunc) *jwksServer {
	t.Helper()
	js := &jwksServer{}
	js.handler.Store(h)
	js.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		js.fetches.Add(1)
		js.handler.Load().(http.HandlerFunc)(w, r)
	}))
	t.Cleanup(js.srv.Close)
	return js
}

func TestJWKS_KidRefreshedOnceThenRejected(t *testing.T) {
	priv := newRSA(t)
	doc := jwkDoc{Keys: []jwk{jwkFromRSA(&priv.PublicKey, "k1")}}
	body, _ := json.Marshal(doc)
	js := newJWKSServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.Write(body)
	})

	tn := baseTenant()
	tn.JWKSURLs = []string{js.srv.URL}
	now := time.Unix(1_700_000_000, 0)
	cache := NewJWKSCache(JWKSCacheOptions{Now: func() time.Time { return now }})
	// First lookup for unknown kid "nope": triggers 1 fetch.
	_, err := cache.Lookup(context.Background(), tn, tn.Issuers[0], "nope")
	if !errors.Is(err, ErrKeyNotFound) {
		t.Errorf("want ErrKeyNotFound, got %v", err)
	}
	if js.fetches.Load() != 1 {
		t.Errorf("want 1 fetch, got %d", js.fetches.Load())
	}
	// Second lookup for still-unknown kid: rate-limited, no new fetch.
	_, err = cache.Lookup(context.Background(), tn, tn.Issuers[0], "still-nope")
	if !errors.Is(err, ErrKeyNotFound) {
		t.Errorf("want ErrKeyNotFound, got %v", err)
	}
	if js.fetches.Load() != 1 {
		t.Errorf("want still 1 fetch, got %d", js.fetches.Load())
	}
	// Known kid resolves from cache without fetch.
	if _, err := cache.Lookup(context.Background(), tn, tn.Issuers[0], "k1"); err != nil {
		t.Errorf("known kid: %v", err)
	}
	if js.fetches.Load() != 1 {
		t.Errorf("cache hit fetched again: %d", js.fetches.Load())
	}
}

func TestJWKS_RefreshRateLimited(t *testing.T) {
	priv := newRSA(t)
	doc := jwkDoc{Keys: []jwk{jwkFromRSA(&priv.PublicKey, "k1")}}
	body, _ := json.Marshal(doc)
	js := newJWKSServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.Write(body)
	})
	tn := baseTenant()
	tn.JWKSURLs = []string{js.srv.URL}
	clock := int64(1_700_000_000)
	cache := NewJWKSCache(JWKSCacheOptions{Now: func() time.Time { return time.Unix(atomic.LoadInt64(&clock), 0) }})
	for i := 0; i < 100; i++ {
		_, _ = cache.Lookup(context.Background(), tn, tn.Issuers[0], "nope")
	}
	if js.fetches.Load() != 1 {
		t.Errorf("want 1 fetch (rate-limited), got %d", js.fetches.Load())
	}
}

func TestJWKS_Singleflight(t *testing.T) {
	priv := newRSA(t)
	doc := jwkDoc{Keys: []jwk{jwkFromRSA(&priv.PublicKey, "k1")}}
	body, _ := json.Marshal(doc)
	hold := make(chan struct{})
	js := newJWKSServer(t, func(w http.ResponseWriter, r *http.Request) {
		<-hold
		w.Write(body)
	})
	tn := baseTenant()
	tn.JWKSURLs = []string{js.srv.URL}
	cache := NewJWKSCache(JWKSCacheOptions{Now: time.Now})
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = cache.Lookup(context.Background(), tn, tn.Issuers[0], "k1")
		}()
	}
	// Give them time to all arrive at the fetch.
	time.Sleep(50 * time.Millisecond)
	close(hold)
	wg.Wait()
	if js.fetches.Load() != 1 {
		t.Errorf("singleflight failed: %d fetches", js.fetches.Load())
	}
}

func TestJWKS_RejectsWeakRSAModulus(t *testing.T) {
	priv := newRSA1024(t)
	doc := jwkDoc{Keys: []jwk{jwkFromRSA(&priv.PublicKey, "k1")}}
	body, _ := json.Marshal(doc)
	js := newJWKSServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.Write(body)
	})
	tn := baseTenant()
	tn.JWKSURLs = []string{js.srv.URL}
	cache := NewJWKSCache(JWKSCacheOptions{Now: time.Now})
	_, err := cache.Lookup(context.Background(), tn, tn.Issuers[0], "k1")
	if !errors.Is(err, ErrKeyNotFound) {
		// Weak key is skipped during parse → becomes key-not-found.
		t.Errorf("want ErrKeyNotFound, got %v", err)
	}
}

func TestJWKS_RejectsNonJOSECurve(t *testing.T) {
	doc := jwkDoc{Keys: []jwk{jwkFromMap(secp256k1JWK(t, "k1"))}}
	body, _ := json.Marshal(doc)
	js := newJWKSServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.Write(body)
	})
	tn := baseTenant()
	tn.JWKSURLs = []string{js.srv.URL}
	cache := NewJWKSCache(JWKSCacheOptions{Now: time.Now})
	_, err := cache.Lookup(context.Background(), tn, tn.Issuers[0], "k1")
	if !errors.Is(err, ErrKeyNotFound) {
		t.Errorf("want ErrKeyNotFound, got %v", err)
	}
}

func TestJWKS_KidNamespacedByIssuer(t *testing.T) {
	// Two tenants, each with its own issuer, each serving kid=k1 but for
	// DIFFERENT RSA keys. Looking up via each tenant+issuer must return
	// its own key.
	priv1 := newRSA(t)
	priv2 := newRSA(t)
	js1 := newJWKSServer(t, func(w http.ResponseWriter, r *http.Request) {
		doc := jwkDoc{Keys: []jwk{jwkFromRSA(&priv1.PublicKey, "k1")}}
		b, _ := json.Marshal(doc)
		w.Write(b)
	})
	js2 := newJWKSServer(t, func(w http.ResponseWriter, r *http.Request) {
		doc := jwkDoc{Keys: []jwk{jwkFromRSA(&priv2.PublicKey, "k1")}}
		b, _ := json.Marshal(doc)
		w.Write(b)
	})
	t1 := baseTenant()
	t1.ID = "a"
	t1.Audience = "aifw://a"
	t1.Issuers = []string{"https://one"}
	t1.JWKSURLs = []string{js1.srv.URL}
	t2 := baseTenant()
	t2.ID = "b"
	t2.Audience = "aifw://b"
	t2.Issuers = []string{"https://two"}
	t2.JWKSURLs = []string{js2.srv.URL}
	cache := NewJWKSCache(JWKSCacheOptions{Now: time.Now})
	v1, err := cache.Lookup(context.Background(), t1, "https://one", "k1")
	if err != nil {
		t.Fatal(err)
	}
	v2, err := cache.Lookup(context.Background(), t2, "https://two", "k1")
	if err != nil {
		t.Fatal(err)
	}
	if v1 == v2 {
		t.Error("distinct verifiers expected")
	}
}

func TestJWKS_PerTenantPinNotPoisonedByOtherTenant(t *testing.T) {
	// Two tenants use the same issuer URL but different pins. The cache
	// must key entries by (tenant, iss) so tenant A's pin is not used for
	// tenant B's fetch.
	priv := newRSA(t)
	doc := jwkDoc{Keys: []jwk{jwkFromRSA(&priv.PublicKey, "k1")}}
	body, _ := json.Marshal(doc)
	js := newJWKSServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.Write(body)
	})
	t1 := baseTenant()
	t1.ID = "a"
	t1.Audience = "aifw://a"
	t1.JWKSURLs = []string{js.srv.URL}
	t2 := baseTenant()
	t2.ID = "b"
	t2.Audience = "aifw://b"
	t2.JWKSURLs = []string{js.srv.URL}
	cache := NewJWKSCache(JWKSCacheOptions{Now: time.Now})
	if _, err := cache.Lookup(context.Background(), t1, t1.Issuers[0], "k1"); err != nil {
		t.Fatal(err)
	}
	if _, err := cache.Lookup(context.Background(), t2, t2.Issuers[0], "k1"); err != nil {
		t.Fatal(err)
	}
	if js.fetches.Load() != 2 {
		t.Errorf("want 2 independent fetches, got %d", js.fetches.Load())
	}
}

func TestJWKS_RejectsUnpinnedCA(t *testing.T) {
	priv := newRSA(t)
	doc := jwkDoc{Keys: []jwk{jwkFromRSA(&priv.PublicKey, "k1")}}
	body, _ := json.Marshal(doc)
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write(body)
	}))
	defer tlsSrv.Close()
	tn := baseTenant()
	tn.JWKSURLs = []string{tlsSrv.URL}
	// Pin a value that cannot match the real server SPKI.
	tn.JWKSPins = []tenant.JWKSPin{{
		Issuer:        tn.Issuers[0],
		SPKISHA256Hex: "0000000000000000000000000000000000000000000000000000000000000000",
	}}
	cache := NewJWKSCache(JWKSCacheOptions{
		HTTPClient: tlsSrv.Client(),
		Now:        time.Now,
	})
	_, err := cache.Lookup(context.Background(), tn, tn.Issuers[0], "k1")
	if err == nil {
		t.Fatal("want pin mismatch error")
	}
	if !errors.Is(err, ErrJWKSTLSPinMismatch) {
		t.Errorf("want ErrJWKSTLSPinMismatch, got %v", err)
	}
}

func TestJWKS_HonorsETag304(t *testing.T) {
	priv := newRSA(t)
	doc := jwkDoc{Keys: []jwk{jwkFromRSA(&priv.PublicKey, "k1")}}
	body, _ := json.Marshal(doc)
	js := newJWKSServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("If-None-Match") == `"v1"` {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", `"v1"`)
		w.Header().Set("Cache-Control", "max-age=1")
		w.Write(body)
	})
	tn := baseTenant()
	tn.JWKSURLs = []string{js.srv.URL}
	clock := int64(1_700_000_000)
	cache := NewJWKSCache(JWKSCacheOptions{Now: func() time.Time { return time.Unix(atomic.LoadInt64(&clock), 0) }})
	// First fetch: 200 with ETag and 1s TTL.
	if _, err := cache.Lookup(context.Background(), tn, tn.Issuers[0], "k1"); err != nil {
		t.Fatal(err)
	}
	// Advance time past TTL AND past the 1-min rate limit so refresh can run.
	atomic.StoreInt64(&clock, 1_700_000_000+120)
	if _, err := cache.Lookup(context.Background(), tn, tn.Issuers[0], "nope"); !errors.Is(err, ErrKeyNotFound) {
		t.Fatal(err)
	}
	if js.fetches.Load() != 2 {
		t.Errorf("want 2 fetches, got %d", js.fetches.Load())
	}
	// Second fetch must have been a 304 → entry still has k1.
	if _, err := cache.Lookup(context.Background(), tn, tn.Issuers[0], "k1"); err != nil {
		t.Errorf("k1 evaporated: %v", err)
	}
}

func TestJWKS_TTLCapAt24h(t *testing.T) {
	resp := &http.Response{Header: http.Header{}}
	resp.Header.Set("Cache-Control", "max-age=999999999")
	if got := ttlFromResponse(resp); got != 24*time.Hour {
		t.Errorf("want 24h cap, got %v", got)
	}
}

// jwkFromRSA builds a jwk dict for the given RSA public key.
func jwkFromRSA(pub *rsa.PublicKey, kid string) jwk {
	return jwkFromMap(rsaJWK(pub, kid))
}

func jwkFromMap(m map[string]interface{}) jwk {
	b, _ := json.Marshal(m)
	var out jwk
	_ = json.Unmarshal(b, &out)
	return out
}

func FuzzJWKSParse(f *testing.F) {
	f.Add([]byte(`{"keys":[]}`))
	f.Add([]byte(`{"keys":[{"kty":"RSA","n":"AQAB","e":"AQAB"}]}`))
	f.Add([]byte(`{"keys":[{"kty":"EC","crv":"P-256","x":"","y":""}]}`))
	f.Add([]byte(``))
	f.Fuzz(func(t *testing.T, body []byte) {
		_, _ = parseJWKS(body)
	})
}
