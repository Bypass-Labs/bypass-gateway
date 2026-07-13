package main

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	jwtv5 "github.com/golang-jwt/jwt/v5"
)

func useFirebaseVerifierForTest(t *testing.T, certsURL string, now func() time.Time) {
	t.Helper()
	oldURL := firebaseCertsURL
	oldClient := idpHTTPClient
	oldCache := firebaseSigningCertificateCache
	firebaseCertsURL = certsURL
	idpHTTPClient = &http.Client{Timeout: 2 * time.Second}
	firebaseSigningCertificateCache = newFirebaseCertCache(now)
	t.Cleanup(func() {
		firebaseCertsURL = oldURL
		idpHTTPClient = oldClient
		firebaseSigningCertificateCache = oldCache
	})
}

func newFirebaseTestCertificate(t *testing.T) (*rsa.PrivateKey, string) {
	t.Helper()
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "firebase-test"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &privateKey.PublicKey, privateKey)
	if err != nil {
		t.Fatal(err)
	}
	return privateKey, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func signFirebaseTestToken(t *testing.T, privateKey *rsa.PrivateKey, kid, projectID string) string {
	t.Helper()
	now := time.Now()
	token := jwtv5.NewWithClaims(jwtv5.SigningMethodRS256, jwtv5.MapClaims{
		"iss":            "https://securetoken.google.com/" + projectID,
		"aud":            projectID,
		"sub":            "firebase-user",
		"iat":            now.Unix(),
		"exp":            now.Add(time.Hour).Unix(),
		"email":          "admin@example.com",
		"email_verified": true,
	})
	token.Header["kid"] = kid
	signed, err := token.SignedString(privateKey)
	if err != nil {
		t.Fatal(err)
	}
	return signed
}

func TestFirebaseCertificateCacheReuseUnknownKIDAndExpiry(t *testing.T) {
	privateKey, certificate := newFirebaseTestCertificate(t)
	var requests atomic.Int32
	certServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		w.Header().Set("Cache-Control", "public, max-age=60")
		_ = json.NewEncoder(w).Encode(map[string]string{"known": certificate})
	}))
	t.Cleanup(certServer.Close)

	clock := time.Date(2026, time.July, 13, 12, 0, 0, 0, time.UTC)
	useFirebaseVerifierForTest(t, certServer.URL, func() time.Time { return clock })

	key, err := fetchFirebaseRSAKey(context.Background(), "known")
	if err != nil {
		t.Fatal(err)
	}
	if key.N.Cmp(privateKey.N) != 0 || key.E != privateKey.E {
		t.Fatal("cached Firebase public key does not match the certificate")
	}
	if got := requests.Load(); got != 1 {
		t.Fatalf("certificate requests = %d, want 1", got)
	}

	for _, kid := range []string{"attacker-kid-1", "attacker-kid-2"} {
		_, err := fetchFirebaseRSAKey(context.Background(), kid)
		if !errors.Is(err, errFirebaseSigningKeyNotFound) {
			t.Fatalf("unknown kid error = %v, want signing-key-not-found", err)
		}
		if errors.Is(err, errIDPKeyServiceUnavailable) {
			t.Fatalf("unknown kid was classified as an IdP outage: %v", err)
		}
	}
	if got := requests.Load(); got != 1 {
		t.Fatalf("unknown kids caused %d certificate requests, want 1", got)
	}

	clock = clock.Add(59 * time.Second)
	if _, err := fetchFirebaseRSAKey(context.Background(), "known"); err != nil {
		t.Fatal(err)
	}
	if got := requests.Load(); got != 1 {
		t.Fatalf("fresh cache caused %d certificate requests, want 1", got)
	}

	clock = clock.Add(2 * time.Second)
	if _, err := fetchFirebaseRSAKey(context.Background(), "known"); err != nil {
		t.Fatal(err)
	}
	if got := requests.Load(); got != 2 {
		t.Fatalf("expired cache caused %d certificate requests, want 2", got)
	}
}

func TestFirebaseCertificateCacheCoalescesConcurrentRefresh(t *testing.T) {
	_, certificate := newFirebaseTestCertificate(t)
	var requests atomic.Int32
	var firstRequest sync.Once
	requestStarted := make(chan struct{})
	releaseResponse := make(chan struct{})
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(releaseResponse) }) }
	certServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		firstRequest.Do(func() { close(requestStarted) })
		<-releaseResponse
		w.Header().Set("Cache-Control", "max-age=300")
		_ = json.NewEncoder(w).Encode(map[string]string{"known": certificate})
	}))
	t.Cleanup(certServer.Close)
	t.Cleanup(release)
	useFirebaseVerifierForTest(t, certServer.URL, time.Now)

	const callers = 32
	start := make(chan struct{})
	results := make(chan error, callers)
	for range callers {
		go func() {
			<-start
			_, err := fetchFirebaseRSAKey(context.Background(), "known")
			results <- err
		}()
	}
	close(start)
	select {
	case <-requestStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for Firebase certificate request")
	}
	release()
	for range callers {
		if err := <-results; err != nil {
			t.Fatal(err)
		}
	}
	if got := requests.Load(); got != 1 {
		t.Fatalf("concurrent verification caused %d certificate requests, want 1", got)
	}
}

func TestJWKCacheCoalescesConcurrentRefresh(t *testing.T) {
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	var requests atomic.Int32
	requestStarted := make(chan struct{})
	releaseResponse := make(chan struct{})
	var startedOnce, releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(releaseResponse) }) }
	jwks := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		startedOnce.Do(func() { close(requestStarted) })
		<-releaseResponse
		w.Header().Set("Cache-Control", "max-age=300")
		_ = json.NewEncoder(w).Encode(jwkSet{Keys: []jwkRSA{rsaJWK("known", &privateKey.PublicKey)}})
	}))
	t.Cleanup(jwks.Close)
	t.Cleanup(release)
	cache := newJWKSetCache(time.Now)

	const callers = 32
	start := make(chan struct{})
	results := make(chan error, callers)
	for range callers {
		go func() {
			<-start
			_, err := cache.key(context.Background(), jwks.URL, "known")
			results <- err
		}()
	}
	close(start)
	select {
	case <-requestStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for JWK request")
	}
	release()
	for range callers {
		if err := <-results; err != nil {
			t.Fatal(err)
		}
	}
	if got := requests.Load(); got != 1 {
		t.Fatalf("concurrent verification caused %d JWK requests, want 1", got)
	}
}

func TestFirebaseCertificateCacheTTLIsBounded(t *testing.T) {
	tests := []struct {
		name  string
		value string
		want  time.Duration
	}{
		{name: "default", want: firebaseCertCacheDefaultTTL},
		{name: "minimum", value: "public, max-age=0", want: firebaseCertCacheMinTTL},
		{name: "provider value", value: `public, max-age="90"`, want: 90 * time.Second},
		{name: "maximum", value: "max-age=999999999", want: firebaseCertCacheMaxTTL},
		{name: "malformed", value: "max-age=invalid", want: firebaseCertCacheDefaultTTL},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			header := make(http.Header)
			if tt.value != "" {
				header.Set("Cache-Control", tt.value)
			}
			if got := firebaseCertCacheTTL(header); got != tt.want {
				t.Fatalf("TTL = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestAuthSessionMapsFirebaseKeyServiceOutagesToServiceUnavailable(t *testing.T) {
	projectID := "firebase-test-project"
	t.Setenv("FIREBASE_PROJECT_ID", projectID)
	privateKey, _ := newFirebaseTestCertificate(t)
	token := signFirebaseTestToken(t, privateKey, "known", projectID)
	srv, _ := newControlPlaneTestServer(t)

	tests := []struct {
		name     string
		handler  http.Handler
		shutdown bool
	}{
		{
			name: "HTTP status",
			handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				http.Error(w, "upstream unavailable", http.StatusBadGateway)
			}),
		},
		{
			name: "JSON decode",
			handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte(`{"known":`))
			}),
		},
		{
			name: "certificate decode",
			handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_ = json.NewEncoder(w).Encode(map[string]string{"known": "not a certificate"})
			}),
		},
		{
			name:     "transport",
			handler:  http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}),
			shutdown: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			certServer := httptest.NewServer(tt.handler)
			certsURL := certServer.URL
			if tt.shutdown {
				certServer.Close()
			} else {
				t.Cleanup(certServer.Close)
			}
			useFirebaseVerifierForTest(t, certsURL, time.Now)

			req := httptest.NewRequest(http.MethodGet, "/api/auth/session", nil)
			req.Header.Set("Authorization", "Bearer "+token)
			res := httptest.NewRecorder()
			srv.http.Handler.ServeHTTP(res, req)
			if res.Code != http.StatusServiceUnavailable {
				t.Fatalf("status = %d, want %d body=%s", res.Code, http.StatusServiceUnavailable, res.Body.String())
			}
			if got := res.Header().Get("Cache-Control"); got != "no-store" {
				t.Fatalf("Cache-Control = %q, want no-store", got)
			}
		})
	}
}

func TestAuthSessionKeepsInvalidFirebaseTokensUnauthorized(t *testing.T) {
	projectID := "firebase-test-project"
	t.Setenv("FIREBASE_PROJECT_ID", projectID)
	trustedKey, certificate := newFirebaseTestCertificate(t)
	untrustedKey, _ := newFirebaseTestCertificate(t)
	var requests atomic.Int32
	certServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		w.Header().Set("Cache-Control", "max-age=300")
		_ = json.NewEncoder(w).Encode(map[string]string{"known": certificate})
	}))
	t.Cleanup(certServer.Close)
	useFirebaseVerifierForTest(t, certServer.URL, time.Now)
	srv, _ := newControlPlaneTestServer(t)

	tokens := []string{
		signFirebaseTestToken(t, trustedKey, "unknown-1", projectID),
		signFirebaseTestToken(t, trustedKey, "unknown-2", projectID),
		signFirebaseTestToken(t, untrustedKey, "known", projectID),
	}
	for _, token := range tokens {
		req := httptest.NewRequest(http.MethodGet, "/api/auth/session", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		res := httptest.NewRecorder()
		srv.http.Handler.ServeHTTP(res, req)
		if res.Code != http.StatusUnauthorized {
			t.Fatalf("status = %d, want %d body=%s", res.Code, http.StatusUnauthorized, res.Body.String())
		}
		if res.Header().Get("WWW-Authenticate") == "" {
			t.Fatal("invalid token response is missing WWW-Authenticate")
		}
	}
	if got := requests.Load(); got != 1 {
		t.Fatalf("invalid tokens caused %d certificate requests, want 1", got)
	}
}
