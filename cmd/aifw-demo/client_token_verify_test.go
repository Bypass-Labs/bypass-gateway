package main

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	jwtv5 "github.com/golang-jwt/jwt/v5"
)

func TestClientTokenRejectsUnsignedGatewayJWT(t *testing.T) {
	s, rec := newClientUsageAuthTestServer(t)
	unsigned := makeUnsignedJWT(map[string]any{
		"iss": "wcf-gateway",
		"aud": "aifw://" + rec.TenantID,
		"sub": "user@example.com",
		"exp": time.Now().Add(time.Hour).Unix(),
	})

	req := httptest.NewRequest(http.MethodPost, "/api/client/token", strings.NewReader(`{"app_id":"app-a","device_id":"device-123","firebase_token":"`+unsigned+`"}`))
	res := httptest.NewRecorder()
	s.handleClientToken(res, req)

	if res.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want %d", res.Code, http.StatusUnauthorized)
	}
}

func TestClientTokenRejectsOrdinaryGatewayAccessToken(t *testing.T) {
	s, rec := newClientUsageAuthTestServer(t)
	token, err := s.rt.orgSigner.Sign("user@example.com", rec.TenantID, []string{"analyst"})
	if err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodPost, "/api/client/token", strings.NewReader(`{"app_id":"app-a","device_id":"device-123","firebase_token":"`+token+`"}`))
	res := httptest.NewRecorder()
	s.handleClientToken(res, req)

	if res.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want %d body=%s", res.Code, http.StatusUnauthorized, res.Body.String())
	}
}

func TestClientTokenAcceptsScopedGatewayExchangeToken(t *testing.T) {
	s, rec := newClientUsageAuthTestServer(t)
	registerTokenTestDevice(t, s, rec, "device-123")
	token, err := s.rt.orgSigner.SignClientExchange("user@example.com", rec.TenantID, []string{"analyst"})
	if err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodPost, "/api/client/token", strings.NewReader(`{"app_id":"app-a","device_id":"device-123","firebase_token":"`+token+`"}`))
	res := httptest.NewRecorder()
	s.handleClientToken(res, req)

	if res.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d body=%s", res.Code, http.StatusOK, res.Body.String())
	}
	var response struct {
		AuthToken    string `json:"auth_token"`
		RefreshToken string `json:"refresh_token"`
	}
	if err := json.NewDecoder(res.Body).Decode(&response); err != nil {
		t.Fatal(err)
	}
	claims, err := s.rt.orgSigner.VerifyJWT(response.AuthToken)
	if err != nil {
		t.Fatal(err)
	}
	if claims["token_use"] != tokenUseAccess || claims["device_id"] != "device-123" {
		t.Fatalf("access token scope = token_use:%v device_id:%v", claims["token_use"], claims["device_id"])
	}
}

func TestClientTokenRejectsWrongTenantGatewayJWT(t *testing.T) {
	s, _ := newClientUsageAuthTestServer(t)
	token, err := s.rt.orgSigner.SignClientExchange("user@example.com", "tenant-b", []string{"analyst"})
	if err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodPost, "/api/client/token", strings.NewReader(`{"app_id":"app-a","device_id":"device-123","firebase_token":"`+token+`"}`))
	res := httptest.NewRecorder()
	s.handleClientToken(res, req)

	if res.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want %d", res.Code, http.StatusUnauthorized)
	}
}

func TestClientExchangeTokenCannotAuthorizeClientAccess(t *testing.T) {
	s, rec := newClientUsageAuthTestServer(t)
	token, err := s.rt.orgSigner.SignClientExchange("user@example.com", rec.TenantID, []string{"analyst"})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/client/usage", strings.NewReader(
		`{"app_id":"app-a","device_id":"device-123","provider":"OpenAI","host":"api.openai.com","path":"/v1/chat/completions","status_code":200}`,
	))
	req.Header.Set("Authorization", "Bearer "+token)
	res := httptest.NewRecorder()
	s.handleClientUsage(res, req)
	if res.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want %d body=%s", res.Code, http.StatusUnauthorized, res.Body.String())
	}
}

func registerTokenTestDevice(t *testing.T, s *demoServer, rec *OrgRecord, deviceID string) {
	t.Helper()
	if err := s.rt.fleetStore.RegisterDevice(&FleetDevice{
		TenantID: rec.TenantID, AppID: rec.AppID, DeviceID: deviceID,
		Hostname: "test-device", EnrolledAt: time.Now(), LastSeenAt: time.Now(),
	}); err != nil {
		t.Fatal(err)
	}
}

func TestVerifyEntraTokenUsesJWKSIssuerAudienceAndSignature(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	const kid = "test-kid"
	var requests int
	jwks := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests++
		w.Header().Set("Cache-Control", "max-age=300")
		_ = json.NewEncoder(w).Encode(jwkSet{Keys: []jwkRSA{rsaJWK(kid, &key.PublicKey)}})
	}))
	defer jwks.Close()

	oldURL := entraJWKSURLForTenant
	oldCache := entraSigningKeyCache
	entraJWKSURLForTenant = func(string) string { return jwks.URL }
	entraSigningKeyCache = newJWKSetCache(time.Now)
	t.Cleanup(func() {
		entraJWKSURLForTenant = oldURL
		entraSigningKeyCache = oldCache
	})

	rec := &OrgRecord{TenantID: "tenant-a", AppID: "app-a", SSOProvider: "entra", EntraTenant: "00000000-0000-0000-0000-000000000000"}
	token := jwtv5.NewWithClaims(jwtv5.SigningMethodRS256, jwtv5.MapClaims{
		"iss":   "https://login.microsoftonline.com/" + rec.EntraTenant + "/v2.0",
		"aud":   entraClientID,
		"sub":   "user-1",
		"email": "user@example.com",
		"iat":   time.Now().Unix(),
		"exp":   time.Now().Add(time.Hour).Unix(),
	})
	token.Header["kid"] = kid
	raw, err := token.SignedString(key)
	if err != nil {
		t.Fatal(err)
	}

	claims, err := verifyEntraToken(context.Background(), rec, raw)
	if err != nil {
		t.Fatalf("verifyEntraToken: %v", err)
	}
	if got := extractEmail(claims); got != "user@example.com" {
		t.Fatalf("email = %q, want user@example.com", got)
	}
	if _, err := verifyEntraToken(context.Background(), rec, raw); err != nil {
		t.Fatalf("cached verifyEntraToken: %v", err)
	}
	if requests != 1 {
		t.Fatalf("Entra JWK requests = %d, want 1", requests)
	}

	unknownKey := jwtv5.NewWithClaims(jwtv5.SigningMethodRS256, jwtv5.MapClaims{
		"iss": "https://login.microsoftonline.com/" + rec.EntraTenant + "/v2.0",
		"aud": entraClientID, "sub": "user-1",
		"iat": time.Now().Unix(), "exp": time.Now().Add(time.Hour).Unix(),
	})
	unknownKey.Header["kid"] = "attacker-controlled-kid"
	unknownRaw, err := unknownKey.SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := verifyEntraToken(context.Background(), rec, unknownRaw); !errors.Is(err, errJWKSigningKeyNotFound) {
		t.Fatalf("unknown Entra kid error = %v, want signing-key-not-found", err)
	}
	if requests != 1 {
		t.Fatalf("unknown Entra kid caused %d JWK requests, want 1", requests)
	}

	badAudience := jwtv5.NewWithClaims(jwtv5.SigningMethodRS256, jwtv5.MapClaims{
		"iss": "https://login.microsoftonline.com/" + rec.EntraTenant + "/v2.0",
		"aud": "wrong-client",
		"sub": "user-1",
		"iat": time.Now().Unix(),
		"exp": time.Now().Add(time.Hour).Unix(),
	})
	badAudience.Header["kid"] = kid
	badRaw, err := badAudience.SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := verifyEntraToken(context.Background(), rec, badRaw); err == nil {
		t.Fatal("verifyEntraToken accepted a token with the wrong audience")
	}
}

func TestClientTokenMapsEntraKeyServiceFailuresToUnavailable(t *testing.T) {
	s, rec := newClientUsageAuthTestServer(t)
	s.rt.orgRegistry.mu.Lock()
	stored := s.rt.orgRegistry.byAppID[rec.AppID]
	stored.SSOProvider = "entra"
	stored.EntraTenant = "00000000-0000-0000-0000-000000000000"
	rec = cloneOrgRecord(stored)
	s.rt.orgRegistry.mu.Unlock()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	token := jwtv5.NewWithClaims(jwtv5.SigningMethodRS256, jwtv5.MapClaims{
		"iss": "https://login.microsoftonline.com/" + rec.EntraTenant + "/v2.0",
		"aud": entraClientID, "sub": "user-1", "email": "user@example.com",
		"iat": time.Now().Unix(), "exp": time.Now().Add(time.Hour).Unix(),
	})
	token.Header["kid"] = "provider-key"
	raw, err := token.SignedString(key)
	if err != nil {
		t.Fatal(err)
	}

	for _, tt := range []struct {
		name    string
		handler http.Handler
	}{
		{name: "HTTP failure", handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "provider unavailable", http.StatusBadGateway)
		})},
		{name: "oversized set", handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write(make([]byte, maxJWKSetBytes+1))
		})},
	} {
		t.Run(tt.name, func(t *testing.T) {
			jwks := httptest.NewServer(tt.handler)
			t.Cleanup(jwks.Close)
			oldURL := entraJWKSURLForTenant
			oldCache := entraSigningKeyCache
			entraJWKSURLForTenant = func(string) string { return jwks.URL }
			entraSigningKeyCache = newJWKSetCache(time.Now)
			t.Cleanup(func() {
				entraJWKSURLForTenant = oldURL
				entraSigningKeyCache = oldCache
			})

			req := httptest.NewRequest(http.MethodPost, "/api/client/token", strings.NewReader(
				`{"app_id":"app-a","device_id":"device-123","firebase_token":"`+raw+`"}`,
			))
			res := httptest.NewRecorder()
			s.handleClientToken(res, req)
			if res.Code != http.StatusServiceUnavailable {
				t.Fatalf("status = %d, want %d body=%s", res.Code, http.StatusServiceUnavailable, res.Body.String())
			}
		})
	}
}

func makeUnsignedJWT(claims map[string]any) string {
	headerJSON, _ := json.Marshal(map[string]any{"alg": "none", "typ": "JWT"})
	claimsJSON, _ := json.Marshal(claims)
	return base64.RawURLEncoding.EncodeToString(headerJSON) + "." +
		base64.RawURLEncoding.EncodeToString(claimsJSON) + "."
}

func rsaJWK(kid string, pub *rsa.PublicKey) jwkRSA {
	return jwkRSA{
		KID: kid,
		KTY: "RSA",
		Alg: jwtv5.SigningMethodRS256.Alg(),
		N:   base64.RawURLEncoding.EncodeToString(pub.N.Bytes()),
		E:   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(pub.E)).Bytes()),
	}
}
