package main

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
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

	req := httptest.NewRequest(http.MethodPost, "/api/client/token", strings.NewReader(`{"app_id":"app-a","firebase_token":"`+unsigned+`"}`))
	res := httptest.NewRecorder()
	s.handleClientToken(res, req)

	if res.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want %d", res.Code, http.StatusUnauthorized)
	}
}

func TestClientTokenAcceptsGatewaySignedJWT(t *testing.T) {
	s, rec := newClientUsageAuthTestServer(t)
	token, err := s.rt.orgSigner.Sign("user@example.com", rec.TenantID, []string{"analyst"})
	if err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodPost, "/api/client/token", strings.NewReader(`{"app_id":"app-a","firebase_token":"`+token+`"}`))
	res := httptest.NewRecorder()
	s.handleClientToken(res, req)

	if res.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d body=%s", res.Code, http.StatusOK, res.Body.String())
	}
}

func TestClientTokenRejectsWrongTenantGatewayJWT(t *testing.T) {
	s, _ := newClientUsageAuthTestServer(t)
	token, err := s.rt.orgSigner.Sign("user@example.com", "tenant-b", []string{"analyst"})
	if err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodPost, "/api/client/token", strings.NewReader(`{"app_id":"app-a","firebase_token":"`+token+`"}`))
	res := httptest.NewRecorder()
	s.handleClientToken(res, req)

	if res.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want %d", res.Code, http.StatusUnauthorized)
	}
}

func TestVerifyEntraTokenUsesJWKSIssuerAudienceAndSignature(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	const kid = "test-kid"
	jwks := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(jwkSet{Keys: []jwkRSA{rsaJWK(kid, &key.PublicKey)}})
	}))
	defer jwks.Close()

	oldURL := entraJWKSURLForTenant
	entraJWKSURLForTenant = func(string) string { return jwks.URL }
	t.Cleanup(func() { entraJWKSURLForTenant = oldURL })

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
