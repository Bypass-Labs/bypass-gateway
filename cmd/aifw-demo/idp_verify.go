package main

import (
	"context"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"os"
	"time"

	jwtv5 "github.com/golang-jwt/jwt/v5"
)

const entraClientID = "2dbcdb48-a326-44d1-a996-33111422e737"

var (
	idpHTTPClient = &http.Client{Timeout: 5 * time.Second}

	firebaseCertsURL      = "https://www.googleapis.com/robot/v1/metadata/x509/securetoken@system.gserviceaccount.com"
	entraJWKSURLForTenant = func(tenantID string) string {
		return "https://login.microsoftonline.com/" + tenantID + "/discovery/v2.0/keys"
	}
)

func (s *demoServer) verifyClientIdentityToken(ctx context.Context, rec *OrgRecord, raw string) (jwtv5.MapClaims, error) {
	unverified, err := decodeJWTClaims(raw)
	if err != nil {
		return nil, err
	}
	if iss, _ := unverified["iss"].(string); iss == "wcf-gateway" {
		claims, err := s.rt.orgSigner.VerifyJWT(raw)
		if err != nil {
			return nil, err
		}
		if !claimAudienceContains(claims["aud"], "aifw://"+rec.TenantID) {
			return nil, errors.New("gateway token audience mismatch")
		}
		if use, _ := claims["token_use"].(string); use != "" && use != tokenUseAccess {
			return nil, errors.New("gateway token scope mismatch")
		}
		return claims, nil
	}

	if rec.SSOProvider == "entra" {
		return verifyEntraToken(ctx, rec, raw)
	}
	return verifyFirebaseToken(ctx, raw)
}

// verifyClientExchangeToken accepts external IdP credentials or a gateway token
// explicitly minted for the short-lived client-exchange flow. Ordinary WCF
// access tokens must never be promotable into new refresh credentials.
func (s *demoServer) verifyClientExchangeToken(ctx context.Context, rec *OrgRecord, raw string) (jwtv5.MapClaims, error) {
	unverified, err := decodeJWTClaims(raw)
	if err != nil {
		return nil, err
	}
	if iss, _ := unverified["iss"].(string); iss == "wcf-gateway" {
		claims, err := s.rt.orgSigner.VerifyJWT(raw)
		if err != nil {
			return nil, err
		}
		if !claimAudienceContains(claims["aud"], "aifw://"+rec.TenantID) {
			return nil, errors.New("gateway token audience mismatch")
		}
		if use, _ := claims["token_use"].(string); use != tokenUseClientExchange {
			return nil, errors.New("gateway token is not scoped for client exchange")
		}
		return claims, nil
	}

	if rec.SSOProvider == "entra" {
		return verifyEntraToken(ctx, rec, raw)
	}
	return verifyFirebaseToken(ctx, raw)
}

func verifyEntraToken(ctx context.Context, rec *OrgRecord, raw string) (jwtv5.MapClaims, error) {
	if rec.EntraTenant == "" {
		return nil, errors.New("entra tenant is not configured")
	}
	issuer := fmt.Sprintf("https://login.microsoftonline.com/%s/v2.0", rec.EntraTenant)
	return verifyRS256JWT(ctx, raw, issuer, entraClientID, func(ctx context.Context, kid string) (*rsa.PublicKey, error) {
		return fetchJWKRSAKey(ctx, entraJWKSURLForTenant(rec.EntraTenant), kid)
	})
}

func verifyFirebaseToken(ctx context.Context, raw string) (jwtv5.MapClaims, error) {
	projectID := os.Getenv("FIREBASE_PROJECT_ID")
	if projectID == "" {
		return nil, errors.New("FIREBASE_PROJECT_ID is not configured")
	}
	issuer := "https://securetoken.google.com/" + projectID
	return verifyRS256JWT(ctx, raw, issuer, projectID, func(ctx context.Context, kid string) (*rsa.PublicKey, error) {
		return fetchFirebaseRSAKey(ctx, kid)
	})
}

func verifyRS256JWT(ctx context.Context, raw, issuer, audience string, keyFunc func(context.Context, string) (*rsa.PublicKey, error)) (jwtv5.MapClaims, error) {
	claims := jwtv5.MapClaims{}
	parser := jwtv5.NewParser(
		jwtv5.WithValidMethods([]string{jwtv5.SigningMethodRS256.Alg()}),
		jwtv5.WithIssuer(issuer),
		jwtv5.WithAudience(audience),
		jwtv5.WithExpirationRequired(),
		jwtv5.WithIssuedAt(),
		jwtv5.WithLeeway(1*time.Minute),
	)
	tok, err := parser.ParseWithClaims(raw, claims, func(t *jwtv5.Token) (any, error) {
		kid, _ := t.Header["kid"].(string)
		if kid == "" {
			return nil, errors.New("missing kid")
		}
		return keyFunc(ctx, kid)
	})
	if err != nil {
		return nil, err
	}
	if !tok.Valid {
		return nil, errors.New("invalid token")
	}
	return claims, nil
}

func fetchFirebaseRSAKey(ctx context.Context, kid string) (*rsa.PublicKey, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, firebaseCertsURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := idpHTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("firebase certs status %d", resp.StatusCode)
	}
	var certs map[string]string
	if err := json.NewDecoder(resp.Body).Decode(&certs); err != nil {
		return nil, err
	}
	pemText := certs[kid]
	if pemText == "" {
		return nil, errors.New("firebase kid not found")
	}
	block, _ := pem.Decode([]byte(pemText))
	if block == nil {
		return nil, errors.New("firebase cert PEM decode failed")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, err
	}
	pub, ok := cert.PublicKey.(*rsa.PublicKey)
	if !ok {
		return nil, errors.New("firebase cert is not RSA")
	}
	return pub, nil
}

type jwkSet struct {
	Keys []jwkRSA `json:"keys"`
}

type jwkRSA struct {
	KID string `json:"kid"`
	KTY string `json:"kty"`
	Alg string `json:"alg"`
	N   string `json:"n"`
	E   string `json:"e"`
}

func fetchJWKRSAKey(ctx context.Context, jwksURL, kid string) (*rsa.PublicKey, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, jwksURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := idpHTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("jwks status %d", resp.StatusCode)
	}
	var set jwkSet
	if err := json.NewDecoder(resp.Body).Decode(&set); err != nil {
		return nil, err
	}
	for _, k := range set.Keys {
		if k.KID == kid {
			return rsaPublicKeyFromJWK(k)
		}
	}
	return nil, errors.New("kid not found")
}

func rsaPublicKeyFromJWK(k jwkRSA) (*rsa.PublicKey, error) {
	if k.KTY != "" && k.KTY != "RSA" {
		return nil, fmt.Errorf("unexpected jwk kty %q", k.KTY)
	}
	nBytes, err := base64.RawURLEncoding.DecodeString(k.N)
	if err != nil {
		return nil, fmt.Errorf("decode n: %w", err)
	}
	eBytes, err := base64.RawURLEncoding.DecodeString(k.E)
	if err != nil {
		return nil, fmt.Errorf("decode e: %w", err)
	}
	e := new(big.Int).SetBytes(eBytes).Int64()
	if e <= 0 || e > 1<<31-1 {
		return nil, errors.New("invalid exponent")
	}
	return &rsa.PublicKey{N: new(big.Int).SetBytes(nBytes), E: int(e)}, nil
}
