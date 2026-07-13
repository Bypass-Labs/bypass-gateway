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
	"io"
	"math/big"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	jwtv5 "github.com/golang-jwt/jwt/v5"
)

const entraClientID = "2dbcdb48-a326-44d1-a996-33111422e737"

const (
	firebaseCertCacheDefaultTTL = 5 * time.Minute
	firebaseCertCacheMinTTL     = 30 * time.Second
	firebaseCertCacheMaxTTL     = 24 * time.Hour
	maxFirebaseCertSetBytes     = 1 << 20
	maxJWKSetBytes              = 1 << 20
)

var (
	idpHTTPClient                   = &http.Client{Timeout: 5 * time.Second}
	errIDPKeyServiceUnavailable     = errors.New("identity provider key service unavailable")
	errFirebaseSigningKeyNotFound   = errors.New("firebase signing key not found")
	errJWKSigningKeyNotFound        = errors.New("JWK signing key not found")
	firebaseSigningCertificateCache = newFirebaseCertCache(time.Now)
	entraSigningKeyCache            = newJWKSetCache(time.Now)

	firebaseCertsURL      = "https://www.googleapis.com/robot/v1/metadata/x509/securetoken@system.gserviceaccount.com"
	entraJWKSURLForTenant = func(tenantID string) string {
		return "https://login.microsoftonline.com/" + tenantID + "/discovery/v2.0/keys"
	}
)

type firebaseCertRefresh struct {
	done      chan struct{}
	keys      map[string]*rsa.PublicKey
	expiresAt time.Time
	err       error
}

// firebaseCertCache stores the complete Firebase signing-certificate set. A
// complete-set cache is important here: an attacker-controlled, unknown kid
// must not force a new outbound request while the current set is still fresh.
type firebaseCertCache struct {
	mu        sync.Mutex
	now       func() time.Time
	keys      map[string]*rsa.PublicKey
	expiresAt time.Time
	refresh   *firebaseCertRefresh
}

func newFirebaseCertCache(now func() time.Time) *firebaseCertCache {
	if now == nil {
		now = time.Now
	}
	return &firebaseCertCache{now: now}
}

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
		if deviceID, _ := claims["device_id"].(string); deviceID == "" {
			authSource, err := webAuthSourceClaim(claims["auth_source"])
			if err != nil {
				return nil, err
			}
			if !adminAuthSourceMatches(rec, authSource) {
				return nil, errors.New("gateway token authentication source is not linked to this organization")
			}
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
		authSource, err := webAuthSourceClaim(claims["auth_source"])
		if err != nil {
			return nil, err
		}
		if !adminAuthSourceMatches(rec, authSource) {
			return nil, errors.New("gateway token authentication source is not linked to this organization")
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
	return firebaseSigningCertificateCache.key(ctx, kid)
}

func (c *firebaseCertCache) key(ctx context.Context, kid string) (*rsa.PublicKey, error) {
	now := c.now()
	c.mu.Lock()
	if c.keys != nil && now.Before(c.expiresAt) {
		key := c.keys[kid]
		c.mu.Unlock()
		if key == nil {
			return nil, errFirebaseSigningKeyNotFound
		}
		return key, nil
	}

	if refresh := c.refresh; refresh != nil {
		c.mu.Unlock()
		select {
		case <-refresh.done:
			if refresh.err != nil {
				return nil, refresh.err
			}
			key := refresh.keys[kid]
			if key == nil {
				return nil, errFirebaseSigningKeyNotFound
			}
			return key, nil
		case <-ctx.Done():
			return nil, idpKeyServiceError("wait for Firebase certificates", ctx.Err())
		}
	}

	refresh := &firebaseCertRefresh{done: make(chan struct{})}
	c.refresh = refresh
	c.mu.Unlock()

	keys, ttl, err := fetchFirebaseCertSet(ctx)
	refresh.keys = keys
	refresh.err = err
	if err == nil {
		refresh.expiresAt = c.now().Add(ttl)
	}

	c.mu.Lock()
	if err == nil {
		c.keys = refresh.keys
		c.expiresAt = refresh.expiresAt
	}
	c.refresh = nil
	close(refresh.done)
	c.mu.Unlock()

	if err != nil {
		return nil, err
	}
	key := keys[kid]
	if key == nil {
		return nil, errFirebaseSigningKeyNotFound
	}
	return key, nil
}

func fetchFirebaseCertSet(ctx context.Context) (map[string]*rsa.PublicKey, time.Duration, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, firebaseCertsURL, nil)
	if err != nil {
		return nil, 0, idpKeyServiceError("create Firebase certificate request", err)
	}
	resp, err := idpHTTPClient.Do(req)
	if err != nil {
		return nil, 0, idpKeyServiceError("retrieve Firebase certificates", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
		return nil, 0, idpKeyServiceError(
			"retrieve Firebase certificates",
			fmt.Errorf("unexpected HTTP status %d", resp.StatusCode),
		)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxFirebaseCertSetBytes+1))
	if err != nil {
		return nil, 0, idpKeyServiceError("read Firebase certificates", err)
	}
	if len(body) > maxFirebaseCertSetBytes {
		return nil, 0, idpKeyServiceError("decode Firebase certificates", errors.New("response is too large"))
	}

	var certs map[string]string
	if err := json.Unmarshal(body, &certs); err != nil {
		return nil, 0, idpKeyServiceError("decode Firebase certificates", err)
	}
	if len(certs) == 0 {
		return nil, 0, idpKeyServiceError("decode Firebase certificates", errors.New("certificate set is empty"))
	}

	keys := make(map[string]*rsa.PublicKey, len(certs))
	for kid, pemText := range certs {
		if strings.TrimSpace(kid) == "" {
			return nil, 0, idpKeyServiceError("decode Firebase certificates", errors.New("certificate has an empty key id"))
		}
		key, err := rsaPublicKeyFromCertificatePEM(pemText)
		if err != nil {
			return nil, 0, idpKeyServiceError("decode Firebase certificate "+kid, err)
		}
		keys[kid] = key
	}
	return keys, firebaseCertCacheTTL(resp.Header), nil
}

func rsaPublicKeyFromCertificatePEM(pemText string) (*rsa.PublicKey, error) {
	block, _ := pem.Decode([]byte(pemText))
	if block == nil {
		return nil, errors.New("PEM decode failed")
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

func firebaseCertCacheTTL(header http.Header) time.Duration {
	ttl := firebaseCertCacheDefaultTTL
	for _, directive := range strings.Split(strings.Join(header.Values("Cache-Control"), ","), ",") {
		name, value, ok := strings.Cut(directive, "=")
		if !ok || !strings.EqualFold(strings.TrimSpace(name), "max-age") {
			continue
		}
		seconds, err := strconv.ParseInt(strings.Trim(strings.TrimSpace(value), `"`), 10, 64)
		if err != nil || seconds < 0 {
			continue
		}
		switch {
		case seconds < int64(firebaseCertCacheMinTTL/time.Second):
			ttl = firebaseCertCacheMinTTL
		case seconds > int64(firebaseCertCacheMaxTTL/time.Second):
			ttl = firebaseCertCacheMaxTTL
		default:
			ttl = time.Duration(seconds) * time.Second
		}
		break
	}
	return ttl
}

func idpKeyServiceError(operation string, err error) error {
	return fmt.Errorf("%w: %s: %w", errIDPKeyServiceUnavailable, operation, err)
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

type jwkSetCacheEntry struct {
	keys      map[string]*rsa.PublicKey
	expiresAt time.Time
}

type jwkSetRefresh struct {
	done      chan struct{}
	keys      map[string]*rsa.PublicKey
	expiresAt time.Time
	err       error
}

// jwkSetCache caches complete key sets by provider URL. Unknown key IDs use a
// fresh cached set instead of turning attacker-controlled token headers into
// outbound requests.
type jwkSetCache struct {
	mu        sync.Mutex
	now       func() time.Time
	sets      map[string]jwkSetCacheEntry
	refreshes map[string]*jwkSetRefresh
}

func newJWKSetCache(now func() time.Time) *jwkSetCache {
	if now == nil {
		now = time.Now
	}
	return &jwkSetCache{
		now:       now,
		sets:      make(map[string]jwkSetCacheEntry),
		refreshes: make(map[string]*jwkSetRefresh),
	}
}

func fetchJWKRSAKey(ctx context.Context, jwksURL, kid string) (*rsa.PublicKey, error) {
	return entraSigningKeyCache.key(ctx, jwksURL, kid)
}

func (c *jwkSetCache) key(ctx context.Context, jwksURL, kid string) (*rsa.PublicKey, error) {
	now := c.now()
	c.mu.Lock()
	if set, ok := c.sets[jwksURL]; ok && now.Before(set.expiresAt) {
		key := set.keys[kid]
		c.mu.Unlock()
		if key == nil {
			return nil, errJWKSigningKeyNotFound
		}
		return key, nil
	}
	if refresh := c.refreshes[jwksURL]; refresh != nil {
		c.mu.Unlock()
		select {
		case <-refresh.done:
			if refresh.err != nil {
				return nil, refresh.err
			}
			key := refresh.keys[kid]
			if key == nil {
				return nil, errJWKSigningKeyNotFound
			}
			return key, nil
		case <-ctx.Done():
			return nil, idpKeyServiceError("wait for JWK set", ctx.Err())
		}
	}
	refresh := &jwkSetRefresh{done: make(chan struct{})}
	c.refreshes[jwksURL] = refresh
	c.mu.Unlock()

	keys, ttl, err := fetchJWKRSAKeySet(ctx, jwksURL)
	refresh.keys = keys
	refresh.err = err
	if err == nil {
		refresh.expiresAt = c.now().Add(ttl)
	}

	c.mu.Lock()
	if err == nil {
		c.sets[jwksURL] = jwkSetCacheEntry{keys: refresh.keys, expiresAt: refresh.expiresAt}
	}
	delete(c.refreshes, jwksURL)
	close(refresh.done)
	c.mu.Unlock()

	if err != nil {
		return nil, err
	}
	key := keys[kid]
	if key == nil {
		return nil, errJWKSigningKeyNotFound
	}
	return key, nil
}

func fetchJWKRSAKeySet(ctx context.Context, jwksURL string) (map[string]*rsa.PublicKey, time.Duration, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, jwksURL, nil)
	if err != nil {
		return nil, 0, idpKeyServiceError("create JWK request", err)
	}
	resp, err := idpHTTPClient.Do(req)
	if err != nil {
		return nil, 0, idpKeyServiceError("retrieve JWK set", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
		return nil, 0, idpKeyServiceError("retrieve JWK set", fmt.Errorf("unexpected HTTP status %d", resp.StatusCode))
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxJWKSetBytes+1))
	if err != nil {
		return nil, 0, idpKeyServiceError("read JWK set", err)
	}
	if len(body) > maxJWKSetBytes {
		return nil, 0, idpKeyServiceError("decode JWK set", errors.New("response is too large"))
	}
	var set jwkSet
	if err := json.Unmarshal(body, &set); err != nil {
		return nil, 0, idpKeyServiceError("decode JWK set", err)
	}
	keys := make(map[string]*rsa.PublicKey, len(set.Keys))
	for _, k := range set.Keys {
		if strings.TrimSpace(k.KID) == "" {
			return nil, 0, idpKeyServiceError("decode JWK set", errors.New("key has an empty id"))
		}
		if k.KTY != "RSA" || (k.Alg != "" && k.Alg != jwtv5.SigningMethodRS256.Alg()) {
			continue
		}
		if _, exists := keys[k.KID]; exists {
			return nil, 0, idpKeyServiceError("decode JWK set", errors.New("duplicate key id"))
		}
		key, err := rsaPublicKeyFromJWK(k)
		if err != nil {
			return nil, 0, idpKeyServiceError("decode JWK "+k.KID, err)
		}
		keys[k.KID] = key
	}
	if len(keys) == 0 {
		return nil, 0, idpKeyServiceError("decode JWK set", errors.New("set has no usable RSA signing keys"))
	}
	return keys, firebaseCertCacheTTL(resp.Header), nil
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
	n := new(big.Int).SetBytes(nBytes)
	if n.Sign() <= 0 || n.BitLen() < 2048 || n.BitLen() > 8192 {
		return nil, errors.New("invalid RSA modulus")
	}
	return &rsa.PublicKey{N: n, E: int(e)}, nil
}
