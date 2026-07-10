package identity

import (
	"context"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/aifw/aifw/internal/tenant"
)

// verifier is the minimal per-kid signature-verification surface.
type verifier interface {
	// Verify checks sig against the canonical JWS signing input
	// (base64url(header) + "." + base64url(payload)).
	Verify(signingInput, sig []byte) error
	// JWKAlg reports the JOSE algorithm this verifier was constructed for.
	// Used to cross-check the token header alg.
	JWKAlg() string
}

// JWKSCacheOptions configures a JWKSCache. All fields are optional.
type JWKSCacheOptions struct {
	HTTPClient *http.Client
	Now        func() time.Time
	Logger     *slog.Logger
	Events     EventSink
}

// JWKSCache fetches and caches JWKS documents per (tenantID, issuer).
// Refresh is on-demand only: there are no background refreshers.
type JWKSCache struct {
	httpClient *http.Client
	now        func() time.Time
	logger     *slog.Logger
	events     EventSink

	mu      sync.Mutex
	entries map[string]*jwksEntry // key = tenantID + "\x00" + iss
}

type jwksEntry struct {
	mu         sync.Mutex
	fetchInFly *sync.Cond // singleflight
	fetching   bool
	keys       map[string]verifier // kid -> verifier
	etag       string
	expireAt   time.Time
	lastRefr   time.Time // last forced refresh attempt
	err        error     // last refresh error (nil on success)
}

// NewJWKSCache constructs a JWKSCache.
func NewJWKSCache(opts JWKSCacheOptions) *JWKSCache {
	c := &JWKSCache{
		httpClient: opts.HTTPClient,
		now:        opts.Now,
		logger:     opts.Logger,
		events:     opts.Events,
		entries:    make(map[string]*jwksEntry),
	}
	if c.now == nil {
		c.now = time.Now
	}
	if c.logger == nil {
		c.logger = slog.Default()
	}
	if c.events == nil {
		c.events = NopEventSink{}
	}
	if c.httpClient == nil {
		c.httpClient = &http.Client{Timeout: 10 * time.Second}
	}
	return c
}

// Lookup returns the verifier bound to (tenantID, iss, kid). If the kid
// is unknown, Lookup performs at most one forced refresh per issuer per
// minute (rate-limited; singleflighted) before returning ErrKeyNotFound.
func (c *JWKSCache) Lookup(ctx context.Context, t *tenant.Tenant, iss, kid string) (verifier, error) {
	entry := c.getOrCreate(t.ID, iss)

	// Fast path: cached + unexpired + kid known.
	entry.mu.Lock()
	if c.now().Before(entry.expireAt) {
		if v, ok := entry.keys[kid]; ok {
			entry.mu.Unlock()
			return v, nil
		}
	}
	entry.mu.Unlock()

	// Need to refresh.
	entry.mu.Lock()

	// Singleflight FIRST: if another goroutine is already fetching, wait for it
	// and re-read the (possibly now-populated) keys. This MUST precede the
	// rate-limit gate below — the fetcher sets lastRefr at the same moment it
	// sets fetching, so on a cold/just-expired kid concurrent callers would
	// otherwise hit the rate-limit branch and bail with ErrKeyNotFound (401 on
	// valid tokens under load) instead of waiting for the in-flight fetch.
	if entry.fetching {
		for entry.fetching {
			entry.fetchInFly.Wait()
		}
		if v, ok := entry.keys[kid]; ok && c.now().Before(entry.expireAt) {
			entry.mu.Unlock()
			return v, nil
		}
		// Surface the fetch's real error (network / TLS pin / parse) rather than
		// a misleading ErrKeyNotFound.
		if entry.err != nil {
			err := entry.err
			entry.mu.Unlock()
			return nil, err
		}
		entry.mu.Unlock()
		return nil, ErrKeyNotFound
	}

	// Enforce the per-issuer rate limit (≤1/min) for callers that would start a
	// new fetch. Can still serve a stale-but-unexpired cached key.
	if !entry.lastRefr.IsZero() && c.now().Sub(entry.lastRefr) < time.Minute {
		if v, ok := entry.keys[kid]; ok && c.now().Before(entry.expireAt) {
			entry.mu.Unlock()
			return v, nil
		}
		entry.mu.Unlock()
		return nil, ErrKeyNotFound
	}

	// We are the fetcher.
	entry.fetching = true
	entry.lastRefr = c.now()
	entry.mu.Unlock()

	c.events.JWKSRefreshForced(t.ID, iss, kid)

	keys, etag, ttl, err := c.fetch(ctx, t, iss, entry.etag)
	entry.mu.Lock()
	entry.fetching = false
	entry.fetchInFly.Broadcast()
	if err != nil {
		entry.err = err
		entry.mu.Unlock()
		return nil, err
	}
	entry.err = nil
	if keys != nil { // nil means 304 Not Modified; keep existing map
		entry.keys = keys
	}
	if etag != "" {
		entry.etag = etag
	}
	entry.expireAt = c.now().Add(ttl)
	v, ok := entry.keys[kid]
	entry.mu.Unlock()
	if !ok {
		return nil, ErrKeyNotFound
	}
	return v, nil
}

func (c *JWKSCache) getOrCreate(tenantID, iss string) *jwksEntry {
	key := tenantID + "\x00" + iss
	c.mu.Lock()
	defer c.mu.Unlock()
	if e, ok := c.entries[key]; ok {
		return e
	}
	e := &jwksEntry{keys: make(map[string]verifier)}
	e.fetchInFly = sync.NewCond(&e.mu)
	c.entries[key] = e
	return e
}

// jwksURLForIssuer returns the index-aligned JWKS URL for iss. Returns "".
func jwksURLForIssuer(t *tenant.Tenant, iss string) string {
	for i, got := range t.Issuers {
		if got == iss && i < len(t.JWKSURLs) {
			return t.JWKSURLs[i]
		}
	}
	return ""
}

// spkiPinForIssuer returns the hex SPKI pin for iss, or "".
func spkiPinForIssuer(t *tenant.Tenant, iss string) string {
	for _, p := range t.JWKSPins {
		if p.Issuer == iss {
			return p.SPKISHA256Hex
		}
	}
	return ""
}

// fetch performs one HTTP request against the JWKS URL for iss. Supports
// conditional GET via If-None-Match and returns (nil, _, ttl, nil) on 304.
func (c *JWKSCache) fetch(ctx context.Context, t *tenant.Tenant, iss, etag string) (map[string]verifier, string, time.Duration, error) {
	u := jwksURLForIssuer(t, iss)
	if u == "" {
		return nil, "", 0, fmt.Errorf("%w: no JWKS url for issuer %q", ErrIssuerNotTrusted, iss)
	}
	pin := spkiPinForIssuer(t, iss)
	client := c.clientForPin(pin)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, "", 0, err
	}
	if etag != "" {
		req.Header.Set("If-None-Match", etag)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, "", 0, fmt.Errorf("jwks: fetch: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotModified {
		return nil, "", ttlFromResponse(resp), nil
	}
	if resp.StatusCode != http.StatusOK {
		return nil, "", 0, fmt.Errorf("jwks: status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, "", 0, err
	}
	keys, err := parseJWKS(body)
	if err != nil {
		return nil, "", 0, err
	}
	return keys, resp.Header.Get("ETag"), ttlFromResponse(resp), nil
}

// clientForPin returns an http.Client whose transport pins the peer's
// server-SPKI to the given hex SHA-256. When pin is "", the base client
// is reused.
func (c *JWKSCache) clientForPin(pin string) *http.Client {
	if pin == "" {
		return c.httpClient
	}
	base := c.httpClient.Transport
	if base == nil {
		base = http.DefaultTransport
	}
	// Clone the transport so we can install a VerifyConnection callback
	// without mutating the shared client.
	var tr *http.Transport
	if bt, ok := base.(*http.Transport); ok {
		tr = bt.Clone()
	} else {
		tr = &http.Transport{}
	}
	if tr.TLSClientConfig == nil {
		tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	} else {
		tr.TLSClientConfig = tr.TLSClientConfig.Clone()
		if tr.TLSClientConfig.MinVersion < tls.VersionTLS12 {
			tr.TLSClientConfig.MinVersion = tls.VersionTLS12
		}
	}
	wantBytes, decErr := hex.DecodeString(pin)
	tr.TLSClientConfig.VerifyConnection = func(cs tls.ConnectionState) error {
		if decErr != nil {
			return fmt.Errorf("%w: bad pin hex", ErrJWKSTLSPinMismatch)
		}
		if len(cs.PeerCertificates) == 0 {
			return fmt.Errorf("%w: no peer cert", ErrJWKSTLSPinMismatch)
		}
		leaf := cs.PeerCertificates[0]
		spkiDER, err := x509.MarshalPKIXPublicKey(leaf.PublicKey)
		if err != nil {
			return fmt.Errorf("%w: %v", ErrJWKSTLSPinMismatch, err)
		}
		got := sha256.Sum256(spkiDER)
		if len(wantBytes) != len(got) || subtleBytesEq(wantBytes, got[:]) != 1 {
			return ErrJWKSTLSPinMismatch
		}
		return nil
	}
	return &http.Client{Transport: tr, Timeout: c.httpClient.Timeout}
}

// subtleBytesEq returns 1 iff a==b, in constant time.
func subtleBytesEq(a, b []byte) int {
	if len(a) != len(b) {
		return 0
	}
	var x byte
	for i := range a {
		x |= a[i] ^ b[i]
	}
	if x == 0 {
		return 1
	}
	return 0
}

// ttlFromResponse computes a TTL from Cache-Control: max-age, clamped at 24h.
func ttlFromResponse(resp *http.Response) time.Duration {
	const hardCap = 24 * time.Hour
	const def = 15 * time.Minute
	cc := resp.Header.Get("Cache-Control")
	if cc == "" {
		return def
	}
	for _, part := range strings.Split(cc, ",") {
		p := strings.TrimSpace(part)
		if strings.HasPrefix(p, "max-age=") {
			if n, err := strconv.Atoi(strings.TrimPrefix(p, "max-age=")); err == nil {
				d := time.Duration(n) * time.Second
				if d > hardCap {
					return hardCap
				}
				if d <= 0 {
					return def
				}
				return d
			}
		}
	}
	return def
}

// --- JWKS parsing ---

type jwkDoc struct {
	Keys []jwk `json:"keys"`
}

type jwk struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Alg string `json:"alg"`
	Use string `json:"use"`
	// RSA
	N string `json:"n"`
	E string `json:"e"`
	// EC / OKP
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

func parseJWKS(body []byte) (map[string]verifier, error) {
	var doc jwkDoc
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, fmt.Errorf("jwks: parse: %w", err)
	}
	out := make(map[string]verifier, len(doc.Keys))
	for _, k := range doc.Keys {
		if k.Use != "" && k.Use != "sig" {
			continue
		}
		v, err := selectVerifier(k)
		if err != nil {
			// One bad key doesn't poison the whole document; keep going.
			// But if NONE parse, the lookup will fail with ErrKeyNotFound later.
			continue
		}
		out[k.Kid] = v
	}
	return out, nil
}

// selectVerifier builds the verifier for a JWK by kty/alg. Critically,
// this is keyed off the JWK — NOT off the token header alg — so an
// attacker cannot coerce us into HMACing an RSA key.
func selectVerifier(k jwk) (verifier, error) {
	switch k.Kty {
	case "RSA":
		n, err := b64uBigInt(k.N)
		if err != nil {
			return nil, err
		}
		e, err := b64uBigInt(k.E)
		if err != nil {
			return nil, err
		}
		if n.BitLen() < 2048 {
			return nil, ErrWeakKey
		}
		pub := &rsa.PublicKey{N: n, E: int(e.Int64())}
		alg := k.Alg
		if alg == "" {
			alg = "RS256"
		}
		h, _, err := hashForAlg(alg)
		if err != nil {
			return nil, err
		}
		return &rsaVerifier{pub: pub, alg: alg, hash: h}, nil
	case "EC":
		var curve elliptic.Curve
		var validationCurve ecdh.Curve
		var coordinateSize int
		var alg string
		switch k.Crv {
		case "P-256":
			curve = elliptic.P256()
			validationCurve = ecdh.P256()
			coordinateSize = 32
			alg = "ES256"
		case "P-384":
			curve = elliptic.P384()
			validationCurve = ecdh.P384()
			coordinateSize = 48
			alg = "ES384"
		case "P-521":
			curve = elliptic.P521()
			validationCurve = ecdh.P521()
			coordinateSize = 66
			alg = "ES512"
		default:
			return nil, ErrWeakKey
		}
		xBytes, err := b64uBytes(k.X)
		if err != nil {
			return nil, err
		}
		yBytes, err := b64uBytes(k.Y)
		if err != nil {
			return nil, err
		}
		if len(xBytes) != coordinateSize || len(yBytes) != coordinateSize {
			return nil, ErrWeakKey
		}
		encodedPoint := make([]byte, 1+2*coordinateSize)
		encodedPoint[0] = 4 // SEC 1 uncompressed point
		copy(encodedPoint[1:1+coordinateSize], xBytes)
		copy(encodedPoint[1+coordinateSize:], yBytes)
		if _, err := validationCurve.NewPublicKey(encodedPoint); err != nil {
			return nil, ErrWeakKey
		}
		pub := &ecdsa.PublicKey{
			Curve: curve,
			X:     new(big.Int).SetBytes(xBytes),
			Y:     new(big.Int).SetBytes(yBytes),
		}
		if k.Alg != "" && k.Alg != alg {
			return nil, ErrAlgorithmMismatch
		}
		h, _, err := hashForAlg(alg)
		if err != nil {
			return nil, err
		}
		return &ecdsaVerifier{pub: pub, alg: alg, hash: h}, nil
	case "OKP":
		if k.Crv != "Ed25519" {
			return nil, ErrWeakKey
		}
		xb, err := b64uBytes(k.X)
		if err != nil {
			return nil, err
		}
		if len(xb) != ed25519.PublicKeySize {
			return nil, ErrWeakKey
		}
		return &ed25519Verifier{pub: ed25519.PublicKey(xb), alg: "EdDSA"}, nil
	}
	return nil, fmt.Errorf("%w: unsupported kty %q", ErrWeakKey, k.Kty)
}

func b64uBigInt(s string) (*big.Int, error) {
	b, err := b64uBytes(s)
	if err != nil {
		return nil, err
	}
	return new(big.Int).SetBytes(b), nil
}

func b64uBytes(s string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(s)
}

func hashForAlg(alg string) (crypto.Hash, int, error) {
	switch alg {
	case "RS256", "ES256":
		return crypto.SHA256, 32, nil
	case "RS384", "ES384":
		return crypto.SHA384, 48, nil
	case "RS512", "ES512":
		return crypto.SHA512, 64, nil
	case "EdDSA":
		return 0, 0, nil // ed25519 hashes internally
	}
	return 0, 0, ErrAlgorithmNotAllowed
}

// --- verifier implementations ---

type rsaVerifier struct {
	pub  *rsa.PublicKey
	alg  string
	hash crypto.Hash
}

func (v *rsaVerifier) JWKAlg() string { return v.alg }
func (v *rsaVerifier) Verify(signingInput, sig []byte) error {
	h := v.hash.New()
	h.Write(signingInput)
	digest := h.Sum(nil)
	if err := rsa.VerifyPKCS1v15(v.pub, v.hash, digest, sig); err != nil {
		return ErrInvalidToken
	}
	return nil
}

type ecdsaVerifier struct {
	pub  *ecdsa.PublicKey
	alg  string
	hash crypto.Hash
}

func (v *ecdsaVerifier) JWKAlg() string { return v.alg }
func (v *ecdsaVerifier) Verify(signingInput, sig []byte) error {
	h := v.hash.New()
	h.Write(signingInput)
	digest := h.Sum(nil)
	// JOSE ECDSA signatures are raw R||S, fixed-width per curve.
	keyBytes := (v.pub.Curve.Params().BitSize + 7) / 8
	if len(sig) != 2*keyBytes {
		return ErrInvalidToken
	}
	r := new(big.Int).SetBytes(sig[:keyBytes])
	s := new(big.Int).SetBytes(sig[keyBytes:])
	if !ecdsa.Verify(v.pub, digest, r, s) {
		return ErrInvalidToken
	}
	return nil
}

type ed25519Verifier struct {
	pub ed25519.PublicKey
	alg string
}

func (v *ed25519Verifier) JWKAlg() string { return v.alg }
func (v *ed25519Verifier) Verify(signingInput, sig []byte) error {
	if !ed25519.Verify(v.pub, signingInput, sig) {
		return ErrInvalidToken
	}
	return nil
}
