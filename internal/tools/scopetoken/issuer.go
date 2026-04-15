package scopetoken

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"time"

	"github.com/aifw/aifw/internal/identity"
	"github.com/aifw/aifw/internal/sharedstore"
)

// Issuer mints scope tokens for a single tenant.
type Issuer struct {
	tenantID string
	kr       *Keyring
	store    sharedstore.Store
	now      func() time.Time
}

// NewIssuer constructs an Issuer.
func NewIssuer(tenantID string, kr *Keyring, store sharedstore.Store) (*Issuer, error) {
	if tenantID == "" {
		return nil, fmt.Errorf("scopetoken: tenant required")
	}
	if kr == nil {
		return nil, fmt.Errorf("scopetoken: keyring required")
	}
	if store == nil {
		return nil, fmt.Errorf("scopetoken: store required")
	}
	return &Issuer{tenantID: tenantID, kr: kr, store: store, now: time.Now}, nil
}

// CurrentKid returns the kid of the issuer's active signing key.
func (i *Issuer) CurrentKid() string {
	_, kid := i.kr.Current()
	return kid
}

// MintInput is the per-call mint input.
type MintInput struct {
	Identity        *identity.Identity
	ToolName        string
	ToolURI         string // canonical aud
	Method          string // "POST"
	Args            map[string]string
	Scopes          []string
	PolicyVersion   string
	CatalogVersion  string
	ParentRequestID string
	TTL             time.Duration // optional override; capped at HardCapTTL
}

// Mint produces a signed JWS, records jti in the replay cache BEFORE
// returning, and returns (jws, jti). On a jti collision (rand-source
// failure) returns ErrJTICollision and the caller MUST abort.
func (i *Issuer) Mint(ctx context.Context, in MintInput) (string, string, error) {
	if in.Identity == nil {
		return "", "", fmt.Errorf("scopetoken: nil identity")
	}
	if in.ToolURI == "" {
		return "", "", fmt.Errorf("scopetoken: empty ToolURI")
	}
	if len(in.Scopes) == 0 {
		return "", "", ErrEmptyScopes
	}
	ttl := in.TTL
	if ttl <= 0 {
		ttl = DefaultTTL
	}
	if ttl > HardCapTTL {
		ttl = HardCapTTL
	}
	now := i.now()
	argHash, err := ArgHash(in.Args)
	if err != nil {
		return "", "", err
	}
	var jtiBytes [16]byte
	if _, err := rand.Read(jtiBytes[:]); err != nil {
		return "", "", err
	}
	jti := hex.EncodeToString(jtiBytes[:])

	// Record jti BEFORE returning. Replay window TTL = ttl + 5s.
	created, err := i.store.SetNX(ctx, "stk:jti:"+i.tenantID+":"+jti, []byte{1}, ttl+5*time.Second)
	if err != nil {
		return "", "", err
	}
	if !created {
		return "", "", ErrJTICollision
	}

	method := in.Method
	if method == "" {
		method = "POST"
	}
	claims := Claims{
		Iss:             "aifw://" + i.tenantID,
		Sub:             in.Identity.Sub,
		Aud:             in.ToolURI,
		Htm:             method,
		Htu:             in.ToolURI,
		ArgHash:         argHash,
		Scopes:          in.Scopes,
		Iat:             now.Unix(),
		Exp:             now.Add(ttl).Unix(),
		Jti:             jti,
		Tenant:          in.Identity.Tenant,
		PolicyVersion:   in.PolicyVersion,
		ParentRequestID: in.ParentRequestID,
	}
	priv, kid := i.kr.Current()
	jws, err := signJWS(priv, kid, claims)
	if err != nil {
		return "", "", err
	}
	return jws, jti, nil
}

// signJWS hand-rolls an EdDSA JWS so we don't pull in golang-jwt's signing
// path (the identity package only uses jwt/v5 for parsing).
func signJWS(priv ed25519.PrivateKey, kid string, c Claims) (string, error) {
	header := map[string]string{"alg": "EdDSA", "kid": kid, "typ": "JWT"}
	hb, err := json.Marshal(header)
	if err != nil {
		return "", err
	}
	pb, err := json.Marshal(c)
	if err != nil {
		return "", err
	}
	enc := base64.RawURLEncoding
	signingInput := enc.EncodeToString(hb) + "." + enc.EncodeToString(pb)
	sig := ed25519.Sign(priv, []byte(signingInput))
	return signingInput + "." + enc.EncodeToString(sig), nil
}
