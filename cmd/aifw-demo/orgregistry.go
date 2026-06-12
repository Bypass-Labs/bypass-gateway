// orgregistry.go — in-memory registry for dynamically provisioned orgs.
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sync"
	"time"

	jwtv5 "github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
)

// OrgGroup is a security group imported from the customer's IdP.
type OrgGroup struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Count int    `json:"count"`
}

// OrgRecord holds metadata for a dynamically provisioned org.
type OrgRecord struct {
	TenantID    string     `json:"tenant_id"`
	AppID       string     `json:"app_id"`
	AdminEmail  string     `json:"admin_email"`
	SSOProvider string     `json:"sso_provider"` // entra, okta, google, generic
	EntraTenant string     `json:"entra_tenant,omitempty"`
	Groups      []OrgGroup `json:"groups"`
	CreatedAt   time.Time  `json:"created_at"`
}

// OrgRegistry is a thread-safe in-memory registry of provisioned orgs.
// When a persistence file is set, writes are flushed to disk so records
// survive server restarts.
type OrgRegistry struct {
	mu       sync.RWMutex
	byAppID  map[string]*OrgRecord
	byTenant map[string]*OrgRecord
	filePath string // optional JSON file for persistence
}

// NewOrgRegistry creates a new empty registry.
// If filePath is non-empty, existing records are loaded from disk.
func NewOrgRegistry(filePath string) *OrgRegistry {
	r := &OrgRegistry{
		byAppID:  make(map[string]*OrgRecord),
		byTenant: make(map[string]*OrgRecord),
		filePath: filePath,
	}
	if filePath != "" {
		r.loadFromFile()
	}
	return r
}

// Create adds or replaces an org record for the given tenant.
// If the tenant already exists, the old App ID mapping is removed
// and the new record takes over (upsert semantics).
func (r *OrgRegistry) Create(rec *OrgRecord) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if old, exists := r.byTenant[rec.TenantID]; exists {
		delete(r.byAppID, old.AppID) // remove stale App ID mapping
	}
	r.byAppID[rec.AppID] = rec
	r.byTenant[rec.TenantID] = rec
	r.saveToFile()
	return nil
}

func (r *OrgRegistry) loadFromFile() {
	data, err := os.ReadFile(r.filePath)
	if err != nil {
		return // file doesn't exist yet — that's fine
	}
	var records []*OrgRecord
	if err := json.Unmarshal(data, &records); err != nil {
		return
	}
	for _, rec := range records {
		r.byAppID[rec.AppID] = rec
		r.byTenant[rec.TenantID] = rec
	}
}

func (r *OrgRegistry) saveToFile() {
	if r.filePath == "" {
		return
	}
	records := make([]*OrgRecord, 0, len(r.byTenant))
	for _, rec := range r.byTenant {
		records = append(records, rec)
	}
	data, err := json.MarshalIndent(records, "", "  ")
	if err != nil {
		return
	}
	_ = os.WriteFile(r.filePath, data, 0600)
}

// GetByAppID looks up an org by its App ID.
func (r *OrgRegistry) GetByAppID(appID string) (*OrgRecord, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	rec, ok := r.byAppID[appID]
	return rec, ok
}

// GetByTenant looks up an org by its tenant ID.
func (r *OrgRegistry) GetByTenant(tenantID string) (*OrgRecord, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	rec, ok := r.byTenant[tenantID]
	return rec, ok
}

// refreshEntry stores metadata for an issued refresh token.
type refreshEntry struct {
	AppID     string
	Email     string
	Roles     []string
	TenantID  string
	ExpiresAt time.Time
}

// RefreshStore is a thread-safe in-memory store for refresh tokens.
type RefreshStore struct {
	mu      sync.RWMutex
	entries map[string]*refreshEntry // token → entry
}

// NewRefreshStore creates a new empty refresh token store.
func NewRefreshStore() *RefreshStore {
	return &RefreshStore{entries: make(map[string]*refreshEntry)}
}

// Store saves a refresh token entry and returns the token string.
func (s *RefreshStore) Store(appID, email, tenantID string, roles []string) string {
	token := uuid.New().String()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.entries[token] = &refreshEntry{
		AppID:     appID,
		Email:     email,
		Roles:     roles,
		TenantID:  tenantID,
		ExpiresAt: time.Now().Add(7 * 24 * time.Hour),
	}
	return token
}

// Consume validates and removes a refresh token, returning its entry.
// A new token should be issued after consumption (rotation).
func (s *RefreshStore) Consume(token, appID string) (*refreshEntry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.entries[token]
	if !ok {
		return nil, errors.New("invalid refresh token")
	}
	if e.AppID != appID {
		return nil, errors.New("refresh token does not match app_id")
	}
	if time.Now().After(e.ExpiresAt) {
		delete(s.entries, token)
		return nil, errors.New("refresh token expired")
	}
	delete(s.entries, token) // rotation: old token is consumed
	return e, nil
}

// OrgTokenSigner signs WCF auth tokens using Ed25519.
type OrgTokenSigner struct {
	priv ed25519.PrivateKey
	pub  ed25519.PublicKey
	kid  string
}

// NewOrgTokenSigner generates a new Ed25519 keypair for signing.
func NewOrgTokenSigner() (*OrgTokenSigner, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	kid := uuid.New().String()[:8]
	return &OrgTokenSigner{priv: priv, pub: pub, kid: kid}, nil
}

// Sign creates a signed JWT with the given claims.
func (s *OrgTokenSigner) Sign(sub, tenantID string, roles []string) (string, error) {
	now := time.Now()
	claims := jwtv5.MapClaims{
		"iss":   "wcf-gateway",
		"sub":   sub,
		"email": sub,
		"aud":   "aifw://" + tenantID,
		"roles": roles,
		"iat":   now.Unix(),
		"nbf":   now.Unix(),
		"exp":   now.Add(1 * time.Hour).Unix(),
		"jti":   uuid.New().String(),
	}
	tok := jwtv5.NewWithClaims(jwtv5.SigningMethodEdDSA, claims)
	tok.Header["kid"] = s.kid
	return tok.SignedString(s.priv)
}

// SignPayload signs arbitrary bytes with the Ed25519 private key.
func (s *OrgTokenSigner) SignPayload(data []byte) []byte {
	return ed25519.Sign(s.priv, data)
}

// VerifyJWT parses and verifies a JWT signed by this signer.
func (s *OrgTokenSigner) VerifyJWT(raw string) (jwtv5.MapClaims, error) {
	tok, err := jwtv5.Parse(raw, func(t *jwtv5.Token) (any, error) {
		if _, ok := t.Method.(*jwtv5.SigningMethodEd25519); !ok {
			return nil, fmt.Errorf("unexpected signing method: %v", t.Header["alg"])
		}
		return s.pub, nil
	})
	if err != nil {
		return nil, err
	}
	claims, ok := tok.Claims.(jwtv5.MapClaims)
	if !ok || !tok.Valid {
		return nil, errors.New("invalid token")
	}
	return claims, nil
}

// JWKS returns the public key in JWK Set format for verification.
func (s *OrgTokenSigner) JWKS() map[string]any {
	pubB64 := base64.RawURLEncoding.EncodeToString(s.pub)
	return map[string]any{
		"keys": []map[string]any{
			{
				"kty": "OKP",
				"crv": "Ed25519",
				"use": "sig",
				"kid": s.kid,
				"x":   pubB64,
			},
		},
	}
}

// decodeJWTClaims decodes a JWT's payload without verifying the signature.
// Used for minimal validation of Entra ID tokens at token exchange time.
func decodeJWTClaims(raw string) (map[string]any, error) {
	parts := splitJWT(raw)
	if len(parts) != 3 {
		return nil, errors.New("malformed JWT")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, fmt.Errorf("decode payload: %w", err)
	}
	var claims map[string]any
	if err := json.Unmarshal(payload, &claims); err != nil {
		return nil, fmt.Errorf("parse claims: %w", err)
	}
	return claims, nil
}

func splitJWT(raw string) []string {
	var parts []string
	start := 0
	for i := 0; i < len(raw); i++ {
		if raw[i] == '.' {
			parts = append(parts, raw[start:i])
			start = i + 1
		}
	}
	parts = append(parts, raw[start:])
	return parts
}
