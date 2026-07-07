// orgregistry.go — PostgreSQL-backed registry for dynamically provisioned orgs,
// refresh tokens, and Ed25519 signing keys. Falls back to in-memory when no DB.
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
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

// ---------------------------------------------------------------------------
// OrgRegistry — PG-backed with in-memory fallback
// ---------------------------------------------------------------------------

// OrgRegistry stores provisioned org records. When backed by PostgreSQL,
// records survive server restarts. Otherwise falls back to in-memory maps.
type OrgRegistry struct {
	db *sql.DB // nil = in-memory mode

	// in-memory fallback (used when db is nil)
	mu       sync.RWMutex
	byAppID  map[string]*OrgRecord
	byTenant map[string]*OrgRecord
}

// NewOrgRegistry creates an in-memory registry (legacy fallback).
func NewOrgRegistry() *OrgRegistry {
	return &OrgRegistry{
		byAppID:  make(map[string]*OrgRecord),
		byTenant: make(map[string]*OrgRecord),
	}
}

// NewPGOrgRegistry creates a PostgreSQL-backed registry.
func NewPGOrgRegistry(db *sql.DB) *OrgRegistry {
	return &OrgRegistry{db: db}
}

// Create adds or replaces an org record (upsert by tenant_id).
func (r *OrgRegistry) Create(rec *OrgRecord) error {
	if r.db != nil {
		return r.createPG(rec)
	}
	return r.createMem(rec)
}

func (r *OrgRegistry) createPG(rec *OrgRecord) error {
	groupsJSON, err := json.Marshal(rec.Groups)
	if err != nil {
		return fmt.Errorf("marshal groups: %w", err)
	}
	_, err = r.db.Exec(`
		INSERT INTO demo.org_registry (tenant_id, app_id, admin_email, sso_provider, entra_tenant, groups, created_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7)
		ON CONFLICT (tenant_id) DO UPDATE SET
			app_id = EXCLUDED.app_id,
			admin_email = EXCLUDED.admin_email,
			sso_provider = EXCLUDED.sso_provider,
			entra_tenant = EXCLUDED.entra_tenant,
			groups = EXCLUDED.groups`,
		rec.TenantID, rec.AppID, rec.AdminEmail, rec.SSOProvider, rec.EntraTenant, groupsJSON, rec.CreatedAt)
	return err
}

func (r *OrgRegistry) createMem(rec *OrgRecord) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if old, exists := r.byTenant[rec.TenantID]; exists {
		delete(r.byAppID, old.AppID)
	}
	r.byAppID[rec.AppID] = rec
	r.byTenant[rec.TenantID] = rec
	return nil
}

// GetByAppID looks up an org by its App ID.
func (r *OrgRegistry) GetByAppID(appID string) (*OrgRecord, bool) {
	if r.db != nil {
		rec, err := r.scanOne(`SELECT tenant_id, app_id, admin_email, sso_provider, entra_tenant, groups, created_at
			FROM demo.org_registry WHERE app_id = $1`, appID)
		return rec, err == nil && rec != nil
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	rec, ok := r.byAppID[appID]
	return rec, ok
}

// GetByTenant looks up an org by its tenant ID.
func (r *OrgRegistry) GetByTenant(tenantID string) (*OrgRecord, bool) {
	if r.db != nil {
		rec, err := r.scanOne(`SELECT tenant_id, app_id, admin_email, sso_provider, entra_tenant, groups, created_at
			FROM demo.org_registry WHERE tenant_id = $1`, tenantID)
		return rec, err == nil && rec != nil
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	rec, ok := r.byTenant[tenantID]
	return rec, ok
}

// GetByEmail looks up an org by admin email address.
func (r *OrgRegistry) GetByEmail(email string) (*OrgRecord, bool) {
	if r.db != nil {
		rec, err := r.scanOne(`SELECT tenant_id, app_id, admin_email, sso_provider, entra_tenant, groups, created_at
			FROM demo.org_registry WHERE admin_email = $1 LIMIT 1`, email)
		return rec, err == nil && rec != nil
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, rec := range r.byTenant {
		if rec.AdminEmail == email {
			return rec, true
		}
	}
	return nil, false
}

// ListAll returns all org records. Used on startup to reload tenants.
func (r *OrgRegistry) ListAll() ([]*OrgRecord, error) {
	if r.db != nil {
		return r.listPG()
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]*OrgRecord, 0, len(r.byTenant))
	for _, rec := range r.byTenant {
		out = append(out, rec)
	}
	return out, nil
}

func (r *OrgRegistry) listPG() ([]*OrgRecord, error) {
	rows, err := r.db.Query(`SELECT tenant_id, app_id, admin_email, sso_provider, entra_tenant, groups, created_at
		FROM demo.org_registry ORDER BY created_at`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*OrgRecord
	for rows.Next() {
		rec, err := scanOrgRow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

func (r *OrgRegistry) scanOne(query string, args ...any) (*OrgRecord, error) {
	row := r.db.QueryRow(query, args...)
	return scanOrgRow(row)
}

// scanner abstracts *sql.Row and *sql.Rows for shared scanning.
type scanner interface {
	Scan(dest ...any) error
}

func scanOrgRow(s scanner) (*OrgRecord, error) {
	var rec OrgRecord
	var groupsJSON []byte
	var entraTenant sql.NullString
	err := s.Scan(&rec.TenantID, &rec.AppID, &rec.AdminEmail, &rec.SSOProvider,
		&entraTenant, &groupsJSON, &rec.CreatedAt)
	if err != nil {
		return nil, err
	}
	rec.EntraTenant = entraTenant.String
	if len(groupsJSON) > 0 {
		_ = json.Unmarshal(groupsJSON, &rec.Groups)
	}
	return &rec, nil
}

// ---------------------------------------------------------------------------
// RefreshStore — PG-backed with in-memory fallback
// ---------------------------------------------------------------------------

// refreshEntry stores metadata for an issued refresh token.
type refreshEntry struct {
	AppID     string
	Email     string
	Roles     []string
	TenantID  string
	ExpiresAt time.Time
}

// RefreshStore persists refresh tokens. PG-backed when db is non-nil.
type RefreshStore struct {
	db *sql.DB // nil = in-memory mode

	mu      sync.RWMutex
	entries map[string]*refreshEntry
}

// NewRefreshStore creates an in-memory refresh token store.
func NewRefreshStore() *RefreshStore {
	return &RefreshStore{entries: make(map[string]*refreshEntry)}
}

// NewPGRefreshStore creates a PostgreSQL-backed refresh token store.
func NewPGRefreshStore(db *sql.DB) *RefreshStore {
	return &RefreshStore{db: db}
}

// Store saves a refresh token entry and returns the token string.
func (s *RefreshStore) Store(appID, email, tenantID string, roles []string) string {
	token := uuid.New().String()
	expiresAt := time.Now().Add(7 * 24 * time.Hour)

	if s.db != nil {
		rolesJSON, _ := json.Marshal(roles)
		_, _ = s.db.Exec(`INSERT INTO demo.refresh_tokens (token, app_id, email, tenant_id, roles, expires_at)
			VALUES ($1, $2, $3, $4, $5, $6)`,
			token, appID, email, tenantID, rolesJSON, expiresAt)
		return token
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	s.entries[token] = &refreshEntry{
		AppID:     appID,
		Email:     email,
		Roles:     roles,
		TenantID:  tenantID,
		ExpiresAt: expiresAt,
	}
	return token
}

// Consume validates and removes a refresh token, returning its entry.
func (s *RefreshStore) Consume(token, appID string) (*refreshEntry, error) {
	if s.db != nil {
		return s.consumePG(token, appID)
	}
	return s.consumeMem(token, appID)
}

func (s *RefreshStore) consumePG(token, appID string) (*refreshEntry, error) {
	var e refreshEntry
	var rolesJSON []byte
	// Scope the DELETE to both token AND app_id so presenting a valid token with
	// the wrong app_id neither consumes (burns) the row nor diverges from the
	// in-memory path — a mismatch simply reads as "invalid" and the row survives.
	err := s.db.QueryRow(`DELETE FROM demo.refresh_tokens
		WHERE token = $1 AND app_id = $2
		RETURNING app_id, email, tenant_id, roles, expires_at`, token, appID).
		Scan(&e.AppID, &e.Email, &e.TenantID, &rolesJSON, &e.ExpiresAt)
	if err != nil {
		return nil, errors.New("invalid refresh token")
	}
	if time.Now().After(e.ExpiresAt) {
		return nil, errors.New("refresh token expired")
	}
	_ = json.Unmarshal(rolesJSON, &e.Roles)
	return &e, nil
}

func (s *RefreshStore) consumeMem(token, appID string) (*refreshEntry, error) {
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
	delete(s.entries, token)
	return e, nil
}

// ---------------------------------------------------------------------------
// OrgTokenSigner — Ed25519, PG-persisted keys
// ---------------------------------------------------------------------------

// OrgTokenSigner signs WCF auth tokens using Ed25519.
type OrgTokenSigner struct {
	priv ed25519.PrivateKey
	pub  ed25519.PublicKey
	kid  string
}

// NewOrgTokenSigner generates a new Ed25519 keypair (ephemeral, no persistence).
func NewOrgTokenSigner() (*OrgTokenSigner, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	kid := uuid.New().String()[:8]
	return &OrgTokenSigner{priv: priv, pub: pub, kid: kid}, nil
}

// LoadOrCreateOrgTokenSigner loads the signing key from the database, or
// generates a new one and persists it. Keys survive restarts so issued
// JWTs remain valid.
func LoadOrCreateOrgTokenSigner(db *sql.DB) (*OrgTokenSigner, error) {
	var kid string
	var seed, pubBytes []byte

	err := db.QueryRow(`SELECT kid, priv_seed, pub_key FROM demo.signing_keys
		ORDER BY created_at DESC LIMIT 1`).Scan(&kid, &seed, &pubBytes)
	if err == nil && len(seed) == ed25519.SeedSize && len(pubBytes) == ed25519.PublicKeySize {
		priv := ed25519.NewKeyFromSeed(seed)
		pub := ed25519.PublicKey(pubBytes)
		return &OrgTokenSigner{priv: priv, pub: pub, kid: kid}, nil
	}

	// Generate new keypair and persist.
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	kid = uuid.New().String()[:8]
	_, err = db.Exec(`INSERT INTO demo.signing_keys (kid, priv_seed, pub_key) VALUES ($1, $2, $3)`,
		kid, priv.Seed(), []byte(pub))
	if err != nil {
		return nil, fmt.Errorf("persist signing key: %w", err)
	}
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
