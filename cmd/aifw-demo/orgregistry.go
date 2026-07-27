// orgregistry.go — PostgreSQL-backed registry for dynamically provisioned orgs,
// refresh tokens, and Ed25519 signing keys. Falls back to in-memory when no DB.
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/aifw/aifw/internal/policy"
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
	TenantID          string        `json:"tenant_id"`
	AppID             string        `json:"app_id"`
	AdminEmail        string        `json:"admin_email"`
	AdminAuthSource   string        `json:"admin_auth_source"`
	SSOProvider       string        `json:"sso_provider"` // entra, okta, google, generic
	EntraTenant       string        `json:"entra_tenant,omitempty"`
	Groups            []OrgGroup    `json:"groups"`
	PolicyRoles       []policy.Role `json:"-"`
	CreatedAt         time.Time     `json:"created_at"`
	LifecycleState    string        `json:"lifecycle_state"`
	LifecycleRevision int64         `json:"lifecycle_revision"`
	SessionValidAfter time.Time     `json:"session_valid_after"`
	DeletedAt         *time.Time    `json:"deleted_at,omitempty"`
	DeletedByHMAC     []byte        `json:"-"`
	DeleteReason      string        `json:"delete_reason,omitempty"`
	RecoveryExpiresAt *time.Time    `json:"recovery_expires_at,omitempty"`
}

const (
	authSourceLegacy   = "legacy"
	authSourceBuiltin  = "builtin"
	authSourceFirebase = "firebase"
	authSourceNative   = "native"

	orgLifecycleActive          = "active"
	orgLifecycleDeletionPending = "deletion_pending"
)

const orgRegistrySelectColumns = `tenant_id, app_id, admin_email, admin_auth_source,
	sso_provider, entra_tenant, groups, policy_roles, created_at, lifecycle_state,
	lifecycle_revision, session_valid_after, deleted_at, deleted_by_hmac, delete_reason, recovery_expires_at`

func validAdminAuthSource(source string) bool {
	switch source {
	case authSourceLegacy, authSourceBuiltin, authSourceFirebase, authSourceNative:
		return true
	default:
		return false
	}
}

func validNewAdminAuthSource(source string) bool {
	return source == authSourceBuiltin || source == authSourceFirebase || source == authSourceNative
}

var (
	ErrOrgAlreadyExists     = errors.New("organization already exists")
	ErrOrgNotFound          = errors.New("organization not found")
	ErrOrgDeletionPending   = errors.New("organization deletion is pending")
	ErrOrgLifecycleConflict = errors.New("organization lifecycle revision conflict")
	ErrOrgRecoveryExpired   = errors.New("organization recovery deadline expired")
)

var errInvalidRefreshToken = errors.New("invalid refresh token")
var errRefreshTokenExpired = errors.New("refresh token expired")
var errRefreshTokenReplay = errors.New("refresh token replay detected")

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
	byEmail  map[string]*OrgRecord
}

// NewOrgRegistry creates an in-memory registry (legacy fallback).
func NewOrgRegistry() *OrgRegistry {
	return &OrgRegistry{
		byAppID:  make(map[string]*OrgRecord),
		byTenant: make(map[string]*OrgRecord),
		byEmail:  make(map[string]*OrgRecord),
	}
}

// NewPGOrgRegistry creates a PostgreSQL-backed registry.
func NewPGOrgRegistry(db *sql.DB) *OrgRegistry {
	if db == nil {
		return NewOrgRegistry()
	}
	return &OrgRegistry{db: db}
}

// Create adds a new org record. Provisioning is deliberately create-only: an
// onboarding request must never rotate an existing tenant's App ID or replace
// its administrator and SSO configuration.
func (r *OrgRegistry) Create(rec *OrgRecord) error {
	return r.CreateContext(context.Background(), rec)
}

// CreateContext adds a new organization while honoring request cancellation.
func (r *OrgRegistry) CreateContext(ctx context.Context, rec *OrgRecord) error {
	if r == nil {
		return errors.New("organization registry is unavailable")
	}
	if rec == nil {
		return errors.New("organization record is required")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if !validNewAdminAuthSource(rec.AdminAuthSource) {
		return errors.New("invalid organization administrator authentication source")
	}
	policyYAML, err := r.prepareNewRecord(ctx, rec)
	if err != nil {
		return err
	}
	if r.db != nil {
		return r.createPGWithExec(ctx, r.db, rec, policyYAML)
	}
	return r.createMem(ctx, rec)
}

func (r *OrgRegistry) prepareNewRecord(ctx context.Context, rec *OrgRecord) ([]byte, error) {
	if err := initializeNewOrgLifecycle(rec); err != nil {
		return nil, err
	}
	var policyYAML []byte
	if len(rec.PolicyRoles) > 0 {
		var err error
		policyYAML, err = encodePolicyRoles(rec.TenantID, rec.PolicyRoles)
		if err != nil {
			return nil, err
		}
		rec.PolicyRoles, err = decodePolicyRoles(ctx, rec.TenantID, policyYAML)
		if err != nil {
			return nil, err
		}
	}
	return policyYAML, nil
}

func initializeNewOrgLifecycle(rec *OrgRecord) error {
	if rec.LifecycleState != "" && rec.LifecycleState != orgLifecycleActive {
		return errors.New("new organization lifecycle must be active")
	}
	if rec.LifecycleRevision != 0 && rec.LifecycleRevision != 1 {
		return errors.New("new organization lifecycle revision must be one")
	}
	if rec.DeletedAt != nil || len(rec.DeletedByHMAC) != 0 || rec.DeleteReason != "" || rec.RecoveryExpiresAt != nil {
		return errors.New("new organization cannot contain deletion metadata")
	}
	rec.LifecycleState = orgLifecycleActive
	rec.LifecycleRevision = 1
	if rec.SessionValidAfter.IsZero() {
		rec.SessionValidAfter = time.Unix(0, 0).UTC()
	}
	return nil
}

func (r *OrgRegistry) createPG(ctx context.Context, rec *OrgRecord, policyYAML []byte) error {
	return r.createPGWithExec(ctx, r.db, rec, policyYAML)
}

func (r *OrgRegistry) createPGWithExec(ctx context.Context, exec sqlContextExecer, rec *OrgRecord, policyYAML []byte) error {
	groupsJSON, err := json.Marshal(rec.Groups)
	if err != nil {
		return fmt.Errorf("marshal groups: %w", err)
	}
	result, err := exec.ExecContext(ctx, `
		INSERT INTO demo.org_registry (tenant_id, app_id, admin_email, admin_auth_source, sso_provider, entra_tenant, groups, policy_roles, created_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
		ON CONFLICT DO NOTHING`,
		rec.TenantID, rec.AppID, rec.AdminEmail, rec.AdminAuthSource, rec.SSOProvider, rec.EntraTenant, groupsJSON, policyYAML, rec.CreatedAt)
	if err != nil {
		return err
	}
	created, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if created != 1 {
		return ErrOrgAlreadyExists
	}
	return nil
}

func (r *OrgRegistry) createMem(ctx context.Context, rec *OrgRecord) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if r.byAppID == nil {
		r.byAppID = make(map[string]*OrgRecord)
	}
	if r.byTenant == nil {
		r.byTenant = make(map[string]*OrgRecord)
	}
	if r.byEmail == nil {
		r.byEmail = make(map[string]*OrgRecord)
	}
	if _, exists := r.byTenant[rec.TenantID]; exists {
		return ErrOrgAlreadyExists
	}
	if _, exists := r.byAppID[rec.AppID]; exists {
		return ErrOrgAlreadyExists
	}
	email := normalizeIdentityEmail(rec.AdminEmail)
	if email == "" {
		return errors.New("invalid organization admin email")
	}
	if _, exists := r.byEmail[email]; exists {
		return ErrOrgAlreadyExists
	}
	stored := cloneOrgRecord(rec)
	r.byAppID[rec.AppID] = stored
	r.byTenant[rec.TenantID] = stored
	r.byEmail[email] = stored
	return nil
}

// GetByAppID looks up an org by its App ID.
func (r *OrgRegistry) GetByAppID(appID string) (*OrgRecord, bool) {
	rec, err := r.LookupByAppID(context.Background(), appID)
	return rec, err == nil
}

// GetByTenant looks up an org by its tenant ID.
func (r *OrgRegistry) GetByTenant(tenantID string) (*OrgRecord, bool) {
	rec, err := r.LookupByTenant(context.Background(), tenantID)
	return rec, err == nil
}

// GetByEmail looks up an org by admin email address.
func (r *OrgRegistry) GetByEmail(email string) (*OrgRecord, bool) {
	rec, err := r.LookupByEmail(context.Background(), email)
	return rec, err == nil
}

// LookupByAppID distinguishes an unknown credential from a registry outage.
func (r *OrgRegistry) LookupByAppID(ctx context.Context, appID string) (*OrgRecord, error) {
	if r == nil {
		return nil, errors.New("organization registry is unavailable")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if r.db != nil {
		rec, err := r.scanLookup(ctx, `SELECT `+orgRegistrySelectColumns+`
			FROM demo.org_registry WHERE app_id = $1`, appID)
		return requireActiveOrg(rec, err)
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	rec, ok := r.byAppID[appID]
	if !ok {
		return nil, ErrOrgNotFound
	}
	return requireActiveOrg(cloneOrgRecord(rec), nil)
}

// LookupByTenant distinguishes a missing tenant from a registry outage.
func (r *OrgRegistry) LookupByTenant(ctx context.Context, tenantID string) (*OrgRecord, error) {
	if r == nil {
		return nil, errors.New("organization registry is unavailable")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if r.db != nil {
		rec, err := r.scanLookup(ctx, `SELECT `+orgRegistrySelectColumns+`
			FROM demo.org_registry WHERE tenant_id = $1`, tenantID)
		return requireActiveOrg(rec, err)
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	rec, ok := r.byTenant[tenantID]
	if !ok {
		return nil, ErrOrgNotFound
	}
	return requireActiveOrg(cloneOrgRecord(rec), nil)
}

// LookupByEmail distinguishes an unknown administrator from a registry outage.
func (r *OrgRegistry) LookupByEmail(ctx context.Context, email string) (*OrgRecord, error) {
	if r == nil {
		return nil, errors.New("organization registry is unavailable")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	email = normalizeIdentityEmail(email)
	if email == "" {
		return nil, ErrOrgNotFound
	}
	if r.db != nil {
		rec, err := r.scanLookup(ctx, `SELECT `+orgRegistrySelectColumns+`
			FROM demo.org_registry WHERE LOWER(admin_email) = LOWER($1) LIMIT 1`, email)
		return requireActiveOrg(rec, err)
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	rec, ok := r.byEmail[email]
	if !ok {
		return nil, ErrOrgNotFound
	}
	return requireActiveOrg(cloneOrgRecord(rec), nil)
}

func requireActiveOrg(rec *OrgRecord, err error) (*OrgRecord, error) {
	if err != nil {
		return nil, err
	}
	if rec == nil || rec.LifecycleState != orgLifecycleActive {
		return nil, ErrOrgDeletionPending
	}
	return rec, nil
}

// LookupByTenantIncludingDeleted is reserved for the super-admin lifecycle and
// stale-session gates. Normal tenant-facing paths must use LookupByTenant.
func (r *OrgRegistry) LookupByTenantIncludingDeleted(ctx context.Context, tenantID string) (*OrgRecord, error) {
	if r == nil {
		return nil, errors.New("organization registry is unavailable")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if r.db != nil {
		return r.scanLookup(ctx, `SELECT `+orgRegistrySelectColumns+`
			FROM demo.org_registry WHERE tenant_id = $1`, tenantID)
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	rec, ok := r.byTenant[tenantID]
	if !ok {
		return nil, ErrOrgNotFound
	}
	return cloneOrgRecord(rec), nil
}

// LookupByEmailIncludingDeleted prevents a deleted administrator identity from
// using a pre-deletion Firebase session while keeping normal lookups active-only.
func (r *OrgRegistry) LookupByEmailIncludingDeleted(ctx context.Context, email string) (*OrgRecord, error) {
	if r == nil {
		return nil, errors.New("organization registry is unavailable")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	email = normalizeIdentityEmail(email)
	if email == "" {
		return nil, ErrOrgNotFound
	}
	if r.db != nil {
		return r.scanLookup(ctx, `SELECT `+orgRegistrySelectColumns+`
			FROM demo.org_registry WHERE LOWER(admin_email) = LOWER($1) LIMIT 1`, email)
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	rec, ok := r.byEmail[email]
	if !ok {
		return nil, ErrOrgNotFound
	}
	return cloneOrgRecord(rec), nil
}

// ListAll returns all org records. Used on startup to reload tenants.
func (r *OrgRegistry) ListAll() ([]*OrgRecord, error) {
	if r.db != nil {
		return r.listPG(false)
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]*OrgRecord, 0, len(r.byTenant))
	for _, rec := range r.byTenant {
		if rec.LifecycleState == orgLifecycleActive {
			out = append(out, cloneOrgRecord(rec))
		}
	}
	return out, nil
}

// ListAllIncludingDeleted is for the isolated super-admin recovery queue.
func (r *OrgRegistry) ListAllIncludingDeleted() ([]*OrgRecord, error) {
	if r.db != nil {
		return r.listPG(true)
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]*OrgRecord, 0, len(r.byTenant))
	for _, rec := range r.byTenant {
		out = append(out, cloneOrgRecord(rec))
	}
	return out, nil
}

func (r *OrgRegistry) listPG(includeDeleted bool) ([]*OrgRecord, error) {
	where := ` WHERE lifecycle_state = 'active'`
	if includeDeleted {
		where = ""
	}
	rows, err := r.db.Query(`SELECT ` + orgRegistrySelectColumns + `
		FROM demo.org_registry` + where + ` ORDER BY created_at`)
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

func (r *OrgRegistry) scanLookup(ctx context.Context, query string, args ...any) (*OrgRecord, error) {
	row := r.db.QueryRowContext(ctx, query, args...)
	rec, err := scanOrgRow(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrOrgNotFound
	}
	return rec, err
}

// scanner abstracts *sql.Row and *sql.Rows for shared scanning.
type scanner interface {
	Scan(dest ...any) error
}

func scanOrgRow(s scanner) (*OrgRecord, error) {
	var rec OrgRecord
	var groupsJSON []byte
	var policyYAML []byte
	var entraTenant sql.NullString
	var deletedAt, recoveryExpiresAt sql.NullTime
	var deleteReason sql.NullString
	err := s.Scan(&rec.TenantID, &rec.AppID, &rec.AdminEmail, &rec.AdminAuthSource, &rec.SSOProvider,
		&entraTenant, &groupsJSON, &policyYAML, &rec.CreatedAt, &rec.LifecycleState,
		&rec.LifecycleRevision, &rec.SessionValidAfter, &deletedAt, &rec.DeletedByHMAC, &deleteReason, &recoveryExpiresAt)
	if err != nil {
		return nil, err
	}
	if !validAdminAuthSource(rec.AdminAuthSource) {
		return nil, errors.New("invalid stored organization administrator authentication source")
	}
	rec.EntraTenant = entraTenant.String
	rec.DeleteReason = deleteReason.String
	if deletedAt.Valid {
		deleted := deletedAt.Time
		rec.DeletedAt = &deleted
	}
	if recoveryExpiresAt.Valid {
		recoveryDeadline := recoveryExpiresAt.Time
		rec.RecoveryExpiresAt = &recoveryDeadline
	}
	if len(groupsJSON) > 0 {
		if err := json.Unmarshal(groupsJSON, &rec.Groups); err != nil {
			return nil, fmt.Errorf("decode organization groups: %w", err)
		}
	}
	if len(policyYAML) > 0 {
		roles, err := decodePolicyRoles(context.Background(), rec.TenantID, policyYAML)
		if err != nil {
			return nil, err
		}
		rec.PolicyRoles = roles
	}
	return &rec, nil
}

func cloneOrgRecord(rec *OrgRecord) *OrgRecord {
	if rec == nil {
		return nil
	}
	cp := *rec
	cp.Groups = append([]OrgGroup(nil), rec.Groups...)
	cp.PolicyRoles = clonePolicyRoles(rec.PolicyRoles)
	cp.DeletedByHMAC = append([]byte(nil), rec.DeletedByHMAC...)
	if rec.DeletedAt != nil {
		deletedAt := *rec.DeletedAt
		cp.DeletedAt = &deletedAt
	}
	if rec.RecoveryExpiresAt != nil {
		recoveryExpiresAt := *rec.RecoveryExpiresAt
		cp.RecoveryExpiresAt = &recoveryExpiresAt
	}
	return &cp
}

func (r *OrgRegistry) scheduleDeleteMemory(ctx context.Context, tenantID, tombstoneAppID string, expectedRevision int64, now, recoveryExpiresAt time.Time, actorHMAC []byte, reason string) (*OrgRecord, error) {
	if r == nil || r.db != nil {
		return nil, errors.New("in-memory organization registry required")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := validateOrgScheduleDeleteInput(tenantID, tombstoneAppID, expectedRevision, now, recoveryExpiresAt, actorHMAC, reason); err != nil {
		return nil, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	rec, ok := r.byTenant[tenantID]
	if !ok {
		return nil, ErrOrgNotFound
	}
	if rec.LifecycleRevision != expectedRevision || rec.LifecycleState != orgLifecycleActive {
		return nil, ErrOrgLifecycleConflict
	}
	if _, exists := r.byAppID[tombstoneAppID]; exists {
		return nil, ErrOrgAlreadyExists
	}
	delete(r.byAppID, rec.AppID)
	rec.AppID = tombstoneAppID
	rec.LifecycleState = orgLifecycleDeletionPending
	rec.LifecycleRevision++
	rec.SessionValidAfter = nextJWTSecond(now)
	deletedAt := now.UTC()
	rec.DeletedAt = &deletedAt
	rec.DeletedByHMAC = append([]byte(nil), actorHMAC...)
	rec.DeleteReason = reason
	deadline := recoveryExpiresAt.UTC()
	rec.RecoveryExpiresAt = &deadline
	r.byAppID[rec.AppID] = rec
	return cloneOrgRecord(rec), nil
}

func (r *OrgRegistry) restoreMemory(ctx context.Context, tenantID, newAppID string, expectedRevision int64, now time.Time) (*OrgRecord, error) {
	if r == nil || r.db != nil {
		return nil, errors.New("in-memory organization registry required")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if tenantID == "" || tenantID != sanitizeSlug(tenantID) || !validAppID.MatchString(newAppID) ||
		expectedRevision < 1 || now.IsZero() {
		return nil, errors.New("invalid organization restore input")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	rec, ok := r.byTenant[tenantID]
	if !ok {
		return nil, ErrOrgNotFound
	}
	if rec.LifecycleRevision != expectedRevision || rec.LifecycleState != orgLifecycleDeletionPending {
		return nil, ErrOrgLifecycleConflict
	}
	if rec.RecoveryExpiresAt == nil || !now.Before(*rec.RecoveryExpiresAt) {
		return nil, ErrOrgRecoveryExpired
	}
	if _, exists := r.byAppID[newAppID]; exists {
		return nil, ErrOrgAlreadyExists
	}
	delete(r.byAppID, rec.AppID)
	rec.AppID = newAppID
	rec.LifecycleState = orgLifecycleActive
	rec.LifecycleRevision++
	rec.SessionValidAfter = nextJWTSecond(now)
	rec.DeletedAt = nil
	rec.DeletedByHMAC = nil
	rec.DeleteReason = ""
	rec.RecoveryExpiresAt = nil
	r.byAppID[newAppID] = rec
	return cloneOrgRecord(rec), nil
}

func validateOrgScheduleDeleteInput(tenantID, tombstoneAppID string, expectedRevision int64, now, recoveryExpiresAt time.Time, actorHMAC []byte, reason string) error {
	reason = strings.TrimSpace(reason)
	recovery := recoveryExpiresAt.Sub(now)
	if tenantID == "" || tenantID != sanitizeSlug(tenantID) || !validAppID.MatchString(tombstoneAppID) ||
		expectedRevision < 1 || now.IsZero() || len(actorHMAC) != sha256.Size ||
		len(reason) < 8 || len(reason) > 500 || recovery < 24*time.Hour || recovery > 90*24*time.Hour {
		return errors.New("invalid organization scheduled-deletion input")
	}
	return nil
}

// Gateway JWT iat is encoded at whole-second precision. Lifecycle mutations
// therefore invalidate sessions at the next whole second: credentials issued
// in the mutation's second remain stale, while credentials minted after the
// threshold compare without a nanosecond precision mismatch.
func nextJWTSecond(now time.Time) time.Time {
	return now.UTC().Truncate(time.Second).Add(time.Second)
}

// UpdatePolicyRoles replaces the durable role state for one provisioned org.
// The caller compiles the candidate before invoking this method.
func (r *OrgRegistry) UpdatePolicyRoles(ctx context.Context, tenantID string, roles []policy.Role) error {
	policyYAML, err := encodePolicyRoles(tenantID, roles)
	if err != nil {
		return err
	}
	normalized, err := decodePolicyRoles(ctx, tenantID, policyYAML)
	if err != nil {
		return err
	}
	if r.db != nil {
		result, err := r.db.ExecContext(ctx,
			`UPDATE demo.org_registry SET policy_roles = $1 WHERE tenant_id = $2`,
			policyYAML, tenantID)
		if err != nil {
			return err
		}
		updated, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if updated != 1 {
			return fmt.Errorf("organization %q not found", tenantID)
		}
		return nil
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	rec, ok := r.byTenant[tenantID]
	if !ok {
		return fmt.Errorf("organization %q not found", tenantID)
	}
	rec.PolicyRoles = normalized
	return nil
}

// ---------------------------------------------------------------------------
// RefreshStore — PG-backed with in-memory fallback
// ---------------------------------------------------------------------------

// refreshEntry stores metadata for an issued refresh token.
type refreshEntry struct {
	AppID      string
	Email      string
	Roles      []string
	TenantID   string
	DeviceID   string
	FamilyID   string
	Generation int64
	ConsumedAt *time.Time
	RevokedAt  *time.Time
	ExpiresAt  time.Time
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
	if db == nil {
		return NewRefreshStore()
	}
	return &RefreshStore{db: db}
}

// Store saves a refresh-token digest and returns the bearer credential. Raw
// refresh tokens never enter persistent storage or the in-memory lookup map.
func (s *RefreshStore) Store(appID, email, tenantID, deviceID string, roles []string) (string, error) {
	return s.StoreContext(context.Background(), appID, email, tenantID, deviceID, roles)
}

// StoreContext issues a refresh credential while honoring request cancellation.
func (s *RefreshStore) StoreContext(ctx context.Context, appID, email, tenantID, deviceID string, roles []string) (string, error) {
	if s == nil {
		return "", errors.New("refresh token store is unavailable")
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if appID == "" || tenantID == "" || !validDeviceID.MatchString(deviceID) {
		return "", errors.New("invalid refresh token scope")
	}
	token, digest, err := newRefreshToken()
	if err != nil {
		return "", err
	}
	familyID := uuid.NewString()
	expiresAt := time.Now().Add(7 * 24 * time.Hour)

	if s.db != nil {
		rolesJSON, err := json.Marshal(roles)
		if err != nil {
			return "", fmt.Errorf("marshal refresh token roles: %w", err)
		}
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			return "", fmt.Errorf("store refresh token: begin: %w", err)
		}
		defer func() { _ = tx.Rollback() }()
		if err := lockActiveFleetDevice(ctx, tx, tenantID, deviceID); err != nil {
			return "", err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO demo.refresh_tokens
			(token, app_id, email, tenant_id, device_id, family_id, generation, roles, expires_at)
			VALUES ($1, $2, $3, $4, $5, $6, 0, $7, $8)`,
			digest, appID, email, tenantID, deviceID, familyID, rolesJSON, expiresAt); err != nil {
			return "", fmt.Errorf("store refresh token: %w", err)
		}
		if err := tx.Commit(); err != nil {
			return "", fmt.Errorf("store refresh token: commit: %w", err)
		}
		return token, nil
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if s.entries == nil {
		s.entries = make(map[string]*refreshEntry)
	}
	s.entries[digest] = &refreshEntry{
		AppID:     appID,
		Email:     email,
		Roles:     append([]string(nil), roles...),
		TenantID:  tenantID,
		DeviceID:  deviceID,
		FamilyID:  familyID,
		ExpiresAt: expiresAt,
	}
	return token, nil
}

// Rotate validates a refresh token and atomically replaces it with the next
// generation. Consumed rows remain as replay markers until they expire.
func (s *RefreshStore) Rotate(ctx context.Context, token, appID, deviceID string) (*refreshEntry, string, error) {
	if s == nil {
		return nil, "", errors.New("refresh token store is unavailable")
	}
	if ctx == nil {
		return nil, "", errors.New("refresh token context is required")
	}
	if err := ctx.Err(); err != nil {
		return nil, "", err
	}
	if token == "" || len(token) > 512 || appID == "" || !validDeviceID.MatchString(deviceID) {
		return nil, "", errInvalidRefreshToken
	}
	if s.db != nil {
		return s.rotatePG(ctx, token, appID, deviceID)
	}
	return s.rotateMem(ctx, token, appID, deviceID)
}

// RevokeDevice disables every refresh-token family belonging to one enrolled
// device. Legacy family-less enrollment rows are matched by their opaque device
// subject; legacy human sessions remain unbound and are not guessed.
func (s *RefreshStore) RevokeDevice(ctx context.Context, tenantID, deviceID string) error {
	if s == nil {
		return errors.New("refresh token store is unavailable")
	}
	if ctx == nil {
		return errors.New("refresh token context is required")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if tenantID == "" || !validDeviceID.MatchString(deviceID) {
		return errors.New("invalid refresh token device scope")
	}
	now := time.Now()
	if s.db != nil {
		return revokeRefreshDevicePG(ctx, s.db, tenantID, deviceID, now)
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	families := make(map[string]struct{})
	for _, entry := range s.entries {
		if refreshEntryBelongsToDevice(entry, tenantID, deviceID) && entry.FamilyID != "" {
			families[entry.FamilyID] = struct{}{}
		}
	}
	for _, entry := range s.entries {
		_, familyMatch := families[entry.FamilyID]
		if entry.TenantID == tenantID && (refreshEntryBelongsToDevice(entry, tenantID, deviceID) || familyMatch) && entry.RevokedAt == nil {
			revokedAt := now
			entry.RevokedAt = &revokedAt
		}
	}
	return nil
}

func revokeRefreshDevicePG(ctx context.Context, exec sqlContextExecer, tenantID, deviceID string, now time.Time) error {
	legacySubject := deviceSubject(tenantID, deviceID)
	_, err := exec.ExecContext(ctx, `WITH target_families AS (
		SELECT DISTINCT family_id FROM demo.refresh_tokens
		WHERE tenant_id = $2
		  AND (device_id = $3 OR (device_id IS NULL AND email = $4))
		  AND family_id IS NOT NULL
	)
	UPDATE demo.refresh_tokens AS token
	SET revoked_at = COALESCE(token.revoked_at, $1)
	WHERE token.tenant_id = $2
	  AND (token.device_id = $3
	       OR (token.device_id IS NULL AND token.email = $4)
	       OR token.family_id IN (SELECT family_id FROM target_families))`,
		now, tenantID, deviceID, legacySubject)
	if err != nil {
		return fmt.Errorf("revoke device refresh families: %w", err)
	}
	return nil
}

func (s *RefreshStore) rotatePG(ctx context.Context, token, appID, deviceID string) (*refreshEntry, string, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, "", fmt.Errorf("rotate refresh token: begin: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	// Read once without a row lock to discover the immutable family. The
	// transaction-level advisory lock makes rotations and replay revocations for
	// that family serialize before we lock and re-read the presented row.
	preview, storedToken, err := findPGRefreshToken(ctx, tx, token, appID, deviceID, false)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, "", errInvalidRefreshToken
		}
		return nil, "", fmt.Errorf("rotate refresh token: lookup: %w", err)
	}
	if err := lockActiveFleetDevice(ctx, tx, preview.TenantID, deviceID); err != nil {
		if errors.Is(err, errDeviceRevoked) {
			return nil, "", errInvalidRefreshToken
		}
		return nil, "", fmt.Errorf("rotate refresh token: active device lock: %w", err)
	}
	if preview.FamilyID != "" {
		if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, preview.FamilyID); err != nil {
			return nil, "", fmt.Errorf("rotate refresh token: family lock: %w", err)
		}
	}

	e, err := readPGRefreshToken(ctx, tx, storedToken, appID, deviceID, true)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, "", errInvalidRefreshToken
		}
		return nil, "", fmt.Errorf("rotate refresh token: lock: %w", err)
	}
	now := time.Now()
	if !e.ExpiresAt.After(now) {
		return nil, "", errRefreshTokenExpired
	}
	if !refreshEntryMatchesDevice(e, deviceID) {
		return nil, "", errInvalidRefreshToken
	}
	if e.RevokedAt != nil {
		return nil, "", errInvalidRefreshToken
	}
	if e.ConsumedAt != nil {
		if err := revokePGRefreshFamily(ctx, tx, e, storedToken, now); err != nil {
			return nil, "", fmt.Errorf("rotate refresh token: revoke replayed family: %w", err)
		}
		if err := tx.Commit(); err != nil {
			return nil, "", fmt.Errorf("rotate refresh token: commit replay revocation: %w", err)
		}
		return nil, "", errRefreshTokenReplay
	}

	replacement, replacementDigest, err := newRefreshToken()
	if err != nil {
		return nil, "", err
	}
	familyID := e.FamilyID
	if familyID == "" {
		familyID = uuid.NewString()
	}
	replacementExpiry := now.Add(7 * 24 * time.Hour)
	rolesJSON, err := json.Marshal(e.Roles)
	if err != nil {
		return nil, "", fmt.Errorf("rotate refresh token: marshal roles: %w", err)
	}
	result, err := tx.ExecContext(ctx, `UPDATE demo.refresh_tokens
		SET family_id = $1, consumed_at = $2
		WHERE token = $3 AND consumed_at IS NULL AND revoked_at IS NULL`, familyID, now, storedToken)
	if err != nil {
		return nil, "", fmt.Errorf("rotate refresh token: consume: %w", err)
	}
	if affected, err := result.RowsAffected(); err != nil || affected != 1 {
		if err != nil {
			return nil, "", fmt.Errorf("rotate refresh token: consume result: %w", err)
		}
		return nil, "", errInvalidRefreshToken
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO demo.refresh_tokens
		(token, app_id, email, tenant_id, device_id, family_id, generation, roles, expires_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
		replacementDigest, e.AppID, e.Email, e.TenantID, deviceID, familyID, e.Generation+1, rolesJSON, replacementExpiry); err != nil {
		return nil, "", fmt.Errorf("rotate refresh token: issue replacement: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return nil, "", fmt.Errorf("rotate refresh token: commit: %w", err)
	}
	e.FamilyID = familyID
	e.DeviceID = deviceID
	e.ConsumedAt = &now
	return cloneRefreshEntry(e), replacement, nil
}

func lockActiveFleetDevice(ctx context.Context, tx *sql.Tx, tenantID, deviceID string) error {
	var revokedAt sql.NullTime
	err := tx.QueryRowContext(ctx, `SELECT revoked_at FROM demo.fleet_devices
		WHERE tenant_id = $1 AND device_id = $2
		FOR SHARE`, tenantID, deviceID).Scan(&revokedAt)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && revokedAt.Valid) {
		return errDeviceRevoked
	}
	if err != nil {
		return fmt.Errorf("lock active fleet device: %w", err)
	}
	return nil
}

func findPGRefreshToken(ctx context.Context, tx *sql.Tx, token, appID, deviceID string, forUpdate bool) (*refreshEntry, string, error) {
	digest := refreshTokenDigest(token)
	e, err := readPGRefreshToken(ctx, tx, digest, appID, deviceID, forUpdate)
	if err == nil {
		return e, digest, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return nil, "", err
	}
	// Builds before digest storage persisted the raw UUID. Rotate those rows once
	// so an upgrade does not log out every enrolled client.
	e, err = readPGRefreshToken(ctx, tx, token, appID, deviceID, forUpdate)
	if err != nil {
		return nil, "", err
	}
	return e, token, nil
}

func readPGRefreshToken(ctx context.Context, tx *sql.Tx, storedToken, appID, deviceID string, forUpdate bool) (*refreshEntry, error) {
	var e refreshEntry
	var rolesJSON []byte
	var consumedAt, revokedAt sql.NullTime
	query := `SELECT app_id, email, tenant_id, COALESCE(device_id, ''),
		COALESCE(family_id, ''), generation, consumed_at, revoked_at, roles, expires_at
		FROM demo.refresh_tokens
		WHERE token = $1 AND app_id = $2 AND (device_id = $3 OR device_id IS NULL)
		`
	if forUpdate {
		query += `FOR UPDATE`
	}
	err := tx.QueryRowContext(ctx, query, storedToken, appID, deviceID).Scan(
		&e.AppID, &e.Email, &e.TenantID, &e.DeviceID, &e.FamilyID, &e.Generation,
		&consumedAt, &revokedAt, &rolesJSON, &e.ExpiresAt,
	)
	if err != nil {
		return nil, err
	}
	if consumedAt.Valid {
		e.ConsumedAt = &consumedAt.Time
	}
	if revokedAt.Valid {
		e.RevokedAt = &revokedAt.Time
	}
	if err := json.Unmarshal(rolesJSON, &e.Roles); err != nil {
		return nil, fmt.Errorf("decode refresh token roles: %w", err)
	}
	return &e, nil
}

func revokePGRefreshFamily(ctx context.Context, tx *sql.Tx, e *refreshEntry, storedToken string, now time.Time) error {
	if e.FamilyID == "" {
		e.FamilyID = uuid.NewString()
		_, err := tx.ExecContext(ctx, `UPDATE demo.refresh_tokens
			SET family_id = $1, revoked_at = $2 WHERE token = $3`, e.FamilyID, now, storedToken)
		return err
	}
	_, err := tx.ExecContext(ctx, `UPDATE demo.refresh_tokens
		SET revoked_at = COALESCE(revoked_at, $1) WHERE family_id = $2`, now, e.FamilyID)
	return err
}

func (s *RefreshStore) rotateMem(ctx context.Context, token, appID, deviceID string) (*refreshEntry, string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, "", err
	}
	digest := refreshTokenDigest(token)
	e, ok := s.entries[digest]
	if !ok {
		// Preserve one-time compatibility with an in-memory store populated by an
		// older build during a rolling code update.
		e, ok = s.entries[token]
		digest = token
	}
	if !ok {
		return nil, "", errInvalidRefreshToken
	}
	if e.AppID != appID {
		return nil, "", errInvalidRefreshToken
	}
	if !refreshEntryMatchesDevice(e, deviceID) {
		return nil, "", errInvalidRefreshToken
	}
	now := time.Now()
	if !e.ExpiresAt.After(now) {
		delete(s.entries, digest)
		return nil, "", errRefreshTokenExpired
	}
	if e.RevokedAt != nil {
		return nil, "", errInvalidRefreshToken
	}
	if e.ConsumedAt != nil {
		if e.FamilyID == "" {
			e.FamilyID = uuid.NewString()
		}
		revokeRefreshFamilyMem(s.entries, e.FamilyID, now)
		return nil, "", errRefreshTokenReplay
	}

	replacement, replacementDigest, err := newRefreshToken()
	if err != nil {
		return nil, "", err
	}
	if e.FamilyID == "" {
		e.FamilyID = uuid.NewString()
	}
	e.ConsumedAt = &now
	s.entries[replacementDigest] = &refreshEntry{
		AppID:      e.AppID,
		Email:      e.Email,
		Roles:      append([]string(nil), e.Roles...),
		TenantID:   e.TenantID,
		DeviceID:   deviceID,
		FamilyID:   e.FamilyID,
		Generation: e.Generation + 1,
		ExpiresAt:  now.Add(7 * 24 * time.Hour),
	}
	return cloneRefreshEntry(e), replacement, nil
}

func revokeRefreshFamilyMem(entries map[string]*refreshEntry, familyID string, now time.Time) {
	for _, candidate := range entries {
		if candidate.FamilyID == familyID && candidate.RevokedAt == nil {
			revokedAt := now
			candidate.RevokedAt = &revokedAt
		}
	}
}

func newRefreshToken() (string, string, error) {
	tokenBytes := make([]byte, 32)
	if _, err := rand.Read(tokenBytes); err != nil {
		return "", "", fmt.Errorf("generate refresh token: %w", err)
	}
	token := base64.RawURLEncoding.EncodeToString(tokenBytes)
	return token, refreshTokenDigest(token), nil
}

func cloneRefreshEntry(entry *refreshEntry) *refreshEntry {
	if entry == nil {
		return nil
	}
	cloned := *entry
	cloned.Roles = append([]string(nil), entry.Roles...)
	if entry.ConsumedAt != nil {
		consumedAt := *entry.ConsumedAt
		cloned.ConsumedAt = &consumedAt
	}
	if entry.RevokedAt != nil {
		revokedAt := *entry.RevokedAt
		cloned.RevokedAt = &revokedAt
	}
	return &cloned
}

func refreshEntryBelongsToDevice(entry *refreshEntry, tenantID, deviceID string) bool {
	if entry == nil || entry.TenantID != tenantID {
		return false
	}
	if entry.DeviceID != "" {
		return entry.DeviceID == deviceID
	}
	return entry.Email == deviceSubject(tenantID, deviceID)
}

func refreshEntryMatchesDevice(e *refreshEntry, deviceID string) bool {
	if e == nil || !validDeviceID.MatchString(deviceID) {
		return false
	}
	if e.DeviceID != "" {
		return e.DeviceID == deviceID
	}
	// Upgrade compatibility for refresh rows issued before device_id was
	// persisted. Only opaque enrollment subjects can be rebound safely; legacy
	// human sessions must authenticate again instead of choosing a device.
	return strings.HasPrefix(e.Email, "device:") && e.Email == deviceSubject(e.TenantID, deviceID)
}

func refreshTokenDigest(token string) string {
	digest := sha256.Sum256([]byte(token))
	return "sha256:" + base64.RawURLEncoding.EncodeToString(digest[:])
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
const (
	tokenUseAccess         = "access"
	tokenUseClientExchange = "client_exchange"
	policyFailOpenClaim    = "policy_fail_open"
)

func (s *OrgTokenSigner) Sign(sub, tenantID string, roles []string) (string, error) {
	return s.SignForAuthSource(sub, tenantID, roles, authSourceBuiltin)
}

// SignForAuthSource creates a browser session bound to the authentication
// provider that established the administrator identity. Downstream
// authorization must compare this claim with the organization record instead
// of treating an equal email address as proof that providers own each other.
func (s *OrgTokenSigner) SignForAuthSource(sub, tenantID string, roles []string, authSource string) (string, error) {
	if authSource != authSourceBuiltin && authSource != authSourceFirebase && authSource != authSourceNative {
		return "", errors.New("invalid token authentication source")
	}
	return s.sign(sub, tenantID, roles, tokenUseAccess, "", "", authSource, time.Hour)
}

// SignDevice creates an access token bound to one enrolled client device.
func (s *OrgTokenSigner) SignDevice(sub, tenantID string, roles []string, deviceID string) (string, error) {
	return s.signDevice(sub, tenantID, roles, deviceID, "")
}

// SignDeviceWithPosture creates a legacy-generation device token that also
// carries the tenant's authenticated fail-safe posture independently of the
// full policy bundle.
func (s *OrgTokenSigner) SignDeviceWithPosture(sub, tenantID string, roles []string, deviceID string, failOpen bool) (string, error) {
	return s.signDeviceWithPosture(sub, tenantID, roles, deviceID, "", failOpen)
}

// SignDeviceWithCredential creates a device token bound to one concrete
// enrollment generation. A later enrollment replaces the stored credential ID,
// making every token from the prior generation unusable even though the stable
// device ID is retained.
func (s *OrgTokenSigner) SignDeviceWithCredential(sub, tenantID string, roles []string, deviceID, credentialID string) (string, error) {
	if !isIssuedDeviceCredentialID(credentialID) {
		return "", errors.New("invalid device credential scope")
	}
	return s.signDevice(sub, tenantID, roles, deviceID, credentialID)
}

// SignDeviceWithCredentialAndPosture binds the tenant's fail-safe posture to
// the signed device session. The desktop can authenticate this small claim even
// when its first full policy bundle uses an unreadable future schema.
func (s *OrgTokenSigner) SignDeviceWithCredentialAndPosture(sub, tenantID string, roles []string, deviceID, credentialID string, failOpen bool) (string, error) {
	if !isIssuedDeviceCredentialID(credentialID) {
		return "", errors.New("invalid device credential scope")
	}
	return s.signDeviceWithPosture(sub, tenantID, roles, deviceID, credentialID, failOpen)
}

func (s *OrgTokenSigner) signDevice(sub, tenantID string, roles []string, deviceID, credentialID string) (string, error) {
	if !validDeviceID.MatchString(deviceID) {
		return "", errors.New("invalid device token scope")
	}
	return s.sign(sub, tenantID, roles, tokenUseAccess, deviceID, credentialID, authSourceBuiltin, time.Hour)
}

func (s *OrgTokenSigner) signDeviceWithPosture(sub, tenantID string, roles []string, deviceID, credentialID string, failOpen bool) (string, error) {
	if !validDeviceID.MatchString(deviceID) {
		return "", errors.New("invalid device token scope")
	}
	return s.signClaims(sub, tenantID, roles, tokenUseAccess, deviceID, credentialID, authSourceBuiltin, time.Hour, &failOpen)
}

// SignClientExchange creates a short-lived token that can be exchanged for a
// device-bound client session but cannot authorize normal client/admin APIs.
func (s *OrgTokenSigner) SignClientExchange(sub, tenantID string, roles []string) (string, error) {
	return s.SignClientExchangeForAuthSource(sub, tenantID, roles, authSourceBuiltin)
}

// SignClientExchangeForAuthSource creates a short-lived desktop exchange token
// with the same provider binding as its browser session.
func (s *OrgTokenSigner) SignClientExchangeForAuthSource(sub, tenantID string, roles []string, authSource string) (string, error) {
	if authSource != authSourceBuiltin && authSource != authSourceNative {
		return "", errors.New("invalid client exchange authentication source")
	}
	return s.sign(sub, tenantID, roles, tokenUseClientExchange, "", "", authSource, 5*time.Minute)
}

func (s *OrgTokenSigner) sign(sub, tenantID string, roles []string, tokenUse, deviceID, credentialID, authSource string, lifetime time.Duration) (string, error) {
	return s.signClaims(sub, tenantID, roles, tokenUse, deviceID, credentialID, authSource, lifetime, nil)
}

func (s *OrgTokenSigner) signClaims(sub, tenantID string, roles []string, tokenUse, deviceID, credentialID, authSource string, lifetime time.Duration, failOpen *bool) (string, error) {
	now := time.Now()
	claims := jwtv5.MapClaims{
		"iss":         "wcf-gateway",
		"sub":         sub,
		"email":       sub,
		"aud":         "aifw://" + tenantID,
		"roles":       roles,
		"token_use":   tokenUse,
		"auth_source": authSource,
		"iat":         now.Unix(),
		"nbf":         now.Unix(),
		"exp":         now.Add(lifetime).Unix(),
		"jti":         uuid.New().String(),
	}
	if deviceID != "" {
		claims["device_id"] = deviceID
	}
	if credentialID != "" {
		claims[deviceCredentialClaim] = credentialID
	}
	if failOpen != nil {
		claims[policyFailOpenClaim] = *failOpen
	}
	tok := jwtv5.NewWithClaims(jwtv5.SigningMethodEdDSA, claims)
	tok.Header["kid"] = s.kid
	return tok.SignedString(s.priv)
}

// SignPayload signs arbitrary bytes with the Ed25519 private key.
func (s *OrgTokenSigner) SignPayload(data []byte) []byte {
	return ed25519.Sign(s.priv, data)
}

// VerifyPayload verifies bytes against the active gateway key. keyID is part
// of the check so proofs cannot be relabeled as having come from another key.
func (s *OrgTokenSigner) VerifyPayload(keyID string, data, signature []byte) bool {
	return s != nil && keyID == s.kid && ed25519.Verify(s.pub, data, signature)
}

// KeyID identifies the active Ed25519 signing key published by JWKS.
func (s *OrgTokenSigner) KeyID() string {
	return s.kid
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
				"alg": "EdDSA",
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
