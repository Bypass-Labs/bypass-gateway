// Package memstore is an in-memory implementation of store.Store. It
// exists so unit tests and lightweight local dev can exercise the
// same conformance suite as pgstore without a Postgres dependency.
package memstore

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"sort"
	"sync"
	"time"

	"github.com/aifw/aifw/internal/store"
	"github.com/aifw/aifw/internal/tenant"
)

// MemStore is a thread-safe in-memory Store.
type MemStore struct {
	mu       sync.RWMutex
	tenants  map[string]*tenant.Tenant
	apikeys  map[string]map[string]*store.APIKeyRow // tenant -> id -> row
	roles    []store.RoleVersionRow
	liveRole string
	catalogs []store.CatalogVersionRow
	seed     store.SeedState
	audit    []store.AdminAuditEvent
	salts    map[string][]byte
	shredded map[string]bool
	now      func() time.Time
}

// New returns an empty MemStore. The optional nowFn defaults to time.Now.
func New(nowFn func() time.Time) *MemStore {
	if nowFn == nil {
		nowFn = time.Now
	}
	return &MemStore{
		tenants:  make(map[string]*tenant.Tenant),
		apikeys:  make(map[string]map[string]*store.APIKeyRow),
		salts:    make(map[string][]byte),
		shredded: make(map[string]bool),
		now:      nowFn,
	}
}

func (m *MemStore) Ping(ctx context.Context) error { return ctx.Err() }
func (m *MemStore) Close() error                   { return nil }

// --- Tenants ---

func (m *MemStore) GetTenant(ctx context.Context, id string) (*tenant.Tenant, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	t, ok := m.tenants[id]
	if !ok {
		return nil, store.ErrNotFound
	}
	return copyTenant(t), nil
}

// copyTenant returns a deep copy so callers cannot mutate shared state and get a
// stable snapshot — fields like APIKeys are slices mutated under the write lock
// by CreateAPIKey/RevokeAPIKey, so leaking the live pointer is a data race.
func copyTenant(t *tenant.Tenant) *tenant.Tenant {
	c := *t
	c.Issuers = append([]string(nil), t.Issuers...)
	c.RoleAllowlist = append([]string(nil), t.RoleAllowlist...)
	c.AllowedAlgs = append([]string(nil), t.AllowedAlgs...)
	c.JWKSURLs = append([]string(nil), t.JWKSURLs...)
	c.JWKSPins = append([]tenant.JWKSPin(nil), t.JWKSPins...)
	c.Apps = append([]tenant.App(nil), t.Apps...)
	c.APIKeys = append([]tenant.APIKey(nil), t.APIKeys...)
	return &c
}

func (m *MemStore) ListTenants(ctx context.Context) ([]*tenant.Tenant, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]*tenant.Tenant, 0, len(m.tenants))
	for _, t := range m.tenants {
		out = append(out, copyTenant(t)) // deep-copy: never leak live pointers
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func (m *MemStore) TenantsByIssuer(ctx context.Context, iss string) ([]*tenant.Tenant, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []*tenant.Tenant
	for _, t := range m.tenants {
		for _, i := range t.Issuers {
			if i == iss {
				out = append(out, copyTenant(t)) // deep-copy: never leak live pointers
				break
			}
		}
	}
	return out, nil
}

func (m *MemStore) UpsertTenant(ctx context.Context, t *tenant.Tenant, actorHMAC []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if t == nil {
		return fmt.Errorf("memstore: nil tenant")
	}
	if err := t.Validate(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	clone := *t
	// Preserve API keys across upsert.
	if existing, ok := m.tenants[t.ID]; ok {
		clone.APIKeys = existing.APIKeys
	}
	m.tenants[t.ID] = &clone
	if _, ok := m.apikeys[t.ID]; !ok {
		m.apikeys[t.ID] = make(map[string]*store.APIKeyRow)
	}
	if _, ok := m.salts[t.ID]; !ok {
		salt := make([]byte, 32)
		_, _ = rand.Read(salt)
		m.salts[t.ID] = salt
	}
	return nil
}

func (m *MemStore) DeleteTenant(ctx context.Context, id string, actorHMAC []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.tenants[id]; !ok {
		return store.ErrNotFound
	}
	delete(m.tenants, id)
	delete(m.apikeys, id)
	delete(m.salts, id)
	delete(m.shredded, id)
	return nil
}

// --- API keys ---

func (m *MemStore) CreateAPIKey(ctx context.Context, in store.CreateAPIKeyInput) (store.CreateAPIKeyResult, error) {
	if err := ctx.Err(); err != nil {
		return store.CreateAPIKeyResult{}, err
	}
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return store.CreateAPIKeyResult{}, err
	}
	body := base64.RawURLEncoding.EncodeToString(raw[:])
	plaintext := []byte("aifw_" + body)
	sum := sha256.Sum256(plaintext)
	prefix := string(plaintext[:8])
	id := newID()

	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.tenants[in.TenantID]; !ok {
		return store.CreateAPIKeyResult{}, store.ErrNotFound
	}
	row := &store.APIKeyRow{
		Key: tenant.APIKey{
			ID:         id,
			HashSHA256: hex.EncodeToString(sum[:]),
			Sub:        in.Sub,
			Roles:      append([]string(nil), in.Roles...),
			Attributes: copyAttrs(in.Attributes),
		},
		Prefix:        prefix,
		ExpiresAt:     in.ExpiresAt,
		CreatedAt:     m.now(),
		CreatedByHMAC: append([]byte(nil), in.ActorHMAC...),
	}
	m.apikeys[in.TenantID][id] = row
	// Mirror into t.APIKeys so the identity layer's slice sees the key.
	t := m.tenants[in.TenantID]
	t.APIKeys = append(t.APIKeys, row.Key)
	return store.CreateAPIKeyResult{
		ID:        id,
		Prefix:    prefix,
		Plaintext: plaintext,
		ExpiresAt: in.ExpiresAt,
	}, nil
}

// ImportSeedAPIKey inserts a pre-hashed API key from a seed YAML. The
// caller supplies the SHA-256 hex hash; the plaintext is never provided
// to the store and is never stored. Calls are idempotent: re-importing
// the same (tenant, id) is a no-op.
func (m *MemStore) ImportSeedAPIKey(ctx context.Context, tenantID string, k tenant.APIKey) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.tenants[tenantID]; !ok {
		return store.ErrNotFound
	}
	if _, exists := m.apikeys[tenantID][k.ID]; exists {
		return nil // idempotent
	}
	// Prefix for operator display — first 8 chars of the id (no plaintext).
	prefix := k.ID
	if len(prefix) > 8 {
		prefix = prefix[:8]
	}
	row := &store.APIKeyRow{
		Key: tenant.APIKey{
			ID:         k.ID,
			HashSHA256: k.HashSHA256,
			Sub:        k.Sub,
			Roles:      append([]string(nil), k.Roles...),
			Attributes: copyAttrs(k.Attributes),
		},
		Prefix:    prefix,
		CreatedAt: m.now(),
	}
	m.apikeys[tenantID][k.ID] = row
	t := m.tenants[tenantID]
	t.APIKeys = append(t.APIKeys, row.Key)
	return nil
}

func (m *MemStore) ListAPIKeys(ctx context.Context, tenantID string) ([]store.APIKeyRow, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	keys, ok := m.apikeys[tenantID]
	if !ok {
		return nil, nil
	}
	out := make([]store.APIKeyRow, 0, len(keys))
	for _, k := range keys {
		out = append(out, *k)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key.ID < out[j].Key.ID })
	return out, nil
}

func (m *MemStore) GetAPIKey(ctx context.Context, tenantID, id string) (*store.APIKeyRow, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	k, ok := m.apikeys[tenantID][id]
	if !ok {
		return nil, store.ErrNotFound
	}
	c := *k
	return &c, nil
}

func (m *MemStore) RevokeAPIKey(ctx context.Context, tenantID, id, reason string, actorHMAC []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	k, ok := m.apikeys[tenantID][id]
	if !ok {
		return store.ErrNotFound
	}
	now := m.now()
	k.RevokedAt = &now
	k.RevokeReason = reason
	// Remove from tenant APIKeys slice
	t := m.tenants[tenantID]
	filtered := t.APIKeys[:0]
	for _, ak := range t.APIKeys {
		if ak.ID != id {
			filtered = append(filtered, ak)
		}
	}
	t.APIKeys = filtered
	return nil
}

func (m *MemStore) LookupActiveAPIKeys(ctx context.Context, tenantID string) ([]tenant.APIKey, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	keys, ok := m.apikeys[tenantID]
	if !ok {
		return nil, nil
	}
	now := m.now()
	var out []tenant.APIKey
	for _, k := range keys {
		if k.RevokedAt != nil {
			continue
		}
		if k.ExpiresAt != nil && !k.ExpiresAt.After(now) {
			continue
		}
		out = append(out, k.Key)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func (m *MemStore) TouchAPIKeyLastUsed(ctx context.Context, tenantID, id string, at time.Time) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	k, ok := m.apikeys[tenantID][id]
	if !ok {
		return store.ErrNotFound
	}
	t := at
	k.LastUsedAt = &t
	return nil
}

// --- Roles ---

func (m *MemStore) GetLiveRoleSetYAML(ctx context.Context) ([]byte, string, error) {
	if err := ctx.Err(); err != nil {
		return nil, "", err
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.liveRole == "" {
		return nil, "", store.ErrNotFound
	}
	for _, r := range m.roles {
		if r.ID == m.liveRole {
			out := make([]byte, len(r.SpecYAML))
			copy(out, r.SpecYAML)
			return out, r.SpecSHA, nil
		}
	}
	return nil, "", store.ErrNotFound
}

func (m *MemStore) CreateRoleVersion(ctx context.Context, in store.CreateRoleVersionInput) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	sum := sha256.Sum256(in.SpecYAML)
	m.mu.Lock()
	defer m.mu.Unlock()
	id := newID()
	m.roles = append(m.roles, store.RoleVersionRow{
		ID:        id,
		TenantID:  in.TenantID,
		Name:      in.Name,
		SpecYAML:  append([]byte(nil), in.SpecYAML...),
		SpecSHA:   hex.EncodeToString(sum[:]),
		CreatedAt: m.now(),
	})
	return id, nil
}

func (m *MemStore) ListRoleVersions(ctx context.Context) ([]store.RoleVersionRow, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]store.RoleVersionRow, len(m.roles))
	copy(out, m.roles)
	return out, nil
}

func (m *MemStore) GetRoleVersion(ctx context.Context, versionID string) (*store.RoleVersionRow, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, r := range m.roles {
		if r.ID == versionID {
			c := r
			return &c, nil
		}
	}
	return nil, store.ErrNotFound
}

func (m *MemStore) PromoteRoleVersion(ctx context.Context, versionID string, actorHMAC []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := range m.roles {
		if m.roles[i].ID == versionID {
			m.roles[i].Promoted = true
			m.liveRole = versionID
			return nil
		}
	}
	return store.ErrNotFound
}

func (m *MemStore) RollbackRole(ctx context.Context, toVersionID string, actorHMAC []byte) error {
	return m.PromoteRoleVersion(ctx, toVersionID, actorHMAC)
}

// --- Catalog ---

func (m *MemStore) InsertCatalogVersion(ctx context.Context, in store.InsertCatalogVersionInput) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	id := newID()
	m.catalogs = append(m.catalogs, store.CatalogVersionRow{
		ID:        id,
		Raw:       append([]byte(nil), in.Raw...),
		SHA256:    in.SHA256Hex,
		CreatedAt: m.now(),
	})
	return id, nil
}

func (m *MemStore) GetCatalog(ctx context.Context, versionID string) (*store.CatalogVersionRow, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, c := range m.catalogs {
		if c.ID == versionID {
			cc := c
			return &cc, nil
		}
	}
	return nil, store.ErrNotFound
}

func (m *MemStore) ListCatalogVersions(ctx context.Context) ([]store.CatalogVersionRow, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]store.CatalogVersionRow, len(m.catalogs))
	copy(out, m.catalogs)
	return out, nil
}

func (m *MemStore) GetLiveCatalog(ctx context.Context) (*store.CatalogVersionRow, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	if len(m.catalogs) == 0 {
		return nil, store.ErrNotFound
	}
	c := m.catalogs[len(m.catalogs)-1]
	return &c, nil
}

// --- Seed ---

func (m *MemStore) SeedState(ctx context.Context) (store.SeedState, error) {
	if err := ctx.Err(); err != nil {
		return store.SeedState{}, err
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.seed, nil
}

func (m *MemStore) MarkSeeded(ctx context.Context, sourceHash string, actorHMAC []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.seed.Seeded && m.seed.SourceHash != sourceHash {
		return store.ErrSeeded
	}
	m.seed = store.SeedState{Seeded: true, SourceHash: sourceHash, SeededAt: m.now()}
	return nil
}

func (m *MemStore) WriteAdminAudit(ctx context.Context, evt store.AdminAuditEvent) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if evt.Ts.IsZero() {
		evt.Ts = m.now()
	}
	if evt.ID == "" {
		evt.ID = newID()
	}
	m.audit = append(m.audit, evt)
	return nil
}

// AuditLen returns the number of recorded audit events. Test helper.
func (m *MemStore) AuditLen() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.audit)
}

// --- Salts ---

func (m *MemStore) GetTenantSalt(ctx context.Context, tenantID string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.shredded[tenantID] {
		return nil, store.ErrSaltShredded
	}
	s, ok := m.salts[tenantID]
	if !ok {
		return nil, store.ErrNotFound
	}
	out := make([]byte, len(s))
	copy(out, s)
	return out, nil
}

func (m *MemStore) ShredTenantSalt(ctx context.Context, tenantID string, actorHMAC []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.salts[tenantID]; !ok {
		return store.ErrNotFound
	}
	zero := make([]byte, 32)
	m.salts[tenantID] = zero
	m.shredded[tenantID] = true
	return nil
}

// --- helpers ---

func copyAttrs(in map[string]string) map[string]string {
	if in == nil {
		return nil
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func newID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	// UUIDv4-ish (not canonical but unique enough for memstore).
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

var _ store.Store = (*MemStore)(nil)
