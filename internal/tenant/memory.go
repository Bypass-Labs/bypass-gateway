package tenant

import (
	"context"
	"fmt"
	"sync"
)

// MemoryStore is a thread-safe in-memory implementation of Store.
// It is constructed from a slice of tenants and supports dynamic
// create-only insertion via Create plus replacement via Upsert.
type MemoryStore struct {
	mu       sync.RWMutex
	byID     map[string]*Tenant
	byIssuer map[string][]*Tenant
	all      []*Tenant
}

// NewMemoryStore validates each tenant, detects duplicate IDs, and
// pre-builds the issuer index.
func NewMemoryStore(ts []*Tenant) (*MemoryStore, error) {
	s := &MemoryStore{
		byID:     make(map[string]*Tenant, len(ts)),
		byIssuer: make(map[string][]*Tenant),
		all:      make([]*Tenant, 0, len(ts)),
	}
	for _, t := range ts {
		if t == nil {
			return nil, fmt.Errorf("%w: nil tenant", ErrInvalidTenant)
		}
		if err := t.Validate(); err != nil {
			return nil, err
		}
		if _, dup := s.byID[t.ID]; dup {
			return nil, fmt.Errorf("%w: %q", ErrDuplicateTenant, t.ID)
		}
		s.byID[t.ID] = t
		s.all = append(s.all, t)
		for _, iss := range t.Issuers {
			s.byIssuer[iss] = append(s.byIssuer[iss], t)
		}
	}
	return s, nil
}

// Get implements Store.
func (s *MemoryStore) Get(ctx context.Context, tenantID string) (*Tenant, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	t, ok := s.byID[tenantID]
	if !ok {
		return nil, ErrTenantNotFound
	}
	return t, nil
}

// List implements Store.
func (s *MemoryStore) List(ctx context.Context) ([]*Tenant, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]*Tenant, len(s.all))
	copy(out, s.all)
	return out, nil
}

// ByIssuer implements Store. A non-nil empty slice is returned when no tenant matches.
func (s *MemoryStore) ByIssuer(ctx context.Context, iss string) ([]*Tenant, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	got := s.byIssuer[iss]
	if len(got) == 0 {
		return nil, nil
	}
	out := make([]*Tenant, len(got))
	copy(out, got)
	return out, nil
}

// Create validates the tenant and inserts it only when its ID is absent.
func (s *MemoryStore) Create(t *Tenant) error {
	_, created, err := s.InsertIfAbsent(t)
	if err != nil {
		return err
	}
	if !created {
		return fmt.Errorf("%w: %q", ErrDuplicateTenant, t.ID)
	}
	return nil
}

// InsertIfAbsent validates the tenant and atomically inserts it only when its
// ID is absent. When the tenant already exists, the stored entry is returned so
// callers can safely inspect the exact conflicting value without a second
// lookup that could observe a later replacement.
func (s *MemoryStore) InsertIfAbsent(t *Tenant) (*Tenant, bool, error) {
	if t == nil {
		return nil, false, fmt.Errorf("%w: nil tenant", ErrInvalidTenant)
	}
	if err := t.Validate(); err != nil {
		return nil, false, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	if existing, exists := s.byID[t.ID]; exists {
		return existing, false, nil
	}
	s.all = append(s.all, t)
	s.byID[t.ID] = t
	for _, iss := range t.Issuers {
		s.byIssuer[iss] = append(s.byIssuer[iss], t)
	}
	return t, true, nil
}

// Upsert validates the tenant and inserts or replaces it in the store.
// If a tenant with the same ID already exists, its old issuer index
// entries are removed before the new ones are added.
func (s *MemoryStore) Upsert(t *Tenant) error {
	if t == nil {
		return fmt.Errorf("%w: nil tenant", ErrInvalidTenant)
	}
	if err := t.Validate(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	// Remove old issuer entries if replacing.
	if old, exists := s.byID[t.ID]; exists {
		for _, iss := range old.Issuers {
			s.removeIssuerLocked(iss, old.ID)
		}
		// Replace in all slice.
		for i, a := range s.all {
			if a.ID == t.ID {
				s.all[i] = t
				break
			}
		}
	} else {
		s.all = append(s.all, t)
	}

	s.byID[t.ID] = t
	for _, iss := range t.Issuers {
		s.byIssuer[iss] = append(s.byIssuer[iss], t)
	}
	return nil
}

// Remove evicts one tenant from the primary and issuer indexes. It returns
// false when the tenant was already absent, making lifecycle cache eviction
// safe to retry after a committed database transaction.
func (s *MemoryStore) Remove(ctx context.Context, tenantID string) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return false, err
	}
	current, exists := s.byID[tenantID]
	if !exists {
		return false, nil
	}
	for _, iss := range current.Issuers {
		s.removeIssuerLocked(iss, tenantID)
	}
	delete(s.byID, tenantID)
	for i, candidate := range s.all {
		if candidate.ID == tenantID {
			s.all = append(s.all[:i], s.all[i+1:]...)
			break
		}
	}
	return true, nil
}

// removeIssuerLocked removes the tenant with the given ID from the issuer
// index entry for iss. Must be called with s.mu held.
func (s *MemoryStore) removeIssuerLocked(iss, tenantID string) {
	ts := s.byIssuer[iss]
	for i, t := range ts {
		if t.ID == tenantID {
			s.byIssuer[iss] = append(ts[:i], ts[i+1:]...)
			break
		}
	}
	if len(s.byIssuer[iss]) == 0 {
		delete(s.byIssuer, iss)
	}
}
