package tenant

import (
	"context"
	"fmt"
)

// MemoryStore is an immutable in-memory implementation of Store.
// It is constructed once from a slice of tenants and is read-only thereafter
// (cold load; hot reload is deferred to a later slice).
type MemoryStore struct {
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
	out := make([]*Tenant, len(s.all))
	copy(out, s.all)
	return out, nil
}

// ByIssuer implements Store. A non-nil empty slice is returned when no tenant matches.
func (s *MemoryStore) ByIssuer(ctx context.Context, iss string) ([]*Tenant, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	got := s.byIssuer[iss]
	if len(got) == 0 {
		return nil, nil
	}
	out := make([]*Tenant, len(got))
	copy(out, got)
	return out, nil
}
