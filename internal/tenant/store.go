package tenant

import "context"

// Store is the read-only tenant directory interface used by the identity layer.
type Store interface {
	// Get returns the tenant with the given ID or ErrTenantNotFound.
	Get(ctx context.Context, tenantID string) (*Tenant, error)
	// List returns all tenants (order unspecified).
	List(ctx context.Context) ([]*Tenant, error)
	// ByIssuer returns every tenant whose Issuers list contains iss.
	// Callers MUST treat len>1 as ambiguous and fail closed.
	ByIssuer(ctx context.Context, iss string) ([]*Tenant, error)
}
