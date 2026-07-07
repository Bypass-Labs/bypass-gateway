package catalog

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// TestCatalogLoad_UnreferenceableAttrKey_Rejected is the regression for the
// catalog/ABAC grammar divergence: an identity-attribute key the when-clause
// parser cannot reference (e.g. contains '-') must be rejected at catalog load
// with a clear error, not accepted and then fail later with an opaque parse
// error when a role references it.
func TestCatalogLoad_UnreferenceableAttrKey_Rejected(t *testing.T) {
	y := `
catalog_version: 1
tenant: acme
updated_at: 2025-01-01T00:00:00Z
updated_by: x
identity_attributes:
  - key: cost-center
    type: string
models: []
data_scopes: []
tools: []
topics: []
`
	if _, err := Load(context.Background(), strings.NewReader(y)); !errors.Is(err, ErrInvalidCatalog) {
		t.Fatalf("hyphenated attr key: got %v, want ErrInvalidCatalog", err)
	}
}

// TestCatalogLoad_ValidAttrKey_Accepted guards against over-rejection.
func TestCatalogLoad_ValidAttrKey_Accepted(t *testing.T) {
	y := `
catalog_version: 1
tenant: acme
updated_at: 2025-01-01T00:00:00Z
updated_by: x
identity_attributes:
  - key: cost_center
    type: string
models: []
data_scopes: []
tools: []
topics: []
`
	if _, err := Load(context.Background(), strings.NewReader(y)); err != nil {
		t.Fatalf("underscore attr key should load: %v", err)
	}
}
