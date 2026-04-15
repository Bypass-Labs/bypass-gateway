package catalog

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestValidate_ManyRejections(t *testing.T) {
	cases := map[string]error{
		// Missing classification:
		`
catalog_version: 1
tenant: acme
updated_at: 2025-01-01T00:00:00Z
updated_by: x
identity_attributes: []
models: []
data_scopes:
  - pattern: "a:b"
tools: []
topics: []
`: ErrInvalidCatalog,
		// Missing tenant:
		`
catalog_version: 1
tenant: ""
updated_at: 2025-01-01T00:00:00Z
updated_by: x
identity_attributes: []
models: []
data_scopes: []
tools: []
topics: []
`: ErrInvalidCatalog,
		// Duplicate model:
		`
catalog_version: 1
tenant: a
updated_at: 2025-01-01T00:00:00Z
updated_by: x
identity_attributes: []
models:
  - {id: m1, provider: p}
  - {id: m1, provider: p}
data_scopes: []
tools: []
topics: []
`: ErrDuplicateID,
		// Model missing provider:
		`
catalog_version: 1
tenant: a
updated_at: 2025-01-01T00:00:00Z
updated_by: x
identity_attributes: []
models:
  - {id: m1}
data_scopes: []
tools: []
topics: []
`: ErrInvalidCatalog,
		// attribute enum without values:
		`
catalog_version: 1
tenant: a
updated_at: 2025-01-01T00:00:00Z
updated_by: x
identity_attributes:
  - {key: k, type: enum}
models: []
data_scopes: []
tools: []
topics: []
`: ErrInvalidCatalog,
		// ordered on non-enum:
		`
catalog_version: 1
tenant: a
updated_at: 2025-01-01T00:00:00Z
updated_by: x
identity_attributes:
  - {key: k, type: string, ordered: true}
models: []
data_scopes: []
tools: []
topics: []
`: ErrInvalidCatalog,
		// tool enum arg missing values:
		`
catalog_version: 1
tenant: a
updated_at: 2025-01-01T00:00:00Z
updated_by: x
identity_attributes: []
models: []
data_scopes:
  - pattern: x
    classification: public
tools:
  - name: t
    description: d
    source: s
    arguments:
      - {name: a, type: enum, required: true}
    side_effect: read
    risk: low
    pii_exposure: none
topics: []
`: ErrInvalidCatalog,
		// non-enum with values:
		`
catalog_version: 1
tenant: a
updated_at: 2025-01-01T00:00:00Z
updated_by: x
identity_attributes: []
models: []
data_scopes:
  - pattern: x
    classification: public
tools:
  - name: t
    description: d
    source: s
    arguments:
      - {name: a, type: string, values: [x]}
    side_effect: read
    risk: low
    pii_exposure: none
topics: []
`: ErrInvalidCatalog,
		// duplicate arg:
		`
catalog_version: 1
tenant: a
updated_at: 2025-01-01T00:00:00Z
updated_by: x
identity_attributes: []
models: []
data_scopes:
  - pattern: x
    classification: public
tools:
  - name: t
    description: d
    source: s
    arguments:
      - {name: a, type: string}
      - {name: a, type: string}
    side_effect: read
    risk: low
    pii_exposure: none
topics: []
`: ErrDuplicateID,
		// tool missing risk:
		`
catalog_version: 1
tenant: a
updated_at: 2025-01-01T00:00:00Z
updated_by: x
identity_attributes: []
models: []
data_scopes:
  - pattern: x
    classification: public
tools:
  - name: t
    description: d
    source: s
    arguments: []
    side_effect: read
    pii_exposure: none
topics: []
`: ErrInvalidCatalog,
		// scope with whitespace tenant:
		`
catalog_version: 1
tenant: "has space"
updated_at: 2025-01-01T00:00:00Z
updated_by: x
identity_attributes: []
models: []
data_scopes: []
tools: []
topics: []
`: ErrInvalidCatalog,
		// duplicate scope:
		`
catalog_version: 1
tenant: a
updated_at: 2025-01-01T00:00:00Z
updated_by: x
identity_attributes: []
models: []
data_scopes:
  - pattern: "a:b"
    classification: public
  - pattern: "a:b"
    classification: public
tools: []
topics: []
`: ErrDuplicateID,
		// derived_from unknown:
		`
catalog_version: 1
tenant: a
updated_at: 2025-01-01T00:00:00Z
updated_by: x
identity_attributes: []
models: []
data_scopes:
  - pattern: "a:b"
    classification: public
    derived_from: "nonesuch"
tools: []
topics: []
`: ErrInvalidCatalog,
		// duplicate topic:
		`
catalog_version: 1
tenant: a
updated_at: 2025-01-01T00:00:00Z
updated_by: x
identity_attributes: []
models: []
data_scopes: []
tools: []
topics:
  - {id: t, description: d}
  - {id: t, description: d}
`: ErrDuplicateID,
	}
	for src, want := range cases {
		_, err := Load(context.Background(), strings.NewReader(src))
		if !errors.Is(err, want) {
			t.Errorf("want %v, got %v\n---\n%s", want, err, src)
		}
	}
}
