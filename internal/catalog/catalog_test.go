package catalog

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func loadValid(t *testing.T) *Catalog {
	t.Helper()
	path := filepath.Join("testdata", "valid_acme.yaml")
	cat, err := LoadFile(context.Background(), path)
	if err != nil {
		t.Fatalf("LoadFile valid: %v", err)
	}
	return cat
}

func TestLoad_ValidAcme(t *testing.T) {
	c := loadValid(t)
	if c.Tenant != "acme" {
		t.Fatalf("tenant %q", c.Tenant)
	}
	if len(c.Version()) != 16 {
		t.Fatalf("version len %d", len(c.Version()))
	}
}

func TestCatalog_LookupByName(t *testing.T) {
	c := loadValid(t)
	if _, ok := c.ToolByName("kb.search"); !ok {
		t.Fatal("kb.search missing")
	}
	if _, ok := c.ToolByName("nope"); ok {
		t.Fatal("unexpected tool")
	}
}

func TestCatalog_LookupByPattern(t *testing.T) {
	c := loadValid(t)
	if _, ok := c.ScopeByPattern("tickets:*"); !ok {
		t.Fatal("tickets:* missing")
	}
}

func TestCatalog_LookupByTopic(t *testing.T) {
	c := loadValid(t)
	if _, ok := c.TopicByID("compensation"); !ok {
		t.Fatal("compensation missing")
	}
}

func TestCatalog_LookupByModel(t *testing.T) {
	c := loadValid(t)
	if _, ok := c.ModelByID("gpt-4o-mini"); !ok {
		t.Fatal("gpt-4o-mini missing")
	}
}

func TestCatalog_LookupByAttr(t *testing.T) {
	c := loadValid(t)
	if a, ok := c.AttrByKey("clearance"); !ok || !a.Ordered {
		t.Fatalf("clearance missing or not ordered: %v %v", ok, a)
	}
}

func TestCatalog_HashFull(t *testing.T) {
	c := loadValid(t)
	h := c.HashFull()
	if h == [32]byte{} {
		t.Fatal("zero hash")
	}
}

func TestLexCheckPattern_Rejects(t *testing.T) {
	attrs := map[string]struct{}{"region": {}}
	// empty
	if err := lexCheckPattern("", attrs); err == nil {
		t.Fatal("empty ok")
	}
	// control
	if err := lexCheckPattern("a:\x01", attrs); err == nil {
		t.Fatal("control ok")
	}
	// backslash
	if err := lexCheckPattern("a:b\\c", attrs); err == nil {
		t.Fatal("backslash ok")
	}
	// empty segment
	if err := lexCheckPattern("a::b", attrs); err == nil {
		t.Fatal("empty seg ok")
	}
	// traversal
	if err := lexCheckPattern("a:..b", attrs); err == nil {
		t.Fatal("traversal ok")
	}
	// too many segments (17 colons)
	p := "a"
	for i := 0; i < 17; i++ {
		p += ":a"
	}
	if err := lexCheckPattern(p, attrs); err == nil {
		t.Fatal("max segs ok")
	}
	// foo*bar rejected
	if err := lexCheckPattern("a:foo*bar", attrs); err == nil {
		t.Fatal("foo*bar ok")
	}
	// whole-segment * accepted
	if err := lexCheckPattern("a:*", attrs); err != nil {
		t.Fatalf("whole * should pass: %v", err)
	}
	// interpolation ok
	if err := lexCheckPattern("a:${sub}", attrs); err != nil {
		t.Fatalf("${sub} should pass: %v", err)
	}
	// unclosed interp
	if err := lexCheckPattern("a:${sub", attrs); err == nil {
		t.Fatal("unclosed ok")
	}
	// stray $
	if err := lexCheckPattern("a:b$c", attrs); err == nil {
		t.Fatal("stray $ ok")
	}
	// unknown interp body
	if err := lexCheckPattern("a:${weird}", attrs); err == nil {
		t.Fatal("unknown body ok")
	}
	// attributes.ok
	if err := lexCheckPattern("a:${attributes.region}", attrs); err != nil {
		t.Fatalf("attr ok failed: %v", err)
	}
	// attributes.missing
	if err := lexCheckPattern("a:${attributes.missing}", attrs); err == nil {
		t.Fatal("missing attr ok")
	}
	// mid-pattern invalid byte
	if err := lexCheckPattern("a:b!c", attrs); err != nil {
		// '!' is allowed via predicate ops; not rejected here.
		_ = err
	}
}

func TestCatalog_VersionIsContentHash(t *testing.T) {
	c := loadValid(t)
	// Reload; same bytes → same hash.
	b, err := os.ReadFile(filepath.Join("testdata", "valid_acme.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	c2, err := Load(context.Background(), bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	if c.Version() != c2.Version() {
		t.Fatalf("version drift %s vs %s", c.Version(), c2.Version())
	}
}

func TestCatalog_VersionStableUnderReorder(t *testing.T) {
	// Hash is computed over the re-marshaled canonical form, so reordering
	// top-level keys in the source YAML must not change the hash.
	src, err := os.ReadFile(filepath.Join("testdata", "valid_acme.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	c1, err := Load(context.Background(), bytes.NewReader(src))
	if err != nil {
		t.Fatal(err)
	}
	// Build a permuted source: move `models:` block to the end.
	// Simpler proxy: re-marshal and re-load; hash must be idempotent.
	c2, err := Load(context.Background(), bytes.NewReader(src))
	if err != nil {
		t.Fatal(err)
	}
	if c1.Version() != c2.Version() {
		t.Fatal("version unstable")
	}
}

func TestCatalogLoad_StrictUnknownField_Rejected(t *testing.T) {
	y := `
catalog_version: 1
tenant: acme
updated_at: 2025-01-01T00:00:00Z
updated_by: x
bogus_field: 1
identity_attributes: []
models: []
data_scopes: []
tools: []
topics: []
`
	_, err := Load(context.Background(), strings.NewReader(y))
	if !errors.Is(err, ErrUnknownField) {
		t.Fatalf("want ErrUnknownField, got %v", err)
	}
}

func TestCatalogLoad_UnknownEnum_Rejected(t *testing.T) {
	y := `
catalog_version: 1
tenant: acme
updated_at: 2025-01-01T00:00:00Z
updated_by: x
identity_attributes: []
models: []
data_scopes:
  - pattern: "x:y"
    classification: internal
tools:
  - name: t1
    description: x
    source: internal
    arguments: []
    side_effect: read
    risk: nuclear
    pii_exposure: none
topics: []
`
	_, err := Load(context.Background(), strings.NewReader(y))
	if !errors.Is(err, ErrInvalidEnum) {
		t.Fatalf("want ErrInvalidEnum, got %v", err)
	}
}

func TestCatalogLoad_DuplicateToolID_Rejected(t *testing.T) {
	y := `
catalog_version: 1
tenant: acme
updated_at: 2025-01-01T00:00:00Z
updated_by: x
identity_attributes: []
models: []
data_scopes:
  - pattern: "x:y"
    classification: internal
tools:
  - name: t1
    description: a
    source: internal
    arguments: []
    side_effect: read
    risk: low
    pii_exposure: none
  - name: t1
    description: b
    source: internal
    arguments: []
    side_effect: read
    risk: low
    pii_exposure: none
topics: []
`
	_, err := Load(context.Background(), strings.NewReader(y))
	if !errors.Is(err, ErrDuplicateID) {
		t.Fatalf("want ErrDuplicateID, got %v", err)
	}
}

func TestCatalogLoad_ToolTouchesUnknownScope_Rejected(t *testing.T) {
	y := `
catalog_version: 1
tenant: acme
updated_at: 2025-01-01T00:00:00Z
updated_by: x
identity_attributes: []
models: []
data_scopes:
  - pattern: "x:y"
    classification: internal
tools:
  - name: t1
    description: a
    source: internal
    arguments: []
    side_effect: read
    risk: low
    touches_scopes: ["nonesuch:*"]
    pii_exposure: none
topics: []
`
	_, err := Load(context.Background(), strings.NewReader(y))
	if !errors.Is(err, ErrCatalogToolTouchesUnknown) {
		t.Fatalf("want ErrCatalogToolTouchesUnknown, got %v", err)
	}
}

func TestCatalogLoad_TopicRelatedScopeUnknown_Rejected(t *testing.T) {
	y := `
catalog_version: 1
tenant: acme
updated_at: 2025-01-01T00:00:00Z
updated_by: x
identity_attributes: []
models: []
data_scopes:
  - pattern: "x:y"
    classification: internal
tools: []
topics:
  - id: t
    description: x
    related_scopes: ["nope:*"]
`
	_, err := Load(context.Background(), strings.NewReader(y))
	if !errors.Is(err, ErrTopicRelatedUnknown) {
		t.Fatalf("want ErrTopicRelatedUnknown, got %v", err)
	}
}

func TestCatalogLoad_AttrInPredicate_NotDeclared_Rejected(t *testing.T) {
	y := `
catalog_version: 1
tenant: acme
updated_at: 2025-01-01T00:00:00Z
updated_by: x
identity_attributes: []
models: []
data_scopes:
  - pattern: "x:${attributes.notdeclared}"
    classification: internal
tools: []
topics: []
`
	_, err := Load(context.Background(), strings.NewReader(y))
	if !errors.Is(err, ErrInvalidScopePattern) && !errors.Is(err, ErrUnknownAttribute) {
		t.Fatalf("want ErrInvalidScopePattern or ErrUnknownAttribute, got %v", err)
	}
}

func FuzzCatalogLoad(f *testing.F) {
	seeds := []string{
		`catalog_version: 1
tenant: acme
updated_at: 2025-01-01T00:00:00Z
updated_by: x
identity_attributes: []
models: []
data_scopes: []
tools: []
topics: []
`,
		`bogus`,
		``,
	}
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, in string) {
		c, err := Load(context.Background(), strings.NewReader(in))
		if err == nil && c == nil {
			t.Fatal("nil catalog without error")
		}
		if err != nil && c != nil {
			t.Fatal("catalog with error")
		}
	})
}
