package policy

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aifw/aifw/internal/catalog"
	"github.com/aifw/aifw/internal/identity"
)

func loadCatalogFromString(t testing.TB, src string) (*catalog.Catalog, error) {
	t.Helper()
	return catalog.Load(context.Background(), strings.NewReader(src))
}

func loadAcme(t testing.TB) (*catalog.Catalog, *RoleSet, *Engine) {
	t.Helper()
	ctx := context.Background()
	cat, err := catalog.LoadFile(ctx, filepath.Join("testdata", "catalog_acme.yaml"))
	if err != nil {
		t.Fatalf("catalog load: %v", err)
	}
	rs, err := LoadRoleSetFile(ctx, filepath.Join("testdata", "roles_acme.yaml"))
	if err != nil {
		t.Fatalf("roleset load: %v", err)
	}
	eng, err := New(ctx, cat, rs)
	if err != nil {
		t.Fatalf("engine new: %v", err)
	}
	return cat, rs, eng
}

func newIdentity(sub, tenant string, attrs map[string]string) *identity.Identity {
	return &identity.Identity{
		Sub:        sub,
		Tenant:     tenant,
		Attributes: attrs,
	}
}
