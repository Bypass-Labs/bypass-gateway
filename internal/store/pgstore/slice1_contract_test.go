//go:build integration

package pgstore_test

import (
	"context"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/aifw/aifw/internal/identity"
	"github.com/aifw/aifw/internal/store"
	"github.com/aifw/aifw/internal/store/pgstore"
)

// TestSlice1IdentityContract_PreservedWithPostgresBackingStore runs
// the exact Slice 1 APIKeyResolver accumulator against a pgstore-backed
// tenant.Store delivered via the snapshot cache. The identity layer
// is NOT modified; the store populates tenant.Tenant.APIKeys with
// the same hex-encoded SHA-256 shape the existing resolver consumes.
func TestSlice1IdentityContract_PreservedWithPostgresBackingStore(t *testing.T) {
	pg, ctx := freshSchema(t)

	// Seed two tenants each with 10 API keys.
	tenants := []string{"acme", "globex"}
	type keyRec struct {
		tenant string
		id     string
		plain  []byte
		sub    string
	}
	var created []keyRec
	for _, tid := range tenants {
		if err := pg.UpsertTenant(ctx, newTenant(tid), nil); err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 10; i++ {
			res, err := pg.CreateAPIKey(ctx, store.CreateAPIKeyInput{
				TenantID: tid,
				Sub:      "user-" + tid,
				Roles:    []string{"analyst"},
			})
			if err != nil {
				t.Fatal(err)
			}
			created = append(created, keyRec{tid, res.ID, res.Plaintext, "user-" + tid})
		}
	}

	// Build cache and adapter.
	cache, err := pgstore.NewCache(ctx, pg, 100*time.Millisecond, nil)
	if err != nil {
		t.Fatal(err)
	}
	ts := cache.AsTenantStore()

	// The cache's snapshot must contain the active keys. Verify via
	// the Slice 1 resolver by presenting each plaintext.
	res := identity.NewAPIKeyResolver(ts)
	for _, rec := range created {
		r := httptest.NewRequest("GET", "/v1/chat/completions", nil)
		r.Header.Set("X-API-Key", string(rec.plain))
		r.Header.Set("X-Tenant-ID", rec.tenant)
		id, err := res.Resolve(context.Background(), r)
		if err != nil {
			t.Fatalf("resolve tenant=%s id=%s: %v", rec.tenant, rec.id, err)
		}
		if id.Tenant != rec.tenant {
			t.Fatalf("wrong tenant: got=%s want=%s", id.Tenant, rec.tenant)
		}
		if id.Sub != rec.sub {
			t.Fatalf("wrong sub: got=%s want=%s", id.Sub, rec.sub)
		}
	}

	// A wrong key against the same tenant must fail with ErrNoCredentials.
	r := httptest.NewRequest("GET", "/", nil)
	r.Header.Set("X-API-Key", "aifw_wrong_definitely_not_valid_at_all")
	r.Header.Set("X-Tenant-ID", "acme")
	if _, err := res.Resolve(context.Background(), r); err == nil {
		t.Fatal("expected error for wrong key")
	}
}
