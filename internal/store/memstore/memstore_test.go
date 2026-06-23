package memstore_test

import (
	"context"
	"testing"
	"time"

	"github.com/aifw/aifw/internal/store"
	"github.com/aifw/aifw/internal/store/memstore"
	"github.com/aifw/aifw/internal/tenant"
)

func newTenant(id string) *tenant.Tenant {
	return &tenant.Tenant{
		ID:             id,
		Issuers:        []string{"https://issuer." + id},
		Audience:       "aifw://" + id,
		MaxJWTLifetime: 5 * time.Minute,
		AllowedAlgs:    []string{"RS256"},
		JWKSURLs:       []string{"https://issuer." + id + "/jwks"},
	}
}

func TestMemStore_TenantCRUD(t *testing.T) {
	ctx := context.Background()
	ms := memstore.New(nil)
	if err := ms.UpsertTenant(ctx, newTenant("acme"), nil); err != nil {
		t.Fatal(err)
	}
	got, err := ms.GetTenant(ctx, "acme")
	if err != nil || got.ID != "acme" {
		t.Fatalf("Get: %v %v", got, err)
	}
	list, err := ms.ListTenants(ctx)
	if err != nil || len(list) != 1 {
		t.Fatalf("List: %v %v", list, err)
	}
	if err := ms.DeleteTenant(ctx, "acme", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := ms.GetTenant(ctx, "acme"); err != store.ErrNotFound {
		t.Fatalf("want ErrNotFound got %v", err)
	}
}

func TestMemStore_APIKeyLifecycle(t *testing.T) {
	ctx := context.Background()
	ms := memstore.New(nil)
	if err := ms.UpsertTenant(ctx, newTenant("acme"), nil); err != nil {
		t.Fatal(err)
	}
	res, err := ms.CreateAPIKey(ctx, store.CreateAPIKeyInput{
		TenantID: "acme",
		Sub:      "alice",
		Roles:    []string{"analyst"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Plaintext) < 40 || string(res.Plaintext[:5]) != "aifw_" {
		t.Fatalf("plaintext shape: %q", res.Plaintext)
	}
	active, err := ms.LookupActiveAPIKeys(ctx, "acme")
	if err != nil || len(active) != 1 {
		t.Fatalf("active: %d %v", len(active), err)
	}
	if err := ms.RevokeAPIKey(ctx, "acme", res.ID, "testing", nil); err != nil {
		t.Fatal(err)
	}
	active, _ = ms.LookupActiveAPIKeys(ctx, "acme")
	if len(active) != 0 {
		t.Fatalf("post-revoke active=%d", len(active))
	}
}

func TestMemStore_SeedStateIdempotent(t *testing.T) {
	ctx := context.Background()
	ms := memstore.New(nil)
	if err := ms.MarkSeeded(ctx, "abc", nil); err != nil {
		t.Fatal(err)
	}
	if err := ms.MarkSeeded(ctx, "abc", nil); err != nil {
		t.Fatalf("re-seed same hash must be no-op: %v", err)
	}
	if err := ms.MarkSeeded(ctx, "different", nil); err != store.ErrSeeded {
		t.Fatalf("want ErrSeeded got %v", err)
	}
}

func TestMemStore_RoleVersioning(t *testing.T) {
	ctx := context.Background()
	ms := memstore.New(nil)
	id, err := ms.CreateRoleVersion(ctx, store.CreateRoleVersionInput{
		Name: "default", SpecYAML: []byte("roles: []\n"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := ms.PromoteRoleVersion(ctx, id, nil); err != nil {
		t.Fatal(err)
	}
	raw, ver, err := ms.GetLiveRoleSetYAML(ctx)
	if err != nil || string(raw) == "" || ver == "" {
		t.Fatalf("live role: %q %q %v", raw, ver, err)
	}
}

func TestMemStore_GetTenantReturnsCopy(t *testing.T) {
	ctx := context.Background()
	ms := memstore.New(nil)
	orig := newTenant("acme")
	if err := ms.UpsertTenant(ctx, orig, nil); err != nil {
		t.Fatal(err)
	}
	got, err := ms.GetTenant(ctx, "acme")
	if err != nil {
		t.Fatal(err)
	}
	// Mutating the returned copy must not affect a subsequent Get.
	got.ID = "tampered"
	got.Issuers = append(got.Issuers, "https://evil.example")
	got2, err := ms.GetTenant(ctx, "acme")
	if err != nil {
		t.Fatal(err)
	}
	if got2.ID != "acme" {
		t.Fatalf("ID was mutated: %q", got2.ID)
	}
	if len(got2.Issuers) != 1 {
		t.Fatalf("Issuers slice was shared: %v", got2.Issuers)
	}
}

func TestMemStore_Shred(t *testing.T) {
	ctx := context.Background()
	ms := memstore.New(nil)
	if err := ms.UpsertTenant(ctx, newTenant("acme"), nil); err != nil {
		t.Fatal(err)
	}
	salt, err := ms.GetTenantSalt(ctx, "acme")
	if err != nil || len(salt) != 32 {
		t.Fatalf("salt: %d %v", len(salt), err)
	}
	if err := ms.ShredTenantSalt(ctx, "acme", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := ms.GetTenantSalt(ctx, "acme"); err != store.ErrSaltShredded {
		t.Fatalf("want ErrSaltShredded got %v", err)
	}
}
