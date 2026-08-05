package main

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
)

func toolStringPtr(value string) *string { return &value }

func TestToolsStoreMemoryNormalizesAndIsolatesTenants(t *testing.T) {
	store := NewToolsStore()
	ctx := context.Background()
	added, err := store.Add(ctx, " tenant-a ", MonitoredTool{
		Domain: " Example.COM. ", Name: "  Example   Assistant  ", Category: " SANCTIONED ", AddedBy: " admin@example.com ",
	})
	if err != nil {
		t.Fatal(err)
	}
	if added.ID == "" || added.Domain != "example.com" || added.Name != "Example Assistant" ||
		added.Category != "sanctioned" || added.AddedBy != "admin@example.com" || added.TenantID != "tenant-a" || added.IsBuiltin {
		t.Fatalf("normalized tool = %+v", added)
	}

	tenantA, err := store.List(ctx, "TENANT-A")
	if err != nil {
		t.Fatal(err)
	}
	tenantB, err := store.List(ctx, "tenant-b")
	if err != nil {
		t.Fatal(err)
	}
	if len(tenantA) != len(builtinTools)+1 || len(tenantB) != len(builtinTools) {
		t.Fatalf("tool counts tenant-a/tenant-b = %d/%d", len(tenantA), len(tenantB))
	}
	if tenantA[len(tenantA)-1].ID != added.ID {
		t.Fatalf("tenant-a custom tool missing: %+v", tenantA)
	}
	if builtin := tenantA[0]; builtin.DefaultCategory != builtinTools[0].Category || builtin.IsOverridden {
		t.Fatalf("default built-in metadata = %+v", builtin)
	}
	for _, tool := range tenantB {
		if tool.TenantID != "tenant-b" || tool.ID == added.ID {
			t.Fatalf("tenant data leaked into tenant-b: %+v", tool)
		}
	}

	if _, err := store.Add(ctx, "TENANT-A", MonitoredTool{Domain: "EXAMPLE.COM", Name: "duplicate"}); !errors.Is(err, errToolDomainExists) {
		t.Fatalf("duplicate error = %v, want %v", err, errToolDomainExists)
	}
	if _, err := store.Add(ctx, "tenant-a", MonitoredTool{Domain: "chatgpt.com", Name: "shadow"}); !errors.Is(err, errToolDomainExists) {
		t.Fatalf("built-in duplicate error = %v, want %v", err, errToolDomainExists)
	}
	if _, err := store.Add(ctx, "tenant-b", MonitoredTool{Domain: "example.com", Name: "Tenant B"}); err != nil {
		t.Fatalf("same domain in another tenant: %v", err)
	}
	conflict, err := store.Add(ctx, "tenant-a", MonitoredTool{Domain: "occupied.example", Name: "Occupied"})
	if err != nil {
		t.Fatal(err)
	}

	if _, updated, err := store.Update(ctx, "tenant-b", added.ID, MonitoredToolUpdate{Name: toolStringPtr("Wrong tenant")}); err != nil || updated {
		t.Fatalf("cross-tenant update = %v, err=%v", updated, err)
	}
	updatedTool, updated, err := store.Update(ctx, "tenant-a", added.ID, MonitoredToolUpdate{
		Domain: toolStringPtr(" UPDATED.Example. "),
		Name:   toolStringPtr(" Updated   Assistant "),
	})
	if err != nil || !updated {
		t.Fatalf("own-tenant update = %+v, updated=%v, err=%v", updatedTool, updated, err)
	}
	if updatedTool.Domain != "updated.example" || updatedTool.Name != "Updated Assistant" ||
		updatedTool.Category != "sanctioned" || updatedTool.ID != added.ID || updatedTool.AddedBy != added.AddedBy ||
		!updatedTool.AddedAt.Equal(added.AddedAt) || updatedTool.TenantID != "tenant-a" {
		t.Fatalf("full custom update = %+v", updatedTool)
	}
	if updated, err := store.UpdateCategory(ctx, "tenant-a", added.ID, " BLOCKED "); err != nil || !updated {
		t.Fatalf("compatible category update = %v, err=%v", updated, err)
	}
	if _, updated, err := store.Update(ctx, "tenant-a", added.ID, MonitoredToolUpdate{Domain: toolStringPtr("OCCUPIED.EXAMPLE")}); !errors.Is(err, errToolDomainExists) || updated {
		t.Fatalf("duplicate-domain update = %v, err=%v", updated, err)
	}
	if _, updated, err := store.Update(ctx, "tenant-a", added.ID, MonitoredToolUpdate{Domain: toolStringPtr("chatgpt.com")}); !errors.Is(err, errToolDomainExists) || updated {
		t.Fatalf("built-in-domain update = %v, err=%v", updated, err)
	}
	tenantA, err = store.List(ctx, "tenant-a")
	if err != nil {
		t.Fatal(err)
	}
	if got := tenantA[len(tenantA)-2]; got.ID != added.ID || got.Domain != "updated.example" || got.Category != "blocked" {
		t.Fatalf("updated custom tool = %+v", got)
	}
	if removed, err := store.Remove(ctx, "tenant-b", added.ID); err != nil || removed {
		t.Fatalf("cross-tenant remove = %v, err=%v", removed, err)
	}
	if removed, err := store.Remove(ctx, "tenant-a", added.ID); err != nil || !removed {
		t.Fatalf("own-tenant remove = %v, err=%v", removed, err)
	}
	if removed, err := store.Remove(ctx, "tenant-a", builtinTools[0].ID); err != nil || removed {
		t.Fatalf("built-in remove = %v, err=%v", removed, err)
	}
	if removed, err := store.Remove(ctx, "tenant-a", conflict.ID); err != nil || !removed {
		t.Fatalf("cleanup conflict tool = %v, err=%v", removed, err)
	}
}

func TestToolsStoreMemoryBuiltinCategoryOverridesAreTenantScopedAndResettable(t *testing.T) {
	store := NewToolsStore()
	ctx := context.Background()
	builtin := builtinTools[0]

	updated, ok, err := store.Update(ctx, "tenant-a", builtin.ID, MonitoredToolUpdate{Category: toolStringPtr(" BLOCKED ")})
	if err != nil || !ok {
		t.Fatalf("override built-in = %+v, updated=%v, err=%v", updated, ok, err)
	}
	if updated.ID != builtin.ID || updated.Name != builtin.Name || updated.Domain != builtin.Domain ||
		updated.Category != "blocked" || updated.DefaultCategory != builtin.Category || !updated.IsBuiltin || !updated.IsOverridden ||
		updated.TenantID != "tenant-a" {
		t.Fatalf("overridden built-in = %+v", updated)
	}
	tenantA, err := store.List(ctx, "tenant-a")
	if err != nil {
		t.Fatal(err)
	}
	tenantB, err := store.List(ctx, "tenant-b")
	if err != nil {
		t.Fatal(err)
	}
	if tenantA[0].Category != "blocked" || !tenantA[0].IsOverridden {
		t.Fatalf("tenant-a override missing: %+v", tenantA[0])
	}
	if tenantB[0].Category != builtin.Category || tenantB[0].IsOverridden {
		t.Fatalf("override leaked into tenant-b: %+v", tenantB[0])
	}
	matchingDefault := materializeBuiltinTool(builtin, "tenant-a", builtin.Category)
	if !matchingDefault.IsOverridden || matchingDefault.Category != builtin.Category {
		t.Fatalf("explicit override matching a later catalog default was hidden: %+v", matchingDefault)
	}

	for _, update := range []MonitoredToolUpdate{
		{Domain: toolStringPtr("other.example")},
		{Name: toolStringPtr("Renamed ChatGPT")},
	} {
		if _, ok, err := store.Update(ctx, "tenant-a", builtin.ID, update); !errors.Is(err, errBuiltinToolImmutable) || ok {
			t.Fatalf("canonical built-in edit = %v, err=%v", ok, err)
		}
	}
	reset, ok, err := store.Update(ctx, "tenant-a", builtin.ID, MonitoredToolUpdate{Category: toolStringPtr(builtin.Category)})
	if err != nil || !ok || reset.Category != builtin.Category || reset.IsOverridden {
		t.Fatalf("reset built-in = %+v, updated=%v, err=%v", reset, ok, err)
	}
	if _, exists := store.overrides["tenant-a"][builtin.ID]; exists {
		t.Fatal("default category retained a redundant in-memory override")
	}
}

func TestToolsStoreMemoryPreservesLegacyCustomToolWhenCatalogAddsBuiltinDomain(t *testing.T) {
	store := NewToolsStore()
	ctx := context.Background()
	legacy := MonitoredTool{
		ID: "legacy-kimi", Domain: "kimi.com", Name: "Tenant Kimi",
		Category: "sanctioned", TenantID: "tenant-a",
	}
	// Simulate a row created before kimi.com became a built-in domain. Current
	// writes reject this collision, but deployed tenant data can predate the
	// catalog entry and must retain its stable application ID.
	store.tools["tenant-a"] = []MonitoredTool{legacy}

	tenantA, err := store.List(ctx, "tenant-a")
	if err != nil {
		t.Fatal(err)
	}
	tenantB, err := store.List(ctx, "tenant-b")
	if err != nil {
		t.Fatal(err)
	}
	if len(tenantA) != len(builtinTools) {
		t.Fatalf("legacy-compatible tool count = %d, want %d", len(tenantA), len(builtinTools))
	}
	var sawLegacy, sawBuiltin bool
	for _, tool := range tenantA {
		sawLegacy = sawLegacy || tool.ID == legacy.ID
		sawBuiltin = sawBuiltin || tool.ID == "kimi"
	}
	if !sawLegacy || sawBuiltin {
		t.Fatalf("tenant-a catalog did not preserve the legacy identity: %+v", tenantA)
	}
	if len(tenantB) != len(builtinTools) || tenantB[len(tenantB)-1].ID != "kimi" {
		t.Fatalf("new tenant lost the built-in Kimi identity: %+v", tenantB)
	}
}

func TestToolsStoreRejectsInvalidValues(t *testing.T) {
	store := NewToolsStore()
	ctx := context.Background()
	added, err := store.Add(ctx, "tenant-a", MonitoredTool{Domain: "editable.example", Name: "Editable"})
	if err != nil {
		t.Fatal(err)
	}
	invalidDomains := []string{
		"", "localhost", "https://example.com", "example.com/path", "example.com:443",
		"127.0.0.1", "*.example.com", "bad_domain.com", "foo..example.com", "-bad.example.com",
	}
	for _, domain := range invalidDomains {
		t.Run("domain_"+domain, func(t *testing.T) {
			if _, err := store.Add(ctx, "tenant-a", MonitoredTool{Domain: domain}); !errors.Is(err, errInvalidMonitoredTool) {
				t.Fatalf("domain %q error = %v", domain, err)
			}
		})
	}
	if _, err := store.Add(ctx, "tenant-a", MonitoredTool{Domain: "valid.example", Category: "trusted"}); !errors.Is(err, errInvalidMonitoredTool) {
		t.Fatalf("invalid category error = %v", err)
	}
	if _, err := store.Add(ctx, "tenant-a", MonitoredTool{Domain: "valid.example", Name: strings.Repeat("x", 129)}); !errors.Is(err, errInvalidMonitoredTool) {
		t.Fatalf("long name error = %v", err)
	}
	if _, err := store.Add(ctx, "tenant-a", MonitoredTool{Domain: "api.openai.com", Name: "Alias collision"}); !errors.Is(err, errToolDomainExists) {
		t.Fatalf("built-in dependency add error = %v", err)
	}
	if _, updated, err := store.Update(ctx, "tenant-a", added.ID, MonitoredToolUpdate{Domain: toolStringPtr("api.openai.com")}); !errors.Is(err, errToolDomainExists) || updated {
		t.Fatalf("built-in dependency update = %v, err=%v", updated, err)
	}
	if _, err := store.Add(ctx, "tenant-a", MonitoredTool{Domain: "login.auth.openai.com", Name: "Dependency child"}); !errors.Is(err, errToolDomainExists) {
		t.Fatalf("built-in dependency child add error = %v", err)
	}
	if _, err := store.List(ctx, "bad\ntenant"); !errors.Is(err, errInvalidMonitoredTool) {
		t.Fatalf("invalid tenant error = %v", err)
	}
	if removed, err := store.Remove(ctx, "tenant-a", "bad\nid"); !errors.Is(err, errInvalidMonitoredTool) || removed {
		t.Fatalf("invalid id remove = %v, err=%v", removed, err)
	}
	for _, tc := range []struct {
		name   string
		update MonitoredToolUpdate
	}{
		{name: "empty", update: MonitoredToolUpdate{}},
		{name: "invalid domain", update: MonitoredToolUpdate{Domain: toolStringPtr("https://invalid.example/path")}},
		{name: "invalid category", update: MonitoredToolUpdate{Category: toolStringPtr("trusted")}},
		{name: "long name", update: MonitoredToolUpdate{Name: toolStringPtr(strings.Repeat("x", 129))}},
	} {
		t.Run("update_"+tc.name, func(t *testing.T) {
			if _, updated, err := store.Update(ctx, "tenant-a", added.ID, tc.update); !errors.Is(err, errInvalidMonitoredTool) || updated {
				t.Fatalf("update = %v, err=%v", updated, err)
			}
		})
	}
}

func TestToolsStoreConcurrentDuplicateDomain(t *testing.T) {
	store := NewToolsStore()
	ctx := context.Background()
	const workers = 24
	start := make(chan struct{})
	errs := make(chan error, workers)
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_, err := store.Add(ctx, "tenant-a", MonitoredTool{Domain: "race.example", Name: "Race"})
			errs <- err
		}()
	}
	close(start)
	wg.Wait()
	close(errs)
	successes, duplicates := 0, 0
	for err := range errs {
		switch {
		case err == nil:
			successes++
		case errors.Is(err, errToolDomainExists):
			duplicates++
		default:
			t.Fatalf("unexpected add error: %v", err)
		}
	}
	if successes != 1 || duplicates != workers-1 {
		t.Fatalf("successes/duplicates = %d/%d", successes, duplicates)
	}
}
