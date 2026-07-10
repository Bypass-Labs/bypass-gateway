package main

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
)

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

	if updated, err := store.UpdateCategory(ctx, "tenant-b", added.ID, "blocked"); err != nil || updated {
		t.Fatalf("cross-tenant update = %v, err=%v", updated, err)
	}
	if updated, err := store.UpdateCategory(ctx, "tenant-a", added.ID, " BLOCKED "); err != nil || !updated {
		t.Fatalf("own-tenant update = %v, err=%v", updated, err)
	}
	tenantA, err = store.List(ctx, "tenant-a")
	if err != nil {
		t.Fatal(err)
	}
	if got := tenantA[len(tenantA)-1].Category; got != "blocked" {
		t.Fatalf("updated category = %q", got)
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
	if updated, err := store.UpdateCategory(ctx, "tenant-a", builtinTools[0].ID, "blocked"); err != nil || updated {
		t.Fatalf("built-in update = %v, err=%v", updated, err)
	}
}

func TestToolsStoreRejectsInvalidValues(t *testing.T) {
	store := NewToolsStore()
	ctx := context.Background()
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
	if _, err := store.List(ctx, "bad\ntenant"); !errors.Is(err, errInvalidMonitoredTool) {
		t.Fatalf("invalid tenant error = %v", err)
	}
	if removed, err := store.Remove(ctx, "tenant-a", "bad\nid"); !errors.Is(err, errInvalidMonitoredTool) || removed {
		t.Fatalf("invalid id remove = %v, err=%v", removed, err)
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
