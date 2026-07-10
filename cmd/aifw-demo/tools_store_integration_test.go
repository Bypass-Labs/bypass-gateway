//go:build integration

package main

import (
	"context"
	"database/sql"
	"errors"
	"sync"
	"testing"

	"github.com/aifw/aifw/internal/store/migrate"
)

func newPGToolsTestStore(t *testing.T) (*ToolsStore, *sql.DB) {
	t.Helper()
	_, db := newPGRefreshTestStore(t)
	if _, err := db.Exec(`TRUNCATE demo.monitored_tools`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = db.Exec(`TRUNCATE demo.monitored_tools`) })
	return NewPGToolsStore(db), db
}

func TestPGToolsStorePersistsAndIsolatesTenants(t *testing.T) {
	store, db := newPGToolsTestStore(t)
	ctx := context.Background()
	toolA, err := store.Add(ctx, "tenant-a", MonitoredTool{
		Domain: " Example.COM. ", Name: " Example   Assistant ", Category: "SANCTIONED", AddedBy: "admin-a@example.com",
	})
	if err != nil {
		t.Fatal(err)
	}
	toolB, err := store.Add(ctx, "tenant-b", MonitoredTool{Domain: "example.com", Name: "Tenant B"})
	if err != nil {
		t.Fatalf("same domain in tenant-b: %v", err)
	}
	if _, err := store.Add(ctx, "tenant-a", MonitoredTool{Domain: "EXAMPLE.COM", Name: "duplicate"}); !errors.Is(err, errToolDomainExists) {
		t.Fatalf("duplicate error = %v", err)
	}
	if _, err := store.Add(ctx, "tenant-a", MonitoredTool{Domain: "chatgpt.com", Name: "shadow"}); !errors.Is(err, errToolDomainExists) {
		t.Fatalf("built-in duplicate error = %v", err)
	}

	restarted := NewPGToolsStore(db)
	tenantA, err := restarted.List(ctx, "tenant-a")
	if err != nil {
		t.Fatal(err)
	}
	tenantB, err := restarted.List(ctx, "tenant-b")
	if err != nil {
		t.Fatal(err)
	}
	if len(tenantA) != len(builtinTools)+1 || len(tenantB) != len(builtinTools)+1 {
		t.Fatalf("persisted counts tenant-a/tenant-b = %d/%d", len(tenantA), len(tenantB))
	}
	gotA := tenantA[len(tenantA)-1]
	if gotA.ID != toolA.ID || gotA.Domain != "example.com" || gotA.Name != "Example Assistant" ||
		gotA.Category != "sanctioned" || gotA.AddedBy != "admin-a@example.com" || gotA.TenantID != "tenant-a" {
		t.Fatalf("persisted tenant-a tool = %+v", gotA)
	}
	if tenantB[len(tenantB)-1].ID != toolB.ID || tenantB[len(tenantB)-1].TenantID != "tenant-b" {
		t.Fatalf("persisted tenant-b tool = %+v", tenantB[len(tenantB)-1])
	}

	if updated, err := restarted.UpdateCategory(ctx, "tenant-b", toolA.ID, "blocked"); err != nil || updated {
		t.Fatalf("cross-tenant update = %v, err=%v", updated, err)
	}
	if updated, err := restarted.UpdateCategory(ctx, "tenant-a", toolA.ID, "blocked"); err != nil || !updated {
		t.Fatalf("tenant-a update = %v, err=%v", updated, err)
	}
	if removed, err := restarted.Remove(ctx, "tenant-b", toolA.ID); err != nil || removed {
		t.Fatalf("cross-tenant remove = %v, err=%v", removed, err)
	}
	if removed, err := restarted.Remove(ctx, "tenant-a", builtinTools[0].ID); err != nil || removed {
		t.Fatalf("built-in remove = %v, err=%v", removed, err)
	}
	if removed, err := restarted.Remove(ctx, "tenant-a", toolA.ID); err != nil || !removed {
		t.Fatalf("tenant-a remove = %v, err=%v", removed, err)
	}
	tenantB, err = restarted.List(ctx, "tenant-b")
	if err != nil {
		t.Fatal(err)
	}
	if len(tenantB) != len(builtinTools)+1 || tenantB[len(tenantB)-1].ID != toolB.ID {
		t.Fatalf("tenant-b changed through tenant-a mutations: %+v", tenantB)
	}
}

func TestPGToolsStoreConcurrentDuplicateDomain(t *testing.T) {
	store, db := newPGToolsTestStore(t)
	stores := []*ToolsStore{store, NewPGToolsStore(db)}
	ctx := context.Background()
	const workers = 20
	start := make(chan struct{})
	errs := make(chan error, workers)
	var wg sync.WaitGroup
	for i := range workers {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			<-start
			_, err := stores[worker%len(stores)].Add(ctx, "tenant-a", MonitoredTool{Domain: "race.example", Name: "Race"})
			errs <- err
		}(i)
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
			t.Fatalf("unexpected concurrent add error: %v", err)
		}
	}
	if successes != 1 || duplicates != workers-1 {
		t.Fatalf("successes/duplicates = %d/%d", successes, duplicates)
	}
}

func TestPGToolsMigrationDownAndUp(t *testing.T) {
	_, db := newPGToolsTestStore(t)
	ctx := context.Background()
	if err := migrate.Down(ctx, db, 25); err != nil {
		t.Fatal(err)
	}
	var tableExists bool
	if err := db.QueryRow(`SELECT to_regclass('demo.monitored_tools') IS NOT NULL`).Scan(&tableExists); err != nil {
		t.Fatal(err)
	}
	if tableExists {
		t.Fatal("monitored_tools table still exists after down migration")
	}
	if err := migrate.Up(ctx, db, nil); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(`SELECT to_regclass('demo.monitored_tools') IS NOT NULL`).Scan(&tableExists); err != nil {
		t.Fatal(err)
	}
	if !tableExists {
		t.Fatal("monitored_tools table is missing after up migration")
	}
	var uniqueConstraint bool
	if err := db.QueryRow(`SELECT EXISTS (
		SELECT 1 FROM pg_constraint
		WHERE conrelid = 'demo.monitored_tools'::regclass
		  AND conname = 'monitored_tools_tenant_domain_unique'
	)`).Scan(&uniqueConstraint); err != nil {
		t.Fatal(err)
	}
	if !uniqueConstraint {
		t.Fatal("tenant-domain unique constraint is missing after up migration")
	}
	if _, err := db.Exec(`INSERT INTO demo.monitored_tools
		(tenant_id, id, domain, name, category) VALUES ('tenant-a', 'bad-domain', 'UPPER.example', 'Bad', 'blocked')`); err == nil {
		t.Fatal("database accepted a non-normalized domain")
	}
	if _, err := db.Exec(`INSERT INTO demo.monitored_tools
		(tenant_id, id, domain, name, category) VALUES ('tenant-a', 'bad-category', 'valid.example', 'Bad', 'trusted')`); err == nil {
		t.Fatal("database accepted an unsupported category")
	}
}
