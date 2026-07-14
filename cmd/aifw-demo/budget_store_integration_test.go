//go:build integration

package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aifw/aifw/internal/store/migrate"
)

func TestPostgresBudgetStoreSurvivesReplacementAndConcurrentAdmission(t *testing.T) {
	dsn := strings.TrimSpace(os.Getenv("TEST_DATABASE_URL"))
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL is required for budget-store integration tests")
	}
	db, err := openDemoDB(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := migrate.Up(ctx, db.db, nil); err != nil {
		t.Fatal(err)
	}

	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		t.Fatal(err)
	}
	key := "budget:tokens:integration:" + hex.EncodeToString(nonce[:])
	t.Cleanup(func() {
		_, _ = db.db.ExecContext(context.Background(),
			`DELETE FROM demo.gateway_budget_counters WHERE counter_key = $1`, key)
	})

	first, err := newPostgresBudgetStore(db.db, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := first.IncrBy(ctx, key, 7); err != nil || got != 7 {
		t.Fatalf("initial increment=%d err=%v", got, err)
	}
	if err := first.Expire(ctx, key, time.Hour); err != nil {
		t.Fatal(err)
	}

	// A replacement store represents a restarted gateway using the same DB.
	second, err := newPostgresBudgetStore(db.db, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := second.GetCounter(ctx, key); err != nil || got != 7 {
		t.Fatalf("replacement counter=%d err=%v", got, err)
	}

	const workers = 24
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := second.IncrBy(ctx, key, 1)
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	if got, err := first.GetCounter(ctx, key); err != nil || got != 7+workers {
		t.Fatalf("concurrent counter=%d err=%v", got, err)
	}
}

func TestPostgresBudgetStorePrunesExpiredRowsInBoundedBatches(t *testing.T) {
	dsn := strings.TrimSpace(os.Getenv("TEST_DATABASE_URL"))
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL is required for budget-store integration tests")
	}
	db, err := openDemoDB(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := migrate.Up(ctx, db.db, nil); err != nil {
		t.Fatal(err)
	}

	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		t.Fatal(err)
	}
	prefix := "budget:prune:integration:" + hex.EncodeToString(nonce[:]) + ":"
	t.Cleanup(func() {
		_, _ = db.db.ExecContext(context.Background(),
			`DELETE FROM demo.gateway_budget_counters WHERE counter_key LIKE $1`, prefix+"%")
	})
	if _, err := db.db.ExecContext(ctx, `
		INSERT INTO demo.gateway_budget_counters (counter_key, counter_value, expires_at)
		SELECT $1 || value::text, value,
			CASE WHEN value <= 300
				THEN CURRENT_TIMESTAMP - INTERVAL '1 hour'
				ELSE CURRENT_TIMESTAMP + INTERVAL '1 hour'
			END
		FROM generate_series(1, 303) AS value`, prefix); err != nil {
		t.Fatal(err)
	}

	store, err := newPostgresBudgetStore(db.db, nil)
	if err != nil {
		t.Fatal(err)
	}
	deleted, err := store.pruneExpired(ctx, 64)
	if err != nil || deleted != 64 {
		t.Fatalf("first prune deleted=%d err=%v, want 64", deleted, err)
	}
	var expired, active int
	if err := db.db.QueryRowContext(ctx, `
		SELECT count(*) FILTER (WHERE expires_at <= CURRENT_TIMESTAMP),
		       count(*) FILTER (WHERE expires_at > CURRENT_TIMESTAMP)
		FROM demo.gateway_budget_counters
		WHERE counter_key LIKE $1`, prefix+"%").Scan(&expired, &active); err != nil {
		t.Fatal(err)
	}
	if expired != 236 || active != 3 {
		t.Fatalf("after bounded prune expired=%d active=%d, want 236/3", expired, active)
	}
	deleted, err = store.pruneExpired(ctx, budgetPruneBatch)
	if err != nil || deleted != 236 {
		t.Fatalf("second prune deleted=%d err=%v, want 236", deleted, err)
	}
}

func TestGatewayBudgetMigrationGrantsRuntimeRole(t *testing.T) {
	dsn := strings.TrimSpace(os.Getenv("TEST_DATABASE_URL"))
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL is required for budget-store integration tests")
	}
	db, err := openDemoDB(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := migrate.Up(ctx, db.db, nil); err != nil {
		t.Fatal(err)
	}
	var roleExists bool
	if err := db.db.QueryRowContext(ctx,
		`SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aifw_runtime_role')`).Scan(&roleExists); err != nil {
		t.Fatal(err)
	}
	if !roleExists {
		t.Skip("aifw_runtime_role is unavailable in this restricted database")
	}
	var schemaUsage, tableCRUD bool
	if err := db.db.QueryRowContext(ctx, `
		SELECT has_schema_privilege('aifw_runtime_role', 'demo', 'USAGE'),
		       has_table_privilege('aifw_runtime_role', 'demo.gateway_budget_counters',
		                           'SELECT,INSERT,UPDATE,DELETE')`).Scan(&schemaUsage, &tableCRUD); err != nil {
		t.Fatal(err)
	}
	if !schemaUsage || !tableCRUD {
		t.Fatalf("runtime role privileges schema_usage=%v table_crud=%v", schemaUsage, tableCRUD)
	}
}
