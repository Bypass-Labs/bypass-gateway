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

func openPostgresBudgetIntegrationDB(t *testing.T, dsn string) *demoDB {
	t.Helper()
	db, err := openDemoDB(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Errorf("close budget integration database: %v", err)
		}
	})
	return db
}

func cleanupPostgresBudgetCounters(t *testing.T, db *demoDB, keyPattern string) {
	t.Helper()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := db.db.ExecContext(ctx,
			`DELETE FROM demo.gateway_budget_counters WHERE counter_key LIKE $1`, keyPattern); err != nil {
			t.Errorf("clean budget integration counters %q: %v", keyPattern, err)
		}
	})
}

func TestPostgresBudgetStoreSurvivesReplacementAndConcurrentAdmission(t *testing.T) {
	dsn := strings.TrimSpace(os.Getenv("TEST_DATABASE_URL"))
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL is required for budget-store integration tests")
	}
	db := openPostgresBudgetIntegrationDB(t, dsn)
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
	cleanupPostgresBudgetCounters(t, db, key)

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
	db := openPostgresBudgetIntegrationDB(t, dsn)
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
	cleanupPostgresBudgetCounters(t, db, prefix+"%")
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

func TestPostgresBudgetStoreCleanupRunsBeforeDatabaseClose(t *testing.T) {
	dsn := strings.TrimSpace(os.Getenv("TEST_DATABASE_URL"))
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL is required for budget-store integration tests")
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		t.Fatal(err)
	}
	key := "budget:cleanup:integration:" + hex.EncodeToString(nonce[:])

	t.Run("counter owner", func(t *testing.T) {
		db := openPostgresBudgetIntegrationDB(t, dsn)
		if err := migrate.Up(t.Context(), db.db, nil); err != nil {
			t.Fatal(err)
		}
		cleanupPostgresBudgetCounters(t, db, key)
		if _, err := db.db.ExecContext(t.Context(), `
			INSERT INTO demo.gateway_budget_counters (counter_key, counter_value)
			VALUES ($1, 1)`, key); err != nil {
			t.Fatal(err)
		}
	})

	db := openPostgresBudgetIntegrationDB(t, dsn)
	var count int
	if err := db.db.QueryRowContext(t.Context(), `
		SELECT count(*) FROM demo.gateway_budget_counters WHERE counter_key = $1`, key).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("budget counter remains after owning test cleanup: %d", count)
	}
}

func TestGatewayBudgetMigrationSerializesConcurrentAdmission(t *testing.T) {
	dsn := strings.TrimSpace(os.Getenv("TEST_DATABASE_URL"))
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL is required for budget-store integration tests")
	}
	db := openPostgresBudgetIntegrationDB(t, dsn)
	ctx := t.Context()
	if err := migrate.Up(ctx, db.db, nil); err != nil {
		t.Fatal(err)
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		t.Fatal(err)
	}
	key := "budget:downgrade-race:integration:" + hex.EncodeToString(nonce[:])
	cleanupPostgresBudgetCounters(t, db, key)
	t.Cleanup(func() {
		if err := migrate.Up(context.Background(), db.db, nil); err != nil {
			t.Errorf("restore migrations after budget downgrade race: %v", err)
		}
	})

	admissionTx, err := db.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer admissionTx.Rollback()
	if _, err := admissionTx.ExecContext(ctx, `
		INSERT INTO demo.gateway_budget_counters (counter_key, counter_value)
		VALUES ($1, 1)`, key); err != nil {
		t.Fatal(err)
	}

	downDone := make(chan error, 1)
	go func() { downDone <- migrate.Down(ctx, db.db, 35) }()
	lockDeadline := time.Now().Add(5 * time.Second)
	for {
		select {
		case err := <-downDone:
			t.Fatalf("migration completed before concurrent budget admission committed: %v", err)
		default:
		}
		var waitingForTableLock bool
		if err := db.db.QueryRowContext(ctx, `SELECT EXISTS (
			SELECT 1
			FROM pg_locks
			WHERE locktype = 'relation'
			  AND relation = 'demo.gateway_budget_counters'::regclass
			  AND mode = 'AccessExclusiveLock'
			  AND NOT granted
		)`).Scan(&waitingForTableLock); err != nil {
			t.Fatal(err)
		}
		if waitingForTableLock {
			break
		}
		if time.Now().After(lockDeadline) {
			t.Fatal("timed out waiting for migration 36 downgrade table lock")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err := admissionTx.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := <-downDone; err == nil || !strings.Contains(err.Error(), "migration 36 downgrade refused") {
		t.Fatalf("concurrent budget admission downgrade error = %v, want refusal", err)
	}
	version, err := migrate.CurrentVersion(ctx, db.db)
	if err != nil {
		t.Fatal(err)
	}
	if version != 36 {
		t.Fatalf("schema version after concurrent budget admission refusal = %d, want 36", version)
	}
	var value int64
	if err := db.db.QueryRowContext(ctx,
		`SELECT counter_value FROM demo.gateway_budget_counters WHERE counter_key = $1`, key).Scan(&value); err != nil {
		t.Fatal(err)
	}
	if value != 1 {
		t.Fatalf("counter value after concurrent downgrade refusal = %d, want 1", value)
	}
}

func TestGatewayBudgetMigrationGrantsRuntimeRole(t *testing.T) {
	dsn := strings.TrimSpace(os.Getenv("TEST_DATABASE_URL"))
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL is required for budget-store integration tests")
	}
	db := openPostgresBudgetIntegrationDB(t, dsn)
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
