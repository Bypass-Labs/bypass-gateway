//go:build integration

package main

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/aifw/aifw/internal/store/migrate"
)

func newPGRefreshTestStore(t *testing.T) (*RefreshStore, *sql.DB) {
	t.Helper()
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL is required for refresh-store integration tests")
	}
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(8)
	t.Cleanup(func() { _ = db.Close() })
	if err := db.PingContext(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := migrate.Up(context.Background(), db, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`TRUNCATE demo.refresh_tokens`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`TRUNCATE demo.fleet_devices`); err != nil {
		t.Fatal(err)
	}
	if err := NewPGFleetStore(db).RegisterDevice(&FleetDevice{
		DeviceID: "device-123", TenantID: "tenant-a", AppID: "app-a",
		Hostname: "refresh-test", EnrolledAt: time.Now(), LastSeenAt: time.Now(),
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = db.Exec(`TRUNCATE demo.refresh_tokens`) })
	t.Cleanup(func() { _, _ = db.Exec(`TRUNCATE demo.fleet_devices`) })
	return NewPGRefreshStore(db), db
}

func TestPGRefreshStorePersistsRotationAndReplayRevocation(t *testing.T) {
	store, db := newPGRefreshTestStore(t)
	ctx := context.Background()
	first, err := store.Store("app-a", "admin@example.com", "tenant-a", "device-123", []string{"admin"})
	if err != nil {
		t.Fatal(err)
	}
	var familyID string
	var generation int64
	if err := db.QueryRow(`SELECT family_id, generation FROM demo.refresh_tokens WHERE token = $1`, refreshTokenDigest(first)).
		Scan(&familyID, &generation); err != nil {
		t.Fatal(err)
	}
	if familyID == "" || generation != 0 {
		t.Fatalf("initial family metadata = %q/%d", familyID, generation)
	}

	_, second, err := store.Rotate(ctx, first, "app-a", "device-123")
	if err != nil {
		t.Fatal(err)
	}
	var consumed bool
	if err := db.QueryRow(`SELECT consumed_at IS NOT NULL FROM demo.refresh_tokens WHERE token = $1`, refreshTokenDigest(first)).Scan(&consumed); err != nil {
		t.Fatal(err)
	}
	if !consumed {
		t.Fatal("consumed token was not retained as a durable replay marker")
	}
	if err := db.QueryRow(`SELECT family_id, generation FROM demo.refresh_tokens WHERE token = $1`, refreshTokenDigest(second)).
		Scan(&familyID, &generation); err != nil {
		t.Fatal(err)
	}
	if generation != 1 {
		t.Fatalf("replacement generation = %d, want 1", generation)
	}

	// A new store instance must detect replay from persisted state.
	restarted := NewPGRefreshStore(db)
	if _, _, err := restarted.Rotate(ctx, first, "app-a", "device-123"); !errors.Is(err, errRefreshTokenReplay) {
		t.Fatalf("replay after store restart = %v, want %v", err, errRefreshTokenReplay)
	}
	var unrevoked int
	if err := db.QueryRow(`SELECT count(*) FROM demo.refresh_tokens WHERE family_id = $1 AND revoked_at IS NULL`, familyID).Scan(&unrevoked); err != nil {
		t.Fatal(err)
	}
	if unrevoked != 0 {
		t.Fatalf("family has %d unrevoked rows after replay", unrevoked)
	}
	if _, _, err := restarted.Rotate(ctx, second, "app-a", "device-123"); !errors.Is(err, errInvalidRefreshToken) {
		t.Fatalf("revoked replacement = %v, want invalid token", err)
	}
}

func TestPGRefreshStoreConcurrentReplayRevokesWinner(t *testing.T) {
	store, _ := newPGRefreshTestStore(t)
	first, err := store.Store("app-a", "admin@example.com", "tenant-a", "device-123", []string{"admin"})
	if err != nil {
		t.Fatal(err)
	}

	start := make(chan struct{})
	type result struct {
		replacement string
		err         error
	}
	results := make(chan result, 2)
	var wg sync.WaitGroup
	for range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_, replacement, err := store.Rotate(context.Background(), first, "app-a", "device-123")
			results <- result{replacement: replacement, err: err}
		}()
	}
	close(start)
	wg.Wait()
	close(results)

	var replacement string
	var successes, replays int
	for result := range results {
		switch {
		case result.err == nil:
			successes++
			replacement = result.replacement
		case errors.Is(result.err, errRefreshTokenReplay):
			replays++
		default:
			t.Fatalf("unexpected concurrent rotation error: %v", result.err)
		}
	}
	if successes != 1 || replays != 1 {
		t.Fatalf("successes/replays = %d/%d, want 1/1", successes, replays)
	}
	if _, _, err := store.Rotate(context.Background(), replacement, "app-a", "device-123"); !errors.Is(err, errInvalidRefreshToken) {
		t.Fatalf("winner replacement survived replay revocation: %v", err)
	}
}

func TestPGRefreshStoreRollsBackConsumeWhenReplacementFails(t *testing.T) {
	store, db := newPGRefreshTestStore(t)
	ctx := context.Background()
	first, err := store.Store("app-a", "admin@example.com", "tenant-a", "device-123", []string{"admin"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`ALTER TABLE demo.refresh_tokens
		ADD CONSTRAINT refresh_test_reject_replacement CHECK (generation = 0)`); err != nil {
		t.Fatal(err)
	}
	constraintPresent := true
	t.Cleanup(func() {
		if constraintPresent {
			_, _ = db.Exec(`ALTER TABLE demo.refresh_tokens DROP CONSTRAINT IF EXISTS refresh_test_reject_replacement`)
		}
	})

	if _, _, err := store.Rotate(ctx, first, "app-a", "device-123"); err == nil {
		t.Fatal("rotation unexpectedly succeeded while replacement inserts were rejected")
	}
	var consumed bool
	if err := db.QueryRow(`SELECT consumed_at IS NOT NULL FROM demo.refresh_tokens WHERE token = $1`, refreshTokenDigest(first)).Scan(&consumed); err != nil {
		t.Fatal(err)
	}
	if consumed {
		t.Fatal("failed replacement left the original token consumed")
	}
	if _, err := db.Exec(`ALTER TABLE demo.refresh_tokens DROP CONSTRAINT refresh_test_reject_replacement`); err != nil {
		t.Fatal(err)
	}
	constraintPresent = false
	if _, replacement, err := store.Rotate(ctx, first, "app-a", "device-123"); err != nil || replacement == "" {
		t.Fatalf("original token was not usable after rollback: replacement=%q err=%v", replacement, err)
	}
}

func TestPGRefreshRotationMigrationDownAndUp(t *testing.T) {
	_, db := newPGRefreshTestStore(t)
	ctx := context.Background()
	if err := migrate.Down(ctx, db, 22); err != nil {
		t.Fatal(err)
	}
	var columns int
	if err := db.QueryRow(`SELECT count(*) FROM information_schema.columns
		WHERE table_schema = 'demo' AND table_name = 'refresh_tokens'
		AND column_name IN ('family_id', 'generation', 'consumed_at', 'revoked_at')`).Scan(&columns); err != nil {
		t.Fatal(err)
	}
	if columns != 0 {
		t.Fatalf("rotation columns after down migration = %d, want 0", columns)
	}
	var activeIndexExists bool
	if err := db.QueryRow(`SELECT EXISTS (
		SELECT 1 FROM pg_indexes WHERE schemaname = 'demo'
		AND tablename = 'refresh_tokens' AND indexname = 'refresh_tokens_family_active'
	)`).Scan(&activeIndexExists); err != nil {
		t.Fatal(err)
	}
	if activeIndexExists {
		t.Fatal("active-family index still exists after down migration")
	}
	if err := migrate.Up(ctx, db, nil); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(`SELECT count(*) FROM information_schema.columns
		WHERE table_schema = 'demo' AND table_name = 'refresh_tokens'
		AND column_name IN ('family_id', 'generation', 'consumed_at', 'revoked_at')`).Scan(&columns); err != nil {
		t.Fatal(err)
	}
	if columns != 4 {
		t.Fatalf("rotation columns after up migration = %d, want 4", columns)
	}
	if err := db.QueryRow(`SELECT EXISTS (
		SELECT 1 FROM pg_indexes WHERE schemaname = 'demo'
		AND tablename = 'refresh_tokens' AND indexname = 'refresh_tokens_family_active'
	)`).Scan(&activeIndexExists); err != nil {
		t.Fatal(err)
	}
	if !activeIndexExists {
		t.Fatal("active-family index is missing after up migration")
	}
}
