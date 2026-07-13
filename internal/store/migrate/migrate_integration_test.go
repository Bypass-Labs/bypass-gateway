//go:build integration

package migrate

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
)

func TestMigrationAdvisoryLockSerializesAndReleases(t *testing.T) {
	dsn := migrationTestDatabaseURL(t)
	firstDB := openMigrationTestDB(t, dsn, 4)
	secondDB := openMigrationTestDB(t, dsn, 4)

	firstEntered := make(chan struct{})
	releaseFirst := make(chan struct{})
	var releaseFirstOnce sync.Once
	releaseFirstLock := func() { releaseFirstOnce.Do(func() { close(releaseFirst) }) }
	t.Cleanup(releaseFirstLock)
	firstDone := make(chan error, 1)
	go func() {
		firstDone <- withMigrationLock(context.Background(), firstDB, func() error {
			close(firstEntered)
			<-releaseFirst
			return nil
		})
	}()
	waitForSignal(t, firstEntered, "first migration lock acquisition")

	secondEntered := make(chan struct{})
	secondDone := make(chan error, 1)
	go func() {
		secondDone <- withMigrationLock(context.Background(), secondDB, func() error {
			close(secondEntered)
			return nil
		})
	}()

	select {
	case <-secondEntered:
		t.Fatal("second migration entered while the first advisory lock was held")
	case <-time.After(150 * time.Millisecond):
	}

	releaseFirstLock()
	waitForResult(t, firstDone, "first migration")
	waitForSignal(t, secondEntered, "second migration lock acquisition")
	waitForResult(t, secondDone, "second migration")

	probeMigrationLockReleased(t, dsn)
}

func TestMigrationAdvisoryLockReleasesAfterOperationError(t *testing.T) {
	dsn := migrationTestDatabaseURL(t)
	db := openMigrationTestDB(t, dsn, 2)
	wantErr := errors.New("migration body failed")
	if err := withMigrationLock(context.Background(), db, func() error { return wantErr }); !errors.Is(err, wantErr) {
		t.Fatalf("withMigrationLock() error = %v, want %v", err, wantErr)
	}
	probeMigrationLockReleased(t, dsn)
}

func TestMigrationAdvisoryLockCancellationDoesNotPoisonPool(t *testing.T) {
	dsn := migrationTestDatabaseURL(t)
	holderDB := openMigrationTestDB(t, dsn, 2)
	waiterDB := openMigrationTestDB(t, dsn, 2)

	holderEntered := make(chan struct{})
	releaseHolder := make(chan struct{})
	var releaseHolderOnce sync.Once
	releaseHolderLock := func() { releaseHolderOnce.Do(func() { close(releaseHolder) }) }
	t.Cleanup(releaseHolderLock)
	holderDone := make(chan error, 1)
	go func() {
		holderDone <- withMigrationLock(context.Background(), holderDB, func() error {
			close(holderEntered)
			<-releaseHolder
			return nil
		})
	}()
	waitForSignal(t, holderEntered, "holder migration lock acquisition")

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	called := false
	err := withMigrationLock(ctx, waiterDB, func() error {
		called = true
		return nil
	})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("canceled lock acquisition error = %v, want deadline exceeded", err)
	}
	if called {
		t.Fatal("migration operation ran after its lock acquisition was canceled")
	}

	releaseHolderLock()
	waitForResult(t, holderDone, "holder migration")
	if err := withMigrationLock(context.Background(), waiterDB, func() error { return nil }); err != nil {
		t.Fatalf("waiter pool was unusable after canceled lock acquisition: %v", err)
	}
}

func TestMigrationAdvisoryLockRejectsSingleConnectionPool(t *testing.T) {
	db := openMigrationTestDB(t, migrationTestDatabaseURL(t), 1)
	called := false
	err := withMigrationLock(context.Background(), db, func() error {
		called = true
		return nil
	})
	if err == nil || !strings.Contains(err.Error(), "require at least 2 database connections") {
		t.Fatalf("withMigrationLock() error = %v, want minimum connection error", err)
	}
	if called {
		t.Fatal("migration operation ran with a single-connection pool")
	}
}

func migrationTestDatabaseURL(t *testing.T) string {
	t.Helper()
	dsn := strings.TrimSpace(os.Getenv("TEST_DATABASE_URL"))
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL is not set")
	}
	return dsn
}

func openMigrationTestDB(t *testing.T, dsn string, maxOpen int) *sql.DB {
	t.Helper()
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatalf("open test database: %v", err)
	}
	db.SetMaxOpenConns(maxOpen)
	t.Cleanup(func() { _ = db.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := db.PingContext(ctx); err != nil {
		t.Fatalf("ping test database: %v", err)
	}
	return db
}

func probeMigrationLockReleased(t *testing.T, dsn string) {
	t.Helper()
	probeDB := openMigrationTestDB(t, dsn, 1)
	probeConn, err := probeDB.Conn(context.Background())
	if err != nil {
		t.Fatalf("reserve probe connection: %v", err)
	}
	defer probeConn.Close()

	deadline := time.Now().Add(5 * time.Second)
	for {
		var acquired bool
		if err := probeConn.QueryRowContext(context.Background(),
			"SELECT pg_try_advisory_lock($1)", migrationAdvisoryLockKey).Scan(&acquired); err != nil {
			t.Fatalf("probe advisory lock: %v", err)
		}
		if acquired {
			var released bool
			if err := probeConn.QueryRowContext(context.Background(),
				"SELECT pg_advisory_unlock($1)", migrationAdvisoryLockKey).Scan(&released); err != nil {
				t.Fatalf("release probe advisory lock: %v", err)
			}
			if !released {
				t.Fatal("probe connection did not own the advisory lock it acquired")
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("migration advisory lock remained held after operation completed")
		}
		time.Sleep(25 * time.Millisecond)
	}
}

func waitForSignal(t *testing.T, signal <-chan struct{}, name string) {
	t.Helper()
	select {
	case <-signal:
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for %s", name)
	}
}

func waitForResult(t *testing.T, result <-chan error, name string) {
	t.Helper()
	select {
	case err := <-result:
		if err != nil {
			t.Fatalf("%s failed: %v", name, err)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for %s", name)
	}
}
