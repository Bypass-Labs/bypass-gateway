// Package migrate is the goose-backed migration driver for the
// Postgres-backed store. Migrations are //go:embed-ed from the
// repository root migrations/ directory so the daemon binary carries
// them and can apply them without any on-disk artifact.
package migrate

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"database/sql/driver"
	"embed"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"sort"
	"strings"
	"time"

	"github.com/aifw/aifw/internal/store"
	"github.com/pressly/goose/v3"
)

// Embedded migrations. The path is relative to the calling file, so we
// include the repository root migrations/ tree via a replacement file.
//
//go:embed all:sql/*.sql
var migrationsFS embed.FS

const migrationAdvisoryLockKey = int64(2716827461)

// FS exposes the embedded filesystem for tests.
func FS() fs.FS { return migrationsFS }

// fsView returns a sub-fs rooted at "sql" so goose sees the SQL files
// at the root of its filesystem.
func fsView() fs.FS {
	sub, err := fs.Sub(migrationsFS, "sql")
	if err != nil {
		panic(fmt.Errorf("migrate: embed sub: %w", err))
	}
	return sub
}

// Up runs all pending migrations inside an advisory-lock-protected
// section. Concurrent daemons serialize on the lock; the losers wait.
func Up(ctx context.Context, db *sql.DB, logger *slog.Logger) error {
	return withMigrationLock(ctx, db, func() error {
		goose.SetBaseFS(fsView())
		if err := goose.SetDialect("postgres"); err != nil {
			return fmt.Errorf("migrate: dialect: %w", err)
		}
		if err := goose.UpContext(ctx, db, "."); err != nil {
			return fmt.Errorf("migrate: up: %w", err)
		}
		if logger != nil {
			logger.Info("migrations applied", "max_known", MaxKnownVersion)
		}
		return nil
	})
}

// Status prints the current migration state.
func Status(ctx context.Context, db *sql.DB) error {
	goose.SetBaseFS(fsView())
	if err := goose.SetDialect("postgres"); err != nil {
		return err
	}
	return goose.StatusContext(ctx, db, ".")
}

// Down rolls back N migrations. Admin-only.
func Down(ctx context.Context, db *sql.DB, toVersion int64) error {
	return withMigrationLock(ctx, db, func() error {
		goose.SetBaseFS(fsView())
		if err := goose.SetDialect("postgres"); err != nil {
			return err
		}
		currentVersion, err := goose.GetDBVersionContext(ctx, db)
		if err != nil {
			return fmt.Errorf("migrate: current version before down: %w", err)
		}
		const fleetRevocationVersion = int64(25)
		if currentVersion >= fleetRevocationVersion && toVersion < fleetRevocationVersion {
			if currentVersion > fleetRevocationVersion {
				if err := goose.DownToContext(ctx, db, ".", fleetRevocationVersion); err != nil {
					return err
				}
			}
			if err := downFleetRevocationMigration(ctx, db); err != nil {
				return err
			}
		}
		return goose.DownToContext(ctx, db, ".", toVersion)
	})
}

func withMigrationLock(ctx context.Context, db *sql.DB, operation func() error) (resultErr error) {
	if db.Stats().MaxOpenConnections == 1 {
		return errors.New("migrate: advisory-locked migrations require at least 2 database connections; max open connections is 1")
	}
	conn, err := db.Conn(ctx)
	if err != nil {
		return fmt.Errorf("migrate: reserve advisory-lock connection: %w", err)
	}
	locked := false
	defer func() {
		if locked {
			unlockCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			var unlocked bool
			unlockErr := conn.QueryRowContext(unlockCtx,
				"SELECT pg_advisory_unlock($1)", migrationAdvisoryLockKey).Scan(&unlocked)
			cancel()
			if unlockErr == nil && !unlocked {
				unlockErr = errors.New("advisory lock was not owned by its reserved connection")
			}
			if unlockErr != nil {
				// Returning driver.ErrBadConn from Raw forces database/sql to discard
				// the physical session instead of pooling a leaked session lock.
				_ = conn.Raw(func(any) error { return driver.ErrBadConn })
				resultErr = errors.Join(resultErr, fmt.Errorf("migrate: release advisory lock: %w", unlockErr))
			}
		}
		if closeErr := conn.Close(); closeErr != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("migrate: close advisory-lock connection: %w", closeErr))
		}
	}()

	if _, err := conn.ExecContext(ctx, "SELECT pg_advisory_lock($1)", migrationAdvisoryLockKey); err != nil {
		// A cancellation or transport failure can leave the server-side result
		// unknown. Discard the physical session so a possibly acquired session
		// lock can never return to the pool.
		_ = conn.Raw(func(any) error { return driver.ErrBadConn })
		return fmt.Errorf("migrate: advisory lock: %w", err)
	}
	locked = true
	return operation()
}

func downFleetRevocationMigration(ctx context.Context, db *sql.DB) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("migrate: begin protected migration 25 down: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	// Keep the safety decision and the historical migration's DDL under one
	// table lock. Concurrent enrollment/revocation either commits before this
	// check and is observed, or waits until after the column has been removed and
	// fails against the downgraded schema.
	if _, err := tx.ExecContext(ctx, `LOCK TABLE demo.fleet_devices IN ACCESS EXCLUSIVE MODE`); err != nil {
		return fmt.Errorf("migrate: lock fleet devices for migration 25 down: %w", err)
	}
	var hasCredentialColumn bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS (
		SELECT 1
		FROM pg_catalog.pg_attribute AS attribute
		JOIN pg_catalog.pg_class AS relation ON relation.oid = attribute.attrelid
		JOIN pg_catalog.pg_namespace AS namespace ON namespace.oid = relation.relnamespace
		WHERE namespace.nspname = 'demo'
		  AND relation.relname = 'fleet_devices'
		  AND attribute.attname = 'device_credential_id'
		  AND attribute.attnum > 0
		  AND NOT attribute.attisdropped
	)`).Scan(&hasCredentialColumn); err != nil {
		return fmt.Errorf("migrate: inspect fleet credential schema: %w", err)
	}
	predicate := "revoked_at IS NOT NULL"
	if hasCredentialColumn {
		predicate += " OR device_credential_id <> 'legacy'"
	}
	var unsafe bool
	if err := tx.QueryRowContext(ctx,
		"SELECT EXISTS (SELECT 1 FROM demo.fleet_devices WHERE "+predicate+")").Scan(&unsafe); err != nil {
		return fmt.Errorf("migrate: check fleet revocation downgrade safety: %w", err)
	}
	if unsafe {
		return errors.New("migrate: migration 25 downgrade refused: durable fleet device revocations or generation-bound credentials exist")
	}

	if _, err := tx.ExecContext(ctx, `DROP INDEX IF EXISTS demo.fleet_devices_active_tenant`); err != nil {
		return fmt.Errorf("migrate: drop fleet revocation index: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `ALTER TABLE demo.fleet_devices DROP COLUMN IF EXISTS revoked_at`); err != nil {
		return fmt.Errorf("migrate: drop fleet revocation column: %w", err)
	}
	versionTable, err := quotePostgresIdentifier(goose.TableName())
	if err != nil {
		return err
	}
	result, err := tx.ExecContext(ctx, "DELETE FROM "+versionTable+" WHERE version_id = $1", int64(25))
	if err != nil {
		return fmt.Errorf("migrate: record migration 25 down: %w", err)
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("migrate: inspect migration 25 version result: %w", err)
	}
	if rows != 1 {
		return fmt.Errorf("migrate: migration 25 version rows deleted = %d, want 1", rows)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("migrate: commit protected migration 25 down: %w", err)
	}
	return nil
}

func quotePostgresIdentifier(identifier string) (string, error) {
	parts := strings.Split(identifier, ".")
	for i, part := range parts {
		if part == "" {
			return "", errors.New("migrate: invalid empty goose version table identifier")
		}
		parts[i] = `"` + strings.ReplaceAll(part, `"`, `""`) + `"`
	}
	return strings.Join(parts, "."), nil
}

// CurrentVersion returns the highest applied goose version.
func CurrentVersion(ctx context.Context, db *sql.DB) (int64, error) {
	goose.SetBaseFS(fsView())
	if err := goose.SetDialect("postgres"); err != nil {
		return 0, err
	}
	v, err := goose.GetDBVersionContext(ctx, db)
	return v, err
}

// AssertNotNewerThanBinary refuses start when the DB has migrations
// newer than the binary knows about.
func AssertNotNewerThanBinary(ctx context.Context, db *sql.DB) error {
	cur, err := CurrentVersion(ctx, db)
	if err != nil {
		return fmt.Errorf("migrate: current version: %w", err)
	}
	if cur > int64(MaxKnownVersion) {
		return fmt.Errorf("%w: db=%d binary=%d", store.ErrSchemaTooNew, cur, MaxKnownVersion)
	}
	return nil
}

// HashFiles returns a map of migration filename → hex sha256 for the
// embedded content. Used by `migrate verify`.
func HashFiles() (map[string]string, error) {
	entries, err := fs.ReadDir(migrationsFS, "sql")
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	names := []string{}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".sql") {
			continue
		}
		names = append(names, e.Name())
	}
	sort.Strings(names)
	for _, n := range names {
		b, err := fs.ReadFile(migrationsFS, "sql/"+n)
		if err != nil {
			return nil, err
		}
		sum := sha256.Sum256(b)
		out[n] = hex.EncodeToString(sum[:])
	}
	return out, nil
}

// Verify recomputes the embedded migration hashes and compares them to
// the snapshot stored in schema_meta keys of the form "mig:<name>".
// On first run after Up(), the snapshot is written. On subsequent
// runs, mismatches return ErrMigrationTampered.
func Verify(ctx context.Context, db *sql.DB) error {
	cur, err := HashFiles()
	if err != nil {
		return err
	}
	rows, err := db.QueryContext(ctx,
		`SELECT key, value FROM schema_meta WHERE key LIKE 'mig:%'`)
	if err != nil {
		return err
	}
	defer rows.Close()
	stored := map[string]string{}
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return err
		}
		stored[strings.TrimPrefix(k, "mig:")] = v
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if len(stored) == 0 {
		// First-run snapshot: write the current hashes.
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		for name, h := range cur {
			if _, err := tx.ExecContext(ctx,
				`INSERT INTO schema_meta(key, value) VALUES ($1, $2)
				 ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value`,
				"mig:"+name, h); err != nil {
				_ = tx.Rollback()
				return err
			}
		}
		return tx.Commit()
	}
	for name, h := range cur {
		if stored[name] == "" {
			// Newly added migration file; record it.
			if _, err := db.ExecContext(ctx,
				`INSERT INTO schema_meta(key, value) VALUES ($1, $2)
				 ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value`,
				"mig:"+name, h); err != nil {
				return err
			}
			continue
		}
		if stored[name] != h {
			return fmt.Errorf("%w: %s: want=%s got=%s",
				store.ErrMigrationTampered, name, stored[name], h)
		}
	}
	return nil
}

// ErrAlreadyApplied is returned when no migrations are pending.
var ErrAlreadyApplied = errors.New("migrate: already applied")
