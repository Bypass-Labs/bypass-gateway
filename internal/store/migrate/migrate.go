// Package migrate is the goose-backed migration driver for the
// Postgres-backed store. Migrations are //go:embed-ed from the
// repository root migrations/ directory so the daemon binary carries
// them and can apply them without any on-disk artifact.
package migrate

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"embed"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"sort"
	"strings"

	"github.com/aifw/aifw/internal/store"
	"github.com/pressly/goose/v3"
)

// Embedded migrations. The path is relative to the calling file, so we
// include the repository root migrations/ tree via a replacement file.
//
//go:embed all:sql/*.sql
var migrationsFS embed.FS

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
	if _, err := db.ExecContext(ctx, "SELECT pg_advisory_lock(2716827461)"); err != nil {
		return fmt.Errorf("migrate: advisory lock: %w", err)
	}
	defer func() { _, _ = db.ExecContext(context.Background(), "SELECT pg_advisory_unlock(2716827461)") }()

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
	goose.SetBaseFS(fsView())
	if err := goose.SetDialect("postgres"); err != nil {
		return err
	}
	return goose.DownToContext(ctx, db, ".", toVersion)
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
