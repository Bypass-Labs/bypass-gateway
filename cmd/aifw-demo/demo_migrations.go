package main

import (
	"context"
	"database/sql"
	"fmt"
	"log/slog"

	"github.com/aifw/aifw/internal/store/migrate"
)

type demoMigrationOperations struct {
	up               func(context.Context, *sql.DB, *slog.Logger) error
	assertCompatible func(context.Context, *sql.DB) error
	verify           func(context.Context, *sql.DB) error
}

func migrateDemoSchema(ctx context.Context, db *sql.DB, logger *slog.Logger) error {
	return migrateDemoSchemaWith(ctx, db, logger, demoMigrationOperations{
		up:               migrate.Up,
		assertCompatible: migrate.AssertNotNewerThanBinary,
		verify:           migrate.Verify,
	})
}

func migrateDemoSchemaWith(ctx context.Context, db *sql.DB, logger *slog.Logger, ops demoMigrationOperations) error {
	if err := ops.up(ctx, db, logger); err != nil {
		return fmt.Errorf("apply migrations: %w", err)
	}
	if err := ops.assertCompatible(ctx, db); err != nil {
		return fmt.Errorf("check schema compatibility: %w", err)
	}
	if err := ops.verify(ctx, db); err != nil {
		return fmt.Errorf("verify migrations: %w", err)
	}
	return nil
}
