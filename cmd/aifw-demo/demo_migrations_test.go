package main

import (
	"context"
	"database/sql"
	"errors"
	"log/slog"
	"slices"
	"testing"
)

func TestMigrateDemoSchemaWithFailsClosedInOrder(t *testing.T) {
	tests := []struct {
		name      string
		failAt    string
		wantCalls []string
	}{
		{name: "success", wantCalls: []string{"up", "compatibility", "verify"}},
		{name: "up", failAt: "up", wantCalls: []string{"up"}},
		{name: "compatibility", failAt: "compatibility", wantCalls: []string{"up", "compatibility"}},
		{name: "verify", failAt: "verify", wantCalls: []string{"up", "compatibility", "verify"}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			failure := errors.New("migration step failed")
			var calls []string
			record := func(step string) error {
				calls = append(calls, step)
				if tc.failAt == step {
					return failure
				}
				return nil
			}

			err := migrateDemoSchemaWith(context.Background(), nil, nil, demoMigrationOperations{
				up: func(context.Context, *sql.DB, *slog.Logger) error {
					return record("up")
				},
				assertCompatible: func(context.Context, *sql.DB) error {
					return record("compatibility")
				},
				verify: func(context.Context, *sql.DB) error {
					return record("verify")
				},
			})
			if tc.failAt == "" && err != nil {
				t.Fatalf("migrateDemoSchemaWith() error = %v", err)
			}
			if tc.failAt != "" && !errors.Is(err, failure) {
				t.Fatalf("migrateDemoSchemaWith() error = %v, want wrapped failure", err)
			}
			if !slices.Equal(calls, tc.wantCalls) {
				t.Fatalf("migration calls = %v, want %v", calls, tc.wantCalls)
			}
		})
	}
}
