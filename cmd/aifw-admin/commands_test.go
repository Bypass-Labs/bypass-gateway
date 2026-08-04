package main

import (
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
)

func TestRunCLIRejectsVersionArguments(t *testing.T) {
	t.Setenv("DATABASE_URL", "")
	t.Setenv("TEST_DATABASE_URL", "")
	if got := runCLI([]string{"version", "ignored"}); got != 2 {
		t.Fatalf("runCLI exit = %d, want 2", got)
	}
}

func TestRunCLIRejectsEmptyDatabaseURLAssignment(t *testing.T) {
	t.Setenv("DATABASE_URL", "")
	if got := runCLI([]string{"--database-url=", "version"}); got != 2 {
		t.Fatalf("runCLI exit = %d, want 2", got)
	}
}

func TestCommandsRejectUnexpectedArgumentsBeforeOpeningDatabase(t *testing.T) {
	ctx := context.Background()
	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))
	gf := globalFlags{}
	tests := []struct {
		name string
		run  func() int
	}{
		{"migrate", func() int { return runMigrate(ctx, logger, gf, []string{"up", "ignored"}) }},
		{"seed", func() int { return runSeed(ctx, logger, gf, []string{"--tenants-dir", "x", "ignored"}) }},
		{"tenant", func() int { return runTenant(ctx, logger, gf, []string{"list", "ignored"}) }},
		{"org", func() int {
			return runOrg(ctx, logger, gf, []string{
				"bind-auth-source", "--tenant", "tenant", "--source", "native",
				"--actor", "operator@example.com", "--reason", "verified ownership",
				"--confirm=BIND:tenant:native", "--yes", "ignored",
			})
		}},
		{"apikey", func() int {
			return runAPIKey(ctx, logger, gf, []string{"create", "tenant", "--sub", "subject", "--role", "user", "ignored"})
		}},
		{"role", func() int { return runRole(ctx, logger, gf, []string{"create-version", "--from-file", "x", "ignored"}) }},
		{"gdpr", func() int {
			return runGDPR(ctx, logger, gf, []string{"shred", "--tenant", "tenant", "ignored"})
		}},
		{"report", func() int {
			return runReport(ctx, logger, gf, []string{"verify-chain", "--tenant", "tenant", "ignored"})
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.run(); got != 2 {
				t.Fatalf("exit = %d, want 2", got)
			}
		})
	}
}

func TestOrgAuthSourceBindingRejectsUnsafeArgumentsBeforeOpeningDatabase(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))
	valid := []string{
		"bind-auth-source", "--tenant", "tenant-a", "--source", "native",
		"--actor", "operator@example.com", "--reason", "verified ownership",
		"--confirm=BIND:tenant-a:native", "--yes",
	}
	tests := []struct {
		name string
		args []string
	}{
		{name: "missing operation", args: nil},
		{name: "unknown operation", args: []string{"rebind"}},
		{name: "missing tenant", args: removeFlagPair(valid, "--tenant")},
		{name: "legacy is not a target", args: replaceArg(valid, "native", "legacy")},
		{name: "unknown source", args: replaceArg(valid, "native", "google")},
		{name: "missing actor", args: removeFlagPair(valid, "--actor")},
		{name: "missing reason", args: removeFlagPair(valid, "--reason")},
		{name: "wrong confirmation", args: replaceArg(valid, "--confirm=BIND:tenant-a:native", "--confirm=BIND:tenant-b:native")},
		{name: "missing yes", args: removeArg(valid, "--yes")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := runOrg(context.Background(), logger, globalFlags{}, tt.args); got != 2 {
				t.Fatalf("exit = %d, want 2", got)
			}
		})
	}
}

func removeFlagPair(args []string, flagName string) []string {
	out := append([]string(nil), args...)
	for i := 0; i+1 < len(out); i++ {
		if out[i] == flagName {
			return append(out[:i], out[i+2:]...)
		}
	}
	return out
}

func removeArg(args []string, value string) []string {
	out := append([]string(nil), args...)
	for i := range out {
		if out[i] == value {
			return append(out[:i], out[i+1:]...)
		}
	}
	return out
}

func replaceArg(args []string, old, replacement string) []string {
	out := append([]string(nil), args...)
	for i := range out {
		if out[i] == old {
			out[i] = replacement
			break
		}
	}
	return out
}

func TestMigrateDownRequiresExplicitTarget(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))
	got := runMigrate(context.Background(), logger, globalFlags{}, []string{"down", "--confirm=DOWN", "--yes"})
	if got != 2 {
		t.Fatalf("exit = %d, want 2", got)
	}
}

func TestReportDateRangeRejectedBeforeOpeningDatabase(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))
	got := runReport(context.Background(), logger, globalFlags{}, []string{
		"generate", "--tenant", "tenant", "--framework", "soc2", "--from", "2026-02-02",
		"--to", "2026-02-01", "--output", filepath.Join(t.TempDir(), "report.json"),
	})
	if got != 2 {
		t.Fatalf("exit = %d, want 2", got)
	}
}

func TestReportDiagnoseChainRejectsUnsafeTargetBeforeOpeningDatabase(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))
	for _, args := range [][]string{
		{"diagnose-chain", "--tenant", "tenant"},
		{"diagnose-chain", "--tenant", "tenant", "--record-id", "not-a-uuid"},
		{"diagnose-chain", "--tenant", "tenant", "--record-id", "894c9db8-dd00-4b65-a548-0e49e604fcfa", "ignored"},
	} {
		if got := runReport(context.Background(), logger, globalFlags{}, args); got != 2 {
			t.Fatalf("runReport(%q) = %d, want 2", args, got)
		}
	}
}

func TestReportFormatRejectedBeforeOpeningDatabase(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))
	got := runReport(context.Background(), logger, globalFlags{}, []string{
		"generate", "--tenant", "tenant", "--framework", "soc2", "--from", "2026-02-01",
		"--to", "2026-02-02", "--format", "html", "--output", filepath.Join(t.TempDir(), "report.html"),
	})
	if got != 2 {
		t.Fatalf("exit = %d, want 2", got)
	}
}

func TestWritePrivateFileAtomic(t *testing.T) {
	path := filepath.Join(t.TempDir(), "report.json")
	if err := writePrivateFileAtomic(path, []byte("report")); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0o600 {
		t.Fatalf("mode = %o, want 600", got)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) != "report" {
		t.Fatalf("contents = %q", raw)
	}
}
