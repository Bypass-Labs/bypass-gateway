//go:build lint_fixture

package judge

import "log/slog"

// This file deliberately contains every pattern the lint-detection
// script forbids. It is gated behind the `lint_fixture` build tag so it
// never compiles in normal `go test ./...` runs and never ships in any
// production binary. The CI job scripts/lint-detection-fixture.sh runs
// the lint script with this file present and asserts the script exits
// non-zero, proving the lint rules actually fire.

func lintFixture() {
	slog.String("prompt", "x")
	slog.String("raw", "x")
	slog.String("delimiter", "x")
	slog.String("nonce", "x")
	slog.Any("response", nil)
	slog.Any("body", nil)
	slog.String("api_key", "x")
	slog.String("Authorization", "x")
	slog.String("Bearer", "x")
	// The TLS / DefaultClient strings below appear verbatim so the
	// judge-scoped grep patterns find them. They are commented out
	// because we don't actually want to construct a bad transport.
	// InsecureSkipVerify : true
	// http.DefaultClient
}
