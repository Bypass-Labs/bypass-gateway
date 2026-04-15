#!/usr/bin/env bash
# lint-store.sh — CI gate for the Postgres-backed store.
#
# Enforces plan §21 forbidden patterns: string-concat / Sprintf-built
# SQL, password/DSN/plaintext/salt logging, database/sql driver usage,
# and testcontainers imports outside build-tagged files.
set -euo pipefail

fail=0
paths=(internal/store cmd/aifw-admin)

check() {
  local name="$1"
  local pattern="$2"
  for p in "${paths[@]}"; do
    if grep -RIn --include='*.go' --exclude='*_test.go' -E "$pattern" "$p" > /tmp/lint-store.out 2>&1; then
      if [ -s /tmp/lint-store.out ]; then
        echo "lint-store: forbidden pattern ($name) in $p:"
        cat /tmp/lint-store.out
        fail=1
      fi
    fi
  done
}

# SQL construction heuristics — pgx uses $1,$2 placeholders, never
# Sprintf or string concat.
check "sprintf-select" 'fmt\.Sprintf\([^)]*SELECT'
check "sprintf-insert" 'fmt\.Sprintf\([^)]*INSERT'
check "sprintf-update" 'fmt\.Sprintf\([^)]*UPDATE'
check "sprintf-delete" 'fmt\.Sprintf\([^)]*DELETE'

# Secrets logging.
check "slog-password"  'slog\.String\("password"'
check "slog-dsn"       'slog\.String\("dsn"'
check "slog-plaintext" 'slog\.String\("plaintext"'
check "slog-salt"      'slog\.String\("salt"'
check "slog-actor-sub" 'slog\.String\("actor_sub"'

# API key plaintext literal — the only place the aifw_ prefix appears
# in code should be the CreateAPIKey implementation that generates it.
if grep -RIn --include='*.go' --exclude='*_test.go' -E '"aifw_[A-Za-z0-9_-]{20,}"' "${paths[@]}" > /tmp/lint-store.out 2>&1; then
  if [ -s /tmp/lint-store.out ]; then
    echo "lint-store: API key plaintext literal:"
    cat /tmp/lint-store.out
    fail=1
  fi
fi

# database/sql query/exec usage — must go through pgx. Importing
# "database/sql" for typed *sql.DB is allowed (goose bridge); using
# its query methods is not.
if grep -RIn --include='*.go' --exclude='*_test.go' -E '\bsql\.(Open|Query|Exec|QueryRow|QueryContext|ExecContext|QueryRowContext)\(' internal/store/pgstore cmd/aifw-admin > /tmp/lint-store.out 2>&1; then
  if [ -s /tmp/lint-store.out ]; then
    echo "lint-store: database/sql query methods outside migrate/:"
    cat /tmp/lint-store.out
    fail=1
  fi
fi

# testcontainers must only appear under //go:build integration.
if grep -RIn --include='*.go' 'testcontainers' "${paths[@]}" > /tmp/lint-store.out 2>&1; then
  if [ -s /tmp/lint-store.out ]; then
    echo "lint-store: testcontainers import found (integration tests should use local Postgres):"
    cat /tmp/lint-store.out
    fail=1
  fi
fi

# RLS defense-in-depth: direct pool writes to tenant-scoped tables are
# forbidden. Writes to api_keys, tenant_salts, and tenant_issuers must
# go through a tx that calls set_config('app.current_tenant', ...) so
# the RLS policy receives the tenant context. Reads on tenant_issuers
# are exempt (migration 0010 makes them cross-tenant readable for JWT
# auth discovery). Reads on api_keys / tenant_salts must use a tx.
#
# The heuristic looks for "p.pool." followed by Exec or Query within a
# few lines of one of the scoped table names. False positives can be
# silenced with the comment marker //aifw:admin-scope on the statement.
if grep -RInEB2 --include='*.go' --exclude='*_test.go' \
    'p\.pool\.(Exec|Query|QueryRow)\(' internal/store/pgstore \
    > /tmp/lint-store.raw 2>&1; then
  awk '
    /INSERT INTO tenant_issuers|UPDATE tenant_issuers|DELETE FROM tenant_issuers|api_keys|tenant_salts/ {
      if (!/aifw:admin-scope/) print
    }
  ' /tmp/lint-store.raw > /tmp/lint-store.out 2>&1 || true
  if [ -s /tmp/lint-store.out ]; then
    echo "lint-store: direct pool access to RLS-scoped table (use tx + set_config):"
    cat /tmp/lint-store.out
    fail=1
  fi
fi

if [ "$fail" -ne 0 ]; then exit 1; fi
echo "lint-store: OK"
