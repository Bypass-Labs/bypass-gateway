#!/usr/bin/env bash
set -euo pipefail
ROOT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
cd "$ROOT_DIR"
TMP_DIR=$(mktemp -d "${TMPDIR:-/tmp}/aifw-lint-detection.XXXXXX")
trap 'rm -rf "$TMP_DIR"' EXIT
OUT="$TMP_DIR/output"
fail=0
# LINT_FIXTURE_INCLUDE=1 disables the fixture exclude so the
# lint-detection-fixture.sh script can run the same lint script and
# assert non-zero exit. Default behavior excludes the fixture file
# from production lint runs.
fixture_excludes=()
if [ "${LINT_FIXTURE_INCLUDE:-0}" != "1" ]; then
  fixture_excludes+=(--exclude='lint_fixture_test.go')
fi

check() {
  local name="$1"
  local pattern="$2"
  local scope="${3:-internal/detection/}"
  local -a grep_args=(-RInE --include='*.go')
  if [ "${#fixture_excludes[@]}" -gt 0 ]; then
    grep_args+=("${fixture_excludes[@]}")
  fi
  if grep "${grep_args[@]}" "$pattern" "$scope" > "$OUT" 2>&1; then
    if [ -s "$OUT" ]; then
      echo "lint-detection: forbidden pattern found ($name):"
      cat "$OUT"
      fail=1
    fi
  fi
}

# Legacy Slice-3 checks (kept).
check "regexp2 import"             'regexp2'
check "x/text import"              'golang.org/x/text'
check "slog of raw text"           'slog\..*"raw"'

# Slice-7 judge hygiene — applied to the whole detection tree. Each
# pattern matches a slog attribute key that would leak attacker-
# controlled bytes, secrets, or session-linkable identifiers if logged.
check "slog prompt"        'slog\.String\("prompt"'
check "slog raw"           'slog\.String\("raw"'
check "slog delimiter"     'slog\.String\("delimiter"'
check "slog nonce"         'slog\.String\("nonce"'
check "slog response"      'slog\.Any\("response"'
check "slog body"          'slog\.Any\("body"'
check "slog api_key"       'slog\.String\("api_key"'
check "slog authorization" 'slog\.String\("Authorization"'
check "slog bearer"        'slog\.String\("Bearer"'

# Judge-only checks. The scope argument keeps the rules/* tree
# (which doesn't construct HTTP transports) out of the false-positive
# blast radius.
check "insecure tls" 'InsecureSkipVerify[[:space:]]*:[[:space:]]*true' internal/detection/judge/
check "default http" 'http\.DefaultClient' internal/detection/judge/

if [ "$fail" -ne 0 ]; then exit 1; fi
echo "lint-detection: OK"
