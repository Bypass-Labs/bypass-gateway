#!/usr/bin/env bash
set -euo pipefail
ROOT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
cd "$ROOT_DIR"
TMP_DIR=$(mktemp -d "${TMPDIR:-/tmp}/aifw-lint-proxy.XXXXXX")
trap 'rm -rf "$TMP_DIR"' EXIT
OUT="$TMP_DIR/output"
fail=0
check() {
  local name="$1"
  local pattern="$2"
  local target="$3"
  if grep -RIn --include='*.go' --exclude='*_test.go' "$pattern" "$target" > "$OUT" 2>&1; then
    if [ -s "$OUT" ]; then
      echo "lint-proxy: forbidden pattern found ($name in $target):"
      cat "$OUT"
      fail=1
    fi
  fi
}

# llmclient + proxy must never use http.DefaultClient or stdlib http.Get/Post.
for tgt in internal/proxy internal/llmclient; do
  check "http.DefaultClient" 'http\.DefaultClient' "$tgt"
  check "http.Get"           'http\.Get(' "$tgt"
  check "http.Post"          'http\.Post(' "$tgt"
  check "fmt.Print"          'fmt\.Print' "$tgt"
  check "println"            '^\s*println(' "$tgt"
  # Never log raw scope_token bytes via slog
  check "slog scope_token"   'slog\..*"scope_token"\s*,\s*[^"]*jws' "$tgt"
done

# scope_token literal must NEVER be written to a ResponseWriter in proxy/llmclient
if grep -RIn --include='*.go' --exclude='*_test.go' 'w\.Write.*scope_token\|Write.*scope_token' internal/proxy internal/llmclient > "$OUT" 2>&1; then
  if [ -s "$OUT" ]; then
    echo "lint-proxy: scope_token written to ResponseWriter:"
    cat "$OUT"
    fail=1
  fi
fi

if [ "$fail" -ne 0 ]; then exit 1; fi
echo "lint-proxy: OK"
