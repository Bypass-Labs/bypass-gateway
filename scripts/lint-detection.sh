#!/usr/bin/env bash
set -euo pipefail
fail=0
check() {
  local name="$1"
  local pattern="$2"
  if grep -RIn --include='*.go' "$pattern" internal/detection/ > /tmp/lint-detection.out 2>&1; then
    if [ -s /tmp/lint-detection.out ]; then
      echo "lint-detection: forbidden pattern found ($name):"
      cat /tmp/lint-detection.out
      fail=1
    fi
  fi
}
check "regexp2 import"             'regexp2'
check "x/text import"              'golang.org/x/text'
check "slog of raw text"           'slog\..*"raw"'
if [ "$fail" -ne 0 ]; then exit 1; fi
echo "lint-detection: OK"
