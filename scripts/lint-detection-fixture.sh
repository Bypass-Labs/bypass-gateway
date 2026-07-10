#!/usr/bin/env bash
# Run the production lint-detection script and assert it FAILS — the
# lint_fixture file in internal/detection/judge contains every pattern
# the lint forbids, so a passing exit code here would mean the lint
# rules don't actually catch the things they're supposed to.
set -uo pipefail
ROOT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
TMP_DIR=$(mktemp -d "${TMPDIR:-/tmp}/aifw-lint-fixture.XXXXXX")
trap 'rm -rf "$TMP_DIR"' EXIT
OUT="$TMP_DIR/output"
if LINT_FIXTURE_INCLUDE=1 "$ROOT_DIR/scripts/lint-detection.sh" >"$OUT" 2>&1; then
  echo "lint-detection-fixture: expected lint to FAIL but it passed"
  exit 1
fi
if ! grep -q 'lint-detection: forbidden pattern found' "$OUT"; then
  echo "lint-detection-fixture: lint failed for an unexpected reason" >&2
  cat "$OUT" >&2
  exit 1
fi
echo "lint-detection-fixture: OK (lint correctly failed)"
exit 0
