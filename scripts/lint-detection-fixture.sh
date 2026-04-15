#!/usr/bin/env bash
# Run the production lint-detection script and assert it FAILS — the
# lint_fixture file in internal/detection/judge contains every pattern
# the lint forbids, so a passing exit code here would mean the lint
# rules don't actually catch the things they're supposed to.
set -uo pipefail
if LINT_FIXTURE_INCLUDE=1 ./scripts/lint-detection.sh; then
  echo "lint-detection-fixture: expected lint to FAIL but it passed"
  exit 1
fi
echo "lint-detection-fixture: OK (lint correctly failed)"
exit 0
