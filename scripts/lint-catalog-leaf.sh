#!/usr/bin/env bash
# scripts/lint-catalog-leaf.sh — Slice 2 leaf-dependency gate.
#
# Asserts that internal/catalog imports ZERO packages under
# github.com/aifw/aifw/internal/. The catalog is a dependency leaf by
# design — see /tmp/slice2_plan_FINAL.md §12.

set -euo pipefail

PKG="github.com/aifw/aifw/internal/catalog"

if ! command -v go >/dev/null 2>&1; then
    export PATH="$HOME/.local/go/bin:$HOME/go/bin:$PATH"
fi

offenders=$(go list -deps "$PKG" | grep '^github.com/aifw/aifw/internal/' | grep -v "^${PKG}$" || true)

if [ -n "$offenders" ]; then
    echo "lint-catalog-leaf: FAIL: catalog must not import internal/* packages:" >&2
    echo "$offenders" >&2
    exit 1
fi

# Similarly: policy/abac must be a subtree-leaf — no internal/* deps.
ABAC="github.com/aifw/aifw/internal/policy/abac"
offenders_abac=$(go list -deps "$ABAC" | grep '^github.com/aifw/aifw/internal/' | grep -v "^${ABAC}$" || true)
if [ -n "$offenders_abac" ]; then
    echo "lint-catalog-leaf: FAIL: policy/abac must not import internal/* packages:" >&2
    echo "$offenders_abac" >&2
    exit 1
fi

echo "lint-catalog-leaf: OK"
exit 0
