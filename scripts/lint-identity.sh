#!/usr/bin/env bash
# scripts/lint-identity.sh — slice 1 security lints.
#
# Exits non-zero if any forbidden pattern is found in internal/identity/.
# See plan §9.5.

set -euo pipefail
ROOT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
cd "$ROOT_DIR"

DIR="internal/identity"

fail() {
    echo "lint-identity: FAIL: $1" >&2
    exit 1
}

# 1. Only jwt.ParseUnverified is permitted — no jwt.Parse or jwt.ParseWithClaims.
if grep -rnE 'jwt\.Parse\(|jwt\.ParseWithClaims\(' "$DIR"; then
    fail "forbidden jwt.Parse / jwt.ParseWithClaims call"
fi

# 2. Raw sub must never be logged via slog.
if grep -rnE 'slog\.[A-Za-z]+\("sub"' "$DIR"; then
    fail "slog.*(\"sub\",...) forbidden"
fi

# 3. source_ip / user_agent must never be logged via slog.
if grep -rnE 'slog\.[A-Za-z]+\("source_ip"|slog\.[A-Za-z]+\("user_agent"' "$DIR"; then
    fail "slog source_ip/user_agent forbidden"
fi

# 4. Legacy plan-B symbol must not reappear.
if grep -rn 'RoleDeltaHook' "$DIR"; then
    fail "legacy RoleDeltaHook symbol present"
fi

# 5. HS256/HS384/HS512 must not appear in non-test source files under
#    internal/identity/. The one legitimate reference is in the
#    TestValidate_RejectsHS256WhenJWKIsRSA test, which we allow by
#    excluding *_test.go from this grep.
offenders=$(grep -rnE 'HS256|HS384|HS512' "$DIR" --include='*.go' --exclude='*_test.go' || true)
if [ -n "$offenders" ]; then
    echo "$offenders" >&2
    fail "HS* reference in non-test file"
fi

# 6. Layering: tenant must not import config.
if grep -rn '"github.com/aifw/aifw/internal/config"' internal/tenant/; then
    fail "internal/tenant must not import internal/config"
fi

echo "lint-identity: OK"
exit 0
