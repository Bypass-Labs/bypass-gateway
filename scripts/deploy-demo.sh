#!/usr/bin/env bash
# deploy-demo.sh — rebuild the Meridian demo binary and restart its service.
#
# Assumes the working tree is already at the revision you want to ship (the
# deploy workflow does `git fetch && git reset --hard origin/main` first).
# Safe to run by hand from the repo root for a manual redeploy.
#
# Steps: build to a temp binary, atomically swap it in (so the running process
# is never "text file busy"), restart the systemd --user service, then gate on
# /healthz so a broken build fails the deploy loudly instead of silently.
set -euo pipefail

REPO_DIR="${REPO_DIR:-/home/walter/walter/ai-firewall}"
GO="${GO:-/home/walter/.local/go/bin/go}"
SERVICE="${SERVICE:-aifw-demo}"
HEALTH_URL="${HEALTH_URL:-http://127.0.0.1:48081/healthz}"

# systemctl --user needs these when invoked from a non-login context (CI runner).
export XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}"

cd "$REPO_DIR"

VERSION="$(git describe --tags --always --dirty 2>/dev/null || echo dev)"
echo "==> Building aifw-demo ($VERSION)"
"$GO" build -trimpath \
  -ldflags "-s -w -X github.com/aifw/aifw/internal/version.Version=${VERSION}" \
  -o bin/aifw-demo.new ./cmd/aifw-demo
mv -f bin/aifw-demo.new bin/aifw-demo

echo "==> Restarting ${SERVICE}"
systemctl --user restart "$SERVICE"

echo "==> Waiting for health"
for i in $(seq 1 30); do
  if curl -fsS -o /dev/null "$HEALTH_URL"; then
    echo "==> Healthy after ${i}s — deploy OK ($VERSION)"
    exit 0
  fi
  sleep 1
done

echo "ERROR: ${SERVICE} did not pass health check at ${HEALTH_URL}" >&2
journalctl --user -u "$SERVICE" -n 40 --no-pager >&2 || true
exit 1
