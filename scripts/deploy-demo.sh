#!/usr/bin/env bash
# deploy-demo.sh — rebuild the Meridian demo binary and restart its service.
#
# Assumes the working tree is already at the revision you want to ship (the
# deploy workflow does `git fetch && git reset --hard origin/main` first).
# Safe to run by hand from the repo root for a manual redeploy.
#
# Steps: build to a temp binary, atomically swap it in (so the running process
# is never "text file busy"), install nginx config, restart the systemd --user
# service, then gate on /healthz so a broken build fails the deploy loudly
# instead of silently.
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

# Install nginx config if sudo is available. Non-fatal if it fails
# (e.g. first deploy on a box without nginx yet).
NGINX_SRC="$REPO_DIR/deployments/nginx/gateway-demo.conf"
NGINX_DST="/etc/nginx/sites-available/gateway-demo.conf"
if [ -f "$NGINX_SRC" ] && command -v nginx >/dev/null 2>&1; then
  echo "==> Installing nginx config"
  if sudo cp "$NGINX_SRC" "$NGINX_DST" 2>/dev/null; then
    sudo ln -sf "$NGINX_DST" /etc/nginx/sites-enabled/gateway-demo.conf 2>/dev/null || true
    # Remove old default site if it has auth_basic that blocks the demo.
    sudo rm -f /etc/nginx/sites-enabled/default 2>/dev/null || true
    if sudo nginx -t 2>/dev/null; then
      sudo systemctl reload nginx
      echo "==> nginx config installed and reloaded"
    else
      echo "WARN: nginx config test failed, skipping reload" >&2
    fi
  else
    echo "WARN: could not install nginx config (no sudo?), skipping" >&2
  fi
fi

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
