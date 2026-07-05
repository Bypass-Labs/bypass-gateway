#!/usr/bin/env bash
# deploy-demo.sh — rebuild the Meridian demo binary and restart its service.
#
# Assumes HEAD is already at the revision you want to ship (the deploy workflow
# does `git fetch && git reset --hard origin/main` first). The build itself is
# performed from a clean archive of HEAD so untracked files in the self-hosted
# runner checkout cannot leak into the demo binary.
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

BUILD_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/aifw-demo-build.XXXXXX")"
cleanup() {
  rm -rf "$BUILD_ROOT"
}
trap cleanup EXIT

# Ensure .env.demo exists — it holds Firebase keys and is not in git.
ENV_FILE="$REPO_DIR/.env.demo"
if [ ! -f "$ENV_FILE" ]; then
  echo "ERROR: $ENV_FILE not found." >&2
  echo "This file holds Firebase credentials and must be created manually on the server." >&2
  echo "Copy it from a secure source or create it with the required FIREBASE_* variables." >&2
  exit 1
fi

VERSION="$(git describe --tags --always --dirty 2>/dev/null || echo dev)"
echo "==> Building aifw-demo ($VERSION)"
git archive --format=tar HEAD | tar -x -C "$BUILD_ROOT"
mkdir -p "$REPO_DIR/bin"
(
  cd "$BUILD_ROOT"
  "$GO" build -trimpath \
    -ldflags "-s -w -X github.com/aifw/aifw/internal/version.Version=${VERSION}" \
    -o "$REPO_DIR/bin/aifw-demo.new" ./cmd/aifw-demo
)
mv -f "$REPO_DIR/bin/aifw-demo.new" "$REPO_DIR/bin/aifw-demo"

# Install nginx config if sudo is available. Non-fatal if it fails
# (e.g. first deploy on a box without nginx yet).
NGINX_SRC="$REPO_DIR/deployments/nginx/gateway-demo.conf"
NGINX_DST="/etc/nginx/sites-available/gateway-demo.conf"
if [ -f "$NGINX_SRC" ] && command -v nginx >/dev/null 2>&1; then
  echo "==> Installing nginx config"
  if sudo cp "$NGINX_SRC" "$NGINX_DST" 2>/dev/null; then
    sudo ln -sf "$NGINX_DST" /etc/nginx/sites-enabled/gateway-demo.conf 2>/dev/null || true
    # Remove ALL other enabled sites that could shadow our server block.
    # Our config is the only one this server needs.
    for f in /etc/nginx/sites-enabled/*; do
      [ -f "$f" ] && [ "$(basename "$f")" != "gateway-demo.conf" ] && sudo rm -f "$f" 2>/dev/null && echo "   removed conflicting: $f" || true
    done
    # Also clean up conf.d entries with server blocks (e.g. certbot auto-generated).
    for f in /etc/nginx/conf.d/*.conf; do
      if [ -f "$f" ] && sudo grep -q "server_name" "$f" 2>/dev/null; then
        sudo rm -f "$f" 2>/dev/null && echo "   removed conflicting conf.d: $f" || true
      fi
    done
    # Log what's left for debugging.
    echo "   enabled sites: $(ls /etc/nginx/sites-enabled/ 2>/dev/null || echo none)"
    echo "   conf.d: $(ls /etc/nginx/conf.d/ 2>/dev/null || echo none)"
    if sudo nginx -t 2>&1; then
      sudo systemctl reload nginx
      echo "==> nginx config installed and reloaded"
    else
      echo "WARN: nginx config test failed, skipping reload" >&2
    fi
  else
    echo "WARN: could not install nginx config (no sudo?), skipping" >&2
  fi
fi

# Install systemd user unit if it has changed.
UNIT_SRC="$REPO_DIR/deployments/systemd/aifw-demo.service"
UNIT_DIR="${HOME}/.config/systemd/user"
UNIT_DST="${UNIT_DIR}/aifw-demo.service"
if [ -f "$UNIT_SRC" ]; then
  mkdir -p "$UNIT_DIR"
  if ! cmp -s "$UNIT_SRC" "$UNIT_DST" 2>/dev/null; then
    cp "$UNIT_SRC" "$UNIT_DST"
    systemctl --user daemon-reload
    echo "==> systemd unit installed and reloaded"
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
