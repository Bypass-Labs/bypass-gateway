#!/usr/bin/env bash
# deploy-demo.sh — rebuild the Meridian demo binary and restart its service.
#
# Assumes HEAD is already at the revision you want to ship (the deploy workflow
# does `git fetch && git reset --hard origin/main` first). The build itself is
# performed from a clean archive of HEAD so untracked files in the self-hosted
# runner checkout cannot leak into the demo binary.
# Safe to run by hand from the repo root for a manual redeploy.
#
# Steps: build to a temp binary, retain the previous executable for rollback,
# atomically swap the new build in, install the owned nginx site, restart the
# systemd --user service, then gate on dependency-aware readiness.
set -euo pipefail

REPO_DIR="${REPO_DIR:-/home/walter/walter/ai-firewall}"
GO="${GO:-/home/walter/.local/go/bin/go}"
SERVICE="${SERVICE:-aifw-demo}"
HEALTH_URL="${HEALTH_URL:-http://127.0.0.1:48081/readyz}"
ROLLBACK_HEALTH_URL="${ROLLBACK_HEALTH_URL:-http://127.0.0.1:48081/healthz}"

# systemctl --user needs these when invoked from a non-login context (CI runner).
export XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}"

cd "$REPO_DIR"

BUILD_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/aifw-demo-build.XXXXXX")"
cleanup() {
  # Invoked by the EXIT trap.
  # shellcheck disable=SC2317
  rm -rf "$BUILD_ROOT"
}
trap cleanup EXIT

# Ensure .env.demo exists. It holds runtime credentials and is not in git.
ENV_FILE="$REPO_DIR/.env.demo"
if [ ! -f "$ENV_FILE" ] || [ -L "$ENV_FILE" ]; then
  echo "ERROR: $ENV_FILE is missing or is not a regular file." >&2
  echo "Install the demo runtime credentials as a private regular file before deploying." >&2
  exit 1
fi
chmod 600 "$ENV_FILE"

# A durable audit database requires a stable pseudonym key across deploys.
# Check presence without sourcing the secret file as executable shell code.
if grep -Eq '^AIFW_DEMO_DATABASE_URL=.+$' "$ENV_FILE"; then
  direct_key_count="$(grep -Ec '^AIFW_DEMO_AUDIT_HMAC_KEY=.+$' "$ENV_FILE" || true)"
  file_key_count="$(grep -Ec '^AIFW_DEMO_AUDIT_HMAC_KEY_FILE=.+$' "$ENV_FILE" || true)"
  if [ "$((direct_key_count + file_key_count))" -ne 1 ]; then
    echo "ERROR: database-backed demo requires exactly one audit HMAC key source." >&2
    echo "Set AIFW_DEMO_AUDIT_HMAC_KEY or AIFW_DEMO_AUDIT_HMAC_KEY_FILE in $ENV_FILE." >&2
    exit 1
  fi
  if [ "$file_key_count" -eq 1 ]; then
    audit_key_ref="$(awk -F= '
      $1 == "AIFW_DEMO_AUDIT_HMAC_KEY_FILE" {
        value = substr($0, index($0, "=") + 1)
        sub(/^[[:space:]]+/, "", value)
        sub(/[[:space:]]+$/, "", value)
        print value
      }
    ' "$ENV_FILE")"
    case "$audit_key_ref" in
      /*) audit_key_path="$audit_key_ref" ;;
      *) audit_key_path="$REPO_DIR/$audit_key_ref" ;;
    esac
    if [ ! -f "$audit_key_path" ] || [ -L "$audit_key_path" ] || [ ! -r "$audit_key_path" ]; then
      echo "ERROR: configured audit HMAC key file must be a readable regular file." >&2
      exit 1
    fi
    if [ "$(stat -c '%s' "$audit_key_path")" -gt 4096 ] || [ -n "$(find "$audit_key_path" -prune -perm /077 -print -quit)" ]; then
      echo "ERROR: configured audit HMAC key file must be at most 4096 bytes and inaccessible to group/other users." >&2
      exit 1
    fi
  fi
fi

VERSION="$(git describe --tags --always --dirty 2>/dev/null || echo dev)"
echo "==> Building aifw-demo ($VERSION)"
git archive --format=tar HEAD | tar -x -C "$BUILD_ROOT"
BIN_DIR="$REPO_DIR/bin"
CURRENT_BIN="$BIN_DIR/aifw-demo"
PREVIOUS_BIN="$BIN_DIR/aifw-demo.previous"
mkdir -p "$BIN_DIR"
(
  cd "$BUILD_ROOT"
  "$GO" build -trimpath \
    -ldflags "-s -w -X github.com/aifw/aifw/internal/version.Version=${VERSION}" \
    -o "$CURRENT_BIN.new" ./cmd/aifw-demo
)
if [ -f "$CURRENT_BIN" ]; then
  cp -p "$CURRENT_BIN" "$PREVIOUS_BIN.new"
  mv -f "$PREVIOUS_BIN.new" "$PREVIOUS_BIN"
fi
mv -f "$CURRENT_BIN.new" "$CURRENT_BIN"
restore_previous_binary() {
  if [ -f "$PREVIOUS_BIN" ]; then
    mv -f "$PREVIOUS_BIN" "$CURRENT_BIN"
  else
    rm -f "$CURRENT_BIN"
  fi
}

# Install the owned nginx site when nginx and sudo are available. Once managed,
# validation or reload failures abort and restore the previous site.
NGINX_SRC="$REPO_DIR/deployments/nginx/gateway-demo.conf"
NGINX_DST="/etc/nginx/sites-available/gateway-demo.conf"
NGINX_BACKUP="${NGINX_DST}.aifw-backup"
NGINX_APPLIED=0
rollback_nginx() {
  if [ "$NGINX_APPLIED" -eq 1 ]; then
    restore_nginx_site
    if sudo nginx -t >/dev/null 2>&1; then
      sudo systemctl reload nginx || true
    fi
    NGINX_APPLIED=0
  fi
}
if [ -f "$NGINX_SRC" ] && command -v nginx >/dev/null 2>&1 && command -v sudo >/dev/null 2>&1; then
  echo "==> Installing nginx config"
  if sudo test -f "$NGINX_DST"; then
    sudo cp "$NGINX_DST" "$NGINX_BACKUP"
  else
    sudo rm -f "$NGINX_BACKUP"
  fi
  restore_nginx_site() {
    if sudo test -f "$NGINX_BACKUP"; then
      sudo mv -f "$NGINX_BACKUP" "$NGINX_DST"
    else
      sudo rm -f "$NGINX_DST" /etc/nginx/sites-enabled/gateway-demo.conf
    fi
  }
  if sudo install -m 0644 "$NGINX_SRC" "$NGINX_DST" 2>/dev/null; then
    if ! sudo ln -sf "$NGINX_DST" /etc/nginx/sites-enabled/gateway-demo.conf 2>/dev/null; then
      echo "ERROR: could not enable the owned nginx site" >&2
      restore_nginx_site
      restore_previous_binary
      exit 1
    fi
    if sudo nginx -t 2>&1; then
      if sudo systemctl reload nginx; then
        NGINX_APPLIED=1
        echo "==> nginx config installed and reloaded"
      else
        echo "ERROR: nginx reload failed; restoring the previous owned site" >&2
        restore_nginx_site
        if sudo nginx -t >/dev/null 2>&1; then
          sudo systemctl reload nginx || true
        fi
        restore_previous_binary
        exit 1
      fi
    else
      echo "ERROR: nginx config test failed; restoring the previous owned site" >&2
      restore_nginx_site
      restore_previous_binary
      exit 1
    fi
  else
    echo "ERROR: could not install the owned nginx config" >&2
    restore_nginx_site
    restore_previous_binary
    exit 1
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
if ! systemctl --user restart "$SERVICE"; then
  echo "ERROR: failed to restart ${SERVICE}" >&2
  rollback_nginx
  if [ -f "$PREVIOUS_BIN" ]; then
    restore_previous_binary
    systemctl --user restart "$SERVICE" || true
    echo "==> Restored the previous demo binary" >&2
  else
    restore_previous_binary
  fi
  exit 1
fi

echo "==> Waiting for health"
for i in $(seq 1 30); do
  if curl -fsS -o /dev/null "$HEALTH_URL"; then
    if [ "$NGINX_APPLIED" -eq 1 ]; then
      sudo rm -f "$NGINX_BACKUP" || true
    fi
    echo "==> Healthy after ${i}s — deploy OK ($VERSION)"
    exit 0
  fi
  sleep 1
done

echo "ERROR: ${SERVICE} did not pass health check at ${HEALTH_URL}" >&2
journalctl --user -u "$SERVICE" -n 40 --no-pager >&2 || true
rollback_nginx
if [ -f "$PREVIOUS_BIN" ]; then
  echo "==> Rolling back to the previous demo binary" >&2
  restore_previous_binary
  systemctl --user restart "$SERVICE"
  for i in $(seq 1 15); do
    if curl -fsS -o /dev/null "$ROLLBACK_HEALTH_URL"; then
      echo "==> Rollback healthy after ${i}s" >&2
      exit 1
    fi
    sleep 1
  done
  echo "ERROR: rollback also failed its health check" >&2
  journalctl --user -u "$SERVICE" -n 40 --no-pager >&2 || true
else
  restore_previous_binary
  systemctl --user stop "$SERVICE" || true
fi
exit 1
