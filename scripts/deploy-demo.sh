#!/usr/bin/env bash
# deploy-demo.sh — rebuild the Meridian demo binary and restart its service.
#
# Assumes HEAD is already at the revision you want to ship (the deploy workflow
# checks out the explicitly selected and tested branch head detached first).
# The build itself is
# performed from a clean archive of HEAD so untracked files in the self-hosted
# runner checkout cannot leak into the demo binary.
# Safe to run by hand from the repo root for a manual redeploy.
#
# Steps: build to a temp binary, retain the previous executable for rollback,
# atomically swap the new build in, install the owned nginx site, restart the
# systemd --user service, then gate on dependency-aware readiness.
set -euo pipefail

REPO_DIR="${REPO_DIR:-/home/walter/walter/ai-firewall-deploy}"
GO="${GO:-/home/walter/.local/go/bin/go}"
SERVICE="${SERVICE:-aifw-demo}"
HEALTH_URL="${HEALTH_URL:-http://127.0.0.1:48081/readyz}"
ROLLBACK_HEALTH_URL="${ROLLBACK_HEALTH_URL:-http://127.0.0.1:48081/healthz}"
PREFLIGHT_ADDR="${PREFLIGHT_ADDR:-127.0.0.1:48082}"
PREFLIGHT_HEALTH_URL="${PREFLIGHT_HEALTH_URL:-http://127.0.0.1:48082/readyz}"
# Cold starts verify the immutable audit chain and top up elapsed demo days.
# Give the production clone and live restart time to finish that work.
PREFLIGHT_ATTEMPTS="${PREFLIGHT_ATTEMPTS:-180}"

# systemctl --user needs these when invoked from a non-login context (CI runner).
export XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}"
umask 077

cd "$REPO_DIR"

BUILD_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/aifw-demo-build.XXXXXX")"
CANDIDATE_BIN="$BUILD_ROOT/aifw-demo.candidate"
PREFLIGHT_DUMP="$BUILD_ROOT/production.dump"
PREFLIGHT_ENV="$BUILD_ROOT/preflight.env"
POSTGRES_PARSE_FILE="$BUILD_ROOT/postgres-connection"
PREFLIGHT_CLONE_DB=""
PREFLIGHT_UNIT=""
AIFW_DEPLOY_PRODUCTION_DATABASE=""
AIFW_DEPLOY_CLONE_DATABASE_URL=""
preflight_clone_created=0
preflight_unit_started=0

cleanup_preflight_resources() {
  local failed=0
  if [ "$preflight_unit_started" -eq 1 ] && [ -n "$PREFLIGHT_UNIT" ]; then
    if ! systemctl --user stop "$PREFLIGHT_UNIT" >/dev/null 2>&1; then
      if systemctl --user is-active --quiet "$PREFLIGHT_UNIT" >/dev/null 2>&1; then
        systemctl --user kill --kill-whom=all --signal=SIGKILL "$PREFLIGHT_UNIT" >/dev/null 2>&1 || true
        systemctl --user stop "$PREFLIGHT_UNIT" >/dev/null 2>&1 || true
        if systemctl --user is-active --quiet "$PREFLIGHT_UNIT" >/dev/null 2>&1; then
          echo "ERROR: could not stop the disposable deployment preflight unit" >&2
          failed=1
        fi
      fi
    fi
    systemctl --user reset-failed "$PREFLIGHT_UNIT" >/dev/null 2>&1 || true
    preflight_unit_started=0
  fi
  if [ "$preflight_clone_created" -eq 1 ] && [ -n "$PREFLIGHT_CLONE_DB" ]; then
    local dropped=0
    for _ in 1 2 3; do
      if sudo -n -u postgres dropdb --if-exists --force --no-password "$PREFLIGHT_CLONE_DB" >/dev/null; then
        dropped=1
        preflight_clone_created=0
        break
      fi
      sleep 1
    done
    if [ "$dropped" -ne 1 ]; then
      echo "ERROR: could not drop the disposable deployment preflight database" >&2
      failed=1
    fi
  fi
  if ! rm -f "$PREFLIGHT_ENV" "$PREFLIGHT_DUMP" "$POSTGRES_PARSE_FILE"; then
    echo "ERROR: could not remove private deployment preflight files" >&2
    failed=1
  fi
  return "$failed"
}

# shellcheck disable=SC2317
cleanup() {
  # Invoked by the EXIT trap.
  local status=$?
  local preflight_cleanup_status=0
  trap - EXIT HUP INT TERM
  set +e
  cleanup_preflight_resources
  preflight_cleanup_status=$?
  rm -rf "$BUILD_ROOT"
  if [ "$status" -eq 0 ] && [ "$preflight_cleanup_status" -ne 0 ]; then
    status=$preflight_cleanup_status
  fi
  exit "$status"
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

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

require_preflight_command() {
  if ! command -v "$1" >/dev/null 2>&1; then
    echo "ERROR: deployment preflight requires $1" >&2
    return 1
  fi
}

configure_preflight_postgres() {
  local database_url_count production_url
  local local_postgres_port
  local -a parsed
  local i name value

  database_url_count="$(grep -Ec '^AIFW_DEMO_DATABASE_URL=.+$' "$ENV_FILE" || true)"
  if [ "$database_url_count" -ne 1 ]; then
    echo "ERROR: deployment preflight requires exactly one non-empty AIFW_DEMO_DATABASE_URL entry" >&2
    return 1
  fi
  production_url="$(awk -F= '
    $1 == "AIFW_DEMO_DATABASE_URL" {
      value = substr($0, index($0, "=") + 1)
      sub(/^[[:space:]]+/, "", value)
      sub(/[[:space:]]+$/, "", value)
      print value
    }
  ' "$ENV_FILE")"
  if [ -z "$production_url" ]; then
    echo "ERROR: deployment preflight database URL is empty" >&2
    return 1
  fi

  # Clear inherited libpq settings. The validated URI below is the sole source
  # of connection identity for both the production snapshot and its clone.
  for name in PGHOST PGPORT PGUSER PGPASSWORD PGSSLMODE PGSSLCERT PGSSLKEY \
    PGSSLROOTCERT PGSSLCRL PGSSLCRLDIR PGCONNECT_TIMEOUT PGAPPNAME PGOPTIONS \
    PGTARGETSESSIONATTRS PGCHANNELBINDING PGGSSENCMODE; do
    unset "$name"
  done

  if ! AIFW_DEPLOY_DATABASE_URL="$production_url" \
    AIFW_DEPLOY_CLONE_DATABASE="$PREFLIGHT_CLONE_DB" \
    python3 - >"$POSTGRES_PARSE_FILE" <<'PY'
import os
import sys
from urllib.parse import parse_qsl, quote, unquote, urlsplit, urlunsplit


def invalid():
    print("invalid AIFW_DEMO_DATABASE_URL for deployment preflight", file=sys.stderr)
    raise SystemExit(2)


try:
    raw = os.environ["AIFW_DEPLOY_DATABASE_URL"]
    clone_database = os.environ["AIFW_DEPLOY_CLONE_DATABASE"]
    if raw != raw.strip() or any(ord(ch) < 32 or ord(ch) == 127 for ch in raw):
        invalid()
    parsed = urlsplit(raw)
    if parsed.scheme not in {"postgres", "postgresql"} or parsed.fragment:
        invalid()
    if not parsed.hostname or not parsed.username or parsed.password is None:
        invalid()
    port = parsed.port or 5432
    database = unquote(parsed.path[1:]) if parsed.path.startswith("/") else ""
    if not database or "/" in database or not clone_database:
        invalid()

    components = {
        "PGHOST": unquote(parsed.hostname),
        "PGPORT": str(port),
        "PGUSER": unquote(parsed.username),
        "PGPASSWORD": unquote(parsed.password),
        "AIFW_DEPLOY_PRODUCTION_DATABASE": database,
        "AIFW_DEPLOY_CLONE_DATABASE_URL": urlunsplit((
            parsed.scheme,
            parsed.netloc,
            "/" + quote(clone_database, safe=""),
            parsed.query,
            "",
        )),
    }
    option_names = {
        "sslmode": "PGSSLMODE",
        "sslcert": "PGSSLCERT",
        "sslkey": "PGSSLKEY",
        "sslrootcert": "PGSSLROOTCERT",
        "sslcrl": "PGSSLCRL",
        "sslcrldir": "PGSSLCRLDIR",
        "connect_timeout": "PGCONNECT_TIMEOUT",
        "application_name": "PGAPPNAME",
        "options": "PGOPTIONS",
        "target_session_attrs": "PGTARGETSESSIONATTRS",
        "channel_binding": "PGCHANNELBINDING",
        "gssencmode": "PGGSSENCMODE",
    }
    seen_options = set()
    for key, value in parse_qsl(parsed.query, keep_blank_values=True, strict_parsing=True):
        if key not in option_names or key in seen_options:
            invalid()
        seen_options.add(key)
        components[option_names[key]] = value
    for value in components.values():
        if "\x00" in value or "\n" in value or "\r" in value:
            invalid()
except (KeyError, TypeError, ValueError, UnicodeError):
    invalid()

output = sys.stdout.buffer
for key, value in components.items():
    output.write(key.encode("ascii") + b"\0" + value.encode("utf-8") + b"\0")
PY
  then
    echo "ERROR: could not parse deployment preflight database configuration" >&2
    return 1
  fi

  mapfile -d '' -t parsed <"$POSTGRES_PARSE_FILE"
  if [ "${#parsed[@]}" -eq 0 ] || [ "$(( ${#parsed[@]} % 2 ))" -ne 0 ]; then
    echo "ERROR: deployment preflight database parser returned an invalid result" >&2
    return 1
  fi
  for ((i = 0; i < ${#parsed[@]}; i += 2)); do
    name="${parsed[i]}"
    value="${parsed[i + 1]}"
    case "$name" in
      AIFW_DEPLOY_PRODUCTION_DATABASE|AIFW_DEPLOY_CLONE_DATABASE_URL|PGHOST|PGPORT|PGUSER|PGPASSWORD|PGSSLMODE|PGSSLCERT|PGSSLKEY|PGSSLROOTCERT|PGSSLCRL|PGSSLCRLDIR|PGCONNECT_TIMEOUT|PGAPPNAME|PGOPTIONS|PGTARGETSESSIONATTRS|PGCHANNELBINDING|PGGSSENCMODE) ;;
      *)
        echo "ERROR: deployment preflight database parser returned an unexpected field" >&2
        return 1
        ;;
    esac
    printf -v "$name" '%s' "$value"
    case "$name" in
      PG*) export "${name?}" ;;
    esac
  done
  if [ -z "$AIFW_DEPLOY_PRODUCTION_DATABASE" ] || [ -z "$AIFW_DEPLOY_CLONE_DATABASE_URL" ] || \
    [ -z "${PGHOST:-}" ] || [ -z "${PGPORT:-}" ] || [ -z "${PGUSER:-}" ]; then
    echo "ERROR: deployment preflight database parser omitted required fields" >&2
    return 1
  fi
  rm -f "$POSTGRES_PARSE_FILE"

  # FORCE ROW LEVEL SECURITY protects several production tables from the
  # application role, so a faithful whole-database snapshot must use the local
  # PostgreSQL administrative identity. Refuse remote or ambiguous endpoints
  # instead of accidentally cloning a different cluster.
  case "$PGHOST" in
    127.0.0.1|localhost|::1) ;;
    *)
      echo "ERROR: deployment preflight requires a loopback PostgreSQL endpoint" >&2
      return 1
      ;;
  esac
  if ! sudo -n -u postgres true >/dev/null 2>&1; then
    echo "ERROR: deployment preflight requires passwordless access to the local PostgreSQL administrative identity" >&2
    return 1
  fi
  local_postgres_port="$(sudo -n -u postgres psql -X --no-psqlrc --dbname=postgres \
    --tuples-only --no-align --quiet --command='SHOW port')"
  if [ "$local_postgres_port" != "$PGPORT" ]; then
    echo "ERROR: deployment preflight database URI does not identify the local PostgreSQL cluster" >&2
    return 1
  fi
  if ! sudo -n -u postgres psql -X --no-psqlrc \
    --dbname="$AIFW_DEPLOY_PRODUCTION_DATABASE" --quiet \
    --command='SELECT 1' >/dev/null; then
    echo "ERROR: deployment preflight could not verify the local production database" >&2
    return 1
  fi
}

write_preflight_environment() {
  local line
  local database_entries=0

  : >"$PREFLIGHT_ENV"
  while IFS= read -r line || [ -n "$line" ]; do
    case "$line" in
      AIFW_DEMO_DATABASE_URL=*)
        database_entries=$((database_entries + 1))
        printf 'AIFW_DEMO_DATABASE_URL=%s\n' "$AIFW_DEPLOY_CLONE_DATABASE_URL" >>"$PREFLIGHT_ENV"
        ;;
      AIFW_DEMO_IGNORE_ENV_FILE=*) ;;
      *) printf '%s\n' "$line" >>"$PREFLIGHT_ENV" ;;
    esac
  done <"$ENV_FILE"
  if [ "$database_entries" -ne 1 ]; then
    echo "ERROR: could not create an unambiguous deployment preflight environment" >&2
    return 1
  fi
  printf 'AIFW_DEMO_IGNORE_ENV_FILE=1\n' >>"$PREFLIGHT_ENV"
  chmod 600 "$PREFLIGHT_ENV"
}

run_candidate_preflight() {
  local ready=0
  local i
  local unit_state

  for command in python3 pg_dump pg_restore createdb dropdb psql sudo systemd-run systemctl curl journalctl; do
    require_preflight_command "$command"
  done
  case "$PREFLIGHT_ADDR:$PREFLIGHT_HEALTH_URL" in
    127.0.0.1:48082:http://127.0.0.1:48082/readyz) ;;
    *)
      echo "ERROR: deployment preflight must use the dedicated 127.0.0.1:48082 listener" >&2
      return 1
      ;;
  esac
  case "$PREFLIGHT_ATTEMPTS" in
    ''|*[!0-9]*|0)
      echo "ERROR: PREFLIGHT_ATTEMPTS must be a positive integer" >&2
      return 1
      ;;
  esac

  if curl --silent --show-error --max-time 1 --output /dev/null "$PREFLIGHT_HEALTH_URL" >/dev/null 2>&1; then
    echo "ERROR: deployment preflight listener 127.0.0.1:48082 is already in use" >&2
    return 1
  fi

  if [ ! -r /proc/sys/kernel/random/uuid ]; then
    echo "ERROR: deployment preflight cannot generate a disposable database name" >&2
    return 1
  fi
  IFS= read -r PREFLIGHT_UNIT </proc/sys/kernel/random/uuid
  PREFLIGHT_UNIT="aifw-demo-preflight-${PREFLIGHT_UNIT//-/}"
  PREFLIGHT_CLONE_DB="aifw_preflight_${PREFLIGHT_UNIT#aifw-demo-preflight-}"
  configure_preflight_postgres

  echo "==> Snapshotting production database for isolated candidate preflight"
  # The runner shell intentionally owns the private dump; postgres only writes
  # the database stream and never needs access to BUILD_ROOT.
  # shellcheck disable=SC2024
  sudo -n -u postgres pg_dump \
    --dbname="$AIFW_DEPLOY_PRODUCTION_DATABASE" \
    --format=custom --serializable-deferrable >"$PREFLIGHT_DUMP"
  sudo -n -u postgres createdb --no-password --owner="$PGUSER" "$PREFLIGHT_CLONE_DB"
  preflight_clone_created=1
  # The private dump is likewise opened by the runner and streamed to postgres.
  # shellcheck disable=SC2024
  sudo -n -u postgres pg_restore \
    --exit-on-error --single-transaction \
    --dbname="$PREFLIGHT_CLONE_DB" <"$PREFLIGHT_DUMP"
  write_preflight_environment

  echo "==> Starting candidate against disposable production clone"
  preflight_unit_started=1
  if ! systemd-run --user --quiet --collect \
    --unit="$PREFLIGHT_UNIT" \
    --working-directory="$REPO_DIR" \
    --property="EnvironmentFile=$PREFLIGHT_ENV" \
    --property="NoNewPrivileges=yes" \
    --property="Restart=no" \
    --property="TimeoutStopSec=35" \
    --property="UMask=0077" \
    /usr/bin/env AIFW_DEMO_ALLOW_UNVERIFIED_NATIVE_SIGNUP=1 AIFW_DEMO_CAPTURE_CONTENT=1 "$CANDIDATE_BIN" \
    -addr "$PREFLIGHT_ADDR" -configs "$BUILD_ROOT/configs/demo"; then
    echo "ERROR: could not start the disposable deployment preflight unit" >&2
    return 1
  fi

  for ((i = 1; i <= PREFLIGHT_ATTEMPTS; i++)); do
    if curl --fail --silent --max-time 2 --output /dev/null "$PREFLIGHT_HEALTH_URL"; then
      sleep 1
      if systemctl --user is-active --quiet "$PREFLIGHT_UNIT" && \
        curl --fail --silent --max-time 2 --output /dev/null "$PREFLIGHT_HEALTH_URL"; then
        ready=1
        break
      fi
    fi
    unit_state="$(systemctl --user show --property=ActiveState --value "$PREFLIGHT_UNIT" 2>/dev/null || true)"
    case "$unit_state" in
      failed|inactive|'') break ;;
    esac
    sleep 1
  done
  if [ "$ready" -ne 1 ]; then
    echo "ERROR: candidate failed isolated production-clone readiness; live deployment was not touched" >&2
    journalctl --user -u "$PREFLIGHT_UNIT" -n 80 --no-pager >&2 || true
    return 1
  fi
  echo "==> Candidate passed isolated production-clone readiness"
  if ! cleanup_preflight_resources; then
    echo "ERROR: deployment preflight passed but disposable resource cleanup failed" >&2
    return 1
  fi
}

VERSION="$(git describe --tags --always --dirty 2>/dev/null || echo dev)"
echo "==> Building aifw-demo ($VERSION)"
git archive --format=tar HEAD | tar -x -C "$BUILD_ROOT"
BIN_DIR="$REPO_DIR/bin"
CURRENT_BIN="$BIN_DIR/aifw-demo"
PREVIOUS_BIN="$BIN_DIR/aifw-demo.previous"
(
  cd "$BUILD_ROOT"
  "$GO" build -trimpath \
    -ldflags "-s -w -X github.com/aifw/aifw/internal/version.Version=${VERSION}" \
    -o "$CANDIDATE_BIN" ./cmd/aifw-demo
)

run_candidate_preflight
if [ "${DEPLOY_PREFLIGHT_ONLY:-0}" = "1" ]; then
  echo "==> Candidate preflight-only run complete; live deployment was not touched"
  exit 0
fi

mkdir -p "$BIN_DIR"
if [ -f "$CURRENT_BIN" ]; then
  cp -p "$CURRENT_BIN" "$PREVIOUS_BIN.new"
  mv -f "$PREVIOUS_BIN.new" "$PREVIOUS_BIN"
fi
cp -p "$CANDIDATE_BIN" "$CURRENT_BIN.new"
mv -f "$CURRENT_BIN.new" "$CURRENT_BIN"
restore_previous_binary() {
  if [ -f "$PREVIOUS_BIN" ]; then
    mv -f "$PREVIOUS_BIN" "$CURRENT_BIN"
  else
    rm -f "$CURRENT_BIN"
  fi
}

warn_binary_only_rollback() {
  echo "WARNING: automatic rollback restores only the previous binary, not database migrations." >&2
  echo "WARNING: if the candidate advanced the schema, the previous binary may refuse to start." >&2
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
    warn_binary_only_rollback
    restore_previous_binary
    systemctl --user restart "$SERVICE" || true
    echo "==> Restored the previous demo binary" >&2
  else
    restore_previous_binary
  fi
  exit 1
fi

echo "==> Waiting for health"
for i in $(seq 1 180); do
  if curl -fsS --max-time 2 -o /dev/null "$HEALTH_URL"; then
    if [ "$NGINX_APPLIED" -eq 1 ]; then
      sudo rm -f "$NGINX_BACKUP" || true
    fi
    echo "==> Healthy after ${i} readiness checks — deploy OK ($VERSION)"
    exit 0
  fi
  sleep 1
done

echo "ERROR: ${SERVICE} did not pass health check at ${HEALTH_URL}" >&2
journalctl --user -u "$SERVICE" -n 40 --no-pager >&2 || true
rollback_nginx
if [ -f "$PREVIOUS_BIN" ]; then
  echo "==> Rolling back to the previous demo binary" >&2
  warn_binary_only_rollback
  restore_previous_binary
  systemctl --user restart "$SERVICE"
  for i in $(seq 1 180); do
    if curl -fsS --max-time 2 -o /dev/null "$ROLLBACK_HEALTH_URL"; then
      echo "==> Rollback healthy after ${i} readiness checks" >&2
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
