#!/usr/bin/env bash
# Authenticated, read-only production smoke for the isolated super-admin plane.
set -euo pipefail
set +x
umask 077

case "${SUPER_ADMIN_BASE_URL:-}" in
  https://gateway.bypasslabs.ai|https://gateway.webcook.app) ;;
  *)
    echo "ERROR: production smoke target must be exactly https://gateway.bypasslabs.ai or https://gateway.webcook.app" >&2
    exit 2
    ;;
esac
readonly expected_base_url="$SUPER_ADMIN_BASE_URL"
if [ -z "${SUPER_ADMIN_EMAIL:-}" ] || [ -z "${SUPER_ADMIN_PASSWORD:-}" ]; then
  echo "ERROR: production super-admin smoke credentials are not configured" >&2
  exit 2
fi
export SUPER_ADMIN_EMAIL="${SUPER_ADMIN_EMAIL,,}"

work_dir="$(mktemp -d "${RUNNER_TEMP:-/tmp}/super-admin-production-smoke.XXXXXX")"
case "$work_dir" in
  "${RUNNER_TEMP:-/tmp}"/super-admin-production-smoke.*) ;;
  *)
    echo "ERROR: unexpected smoke workspace" >&2
    exit 2
    ;;
esac
cleanup() {
  unset SUPER_ADMIN_PASSWORD
  rm -rf -- "$work_dir"
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

login_request="$work_dir/login-request.json"
login_response="$work_dir/login-response.json"
session_response="$work_dir/session-response.json"
overview_response="$work_dir/overview-response.json"
logout_config="$work_dir/logout.curl"
cookie_jar="$work_dir/cookies.txt"

python3 - "$login_request" <<'PY'
import json
import os
import sys

with open(sys.argv[1], "x", encoding="utf-8") as stream:
    json.dump(
        {
            "email": os.environ["SUPER_ADMIN_EMAIL"],
            "password": os.environ["SUPER_ADMIN_PASSWORD"],
        },
        stream,
        separators=(",", ":"),
    )
PY
unset SUPER_ADMIN_PASSWORD

curl_common=(
  --silent
  --show-error
  --proto =https
  --tlsv1.2
  --max-redirs 0
  --connect-timeout 10
  --max-time 30
)

login_status="$(
  curl "${curl_common[@]}" \
    --request POST \
    --header "Origin: $expected_base_url" \
    --header "Content-Type: application/json" \
    --data-binary "@$login_request" \
    --cookie-jar "$cookie_jar" \
    --output "$login_response" \
    --write-out '%{http_code}' \
    "$expected_base_url/api/super-admin/login"
)"
rm -f -- "$login_request"
if [ "$login_status" != "200" ]; then
  echo "ERROR: production super-admin login returned HTTP $login_status" >&2
  exit 1
fi

csrf="$(
  python3 - "$login_response" <<'PY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as stream:
    payload = json.load(stream)
csrf = payload.get("csrf_token")
if payload.get("ok") is not True or not isinstance(csrf, str) or len(csrf) < 32:
    raise SystemExit("invalid login response")
print(csrf, end="")
PY
)"

session_status="$(
  curl "${curl_common[@]}" \
    --cookie "$cookie_jar" \
    --output "$session_response" \
    --write-out '%{http_code}' \
    "$expected_base_url/api/super-admin/session"
)"
if [ "$session_status" != "200" ]; then
  echo "ERROR: authenticated production session returned HTTP $session_status" >&2
  exit 1
fi
python3 - "$session_response" <<'PY'
import json
import os
import sys

with open(sys.argv[1], encoding="utf-8") as stream:
    payload = json.load(stream)
if payload.get("authenticated") is not True or payload.get("operator") != os.environ["SUPER_ADMIN_EMAIL"]:
    raise SystemExit("authenticated session identity mismatch")
PY

overview_status="$(
  curl "${curl_common[@]}" \
    --cookie "$cookie_jar" \
    --output "$overview_response" \
    --write-out '%{http_code}' \
    "$expected_base_url/api/super-admin/overview"
)"
if [ "$overview_status" != "200" ]; then
  echo "ERROR: production super-admin overview returned HTTP $overview_status" >&2
  exit 1
fi
python3 - "$overview_response" <<'PY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as stream:
    payload = json.load(stream)
if not isinstance(payload, dict) or not isinstance(payload.get("tenants"), list):
    raise SystemExit("production overview response has an unexpected shape")
PY

printf 'header = "X-CSRF-Token: %s"\n' "$csrf" >"$logout_config"
logout_status="$(
  curl "${curl_common[@]}" \
    --config "$logout_config" \
    --request POST \
    --header "Origin: $expected_base_url" \
    --cookie "$cookie_jar" \
    --output /dev/null \
    --write-out '%{http_code}' \
    "$expected_base_url/api/super-admin/logout"
)"
if [ "$logout_status" != "204" ]; then
  echo "ERROR: production super-admin logout returned HTTP $logout_status" >&2
  exit 1
fi

revoked_status="$(
  curl "${curl_common[@]}" \
    --cookie "$cookie_jar" \
    --output /dev/null \
    --write-out '%{http_code}' \
    "$expected_base_url/api/super-admin/session"
)"
if [ "$revoked_status" != "401" ]; then
  echo "ERROR: logged-out production session returned HTTP $revoked_status instead of 401" >&2
  exit 1
fi

echo "Production super-admin authenticated read/logout smoke passed"
