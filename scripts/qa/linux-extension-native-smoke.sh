#!/usr/bin/env bash
set -euo pipefail
set -o noclobber

usage() {
  cat <<'EOF'
Usage: linux-extension-native-smoke.sh OPTIONS

The native-browser mode is also used by the macOS package qualification with
an isolated Google Chrome executable and disposable profiles.

Required:
  --browser-mode MODE        native or snap
  --extension-zip FILE       Release-shaped wcf-sensor-chrome.zip
  --corpus FILE              51-case managed rule corpus
  --desktop-report FILE      121-case desktop policy oracle
  --evidence-dir DIR         Existing evidence output directory
  --state-parent DIR         Existing directory for disposable browser state
  --gateway-url URL          Enrollment smoke gateway origin

Native mode:
  --browser FILE             Native Chromium executable

Optional:
  --browser-arg ARG          Safe local diagnostic browser argument (repeatable)
  --extension-install-mode MODE
                             command-line (Chromium) or macos-ui (Google Chrome)
  --app-id ID                Extension enrollment App ID (smoke-new-app)
  --profile-prefix NAME      Synthetic profile/evidence prefix
  --expected-version VERSION Expected extension manifest version
  --page-base-url URL        Deterministic AI composer base URL
EOF
}

die() {
  printf 'linux-extension-native-smoke: %s\n' "$*" >&2
  exit 1
}

canonical_existing() {
  python3 -c 'import os,sys; p=os.path.realpath(sys.argv[1]); sys.exit(1) if not os.path.exists(p) else print(p)' "$1"
}

require_value() {
  (($# >= 2)) && [[ -n "$2" ]] || die "missing value for $1"
}

browser_mode=''
browser=''
browser_extra_args=()
extension_install_mode='command-line'
extension_zip=''
corpus=''
desktop_report=''
evidence_dir=''
state_parent=''
gateway_url=''
app_id='smoke-new-app'
profile_prefix='linux-extension'
expected_version='0.2.0'
page_base_url='https://claude.ai/extension-e2e'

while (($#)); do
  case "$1" in
    --browser-mode) require_value "$@"; browser_mode="$2"; shift 2 ;;
    --browser) require_value "$@"; browser="$2"; shift 2 ;;
    --browser-arg) require_value "$@"; browser_extra_args+=("$2"); shift 2 ;;
    --extension-install-mode) require_value "$@"; extension_install_mode="$2"; shift 2 ;;
    --extension-zip) require_value "$@"; extension_zip="$2"; shift 2 ;;
    --corpus) require_value "$@"; corpus="$2"; shift 2 ;;
    --desktop-report) require_value "$@"; desktop_report="$2"; shift 2 ;;
    --evidence-dir) require_value "$@"; evidence_dir="$2"; shift 2 ;;
    --state-parent) require_value "$@"; state_parent="$2"; shift 2 ;;
    --gateway-url) require_value "$@"; gateway_url="$2"; shift 2 ;;
    --app-id) require_value "$@"; app_id="$2"; shift 2 ;;
    --profile-prefix) require_value "$@"; profile_prefix="$2"; shift 2 ;;
    --expected-version) require_value "$@"; expected_version="$2"; shift 2 ;;
    --page-base-url) require_value "$@"; page_base_url="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) usage >&2; die "unknown argument: $1" ;;
  esac
done

for required in browser_mode extension_zip corpus desktop_report evidence_dir state_parent gateway_url; do
  [[ -n "${!required}" ]] || { usage >&2; die "${required//_/-} is required"; }
done
python3 -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 9) else 1)' || \
  die 'Python 3.9 or newer is required'
[[ "$browser_mode" == native || "$browser_mode" == snap ]] || die 'browser mode must be native or snap'
[[ "$extension_install_mode" == command-line || "$extension_install_mode" == macos-ui ]] || \
  die 'extension install mode must be command-line or macos-ui'
if [[ "$browser_mode" == native ]]; then
  [[ -n "$browser" ]] || die '--browser is required in native mode'
  browser="$(canonical_existing "$browser")" || die 'native browser path does not exist'
  [[ -x "$browser" && "$browser" != /snap/* ]] || die 'native browser is not an executable outside /snap'
else
  command -v snap >/dev/null || die 'snap command is required in snap mode'
  snap list chromium >/dev/null 2>&1 || die 'the chromium snap is not installed'
fi
if [[ "$extension_install_mode" == macos-ui ]]; then
  [[ "$browser_mode" == native && "$(uname -s)" == Darwin ]] || \
    die 'macos-ui extension installation requires native mode on Darwin'
fi

[[ ! -L "$extension_zip" ]] || die 'extension ZIP must not be a symlink'
[[ ! -L "$corpus" ]] || die 'corpus must not be a symlink'
[[ ! -L "$desktop_report" ]] || die 'desktop report must not be a symlink'
[[ ! -L "$evidence_dir" ]] || die 'evidence directory must not be a symlink'
[[ ! -L "$state_parent" ]] || die 'state parent must not be a symlink'
extension_zip="$(canonical_existing "$extension_zip")" || die 'extension ZIP path does not exist'
corpus="$(canonical_existing "$corpus")" || die 'corpus path does not exist'
desktop_report="$(canonical_existing "$desktop_report")" || die 'desktop report path does not exist'
evidence_dir="$(canonical_existing "$evidence_dir")" || die 'evidence directory path does not exist'
state_parent="$(canonical_existing "$state_parent")" || die 'state parent path does not exist'
script_dir="$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
cdp_helper="$script_dir/linux-extension-cdp.py"
macos_install_helper="$script_dir/macos-chrome-extension-install.py"

[[ -f "$extension_zip" && ! -L "$extension_zip" ]] || die 'extension ZIP must be a regular non-symlink file'
[[ -f "$corpus" && ! -L "$corpus" ]] || die 'corpus must be a regular non-symlink file'
[[ -f "$desktop_report" && ! -L "$desktop_report" ]] || die 'desktop report must be a regular non-symlink file'
[[ -d "$evidence_dir" && ! -L "$evidence_dir" ]] || die 'evidence directory is invalid'
[[ -d "$state_parent" && ! -L "$state_parent" ]] || die 'state parent is invalid'
[[ -f "$cdp_helper" && ! -L "$cdp_helper" ]] || die 'CDP helper is missing'
if [[ "$extension_install_mode" == macos-ui ]]; then
  [[ -f "$macos_install_helper" && ! -L "$macos_install_helper" ]] || \
    die 'macOS Chrome extension installation helper is missing'
fi
gateway_url="$(python3 - "$gateway_url" <<'PY'
import sys
import urllib.parse

try:
    parsed = urllib.parse.urlsplit(sys.argv[1])
    port = parsed.port
except ValueError:
    raise SystemExit(1)
if (parsed.scheme != "http" or parsed.hostname not in {"127.0.0.1", "localhost"}
        or parsed.username is not None or parsed.password is not None or port is None
        or not 1 <= port <= 65535 or parsed.path not in {"", "/"}
        or parsed.netloc != f"{parsed.hostname}:{port}" or parsed.query or parsed.fragment):
    raise SystemExit(1)
print(f"http://{parsed.hostname}:{port}")
PY
)" || die 'native smoke gateway must be a canonical loopback HTTP origin with an explicit port'
page_base_url="$(python3 - "$page_base_url" <<'PY'
import sys
import urllib.parse

try:
    parsed = urllib.parse.urlsplit(sys.argv[1])
    port = parsed.port
except ValueError:
    raise SystemExit(1)
if (parsed.scheme != "https" or parsed.hostname != "claude.ai"
        or parsed.username is not None or parsed.password is not None
        or (port is not None and not 1 <= port <= 65535)
        or parsed.netloc != ("claude.ai" + (f":{port}" if port is not None else ""))
        or parsed.path.rstrip("/") != "/extension-e2e" or parsed.query or parsed.fragment):
    raise SystemExit(1)
origin = "https://claude.ai" + (f":{port}" if port is not None else "")
print(origin + "/extension-e2e")
PY
)" || die 'page base URL must be the canonical HTTPS claude.ai extension-e2e fixture'
[[ "$app_id" == smoke-new-app ]] || die 'native parity qualification requires app ID smoke-new-app'
[[ "$profile_prefix" =~ ^[a-zA-Z0-9_-]+$ ]] || die 'profile prefix contains unsafe characters'
# Bash 3.2 treats an empty array as unset under nounset. Preserve zero
# arguments (not one empty argument) on the stock macOS shell.
for browser_arg in ${browser_extra_args[@]+"${browser_extra_args[@]}"}; do
  [[ -n "$browser_arg" && "$browser_arg" != *$'\n'* && "$browser_arg" != *$'\r'* ]] || \
    die 'browser argument is empty or contains a control line break'
  case "$browser_arg" in
    --ignore-certificate-errors|--host-resolver-rules=?*) ;;
    *) die 'unsupported browser argument; qualification owns browser state and control flags' ;;
  esac
done

evidence_outputs=(
  "$evidence_dir/extension-package.json"
  "$evidence_dir/${profile_prefix}-gateway-report-before.json"
  "$evidence_dir/${profile_prefix}-gateway-report-failure.json"
  "$evidence_dir/${profile_prefix}-gateway-report.json"
  "$evidence_dir/${profile_prefix}-summary.json"
  "$evidence_dir/retained-evidence-sanitization.json"
)
for number in 1 2; do
  if [[ "$extension_install_mode" == macos-ui ]]; then
    evidence_outputs+=(
      "$evidence_dir/${profile_prefix}-profile-$number-install.json"
      "$evidence_dir/${profile_prefix}-profile-$number-install.stdout.log"
      "$evidence_dir/${profile_prefix}-profile-$number-install.stderr.log"
    )
  fi
  for phase in initial restart; do
    evidence_outputs+=(
      "$evidence_dir/${profile_prefix}-profile-$number-$phase.json"
      "$evidence_dir/${profile_prefix}-profile-$number-$phase.stdout.log"
      "$evidence_dir/${profile_prefix}-profile-$number-$phase.stderr.log"
    )
  done
done
for output_path in "${evidence_outputs[@]}"; do
  [[ ! -e "$output_path" && ! -L "$output_path" ]] || \
    die "refusing to replace existing evidence output: $output_path"
done

run_token="$(python3 -c 'import secrets; print(secrets.token_hex(8))')"
run_root="$(mktemp -d "$state_parent/wcf-extension-smoke.${run_token}.XXXXXX")"
owner_marker="$run_root/.wcf-extension-smoke-owner"
printf '%s\n' "$run_token" >"$owner_marker"
extension_dir="$run_root/extension"
mkdir -p -- "$extension_dir"

browser_pids=()
cleanup_status=0
state_cleanup_verified=0

capture_failure_gateway_report() {
  local destination temporary
  destination="$evidence_dir/${profile_prefix}-gateway-report-failure.json"
  [[ ! -e "$destination" && ! -L "$destination" ]] || return 1
  temporary="$(mktemp "$evidence_dir/.${profile_prefix}-gateway-report-failure.XXXXXX")" || return 1
  chmod 600 "$temporary" || { rm -f -- "$temporary"; return 1; }
  if ! curl --noproxy '*' --silent --show-error --fail --max-time 10 \
      --output "$temporary" "$gateway_url/report"; then
    rm -f -- "$temporary"
    return 1
  fi
  python3 -c 'import json,sys; data=json.load(open(sys.argv[1], encoding="utf-8")); raw=json.dumps(data, sort_keys=True); raise SystemExit(1 if any(f"\"{key}\"" in raw for key in ("access_token", "auth_token", "refresh_token")) else 0)' \
    "$temporary" || { rm -f -- "$temporary"; return 1; }
  mv -n -- "$temporary" "$destination" || { rm -f -- "$temporary"; return 1; }
  [[ ! -e "$temporary" && ! -L "$temporary" && -f "$destination" && ! -L "$destination" ]]
}

stop_browsers() {
  local pid
  for pid in "${browser_pids[@]:-}"; do
    [[ -n "$pid" ]] || continue
    if kill -0 "$pid" 2>/dev/null; then
      kill "$pid" 2>/dev/null || true
    fi
  done
  for pid in "${browser_pids[@]:-}"; do
    [[ -n "$pid" ]] || continue
    for _attempt in $(seq 1 50); do
      kill -0 "$pid" 2>/dev/null || break
      sleep 0.1
    done
    if kill -0 "$pid" 2>/dev/null; then
      kill -KILL "$pid" 2>/dev/null || true
      cleanup_status=1
    fi
    wait "$pid" 2>/dev/null || true
  done
  browser_pids=()
}

remove_run_root() {
  if [[ ! -e "$run_root" && ! -L "$run_root" ]]; then
    ((state_cleanup_verified == 1))
    return
  fi
  [[ -d "$run_root" && ! -L "$run_root" && -f "$owner_marker" && ! -L "$owner_marker" ]] || return 1
  [[ "$(<"$owner_marker")" == "$run_token" ]] || return 1
  [[ "$run_root" == "$state_parent/wcf-extension-smoke.$run_token."* ]] || return 1
  rm -rf -- "$run_root"
  [[ ! -e "$run_root" && ! -L "$run_root" ]] || return 1
  state_cleanup_verified=1
}

cleanup() {
  local status=$?
  trap - EXIT INT TERM
  if ((status != 0)); then
    capture_failure_gateway_report || \
      printf 'linux-extension-native-smoke: WARNING: gateway failure report was not captured\n' >&2
  fi
  stop_browsers
  if [[ -e "$run_root" || -L "$run_root" ]]; then
    remove_run_root || cleanup_status=1
  elif ((state_cleanup_verified != 1)); then
    cleanup_status=1
  fi
  if ((cleanup_status != 0)); then
    printf 'linux-extension-native-smoke: WARNING: owned browser cleanup was not fully verified: %s\n' \
      "$run_root" >&2
  fi
  if ((status == 0 && cleanup_status != 0)); then status=1; fi
  exit "$status"
}
trap cleanup EXIT INT TERM

python3 - "$extension_zip" "$extension_dir" "$expected_version" >"$evidence_dir/extension-package.json" <<'PY'
import hashlib
import json
import os
import stat
import sys
import zipfile

archive, destination, expected_version = sys.argv[1:]
if os.path.getsize(archive) > 64 << 20:
    raise SystemExit("extension ZIP exceeds the 64 MiB archive bound")
seen = set()
with zipfile.ZipFile(archive) as bundle:
    infos = bundle.infolist()
    if not infos or len(infos) > 4096:
        raise SystemExit("extension ZIP entry count is invalid")
    expanded_size = 0
    for info in infos:
        name = info.filename
        normalized = name.rstrip("/")
        parts = normalized.split("/") if normalized else []
        if not normalized or name.startswith("/") or "\\" in name or any(part in {"", ".", ".."} for part in parts):
            raise SystemExit(f"unsafe ZIP entry: {name!r}")
        if normalized in seen:
            raise SystemExit(f"duplicate ZIP entry: {normalized}")
        seen.add(normalized)
        mode = (info.external_attr >> 16) & 0o170000
        if mode not in {0, stat.S_IFREG, stat.S_IFDIR}:
            raise SystemExit(f"special ZIP entry is forbidden: {name}")
        if info.flag_bits & 0x1:
            raise SystemExit(f"encrypted ZIP entry is forbidden: {name}")
        if info.file_size > 16 << 20:
            raise SystemExit(f"oversized ZIP entry is forbidden: {name}")
        expanded_size += info.file_size
        if expanded_size > 64 << 20:
            raise SystemExit("extension ZIP expands beyond 64 MiB")
    required = {"manifest.json"}
    if not required.issubset(seen) or not any(name.startswith("dist/") for name in seen) or not any(name.startswith("icons/") for name in seen):
        raise SystemExit("extension ZIP is not release-shaped")
    bundle.extractall(destination)

for root, directories, files in os.walk(destination, followlinks=False):
    for name in [*directories, *files]:
        path = os.path.join(root, name)
        metadata = os.lstat(path)
        if not (stat.S_ISDIR(metadata.st_mode) or stat.S_ISREG(metadata.st_mode)):
            raise SystemExit(f"extracted extension entry is not regular: {path}")

manifest_path = os.path.join(destination, "manifest.json")
with open(manifest_path, encoding="utf-8") as stream:
    manifest = json.load(stream)
if manifest.get("name") != "Bypass Gateway Sensor" or manifest.get("version") != expected_version:
    raise SystemExit("extension manifest identity/version is wrong")
digest_state = hashlib.sha256()
with open(archive, "rb") as stream:
    for chunk in iter(lambda: stream.read(1 << 20), b""):
        digest_state.update(chunk)
digest = digest_state.hexdigest()
print(json.dumps({
    "ok": True,
    "archive_sha256": digest,
    "entries": len(seen),
    "expanded_bytes": expanded_size,
    "name": manifest["name"],
    "version": manifest["version"],
}, indent=2, sort_keys=True))
PY

curl --noproxy '*' --silent --show-error --fail --max-time 10 \
  "$gateway_url/report" >"$evidence_dir/${profile_prefix}-gateway-report-before.json"

prepare_profile() {
  local number="$1" profile profile_marker
  profile="$run_root/profile-$number"
  mkdir -p -- "$profile"
  profile_marker="$profile/.wcf-extension-smoke-owner"
  if [[ -e "$profile_marker" || -L "$profile_marker" ]]; then
    [[ -f "$profile_marker" && ! -L "$profile_marker" && "$(<"$profile_marker")" == "$run_token" ]] || \
      die "browser profile ownership marker changed: $profile"
  else
    printf '%s\n' "$run_token" >"$profile_marker"
  fi
  printf '%s\n' "$profile"
}

install_macos_ui_extensions() {
  local number profile stdout_log stderr_log pid
  for number in 1 2; do
    profile="$(prepare_profile "$number")"
    rm -f -- "$profile/DevToolsActivePort"
    stdout_log="$evidence_dir/${profile_prefix}-profile-$number-install.stdout.log"
    stderr_log="$evidence_dir/${profile_prefix}-profile-$number-install.stderr.log"
    env -u HTTP_PROXY -u HTTPS_PROXY -u http_proxy -u https_proxy -u ALL_PROXY -u all_proxy \
      -u NO_PROXY -u no_proxy "$browser" \
      --password-store=basic \
      --enable-unsafe-extension-debugging \
      --allow-chrome-scheme-url \
      --remote-debugging-port=0 \
      --remote-allow-origins=http://127.0.0.1 \
      --disable-background-networking \
      --disable-component-update \
      --disable-default-apps \
      --disable-sync \
      --no-first-run \
      --no-default-browser-check \
      --user-data-dir="$profile" \
      ${browser_extra_args[@]+"${browser_extra_args[@]}"} \
      --no-proxy-server \
      about:blank >"$stdout_log" 2>"$stderr_log" &
    pid="$!"
    browser_pids=("$pid")
    env -u HTTP_PROXY -u HTTPS_PROXY -u http_proxy -u https_proxy -u ALL_PROXY -u all_proxy \
      -u NO_PROXY -u no_proxy python3 "$macos_install_helper" \
      --browser "$browser" \
      --browser-pid "$pid" \
      --profile-dir "$profile" \
      --extension-dir "$extension_dir" \
      --expected-version "$expected_version" \
      --output "$evidence_dir/${profile_prefix}-profile-$number-install.json"
    stop_browsers
  done
}

launch_browsers() {
  local phase="$1" number profile stdout_log stderr_log
  local -a extension_launch_args=()
  if [[ "$extension_install_mode" == command-line ]]; then
    extension_launch_args=(
      --disable-extensions-except="$extension_dir"
      --load-extension="$extension_dir"
    )
  fi
  browser_pids=()
  for number in 1 2; do
    profile="$(prepare_profile "$number")"
    rm -f -- "$profile/DevToolsActivePort"
    stdout_log="$evidence_dir/${profile_prefix}-profile-$number-$phase.stdout.log"
    stderr_log="$evidence_dir/${profile_prefix}-profile-$number-$phase.stderr.log"
    common_args=(
      --headless=new
      # These credential-free profiles are owned and removed by this harness;
      # never let an OS keyring prompt stall their deterministic traffic.
      --password-store=basic
      --allow-chrome-scheme-url
      --remote-debugging-port=0
      --remote-allow-origins=http://127.0.0.1
      --disable-gpu
      --disable-background-networking
      --disable-component-update
      --disable-default-apps
      --disable-sync
      --no-first-run
      --no-default-browser-check
      ${extension_launch_args[@]+"${extension_launch_args[@]}"}
      --user-data-dir="$profile"
      ${browser_extra_args[@]+"${browser_extra_args[@]}"}
      --no-proxy-server
      about:blank
    )
    if [[ "$browser_mode" == snap ]]; then
      env -u HTTP_PROXY -u HTTPS_PROXY -u http_proxy -u https_proxy -u ALL_PROXY -u all_proxy \
        snap run chromium "${common_args[@]}" >"$stdout_log" 2>"$stderr_log" &
    else
      env -u HTTP_PROXY -u HTTPS_PROXY -u http_proxy -u https_proxy -u ALL_PROXY -u all_proxy \
        "$browser" "${common_args[@]}" >"$stdout_log" 2>"$stderr_log" &
    fi
    browser_pids+=("$!")
  done
}

if [[ "$extension_install_mode" == macos-ui ]]; then
  install_macos_ui_extensions
fi

launch_browsers initial
for number in 1 2; do
  env -u HTTP_PROXY -u HTTPS_PROXY -u http_proxy -u https_proxy -u ALL_PROXY -u all_proxy \
    -u NO_PROXY -u no_proxy python3 "$cdp_helper" \
    --profile-dir "$run_root/profile-$number" \
    --gateway-url "$gateway_url" \
    --app-id "$app_id" \
    --email "browser@example.test" \
    --profile-name "${profile_prefix}-${number}" \
    --expected-extension-version "$expected_version" \
    --corpus "$corpus" \
    --desktop-report "$desktop_report" \
    --page-base-url "$page_base_url" \
    --output "$evidence_dir/${profile_prefix}-profile-$number-initial.json"
done
stop_browsers

launch_browsers restart
for number in 1 2; do
  env -u HTTP_PROXY -u HTTPS_PROXY -u http_proxy -u https_proxy -u ALL_PROXY -u all_proxy \
    -u NO_PROXY -u no_proxy python3 "$cdp_helper" \
    --profile-dir "$run_root/profile-$number" \
    --gateway-url "$gateway_url" \
    --app-id "$app_id" \
    --email "browser@example.test" \
    --profile-name "${profile_prefix}-${number}" \
    --expected-extension-version "$expected_version" \
    --corpus "$corpus" \
    --desktop-report "$desktop_report" \
    --page-base-url "$page_base_url" \
    --output "$evidence_dir/${profile_prefix}-profile-$number-restart.json" \
    --resume
done
stop_browsers

curl --noproxy '*' --silent --show-error --fail --max-time 10 \
  "$gateway_url/report" >"$evidence_dir/${profile_prefix}-gateway-report.json"

remove_run_root || die 'disposable extension/browser state cleanup was not exact'

python3 - "$evidence_dir" "$profile_prefix" "$expected_version" "$extension_install_mode" \
  >"$evidence_dir/${profile_prefix}-summary.json" <<'PY'
import base64
import collections
import json
import os
import sys
import uuid

evidence, prefix, expected_extension_version, extension_install_mode = sys.argv[1:]
phase_names = ["monitor", "denylist", "allowlist", "rule-controls"]


def load(name):
    with open(os.path.join(evidence, name), encoding="utf-8") as stream:
        return json.load(stream)


def fail(message):
    raise SystemExit(message)


def outcome_key(outcomes):
    return json.dumps(outcomes or [], sort_keys=True, separators=(",", ":"))


def proof_key(proof):
    return json.dumps(proof or {}, sort_keys=True, separators=(",", ":"))


def sensor_key(event):
    return (
        event.get("device_id", ""), event.get("tenant", ""), event.get("domain", ""),
        event.get("type", ""), event.get("verdict", ""), event.get("host", ""),
        event.get("path", ""), event.get("status_code", 0), event.get("version", ""),
        event.get("policy_version", ""),
        event.get("bundle_version", ""), event.get("application_policy_version", ""),
        event.get("application_id", ""), event.get("application_intent", ""),
        event.get("application_disposition", ""), event.get("application_reason", ""),
        tuple(event.get("rule_ids") or []), outcome_key(event.get("rule_outcomes")),
        proof_key(event.get("evidence_proof")),
    )


def expected_sensor(device, tenant, domain, event_type, bundle, application, outcomes, activity=None):
    if event_type == "block" and activity is None:
        fail("blocked expected sensor event omitted Activity context")
    if event_type != "block" and activity is not None:
        fail("non-blocked expected sensor event included Activity context")
    activity = activity or {}
    return sensor_key({
        "device_id": device,
        "tenant": tenant,
        "domain": domain,
        "type": event_type,
        "verdict": event_type,
        "host": activity.get("host", ""),
        "path": activity.get("path", ""),
        "status_code": activity.get("status_code", 0),
        "version": activity.get("version", ""),
        "policy_version": bundle["policy_version"],
        "bundle_version": bundle["bundle_version"],
        "application_policy_version": bundle["application_policy"]["version"],
        "application_id": application.get("service_id", ""),
        "application_intent": application.get("intent", ""),
        "application_disposition": application.get("disposition", ""),
        "application_reason": application.get("reason_code", ""),
        "rule_ids": [item["rule_id"] for item in outcomes],
        "rule_outcomes": outcomes,
        "evidence_proof": bundle["evidence_proof"],
    })


def block_activity(domain, path):
    if not domain or not isinstance(path, str) or not path.startswith("/") or "?" in path or "#" in path:
        fail(f"invalid expected block Activity location: {domain!r} {path!r}")
    return {
        "host": domain,
        "path": path,
        "status_code": 403,
        "version": expected_extension_version,
    }


def case_page_path(case):
    request_path = case.get("path") or ""
    suffix = "/v1/chat/completions"
    if not request_path.endswith(suffix):
        fail(f"case has an invalid synthetic request path: {case.get('id')}")
    return request_path[:-len(suffix)] or "/"


def validate_proof(bundle, jwks):
    proof = bundle.get("evidence_proof") or {}
    keys = (jwks or {}).get("keys") or []
    if len(keys) != 1 or keys[0].get("kid") != proof.get("key_id") or proof.get("version") != "1" or \
            keys[0].get("kty") != "OKP" or keys[0].get("crv") != "Ed25519" or \
            keys[0].get("alg") != "EdDSA" or keys[0].get("use") != "sig":
        fail("signed evidence proof/JWKS identity is invalid")
    try:
        signature_raw = proof["signature"]
        public_raw = keys[0]["x"]
        signature = base64.urlsafe_b64decode(signature_raw + "=" * (-len(signature_raw) % 4))
        public_key = base64.urlsafe_b64decode(public_raw + "=" * (-len(public_raw) % 4))
    except Exception as error:
        fail(f"signed evidence proof/JWKS encoding is invalid: {error}")
    if len(signature) != 64 or len(public_key) != 32:
        fail("signed evidence proof/JWKS size is invalid")


before = load(f"{prefix}-gateway-report-before.json")
after = load(f"{prefix}-gateway-report.json")
profiles = []
device_ids = set()
initial_outputs = []
restart_outputs = []
bundle_by_identity = {}
expected_sensor_events = collections.Counter()
expected_usage = {}
for number in (1, 2):
    if extension_install_mode == "macos-ui":
        installation = load(f"{prefix}-profile-{number}-install.json")
        installed = installation.get("extension") or {}
        if not installation.get("ok") or \
                installation.get("installation_method") != \
                "chrome_developer_mode_reload_after_cdp_bootstrap" or \
                installed.get("name") != "Bypass Gateway Sensor" or \
                installed.get("version") != expected_extension_version or \
                installed.get("location") != "UNPACKED" or \
                installed.get("state") != "ENABLED":
            fail(f"profile {number} lacks exact Google Chrome UI installation evidence")
    initial = load(f"{prefix}-profile-{number}-initial.json")
    restart = load(f"{prefix}-profile-{number}-restart.json")
    if not initial.get("ok") or len(initial.get("cases", [])) != 121:
        fail(f"profile {number} did not complete all 121 cases")
    if [item.get("phase") for item in initial.get("application_policy_phases", [])] != phase_names:
        fail(f"profile {number} did not complete every application/rule-control phase")
    if not restart.get("ok") or not restart.get("resumed") or restart.get("cases") != [] or \
            restart.get("application_policy_phases") != []:
        fail(f"profile {number} did not restore cleanly after restart")
    device = initial.get("state", {}).get("device_id")
    if not isinstance(device, str) or not device.startswith("ext-"):
        fail(f"profile {number} has an invalid device identity")
    if restart.get("state", {}).get("device_id") != device:
        fail(f"profile {number} changed device identity after restart")
    if device in device_ids:
        fail("browser profiles reused a device identity")
    device_ids.add(device)
    tenant = initial.get("state", {}).get("tenant_id")
    if tenant != "tenant-new" or initial.get("state", {}).get("app_id") != "smoke-new-app":
        fail(f"profile {number} joined the wrong organization")
    if initial.get("final_queue_length") != 0 or restart.get("final_queue_length") != 0:
        fail(f"profile {number} retained telemetry after flush")
    if initial.get("gateway_device_counts") != {"usage": 85, "sensor": 192} or \
            restart.get("gateway_device_counts") is not None:
        fail(f"profile {number} did not cross the exact gateway telemetry barrier")
    if initial.get("permissions", {}).get("granted_this_run") is not True or \
            restart.get("permissions", {}).get("granted_this_run") is not False or \
            initial.get("permissions", {}).get("http_all") is not True or \
            initial.get("permissions", {}).get("https_all") is not True or \
            restart.get("permissions", {}).get("http_all") is not True or \
            restart.get("permissions", {}).get("https_all") is not True or \
            initial.get("extension", {}).get("host_access") != "ON_ALL_SITES" or \
            restart.get("extension", {}).get("host_access") != "ON_ALL_SITES":
        fail(f"profile {number} did not prove its browser permission lifecycle")

    initial_outputs.append(initial)
    restart_outputs.append(restart)
    phase_outputs = initial["application_policy_phases"]
    final_phase_state = phase_outputs[-1].get("state") or {}
    restart_state = restart.get("state") or {}
    if restart_state.get("tenant_id") != tenant or restart_state.get("app_id") != "smoke-new-app" or \
            restart_state.get("bundle") != final_phase_state.get("bundle") or \
            restart_state.get("jwks") != final_phase_state.get("jwks"):
        fail(f"profile {number} did not restore the exact final signed policy state")
    states = [initial["state"], *[phase["state"] for phase in phase_outputs]]
    for state in states:
        bundle = state.get("bundle") or {}
        validate_proof(bundle, state.get("jwks"))
        identity = (device, bundle.get("policy_version"), bundle.get("bundle_version"))
        if not all(identity) or (identity in bundle_by_identity and bundle_by_identity[identity] != bundle):
            fail(f"profile {number} has inconsistent signed bundle identity")
        bundle_by_identity[identity] = bundle

    def add_case(case, bundle):
        application = case.get("expected_application") or {}
        domain = case.get("domain") or ""
        observed = case.get("observed_verdict") or {}
        outcomes = case.get("expected_rule_outcomes") or []
        if observed.get("matched_rules") != [item["rule_id"] for item in outcomes] or \
                (observed.get("rule_outcomes") or []) != outcomes:
            fail(f"profile {number} extension verdict evidence diverged for {case.get('id')}")
        if observed.get("policy_version") != bundle.get("policy_version") or \
                observed.get("bundle_version") != bundle.get("bundle_version"):
            fail(f"profile {number} extension verdict used the wrong signed bundle")

        app_event_type = "block" if application.get("disposition") == "block" else "allow"
        expected_sensor_events[expected_sensor(
            device, tenant, domain, app_event_type, bundle, application, [],
            block_activity(domain, case_page_path(case)) if app_event_type == "block" else None,
        )] += 1
        if outcomes:
            rule_event_type = "block" if outcomes[0].get("effective_action") == "block" else "allow"
            expected_sensor_events[expected_sensor(
                device, tenant, domain, rule_event_type, bundle, application, outcomes,
                block_activity(domain, case_page_path(case)) if rule_event_type == "block" else None,
            )] += 1
        if not case.get("expected_block"):
            key = (device, case.get("path"))
            if key in expected_usage:
                fail(f"profile {number} reused extension usage path {case.get('path')}")
            receipt = case.get("usage_receipt") or {}
            if receipt.get("path") != case.get("path") or \
                    receipt.get("host") != case.get("domain") or \
                    receipt.get("status_code") != 200 or not receipt.get("request_id"):
                fail(f"profile {number} omitted the exact gateway usage receipt for {case.get('id')}")
            expected_usage[key] = (case, bundle, application, receipt)
        elif case.get("usage_receipt") is not None:
            fail(f"profile {number} attached a usage receipt to blocked case {case.get('id')}")

    initial_bundle = initial["state"]["bundle"]
    for case in initial["cases"]:
        add_case(case, initial_bundle)
    for phase in phase_outputs:
        bundle = phase["state"]["bundle"]
        for case in phase.get("cases", []):
            add_case(case, bundle)
        for navigation in phase.get("navigations", []):
            application = navigation.get("expected_application") or {}
            event_type = "block" if navigation.get("expected_block") else "allow"
            navigation_path = {
                "denylist": f"/extension-e2e/{initial['profile']}/phase-denylist",
                "allowlist": f"/extension-e2e/{initial['profile']}/phase-allowlist-unlisted",
            }.get(phase.get("phase"))
            activity = None
            if event_type == "block":
                if navigation_path is None:
                    fail(f"profile {number} has an unexpected blocked application navigation phase")
                activity = block_activity(navigation.get("requested_host") or "", navigation_path)
            expected_sensor_events[expected_sensor(
                device,
                tenant,
                navigation.get("requested_host") or "",
                event_type,
                bundle,
                application,
                [],
                activity,
            )] += 1

    profiles.append({
        "profile": number,
        "device_id": device,
        "cases": 121,
        "application_policy_phases": phase_names,
        "restart_ok": True,
    })

if len(expected_usage) != 170:
    fail(f"expected 170 extension usage events, built {len(expected_usage)}")
if sum(expected_sensor_events.values()) != 384:
    fail(f"expected 384 extension sensor events, built {sum(expected_sensor_events.values())}")

usage_events = [
    event for event in after.get("usage_events", [])
    if event.get("source") == "extension" and event.get("device_id") in device_ids
]
if len(usage_events) != len(expected_usage):
    fail(f"gateway has {len(usage_events)} extension usage events, expected {len(expected_usage)}")
seen_request_ids = set()
for event in usage_events:
    try:
        request_id = str(uuid.UUID(event.get("request_id", "")))
    except ValueError:
        fail("extension usage request ID is invalid")
    if request_id in seen_request_ids:
        fail("extension usage request ID was reused")
    seen_request_ids.add(request_id)
    key = (event.get("device_id"), event.get("path"))
    if key not in expected_usage:
        fail(f"gateway reported unexpected extension usage {key}")
    case, bundle, application, receipt = expected_usage.pop(key)
    if receipt.get("request_id") != request_id or receipt.get("path") != event.get("path") or \
            receipt.get("host") != event.get("host") or receipt.get("status_code") != event.get("status_code"):
        fail(f"gateway usage receipt diverged from the final report for {case.get('id')}")
    expected_model = case.get("expected_model", "claude-smoke")
    expected_input_tokens = case.get("expected_input_tokens", 3)
    expected_output_tokens = case.get("expected_output_tokens", 2)
    expected_total_tokens = expected_input_tokens + expected_output_tokens
    if receipt.get("provider") != event.get("provider") or \
            receipt.get("model") != event.get("model") or \
            receipt.get("input_tokens") != event.get("input_tokens") or \
            receipt.get("output_tokens") != event.get("output_tokens") or \
            receipt.get("total_tokens") != event.get("total_tokens"):
        fail(f"gateway usage model/token receipt diverged for {case.get('id')}")
    if event.get("usage_schema_version") != 2 or event.get("source") != "extension" or \
            event.get("version") != expected_extension_version or event.get("app_id") != "smoke-new-app" or \
            event.get("hostname") != "browser-extension" or event.get("username") != "browser@example.test" or \
            event.get("host") != case.get("domain") or event.get("provider") != case.get("domain") or \
            event.get("status_code") != 200 or event.get("model") != expected_model or \
            event.get("input_tokens") != expected_input_tokens or \
            event.get("output_tokens") != expected_output_tokens or \
            event.get("total_tokens") != expected_total_tokens:
        fail(f"extension usage envelope is wrong for {case.get('id')}")
    if (event.get("matched_rules") or []) != (case.get("expected_matched_rules") or []) or \
            (event.get("rule_outcomes") or []) != (case.get("expected_rule_outcomes") or []):
        fail(f"gateway Activity rule evidence diverged for {case.get('id')}")
    expected_verdict = "monitor" if application.get("disposition") == "monitor" or \
        any(item.get("effective_action") == "monitor" for item in case.get("expected_rule_outcomes") or []) else "allow"
    if event.get("verdict") != expected_verdict or event.get("detection") != application.get("reason_code"):
        fail(f"gateway Activity verdict diverged for {case.get('id')}")
    if event.get("policy_version") != bundle.get("policy_version") or \
            event.get("bundle_version") != bundle.get("bundle_version") or \
            event.get("evidence_proof") != bundle.get("evidence_proof"):
        fail(f"gateway Activity signed proof diverged for {case.get('id')}")
    expected_application_fields = {
        "application_policy_version": bundle["application_policy"]["version"],
        "application_id": application.get("service_id", ""),
        "application_intent": application.get("intent", ""),
        "application_disposition": application.get("disposition", ""),
        "application_reason": application.get("reason_code", ""),
    }
    if any(event.get(field, "") != value for field, value in expected_application_fields.items()):
        fail(f"gateway Activity application evidence diverged for {case.get('id')}")
    if event.get("user_prompt", "") != "" or event.get("ai_response", "") != "":
        fail("gateway report exposed captured extension content")
if expected_usage:
    fail(f"gateway omitted extension usage events: {sorted(expected_usage)}")

sensor_events = [event for event in after.get("sensor_events", []) if event.get("device_id") in device_ids]
sensor_ids = [event.get("id") for event in sensor_events]
if any(not event_id for event_id in sensor_ids) or len(sensor_ids) != len(set(sensor_ids)):
    fail("gateway sensor event IDs are absent or duplicated")
for event in sensor_events:
    has_activity = any((
        event.get("host", ""), event.get("path", ""), event.get("status_code", 0), event.get("version", ""),
    ))
    if event.get("type") == "block":
        path = event.get("path", "")
        if not has_activity or event.get("host") != event.get("domain") or \
                not isinstance(path, str) or not path.startswith("/") or "?" in path or "#" in path or \
                event.get("status_code") != 403 or event.get("version") != expected_extension_version:
            fail(f"gateway blocked sensor Activity context is incomplete or untruthful: {event.get('id')}")
    elif has_activity:
        fail(f"gateway non-blocked sensor event carried Activity context: {event.get('id')}")
actual_sensor_events = collections.Counter(sensor_key(event) for event in sensor_events)
if actual_sensor_events != expected_sensor_events:
    missing = expected_sensor_events - actual_sensor_events
    unexpected = actual_sensor_events - expected_sensor_events
    fail(f"gateway sensor evidence mismatch: missing={sum(missing.values())} unexpected={sum(unexpected.values())}")
if any(event.get("user_email", "") != "" for event in sensor_events):
    fail("gateway report exposed sensor user email")

devices = {
    item.get("device_id"): item for item in after.get("extension_devices", [])
    if item.get("device_id") in device_ids
}
if set(devices) != device_ids:
    fail("gateway omitted an enrolled extension device")
for device, item in devices.items():
    device_usage = sum(event.get("device_id") == device for event in usage_events)
    device_sensor = sum(event.get("device_id") == device for event in sensor_events)
    if item.get("app_id") != "smoke-new-app" or item.get("tenant_id") != "tenant-new" or \
            item.get("policy_phase") != "rule-controls" or item.get("enrollment_count") != 1 or \
            item.get("refresh_count", 0) < 1 or item.get("generation") != 1 + item.get("refresh_count", 0) or \
            item.get("bundle_not_modified", 0) < 1 or item.get("usage_events") != device_usage or \
            item.get("sensor_events") != device_sensor or device_usage != 85 or device_sensor != 192:
        fail(f"gateway extension lifecycle counters are wrong for {device}")

enrollments = [item for item in after.get("extension_enrollments") or [] if item.get("device_id") in device_ids]
refreshes = [item for item in after.get("extension_refreshes") or [] if item.get("device_id") in device_ids]
phase_records = [item for item in after.get("extension_policy_phases") or [] if item.get("device_id") in device_ids]
if len(enrollments) != 2 or {item.get("device_id") for item in enrollments} != device_ids or \
        any(item.get("generation") != 1 for item in enrollments):
    fail("gateway enrollment lifecycle is incomplete")
for device in device_ids:
    device_refreshes = [item for item in refreshes if item.get("device_id") == device]
    generations = [item.get("generation") for item in device_refreshes]
    if not generations or generations != sorted(set(generations)) or \
            generations[-1] != devices[device].get("generation"):
        fail(f"gateway did not prove refresh rotation for {device}")
    device_phases = [item for item in phase_records if item.get("device_id") == device]
    if [item.get("phase") for item in device_phases] != phase_names:
        fail(f"gateway policy phase lifecycle is incomplete for {device}")
    output = next(initial for initial in initial_outputs if initial["state"]["device_id"] == device)
    expected_phases = output["application_policy_phases"]
    for record, phase in zip(device_phases, expected_phases):
        bundle = phase["state"]["bundle"]
        if record.get("app_id") != "smoke-new-app" or record.get("tenant_id") != "tenant-new" or \
                record.get("policy_version") != bundle.get("policy_version") or \
                record.get("bundle_version") != bundle.get("bundle_version"):
            fail(f"gateway policy phase signed identity diverged for {device}")

before_counters = before.get("extension_counters") or {}
after_counters = after.get("extension_counters") or {}
delta = {key: after_counters.get(key, 0) - before_counters.get(key, 0) for key in after_counters}
if delta.get("enrollments") != 2 or delta.get("refreshes", 0) < 2 or \
        delta.get("policy_phase_changes") != 8 or delta.get("sensor_events_accepted") != 384 or \
        delta.get("usage_events_accepted") != 170 or delta.get("event_batches_rejected") != 0 or \
        delta.get("event_batches_accepted", 0) < 2 or delta.get("bundle_not_modified", 0) < 2:
    fail(f"gateway aggregate extension counters are wrong: {delta}")

for forbidden in ("access_token", "auth_token", "refresh_token"):
    if f'"{forbidden}"' in json.dumps(after, sort_keys=True):
        fail(f"gateway report exposed {forbidden}")

summary = {
    "ok": True,
    "qualification_contract": "extension_full_rule_parity_v2",
    "extension_install_mode": extension_install_mode,
    "profile_count": 2,
    "case_count": 242,
    "application_policy_phases": phase_names,
    "telemetry_verified": True,
    "evidence_proof_verified": True,
    "refresh_verified": True,
    "cleanup_verified": True,
    "extension_usage_events": 170,
    "sensor_events": 384,
    "profiles": profiles,
}
print(json.dumps(summary, indent=2, sort_keys=True))
PY

python3 - "$evidence_dir" "$app_id" "$gateway_url" <<'PY'
import json
import os
import pathlib
import sys

root = pathlib.Path(sys.argv[1])
expected_app_id = sys.argv[2]
expected_gateway_url = sys.argv[3].rstrip("/")
changed_files = 0
changed_fields = 0


def sanitize(value):
    global changed_fields
    if isinstance(value, list):
        return [sanitize(item) for item in value]
    if not isinstance(value, dict):
        return value
    output = {}
    for key, item in value.items():
        if key == "app_id":
            if item != expected_app_id:
                raise SystemExit("retained extension evidence contains an unexpected App ID")
            output["app_id_matches_expected"] = True
            changed_fields += 1
        elif key == "gateway_url":
            if not isinstance(item, str) or item.rstrip("/") != expected_gateway_url:
                raise SystemExit("retained extension evidence contains an unexpected gateway URL")
            output["gateway_url_matches_expected"] = True
            changed_fields += 1
        elif key == "scenarios":
            if not isinstance(item, dict):
                raise SystemExit("retained gateway scenarios are not an App ID map")
            # Enrollment counters use App IDs as map keys, not app_id fields.
            # Preserve the counters and expected-identity witness, never keys.
            output[key] = [
                {"app_id_matches_expected": scenario_id == expected_app_id,
                 "counters": sanitize(counters)}
                for scenario_id, counters in sorted(item.items())
            ]
            changed_fields += len(item)
        else:
            output[key] = sanitize(item)
    return output


for path in sorted(root.glob("*.json")):
    if path.name in {"extension-package.json", "retained-evidence-sanitization.json"}:
        continue
    with path.open(encoding="utf-8") as stream:
        original = json.load(stream)
    sanitized = sanitize(original)
    encoded = json.dumps(sanitized, indent=2, sort_keys=True) + "\n"
    if expected_app_id in encoded:
        raise SystemExit(f"App ID survived retained evidence sanitization: {path.name}")
    temporary = path.with_name("." + path.name + ".sanitized")
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
        stream.write(encoded)
    os.replace(temporary, path)
    changed_files += 1

output = root / "retained-evidence-sanitization.json"
descriptor = os.open(output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
    json.dump({
        "ok": True,
        "app_id_absent": True,
        "gateway_url_replaced_by_match_witness": True,
        "json_files_sanitized": changed_files,
        "identity_fields_replaced": changed_fields,
    }, stream, indent=2, sort_keys=True)
    stream.write("\n")
PY
! rg -lF -- "$app_id" "$evidence_dir" >/dev/null || \
  die 'extension App ID survived retained evidence sanitization'

printf 'linux-extension-native-smoke: PASS (%s/%s, two profiles, 242 policy cases, four policy phases, exact telemetry, restart, cleanup)\n' \
  "$browser_mode" "$extension_install_mode"
