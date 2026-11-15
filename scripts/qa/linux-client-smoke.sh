#!/usr/bin/env bash
set -Eeuo pipefail

umask 077

usage() {
  cat <<'EOF'
Usage: scripts/qa/linux-client-smoke.sh [options]

Required options:
  --previous-package FILE          Older wcf-client Debian package
  --current-package FILE           Candidate wcf-client Debian package
  --gateway FILE                   enrollment-smoke-gateway executable
  --corpus FILE                    Managed-rule corpus JSON
  --evidence-dir DIR               New directory in which evidence is retained
  --previous-version VERSION       Expected older client version
  --previous-build BUILD           Expected older client build identifier
  --current-version VERSION        Expected candidate client version
  --current-build BUILD            Expected candidate client build identifier

Optional extension qualification:
  --extension-zip FILE             Release-shaped wcf-sensor-chrome.zip
  --expected-extension-version VERSION
                                   Expected extension manifest version (default: 0.2.0)

Without --extension-zip this remains a desktop-only smoke and result.json
explicitly reports parity_qualified=false. A full parity qualification must pass
the extension ZIP phase as well as both installed desktop client phases.

The expected-* forms of the four version/build options are accepted aliases.

This test intentionally mutates system routing, distro/NSS trust, /etc/hosts,
and package state. It runs only when WCF_LINUX_SMOKE_DISPOSABLE=1 and refuses
root, non-GNOME sessions, pre-existing WCF/routing/browser state, or interactive
sudo. Run it as the normal desktop user inside a disposable Ubuntu VM.
EOF
}

die() {
  printf 'linux-client-smoke: %s\n' "$*" >&2
  exit 1
}

require_value() {
  [[ $# -ge 2 && -n "$2" ]] || die "missing value for $1"
}

previous_package=""
current_package=""
gateway_binary=""
corpus_file=""
evidence_dir=""
previous_version=""
previous_build=""
current_version=""
current_build=""
extension_zip=""
expected_extension_version="0.2.0"

while (($#)); do
  case "$1" in
    --previous-package) require_value "$@"; previous_package="$2"; shift 2 ;;
    --current-package) require_value "$@"; current_package="$2"; shift 2 ;;
    --gateway) require_value "$@"; gateway_binary="$2"; shift 2 ;;
    --corpus) require_value "$@"; corpus_file="$2"; shift 2 ;;
    --evidence-dir) require_value "$@"; evidence_dir="$2"; shift 2 ;;
    --previous-version|--expected-previous-version)
      require_value "$@"; previous_version="$2"; shift 2 ;;
    --previous-build|--expected-previous-build)
      require_value "$@"; previous_build="$2"; shift 2 ;;
    --current-version|--expected-current-version)
      require_value "$@"; current_version="$2"; shift 2 ;;
    --current-build|--expected-current-build)
      require_value "$@"; current_build="$2"; shift 2 ;;
    --extension-zip)
      require_value "$@"; extension_zip="$2"; shift 2 ;;
    --expected-extension-version)
      require_value "$@"; expected_extension_version="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) usage >&2; die "unknown argument: $1" ;;
  esac
done

for required in previous_package current_package gateway_binary corpus_file evidence_dir \
  previous_version previous_build current_version current_build; do
  [[ -n "${!required}" ]] || { usage >&2; die "${required//_/-} is required"; }
done

[[ "${WCF_LINUX_SMOKE_DISPOSABLE:-}" == "1" ]] || \
  die 'refusing destructive native smoke without WCF_LINUX_SMOKE_DISPOSABLE=1'
((EUID != 0)) || die 'run as the normal GNOME user, never as root'
[[ "$(uname -s)" == "Linux" ]] || die 'this smoke test requires Linux'

for command in awk certutil curl dpkg-deb dpkg-query file find gsettings node openssl pgrep \
  pkexec python3 realpath sha256sum snap ss stat sudo systemctl systemd-run timeout; do
  command -v "$command" >/dev/null 2>&1 || die "required command is unavailable: $command"
done
python3 -c 'import requests' >/dev/null 2>&1 || die 'Python requests is required'
node -e "const u=require('undici'); if (!u.fetch || !u.ProxyAgent) process.exit(1)" \
  >/dev/null 2>&1 || die 'Node.js undici with fetch and ProxyAgent is required'
sudo -n true >/dev/null 2>&1 || die 'passwordless sudo is required in the disposable VM'

[[ -n "${DBUS_SESSION_BUS_ADDRESS:-}" && -n "${XDG_RUNTIME_DIR:-}" ]] || \
  die 'an interactive systemd/DBus user session is required'
[[ -n "${DISPLAY:-}" || -n "${WAYLAND_DISPLAY:-}" ]] || \
  die 'the interactive desktop session must expose DISPLAY or WAYLAND_DISPLAY for headed Chromium'
headed_session_transport=x11
if [[ -n "${WAYLAND_DISPLAY:-}" ]]; then
  headed_wayland_socket="$WAYLAND_DISPLAY"
  [[ "$headed_wayland_socket" == /* ]] || headed_wayland_socket="$XDG_RUNTIME_DIR/$headed_wayland_socket"
  if [[ -S "$headed_wayland_socket" ]]; then
    headed_session_transport=wayland
  elif [[ -z "${DISPLAY:-}" ]]; then
    die 'WAYLAND_DISPLAY does not name the active session socket and no X11 DISPLAY is available'
  fi
fi
[[ -z "${XDG_CONFIG_HOME:-}" && -z "${XDG_DATA_HOME:-}" ]] || \
  die 'run with the default XDG config/data homes so cleanup paths are unambiguous'
[[ "$HOME" == /* && -d "$HOME" && ! -L "$HOME" ]] || die 'HOME must be an absolute real directory'
desktop="${XDG_CURRENT_DESKTOP:-}:${DESKTOP_SESSION:-}"
[[ "${desktop,,}" == *gnome* || "${desktop,,}" == *ubuntu* ]] || \
  die "a GNOME desktop session is required (detected $desktop)"
[[ "$(id -un)" =~ ^[A-Za-z_][A-Za-z0-9_-]*\$?$ ]] || die 'username is unsafe for a polkit rule'

previous_package="$(realpath -e -- "$previous_package")"
current_package="$(realpath -e -- "$current_package")"
gateway_binary="$(realpath -e -- "$gateway_binary")"
corpus_file="$(realpath -e -- "$corpus_file")"
evidence_dir="$(realpath -m -- "$evidence_dir")"
[[ -f "$previous_package" && "$previous_package" == *.deb ]] || die 'previous package must be a .deb file'
[[ -f "$current_package" && "$current_package" == *.deb ]] || die 'current package must be a .deb file'
[[ -x "$gateway_binary" ]] || die 'gateway must be an executable file'
[[ -f "$corpus_file" ]] || die 'corpus must be a regular file'
[[ "$expected_extension_version" =~ ^[0-9]+(\.[0-9]+){1,3}$ ]] || \
  die 'expected extension version must contain two to four numeric components'
if [[ -n "$extension_zip" ]]; then
  [[ -f "$extension_zip" && ! -L "$extension_zip" && "$extension_zip" == *.zip ]] || \
    die 'extension ZIP must be a regular non-symlink .zip file'
  extension_zip="$(realpath -e -- "$extension_zip")"
  [[ -f "$extension_zip" && ! -L "$extension_zip" && "$extension_zip" == *.zip ]] || \
    die 'extension ZIP must be a regular non-symlink .zip file'
fi
[[ ! -e "$evidence_dir" && ! -L "$evidence_dir" ]] || \
  die "evidence directory already exists: $evidence_dir"
mkdir -p -- "$evidence_dir"
[[ -d "$evidence_dir" && ! -L "$evidence_dir" && \
  "$(realpath -e -- "$evidence_dir")" == "$evidence_dir" && \
  "$(stat -c '%u:%a' -- "$evidence_dir")" == "$(id -u):700" ]] || \
  die 'evidence directory failed its exact owner, mode, or identity check'
exec > >(tee "$evidence_dir/smoke.log") 2>&1

script_dir="$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
traffic_helper="$script_dir/linux-client-traffic.py"
policy_phase_helper="$script_dir/linux-client-policy-phases.py"
role_routing_phase_helper="$script_dir/linux-client-role-routing-phases.py"
native_update_qualification_helper="$script_dir/linux-native-update-qualification.sh"
upstream_helper="$script_dir/linux-fake-ai-upstream.py"
browser_cdp_helper="$script_dir/linux-browser-cdp.py"
browser_cdp_support="$script_dir/linux-extension-cdp.py"
[[ -f "$traffic_helper" && -f "$policy_phase_helper" && -f "$role_routing_phase_helper" \
  && -x "$native_update_qualification_helper" && -f "$upstream_helper" \
  && -f "$browser_cdp_helper" && ! -L "$browser_cdp_helper" \
  && -f "$browser_cdp_support" && ! -L "$browser_cdp_support" ]] || \
  die 'Linux QA helper scripts are missing'
python3 -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)' || \
  die 'Python 3.10 or newer is required for headed browser qualification'
for phase_helper in "$policy_phase_helper" "$role_routing_phase_helper"; do
if ! python3 - "$phase_helper" "$(id -u)" <<'PY'
import os
import stat
import sys

path, expected_uid = sys.argv[1], int(sys.argv[2])
info = os.lstat(path)
assert stat.S_ISREG(info.st_mode) and not stat.S_ISLNK(info.st_mode)
assert info.st_uid == expected_uid and not (stat.S_IMODE(info.st_mode) & 0o022)
with open(path, encoding="utf-8") as stream:
    compile(stream.read(), path, "exec")
PY
then
  die 'desktop policy-phase helper has unsafe ownership, permissions, or syntax'
fi
done
"$role_routing_phase_helper" --self-test >/dev/null || \
  die 'role/routing phase helper reset self-test failed'
if ! python3 - "$native_update_qualification_helper" "$(id -u)" <<'PY'
import os
import stat
import sys

path, expected_uid = sys.argv[1], int(sys.argv[2])
info = os.lstat(path)
assert stat.S_ISREG(info.st_mode) and not stat.S_ISLNK(info.st_mode)
assert info.st_uid == expected_uid and not (stat.S_IMODE(info.st_mode) & 0o022)
PY
then
  die 'native updater qualification helper has unsafe ownership or permissions'
fi
bash -n "$native_update_qualification_helper" || die 'native updater qualification helper has invalid shell syntax'
if ! python3 - "$browser_cdp_helper" "$browser_cdp_support" "$(id -u)" <<'PY'
import os
import stat
import sys

expected_uid = int(sys.argv[3])
for path in sys.argv[1:3]:
    info = os.lstat(path)
    assert stat.S_ISREG(info.st_mode) and not stat.S_ISLNK(info.st_mode)
    assert info.st_uid == expected_uid and not (stat.S_IMODE(info.st_mode) & 0o022)
    with open(path, encoding="utf-8") as stream:
        compile(stream.read(), path, "exec")
PY
then
  die 'headed browser QA helpers have unsafe ownership, permissions, or syntax'
fi
extension_smoke_helper="$script_dir/linux-extension-native-smoke.sh"
extension_cdp_helper="$browser_cdp_support"
if [[ -n "$extension_zip" ]]; then
  python3 -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)' || \
    die 'Python 3.10 or newer is required for extension qualification'
  [[ -x "$extension_smoke_helper" && -f "$extension_smoke_helper" \
    && ! -L "$extension_smoke_helper" ]] || \
    die 'executable extension smoke helper must be next to this harness'
  [[ -f "$extension_cdp_helper" && ! -L "$extension_cdp_helper" ]] || \
    die 'extension CDP helper must be next to this harness'
  if ! python3 - "$extension_smoke_helper" "$extension_cdp_helper" "$(id -u)" <<'PY'
import os
import stat
import sys

expected_uid = int(sys.argv[3])
for path in sys.argv[1:3]:
    info = os.lstat(path)
    assert stat.S_ISREG(info.st_mode) and not stat.S_ISLNK(info.st_mode)
    assert info.st_uid == expected_uid and not (stat.S_IMODE(info.st_mode) & 0o022)
PY
  then
    die 'extension QA helpers have unsafe ownership or permissions'
  fi
  bash -n "$extension_smoke_helper" || die 'extension smoke helper failed shell syntax validation'
  python3 - "$extension_cdp_helper" <<'PY' || die 'extension CDP helper failed Python syntax validation'
import sys
path = sys.argv[1]
with open(path, encoding="utf-8") as stream:
    compile(stream.read(), path, "exec")
PY
fi

run_token="$(printf '%s-%s-%s' "$(id -u)" "$$" "$(date +%s)" | sha256sum | awk '{print substr($1,1,16)}')"
work_dir="$(mktemp -d "/tmp/wcf-linux-smoke.${run_token}.XXXXXX")"
printf '%s\n' "$run_token" >"$work_dir/.wcf-linux-smoke-owner"
browser_root="$HOME/wcf-linux-smoke-browser-$run_token"
polkit_rule="/etc/polkit-1/rules.d/49-wcf-linux-smoke-$run_token.rules"
gateway_url='http://127.0.0.1:18431'
dashboard_url='http://127.0.0.1:8401'
proxy_url='http://localhost:8400'
cookie_jar="$work_dir/dashboard.cookies"
status_file="$work_dir/status.json"
hosts_backup="$work_dir/hosts.before"
hosts_candidate="$work_dir/hosts.with-smoke-entry"
upstream_hits="$evidence_dir/upstream-hits.jsonl"
gateway_report="$evidence_dir/gateway-report.json"
traffic_report="$evidence_dir/traffic-report.json"
policy_cache="$HOME/.wcf/policy-v2-lkg.json"
client_config="$HOME/.wcf/client-config.json"
ca_cert="$HOME/.wcf/ca/wfca.crt"
ca_key="$HOME/.wcf/ca/wfca.key"
environment_file="$HOME/.config/environment.d/90-wcf-client.conf"
system_trust_ownership="/var/lib/wcf-client/ca-trust-ownership.json"
nss_ownership="$HOME/.wcf/linux-nss-ca-trust-ownership.json"
nss_transaction="$HOME/.wcf/linux-nss-ca-trust-transaction.json"
nss_ownership_evidence="$evidence_dir/nss-ownership-enabled.json"
snap_revision=""
snap_test_parent="$HOME/snap"
snap_test_root="$HOME/snap/chromium"
snap_user_root=""
snap_user_alias="$HOME/snap/chromium/current"
snap_nss_db=""
ca_fingerprint=""
nss_nickname=""
routing_ca_bundle=""
gateway_pid=""
gateway_generation=0
upstream_unit="wcf-linux-smoke-upstream-$run_token.service"
upstream_active=0
polkit_installed=0
hosts_installed=0
package_installed=0
service_installed=0
routing_attempted=0
security_cleanup_verified=0
browser_root_created=0
snap_test_root_created=0
snap_test_parent_created=0
manager_update_env_set=0
manager_desktop_baseline_captured=0
manager_desktop_env_attempted=0
manager_xdg_desktop_present=0
manager_desktop_session_present=0
manager_xdg_desktop_before=""
manager_desktop_session_before=""
foreign_pac_url_set=0
foreign_pac_mode_set=0
foreign_env_set=0
cleanup_failure=0
systemd_user_parent_modes_captured=0
systemd_user_parent_modes_normalized=0
systemd_user_parent_modes_restored=0
systemd_user_parent_modes_changed_count=0
systemd_user_parent_created_count=0
systemd_user_parent_paths=(
  "$HOME"
  "$HOME/.config"
  "$HOME/.config/systemd"
  "$HOME/.config/systemd/user"
  "$HOME/.config/systemd/user/default.target.wants"
)
declare -a systemd_user_parent_preexisted=()
declare -a systemd_user_parent_uids=()
declare -a systemd_user_parent_gids=()
declare -a systemd_user_parent_modes=()
declare -a systemd_user_parent_devices=()
declare -a systemd_user_parent_inodes=()
declare -a systemd_user_parent_normalized_modes=()
declare -a systemd_user_parent_mode_changed=()
extension_qualified=false
extension_profiles_tested=0
extension_policy_cases_tested=0
qualification_scope='desktop_only'
parity_qualified=false
desktop_only=true
desktop_policy_phases_qualified=false
desktop_policy_phase_cases=0
desktop_policy_phase_changes=0
desktop_role_routing_phases_qualified=false
desktop_role_routing_phase_cases=0
desktop_role_routing_phase_changes=0
background_service_autolaunch_checks=0
native_update_qualified=false
native_update_future_version=""
native_update_artifact_sha256=""
headed_browser_pid=""
headed_browser_profile=""
headed_success_qualified=false
headed_certificate_error_qualified=false

log_step() {
  printf '\n==> %s\n' "$*"
}

sleep_briefly() {
  sleep 0.1
}

assert_background_service_autolaunch_suppressed() {
  local phase="$1" invocation journal_file summary_file
  [[ "$phase" =~ ^[a-z0-9-]+$ ]] || return 1
  invocation="$(systemctl --user show wcf-client.service --property=InvocationID --value)"
  [[ "$invocation" =~ ^[0-9a-fA-F]{32}$ ]] || return 1
  journal_file="$evidence_dir/browser-autolaunch-$phase-journal.jsonl"
  summary_file="$evidence_dir/browser-autolaunch-$phase.json"
  pgrep -u "$(id -u)" -f '(^|[ /])(chromium|chrome)([ /]|$)' >/dev/null 2>&1 && return 1
  for _attempt in $(seq 1 100); do
    journalctl --user --unit wcf-client.service "_SYSTEMD_INVOCATION_ID=$invocation" \
      --output=json --no-pager >"$journal_file" || true
    if python3 - "$journal_file" "$summary_file" "$invocation" <<'PY'
import json
import shlex
import sys

journal_path, summary_path, invocation = sys.argv[1:]
entries = []
with open(journal_path, encoding="utf-8") as stream:
    for raw in stream:
        raw = raw.strip()
        if raw:
            entries.append(json.loads(raw))

def message_fields(message):
    try:
        decoded = json.loads(message)
        if isinstance(decoded, dict):
            return {str(key): str(value) for key, value in decoded.items()}
    except (TypeError, ValueError):
        pass
    fields = {}
    for token in shlex.split(str(message)):
        if "=" in token:
            key, value = token.split("=", 1)
            fields[key] = value
    return fields

for entry in entries:
    assert entry.get("_SYSTEMD_INVOCATION_ID") == invocation
fields = [message_fields(entry.get("MESSAGE", "")) for entry in entries]
skipped = [item for item in fields
           if item.get("msg") == "browser_autolaunch_skipped"
           and item.get("reason") == "background_service"]
launched = [item for item in fields if item.get("msg") == "browser_autolaunch"]
assert len(skipped) == 1, skipped
assert not launched, launched
with open(summary_path, "w", encoding="utf-8") as stream:
    json.dump({
        "ok": True,
        "invocation_id": invocation,
        "event": "browser_autolaunch_skipped",
        "reason": "background_service",
        "chromium_processes": 0,
        "journal_entries": len(entries),
    }, stream, indent=2, sort_keys=True)
    stream.write("\n")
PY
    then
      pgrep -u "$(id -u)" -f '(^|[ /])(chromium|chrome)([ /]|$)' >/dev/null 2>&1 && return 1
      return 0
    fi
    sleep_briefly
  done
  return 1
}

gsettings_value() {
  python3 -c 'import ast,sys; print(ast.literal_eval(sys.stdin.read().strip()))'
}

gnome_mode() {
  gsettings get org.gnome.system.proxy mode | gsettings_value
}

gnome_pac() {
  gsettings get org.gnome.system.proxy autoconfig-url | gsettings_value
}

port_is_listening() {
  local port="$1"
  ss -H -ltn | awk -v wanted=":$port" '$4 ~ wanted "$" {found=1} END {exit !found}'
}

manager_value() {
  local name="$1"
  systemctl --user show-environment | awk -F= -v wanted="$name" '$1 == wanted {sub(/^[^=]*=/, ""); print; found=1} END {exit !found}'
}

manager_unset_exact() {
  local name="$1" expected="$2" current
  current="$(manager_value "$name" 2>/dev/null || true)"
  if [[ -z "$current" ]]; then
    return 0
  fi
  [[ "$current" == "$expected" ]] || return 1
  systemctl --user unset-environment "$name"
}

capture_manager_desktop_environment_observation() {
  local output="$1"
  python3 - "$output" <<'PY'
import hashlib
import json
import os
import subprocess
import sys

output = sys.argv[1]
allowed = ("XDG_CURRENT_DESKTOP", "DESKTOP_SESSION")
raw = subprocess.run(
    ["systemctl", "--user", "show-environment"], check=True,
    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
).stdout.splitlines()
environment = {}
for line in raw:
    name, separator, value = line.partition("=")
    if separator and name in allowed:
        environment[name] = value
observation = {
    "schema_version": 1,
    "fields": {
        name: {
            "present": name in environment,
            **({"sha256": hashlib.sha256(environment[name].encode()).hexdigest()}
               if name in environment else {}),
        }
        for name in allowed
    },
}
temporary = f"{output}.tmp-{os.getpid()}"
descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
    json.dump(observation, stream, indent=2, sort_keys=True)
    stream.write("\n")
    stream.flush()
    os.fsync(stream.fileno())
os.replace(temporary, output)
PY
}

configure_service_desktop_environment() {
  [[ -n "${XDG_CURRENT_DESKTOP:-}" && -n "${DESKTOP_SESSION:-}" && \
    "$XDG_CURRENT_DESKTOP" != *$'\n'* && "$XDG_CURRENT_DESKTOP" != *$'\r'* && \
    "$DESKTOP_SESSION" != *$'\n'* && "$DESKTOP_SESSION" != *$'\r'* ]] || return 1
  if manager_xdg_desktop_before="$(manager_value XDG_CURRENT_DESKTOP)"; then
    manager_xdg_desktop_present=1
  fi
  if manager_desktop_session_before="$(manager_value DESKTOP_SESSION)"; then
    manager_desktop_session_present=1
  fi
  if ((manager_xdg_desktop_present == 1 && manager_desktop_session_present == 1)) && \
      [[ "$manager_xdg_desktop_before" == "$XDG_CURRENT_DESKTOP" && \
        "$manager_desktop_session_before" == "$DESKTOP_SESSION" ]]; then
    return 0
  fi
  manager_desktop_env_attempted=1
  systemctl --user set-environment \
    "XDG_CURRENT_DESKTOP=$XDG_CURRENT_DESKTOP" "DESKTOP_SESSION=$DESKTOP_SESSION" || return 1
  [[ "$(manager_value XDG_CURRENT_DESKTOP)" == "$XDG_CURRENT_DESKTOP" && \
    "$(manager_value DESKTOP_SESSION)" == "$DESKTOP_SESSION" ]]
}

restore_service_desktop_environment() {
  local name applied before_present before_value current current_present
  ((manager_desktop_env_attempted == 1)) || return 0
  for name in XDG_CURRENT_DESKTOP DESKTOP_SESSION; do
    if [[ "$name" == XDG_CURRENT_DESKTOP ]]; then
      applied="$XDG_CURRENT_DESKTOP"
      before_present="$manager_xdg_desktop_present"
      before_value="$manager_xdg_desktop_before"
    else
      applied="$DESKTOP_SESSION"
      before_present="$manager_desktop_session_present"
      before_value="$manager_desktop_session_before"
    fi
    current=""
    current_present=0
    if current="$(manager_value "$name")"; then current_present=1; fi
    if ((current_present == before_present)) && \
        { ((before_present == 0)) || [[ "$current" == "$before_value" ]]; }; then
      continue
    fi
    ((current_present == 1)) && [[ "$current" == "$applied" ]] || return 1
    if ((before_present == 1)); then
      systemctl --user set-environment "$name=$before_value" || return 1
    else
      manager_unset_exact "$name" "$applied" || return 1
    fi
  done
  if ((manager_xdg_desktop_present == 1)); then
    [[ "$(manager_value XDG_CURRENT_DESKTOP)" == "$manager_xdg_desktop_before" ]] || return 1
  else
    [[ -z "$(manager_value XDG_CURRENT_DESKTOP 2>/dev/null || true)" ]] || return 1
  fi
  if ((manager_desktop_session_present == 1)); then
    [[ "$(manager_value DESKTOP_SESSION)" == "$manager_desktop_session_before" ]] || return 1
  else
    [[ -z "$(manager_value DESKTOP_SESSION 2>/dev/null || true)" ]] || return 1
  fi
  manager_desktop_env_attempted=0
}

restore_foreign_pac_exact() {
  if ((foreign_pac_mode_set == 1)); then
    [[ "$(gnome_mode)" == "auto" ]] || return 1
    gsettings set org.gnome.system.proxy mode none || return 1
    foreign_pac_mode_set=0
  fi
  if ((foreign_pac_url_set == 1)); then
    [[ "$(gnome_pac)" == "https://foreign.invalid/proxy.pac" ]] || return 1
    gsettings set org.gnome.system.proxy autoconfig-url '' || return 1
    foreign_pac_url_set=0
  fi
}

refresh_csrf() {
  rm -f -- "$cookie_jar"
  curl --noproxy '*' --silent --show-error --fail --max-time 3 \
    --cookie-jar "$cookie_jar" "$dashboard_url/api/health" >/dev/null
  csrf_token="$(awk '$6 == "wcf_csrf" {value=$7} END {print value}' "$cookie_jar")"
  [[ -n "$csrf_token" ]] || return 1
}

dashboard_get() {
  local path="$1" output="$2"
  curl --noproxy '*' --silent --show-error --fail --max-time 5 \
    --cookie "$cookie_jar" --header "X-WCF-CSRF: $csrf_token" \
    "$dashboard_url$path" >"$output"
}

dashboard_post() {
  local path="$1" body="$2" output="$3"
  curl --noproxy '*' --silent --show-error --max-time 20 \
    --output "$output" --write-out '%{http_code}' --cookie "$cookie_jar" \
    --header "X-WCF-CSRF: $csrf_token" --header 'Content-Type: application/json' \
    --request POST --data "$body" "$dashboard_url$path"
}

json_field_equals() {
  local file="$1" path="$2" expected="$3"
  python3 - "$file" "$path" "$expected" <<'PY'
import json, sys
with open(sys.argv[1], encoding="utf-8") as stream:
    value = json.load(stream)
for component in sys.argv[2].split("."):
    value = value[component]
expected = sys.argv[3]
if isinstance(value, bool):
    actual = "true" if value else "false"
else:
    actual = str(value)
raise SystemExit(0 if actual == expected else 1)
PY
}

assert_evidence_permissions() {
  local invalid expected_uid
  expected_uid="$(id -u)"
  [[ -d "$evidence_dir" && ! -L "$evidence_dir" ]] || return 1
  invalid="$(find "$evidence_dir" \
    \( \( -type d \( ! -perm 0700 -o ! -uid "$expected_uid" \) \) -o \
       \( -type f \( ! -perm 0600 -o ! -uid "$expected_uid" \) \) -o \
       \( ! -type d ! -type f \) \) \
    -print -quit)" || return 1
  [[ -z "$invalid" ]]
}

wait_for_http() {
  local url="$1"
  for _attempt in $(seq 1 100); do
    if curl --noproxy '*' --silent --fail --max-time 2 "$url" >/dev/null 2>&1; then
      return 0
    fi
    sleep_briefly
  done
  return 1
}

wait_for_dashboard_state() {
  local wanted="$1"
  for _attempt in $(seq 1 150); do
    if refresh_csrf >/dev/null 2>&1 && dashboard_get /api/status "$status_file" >/dev/null 2>&1; then
      if python3 - "$status_file" "$wanted" <<'PY'
import json, sys
with open(sys.argv[1], encoding="utf-8") as stream:
    status = json.load(stream)
wanted = sys.argv[2]
checks = {
    "policy": status.get("mode") == "org" and status.get("enrolled") is True
        and status.get("authenticated") is True and status.get("policy_sync_ready") is True
        and status.get("policy_source") == "gateway" and bool(status.get("policy_version"))
        and bool(status.get("bundle_version")),
    "ready": status.get("routing_state") == "ready" and status.get("system_proxy_set") is True
        and status.get("routing_partial") is False and status.get("tls_trusted") is True
        and status.get("enforcement_ready") is True and status.get("policy_sync_ready") is True,
    "offline": status.get("routing_state") == "ready" and status.get("tls_trusted") is True
        and status.get("enforcement_ready") is True and status.get("policy_sync_ready") is True
        and status.get("policy_source") == "persisted_lkg",
    "disabled": status.get("system_proxy_set") is False and status.get("routing_partial") is False
        and status.get("tls_trusted") is False
        and status.get("routing_state") in ("inactive", "unsupported", "deployment_blocked"),
}
raise SystemExit(0 if checks.get(wanted, False) else 1)
PY
      then
        cp -- "$status_file" "$evidence_dir/status-$wanted.json"
        return 0
      fi
    fi
    sleep_briefly
  done
  return 1
}

start_gateway() {
  local expected_version="$1" expected_build="$2"
  gateway_generation=$((gateway_generation + 1))
  "$gateway_binary" --listen 127.0.0.1:18431 \
    --expected-version "$expected_version" --expected-build "$expected_build" \
    >"$evidence_dir/gateway-$gateway_generation.stdout.log" \
    2>"$evidence_dir/gateway-$gateway_generation.stderr.log" &
  gateway_pid=$!
  wait_for_http "$gateway_url/health" || return 1
}

stop_gateway() {
  if [[ -n "$gateway_pid" ]] && kill -0 "$gateway_pid" 2>/dev/null; then
    kill "$gateway_pid" 2>/dev/null || true
    for _attempt in $(seq 1 30); do
      kill -0 "$gateway_pid" 2>/dev/null || break
      sleep_briefly
    done
    if kill -0 "$gateway_pid" 2>/dev/null; then
      kill -KILL "$gateway_pid" 2>/dev/null || true
    fi
    wait "$gateway_pid" 2>/dev/null || true
  fi
  gateway_pid=""
}

nss_db_has_exact_ca() {
  local db="$1" nickname="$2" expected_fingerprint="$3"
  local exported="$work_dir/nss-export.pem" got
  [[ -d "$db" && -n "$nickname" && -n "$expected_fingerprint" ]] || return 1
  if ! certutil -L -d "sql:$db" -n "$nickname" -a >"$exported" 2>/dev/null; then
    return 1
  fi
  got="$(openssl x509 -in "$exported" -noout -fingerprint -sha256 2>/dev/null | tr -d ':' | cut -d= -f2)"
  [[ -n "$got" && "${got^^}" == "${expected_fingerprint^^}" ]] || return 1
  certutil -L -d "sql:$db" 2>/dev/null | python3 -c '
import sys
nickname = sys.argv[1]
lines = sys.stdin.read().splitlines()
matches = [line for line in lines if line.rstrip().endswith("C,,")
           and line.rstrip()[:-3].rstrip() == nickname]
raise SystemExit(0 if len(matches) == 1 else 1)
' "$nickname"
}

validate_nss_ownership() {
  [[ -f "$nss_ownership" && ! -e "$nss_transaction" && ! -L "$nss_transaction" ]] || return 1
  python3 - "$nss_ownership" "$(id -u)" "$HOME/.wcf" "$snap_revision" \
    "$snap_user_root" "$snap_nss_db" "$nss_nickname" "$ca_fingerprint" <<'PY'
import json
import os
import stat
import sys

path, uid, state_dir, revision, root, database, nickname, fingerprint = sys.argv[1:]
uid = int(uid)
info = os.lstat(path)
assert stat.S_ISREG(info.st_mode) and not stat.S_ISLNK(info.st_mode)
assert stat.S_IMODE(info.st_mode) & 0o077 == 0 and info.st_uid == uid
with open(path, encoding="utf-8") as stream:
    ownership = json.load(stream)
assert ownership.get("schema_version") == 2
assert ownership.get("owner_uid") == uid
assert ownership.get("state_dir") == state_dir
identity = ownership.get("identity") or {}
assert identity.get("schema_version") == 1
assert identity.get("sha256", "").upper() == fingerprint.upper()
certificates = ownership.get("certificates")
assert isinstance(certificates, list) and len(certificates) == 1
record = certificates[0]
assert record.get("store_id") == "snap:chromium:" + revision
assert record.get("kind") == "snap"
assert record.get("root") == root
assert record.get("database_dir") == database
assert record.get("revision") == revision
assert record.get("nickname") == nickname
assert (record.get("identity") or {}) == identity
created = ownership.get("created_paths")
assert isinstance(created, list) and created
seen_types = set()
for item in created:
    assert item.get("store_id") == "snap:chromium:" + revision
    assert item.get("kind") == "snap"
    assert item.get("root") == root
    assert item.get("database_dir") == database
    assert item.get("revision") == revision
    assert item.get("captured") is True
    assert int(item.get("inode", 0)) > 0 and int(item.get("mode", 0)) > 0
    path = item.get("path", "")
    assert os.path.isabs(path) and os.path.commonpath([path, os.path.expanduser("~")]) == os.path.expanduser("~")
    object_type = item.get("object_type")
    assert object_type in {"directory", "file", "symlink"}
    seen_types.add(object_type)
    if object_type == "file":
        assert item.get("initial_sha256")
    if object_type == "symlink":
        assert path == os.path.join(os.path.expanduser("~"), "snap", "chromium", "current")
        assert item.get("link_target") == revision
assert seen_types == {"directory", "file"}
PY
  [[ -L "$snap_user_alias" && "$(readlink -- "$snap_user_alias")" == "$snap_revision" ]] || return 1
  [[ -d "$snap_nss_db" && ! -L "$snap_nss_db" ]] || return 1
  nss_db_has_exact_ca "$snap_nss_db" "$nss_nickname" "$ca_fingerprint"
}

validate_system_trust_ownership() {
  [[ -f "$system_trust_ownership" && ! -L "$system_trust_ownership" ]] || return 1
  python3 - "$system_trust_ownership" "$(id -u)" "$HOME/.wcf" "$ca_fingerprint" <<'PY'
import json
import os
import stat
import sys

path, owner_uid, state_dir, fingerprint = sys.argv[1:]
parent = os.lstat(os.path.dirname(path))
assert stat.S_ISDIR(parent.st_mode) and not stat.S_ISLNK(parent.st_mode)
assert parent.st_uid == 0 and parent.st_gid == 0 and stat.S_IMODE(parent.st_mode) == 0o755
info = os.lstat(path)
assert stat.S_ISREG(info.st_mode) and not stat.S_ISLNK(info.st_mode)
assert info.st_uid == 0 and stat.S_IMODE(info.st_mode) == 0o644
with open(path, encoding="utf-8") as stream:
    ownership = json.load(stream)
assert ownership.get("schema_version") == 1
assert ownership.get("owner_uid") == int(owner_uid)
assert ownership.get("state_dir") == state_dir
assert ownership.get("backend") == "debian"
identity = ownership.get("identity") or {}
assert identity.get("schema_version") == 1
assert identity.get("sha256", "").upper() == fingerprint.upper()
PY
}

assert_no_trust_residue() {
  local anchor
  for anchor in /usr/local/share/ca-certificates/webcook-firewall.crt \
    /etc/pki/ca-trust/source/anchors/webcook-firewall.crt \
    /etc/ssl/certs/webcook-firewall.pem; do
    [[ ! -e "$anchor" && ! -L "$anchor" ]] || return 1
  done
  if find /etc/ssl/certs -maxdepth 1 -type l \
    \( -name 'webcook-firewall.pem' -o -lname 'webcook-firewall.pem' \
      -o -lname '*/webcook-firewall.crt' \) -print -quit 2>/dev/null | grep -q .; then
    return 1
  fi
  [[ ! -e "$system_trust_ownership" && ! -L "$system_trust_ownership" ]] || return 1
  [[ ! -e "$HOME/.wcf/ca-trust-identity.json" && \
    ! -L "$HOME/.wcf/ca-trust-identity.json" ]] || return 1
  [[ ! -e "$HOME/.wcf/linux-ca-trust-cleanup-required.json" && \
    ! -L "$HOME/.wcf/linux-ca-trust-cleanup-required.json" ]] || return 1
  [[ ! -e "$nss_ownership" && ! -L "$nss_ownership" && \
    ! -e "$nss_transaction" && ! -L "$nss_transaction" ]] || return 1
  if [[ -n "$snap_nss_db" && -n "$nss_nickname" && -n "$ca_fingerprint" ]] && \
    nss_db_has_exact_ca "$snap_nss_db" "$nss_nickname" "$ca_fingerprint"; then
    return 1
  fi
  if [[ -n "$routing_ca_bundle" && -f "$routing_ca_bundle" && -f "$ca_cert" ]] && \
    openssl verify -CAfile "$routing_ca_bundle" "$ca_cert" >/dev/null 2>&1; then
    return 1
  fi
  return 0
}

assert_routing_environment_exact() {
  local name expected
  for name in HTTP_PROXY HTTPS_PROXY http_proxy https_proxy; do
    expected="$proxy_url"
    [[ "$(manager_value "$name" 2>/dev/null || true)" == "$expected" ]] || return 1
  done
  for name in NO_PROXY no_proxy; do
    [[ "$(manager_value "$name" 2>/dev/null || true)" == 'localhost,127.0.0.1,::1' ]] || return 1
  done
  [[ "$(manager_value NODE_EXTRA_CA_CERTS 2>/dev/null || true)" == "$ca_cert" ]] || return 1
  local aggregate
  aggregate="$(manager_value SSL_CERT_FILE 2>/dev/null || true)"
  [[ -f "$aggregate" && "$aggregate" != "$ca_cert" ]] || return 1
  [[ "$(manager_value REQUESTS_CA_BUNDLE 2>/dev/null || true)" == "$aggregate" ]] || return 1
  [[ -f "$environment_file" ]] || return 1
  python3 - "$environment_file" "$(id -u)" "$proxy_url" "$ca_cert" "$aggregate" <<'PY'
import json
import os
import stat
import sys

path, uid, proxy, ca_cert, aggregate = sys.argv[1:]
info = os.lstat(path)
assert stat.S_ISREG(info.st_mode) and not stat.S_ISLNK(info.st_mode)
assert info.st_uid == int(uid) and stat.S_IMODE(info.st_mode) == 0o600
with open(path, encoding="utf-8") as stream:
    lines = stream.read().splitlines()
assert lines and lines.pop(0) == "# Managed by WebCook Firewall. Do not edit."
names = ["HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy",
         "NO_PROXY", "no_proxy", "NODE_EXTRA_CA_CERTS", "REQUESTS_CA_BUNDLE",
         "SSL_CERT_FILE"]
expected = {
    "HTTP_PROXY": proxy, "HTTPS_PROXY": proxy, "http_proxy": proxy, "https_proxy": proxy,
    "NO_PROXY": "localhost,127.0.0.1,::1", "no_proxy": "localhost,127.0.0.1,::1",
    "NODE_EXTRA_CA_CERTS": ca_cert, "REQUESTS_CA_BUNDLE": aggregate,
    "SSL_CERT_FILE": aggregate,
}
assert len(lines) == len(names)
for line, name in zip(lines, names):
    key, separator, encoded = line.partition("=")
    assert separator and key == name and json.loads(encoded) == expected[name]
PY
  openssl verify -CAfile "$aggregate" "$ca_cert" >/dev/null 2>&1 || return 1
  routing_ca_bundle="$aggregate"
}

assert_security_clean() {
  local name value
  [[ "$(gnome_mode)" == "none" && -z "$(gnome_pac)" ]] || return 1
  [[ ! -e "$environment_file" && ! -L "$environment_file" ]] || return 1
  for name in HTTP_PROXY HTTPS_PROXY http_proxy https_proxy NO_PROXY no_proxy \
    NODE_EXTRA_CA_CERTS REQUESTS_CA_BUNDLE SSL_CERT_FILE; do
    value="$(manager_value "$name" 2>/dev/null || true)"
    [[ -z "$value" ]] || return 1
  done
  assert_no_trust_residue || return 1
  if curl --noproxy '*' --silent --fail --max-time 2 "$dashboard_url/api/health" >/dev/null 2>&1; then
    refresh_csrf || return 1
    dashboard_get /api/status "$status_file" || return 1
    json_field_equals "$status_file" system_proxy_set false || return 1
    json_field_equals "$status_file" tls_trusted false || return 1
  fi
  return 0
}

restore_hosts_exact() {
  ((hosts_installed == 1)) || return 0
  if sudo -n cmp -s -- /etc/hosts "$hosts_candidate"; then
    sudo -n cp -- "$hosts_backup" /etc/hosts || return 1
    hosts_installed=0
    return 0
  fi
  return 1
}

privileged_path_state() {
  local path="$1"
  if sudo -n test -e "$path" 2>/dev/null || sudo -n test -L "$path" 2>/dev/null; then
    printf 'exists\n'
    return 0
  fi
  sudo -n test ! -e "$path" 2>/dev/null && sudo -n test ! -L "$path" 2>/dev/null || return 1
  printf 'absent\n'
}

remove_polkit_exact() {
  local path_state
  path_state="$(privileged_path_state "$polkit_rule")" || return 1
  if [[ "$path_state" == absent ]]; then
    polkit_installed=0
    return 0
  fi
  [[ "$path_state" == exists ]] || return 1
  ((polkit_installed == 1)) || return 1
  sudo -n cmp -s -- "$polkit_rule" "$work_dir/polkit.rules" || return 1
  sudo -n rm -f -- "$polkit_rule" || return 1
  [[ "$(privileged_path_state "$polkit_rule")" == absent ]] || return 1
  polkit_installed=0
}

cleanup_runtime_residue_exact() {
  local state_dir="$HOME/.wcf" entry relative
  [[ ! -e "$state_dir" && ! -L "$state_dir" ]] && return 0
  [[ -d "$state_dir" && ! -L "$state_dir" && -O "$state_dir" && \
    "$(stat -c '%a' -- "$state_dir")" == 700 ]] || return 1
  find -P "$state_dir" -mindepth 1 -maxdepth 1 -printf '%f\n' | LC_ALL=C sort \
    >"$evidence_dir/post-cleanup-runtime-residue.txt" || return 1
  while IFS= read -r -d '' entry; do
    relative="${entry#"$state_dir"/}"
    case "$relative" in
      .ca-startup.lock|.client-instance.lock|wcf-client.log)
        [[ -f "$entry" && ! -L "$entry" && -O "$entry" && \
          "$(stat -c '%a' -- "$entry")" == 600 ]] || return 1
        ;;
      *) return 1 ;;
    esac
  done < <(find -P "$state_dir" -mindepth 1 -maxdepth 1 -print0)
  if [[ -f "$state_dir/wcf-client.log" ]]; then
    cp -- "$state_dir/wcf-client.log" "$evidence_dir/post-cleanup-client.log" || return 1
  fi
  for entry in "$state_dir/.ca-startup.lock" "$state_dir/.client-instance.lock" \
    "$state_dir/wcf-client.log"; do
    [[ ! -e "$entry" && ! -L "$entry" ]] || unlink -- "$entry" || return 1
  done
  rmdir -- "$state_dir" || return 1
  [[ ! -e "$state_dir" && ! -L "$state_dir" ]]
}

record_systemd_user_parent_modes() {
  local output="$1" path
  : >"$output" || return 1
  for path in "${systemd_user_parent_paths[@]}"; do
    if [[ ! -e "$path" && ! -L "$path" ]]; then
      printf '%s|state=absent\n' "$path" >>"$output" || return 1
      continue
    fi
    [[ -d "$path" && ! -L "$path" && "$(realpath -e -- "$path")" == "$path" ]] || return 1
    stat -c '%n|uid=%u|gid=%g|mode=%a|type=%F|device=%d|inode=%i' -- "$path" \
      >>"$output" || return 1
  done
}

normalize_systemd_user_parent_modes() {
  local expected_uid index path parent uid gid mode device inode canonical current expected
  expected_uid="$(id -u)" || return 1

  # Capture the pristine state before creating anything. Missing descendants
  # are a supported product state and must be absent again after qualification.
  for path in "${systemd_user_parent_paths[@]}"; do
    if [[ ! -e "$path" && ! -L "$path" ]]; then
      systemd_user_parent_preexisted+=(0)
      systemd_user_parent_uids+=("")
      systemd_user_parent_gids+=("")
      systemd_user_parent_modes+=("")
      systemd_user_parent_devices+=("")
      systemd_user_parent_inodes+=("")
      systemd_user_parent_normalized_modes+=("")
      systemd_user_parent_mode_changed+=(0)
      continue
    fi
    [[ -d "$path" && ! -L "$path" ]] || return 1
    canonical="$(realpath -e -- "$path")" || return 1
    [[ "$canonical" == "$path" ]] || return 1
    uid="$(stat -c '%u' -- "$path")" || return 1
    gid="$(stat -c '%g' -- "$path")" || return 1
    mode="$(stat -c '%a' -- "$path")" || return 1
    device="$(stat -c '%d' -- "$path")" || return 1
    inode="$(stat -c '%i' -- "$path")" || return 1
    [[ "$uid" == "$expected_uid" && "$mode" =~ ^[0-7]{3,4}$ ]] || return 1
    printf -v expected '%o' "$((8#$mode & 8#7755))"
    systemd_user_parent_preexisted+=(1)
    systemd_user_parent_uids+=("$uid")
    systemd_user_parent_gids+=("$gid")
    systemd_user_parent_modes+=("$mode")
    systemd_user_parent_devices+=("$device")
    systemd_user_parent_inodes+=("$inode")
    systemd_user_parent_normalized_modes+=("$expected")
    systemd_user_parent_mode_changed+=(0)
  done
  record_systemd_user_parent_modes \
    "$evidence_dir/systemd-user-parent-modes-before.txt" || return 1
  systemd_user_parent_modes_captured=1

  for index in "${!systemd_user_parent_paths[@]}"; do
    path="${systemd_user_parent_paths[$index]}"
    if [[ "${systemd_user_parent_preexisted[$index]}" == 0 ]]; then
      parent="$(dirname -- "$path")" || return 1
      [[ -d "$parent" && ! -L "$parent" && "$(realpath -e -- "$parent")" == "$parent" ]] || return 1
      mkdir -m 0700 -- "$path" || return 1
      ((systemd_user_parent_created_count += 1))
      uid="$(stat -c '%u' -- "$path")" || return 1
      gid="$(stat -c '%g' -- "$path")" || return 1
      mode="$(stat -c '%a' -- "$path")" || return 1
      device="$(stat -c '%d' -- "$path")" || return 1
      inode="$(stat -c '%i' -- "$path")" || return 1
      [[ -d "$path" && ! -L "$path" && "$(realpath -e -- "$path")" == "$path" \
        && "$uid" == "$expected_uid" && "$mode" == 700 ]] || return 1
      systemd_user_parent_uids[$index]="$uid"
      systemd_user_parent_gids[$index]="$gid"
      systemd_user_parent_modes[$index]="$mode"
      systemd_user_parent_devices[$index]="$device"
      systemd_user_parent_inodes[$index]="$inode"
      systemd_user_parent_normalized_modes[$index]="$mode"
      continue
    fi

    [[ -d "$path" && ! -L "$path" && "$(realpath -e -- "$path")" == "$path" ]] || return 1
    [[ "$(stat -c '%u' -- "$path")" == "${systemd_user_parent_uids[$index]}" ]] || return 1
    [[ "$(stat -c '%g' -- "$path")" == "${systemd_user_parent_gids[$index]}" ]] || return 1
    [[ "$(stat -c '%d' -- "$path")" == "${systemd_user_parent_devices[$index]}" ]] || return 1
    [[ "$(stat -c '%i' -- "$path")" == "${systemd_user_parent_inodes[$index]}" ]] || return 1
    current="$(stat -c '%a' -- "$path")" || return 1
    [[ "$current" == "${systemd_user_parent_modes[$index]}" ]] || return 1
    expected="${systemd_user_parent_normalized_modes[$index]}"
    if [[ "$current" != "$expected" ]]; then
      chmod go-w -- "$path" || return 1
      systemd_user_parent_mode_changed[$index]=1
      ((systemd_user_parent_modes_changed_count += 1))
    fi
    [[ "$(stat -c '%a' -- "$path")" == "$expected" \
      && "$(stat -c '%d' -- "$path")" == "${systemd_user_parent_devices[$index]}" \
      && "$(stat -c '%i' -- "$path")" == "${systemd_user_parent_inodes[$index]}" ]] || return 1
  done
  record_systemd_user_parent_modes \
    "$evidence_dir/systemd-user-parent-modes-normalized.txt" || return 1
  systemd_user_parent_modes_normalized=1
}

restore_systemd_user_parent_modes_exact() {
  local index path expected_current
  local -a mode_evidence=("$evidence_dir/systemd-user-parent-modes-before.txt")
  ((systemd_user_parent_modes_captured == 1)) || return 0
  ((systemd_user_parent_modes_restored == 0)) || return 0

  for index in "${!systemd_user_parent_paths[@]}"; do
    path="${systemd_user_parent_paths[$index]}"
    if [[ "${systemd_user_parent_preexisted[$index]}" == 0 \
      && ! -e "$path" && ! -L "$path" ]]; then
      continue
    fi
    [[ -d "$path" && ! -L "$path" && "$(realpath -e -- "$path")" == "$path" ]] || return 1
    if [[ "${systemd_user_parent_mode_changed[$index]}" == 1 ]]; then
      expected_current="${systemd_user_parent_normalized_modes[$index]}"
    else
      expected_current="${systemd_user_parent_modes[$index]}"
    fi
    [[ "$(stat -c '%u' -- "$path")" == "${systemd_user_parent_uids[$index]}" \
      && "$(stat -c '%g' -- "$path")" == "${systemd_user_parent_gids[$index]}" \
      && "$(stat -c '%a' -- "$path")" == "$expected_current" \
      && "$(stat -c '%d' -- "$path")" == "${systemd_user_parent_devices[$index]}" \
      && "$(stat -c '%i' -- "$path")" == "${systemd_user_parent_inodes[$index]}" ]] || return 1
  done

  for ((index=${#systemd_user_parent_paths[@]} - 1; index >= 0; index--)); do
    path="${systemd_user_parent_paths[$index]}"
    if [[ "${systemd_user_parent_preexisted[$index]}" == 0 ]]; then
      if [[ ! -e "$path" && ! -L "$path" ]]; then
        continue
      fi
      [[ -d "$path" && ! -L "$path" && "$(realpath -e -- "$path")" == "$path" \
        && "$(stat -c '%u' -- "$path")" == "${systemd_user_parent_uids[$index]}" \
        && "$(stat -c '%g' -- "$path")" == "${systemd_user_parent_gids[$index]}" \
        && "$(stat -c '%a' -- "$path")" == "${systemd_user_parent_modes[$index]}" \
        && "$(stat -c '%d' -- "$path")" == "${systemd_user_parent_devices[$index]}" \
        && "$(stat -c '%i' -- "$path")" == "${systemd_user_parent_inodes[$index]}" ]] || return 1
      [[ -z "$(find "$path" -mindepth 1 -maxdepth 1 -print -quit)" ]] || return 1
      rmdir -- "$path" || return 1
      [[ ! -e "$path" && ! -L "$path" ]] || return 1
      continue
    fi
    if [[ "${systemd_user_parent_mode_changed[$index]}" == 1 ]]; then
      chmod "${systemd_user_parent_modes[$index]}" -- "$path" || return 1
    fi
    [[ -d "$path" && ! -L "$path" && "$(realpath -e -- "$path")" == "$path" \
      && "$(stat -c '%u' -- "$path")" == "${systemd_user_parent_uids[$index]}" \
      && "$(stat -c '%g' -- "$path")" == "${systemd_user_parent_gids[$index]}" \
      && "$(stat -c '%a' -- "$path")" == "${systemd_user_parent_modes[$index]}" \
      && "$(stat -c '%d' -- "$path")" == "${systemd_user_parent_devices[$index]}" \
      && "$(stat -c '%i' -- "$path")" == "${systemd_user_parent_inodes[$index]}" ]] || return 1
    systemd_user_parent_mode_changed[$index]=0
  done

  record_systemd_user_parent_modes \
    "$evidence_dir/systemd-user-parent-modes-after.txt" || return 1
  cmp -s -- "$evidence_dir/systemd-user-parent-modes-before.txt" \
    "$evidence_dir/systemd-user-parent-modes-after.txt" || return 1
  if [[ -f "$evidence_dir/systemd-user-parent-modes-normalized.txt" && \
    ! -L "$evidence_dir/systemd-user-parent-modes-normalized.txt" ]]; then
    mode_evidence+=("$evidence_dir/systemd-user-parent-modes-normalized.txt")
  fi
  mode_evidence+=("$evidence_dir/systemd-user-parent-modes-after.txt")
  sha256sum "${mode_evidence[@]}" \
    >"$evidence_dir/systemd-user-parent-modes-sha256.txt" || return 1
  systemd_user_parent_modes_restored=1
}

record_systemd_user_parent_mode_state() {
  {
    printf 'captured=%s\n' "$systemd_user_parent_modes_captured"
    printf 'normalized=%s\n' "$systemd_user_parent_modes_normalized"
    printf 'restored=%s\n' "$systemd_user_parent_modes_restored"
    printf 'changed_paths=%s\n' "$systemd_user_parent_modes_changed_count"
    printf 'created_paths=%s\n' "$systemd_user_parent_created_count"
  } >"$evidence_dir/systemd-user-parent-mode-state.txt"
}

remove_owned_tree() {
  local path="$1" marker="$2" expected_prefix="$3"
  [[ ! -e "$path" && ! -L "$path" ]] && return 0
  [[ "$path" == "$expected_prefix"* && -f "$marker" && "$(cat "$marker")" == "$run_token" ]] || return 1
  rm -rf -- "$path"
}

prepare_snap_test_root_owned() {
  local marker="$work_dir/snap-test-root.owner"
  local parent_uid parent_mode parent_type
  [[ ! -e "$snap_test_root" && ! -L "$snap_test_root" ]] || return 1
  [[ ! -L "$snap_test_parent" ]] || return 1
  [[ ! -e "$marker" && ! -L "$marker" ]] || return 1

  if [[ ! -e "$snap_test_parent" && ! -L "$snap_test_parent" ]]; then
    mkdir -m 0700 -- "$snap_test_parent" || return 1
    snap_test_parent_created=1
  else
    read -r parent_uid parent_mode parent_type < <(stat -c '%u %a %F' -- "$snap_test_parent") || return 1
    [[ "$parent_uid" == "$(id -u)" && "$parent_type" == directory &&
      $((8#$parent_mode & 8#022)) -eq 0 ]] || return 1
  fi
  mkdir -m 0700 -- "$snap_test_root" || return 1
  printf '%s\n' "$run_token" >"$marker"
  snap_test_root_created=1
  mkdir -m 0700 -- "$snap_user_root" || return 1
  ln -s -- "$snap_revision" "$snap_user_alias" || return 1
  [[ -L "$snap_user_alias" && "$(readlink -- "$snap_user_alias")" == "$snap_revision" ]] || return 1
}

remove_snap_test_parent() {
  ((snap_test_parent_created == 1)) || return 0
  [[ -d "$snap_test_parent" && ! -L "$snap_test_parent" &&
    -f "$work_dir/snap-test-root.owner" &&
    "$(cat "$work_dir/snap-test-root.owner")" == "$run_token" ]] || return 1
  rmdir -- "$snap_test_parent" || return 1
  snap_test_parent_created=0
}

run_policy_traffic() {
  local phase="$1" expected_version="$2" expected_enrollment_attempts="$3"
  local report="$4" gateway_phase_report="$5"
  local traffic_unit="wcf-linux-smoke-traffic-$phase-$run_token.service"

  systemd-run --user --wait --pipe --collect --quiet --property=UMask=0077 \
    --unit "$traffic_unit" \
    /usr/bin/python3 "$traffic_helper" --dashboard "$dashboard_url" \
    --ai-url 'https://claude.ai/v1/messages' --expected-proxy "$proxy_url" \
    --corpus "$corpus_file" --policy-cache "$policy_cache" \
    --upstream-hits "$upstream_hits" --output "$report"
  json_field_equals "$report" ok true || return 1

  for _attempt in $(seq 1 100); do
    curl --noproxy '*' --silent --show-error --fail --max-time 3 \
      "$gateway_url/report" >"$gateway_phase_report" || true
    if python3 - "$report" "$gateway_phase_report" <<'PY'
import json, sys
try:
    traffic = json.load(open(sys.argv[1], encoding="utf-8"))
    gateway = json.load(open(sys.argv[2], encoding="utf-8"))
except Exception:
    raise SystemExit(1)
raise SystemExit(0 if len(gateway.get("usage_events", [])) >= len(traffic.get("results", [])) else 1)
PY
    then
      break
    fi
    sleep_briefly
  done

  python3 - "$report" "$gateway_phase_report" "$corpus_file" \
    "$expected_version" "$expected_enrollment_attempts" <<'PY'
import json, sys
traffic = json.load(open(sys.argv[1], encoding="utf-8"))
gateway = json.load(open(sys.argv[2], encoding="utf-8"))
corpus = json.load(open(sys.argv[3], encoding="utf-8"))
expected_version = sys.argv[4]
expected_enrollment_attempts = int(sys.argv[5])
results = traffic.get("results", [])
events = gateway.get("usage_events", [])
assert traffic.get("ok") is True
assert len(results) == 2 * len(corpus) + 19
assert len(events) == len(results), (len(events), len(results))
attempts = gateway.get("scenarios", {}).get("smoke-new-app", {}).get("attempts", 0)
assert attempts == expected_enrollment_attempts, (attempts, expected_enrollment_attempts)
seen = set()
results_by_request = {item.get("request_id"): item for item in results}
assert None not in results_by_request and "" not in results_by_request
assert len(results_by_request) == len(results)
for event in events:
    assert event.get("usage_schema_version") == 2
    assert event.get("source") == "linux"
    assert event.get("version") == expected_version
    assert event.get("host") == "claude.ai"
    assert event.get("path") == "/v1/messages"
    assert event.get("policy_version") == traffic.get("policy_version")
    assert event.get("bundle_version") == traffic.get("bundle_version")
    assert event.get("application_policy_version") == traffic.get("application_policy_version")
    assert event.get("application_id") == "claude"
    assert event.get("application_intent") == "inherit"
    assert event.get("application_disposition") == "monitor"
    assert event.get("application_reason") == "application_monitor_only"
    assert (event.get("matched_rules") or []).count("application-policy") == 1
    proof = event.get("evidence_proof") or {}
    assert proof.get("version") == "1" and proof.get("key_id") and proof.get("signature")
    assert event.get("user_prompt", "") == "" and event.get("ai_response", "") == ""
    request_id = event.get("request_id")
    result = results_by_request[request_id]
    assert event.get("matched_rules") == result.get("matched_rules")
    assert (event.get("rule_outcomes") or []) == (result.get("rule_outcomes") or [])
    seen.add(request_id)
assert seen == set(results_by_request), (seen, set(results_by_request))
PY
}

run_desktop_policy_phases() {
  local report="$evidence_dir/desktop-policy-phases.json"
  local phase_gateway_report="$evidence_dir/desktop-policy-phases-gateway-report.json"
  local phase_unit="wcf-linux-smoke-policy-phases-$run_token.service"

  systemd-run --user --wait --pipe --collect --quiet --property=UMask=0077 \
    --unit "$phase_unit" \
    /usr/bin/python3 "$policy_phase_helper" --dashboard "$dashboard_url" \
    --gateway-url "$gateway_url" --listed-url 'https://claude.ai/v1/messages' \
    --expected-proxy "$proxy_url" --expected-version "$current_version" \
    --client-config "$client_config" --policy-cache "$policy_cache" \
    --corpus "$corpus_file" --upstream-hits "$upstream_hits" --output "$report"
  json_field_equals "$report" ok true || return 1

  curl --noproxy '*' --silent --show-error --fail --max-time 3 \
    "$gateway_url/report" >"$phase_gateway_report" || return 1
  python3 - "$report" "$phase_gateway_report" "$current_version" <<'PY'
import json
import sys

summary = json.load(open(sys.argv[1], encoding="utf-8"))
gateway = json.load(open(sys.argv[2], encoding="utf-8"))
expected_version = sys.argv[3]
phases = ["monitor", "denylist", "allowlist", "rule-controls"]
changes = summary.get("phase_changes") or []
results = summary.get("results") or []
device_id = summary.get("device_id")
assert summary.get("ok") is True
assert summary.get("qualification_contract") == "linux_desktop_policy_phases_v1"
assert summary.get("app_id_matches_expected") is True and summary.get("tenant_id") == "tenant-new"
assert isinstance(device_id, str) and len(device_id) >= 8
assert summary.get("application_policy_phases") == phases
assert summary.get("phase_change_count") == 5 and len(changes) == 5
assert [item.get("phase") for item in changes] == phases + ["monitor"]
assert summary.get("case_count") == 8 and len(results) == 8
for field in ("local_activity_verified", "gateway_activity_verified", "privacy_sanitized", "reset_verified"):
    assert summary.get(field) is True, field
expected_cases = {
    "phase-denylist-claude",
    "phase-allowlist-claude",
    "phase-allowlist-unlisted",
    "phase-control-disabled-managed",
    "phase-control-monitor-to-block",
    "phase-control-cross-source-priority",
    "phase-control-block-before-monitor",
    "phase-control-lexical-id-tie",
}
assert {item.get("id") for item in results} == expected_cases
request_ids = {item.get("request_id") for item in results}
assert None not in request_ids and "" not in request_ids and len(request_ids) == 8
records = gateway.get("desktop_policy_phases") or []
assert [item.get("phase") for item in records] == phases + ["monitor"]
for record, change in zip(records, changes):
    assert record.get("app_id") == "smoke-new-app" and record.get("tenant_id") == "tenant-new"
    assert record.get("device_id") == device_id
    assert record.get("phase") == change.get("phase")
    assert record.get("policy_version") == change.get("policy_version")
    assert record.get("bundle_version") == change.get("bundle_version")
events = [item for item in gateway.get("usage_events", []) if item.get("request_id") in request_ids]
assert len(events) == 8 and {item.get("request_id") for item in events} == request_ids
assert all(item.get("source") == "linux" and item.get("version") == expected_version for item in events)
assert all(item.get("device_id") == device_id for item in events)
assert all(item.get("user_prompt", "") == "" and item.get("ai_response", "") == "" for item in events)
unlisted = next(item for item in events if item.get("host") == "unlisted-ai.test")
assert unlisted.get("provider") == "unlisted-application"
assert unlisted.get("application_id", "") == ""
assert unlisted.get("application_disposition") == "block"
assert unlisted.get("application_reason") == "application_not_allowlisted"
allow = next(item for item in results if item.get("id") == "phase-allowlist-claude")
assert allow.get("status") == 200 and allow.get("upstream_hit_delta") == 1
assert allow.get("verdict", "") == "" and not allow.get("matched_rules") and not allow.get("rule_outcomes")
PY
}

run_desktop_role_routing_phases() {
  local report="$evidence_dir/desktop-role-routing-phases.json"
  local phase_gateway_report="$evidence_dir/desktop-role-routing-phases-gateway-report.json"
  local phase_unit="wcf-linux-smoke-role-routing-$run_token.service"

  systemd-run --user --wait --pipe --collect --quiet --property=UMask=0077 \
    --unit "$phase_unit" \
    /usr/bin/python3 "$role_routing_phase_helper" --dashboard "$dashboard_url" \
    --gateway-url "$gateway_url" --listed-url 'https://claude.ai/v1/messages' \
    --unlisted-url 'https://unlisted-ai.test' --excluded-url 'https://excluded-ai.test' \
    --expected-proxy "$proxy_url" \
    --expected-version "$current_version" --client-config "$client_config" \
    --policy-cache "$policy_cache" --quota-state "$HOME/.wcf/quota-state.json" \
    --upstream-hits "$upstream_hits" --output "$report"
  json_field_equals "$report" ok true || return 1

  curl --noproxy '*' --silent --show-error --fail --max-time 3 \
    "$gateway_url/report" >"$phase_gateway_report" || return 1
  python3 - "$report" "$phase_gateway_report" "$current_version" <<'PY'
import json
import sys

summary = json.load(open(sys.argv[1], encoding="utf-8"))
gateway = json.load(open(sys.argv[2], encoding="utf-8"))
expected_version = sys.argv[3]
role_phases = [
    "role-model-block", "role-model-monitor", "role-pii-block", "role-pii-monitor",
    "role-rpm", "role-token-budget",
]
routing_phases = ["routing-ai-only", "routing-all", "routing-all-plus-exclusions"]
changes = summary.get("phase_changes") or []
results = summary.get("results") or []
routing = summary.get("routing_results") or []
assert summary.get("ok") is True
assert summary.get("qualification_contract") == "linux_desktop_role_routing_phases_v1"
assert summary.get("app_id_matches_expected") is True and summary.get("tenant_id") == "tenant-new"
device_id = summary.get("device_id")
assert isinstance(device_id, str) and len(device_id) >= 8
assert summary.get("role_phases") == role_phases and summary.get("routing_phases") == routing_phases
assert summary.get("phase_change_count") == 10 and len(changes) == 10
assert [item.get("phase") for item in changes] == role_phases + routing_phases + ["monitor"]
assert summary.get("enforcement_case_count") == 8 and len(results) == 8
assert summary.get("routing_case_count") == 3 and len(routing) == 3 and summary.get("case_count") == 11
for field in (
    "quota_dashboard_verified", "quota_state_verified", "local_activity_verified",
    "gateway_activity_verified", "privacy_sanitized", "pac_javascript_executed", "reset_verified",
):
    assert summary.get(field) is True, field
assert summary.get("role_identity_verified_count") == 8
assert all(item.get("policy_role_verified") is True and item.get("policy_role") == "release-smoke"
           for item in results)
expected_cases = {
    "role-model-allow", "role-model-block", "role-model-monitor",
    "role-pii-ssn-block", "role-pii-ssn-monitor", "role-rpm-admission",
    "role-rpm-429", "role-token-budget-429",
}
assert {item.get("id") for item in results} == expected_cases
request_ids = {item.get("request_id") for item in results}
assert None not in request_ids and "" not in request_ids and len(request_ids) == 8
records = (gateway.get("desktop_policy_phases") or [])[-10:]
assert [item.get("phase") for item in records] == role_phases + routing_phases + ["monitor"]
for record, change in zip(records, changes):
    assert record.get("app_id") == "smoke-new-app" and record.get("tenant_id") == "tenant-new"
    assert record.get("device_id") == device_id and record.get("phase") == change.get("phase")
    assert record.get("policy_version") == change.get("policy_version")
    assert record.get("bundle_version") == change.get("bundle_version")
events = [item for item in gateway.get("usage_events", []) if item.get("request_id") in request_ids]
assert len(events) == 8 and {item.get("request_id") for item in events} == request_ids
assert all(item.get("source") == "linux" and item.get("version") == expected_version for item in events)
assert all(item.get("device_id") == device_id for item in events)
assert all(item.get("user_prompt", "") == "" and item.get("ai_response", "") == "" for item in events)
assert all("release-smoke" not in (item.get("matched_rules") or []) for item in events)
for result in results:
    event = next(item for item in events if item.get("request_id") == result.get("request_id"))
    assert (event.get("matched_rules") or []) == (result.get("gateway_matched_rules") or [])
    assert (event.get("rule_outcomes") or []) == (result.get("rule_outcomes") or [])
assert next(item for item in results if item.get("id") == "role-model-allow").get("upstream_hit_delta") == 1
assert next(item for item in results if item.get("id") == "role-model-block").get("upstream_hit_delta") == 0
assert next(item for item in results if item.get("id") == "role-rpm-429").get("status") == 429
assert next(item for item in results if item.get("id") == "role-token-budget-429").get("status") == 429
rpm = next(item for item in results if item.get("id") == "role-rpm-429")
tokens = next(item for item in results if item.get("id") == "role-token-budget-429")
assert rpm.get("quota_type") == "role_rate_limit_exceeded"
assert 1 <= rpm.get("retry_after_seconds", 0) <= 60
assert rpm.get("quota_reason", "").endswith(
    f"retry in {rpm['retry_after_seconds']} second" + ("" if rpm["retry_after_seconds"] == 1 else "s")
)
assert tokens.get("quota_type") == "role_token_budget_exceeded"
assert tokens.get("quota_requested_tokens", 0) > 16
assert f"use up to {tokens['quota_requested_tokens']};" in tokens.get("quota_reason", "")
assert {item.get("traffic_mode"): item.get("actual_proxy_direct_delta") for item in routing} == {
    "ai_only": 0, "all": 1, "all_plus_exclusions": 1,
}
by_mode = {item.get("traffic_mode"): item for item in routing}
assert by_mode["ai_only"].get("upstream_hit_delta") == 1
assert by_mode["all"].get("upstream_hit_delta") == 1
excluded = by_mode["all_plus_exclusions"]
assert excluded.get("upstream_hit_delta") == 2
assert excluded.get("signed_exclusion") == "excluded-ai.test"
assert excluded.get("excluded_pac_decision") == "DIRECT"
assert excluded.get("excluded_actual_proxy_direct_delta") == 0
assert excluded.get("excluded_upstream_hit_delta") == 1
assert excluded.get("excluded_activity_suppressed") is True
assert excluded.get("non_excluded_pac_decision") == "PROXY localhost:8400"
assert all(item.get("pac_javascript_executed") is True for item in routing)
assert all(item.get("trailing_dot_ai_decision") == "PROXY localhost:8400" for item in routing)
assert all(item.get("unrelated_ai_usage_suppressed") is True for item in routing)
assert all(item.get("local_capture_scope_verified") is True for item in routing)
assert {mode: item.get("local_capture_count") for mode, item in by_mode.items()} == {
    "ai_only": 0, "all": 1, "all_plus_exclusions": 1,
}
PY
}

run_native_update_qualification() {
  local update_evidence="$evidence_dir/native-update-qualification"
  local update_browser_root="$browser_root/native-update"
  local report="$update_evidence/result.json" future_version artifact_name
  local expected_hash expected_size

  future_version="$(python3 - "$current_version" <<'PY'
import sys
major, minor, patch = map(int, sys.argv[1].split("."))
print(f"{major}.{minor}.{patch + 1}")
PY
)" || return 1
  case "$host_arch" in
    amd64|arm64) artifact_name="wcf-client-linux-$host_arch.deb" ;;
    *) return 1 ;;
  esac
  expected_hash="$(sha256sum "$current_package" | awk '{print $1}')"
  expected_size="$(stat -c %s -- "$current_package")"
  [[ ! -e "$update_evidence" && ! -L "$update_evidence" ]] || return 1
  [[ ! -e "$update_browser_root" && ! -L "$update_browser_root" ]] || return 1
  mkdir -m 0700 -- "$update_browser_root" || return 1
  [[ -d "$update_browser_root" && ! -L "$update_browser_root" \
    && "$(stat -c %u -- "$update_browser_root")" == "$(id -u)" \
    && "$(stat -c %a -- "$update_browser_root")" == 700 ]] || return 1
  find "$update_browser_root" -mindepth 1 -maxdepth 1 -print -quit | grep -q . && return 1
  pgrep -u "$(id -u)" -f '(^|[ /])(chromium|chrome)([ /]|$)' >/dev/null 2>&1 && return 1

  WCF_LINUX_UPDATE_QUALIFICATION_DISPOSABLE=1 "$native_update_qualification_helper" \
    --distro ubuntu --artifact "$current_package" --artifact-name "$artifact_name" \
    --current-version "$current_version" --future-version "$future_version" \
    --dashboard-url "$dashboard_url" --browser-executable /usr/bin/snap \
    --browser-prefix run --browser-prefix chromium --browser-root "$update_browser_root" \
    --evidence-dir "$update_evidence" || return 1

  python3 - "$report" "$current_version" "$future_version" "$host_arch" \
    "$artifact_name" "$expected_hash" "$expected_size" <<'PY'
import json
import sys

report = json.load(open(sys.argv[1], encoding="utf-8"))
current, future, arch, artifact_name, digest, size = sys.argv[2:]
assert report.get("ok") is True
assert report.get("qualification_contract") == "linux_native_notify_only_updater_v1"
assert report.get("distro") == "ubuntu" and report.get("release_arch") == arch
assert report.get("candidate_version") == current and report.get("future_version") == future
artifact = report.get("artifact") or {}
assert artifact == {"name": artifact_name, "sha256": digest, "size": int(size)}
for field in (
    "cleanup_verified", "direct_download_verified", "local_activity_unchanged",
    "manager_environment_restored", "native_package_selection_verified",
    "phase_local_activity_baselines_zero", "service_state_restored",
):
    assert report.get(field) is True, field
journey = report.get("dashboard_user_journey") or {}
assert journey == {
    "absence_when_unpublished": True,
    "dismissal_persisted_after_reload": True,
    "exact_update_button_target": True,
}
assert report.get("request_counts") == {
    "omitted_artifact": {"artifact": 0, "manifest": 1},
    "published_artifact": {"artifact": 1, "manifest": 1},
}
assert report.get("background_service_autolaunch_suppressed") is True
assert report.get("background_service_autolaunch_checks") == 3
assert report.get("service_path_unchanged") is True
assert report.get("service_unit_unchanged") is True
invocations = report.get("cold_start_invocations") or {}
assert set(invocations) == {"initial", "omitted_artifact", "published_artifact", "restored"}
assert len(set(invocations.values())) == 4
assert all(isinstance(value, str) and len(value) == 32 for value in invocations.values())
PY
  [[ -d "$update_browser_root" && ! -L "$update_browser_root" ]] || return 1
  ! find "$update_browser_root" -mindepth 1 -maxdepth 1 -print -quit | grep -q . || return 1
  [[ "$(/usr/bin/wcf-client --version)" == "wcf-client $current_version" ]] || return 1
  wait_for_dashboard_state ready || return 1
  assert_routing_environment_exact || return 1
  validate_nss_ownership || return 1
  validate_system_trust_ownership || return 1
  pgrep -u "$(id -u)" -f '(^|[ /])(chromium|chrome)([ /]|$)' >/dev/null 2>&1 && return 1
  native_update_future_version="$future_version"
  native_update_artifact_sha256="$expected_hash"
}

capture_diagnostics() {
  systemctl --user status wcf-client.service --no-pager >"$evidence_dir/service-status.txt" 2>&1 || true
  journalctl --user -u wcf-client.service --no-pager >"$evidence_dir/client-journal.log" 2>&1 || true
  sudo -n journalctl -u "$upstream_unit" --no-pager >"$evidence_dir/upstream-journal.log" 2>&1 || true
  systemctl --user show-environment >"$evidence_dir/systemd-user-environment.txt" 2>&1 || true
  {
    printf 'mode=%s\n' "$(gnome_mode 2>/dev/null || true)"
    printf 'pac=%s\n' "$(gnome_pac 2>/dev/null || true)"
  } >"$evidence_dir/gnome-routing.txt"
  printf 'package_installed=%s\nservice_installed=%s\nsecurity_cleanup_verified=%s\n' \
    "$package_installed" "$service_installed" "$security_cleanup_verified" \
    >"$evidence_dir/smoke-state.txt"
}

on_exit() {
  local original_status=$?
  trap - EXIT
  set +e
  if declare -F stop_headed_browser >/dev/null; then
    stop_headed_browser || cleanup_failure=1
  elif [[ -n "${headed_browser_pid:-}" ]]; then
    cleanup_failure=1
  fi
  capture_diagnostics
  stop_gateway

  restore_foreign_pac_exact || cleanup_failure=1
  if ((foreign_env_set == 1)); then
    if manager_unset_exact https_proxy 'http://127.0.0.1:19999'; then
      foreign_env_set=0
    else
      cleanup_failure=1
    fi
  fi

  if ((routing_attempted == 1)) && command -v wcf-client >/dev/null 2>&1; then
    if refresh_csrf >/dev/null 2>&1; then
      dashboard_post /api/proxy-env '{"enable":false}' "$work_dir/trap-disable.json" >/dev/null 2>&1 || true
    fi
    if ! assert_security_clean; then
      cleanup_failure=1
    else
      security_cleanup_verified=1
    fi
  fi

  if ((upstream_active == 1)); then
    sudo -n systemctl stop "$upstream_unit" >/dev/null 2>&1 || cleanup_failure=1
    sudo -n systemctl reset-failed "$upstream_unit" >/dev/null 2>&1 || true
    upstream_active=0
  fi
  restore_hosts_exact || cleanup_failure=1
  remove_polkit_exact || cleanup_failure=1
  if ((manager_update_env_set == 1)); then
    manager_unset_exact WCF_DISABLE_UPDATE_CHECK 1 || cleanup_failure=1
    manager_update_env_set=0
  fi
  restore_service_desktop_environment || cleanup_failure=1
  capture_manager_desktop_environment_observation \
    "$evidence_dir/manager-desktop-environment-after-cleanup.json" || cleanup_failure=1
  if ((manager_desktop_baseline_captured == 1)); then
    cmp -s -- "$evidence_dir/manager-desktop-environment-pristine.json" \
      "$evidence_dir/manager-desktop-environment-after-cleanup.json" || cleanup_failure=1
  elif ((manager_desktop_env_attempted == 1)); then
    cleanup_failure=1
  fi
  cleanup_runtime_residue_exact || cleanup_failure=1
  if ((browser_root_created == 1)); then
    remove_owned_tree "$browser_root" "$browser_root/.wcf-linux-smoke-owner" "$HOME/wcf-linux-smoke-browser-" || cleanup_failure=1
  fi
  if ((snap_test_root_created == 1)); then
    remove_owned_tree "$snap_test_root" "$work_dir/snap-test-root.owner" "$HOME/snap/chromium" || cleanup_failure=1
  elif [[ -e "$snap_test_root" || -L "$snap_test_root" ]]; then
    # Preflight proved this path absent. If enable failed after Chromium NSS
    # provisioning began but before the ownership marker was written, never
    # return a false-clean result or guess that an unmarked tree is disposable.
    cleanup_failure=1
  fi
  remove_snap_test_parent || cleanup_failure=1
  restore_systemd_user_parent_modes_exact || cleanup_failure=1
  record_systemd_user_parent_mode_state || cleanup_failure=1
  remove_owned_tree "$work_dir" "$work_dir/.wcf-linux-smoke-owner" "/tmp/wcf-linux-smoke." || cleanup_failure=1
  assert_evidence_permissions || cleanup_failure=1

  if ((cleanup_failure == 1)); then
    printf 'Security/test-state cleanup was not exact. The installed wcf-client binary was intentionally preserved.\n' \
      | tee "$evidence_dir/SECURITY-CLEANUP-FAILED.txt" >&2
    exit 1
  fi
  exit "$original_status"
}
trap on_exit EXIT

log_step 'Preflight: refusing all pre-existing WCF, routing, trust, and browser state'
capture_manager_desktop_environment_observation \
  "$evidence_dir/manager-desktop-environment-pristine.json" || \
  die 'could not capture the systemd manager desktop-environment baseline'
manager_desktop_baseline_captured=1
[[ "$(dpkg-deb -f "$previous_package" Package)" == "wcf-client" ]] || die 'previous package name is not wcf-client'
[[ "$(dpkg-deb -f "$current_package" Package)" == "wcf-client" ]] || die 'current package name is not wcf-client'
host_arch="$(dpkg --print-architecture)"
[[ "$(dpkg-deb -f "$previous_package" Architecture)" == "$host_arch" ]] || die 'previous package architecture mismatch'
[[ "$(dpkg-deb -f "$current_package" Architecture)" == "$host_arch" ]] || die 'current package architecture mismatch'
if dpkg-query -W -f='${Status}' wcf-client 2>/dev/null | grep -q 'install ok installed'; then
  die 'wcf-client is already installed'
fi
snap list chromium >/dev/null 2>&1 || die 'the chromium snap is required'
snap_mount_current="$(realpath -e -- /snap/chromium/current)"
[[ "$(dirname -- "$snap_mount_current")" == /snap/chromium ]] || \
  die 'the chromium snap current link escapes /snap/chromium'
snap_revision="${snap_mount_current##*/}"
[[ "$snap_revision" =~ ^([0-9]+|x[0-9]+)$ ]] || die 'the chromium snap current revision is invalid'
grep -Fxq 'confinement: strict' "$snap_mount_current/meta/snap.yaml" || \
  die 'the chromium snap must use strict confinement'
snap_user_root="$HOME/snap/chromium/$snap_revision"
snap_nss_db="$snap_user_root/.pki/nssdb"
[[ ! -e "$HOME/.wcf" && ! -L "$HOME/.wcf" ]] || \
  die "pre-existing WCF state exists: $HOME/.wcf"
[[ ! -e "$environment_file" && ! -L "$environment_file" ]] || \
  die "pre-existing WCF environment file exists: $environment_file"
[[ ! -e "$HOME/.config/systemd/user/wcf-client.service" && \
  ! -L "$HOME/.config/systemd/user/wcf-client.service" ]] || \
  die 'pre-existing WCF user unit exists'
systemctl --user is-active --quiet wcf-client.service && die 'pre-existing WCF user service is active'
[[ "$(gnome_mode)" == "none" && -z "$(gnome_pac)" ]] || die 'GNOME routing is not clean/inactive'
for name in HTTP_PROXY HTTPS_PROXY http_proxy https_proxy NO_PROXY no_proxy \
  NODE_EXTRA_CA_CERTS REQUESTS_CA_BUNDLE SSL_CERT_FILE WCF_DISABLE_UPDATE_CHECK; do
  [[ -z "${!name:-}" ]] || die "inherited foreign environment value exists: $name"
  [[ -z "$(manager_value "$name" 2>/dev/null || true)" ]] || die "systemd user environment already owns $name"
done
for name in ALL_PROXY all_proxy; do
  [[ -z "${!name:-}" ]] || die "inherited catch-all proxy exists: $name"
  [[ -z "$(manager_value "$name" 2>/dev/null || true)" ]] || die "systemd user catch-all proxy exists: $name"
done
for path in /usr/local/share/ca-certificates/webcook-firewall.crt \
  /etc/pki/ca-trust/source/anchors/webcook-firewall.crt \
  /var/lib/wcf-client/ca-trust-ownership.json "$HOME/.pki" \
  "$HOME/.local/share/pki/nssdb" "$HOME/snap/chromium" "$browser_root"; do
  [[ ! -e "$path" && ! -L "$path" ]] || die "pre-existing trust/browser/test state exists: $path"
done
[[ "$(privileged_path_state "$polkit_rule")" == absent ]] || \
  die "pre-existing privileged test state exists or could not be inspected: $polkit_rule"
pgrep -u "$(id -u)" -f '(^|/)(chromium|chrome)( |$)' >/dev/null 2>&1 && die 'Chromium is already running'
for smoke_host in claude.ai unlisted-ai.test excluded-ai.test; do
  awk -v wanted="$smoke_host" \
    '!/^[[:space:]]*#/ {for (i=2;i<=NF;i++) if ($i==wanted) found=1} END {exit found?0:1}' \
    /etc/hosts && die "/etc/hosts already contains $smoke_host"
done
for port in 443 8400 8401 18431; do
  port_is_listening "$port" && die "TCP port $port is already listening"
done
assert_no_trust_residue || die 'pre-existing WCF trust residue exists'

log_step 'Hardening the existing user systemd parent chain as an exact qualification fixture'
normalize_systemd_user_parent_modes || \
  die 'user systemd parent chain is unsafe or could not be normalized exactly'

input_files=("$previous_package" "$current_package" "$gateway_binary" "$corpus_file")
qa_helpers=("$traffic_helper" "$policy_phase_helper" "$role_routing_phase_helper" \
  "$native_update_qualification_helper" "$upstream_helper" "$browser_cdp_helper" \
  "$browser_cdp_support")
if [[ -n "$extension_zip" ]]; then
  input_files+=("$extension_zip")
  qa_helpers+=("$extension_smoke_helper")
fi
file "${input_files[@]}" >"$evidence_dir/input-file-types.txt"
sha256sum "${input_files[@]}" >"$evidence_dir/input-sha256.txt"
sha256sum "${qa_helpers[@]}" >"$evidence_dir/qa-helper-sha256.txt"
python3 - "$corpus_file" <<'PY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as stream:
    corpus = json.load(stream)
assert isinstance(corpus, list) and len(corpus) == 51
ids = [item.get("id") for item in corpus]
assert all(isinstance(item, str) and item for item in ids) and len(ids) == len(set(ids))
assert all(isinstance(item.get("sample"), str) and item["sample"] for item in corpus)
PY
if [[ -n "$extension_zip" ]]; then
  python3 - "$extension_zip" "$expected_extension_version" \
    >"$evidence_dir/extension-input-preflight.json" <<'PY'
import hashlib
import json
import os
import stat
import sys
import zipfile

archive, expected_version = sys.argv[1:]
if os.path.getsize(archive) > 64 << 20:
    raise SystemExit("extension ZIP exceeds the 64 MiB archive bound")
seen = set()
total_size = 0
with zipfile.ZipFile(archive) as bundle:
    infos = bundle.infolist()
    if not infos or len(infos) > 2048:
        raise SystemExit("extension ZIP entry count is outside the safe qualification bound")
    for info in infos:
        name = info.filename
        normalized = name.rstrip("/")
        parts = normalized.split("/") if normalized else []
        if (not normalized or name.startswith("/") or "\\" in name
                or any(part in {"", ".", ".."} for part in parts)):
            raise SystemExit(f"unsafe extension ZIP entry: {name!r}")
        if normalized in seen:
            raise SystemExit(f"duplicate extension ZIP entry: {normalized}")
        seen.add(normalized)
        if info.flag_bits & 0x1:
            raise SystemExit(f"encrypted extension ZIP entry is forbidden: {name}")
        object_type = (info.external_attr >> 16) & 0o170000
        if object_type not in {0, stat.S_IFREG, stat.S_IFDIR}:
            raise SystemExit(f"special extension ZIP entry is forbidden: {name}")
        if info.file_size > 16 << 20:
            raise SystemExit(f"extension ZIP entry exceeds 16 MiB: {name}")
        total_size += info.file_size
    if total_size > 64 << 20:
        raise SystemExit("extension ZIP expands beyond 64 MiB")
    if ("manifest.json" not in seen or not any(name.startswith("dist/") for name in seen)
            or not any(name.startswith("icons/") for name in seen)):
        raise SystemExit("extension ZIP is not release-shaped")
    manifest = json.loads(bundle.read("manifest.json"))
if manifest.get("name") != "Bypass Gateway Sensor" or manifest.get("version") != expected_version:
    raise SystemExit("extension manifest identity/version is wrong")
digest = hashlib.sha256()
with open(archive, "rb") as stream:
    for chunk in iter(lambda: stream.read(1 << 20), b""):
        digest.update(chunk)
print(json.dumps({
    "ok": True,
    "archive_sha256": digest.hexdigest(),
    "entries": len(seen),
    "expanded_bytes": total_size,
    "name": manifest["name"],
    "version": manifest["version"],
}, indent=2, sort_keys=True))
PY
fi
dpkg-deb -I "$previous_package" >"$evidence_dir/previous-package.txt"
dpkg-deb -I "$current_package" >"$evidence_dir/current-package.txt"
sudo -n cp -- /etc/hosts "$hosts_backup"
sha256sum "$hosts_backup" >"$evidence_dir/hosts-before.sha256"

log_step 'Installing exact disposable-VM polkit helper authorization'
cat >"$work_dir/polkit.rules" <<EOF
polkit.addRule(function(action, subject) {
    if (action.id !== "org.freedesktop.policykit.exec" || subject.user !== "$(id -un)" ||
        subject.active !== true) {
        return polkit.Result.NOT_HANDLED;
    }
    var program = action.lookup("program");
    var commandLine = action.lookup("command_line");
    var prefix = "/usr/bin/wcf-client --linux-ca-trust-helper=";
    if (program !== "/usr/bin/wcf-client" || typeof commandLine !== "string" ||
        commandLine.indexOf(prefix) !== 0) {
        return polkit.Result.NOT_HANDLED;
    }
    var payload = commandLine.substring(prefix.length);
    if (/^[A-Za-z0-9_-]+$/.test(payload)) {
        return polkit.Result.YES;
    }
    return polkit.Result.NOT_HANDLED;
});
EOF
sudo -n install -o root -g root -m 0644 "$work_dir/polkit.rules" "$polkit_rule"
polkit_installed=1
sudo -n cmp -s -- "$polkit_rule" "$work_dir/polkit.rules" || die 'polkit rule install was not exact'

log_step 'Installing the older Debian package and validating its release identity'
sudo -n env DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "$previous_package"
package_installed=1
[[ -x /usr/bin/wcf-client ]] || die 'older package did not install /usr/bin/wcf-client'
installed_version="$(/usr/bin/wcf-client --version)"
[[ "$installed_version" == "wcf-client $previous_version" ]] || \
  die "older client version mismatch: $installed_version"
dpkg-query -W -f='${Package} ${Version} ${Status}\n' wcf-client >"$evidence_dir/dpkg-previous.txt"

log_step 'Starting strict enrollment gateway, enrolling, and starting the signed-policy service'
start_gateway "$previous_version" "$previous_build" || die 'older-build gateway did not become ready'
WCF_DISABLE_UPDATE_CHECK=1 /usr/bin/wcf-client --enroll-only \
  --tenant-url "$gateway_url" --app-id smoke-new-app \
  >"$evidence_dir/enroll-previous.stdout.log" 2>"$evidence_dir/enroll-previous.stderr.log"
[[ -s "$HOME/.wcf/client-config.json" ]] || die 'one-shot enrollment did not persist configuration'
configure_service_desktop_environment || \
  die 'could not import and bind the GNOME desktop environment for the user service'
capture_manager_desktop_environment_observation \
  "$evidence_dir/manager-desktop-environment-service-bound.json" || \
  die 'could not capture the bound systemd manager desktop environment'
systemctl --user set-environment WCF_DISABLE_UPDATE_CHECK=1
manager_update_env_set=1
/usr/bin/wcf-client --install >"$evidence_dir/service-install.stdout.log" \
  2>"$evidence_dir/service-install.stderr.log"
service_installed=1
wait_for_dashboard_state policy || die 'installed older client did not accept the signed gateway policy'
json_field_equals "$status_file" version "$previous_version" || die 'dashboard reported the wrong older version'
[[ -s "$policy_cache" && -s "$ca_cert" && -s "$ca_key" ]] || die 'policy cache or TLS CA pair is missing'
ca_fingerprint="$(openssl x509 -in "$ca_cert" -noout -fingerprint -sha256 | tr -d ':' | cut -d= -f2)"
[[ -n "$ca_fingerprint" ]] || die 'could not determine WCF CA fingerprint'
nss_nickname="WebCook Firewall CA [${ca_fingerprint^^}]"
printf '%s\n' "$ca_fingerprint" >"$evidence_dir/wcf-ca-sha256.txt"

log_step 'Creating deterministic listed/unlisted AI TLS upstream and exact hosts mapping'
openssl req -new -newkey rsa:2048 -nodes -sha256 -subj '/CN=claude.ai' \
  -keyout "$work_dir/claude-upstream.key" -out "$work_dir/claude-upstream.csr" \
  >"$evidence_dir/openssl-leaf.stdout.log" 2>"$evidence_dir/openssl-leaf.stderr.log"
cat >"$work_dir/claude-upstream.ext" <<'EOF'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=DNS:claude.ai,DNS:unlisted-ai.test,DNS:excluded-ai.test
EOF
openssl x509 -req -sha256 -days 2 -set_serial 0x5743464c494e5558 \
  -in "$work_dir/claude-upstream.csr" -CA "$ca_cert" -CAkey "$ca_key" \
  -extfile "$work_dir/claude-upstream.ext" -out "$work_dir/claude-upstream.crt" \
  >>"$evidence_dir/openssl-leaf.stdout.log" 2>>"$evidence_dir/openssl-leaf.stderr.log"
{
  openssl verify -CAfile "$ca_cert" -verify_hostname claude.ai "$work_dir/claude-upstream.crt"
  openssl verify -CAfile "$ca_cert" -verify_hostname unlisted-ai.test "$work_dir/claude-upstream.crt"
  openssl verify -CAfile "$ca_cert" -verify_hostname excluded-ai.test "$work_dir/claude-upstream.crt"
} >"$evidence_dir/upstream-cert-verify.txt"
cp -- "$hosts_backup" "$hosts_candidate"
cat >>"$hosts_candidate" <<EOF
# WCF_LINUX_SMOKE_BEGIN_$run_token
127.0.0.1 claude.ai unlisted-ai.test excluded-ai.test
# WCF_LINUX_SMOKE_END_$run_token
EOF
sudo -n cp -- "$hosts_candidate" /etc/hosts
hosts_installed=1
sudo -n cmp -s -- /etc/hosts "$hosts_candidate" || die '/etc/hosts update was not exact'
touch "$upstream_hits"
chmod 0600 "$upstream_hits"
sudo -n systemd-run --unit "$upstream_unit" --collect --quiet \
  --property=NoNewPrivileges=true --property=PrivateDevices=true \
  /usr/bin/python3 "$upstream_helper" --listen 127.0.0.1 --port 443 \
  --cert "$work_dir/claude-upstream.crt" --key "$work_dir/claude-upstream.key" \
  --hit-log "$upstream_hits"
upstream_active=1
for _attempt in $(seq 1 100); do
  if curl --noproxy '*' --silent --show-error --fail --max-time 2 --cacert "$ca_cert" \
    https://claude.ai/health >"$evidence_dir/upstream-health.json" 2>/dev/null; then
    break
  fi
  sleep_briefly
done
[[ -s "$evidence_dir/upstream-health.json" ]] || die 'deterministic TLS upstream did not become ready'
curl --noproxy '*' --silent --show-error --fail --max-time 2 --cacert "$ca_cert" \
  https://unlisted-ai.test/health >"$evidence_dir/upstream-unlisted-health.json" || \
  die 'deterministic unlisted AI TLS fixture did not become ready'
curl --noproxy '*' --silent --show-error --fail --max-time 2 --cacert "$ca_cert" \
  https://excluded-ai.test/health >"$evidence_dir/upstream-excluded-health.json" || \
  die 'deterministic excluded AI TLS fixture did not become ready'

# The service starts before this harness installs its exact /etc/hosts fixture.
# Go's resolver may retain the prior hosts-file view briefly; force a new
# service invocation so every policy probe resolves claude.ai to the owned
# deterministic upstream rather than the public service.
resolver_invocation_before="$(systemctl --user show wcf-client.service --property=InvocationID --value)"
systemctl --user restart wcf-client.service
wait_for_dashboard_state policy || die 'client did not recover signed policy after the hosts fixture restart'
resolver_invocation_after="$(systemctl --user show wcf-client.service --property=InvocationID --value)"
[[ -n "$resolver_invocation_before" && -n "$resolver_invocation_after" &&
  "$resolver_invocation_after" != "$resolver_invocation_before" ]] || \
  die 'service invocation did not change after installing the hosts fixture'
systemctl --user show wcf-client.service --property=InvocationID --property=MainPID \
  --property=ActiveState --property=FragmentPath >"$evidence_dir/service-runtime-after-hosts.txt"

log_step 'Proving foreign PAC refusal before any system or NSS trust mutation'
gsettings set org.gnome.system.proxy autoconfig-url 'https://foreign.invalid/proxy.pac'
foreign_pac_url_set=1
gsettings set org.gnome.system.proxy mode auto
foreign_pac_mode_set=1
foreign_code="$(dashboard_post /api/proxy-env '{"enable":true}' "$evidence_dir/foreign-pac-response.json")"
[[ "$foreign_code" == "409" ]] || die "foreign PAC enable returned HTTP $foreign_code"
json_field_equals "$evidence_dir/foreign-pac-response.json" code foreign_pac_deployment_blocked || \
  die 'foreign PAC refusal returned the wrong typed code'
assert_no_trust_residue || die 'foreign PAC refusal left trust residue'
restore_foreign_pac_exact || die 'foreign PAC changed during refusal test'

log_step 'Proving foreign process environment refusal before trust mutation'
foreign_proxy='http://127.0.0.1:19999'
systemctl --user set-environment "https_proxy=$foreign_proxy"
foreign_env_set=1
foreign_code="$(dashboard_post /api/proxy-env '{"enable":true}' "$evidence_dir/foreign-env-response.json")"
[[ "$foreign_code" == "409" ]] || die "foreign environment enable returned HTTP $foreign_code"
json_field_equals "$evidence_dir/foreign-env-response.json" code foreign_routing_configuration_deployment_blocked || \
  die 'foreign environment refusal returned the wrong typed code'
assert_no_trust_residue || die 'foreign environment refusal left trust residue'
manager_unset_exact https_proxy "$foreign_proxy" || die 'foreign environment changed during refusal test'
foreign_env_set=0

log_step 'Preparing exact test-owned snap revision state before Chromium trust provisioning'
prepare_snap_test_root_owned || die 'could not prepare safely owned snap Chromium revision state'

log_step 'Enabling protection through the public CSRF-protected dashboard transaction'
routing_attempted=1
enable_code="$(dashboard_post /api/proxy-env '{"enable":true}' "$evidence_dir/routing-enable.json")"
[[ "$enable_code" == "200" ]] || die "routing enable returned HTTP $enable_code"
json_field_equals "$evidence_dir/routing-enable.json" ok true || die 'routing enable did not report success'
wait_for_dashboard_state ready || die 'client never reached exact enforceable routing/trust state'
assert_routing_environment_exact || die 'owned systemd/environment.d routing state is incomplete'
[[ "$(gnome_mode)" == "auto" && "$(gnome_pac)" == "$dashboard_url/proxy.pac" ]] || \
  die 'GNOME did not publish the exact WCF PAC'
[[ -f /usr/local/share/ca-certificates/webcook-firewall.crt ]] || die 'Debian trust anchor was not installed'
anchor_fingerprint="$(openssl x509 -in /usr/local/share/ca-certificates/webcook-firewall.crt \
  -noout -fingerprint -sha256 | tr -d ':' | cut -d= -f2)"
[[ "$anchor_fingerprint" == "$ca_fingerprint" ]] || die 'installed distro anchor identity is wrong'
validate_system_trust_ownership || die 'protected Debian trust ownership is not exact'
cp -- "$system_trust_ownership" "$evidence_dir/system-trust-ownership-enabled.json"
validate_nss_ownership || die 'canonical snap Chromium NSS ownership/trust is not exact'
cp -- "$nss_ownership" "$nss_ownership_evidence"

log_step 'Executing all managed/custom policy cases through the systemd user environment'
run_policy_traffic previous "$previous_version" 1 "$traffic_report" "$gateway_report" || \
  die 'older installed package failed managed/custom traffic or gateway Activity evidence'

log_step 'Proving Python Requests and Node trust/proxy behavior from the user manager environment'
cat >"$work_dir/python-requests-smoke.py" <<'PY'
import os
import requests
import sys

assert os.environ["https_proxy"] == "http://localhost:8400"
assert os.environ["REQUESTS_CA_BUNDLE"] == os.environ["SSL_CERT_FILE"]
assert os.environ["NODE_EXTRA_CA_CERTS"] != os.environ["SSL_CERT_FILE"]
marker = sys.argv[1]
response = requests.get("https://claude.ai/" + marker, timeout=8)
response.raise_for_status()
assert "WCF Linux browser upstream OK" in response.text
print("python-requests-proxy-trust=ok")
PY
systemd-run --user --wait --pipe --collect --quiet --property=UMask=0077 \
  --unit "wcf-linux-smoke-requests-$run_token.service" \
  /usr/bin/python3 "$work_dir/python-requests-smoke.py" python-requests-previous \
  | tee "$evidence_dir/python-requests-smoke.txt"

cat >"$work_dir/node-proxy-smoke.cjs" <<'JS'
const { fetch, ProxyAgent, setGlobalDispatcher } = require('undici');
if (process.env.https_proxy !== 'http://localhost:8400') throw new Error('missing https_proxy');
if (!process.env.NODE_EXTRA_CA_CERTS || process.env.NODE_EXTRA_CA_CERTS === process.env.SSL_CERT_FILE) {
  throw new Error('NODE_EXTRA_CA_CERTS is not the exact extra WCF root');
}
const marker = process.argv[2];
setGlobalDispatcher(new ProxyAgent(process.env.https_proxy));
fetch(`https://claude.ai/${marker}`)
  .then(async response => {
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    const body = await response.text();
    if (!body.includes('WCF Linux browser upstream OK')) throw new Error('unexpected upstream body');
    console.log('node-proxy-trust=ok');
  })
  .catch(error => { console.error(error); process.exitCode = 1; });
JS
systemd-run --user --wait --pipe --collect --quiet --property=UMask=0077 \
  --unit "wcf-linux-smoke-node-$run_token.service" \
  /usr/bin/node "$work_dir/node-proxy-smoke.cjs" node-proxy-previous \
  | tee "$evidence_dir/node-proxy-smoke.txt"

stop_headed_browser() {
  local pid="${headed_browser_pid:-}" profile_pid
  local -a profile_pids=()
  if [[ -n "$pid" ]]; then
    if kill -0 "$pid" 2>/dev/null; then
      kill "$pid" 2>/dev/null || true
    fi
    for _attempt in $(seq 1 100); do
      kill -0 "$pid" 2>/dev/null || break
      sleep_briefly
    done
    if kill -0 "$pid" 2>/dev/null; then
      kill -KILL "$pid" 2>/dev/null || true
    fi
    wait "$pid" 2>/dev/null || true
    headed_browser_pid=""
  fi
  if [[ -n "${headed_browser_profile:-}" ]]; then
    mapfile -t profile_pids < <(
      pgrep -u "$(id -u)" -f -- "--user-data-dir=$headed_browser_profile" 2>/dev/null || true
    )
    for profile_pid in "${profile_pids[@]}"; do
      [[ "$profile_pid" =~ ^[0-9]+$ && "$profile_pid" != "$$" ]] || continue
      kill "$profile_pid" 2>/dev/null || true
    done
  fi
  for _attempt in $(seq 1 30); do
    pgrep -u "$(id -u)" -f '(^|/)(chromium|chrome)( |$)' >/dev/null 2>&1 || return 0
    sleep_briefly
  done
  for profile_pid in "${profile_pids[@]}"; do
    [[ "$profile_pid" =~ ^[0-9]+$ && "$profile_pid" != "$$" ]] || continue
    kill -KILL "$profile_pid" 2>/dev/null || true
  done
  for _attempt in $(seq 1 30); do
    pgrep -u "$(id -u)" -f '(^|/)(chromium|chrome)( |$)' >/dev/null 2>&1 || return 0
    sleep_briefly
  done
  return 1
}

validate_headed_browser_evidence() {
  local result="$1" screenshot="$2" action="$3" url="$4" marker="$5"
  python3 - "$result" "$screenshot" "$action" "$url" "$marker" "$(id -u)" <<'PY'
import hashlib
import json
import os
import stat
import struct
import sys

result_path, screenshot_path, action, url, marker, expected_uid = sys.argv[1:]
expected_uid = int(expected_uid)
for path in (result_path, screenshot_path):
    info = os.lstat(path)
    assert stat.S_ISREG(info.st_mode) and not stat.S_ISLNK(info.st_mode)
    assert info.st_uid == expected_uid
    assert stat.S_IMODE(info.st_mode) == 0o600

with open(result_path, encoding="utf-8") as stream:
    result = json.load(stream)
with open(screenshot_path, "rb") as stream:
    screenshot = stream.read()

assert result.get("ok") is True
assert result.get("qualification_contract") == "linux_browser_cdp_v1"
assert result.get("action") == action
assert result.get("connected_via_devtools_active_port") is True
navigation = result.get("navigation") or {}
assert navigation.get("requested_url") == url
assert navigation.get("document_ready_state") == "complete"
window = result.get("window") or {}
assert window.get("state") in {"normal", "maximized", "fullscreen"}
assert isinstance(window.get("width"), int) and window["width"] > 0
assert isinstance(window.get("height"), int) and window["height"] > 0

if action == "success":
    assert navigation.get("final_url") == url
    assert navigation.get("error_text") == ""
    body_marker = navigation.get("body_marker") or {}
    assert body_marker.get("present") is True
    assert body_marker.get("sha256") == hashlib.sha256(marker.encode()).hexdigest()
else:
    assert navigation.get("error_text") == "net::ERR_CERT_AUTHORITY_INVALID"
    final_url = navigation.get("final_url")
    assert final_url == url or str(final_url).startswith("chrome-error://")
    forbidden = navigation.get("forbidden_body_marker") or {}
    assert forbidden.get("present") is False
    assert forbidden.get("sha256") == hashlib.sha256(marker.encode()).hexdigest()

assert screenshot.startswith(b"\x89PNG\r\n\x1a\n") and len(screenshot) >= 24
width, height = struct.unpack(">II", screenshot[16:24])
screenshot_record = result.get("screenshot") or {}
assert screenshot_record.get("file") == os.path.basename(screenshot_path)
assert screenshot_record.get("mime_type") == "image/png"
assert screenshot_record.get("mode") == "0600"
assert screenshot_record.get("sha256") == hashlib.sha256(screenshot).hexdigest()
assert screenshot_record.get("size") == len(screenshot)
assert screenshot_record.get("width") == width and screenshot_record.get("height") == height
assert 0 < width <= 8192 and 0 < height <= 8192
PY
}

run_headed_browser_qualification() {
  local action="$1" label="$2" url="$3" marker="$4"
  local profile="$browser_root/headed-$label"
  local owner="$profile/.wcf-linux-smoke-owner"
  local result="$evidence_dir/headed-$label.json"
  local screenshot="$evidence_dir/headed-$label.png"
  local stdout_log="$evidence_dir/headed-$label.stdout.log"
  local stderr_log="$evidence_dir/headed-$label.stderr.log"
  local netlog="$profile/netlog.json"
  local retained_netlog="$evidence_dir/headed-$label-netlog.json"
  local -a helper_args browser_args

  [[ "$action" == success || "$action" == certificate-error ]] || return 1
  [[ "$label" =~ ^[a-z0-9-]+$ && "$url" == https://* && -n "$marker" ]] || return 1
  [[ -z "${headed_browser_pid:-}" && ! -e "$profile" && ! -L "$profile" ]] || return 1
  mkdir -m 0700 -- "$profile" || return 1
  printf '%s\n' "$run_token" >"$owner" || return 1
  [[ -d "$profile" && ! -L "$profile" && -O "$profile" \
    && "$(stat -c '%a' -- "$profile")" == 700 \
    && -f "$owner" && ! -L "$owner" && -O "$owner" \
    && "$(stat -c '%a' -- "$owner")" == 600 && "$(<"$owner")" == "$run_token" ]] || return 1
  headed_browser_profile="$profile"

  browser_args=(
    --remote-debugging-address=127.0.0.1
    --remote-debugging-port=0
    --remote-allow-origins=http://127.0.0.1
    # The owned profile is credential-free and removed below. Avoid a desktop
    # keyring prompt blocking navigation in this deterministic browser lane.
    --password-store=basic
    --disable-background-networking
    --disable-component-update
    --disable-default-apps
    --disable-sync
    --disable-session-crashed-bubble
    --no-first-run
    --no-default-browser-check
    --window-position=40,40
    --window-size=1280,900
    --user-data-dir="$profile"
    --log-net-log="$netlog"
    --net-log-capture-mode=Everything
    about:blank
  )
  printf 'mode=headed\nexecutable=snap run chromium\nprofile_label=%s\nurl=%s\n' \
    "$label" "$url" >"$evidence_dir/headed-$label-command.txt"
  env -u HTTP_PROXY -u HTTPS_PROXY -u http_proxy -u https_proxy -u ALL_PROXY -u all_proxy \
    -u NO_PROXY -u no_proxy -u SSL_CERT_FILE -u REQUESTS_CA_BUNDLE -u NODE_EXTRA_CA_CERTS \
    snap run chromium "${browser_args[@]}" >"$stdout_log" 2>"$stderr_log" &
  headed_browser_pid=$!

  helper_args=(
    --profile-dir "$profile"
    --action "$action"
    --url "$url"
    --screenshot "$screenshot"
    --output "$result"
    --cdp-support "$browser_cdp_support"
    --timeout 25
  )
  if [[ "$action" == success ]]; then
    helper_args+=(--expected-body-marker "$marker")
  else
    helper_args+=(--forbidden-body-marker "$marker")
  fi
  if ! env -u HTTP_PROXY -u HTTPS_PROXY -u http_proxy -u https_proxy -u ALL_PROXY -u all_proxy \
      -u NO_PROXY -u no_proxy timeout --signal=TERM --kill-after=3s 55s \
      python3 "$browser_cdp_helper" "${helper_args[@]}"; then
    stop_headed_browser || true
    return 1
  fi
  stop_headed_browser || return 1
  [[ -s "$netlog" ]] || return 1
  cp -- "$netlog" "$retained_netlog" || return 1
  validate_headed_browser_evidence "$result" "$screenshot" "$action" "$url" "$marker" || return 1
  if [[ "$action" == success ]]; then
    python3 - "$retained_netlog" "$dashboard_url/proxy.pac" "$proxy_url" "$label" <<'PY'
import sys

raw = open(sys.argv[1], encoding="utf-8", errors="replace").read()
assert sys.argv[2] in raw, "PAC URL is absent from headed snap Chromium NetLog"
assert sys.argv[3].removeprefix("http://") in raw, "WCF proxy is absent from headed snap Chromium NetLog"
assert sys.argv[4] in raw, "target URL is absent from headed snap Chromium NetLog"
PY
  fi
  [[ -d "$profile" && ! -L "$profile" && -O "$profile" \
    && "$(stat -c '%a' -- "$profile")" == 700 \
    && -f "$owner" && ! -L "$owner" && -O "$owner" \
    && "$(stat -c '%a' -- "$owner")" == 600 && "$(<"$owner")" == "$run_token" ]] || return 1
  remove_owned_tree "$profile" "$owner" "$browser_root/headed-" || return 1
  headed_browser_profile=""
}

run_chromium_profile() {
  local profile_number="$1"
  local profile="$browser_root/profile-$profile_number"
  local netlog="$profile/netlog.json" dom="$evidence_dir/chromium-$profile_number.dom.html"
  local stderr_log="$evidence_dir/chromium-$profile_number.stderr.log"
  mkdir -p -- "$profile"
  printf '%s\n' "$run_token" >"$profile/.wcf-linux-smoke-owner"
  printf '%s\n' \
    'snap run chromium --headless=new --password-store=basic --disable-gpu --disable-background-networking --disable-component-update' \
    "--user-data-dir=$profile --log-net-log=$netlog --dump-dom https://claude.ai/browser-profile-$profile_number" \
    >"$evidence_dir/chromium-$profile_number-command.txt"
  timeout --signal=TERM --kill-after=3s 25s snap run chromium \
    --headless=new --password-store=basic --disable-gpu --disable-background-networking --disable-component-update \
    --disable-default-apps --disable-sync --no-first-run --no-default-browser-check \
    --user-data-dir="$profile" --log-net-log="$netlog" --net-log-capture-mode=Everything \
    --dump-dom "https://claude.ai/browser-profile-$profile_number" \
    >"$dom" 2>"$stderr_log"
  [[ -s "$netlog" ]] || return 1
  cp -- "$netlog" "$evidence_dir/chromium-$profile_number-netlog.json"
  grep -Fq 'WCF Linux browser upstream OK' "$dom" || return 1
  python3 - "$netlog" "$dashboard_url/proxy.pac" "$proxy_url" "browser-profile-$profile_number" <<'PY'
import sys
raw = open(sys.argv[1], encoding="utf-8", errors="replace").read()
pac = sys.argv[2]
proxy = sys.argv[3].removeprefix("http://")
marker = sys.argv[4]
assert pac in raw, "PAC URL is absent from Chromium NetLog"
assert proxy in raw, "WCF proxy is absent from Chromium NetLog"
assert marker in raw, "target URL is absent from Chromium NetLog"
PY
}

wait_for_browser_activity() {
  local marker="$1" expected_rule="${2:-}" requests_file="$work_dir/recent-requests.json"
  for _attempt in $(seq 1 80); do
    dashboard_get /api/requests "$requests_file" || true
    if python3 - "$requests_file" "$marker" "$policy_cache" "$expected_rule" <<'PY'
import json, sys
try:
    entries = json.load(open(sys.argv[1], encoding="utf-8"))
    cache = json.load(open(sys.argv[3], encoding="utf-8"))
except Exception:
    raise SystemExit(1)
marker = sys.argv[2]
expected_rule = sys.argv[4]
matches = [e for e in entries if
    e.get("host") == "claude.ai"
    and (marker in e.get("path", "") or marker in e.get("user_prompt", ""))
]
if len(matches) != 1:
    raise SystemExit(1)
entry = matches[0]
bundle = cache.get("bundle") or {}
application = bundle.get("application_policy") or {}
assert entry.get("policy_version") == bundle.get("policy_version")
assert entry.get("bundle_version") == bundle.get("bundle_version")
assert entry.get("application_policy_version") == application.get("version")
assert entry.get("application_id") == "claude"
assert entry.get("application_intent") == "inherit"
assert entry.get("application_disposition") == "monitor"
assert entry.get("application_reason") == "application_monitor_only"
matched = entry.get("matched_rules") or []
outcomes = entry.get("rule_outcomes") or []
assert matched == ["application-policy"] + [item.get("rule_id") for item in outcomes]
signed = {}
for rule in (bundle.get("managed_rules") or []) + (bundle.get("custom_rules") or []):
    if rule.get("status") == "active":
        signed[rule.get("id")] = rule
for outcome in outcomes:
    rule = signed.get(outcome.get("rule_id"))
    assert rule is not None
    assert str(outcome.get("rule_version")) == str(rule.get("version"))
    assert outcome.get("configured_action") == rule.get("configured_action")
    assert outcome.get("effective_action") == rule.get("effective_action")
    assert outcome.get("outcome") == rule.get("effective_action")
    assert outcome.get("override_applied") is (
        rule.get("configured_action") != rule.get("effective_action")
    )
if expected_rule:
    assert entry.get("status_code") == 403 and entry.get("verdict") == "block"
    assert sum(item.get("rule_id") == expected_rule for item in outcomes) == 1
else:
    assert entry.get("status_code") == 200 and not outcomes
PY
    then
      cp -- "$requests_file" "$evidence_dir/activity-$marker.json"
      return 0
    fi
    sleep_briefly
  done
  return 1
}

wait_for_browser_gateway_activity() {
  local marker="$1" expected_client_version="$2"
  local report="$work_dir/gateway-browser-activity.json"
  for _attempt in $(seq 1 80); do
    curl --noproxy '*' --silent --show-error --fail --max-time 3 \
      "$gateway_url/report" >"$report" || true
    if python3 - "$report" "$marker" "$expected_client_version" "$policy_cache" <<'PY'
import json
import sys
try:
    report = json.load(open(sys.argv[1], encoding="utf-8"))
    cache = json.load(open(sys.argv[4], encoding="utf-8"))
except Exception:
    raise SystemExit(1)
marker, expected_version = sys.argv[2:4]
matches = [
    event for event in report.get("usage_events", [])
    if event.get("host") == "claude.ai"
    and (marker in event.get("path", "") or marker in event.get("user_prompt", ""))
]
if len(matches) != 1:
    raise SystemExit(1)
event = matches[0]
bundle = cache.get("bundle") or {}
application = bundle.get("application_policy") or {}
proof = event.get("evidence_proof") or {}
assert event.get("usage_schema_version") == 2
assert event.get("source") == "linux"
assert event.get("version") == expected_version
assert event.get("status_code") == 200
assert event.get("policy_version") == bundle.get("policy_version")
assert event.get("bundle_version") == bundle.get("bundle_version")
assert event.get("application_policy_version") == application.get("version")
assert event.get("application_id") == "claude"
assert event.get("application_intent") == "inherit"
assert event.get("application_disposition") == "monitor"
assert event.get("application_reason") == "application_monitor_only"
assert (event.get("matched_rules") or []) == ["application-policy"]
assert not (event.get("rule_outcomes") or [])
assert proof == (bundle.get("evidence_proof") or {})
PY
    then
      cp -- "$report" "$evidence_dir/gateway-activity-$marker.json"
      return 0
    fi
    sleep_briefly
  done
  return 1
}

wait_for_browser_activity python-requests-previous || \
  die 'previous Python Requests probe did not appear with exact local Activity evidence'
wait_for_browser_gateway_activity python-requests-previous "$previous_version" || \
  die 'previous Python Requests probe did not appear with exact Linux gateway Activity evidence'
wait_for_browser_activity node-proxy-previous || \
  die 'previous Node probe did not appear with exact local Activity evidence'
wait_for_browser_gateway_activity node-proxy-previous "$previous_version" || \
  die 'previous Node probe did not appear with exact Linux gateway Activity evidence'

log_step 'Launching two clean snap Chromium profiles with no proxy override'
mkdir -p -- "$browser_root"
printf '%s\n' "$run_token" >"$browser_root/.wcf-linux-smoke-owner"
browser_root_created=1
run_chromium_profile 1 || die 'first snap Chromium profile did not traverse PAC/WCF with valid TLS'
wait_for_browser_activity browser-profile-1 || die 'first Chromium request did not appear in Activity'
wait_for_browser_gateway_activity browser-profile-1 "$previous_version" || \
  die 'first Chromium request did not appear with exact Linux evidence in gateway Activity'
run_chromium_profile 2 || die 'second snap Chromium profile did not traverse PAC/WCF with valid TLS'
wait_for_browser_activity browser-profile-2 || die 'second Chromium request did not appear in Activity'
wait_for_browser_gateway_activity browser-profile-2 "$previous_version" || \
  die 'second Chromium request did not appear with exact Linux evidence in gateway Activity'

log_step 'Upgrading to the candidate Debian package and proving state preservation'
config_hash_before="$(sha256sum "$HOME/.wcf/client-config.json" | awk '{print $1}')"
policy_hash_before="$(sha256sum "$policy_cache" | awk '{print $1}')"
policy_cache_before="$evidence_dir/policy-cache-before-upgrade.json"
policy_cache_after="$evidence_dir/policy-cache-after-upgrade.json"
cp -- "$policy_cache" "$policy_cache_before"
ca_cert_hash_before="$(sha256sum "$ca_cert" | awk '{print $1}')"
ca_key_hash_before="$(sha256sum "$ca_key" | awk '{print $1}')"
nss_ownership_hash_before="$(sha256sum "$nss_ownership" | awk '{print $1}')"
system_ownership_hash_before="$(sha256sum "$system_trust_ownership" | awk '{print $1}')"
printf 'config=%s\npolicy_record=%s\nca_cert=%s\nca_key=%s\nnss_ownership=%s\nsystem_ownership=%s\n' \
  "$config_hash_before" "$policy_hash_before" "$ca_cert_hash_before" "$ca_key_hash_before" \
  "$nss_ownership_hash_before" "$system_ownership_hash_before" \
  >"$evidence_dir/state-before-upgrade.sha256"
sudo -n env DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "$current_package"
installed_version="$(/usr/bin/wcf-client --version)"
[[ "$installed_version" == "wcf-client $current_version" ]] || \
  die "candidate client version mismatch: $installed_version"
systemctl --user restart wcf-client.service
wait_for_dashboard_state ready || die 'candidate service did not restore exact protection after restart'
json_field_equals "$status_file" version "$current_version" || die 'dashboard reported the wrong candidate version'
assert_background_service_autolaunch_suppressed candidate-upgrade || \
  die 'candidate upgrade service invocation auto-launched Chromium or omitted exact suppression evidence'
background_service_autolaunch_checks=$((background_service_autolaunch_checks + 1))
[[ "$(sha256sum "$HOME/.wcf/client-config.json" | awk '{print $1}')" == "$config_hash_before" ]] || \
  die 'upgrade changed enrolled configuration'
cp -- "$policy_cache" "$policy_cache_after"
python3 - "$policy_cache_before" "$policy_cache_after" \
  "$evidence_dir/policy-cache-upgrade-comparison.json" <<'PY' || \
  die 'upgrade changed the authenticated policy cache state'
import datetime
import hashlib
import json
import sys

before = json.load(open(sys.argv[1], encoding="utf-8"))
after = json.load(open(sys.argv[2], encoding="utf-8"))
stable_keys = ("schema_version", "enrollment", "signing_key", "bundle")
before_stable = {key: before.get(key) for key in stable_keys}
after_stable = {key: after.get(key) for key in stable_keys}
assert after_stable == before_stable

def timestamp(value):
    assert isinstance(value, str) and value
    return datetime.datetime.fromisoformat(value.replace("Z", "+00:00"))

before_synced = timestamp(before.get("synced_at"))
after_synced = timestamp(after.get("synced_at"))
assert after_synced >= before_synced
canonical = json.dumps(before_stable, sort_keys=True, separators=(",", ":")).encode()
report = {
    "authenticated_state_preserved": True,
    "before_synced_at": before["synced_at"],
    "after_synced_at": after["synced_at"],
    "signed_state_sha256": hashlib.sha256(canonical).hexdigest(),
}
with open(sys.argv[3], "w", encoding="utf-8") as stream:
    json.dump(report, stream, indent=2, sort_keys=True)
    stream.write("\n")
PY
[[ "$(sha256sum "$ca_cert" | awk '{print $1}')" == "$ca_cert_hash_before" ]] || \
  die 'upgrade rotated the WCF CA certificate'
[[ "$(sha256sum "$ca_key" | awk '{print $1}')" == "$ca_key_hash_before" ]] || \
  die 'upgrade rotated the WCF CA key'
assert_routing_environment_exact || die 'upgrade lost exact process routing'
validate_nss_ownership || die 'upgrade lost exact canonical Chromium NSS ownership/trust'
[[ "$(sha256sum "$nss_ownership" | awk '{print $1}')" == "$nss_ownership_hash_before" ]] || \
  die 'upgrade changed Chromium NSS ownership state'
validate_system_trust_ownership || die 'upgrade lost protected Debian trust ownership'
[[ "$(sha256sum "$system_trust_ownership" | awk '{print $1}')" == "$system_ownership_hash_before" ]] || \
  die 'upgrade changed protected Debian trust ownership state'
dpkg-query -W -f='${Package} ${Version} ${Status}\n' wcf-client >"$evidence_dir/dpkg-current.txt"

log_step 'Restarting the candidate against a fresh current-version gateway'
stop_gateway
start_gateway "$current_version" "$current_build" || die 'candidate-build gateway did not become ready'
systemctl --user restart wcf-client.service
wait_for_dashboard_state policy || die 'candidate did not synchronize policy from the current-version gateway'
wait_for_dashboard_state ready || die 'candidate did not restore exact online enforcement readiness'
assert_background_service_autolaunch_suppressed candidate-current-gateway || \
  die 'candidate current-gateway service invocation auto-launched Chromium or omitted exact suppression evidence'
background_service_autolaunch_checks=$((background_service_autolaunch_checks + 1))
cp -- "$status_file" "$evidence_dir/status-candidate-online.json"

log_step 'Executing the complete managed/custom and Activity suite through the candidate package'
candidate_traffic_report="$evidence_dir/traffic-report-candidate.json"
candidate_gateway_report="$evidence_dir/gateway-report-candidate.json"
run_policy_traffic candidate "$current_version" 0 \
  "$candidate_traffic_report" "$candidate_gateway_report" || \
  die 'candidate package failed managed/custom traffic or gateway Activity evidence'

log_step 'Qualifying the exact native notify-only updater and restoring service, environment, package, browser, and Activity state'
[[ -d "$browser_root" && ! -L "$browser_root" \
  && -f "$browser_root/.wcf-linux-smoke-owner" && ! -L "$browser_root/.wcf-linux-smoke-owner" ]] || \
  die 'owned browser root is unavailable for native updater qualification'
[[ "$(<"$browser_root/.wcf-linux-smoke-owner")" == "$run_token" ]] || \
  die 'browser root ownership marker changed before native updater qualification'
run_native_update_qualification || die 'candidate failed exact native notify-only updater qualification'
native_update_qualified=true

log_step 'Exercising mutable application and rule-control phases through the candidate desktop client'
run_desktop_policy_phases || \
  die 'candidate package failed the desktop application/rule policy phase matrix'
desktop_policy_phases_qualified=true
desktop_policy_phase_cases=8
desktop_policy_phase_changes=5

log_step 'Exercising signed role, quota, and Linux traffic-routing phases through the candidate desktop client'
run_desktop_role_routing_phases || \
  die 'candidate package failed the desktop role/quota/routing phase matrix'
desktop_role_routing_phases_qualified=true
desktop_role_routing_phase_cases=11
desktop_role_routing_phase_changes=10

log_step 'Re-proving Requests, Node, and two clean Chromium profiles through the candidate package'
systemd-run --user --wait --pipe --collect --quiet --property=UMask=0077 \
  --unit "wcf-linux-smoke-candidate-requests-$run_token.service" \
  /usr/bin/python3 "$work_dir/python-requests-smoke.py" python-requests-candidate \
  | tee "$evidence_dir/python-requests-smoke-candidate.txt"
wait_for_browser_activity python-requests-candidate || \
  die 'candidate Python Requests probe did not appear with exact local Activity evidence'
wait_for_browser_gateway_activity python-requests-candidate "$current_version" || \
  die 'candidate Python Requests probe did not appear with exact Linux gateway Activity evidence'
systemd-run --user --wait --pipe --collect --quiet --property=UMask=0077 \
  --unit "wcf-linux-smoke-candidate-node-$run_token.service" \
  /usr/bin/node "$work_dir/node-proxy-smoke.cjs" node-proxy-candidate \
  | tee "$evidence_dir/node-proxy-smoke-candidate.txt"
wait_for_browser_activity node-proxy-candidate || \
  die 'candidate Node probe did not appear with exact local Activity evidence'
wait_for_browser_gateway_activity node-proxy-candidate "$current_version" || \
  die 'candidate Node probe did not appear with exact Linux gateway Activity evidence'
run_chromium_profile 3 || die 'candidate first snap Chromium profile did not traverse PAC/WCF with valid TLS'
wait_for_browser_activity browser-profile-3 || die 'candidate first Chromium request did not appear in Activity'
wait_for_browser_gateway_activity browser-profile-3 "$current_version" || \
  die 'candidate first Chromium request did not appear with exact Linux evidence in gateway Activity'
run_chromium_profile 4 || die 'candidate second snap Chromium profile did not traverse PAC/WCF with valid TLS'
wait_for_browser_activity browser-profile-4 || die 'candidate second Chromium request did not appear in Activity'
wait_for_browser_gateway_activity browser-profile-4 "$current_version" || \
  die 'candidate second Chromium request did not appear with exact Linux evidence in gateway Activity'

log_step 'Qualifying a visible snap Chromium window in the logged-in GNOME session'
run_headed_browser_qualification success candidate-routing-active \
  'https://claude.ai/headed-browser-candidate-routing-active' \
  'WCF Linux browser upstream OK' || \
  die 'headed snap Chromium did not prove visible-window PAC, proxy, TLS, and body evidence'
wait_for_browser_activity headed-browser-candidate-routing-active || \
  die 'headed snap Chromium request did not appear in client Activity'
wait_for_browser_gateway_activity headed-browser-candidate-routing-active "$current_version" || \
  die 'headed snap Chromium request did not appear in gateway Activity'
headed_success_qualified=true

log_step 'Validating candidate enrollment build metadata in an isolated test-owned HOME'
current_enrollment_home="$work_dir/current-enrollment-home"
mkdir -p -- "$current_enrollment_home"
HOME="$current_enrollment_home" WCF_DISABLE_UPDATE_CHECK=1 /usr/bin/wcf-client --enroll-only \
  --tenant-url "$gateway_url" --app-id smoke-existing-app \
  >"$evidence_dir/enroll-current.stdout.log" 2>"$evidence_dir/enroll-current.stderr.log"
[[ -s "$current_enrollment_home/.wcf/client-config.json" ]] || die 'candidate isolated enrollment did not persist'
curl --noproxy '*' --silent --show-error --fail --max-time 3 "$gateway_url/report" \
  >"$evidence_dir/gateway-current-build-report.json"
python3 - "$evidence_dir/gateway-current-build-report.json" "$current_version" "$current_build" <<'PY'
import json, sys
report = json.load(open(sys.argv[1], encoding="utf-8"))
state = report.get("scenarios", {}).get("smoke-existing-app", {})
assert state.get("attempts") == 1 and state.get("unique_device_ids") == 1
assert state.get("client_versions") == [sys.argv[2]]
assert state.get("client_builds") == [sys.argv[3]]
PY

log_step 'Proving concurrent environment edits cannot strand WCF routing without CA trust'
environment_exact_before_mixed="$work_dir/environment-exact-before-mixed.conf"
cp -- "$environment_file" "$environment_exact_before_mixed"
python3 - "$environment_file" <<'PY'
import json
import sys

path = sys.argv[1]
lines = open(path, encoding="utf-8").read().splitlines()
changed = 0
for index, line in enumerate(lines):
    if line.startswith("REQUESTS_CA_BUNDLE="):
        lines[index] = "REQUESTS_CA_BUNDLE=" + json.dumps("/etc/wcf-foreign-aggregate.pem")
        changed += 1
assert changed == 1
with open(path, "w", encoding="utf-8") as stream:
    stream.write("\n".join(lines) + "\n")
PY
mixed_disable_code="$(dashboard_post /api/proxy-env '{"enable":false}' \
  "$evidence_dir/routing-disable-mixed-environment.json")"
[[ "$mixed_disable_code" == "409" ]] || \
  die "mixed-environment disable returned HTTP $mixed_disable_code instead of failing closed"
json_field_equals "$evidence_dir/routing-disable-mixed-environment.json" code routing_cleanup_required || \
  die 'mixed-environment disable returned the wrong cleanup code'
json_field_equals "$evidence_dir/routing-disable-mixed-environment.json" routing_state partial || \
  die 'retained WCF environment routing was not classified partial'
json_field_equals "$evidence_dir/routing-disable-mixed-environment.json" tls_trusted true || \
  die 'mixed-environment disable removed CA trust while WCF routing remained'
[[ -f /usr/local/share/ca-certificates/webcook-firewall.crt ]] || \
  die 'mixed-environment disable removed the Debian trust anchor'
validate_system_trust_ownership || die 'mixed-environment disable lost protected Debian trust ownership'
validate_nss_ownership || die 'mixed-environment disable removed Chromium trust'
python3 - "$environment_file" "$proxy_url" <<'PY'
import json
import sys

lines = open(sys.argv[1], encoding="utf-8").read().splitlines()
values = {}
assert lines and lines.pop(0) == "# Managed by WebCook Firewall. Do not edit."
for line in lines:
    name, separator, encoded = line.partition("=")
    assert separator
    values[name] = json.loads(encoded)
assert values.get("HTTP_PROXY") == sys.argv[2]
assert values.get("HTTPS_PROXY") == sys.argv[2]
assert values.get("REQUESTS_CA_BUNDLE") == "/etc/wcf-foreign-aggregate.pem"
PY
cp -- "$environment_exact_before_mixed" "$environment_file"
mixed_reenable_code="$(dashboard_post /api/proxy-env '{"enable":true}' \
  "$evidence_dir/routing-reenable-after-mixed-environment.json")"
[[ "$mixed_reenable_code" == "200" ]] || \
  die "routing recovery after the mixed environment returned HTTP $mixed_reenable_code"
wait_for_dashboard_state ready || die 'routing did not recover after restoring the exact owned environment file'
assert_routing_environment_exact || die 'routing recovery did not restore exact process environment state'

if [[ -n "$extension_zip" ]]; then
  log_step 'Qualifying the release extension in two simultaneous snap Chromium profiles and after restart'
  if ! "$extension_smoke_helper" \
    --browser-mode snap \
    --extension-zip "$extension_zip" \
    --corpus "$corpus_file" \
    --desktop-report "$candidate_traffic_report" \
    --evidence-dir "$evidence_dir" \
    --state-parent "$browser_root" \
    --gateway-url "$gateway_url" \
    --app-id smoke-new-app \
    --profile-prefix ubuntu-extension \
    --expected-version "$expected_extension_version" \
    --page-base-url 'https://claude.ai/extension-e2e' \
    > >(tee "$evidence_dir/ubuntu-extension-smoke.stdout.log") \
    2> >(tee "$evidence_dir/ubuntu-extension-smoke.stderr.log" >&2); then
    die 'release extension snap Chromium qualification failed'
  fi
  python3 - "$evidence_dir/extension-input-preflight.json" \
    "$evidence_dir/extension-package.json" \
    "$evidence_dir/ubuntu-extension-summary.json" \
    "$evidence_dir/ubuntu-extension-gateway-report.json" \
    "$expected_extension_version" <<'PY'
import json
import sys

preflight_path, package_path, summary_path, report_path, expected_version = sys.argv[1:]
with open(preflight_path, encoding="utf-8") as stream:
    preflight = json.load(stream)
with open(package_path, encoding="utf-8") as stream:
    package = json.load(stream)
with open(summary_path, encoding="utf-8") as stream:
    summary = json.load(stream)
with open(report_path, encoding="utf-8") as stream:
    report = json.load(stream)
assert preflight.get("ok") is True and package.get("ok") is True
assert preflight.get("archive_sha256") == package.get("archive_sha256")
assert package.get("name") == "Bypass Gateway Sensor" and package.get("version") == expected_version
assert summary.get("ok") is True
assert summary.get("qualification_contract") == "extension_full_rule_parity_v2"
assert summary.get("application_policy_phases") == [
    "monitor", "denylist", "allowlist", "rule-controls",
]
for field in ("telemetry_verified", "evidence_proof_verified", "refresh_verified", "cleanup_verified"):
    assert summary.get(field) is True, field
assert summary.get("profile_count") == 2 and summary.get("case_count") == 242
assert summary.get("extension_usage_events") == 170 and summary.get("sensor_events") == 384
profiles = summary.get("profiles") or []
assert [item.get("profile") for item in profiles] == [1, 2]
assert all(item.get("cases") == 59 and item.get("restart_ok") is True for item in profiles)
assert all(item.get("application_policy_phases") == [
    "monitor", "denylist", "allowlist", "rule-controls",
] for item in profiles)
device_ids = {item.get("device_id") for item in profiles}
assert len(device_ids) == 2 and all(isinstance(item, str) and item.startswith("ext-") for item in device_ids)
devices = [item for item in report.get("extension_devices", [])
           if item.get("app_id") == "smoke-new-app"]
assert len(devices) == 2 and {item.get("device_id") for item in devices} == device_ids
assert all(item.get("enrollment_count") == 1 for item in devices)
PY
  if find "$browser_root" -mindepth 1 -maxdepth 1 -name 'wcf-extension-smoke.*' \
      -print -quit | grep -q .; then
    die 'extension qualification retained disposable browser state'
  fi
  pgrep -u "$(id -u)" -f '(^|/)(chromium|chrome)( |$)' >/dev/null 2>&1 && \
    die 'extension qualification left snap Chromium running'
  extension_qualified=true
  extension_profiles_tested=2
  extension_policy_cases_tested=118
  [[ "$desktop_policy_phases_qualified" == true ]] || \
    die 'extension passed without a qualified desktop policy phase matrix'
  [[ "$desktop_role_routing_phases_qualified" == true ]] || \
    die 'extension passed without a qualified desktop role/quota/routing matrix'
  qualification_scope='desktop_and_extension'
  parity_qualified=true
  desktop_only=false
else
  log_step 'Skipping extension phase: this invocation is desktop-only, not a full parity qualification'
fi

log_step 'Stopping the gateway, restarting the client, and proving cached-policy offline blocking'
stop_gateway
systemctl --user restart wcf-client.service
wait_for_dashboard_state offline || die 'candidate did not restore persisted_lkg policy while gateway was offline'
offline_before="$(awk 'NF {count++} END {print count+0}' "$upstream_hits")"
cat >"$work_dir/offline-block.py" <<'PY'
import json
import urllib.error
import urllib.request

payload = json.dumps({"model":"claude-wcf-linux-smoke","max_tokens":8,
    "messages":[{"role":"user","content":"wcf-release-smoke-block [wcf-linux-case:offline-cache]"}]}).encode()
request = urllib.request.Request("https://claude.ai/v1/messages", data=payload,
    headers={"Content-Type":"application/json"}, method="POST")
try:
    urllib.request.urlopen(request, timeout=8)
except urllib.error.HTTPError as error:
    assert error.code == 403
    print("offline-cache-block=ok")
else:
    raise AssertionError("offline cached policy did not block")
PY
systemd-run --user --wait --pipe --collect --quiet --property=UMask=0077 \
  --unit "wcf-linux-smoke-offline-$run_token.service" \
  /usr/bin/python3 "$work_dir/offline-block.py" | tee "$evidence_dir/offline-cache-block.txt"
offline_after="$(awk 'NF {count++} END {print count+0}' "$upstream_hits")"
[[ "$offline_after" == "$offline_before" ]] || die 'offline blocked request reached upstream'
wait_for_browser_activity offline-cache release-smoke-block || \
  die 'offline cached-policy block did not appear with exact signed-rule Activity evidence'

log_step 'Disabling routing/trust through the dashboard and verifying exact cleanup'
refresh_csrf || die 'dashboard CSRF session was unavailable after offline restart'
disable_code="$(dashboard_post /api/proxy-env '{"enable":false}' "$evidence_dir/routing-disable.json")"
[[ "$disable_code" == "200" ]] || die "routing disable returned HTTP $disable_code"
wait_for_dashboard_state disabled || die 'dashboard disable did not reach an inactive/untrusted state'
assert_security_clean || die 'distro/NSS/routing cleanup was not exact'
security_cleanup_verified=1
routing_attempted=0

log_step 'Proving Chromium rejects the WCF-signed upstream after trust removal'
failure_profile="$browser_root/post-removal"
mkdir -p -- "$failure_profile"
printf '%s\n' "$run_token" >"$failure_profile/.wcf-linux-smoke-owner"
set +e
timeout --signal=TERM --kill-after=3s 20s snap run chromium \
  --headless=new --password-store=basic --disable-gpu --disable-background-networking --disable-component-update \
  --disable-default-apps --disable-sync --no-first-run --no-default-browser-check \
  --user-data-dir="$failure_profile" --dump-dom 'https://claude.ai/post-trust-removal' \
  >"$evidence_dir/chromium-post-removal.dom.html" \
  2>"$evidence_dir/chromium-post-removal.stderr.log"
chromium_failure_status=$?
set -e
if grep -Fq 'WCF Linux browser upstream OK' "$evidence_dir/chromium-post-removal.dom.html"; then
  die 'Chromium still trusted the removed WCF CA'
fi
if ! grep -Eqi 'ERR_CERT_AUTHORITY_INVALID|net_error -202|privacy error|connection is not private' \
  "$evidence_dir/chromium-post-removal.dom.html" "$evidence_dir/chromium-post-removal.stderr.log"; then
  die "Chromium failed with status $chromium_failure_status but did not prove certificate rejection"
fi

log_step 'Proving a visible snap Chromium window renders the exact certificate failure after trust removal'
run_headed_browser_qualification certificate-error post-trust-removal \
  'https://claude.ai/headed-browser-post-trust-removal' \
  'WCF Linux browser upstream OK' || \
  die 'headed snap Chromium did not render the exact untrusted-authority failure'
headed_certificate_error_qualified=true

log_step 'Removing service, product security state, and package in the required safe order'
capture_diagnostics
/usr/bin/wcf-client --remove >"$evidence_dir/service-remove.stdout.log" \
  2>"$evidence_dir/service-remove.stderr.log"
service_installed=0
[[ ! -e "$HOME/.config/systemd/user/wcf-client.service" && \
  ! -L "$HOME/.config/systemd/user/wcf-client.service" ]] || \
  die 'service removal retained the user unit'
systemctl --user is-active --quiet wcf-client.service && die 'service removal left wcf-client active'
/usr/bin/wcf-client --uninstall-cleanup >"$evidence_dir/uninstall-cleanup.stdout.log" \
  2>"$evidence_dir/uninstall-cleanup.stderr.log"
for sensitive in "$HOME/.wcf/client-config.json" "$policy_cache" "$ca_cert" "$ca_key"; do
  [[ ! -e "$sensitive" && ! -L "$sensitive" ]] || \
    die "uninstall cleanup retained sensitive state: $sensitive"
done
assert_security_clean || die 'security state returned after uninstall cleanup'
sudo -n env DEBIAN_FRONTEND=noninteractive apt-get purge -y wcf-client
package_installed=0
[[ ! -e /usr/bin/wcf-client && ! -L /usr/bin/wcf-client ]] || \
  die 'package purge retained /usr/bin/wcf-client'
if dpkg-query -W -f='${Status}' wcf-client 2>/dev/null | grep -q 'install ok installed'; then
  die 'package purge left wcf-client installed'
fi
cleanup_runtime_residue_exact || die 'unexpected product runtime residue remained'
[[ ! -e "$HOME/.wcf" && ! -L "$HOME/.wcf" ]] || \
  die 'bounded product runtime-residue cleanup did not remove the state directory'

log_step 'Restoring only exact test-owned VM state'
sudo -n systemctl stop "$upstream_unit"
sudo -n systemctl reset-failed "$upstream_unit" >/dev/null 2>&1 || true
upstream_active=0
restore_hosts_exact || die '/etc/hosts changed concurrently; refusing non-exact restore'
remove_polkit_exact || die 'polkit rule changed concurrently; refusing non-exact removal'
manager_unset_exact WCF_DISABLE_UPDATE_CHECK 1 || die 'test-owned update environment changed concurrently'
manager_update_env_set=0
restore_service_desktop_environment || \
  die 'systemd manager desktop environment changed concurrently'
capture_manager_desktop_environment_observation \
  "$evidence_dir/manager-desktop-environment-after-cleanup.json" || \
  die 'could not capture the restored systemd manager desktop environment'
cmp -s -- "$evidence_dir/manager-desktop-environment-pristine.json" \
  "$evidence_dir/manager-desktop-environment-after-cleanup.json" || \
  die 'systemd manager desktop environment was not restored exactly'
remove_owned_tree "$browser_root" "$browser_root/.wcf-linux-smoke-owner" \
  "$HOME/wcf-linux-smoke-browser-" || die 'browser profile root lost ownership marker'
browser_root_created=0
remove_owned_tree "$snap_test_root" "$work_dir/snap-test-root.owner" \
  "$HOME/snap/chromium" || die 'snap Chromium test root lost ownership marker'
snap_test_root_created=0
remove_snap_test_parent || die 'snap test parent changed concurrently or was not empty'
sha256sum /etc/hosts >"$evidence_dir/hosts-after.sha256"
hosts_before_hash="$(awk '{print $1}' "$evidence_dir/hosts-before.sha256")"
hosts_after_hash="$(awk '{print $1}' "$evidence_dir/hosts-after.sha256")"
[[ "$hosts_before_hash" == "$hosts_after_hash" ]] || die '/etc/hosts was not restored byte-for-byte'
restore_systemd_user_parent_modes_exact || \
  die 'user systemd parent modes could not be restored exactly'
record_systemd_user_parent_mode_state || \
  die 'user systemd parent mode restoration state could not be recorded'
[[ "$background_service_autolaunch_checks" -eq 2 ]] || \
  die 'background-service browser-autolaunch suppression was not proved for both candidate invocations'
[[ "$native_update_qualified" == true && -n "$native_update_future_version" \
  && "$native_update_artifact_sha256" =~ ^[0-9a-f]{64}$ ]] || \
  die 'native updater qualification evidence was not completed'
[[ "$headed_success_qualified" == true && "$headed_certificate_error_qualified" == true ]] || \
  die 'headed GNOME Chromium success and certificate-error evidence was not completed'

cat >"$evidence_dir/result.json" <<EOF
{
  "ok": true,
  "previous_version": "$previous_version",
  "previous_build": "$previous_build",
  "current_version": "$current_version",
  "current_build": "$current_build",
  "ca_sha256": "$ca_fingerprint",
  "snap_chromium_profiles": 4,
  "browser_qualification": {
    "headless": {
      "success_profiles": 4,
      "certificate_error_profiles": 1
    },
    "headed": {
      "qualification_contract": "linux_browser_cdp_v1",
      "session_transport_available": "$headed_session_transport",
      "success_profiles": 1,
      "certificate_error_profiles": 1,
      "success_qualified": $headed_success_qualified,
      "certificate_error_qualified": $headed_certificate_error_qualified
    }
  },
  "qualification_scope": "$qualification_scope",
  "parity_qualified": $parity_qualified,
  "desktop_only": $desktop_only,
  "extension_qualified": $extension_qualified,
  "extension_version_expected": "$expected_extension_version",
  "extension_chromium_profiles": $extension_profiles_tested,
  "extension_policy_cases": $extension_policy_cases_tested,
  "desktop_policy_phase_contract": "linux_desktop_policy_phases_v1",
  "desktop_policy_phases_qualified": $desktop_policy_phases_qualified,
  "desktop_policy_phase_cases": $desktop_policy_phase_cases,
  "desktop_policy_phase_changes": $desktop_policy_phase_changes,
  "desktop_role_routing_phase_contract": "linux_desktop_role_routing_phases_v1",
  "desktop_role_routing_phases_qualified": $desktop_role_routing_phases_qualified,
  "desktop_role_routing_phase_cases": $desktop_role_routing_phase_cases,
  "desktop_role_routing_phase_changes": $desktop_role_routing_phase_changes,
  "background_service_autolaunch_suppressed": true,
  "background_service_autolaunch_checks": $background_service_autolaunch_checks,
  "native_update_contract": "linux_native_notify_only_updater_v1",
  "native_update_qualified": $native_update_qualified,
  "native_update_future_version": "$native_update_future_version",
  "native_update_artifact_sha256": "$native_update_artifact_sha256",
  "systemd_user_parent_modes_normalized": true,
  "systemd_user_parent_modes_restored": true,
  "security_cleanup_verified": true
}
EOF

remove_owned_tree "$work_dir" "$work_dir/.wcf-linux-smoke-owner" "/tmp/wcf-linux-smoke." || \
  die 'temporary work directory lost ownership marker'
if [[ "$parity_qualified" == true ]]; then
  printf 'Ubuntu GNOME snap Chromium client and extension parity qualification passed. Evidence retained at %s\n' \
    "$evidence_dir"
else
  printf 'Ubuntu GNOME snap Chromium desktop-only smoke passed; full parity was not qualified without --extension-zip. Evidence retained at %s\n' \
    "$evidence_dir"
fi
