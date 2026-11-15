#!/usr/bin/env bash
set -Eeuo pipefail

umask 077

usage() {
  cat <<'EOF'
Usage: scripts/qa/linux-client-fedora-smoke.sh [options]

Required options:
  --package FILE              Candidate wcf-client RPM
  --gateway FILE              Current ARM64 enrollment-smoke-gateway executable
  --corpus FILE               Managed-rule corpus JSON
  --evidence-dir DIR          New directory in which evidence is retained
  --expected-version VERSION  Expected candidate client version
  --expected-build BUILD      Expected candidate client build identifier

Optional extension qualification:
  --extension-zip FILE        Release-shaped wcf-sensor-chrome.zip
  --expected-extension-version VERSION
                              Expected extension manifest version (default: 0.2.0)

Without --extension-zip this remains a desktop-only smoke and result.json
explicitly reports parity_qualified=false. A full parity qualification must pass
the extension ZIP phase as well as the desktop client phases.

The --candidate-package, --current-version, and --current-build forms are
accepted aliases for --package, --expected-version, and --expected-build.

This test intentionally mutates package state, /etc/hosts, KDE routing,
systemd user state, distro/NSS trust, and a protected polkit rule. It runs only
when WCF_LINUX_FEDORA_SMOKE_DISPOSABLE=1 and refuses root, non-Fedora,
non-aarch64, non-KDE, non-Enforcing, dirty, or interactive-sudo environments.
Run it only as the normal desktop user in a disposable Fedora ARM64 VM.
EOF
}

die() {
  printf 'linux-client-fedora-smoke: %s\n' "$*" >&2
  exit 1
}

require_value() {
  [[ $# -ge 2 && -n "$2" ]] || die "missing value for $1"
}

candidate_package=""
gateway_binary=""
corpus_file=""
evidence_dir=""
expected_version=""
expected_build=""
extension_zip=""
expected_extension_version="0.2.0"

while (($#)); do
  case "$1" in
    --package|--candidate-package)
      require_value "$@"; candidate_package="$2"; shift 2 ;;
    --gateway)
      require_value "$@"; gateway_binary="$2"; shift 2 ;;
    --corpus)
      require_value "$@"; corpus_file="$2"; shift 2 ;;
    --evidence-dir)
      require_value "$@"; evidence_dir="$2"; shift 2 ;;
    --expected-version|--current-version)
      require_value "$@"; expected_version="$2"; shift 2 ;;
    --expected-build|--current-build)
      require_value "$@"; expected_build="$2"; shift 2 ;;
    --extension-zip)
      require_value "$@"; extension_zip="$2"; shift 2 ;;
    --expected-extension-version)
      require_value "$@"; expected_extension_version="$2"; shift 2 ;;
    -h|--help)
      usage; exit 0 ;;
    *)
      usage >&2; die "unknown argument: $1" ;;
  esac
done

for required in candidate_package gateway_binary corpus_file evidence_dir expected_version expected_build; do
  [[ -n "${!required}" ]] || { usage >&2; die "${required//_/-} is required"; }
done

[[ "${WCF_LINUX_FEDORA_SMOKE_DISPOSABLE:-}" == "1" ]] || \
  die 'refusing destructive Fedora smoke without WCF_LINUX_FEDORA_SMOKE_DISPOSABLE=1'
((EUID != 0)) || die 'run as the normal KDE user, never as root'
[[ "$(uname -s)" == "Linux" ]] || die 'this smoke test requires Linux'
[[ "$(uname -m)" == "aarch64" || "$(uname -m)" == "arm64" ]] || \
  die "this smoke test requires ARM64, detected $(uname -m)"

for command in awk certutil cmp cp cut curl dnf file find getenforce grep install journalctl \
  ls mv node openssl pgrep pkexec python3 realpath rmdir rpm sed seq sha256sum sort ss stat sudo \
  systemctl systemd-run tee timeout touch tr unlink update-ca-trust; do
  command -v "$command" >/dev/null 2>&1 || die "required command is unavailable: $command"
done
python3 -c 'import requests' >/dev/null 2>&1 || die 'Python requests is required'
sudo -n true >/dev/null 2>&1 || die 'passwordless sudo is required in the disposable VM'

[[ -r /etc/os-release ]] || die '/etc/os-release is unavailable'
# shellcheck disable=SC1091
source /etc/os-release
[[ "${ID:-}" == "fedora" ]] || die "Fedora is required, detected ${ID:-unknown}"
[[ "$(getenforce)" == "Enforcing" ]] || die 'SELinux must be Enforcing for this qualification'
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
  die 'use the default XDG config/data homes so cleanup paths are unambiguous'
[[ "$HOME" == /* && -d "$HOME" && ! -L "$HOME" ]] || \
  die 'HOME must be an absolute real directory'
desktop="${XDG_CURRENT_DESKTOP:-}:${DESKTOP_SESSION:-}"
[[ "${desktop,,}" == *kde* || "${desktop,,}" == *plasma* ]] || \
  die "a KDE Plasma desktop session is required (detected $desktop)"
[[ "${desktop,,}" != *gnome* && "${desktop,,}" != *unity* && "${desktop,,}" != *cinnamon* ]] || \
  die "desktop environment is ambiguously both KDE and GNOME-family (detected $desktop)"
kde_session_version="${KDE_SESSION_VERSION:-}"
[[ "$kde_session_version" == "5" || "$kde_session_version" == "6" ]] || \
  die 'KDE_SESSION_VERSION must identify the active Plasma 5 or 6 session'
[[ "$(id -un)" =~ ^[A-Za-z_][A-Za-z0-9_-]*\$?$ ]] || \
  die 'username is unsafe for the bounded polkit rule'

kde_read="$(command -v "kreadconfig$kde_session_version" || true)"
kde_write="$(command -v "kwriteconfig$kde_session_version" || true)"
[[ -n "$kde_read" && -n "$kde_write" ]] || die 'matching KDE kreadconfig/kwriteconfig tools are required'

chromium_binary=""
for browser_candidate in chromium-browser chromium; do
  if command -v "$browser_candidate" >/dev/null 2>&1; then
    chromium_binary="$(realpath -e -- "$(command -v "$browser_candidate")")"
    break
  fi
done
[[ -n "$chromium_binary" && -x "$chromium_binary" ]] || die 'native Fedora Chromium is required'
[[ "$chromium_binary" != /snap/* ]] || die 'the Fedora test requires native Chromium, not snap Chromium'
rpm -q chromium >/dev/null 2>&1 || die 'the native Fedora chromium RPM must be installed'
rpm -q nss-tools >/dev/null 2>&1 || die 'nss-tools must be installed before the candidate RPM'
rpm -q python3-requests >/dev/null 2>&1 || die 'python3-requests must be installed before the candidate RPM'
chromium_owner="$(rpm -qf "$chromium_binary" 2>/dev/null)" || \
  die 'native Chromium executable is not owned by an RPM'
[[ "$chromium_owner" == chromium-* ]] || die "native Chromium executable has unexpected owner: $chromium_owner"

candidate_package="$(realpath -e -- "$candidate_package")"
gateway_binary="$(realpath -e -- "$gateway_binary")"
corpus_file="$(realpath -e -- "$corpus_file")"
evidence_dir="$(realpath -m -- "$evidence_dir")"
[[ -f "$candidate_package" && "$candidate_package" == *.rpm ]] || \
  die 'candidate package must be an RPM file'
[[ -x "$gateway_binary" ]] || die 'gateway must be an executable file'
[[ -f "$corpus_file" ]] || die 'corpus must be a regular file'
[[ "$expected_version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || \
  die 'expected version must be numeric MAJOR.MINOR.PATCH'
[[ "$expected_build" =~ ^[A-Za-z0-9][A-Za-z0-9._+-]{0,255}$ ]] || \
  die 'expected build must be 1-256 safe identifier characters'
[[ "$expected_extension_version" =~ ^[0-9]+(\.[0-9]+){1,3}$ ]] || \
  die 'expected extension version must contain two to four numeric components'
if [[ -n "$extension_zip" ]]; then
  [[ -f "$extension_zip" && ! -L "$extension_zip" && "$extension_zip" == *.zip ]] || \
    die 'extension ZIP must be a regular non-symlink .zip file'
  extension_zip="$(realpath -e -- "$extension_zip")"
  [[ -f "$extension_zip" && ! -L "$extension_zip" && "$extension_zip" == *.zip ]] || \
    die 'extension ZIP must be a regular non-symlink .zip file'
fi
[[ ! -e "$evidence_dir" ]] || die "evidence directory already exists: $evidence_dir"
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
  die 'Linux QA helper scripts must be next to this harness'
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
work_dir="$(mktemp -d "/tmp/wcf-linux-fedora-smoke.${run_token}.XXXXXX")"
printf '%s\n' "$run_token" >"$work_dir/.wcf-linux-fedora-smoke-owner"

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
browser_root="$HOME/wcf-linux-fedora-smoke-browser-$run_token"
polkit_rule="/etc/polkit-1/rules.d/49-wcf-linux-fedora-smoke-$run_token.rules"
kioslaverc="$HOME/.config/kioslaverc"
kioslaverc_before="$work_dir/kioslaverc.before"
kioslaverc_after="$evidence_dir/kioslaverc.after"
policy_cache="$HOME/.wcf/policy-v2-lkg.json"
client_config="$HOME/.wcf/client-config.json"
ca_cert="$HOME/.wcf/ca/wfca.crt"
ca_key="$HOME/.wcf/ca/wfca.key"
environment_file="$HOME/.config/environment.d/90-wcf-client.conf"
system_trust_anchor='/etc/pki/ca-trust/source/anchors/webcook-firewall.crt'
system_trust_bundle='/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem'
system_trust_ownership='/var/lib/wcf-client/ca-trust-ownership.json'
nss_ownership="$HOME/.wcf/linux-nss-ca-trust-ownership.json"
nss_transaction="$HOME/.wcf/linux-nss-ca-trust-transaction.json"
classic_nss_root="$HOME/.pki"
classic_nss_database="$classic_nss_root/nssdb"
xdg_nss_parent="$HOME/.local/share"
xdg_nss_root="$xdg_nss_parent/pki"
xdg_nss_database="$xdg_nss_root/nssdb"
native_nss_snapshot_dir="$work_dir/native-nss-prestate"
classic_nss_manifest="$work_dir/native-nss-classic-before.json"
xdg_nss_manifest="$work_dir/native-nss-xdg-before.json"
nss_database=""
nss_prestate_manifest=""
expected_nss_database=""
user_unit="$HOME/.config/systemd/user/wcf-client.service"
gateway_pid=""
upstream_unit="wcf-linux-fedora-upstream-$run_token.service"
ca_fingerprint=""
nss_nickname=""
package_installed=0
package_install_attempted=0
service_installed=0
routing_attempted=0
security_cleanup_verified=0
manager_update_env_set=0
hosts_installed=0
polkit_installed=0
upstream_active=0
browser_root_created=0
post_removal_nss_root_created=0
native_nss_snapshot_ready=0
native_nss_snapshot_restored=0
classic_nss_root_preexisting=0
classic_nss_database_preexisting=0
xdg_nss_root_preexisting=0
xdg_nss_database_preexisting=0
cleanup_failure=0
kde_snapshot_captured=0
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
package_payload_paths=(
  /usr/bin/wcf-client
  /usr/lib/systemd/user/wcf-client.service
  /usr/share/applications/wcf-client.desktop
  /usr/share/doc/wcf-client
  /usr/share/doc/wcf-client/README.Linux
)

log_step() {
  printf '\n==> %s\n' "$*"
}

sleep_briefly() {
  sleep 0.1
}

assert_package_payload_absent() {
  local path
  for path in "${package_payload_paths[@]}"; do
    [[ ! -e "$path" && ! -L "$path" ]] || return 1
  done
}

assert_background_service_autolaunch_suppressed() {
  local phase="$1" invocation journal_file summary_file
  [[ "$phase" =~ ^[a-z0-9-]+$ ]] || return 1
  invocation="$(systemctl --user show wcf-client.service --property=InvocationID --value)"
  [[ "$invocation" =~ ^[0-9a-fA-F]{32}$ ]] || return 1
  journal_file="$evidence_dir/browser-autolaunch-$phase-journal.jsonl"
  summary_file="$evidence_dir/browser-autolaunch-$phase.json"
  pgrep -u "$(id -u)" -f '(^|[ /])(chromium|chromium-browser)([ /]|$)' >/dev/null 2>&1 && return 1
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
      pgrep -u "$(id -u)" -f '(^|[ /])(chromium|chromium-browser)([ /]|$)' >/dev/null 2>&1 && return 1
      return 0
    fi
    sleep_briefly
  done
  return 1
}

port_is_listening() {
  local port="$1"
  ss -H -ltn | awk -v wanted=":$port" '$4 ~ wanted "$" {found=1} END {exit !found}'
}

kde_get() {
  local key="$1"
  "$kde_read" --file kioslaverc --group 'Proxy Settings' --key "$key" --default '' | \
    sed -e 's/[[:space:]]*$//'
}

kde_mode() {
  kde_get ProxyType
}

kde_pac() {
  kde_get 'Proxy Config Script'
}

manager_value() {
  local name="$1"
  systemctl --user show-environment | \
    awk -F= -v wanted="$name" '$1 == wanted {sub(/^[^=]*=/, ""); print; found=1} END {exit !found}'
}

manager_unset_exact() {
  local name="$1" expected="$2" current
  current="$(manager_value "$name" 2>/dev/null || true)"
  [[ -z "$current" ]] && return 0
  [[ "$current" == "$expected" ]] || return 1
  systemctl --user unset-environment "$name"
}

refresh_csrf() {
  rm -f -- "$cookie_jar"
  curl --noproxy '*' --silent --show-error --fail --max-time 3 \
    --cookie-jar "$cookie_jar" "$dashboard_url/api/health" >/dev/null
  csrf_token="$(awk '$6 == "wcf_csrf" {value=$7} END {print value}' "$cookie_jar")"
  [[ -n "$csrf_token" ]]
}

dashboard_get() {
  local path="$1" output="$2"
  curl --noproxy '*' --silent --show-error --fail --max-time 5 \
    --cookie "$cookie_jar" --header "X-WCF-CSRF: $csrf_token" \
    "$dashboard_url$path" >"$output"
}

dashboard_post() {
  local path="$1" body="$2" output="$3"
  curl --noproxy '*' --silent --show-error --max-time 30 \
    --output "$output" --write-out '%{http_code}' --cookie "$cookie_jar" \
    --header "X-WCF-CSRF: $csrf_token" --header 'Content-Type: application/json' \
    --request POST --data "$body" "$dashboard_url$path"
}

json_field_equals() {
  local file="$1" path="$2" expected="$3"
  python3 - "$file" "$path" "$expected" <<'PY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as stream:
    value = json.load(stream)
for component in sys.argv[2].split("."):
    value = value[component]
actual = "true" if value is True else "false" if value is False else str(value)
raise SystemExit(0 if actual == sys.argv[3] else 1)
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
import json
import sys

with open(sys.argv[1], encoding="utf-8") as stream:
    status = json.load(stream)
wanted = sys.argv[2]
checks = {
    "policy": status.get("mode") == "org" and status.get("enrolled") is True
        and status.get("authenticated") is True and status.get("policy_sync_ready") is True
        and status.get("policy_source") == "gateway" and bool(status.get("policy_version"))
        and bool(status.get("bundle_version")),
    "untrusted": status.get("mode") == "org" and status.get("enrolled") is True
        and status.get("authenticated") is True and status.get("policy_sync_ready") is True
        and status.get("policy_source") == "gateway" and not status.get("routing_busy")
        and status.get("system_proxy_auto_supported") is True
        and status.get("system_proxy_set") is False and status.get("routing_state") == "inactive"
        and status.get("routing_partial") is False and status.get("tls_trusted") is False
        and status.get("tls_trust_cleanup_required") is False
        and status.get("enforcement_ready") is False,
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
  "$gateway_binary" --listen 127.0.0.1:18431 \
    --expected-version "$expected_version" --expected-build "$expected_build" \
    >"$evidence_dir/gateway.stdout.log" 2>"$evidence_dir/gateway.stderr.log" &
  gateway_pid=$!
  wait_for_http "$gateway_url/health"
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

bundle_has_exact_ca() {
  local bundle="$1" fingerprint="$2"
  [[ -f "$bundle" && -n "$fingerprint" ]] || return 1
  python3 - "$bundle" "$fingerprint" <<'PY'
import re
import subprocess
import sys

payload = open(sys.argv[1], "rb").read()
wanted = sys.argv[2].replace(":", "").upper()
blocks = re.findall(b"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", payload, re.S)
for block in blocks:
    result = subprocess.run(
        ["openssl", "x509", "-noout", "-fingerprint", "-sha256"],
        input=block + b"\n", stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=False,
    )
    if result.returncode != 0:
        continue
    actual = result.stdout.decode("ascii", "replace").strip().split("=", 1)[-1].replace(":", "").upper()
    if actual == wanted:
        raise SystemExit(0)
raise SystemExit(1)
PY
}

nss_database_has_exact_ca() {
  local database="$1" nickname="$2" fingerprint="$3"
  local certificate listing actual
  [[ -d "$database" && -n "$nickname" && -n "$fingerprint" ]] || return 1
  certificate="$(certutil -L -d "sql:$database" -n "$nickname" -a 2>/dev/null)" || return 1
  actual="$(printf '%s\n' "$certificate" | \
    openssl x509 -noout -fingerprint -sha256 2>/dev/null | tr -d ':' | cut -d= -f2)"
  [[ "${actual^^}" == "${fingerprint^^}" ]] || return 1
  listing="$(certutil -L -d "sql:$database" 2>/dev/null)" || return 1
  python3 -c '
import sys
nickname = sys.argv[1]
matches = []
for line in sys.stdin.read().splitlines():
    stripped = line.rstrip()
    if not stripped or stripped.startswith("Certificate Nickname") or stripped.startswith("SSL,S/MIME"):
        continue
    parts = stripped.rsplit(None, 1)
    if len(parts) == 2 and parts[0] == nickname and parts[1] == "C,,":
        matches.append(line)
raise SystemExit(0 if len(matches) == 1 else 1)
' "$nickname" <<<"$listing"
}

nss_db_has_exact_ca() {
  nss_database_has_exact_ca "$nss_database" "$nss_nickname" "$ca_fingerprint"
}

write_native_nss_manifest() {
  local root="$1" output="$2"
  python3 - "$root" "$output" "$(id -u)" <<'PY'
import hashlib
import json
import os
import stat
import sys

root, output, expected_uid = sys.argv[1], sys.argv[2], int(sys.argv[3])
assert os.path.isabs(root) and os.path.normpath(root) == root

result = {"root": root, "exists": os.path.lexists(root), "entries": []}
if result["exists"]:
    root_info = os.lstat(root)
    assert stat.S_ISDIR(root_info.st_mode) and not stat.S_ISLNK(root_info.st_mode)

    pending = [root]
    while pending:
        path = pending.pop()
        info = os.lstat(path)
        assert info.st_uid == expected_uid
        assert stat.S_IMODE(info.st_mode) & 0o022 == 0
        relative = os.path.relpath(path, root)
        entry = {
            "path": path,
            "relative_path": relative,
            "uid": info.st_uid,
            "gid": info.st_gid,
            "mode": stat.S_IMODE(info.st_mode),
            "mtime_ns": info.st_mtime_ns,
        }
        if stat.S_ISDIR(info.st_mode) and not stat.S_ISLNK(info.st_mode):
            entry["object_type"] = "directory"
            children = []
            with os.scandir(path) as stream:
                for child in stream:
                    child_info = child.stat(follow_symlinks=False)
                    assert not stat.S_ISLNK(child_info.st_mode)
                    assert stat.S_ISDIR(child_info.st_mode) or stat.S_ISREG(child_info.st_mode)
                    children.append(child.path)
            pending.extend(sorted(children, reverse=True))
        elif stat.S_ISREG(info.st_mode) and not stat.S_ISLNK(info.st_mode):
            entry["object_type"] = "file"
            entry["size"] = info.st_size
            digest = hashlib.sha256()
            with open(path, "rb") as stream:
                while True:
                    chunk = stream.read(1024 * 1024)
                    if not chunk:
                        break
                    digest.update(chunk)
            entry["sha256"] = digest.hexdigest()
        else:
            raise AssertionError(f"unsupported NSS prestate object: {path}")
        result["entries"].append(entry)

result["entries"].sort(key=lambda item: item["relative_path"])
with open(output, "w", encoding="utf-8") as stream:
    json.dump(result, stream, indent=2, sort_keys=True)
    stream.write("\n")
PY
}

snapshot_native_nss_root() {
  local label="$1" root="$2" manifest="$3"
  local backup="$native_nss_snapshot_dir/$label"
  write_native_nss_manifest "$root" "$manifest" || return 1
  cp -- "$manifest" "$evidence_dir/native-nss-$label-before.manifest.json" || return 1
  sha256sum "$manifest" >"$evidence_dir/native-nss-$label-before.sha256" || return 1
  if [[ -e "$root" || -L "$root" ]]; then
    [[ -d "$root" && ! -L "$root" ]] || return 1
    cp -a -- "$root" "$backup" || return 1
    case "$label" in
      classic) classic_nss_root_preexisting=1 ;;
      xdg) xdg_nss_root_preexisting=1 ;;
      *) return 1 ;;
    esac
  fi
}

snapshot_native_nss_state() {
  [[ -d "$xdg_nss_parent" && ! -L "$xdg_nss_parent" && -O "$xdg_nss_parent" ]] || return 1
  mkdir -m 0700 -- "$native_nss_snapshot_dir" || return 1
  touch -r "$HOME" "$work_dir/native-nss-home-mtime.ref" || return 1
  touch -r "$xdg_nss_parent" "$work_dir/native-nss-xdg-parent-mtime.ref" || return 1
  stat -c '%u %g %a %y %C %n' "$HOME" "$xdg_nss_parent" \
    >"$evidence_dir/native-nss-parent-before.stat" || return 1
  snapshot_native_nss_root classic "$classic_nss_root" "$classic_nss_manifest" || return 1
  snapshot_native_nss_root xdg "$xdg_nss_root" "$xdg_nss_manifest" || return 1

  [[ -d "$classic_nss_database" && ! -L "$classic_nss_database" ]] && \
    classic_nss_database_preexisting=1
  [[ -d "$xdg_nss_database" && ! -L "$xdg_nss_database" ]] && \
    xdg_nss_database_preexisting=1
  if ((classic_nss_database_preexisting == 1)); then
    expected_nss_database="$classic_nss_database"
  elif ((xdg_nss_database_preexisting == 1)); then
    expected_nss_database="$xdg_nss_database"
  else
    expected_nss_database="$classic_nss_database"
  fi
  printf 'classic_root_preexisting=%s\nclassic_database_preexisting=%s\n' \
    "$classic_nss_root_preexisting" "$classic_nss_database_preexisting" \
    >"$evidence_dir/native-nss-prestate-selection.txt"
  printf 'xdg_root_preexisting=%s\nxdg_database_preexisting=%s\nexpected_database=%s\n' \
    "$xdg_nss_root_preexisting" "$xdg_nss_database_preexisting" "$expected_nss_database" \
    >>"$evidence_dir/native-nss-prestate-selection.txt"
  native_nss_snapshot_ready=1
}

restore_native_nss_root() {
  local label="$1" root="$2" manifest="$3" preexisting backup current_manifest
  local database
  backup="$native_nss_snapshot_dir/$label"
  current_manifest="$work_dir/native-nss-$label-current.json"
  case "$label" in
    classic)
      [[ "$root" == "$classic_nss_root" ]] || return 1
      preexisting="$classic_nss_root_preexisting"
      database="$classic_nss_database"
      ;;
    xdg)
      [[ "$root" == "$xdg_nss_root" ]] || return 1
      preexisting="$xdg_nss_root_preexisting"
      database="$xdg_nss_database"
      ;;
    *) return 1 ;;
  esac

  write_native_nss_manifest "$root" "$current_manifest" || return 1
  python3 - "$manifest" "$current_manifest" "$root" "$database" <<'PY' || return 1
import json
import os
import sys

before_path, current_path, root, database = sys.argv[1:]
with open(before_path, encoding="utf-8") as stream:
    before = {item["path"]: item for item in json.load(stream).get("entries", [])}
with open(current_path, encoding="utf-8") as stream:
    current = {item["path"]: item for item in json.load(stream).get("entries", [])}
candidates = {
    root,
    database,
    os.path.join(database, "cert9.db"),
    os.path.join(database, "key4.db"),
    os.path.join(database, "pkcs11.txt"),
}
assert set(current) <= set(before) | candidates
for path in (set(before) | set(current)) - candidates:
    assert before.get(path) == current.get(path), path
PY
  if [[ -e "$root" || -L "$root" ]]; then
    [[ -d "$root" && ! -L "$root" ]] || return 1
    rm -rf -- "$root" || return 1
  fi
  if ((preexisting == 1)); then
    [[ -d "$backup" && ! -L "$backup" ]] || return 1
    mv -- "$backup" "$root" || return 1
  else
    [[ ! -e "$backup" && ! -L "$backup" ]] || return 1
  fi

  write_native_nss_manifest "$root" "$evidence_dir/native-nss-$label-after.manifest.json" || return 1
  cmp -s -- "$manifest" "$evidence_dir/native-nss-$label-after.manifest.json" || return 1
  sha256sum "$evidence_dir/native-nss-$label-after.manifest.json" \
    >"$evidence_dir/native-nss-$label-after.sha256" || return 1
}

restore_native_nss_state() {
  ((native_nss_snapshot_ready == 1)) || return 0
  ((native_nss_snapshot_restored == 0)) || return 0
  pgrep -u "$(id -u)" -f '(^|/)(chromium|chromium-browser)( |$)' >/dev/null 2>&1 && return 1
  restore_native_nss_root classic "$classic_nss_root" "$classic_nss_manifest" || return 1
  restore_native_nss_root xdg "$xdg_nss_root" "$xdg_nss_manifest" || return 1
  touch -r "$work_dir/native-nss-home-mtime.ref" "$HOME" || return 1
  touch -r "$work_dir/native-nss-xdg-parent-mtime.ref" "$xdg_nss_parent" || return 1
  stat -c '%u %g %a %y %C %n' "$HOME" "$xdg_nss_parent" \
    >"$evidence_dir/native-nss-parent-after.stat" || return 1
  cmp -s -- "$evidence_dir/native-nss-parent-before.stat" \
    "$evidence_dir/native-nss-parent-after.stat" || return 1
  native_nss_snapshot_restored=1
}

capture_nss_diagnostics() {
  local selected root_path
  [[ -f "$nss_ownership" && ! -L "$nss_ownership" ]] || return 1
  cp -- "$nss_ownership" "$evidence_dir/nss-ownership-raw-before-validation.json" || return 1
  selected="$(python3 - "$nss_ownership" <<'PY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as stream:
    ownership = json.load(stream)
certificates = ownership.get("certificates")
assert isinstance(certificates, list) and len(certificates) == 1
database = certificates[0].get("database_dir")
assert isinstance(database, str) and database
print(database)
PY
)" || return 1
  case "$selected" in
    "$classic_nss_database")
      nss_prestate_manifest="$classic_nss_manifest"
      root_path="$classic_nss_root"
      ;;
    "$xdg_nss_database")
      nss_prestate_manifest="$xdg_nss_manifest"
      root_path="$xdg_nss_root"
      ;;
    *) return 1 ;;
  esac
  nss_database="$selected"
  printf 'actual_database=%s\nexpected_database=%s\nprestate_manifest=%s\n' \
    "$nss_database" "$expected_nss_database" "$nss_prestate_manifest" \
    >"$evidence_dir/nss-resolved-database-path.txt" || return 1
  certutil -L -d "sql:$nss_database" >"$evidence_dir/nss-certutil-listing.txt" 2>&1 || return 1
  certutil -L -d "sql:$nss_database" -n "$nss_nickname" -a \
    >"$work_dir/nss-diagnostic-export.pem" 2>"$evidence_dir/nss-certutil-export.stderr.log" || return 1
  openssl x509 -in "$work_dir/nss-diagnostic-export.pem" -noout -fingerprint -sha256 \
    >"$evidence_dir/nss-certificate-fingerprint.txt" || return 1
  {
    stat -c '%F %u %g %a %s %d %i %y %C %n' "$nss_ownership" "$root_path" "$nss_database"
    for name in cert9.db key4.db pkcs11.txt; do
      stat -c '%F %u %g %a %s %d %i %y %C %n' "$nss_database/$name"
    done
  } >"$evidence_dir/nss-filesystem-stat.txt" || return 1
  ls -ldZ -- "$nss_ownership" "$root_path" "$nss_database" \
    "$nss_database/cert9.db" "$nss_database/key4.db" "$nss_database/pkcs11.txt" \
    >"$evidence_dir/nss-selinux-contexts.txt" || return 1
  sha256sum "$nss_database/cert9.db" "$nss_database/key4.db" "$nss_database/pkcs11.txt" \
    >"$evidence_dir/nss-database-enabled.sha256" || return 1
}

validate_system_trust_ownership() {
  [[ -f "$system_trust_ownership" && ! -L "$system_trust_ownership" ]] || return 1
  python3 - "$system_trust_ownership" "$(id -u)" "$HOME/.wcf" "$ca_fingerprint" <<'PY'
import json
import os
import stat
import sys

path, uid, state_dir, fingerprint = sys.argv[1:]
parent = os.lstat(os.path.dirname(path))
assert stat.S_ISDIR(parent.st_mode) and not stat.S_ISLNK(parent.st_mode)
assert parent.st_uid == 0 and parent.st_gid == 0 and stat.S_IMODE(parent.st_mode) == 0o755
info = os.lstat(path)
assert stat.S_ISREG(info.st_mode) and not stat.S_ISLNK(info.st_mode)
assert info.st_uid == 0 and stat.S_IMODE(info.st_mode) == 0o644
with open(path, encoding="utf-8") as stream:
    ownership = json.load(stream)
assert ownership.get("schema_version") == 1
assert ownership.get("owner_uid") == int(uid)
assert ownership.get("state_dir") == state_dir
assert ownership.get("backend") == "rhel"
identity = ownership.get("identity") or {}
assert identity.get("schema_version") == 1
assert identity.get("sha256", "").upper() == fingerprint.upper()
PY
}

validate_nss_ownership() {
  [[ -f "$nss_ownership" && ! -L "$nss_ownership" \
    && ! -e "$nss_transaction" && ! -L "$nss_transaction" \
    && -n "$nss_database" && -n "$nss_prestate_manifest" \
    && -n "$expected_nss_database" ]] || return 1
  python3 - "$nss_ownership" "$(id -u)" "$HOME/.wcf" "$HOME" "$nss_database" \
    "$expected_nss_database" "$nss_prestate_manifest" "$nss_nickname" "$ca_fingerprint" <<'PY'
import json
import os
import stat
import sys

path, uid, state_dir, home, database, expected_database, prestate_path, nickname, fingerprint = sys.argv[1:]
uid = int(uid)
info = os.lstat(path)
assert stat.S_ISREG(info.st_mode) and not stat.S_ISLNK(info.st_mode)
assert info.st_uid == uid and stat.S_IMODE(info.st_mode) == 0o600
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
assert record.get("store_id") == "native"
assert record.get("kind") == "native"
assert record.get("root") == home
assert database == expected_database
assert record.get("database_dir") == database
assert not record.get("revision")
assert record.get("nickname") == nickname
assert (record.get("identity") or {}) == identity

with open(prestate_path, encoding="utf-8") as stream:
    prestate = json.load(stream)
preexisting = {item.get("path") for item in prestate.get("entries", [])}
store_root = os.path.dirname(database)
candidates = {
    store_root: "directory",
    database: "directory",
    os.path.join(database, "cert9.db"): "file",
    os.path.join(database, "key4.db"): "file",
    os.path.join(database, "pkcs11.txt"): "file",
}
expected = {path: kind for path, kind in candidates.items() if path not in preexisting}
created = ownership.get("created_paths") or []
assert isinstance(created, list) and len(created) == len(expected)
assert {item.get("path") for item in created} == set(expected)
for item in created:
    item_path = item.get("path")
    assert item.get("store_id") == "native" and item.get("kind") == "native"
    assert item.get("root") == home and item.get("database_dir") == database
    assert not item.get("revision") and item.get("object_type") == expected[item_path]
    assert item.get("captured") is True
    assert isinstance(item.get("device"), int) and item["device"] > 0
    assert isinstance(item.get("inode"), int) and item["inode"] > 0
    current = os.lstat(item_path)
    assert current.st_uid == uid and current.st_dev == item["device"] and current.st_ino == item["inode"]
    assert stat.S_IMODE(current.st_mode) == item.get("mode")
    assert stat.S_IMODE(current.st_mode) & 0o077 == 0
    if expected[item_path] == "directory":
        assert stat.S_ISDIR(current.st_mode) and not stat.S_ISLNK(current.st_mode)
        assert not item.get("initial_sha256") and not item.get("link_target")
    else:
        assert stat.S_ISREG(current.st_mode) and not stat.S_ISLNK(current.st_mode)
        digest = item.get("initial_sha256", "")
        assert len(digest) == 64 and digest == digest.lower()
        int(digest, 16)
        assert not item.get("link_target")
PY
  nss_db_has_exact_ca
}

assert_routing_environment_exact() {
  local name aggregate
  for name in HTTP_PROXY HTTPS_PROXY http_proxy https_proxy; do
    [[ "$(manager_value "$name" 2>/dev/null || true)" == "$proxy_url" ]] || return 1
  done
  for name in NO_PROXY no_proxy; do
    [[ "$(manager_value "$name" 2>/dev/null || true)" == 'localhost,127.0.0.1,::1' ]] || return 1
  done
  [[ "$(manager_value NODE_EXTRA_CA_CERTS 2>/dev/null || true)" == "$ca_cert" ]] || return 1
  aggregate="$(manager_value SSL_CERT_FILE 2>/dev/null || true)"
  [[ "$aggregate" == "$system_trust_bundle" && -f "$aggregate" ]] || return 1
  [[ "$(manager_value REQUESTS_CA_BUNDLE 2>/dev/null || true)" == "$aggregate" ]] || return 1
  [[ -f "$environment_file" && ! -L "$environment_file" ]] || return 1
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
names = ["HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "NO_PROXY", "no_proxy",
         "NODE_EXTRA_CA_CERTS", "REQUESTS_CA_BUNDLE", "SSL_CERT_FILE"]
expected = {
    "HTTP_PROXY": proxy, "HTTPS_PROXY": proxy, "http_proxy": proxy, "https_proxy": proxy,
    "NO_PROXY": "localhost,127.0.0.1,::1", "no_proxy": "localhost,127.0.0.1,::1",
    "NODE_EXTRA_CA_CERTS": ca_cert, "REQUESTS_CA_BUNDLE": aggregate, "SSL_CERT_FILE": aggregate,
}
assert len(lines) == len(names)
for line, name in zip(lines, names):
    key, separator, encoded = line.partition("=")
    assert separator and key == name and json.loads(encoded) == expected[name]
PY
  bundle_has_exact_ca "$aggregate" "$ca_fingerprint"
}

assert_nss_product_created_paths_removed() {
  local captured="$evidence_dir/nss-ownership-raw-before-validation.json"
  [[ -e "$captured" ]] || return 0
  python3 - "$captured" <<'PY'
import json
import os
import sys

with open(sys.argv[1], encoding="utf-8") as stream:
    ownership = json.load(stream)
for item in ownership.get("created_paths") or []:
    path = item.get("path")
    assert isinstance(path, str) and path
    assert not os.path.lexists(path), path
PY
}

assert_native_nss_database_clean() {
  local database="$1" name
  [[ -e "$database" || -L "$database" ]] || return 0
  [[ -d "$database" && ! -L "$database" ]] || return 1
  for name in cert9.db key4.db pkcs11.txt; do
    [[ -f "$database/$name" && ! -L "$database/$name" ]] || return 1
  done
  certutil -L -d "sql:$database" >/dev/null 2>&1 || return 1
  if [[ -n "$ca_fingerprint" && -n "$nss_nickname" ]] && \
    nss_database_has_exact_ca "$database" "$nss_nickname" "$ca_fingerprint"; then
    return 1
  fi
  return 0
}

assert_no_trust_residue() {
  [[ ! -e "$system_trust_anchor" && ! -L "$system_trust_anchor" ]] || return 1
  [[ ! -e "$system_trust_ownership" && ! -L "$system_trust_ownership" ]] || return 1
  [[ ! -e "$HOME/.wcf/ca-trust-identity.json" \
    && ! -L "$HOME/.wcf/ca-trust-identity.json" ]] || return 1
  [[ ! -e "$HOME/.wcf/linux-ca-trust-cleanup-required.json" \
    && ! -L "$HOME/.wcf/linux-ca-trust-cleanup-required.json" ]] || return 1
  [[ ! -e "$nss_ownership" && ! -L "$nss_ownership" \
    && ! -e "$nss_transaction" && ! -L "$nss_transaction" ]] || return 1
  assert_nss_product_created_paths_removed || return 1
  assert_native_nss_database_clean "$classic_nss_database" || return 1
  assert_native_nss_database_clean "$xdg_nss_database" || return 1
  if [[ -n "$ca_fingerprint" ]] && bundle_has_exact_ca "$system_trust_bundle" "$ca_fingerprint"; then
    return 1
  fi
  return 0
}

assert_security_clean() {
  local name value mode
  mode="$(kde_mode)"
  [[ "$mode" == "" || "$mode" == "0" ]] || return 1
  [[ -z "$(kde_pac)" ]] || return 1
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

compare_kde_foreign_state() {
  if [[ -e "$kioslaverc" ]]; then
    [[ -f "$kioslaverc" && ! -L "$kioslaverc" ]] || return 1
    cp -- "$kioslaverc" "$kioslaverc_after"
  else
    : >"$kioslaverc_after"
  fi
  python3 - "$kioslaverc_before" "$kioslaverc_after" <<'PY'
import sys

def foreign_lines(path):
    result = []
    in_proxy = False
    for raw in open(path, encoding="utf-8", errors="strict").read().splitlines():
        stripped = raw.strip()
        if stripped.startswith("[") and stripped.endswith("]"):
            in_proxy = stripped == "[Proxy Settings]"
            if in_proxy:
                continue
        if in_proxy and (stripped.startswith("ProxyType=") or stripped.startswith("Proxy Config Script=")):
            continue
        if stripped:
            result.append(raw)
    return result

before = foreign_lines(sys.argv[1])
after = foreign_lines(sys.argv[2])
assert after == before, (before, after)
PY
}

restore_hosts_exact() {
  ((hosts_installed == 1)) || return 0
  if sudo -n cmp -s -- /etc/hosts "$hosts_candidate"; then
    sudo -n cp --preserve=mode,ownership,timestamps -- "$hosts_backup" /etc/hosts || return 1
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

remove_owned_tree() {
  local path="$1" marker="$2" expected_prefix="$3"
  [[ ! -e "$path" && ! -L "$path" ]] && return 0
  [[ "$path" == "$expected_prefix"* && -d "$path" && ! -L "$path" \
    && -f "$marker" && ! -L "$marker" && "$(cat "$marker")" == "$run_token" ]] || return 1
  rm -rf -- "$path"
}

candidate_runtime_is_exact() {
  local verification
  [[ -x /usr/bin/wcf-client && ! -L /usr/bin/wcf-client ]] || return 1
  [[ "$(rpm -q --qf '%{NAME} %{VERSION} %{ARCH}' wcf-client 2>/dev/null)" == \
    "wcf-client $expected_version aarch64" ]] || return 1
  [[ "$(rpm -qf --qf '%{NAME}' /usr/bin/wcf-client 2>/dev/null)" == "wcf-client" ]] || return 1
  verification="$(rpm -V wcf-client 2>/dev/null)" || return 1
  [[ -z "$verification" ]]
}

run_policy_traffic() {
  local traffic_unit="wcf-linux-fedora-traffic-$run_token.service"
  systemd-run --user --wait --pipe --collect --quiet --property=UMask=0077 \
    --unit "$traffic_unit" \
    /usr/bin/python3 "$traffic_helper" --dashboard "$dashboard_url" \
    --ai-url 'https://claude.ai/v1/messages' --expected-proxy "$proxy_url" \
    --corpus "$corpus_file" --policy-cache "$policy_cache" \
    --upstream-hits "$upstream_hits" --output "$traffic_report"
  json_field_equals "$traffic_report" ok true || return 1

  for _attempt in $(seq 1 100); do
    curl --noproxy '*' --silent --show-error --fail --max-time 3 \
      "$gateway_url/report" >"$gateway_report" || true
    if python3 - "$traffic_report" "$gateway_report" <<'PY'
import json
import sys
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

  python3 - "$traffic_report" "$gateway_report" "$corpus_file" \
    "$expected_version" "$expected_build" <<'PY'
import json
import sys

traffic = json.load(open(sys.argv[1], encoding="utf-8"))
gateway = json.load(open(sys.argv[2], encoding="utf-8"))
corpus = json.load(open(sys.argv[3], encoding="utf-8"))
expected_version, expected_build = sys.argv[4:]
results = traffic.get("results", [])
events = gateway.get("usage_events", [])
assert traffic.get("ok") is True
assert len(corpus) == 51 and len(results) == 2 * len(corpus) + 19
assert len(events) == len(results), (len(events), len(results))
scenario = gateway.get("scenarios", {}).get("smoke-new-app", {})
assert scenario.get("attempts") == 1 and scenario.get("unique_device_ids") == 1
assert scenario.get("client_versions") == [expected_version]
assert scenario.get("client_builds") == [expected_build]
seen = set()
results_by_request = {item.get("request_id"): item for item in results}
assert None not in results_by_request and "" not in results_by_request
assert len(results_by_request) == len(results)
for event in events:
    assert event.get("usage_schema_version") == 2
    assert event.get("source") == "linux"
    assert event.get("version") == expected_version
    assert event.get("host") == "claude.ai" and event.get("path") == "/v1/messages"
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
  local phase_unit="wcf-linux-fedora-policy-phases-$run_token.service"

  systemd-run --user --wait --pipe --collect --quiet --property=UMask=0077 \
    --unit "$phase_unit" \
    /usr/bin/python3 "$policy_phase_helper" --dashboard "$dashboard_url" \
    --gateway-url "$gateway_url" --listed-url 'https://claude.ai/v1/messages' \
    --expected-proxy "$proxy_url" --expected-version "$expected_version" \
    --client-config "$client_config" --policy-cache "$policy_cache" \
    --corpus "$corpus_file" --upstream-hits "$upstream_hits" --output "$report"
  json_field_equals "$report" ok true || return 1

  curl --noproxy '*' --silent --show-error --fail --max-time 3 \
    "$gateway_url/report" >"$phase_gateway_report" || return 1
  python3 - "$report" "$phase_gateway_report" "$expected_version" <<'PY'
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
  local phase_unit="wcf-linux-fedora-role-routing-$run_token.service"

  systemd-run --user --wait --pipe --collect --quiet --property=UMask=0077 \
    --unit "$phase_unit" \
    /usr/bin/python3 "$role_routing_phase_helper" --dashboard "$dashboard_url" \
    --gateway-url "$gateway_url" --listed-url 'https://claude.ai/v1/messages' \
    --unlisted-url 'https://unlisted-ai.test' --excluded-url 'https://excluded-ai.test' \
    --expected-proxy "$proxy_url" \
    --expected-version "$expected_version" --client-config "$client_config" \
    --policy-cache "$policy_cache" --quota-state "$HOME/.wcf/quota-state.json" \
    --upstream-hits "$upstream_hits" --output "$report"
  json_field_equals "$report" ok true || return 1

  curl --noproxy '*' --silent --show-error --fail --max-time 3 \
    "$gateway_url/report" >"$phase_gateway_report" || return 1
  python3 - "$report" "$phase_gateway_report" "$expected_version" <<'PY'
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
  local report="$update_evidence/result.json" future_version
  local artifact_name="wcf-client-linux-arm64.rpm" expected_hash expected_size

  future_version="$(python3 - "$expected_version" <<'PY'
import sys
major, minor, patch = map(int, sys.argv[1].split("."))
print(f"{major}.{minor}.{patch + 1}")
PY
)" || return 1
  expected_hash="$(sha256sum "$candidate_package" | awk '{print $1}')"
  expected_size="$(stat -c %s -- "$candidate_package")"
  [[ -x "$chromium_binary" && ! -e "$update_evidence" && ! -L "$update_evidence" \
    && ! -e "$update_browser_root" && ! -L "$update_browser_root" ]] || return 1
  mkdir -m 0700 -- "$update_browser_root" || return 1
  [[ -d "$update_browser_root" && ! -L "$update_browser_root" \
    && "$(stat -c %u -- "$update_browser_root")" == "$(id -u)" \
    && "$(stat -c %a -- "$update_browser_root")" == 700 ]] || return 1
  find "$update_browser_root" -mindepth 1 -maxdepth 1 -print -quit | grep -q . && return 1
  pgrep -u "$(id -u)" -f '(^|[ /])(chromium|chromium-browser)([ /]|$)' >/dev/null 2>&1 && return 1

  WCF_LINUX_UPDATE_QUALIFICATION_DISPOSABLE=1 "$native_update_qualification_helper" \
    --distro fedora --artifact "$candidate_package" --artifact-name "$artifact_name" \
    --current-version "$expected_version" --future-version "$future_version" \
    --dashboard-url "$dashboard_url" --browser-executable "$chromium_binary" \
    --browser-root "$update_browser_root" --evidence-dir "$update_evidence" || return 1

  python3 - "$report" "$expected_version" "$future_version" "$artifact_name" \
    "$expected_hash" "$expected_size" <<'PY'
import json
import sys

report = json.load(open(sys.argv[1], encoding="utf-8"))
current, future, artifact_name, digest, size = sys.argv[2:]
assert report.get("ok") is True
assert report.get("qualification_contract") == "linux_native_notify_only_updater_v1"
assert report.get("distro") == "fedora" and report.get("release_arch") == "arm64"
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
  [[ "$(/usr/bin/wcf-client --version)" == "wcf-client $expected_version" ]] || return 1
  wait_for_dashboard_state ready || return 1
  assert_routing_environment_exact || return 1
  validate_nss_ownership || return 1
  validate_system_trust_ownership || return 1
  pgrep -u "$(id -u)" -f '(^|[ /])(chromium|chromium-browser)([ /]|$)' >/dev/null 2>&1 && return 1
  native_update_future_version="$future_version"
  native_update_artifact_sha256="$expected_hash"
}

wait_for_activity() {
  local marker="$1" expected_rule="${2:-}"
  local output="$evidence_dir/activity-$marker.json"
  local requests_file="$work_dir/recent-requests.json"
  for _attempt in $(seq 1 100); do
    dashboard_get /api/requests "$requests_file" || true
    if python3 - "$requests_file" "$marker" "$policy_cache" "$expected_rule" <<'PY'
import json
import sys
try:
    entries = json.load(open(sys.argv[1], encoding="utf-8"))
    cache = json.load(open(sys.argv[3], encoding="utf-8"))
except Exception:
    raise SystemExit(1)
marker = sys.argv[2]
expected_rule = sys.argv[4]
matches = [entry for entry in entries if entry.get("host") == "claude.ai"
           and (marker in entry.get("path", "") or marker in entry.get("user_prompt", ""))]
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
      cp -- "$requests_file" "$output"
      return 0
    fi
    sleep_briefly
  done
  return 1
}

wait_for_gateway_activity() {
  local marker="$1"
  local output="$evidence_dir/gateway-activity-$marker.json"
  for _attempt in $(seq 1 100); do
    curl --noproxy '*' --silent --show-error --fail --max-time 3 \
      "$gateway_url/report" >"$work_dir/gateway-activity.json" || true
    if python3 - "$work_dir/gateway-activity.json" "$marker" "$expected_version" "$policy_cache" <<'PY'
import json
import sys
try:
    report = json.load(open(sys.argv[1], encoding="utf-8"))
    cache = json.load(open(sys.argv[4], encoding="utf-8"))
except Exception:
    raise SystemExit(1)
marker, version = sys.argv[2:4]
matches = [event for event in report.get("usage_events", [])
           if event.get("host") == "claude.ai"
           and (marker in event.get("path", "") or marker in event.get("user_prompt", ""))]
if len(matches) != 1:
    raise SystemExit(1)
event = matches[0]
bundle = cache.get("bundle") or {}
application = bundle.get("application_policy") or {}
proof = event.get("evidence_proof") or {}
assert event.get("usage_schema_version") == 2
assert event.get("source") == "linux"
assert event.get("version") == version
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
      cp -- "$work_dir/gateway-activity.json" "$output"
      return 0
    fi
    sleep_briefly
  done
  return 1
}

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
    pgrep -u "$(id -u)" -f '(^|/)(chromium|chromium-browser)( |$)' >/dev/null 2>&1 || return 0
    sleep_briefly
  done
  for profile_pid in "${profile_pids[@]}"; do
    [[ "$profile_pid" =~ ^[0-9]+$ && "$profile_pid" != "$$" ]] || continue
    kill -KILL "$profile_pid" 2>/dev/null || true
  done
  for _attempt in $(seq 1 30); do
    pgrep -u "$(id -u)" -f '(^|/)(chromium|chromium-browser)( |$)' >/dev/null 2>&1 || return 0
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
  local owner="$profile/.wcf-linux-fedora-smoke-owner"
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
    # The owned profile is credential-free and removed below. Avoid a KWallet
    # prompt blocking navigation in this deterministic browser lane.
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
  printf 'mode=headed\nexecutable=%s\nprofile_label=%s\nurl=%s\n' \
    "$chromium_binary" "$label" "$url" >"$evidence_dir/headed-$label-command.txt"
  env -u HTTP_PROXY -u HTTPS_PROXY -u http_proxy -u https_proxy -u ALL_PROXY -u all_proxy \
    -u NO_PROXY -u no_proxy -u SSL_CERT_FILE -u REQUESTS_CA_BUNDLE -u NODE_EXTRA_CA_CERTS \
    "$chromium_binary" "${browser_args[@]}" >"$stdout_log" 2>"$stderr_log" &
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
assert sys.argv[2] in raw, "KDE PAC URL is absent from headed Chromium NetLog"
assert sys.argv[3].removeprefix("http://") in raw, "WCF proxy is absent from headed Chromium NetLog"
assert sys.argv[4] in raw, "target URL is absent from headed Chromium NetLog"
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
  local number="$1" marker="fedora-browser-profile-$1"
  local profile="$browser_root/profile-$number" netlog="$browser_root/profile-$number/netlog.json"
  local dom="$evidence_dir/chromium-$number.dom.html"
  mkdir -p -- "$profile"
  printf '%s\n' "$run_token" >"$profile/.wcf-linux-fedora-smoke-owner"
  printf '%s\n' \
    "$chromium_binary --headless=new --password-store=basic --user-data-dir=$profile --log-net-log=$netlog" \
    "https://claude.ai/$marker" >"$evidence_dir/chromium-$number-command.txt"
  env -u HTTP_PROXY -u HTTPS_PROXY -u http_proxy -u https_proxy -u ALL_PROXY -u all_proxy \
    -u NO_PROXY -u no_proxy -u SSL_CERT_FILE -u REQUESTS_CA_BUNDLE -u NODE_EXTRA_CA_CERTS \
    timeout --signal=TERM --kill-after=3s 30s "$chromium_binary" \
    --headless=new --password-store=basic --disable-gpu --disable-background-networking --disable-component-update \
    --disable-default-apps --disable-sync --no-first-run --no-default-browser-check \
    --user-data-dir="$profile" --log-net-log="$netlog" --net-log-capture-mode=Everything \
    --dump-dom "https://claude.ai/$marker" >"$dom" \
    2>"$evidence_dir/chromium-$number.stderr.log"
  [[ -s "$netlog" && -s "$dom" ]] || return 1
  cp -- "$netlog" "$evidence_dir/chromium-$number-netlog.json"
  grep -Fq 'WCF Linux browser upstream OK' "$dom" || return 1
  python3 - "$netlog" "$dashboard_url/proxy.pac" "$proxy_url" "$marker" <<'PY'
import sys
raw = open(sys.argv[1], encoding="utf-8", errors="replace").read()
pac = sys.argv[2]
proxy = sys.argv[3].removeprefix("http://")
marker = sys.argv[4]
assert pac in raw, "KDE PAC URL is absent from native Chromium NetLog"
assert proxy in raw, "WCF proxy is absent from native Chromium NetLog"
assert marker in raw, "target URL is absent from native Chromium NetLog"
PY
  wait_for_activity "$marker" || return 1
  wait_for_gateway_activity "$marker"
}

capture_diagnostics() {
  local phase="${1:-final}"
  systemctl --user status wcf-client.service --no-pager >"$evidence_dir/service-status-$phase.txt" 2>&1 || true
  journalctl --user -u wcf-client.service --no-pager >"$evidence_dir/client-journal-$phase.log" 2>&1 || true
  sudo -n journalctl -u "$upstream_unit" --no-pager >"$evidence_dir/upstream-journal-$phase.log" 2>&1 || true
  systemctl --user show-environment >"$evidence_dir/systemd-user-environment-$phase.txt" 2>&1 || true
  rpm -q wcf-client >"$evidence_dir/rpm-installed-$phase.txt" 2>&1 || true
  {
    printf 'desktop=%s\n' "$desktop"
    printf 'mode=%s\n' "$(kde_mode 2>/dev/null || true)"
    printf 'pac=%s\n' "$(kde_pac 2>/dev/null || true)"
    printf 'selinux=%s\n' "$(getenforce 2>/dev/null || true)"
  } >"$evidence_dir/kde-routing-$phase.txt"
  printf 'package_installed=%s\nservice_installed=%s\nsecurity_cleanup_verified=%s\n' \
    "$package_installed" "$service_installed" "$security_cleanup_verified" \
    >"$evidence_dir/smoke-state-$phase.txt"
}

on_exit() {
  local original_status=$?
  trap - EXIT
  set +e
  stop_headed_browser || cleanup_failure=1
  capture_diagnostics final
  stop_gateway

  if ((post_removal_nss_root_created == 1)); then
    remove_owned_tree "$classic_nss_root" "$classic_nss_root/.wcf-linux-fedora-smoke-owner" \
      "$classic_nss_root" || cleanup_failure=1
    post_removal_nss_root_created=0
  fi

  if ((package_install_attempted == 1)) && rpm -q wcf-client >/dev/null 2>&1; then
    package_installed=1
  fi
  if ((package_install_attempted == 1)) && rpm -q wcf-client >/dev/null 2>&1 && \
    ! candidate_runtime_is_exact; then
    cleanup_failure=1
  elif ((package_install_attempted == 1)) && candidate_runtime_is_exact; then
    if ((routing_attempted == 1)) && refresh_csrf >/dev/null 2>&1; then
      dashboard_post /api/proxy-env '{"enable":false}' "$work_dir/trap-disable.json" >/dev/null 2>&1 || true
    fi
    if [[ -e "$user_unit" ]] || systemctl --user is-active --quiet wcf-client.service; then
      /usr/bin/wcf-client --remove >"$evidence_dir/trap-service-remove.stdout.log" \
        2>"$evidence_dir/trap-service-remove.stderr.log" || cleanup_failure=1
      service_installed=0
    fi
    if [[ -e "$HOME/.wcf/client-config.json" ]]; then
      /usr/bin/wcf-client --uninstall-cleanup >"$evidence_dir/trap-uninstall-cleanup.stdout.log" \
        2>"$evidence_dir/trap-uninstall-cleanup.stderr.log" || cleanup_failure=1
    fi
  fi
  if assert_security_clean; then
    security_cleanup_verified=1
    routing_attempted=0
  else
    cleanup_failure=1
  fi
  if ((package_install_attempted == 1)); then
    cleanup_runtime_residue_exact || cleanup_failure=1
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
  if ((browser_root_created == 1)); then
    remove_owned_tree "$browser_root" "$browser_root/.wcf-linux-fedora-smoke-owner" \
      "$HOME/wcf-linux-fedora-smoke-browser-" || cleanup_failure=1
    browser_root_created=0
  fi
  if ! systemctl --user is-active --quiet wcf-client.service; then
    restore_native_nss_state || cleanup_failure=1
  else
    cleanup_failure=1
  fi
  if ((kde_snapshot_captured == 1)); then
    compare_kde_foreign_state || cleanup_failure=1
  fi

  if ((package_installed == 1 && security_cleanup_verified == 1 && cleanup_failure == 0)); then
    sudo -n dnf -y remove --no-autoremove wcf-client >"$evidence_dir/trap-dnf-remove.stdout.log" \
      2>"$evidence_dir/trap-dnf-remove.stderr.log" || cleanup_failure=1
    rpm -q wcf-client >/dev/null 2>&1 && cleanup_failure=1
    [[ ! -e "$HOME/.wcf" && ! -L "$HOME/.wcf" ]] || cleanup_failure=1
    package_installed=0
  fi
  if ((package_install_attempted == 1)) && ! rpm -q wcf-client >/dev/null 2>&1; then
    assert_package_payload_absent || cleanup_failure=1
  fi
  if ((cleanup_failure == 0)); then
    remove_owned_tree "$work_dir" "$work_dir/.wcf-linux-fedora-smoke-owner" \
      "/tmp/wcf-linux-fedora-smoke." || cleanup_failure=1
  fi
  assert_evidence_permissions || cleanup_failure=1

  if ((cleanup_failure == 1)); then
    printf 'Security/test-state cleanup was not exact. Recovery evidence, NSS snapshot %s, and any required client binary were preserved.\n' "$work_dir" \
      | tee "$evidence_dir/SECURITY-CLEANUP-FAILED.txt" >&2
    exit 1
  fi
  exit "$original_status"
}
trap on_exit EXIT

log_step 'Preflight: validating RPM, Fedora, KDE, SELinux, and exact clean state'
rpm -qp --qf '%{NAME}\n' "$candidate_package" | grep -Fxq wcf-client || \
  die 'candidate RPM package name is not wcf-client'
[[ "$(rpm -qp --qf '%{ARCH}' "$candidate_package")" == "aarch64" ]] || \
  die 'candidate RPM architecture is not aarch64'
[[ "$(rpm -qp --qf '%{VERSION}' "$candidate_package")" == "$expected_version" ]] || \
  die 'candidate RPM version does not match the expected client version'
rpm -qp --qf '%{NAME} %{VERSION}-%{RELEASE} %{ARCH}\n' "$candidate_package" \
  >"$evidence_dir/rpm-metadata.txt"
rpm -qp --requires "$candidate_package" | sort -u >"$evidence_dir/rpm-requires.txt"
for dependency in systemd ca-certificates polkit nss-tools xdg-utils; do
  grep -Fxq "$dependency" "$evidence_dir/rpm-requires.txt" || \
    die "candidate RPM is missing dependency: $dependency"
done
rpm -qp --scripts "$candidate_package" >"$evidence_dir/rpm-scripts.txt"
python3 "$script_dir/linux-package-reload-smoke.py" --rpm-package "$candidate_package" \
  >"$evidence_dir/rpm-reload-validation.txt" || die 'candidate RPM contains unapproved lifecycle scripts'
rpm -qpl "$candidate_package" | sort >"$evidence_dir/rpm-payload.txt"
python3 - "$evidence_dir/rpm-payload.txt" <<'PY'
import sys
actual = set(open(sys.argv[1], encoding="utf-8").read().splitlines())
expected = {
    "/usr/bin/wcf-client",
    "/usr/lib/systemd/user/wcf-client.service",
    "/usr/share/applications/wcf-client.desktop",
    "/usr/share/doc/wcf-client",
    "/usr/share/doc/wcf-client/README.Linux",
}
assert actual == expected, (actual, expected)
PY
input_files=("$candidate_package" "$gateway_binary" "$corpus_file")
qa_helpers=("$traffic_helper" "$policy_phase_helper" "$role_routing_phase_helper" \
  "$native_update_qualification_helper" "$upstream_helper" "$browser_cdp_helper" \
  "$browser_cdp_support")
if [[ -n "$extension_zip" ]]; then
  input_files+=("$extension_zip")
  qa_helpers+=("$extension_smoke_helper")
fi
file "${input_files[@]}" "$chromium_binary" >"$evidence_dir/input-file-types.txt"
gateway_description="$(file -b -- "$gateway_binary")"
[[ "$gateway_description" == ELF\ 64-bit* && "$gateway_description" == *'ARM aarch64'* ]] || \
  die 'gateway is not an ARM64 ELF executable'
sha256sum "${input_files[@]}" >"$evidence_dir/input-sha256.txt"
sha256sum "${qa_helpers[@]}" >"$evidence_dir/qa-helper-sha256.txt"
python3 - "$corpus_file" <<'PY'
import json
import sys
corpus = json.load(open(sys.argv[1], encoding="utf-8"))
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
rpm -qa --qf '%{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}\n' | sort \
  >"$evidence_dir/rpm-packages-before.txt"

rpm -q wcf-client >/dev/null 2>&1 && die 'wcf-client is already installed'
for payload_path in "${package_payload_paths[@]}"; do
  [[ ! -e "$payload_path" && ! -L "$payload_path" ]] || \
    die "pre-existing candidate package payload exists: $payload_path"
done
[[ ! -e "$HOME/.wcf" && ! -L "$HOME/.wcf" ]] || die "pre-existing WCF state exists: $HOME/.wcf"
[[ ! -e "$environment_file" && ! -L "$environment_file" ]] || die 'WCF environment file already exists'
[[ ! -e "$user_unit" && ! -L "$user_unit" ]] || die 'WCF user unit already exists'
systemctl --user is-active --quiet wcf-client.service && die 'wcf-client user service is already active'
systemctl --user is-enabled --quiet wcf-client.service 2>/dev/null && die 'wcf-client user service is already enabled'
[[ ! -e "$system_trust_anchor" && ! -L "$system_trust_anchor" ]] || die 'WCF RHEL trust anchor already exists'
[[ ! -e "$system_trust_ownership" && ! -L "$system_trust_ownership" ]] || \
  die 'WCF protected trust ownership already exists'
[[ ! -e "$browser_root" && ! -L "$browser_root" ]] || die 'test browser root already exists'
[[ "$(privileged_path_state "$polkit_rule")" == absent ]] || \
  die 'test polkit rule already exists or its privileged state could not be inspected'
pgrep -u "$(id -u)" -f '(^|/)(chromium|chromium-browser)( |$)' >/dev/null 2>&1 && \
  die 'Chromium is already running'
for smoke_host in claude.ai unlisted-ai.test excluded-ai.test; do
  awk -v wanted="$smoke_host" \
    '!/^[[:space:]]*#/ {for (i=2;i<=NF;i++) if ($i==wanted) found=1} END {exit found?0:1}' \
    /etc/hosts && die "/etc/hosts already contains $smoke_host"
done
for port in 443 8400 8401 18431; do
  port_is_listening "$port" && die "TCP port $port is already listening"
done
for name in HTTP_PROXY HTTPS_PROXY http_proxy https_proxy NO_PROXY no_proxy ALL_PROXY all_proxy \
  NODE_EXTRA_CA_CERTS REQUESTS_CA_BUNDLE SSL_CERT_FILE WCF_DISABLE_UPDATE_CHECK; do
  [[ -z "${!name:-}" ]] || die "inherited foreign environment value exists: $name"
  [[ -z "$(manager_value "$name" 2>/dev/null || true)" ]] || \
    die "systemd user environment already owns $name"
done
manager_desktop="$(manager_value XDG_CURRENT_DESKTOP 2>/dev/null || true):$(manager_value DESKTOP_SESSION 2>/dev/null || true)"
[[ "${manager_desktop,,}" == *kde* || "${manager_desktop,,}" == *plasma* ]] || \
  die "systemd user manager does not identify KDE Plasma (detected $manager_desktop)"
[[ "${manager_desktop,,}" != *gnome* && "${manager_desktop,,}" != *unity* \
  && "${manager_desktop,,}" != *cinnamon* ]] || \
  die "systemd user manager desktop is ambiguous (detected $manager_desktop)"
[[ "$(manager_value KDE_SESSION_VERSION 2>/dev/null || true)" == "$kde_session_version" ]] || \
  die 'systemd user manager KDE_SESSION_VERSION does not match the test process'
[[ -n "$(manager_value DBUS_SESSION_BUS_ADDRESS 2>/dev/null || true)" ]] || \
  die 'systemd user manager lacks its DBus session address'
kde_initial_mode="$(kde_mode)"
[[ "$kde_initial_mode" == "" || "$kde_initial_mode" == "0" ]] || \
  die "KDE proxy mode is not clean: $kde_initial_mode"
[[ -z "$(kde_pac)" ]] || die 'KDE already has a PAC URL'
if [[ -e "$kioslaverc" ]]; then
  [[ -f "$kioslaverc" && ! -L "$kioslaverc" && -O "$kioslaverc" ]] || \
    die 'existing kioslaverc is not a current-user regular file'
  cp -- "$kioslaverc" "$kioslaverc_before"
else
  : >"$kioslaverc_before"
fi
kde_snapshot_captured=1
snapshot_native_nss_state || die 'native Chromium NSS prestate could not be safely snapshotted'
assert_no_trust_residue || die 'pre-existing WCF trust residue exists'
sudo -n cp --preserve=mode,ownership,timestamps -- /etc/hosts "$hosts_backup"
sha256sum "$hosts_backup" >"$evidence_dir/hosts-before.sha256"
sudo -n stat -c '%u %g %a %y %C' /etc/hosts >"$evidence_dir/hosts-before.stat"

log_step 'Installing the candidate RPM through dnf and proving inert package lifecycle'
package_install_attempted=1
sudo -n dnf -y --disablerepo='*' install "$candidate_package" >"$evidence_dir/dnf-install.stdout.log" \
  2>"$evidence_dir/dnf-install.stderr.log"
package_installed=1
rpm -q --qf '%{NAME} %{VERSION}-%{RELEASE} %{ARCH}\n' wcf-client >"$evidence_dir/rpm-installed.txt"
[[ -x /usr/bin/wcf-client && ! -L /usr/bin/wcf-client ]] || die 'RPM did not install a real client binary'
[[ "$(/usr/bin/wcf-client --version)" == "wcf-client $expected_version" ]] || \
  die 'installed client reports the wrong version'
binary_description="$(file -b -- /usr/bin/wcf-client)"
[[ "$binary_description" == ELF\ 64-bit* && "$binary_description" == *'ARM aarch64'* \
  && "$binary_description" == *'statically linked'* ]] || die 'installed binary is not static ARM64 ELF'
python3 - /usr/bin/wcf-client <<'PY'
import os
import stat
import sys
info = os.lstat(sys.argv[1])
assert stat.S_ISREG(info.st_mode) and not stat.S_ISLNK(info.st_mode)
assert info.st_uid == 0 and info.st_gid == 0 and stat.S_IMODE(info.st_mode) == 0o755
PY
for dependency in systemd ca-certificates polkit nss-tools xdg-utils; do
  rpm -q "$dependency" >/dev/null 2>&1 || die "installed dependency is unavailable: $dependency"
done
rpm -V wcf-client >"$evidence_dir/rpm-verify-after-install.txt"
[[ ! -s "$evidence_dir/rpm-verify-after-install.txt" ]] || die 'installed RPM payload failed verification'
rpm -q --scripts wcf-client >"$evidence_dir/rpm-installed-scripts.txt"
[[ ! -s "$evidence_dir/rpm-installed-scripts.txt" ]] || die 'installed RPM unexpectedly has lifecycle scripts'
[[ "$(rpm -qf --qf '%{NAME}\n' /usr/share/doc/wcf-client)" == wcf-client ]] || \
  die 'installed RPM does not own its package-specific documentation directory'
[[ ! -e "$HOME/.wcf" && ! -L "$HOME/.wcf" \
  && ! -e "$user_unit" && ! -L "$user_unit" \
  && ! -e "$environment_file" && ! -L "$environment_file" ]] || \
  die 'RPM install unexpectedly mutated per-user client state'
[[ "$(kde_mode)" == "$kde_initial_mode" && -z "$(kde_pac)" ]] || \
  die 'RPM install unexpectedly changed KDE routing'
assert_no_trust_residue || die 'RPM install unexpectedly changed trust state'
systemctl --user is-active --quiet wcf-client.service && die 'RPM install unexpectedly started the service'
sudo -n ls -lZ /usr/bin/wcf-client /usr/lib/systemd/user/wcf-client.service \
  >"$evidence_dir/selinux-package-contexts.txt"
[[ "$(getenforce)" == "Enforcing" ]] || die 'SELinux left Enforcing mode during package install'

log_step 'Installing the exact disposable-VM polkit authorization'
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
[[ "$(privileged_path_state "$polkit_rule")" == exists ]] || \
  die 'installed polkit rule state could not be verified'
sudo -n cmp -s -- "$polkit_rule" "$work_dir/polkit.rules" || die 'polkit rule install was not exact'

log_step 'Starting the strict current gateway, enrolling, and installing the systemd user service'
start_gateway || die 'strict enrollment gateway did not become ready'
WCF_DISABLE_UPDATE_CHECK=1 /usr/bin/wcf-client --enroll-only \
  --tenant-url "$gateway_url" --app-id smoke-new-app \
  >"$evidence_dir/enroll.stdout.log" 2>"$evidence_dir/enroll.stderr.log"
[[ -s "$HOME/.wcf/client-config.json" ]] || die 'enrollment did not persist client configuration'
systemctl --user set-environment WCF_DISABLE_UPDATE_CHECK=1
manager_update_env_set=1
/usr/bin/wcf-client --install >"$evidence_dir/service-install.stdout.log" \
  2>"$evidence_dir/service-install.stderr.log"
service_installed=1
systemctl --user is-active --quiet wcf-client.service || die 'installed user service is not active'
systemctl --user is-enabled --quiet wcf-client.service || die 'installed user service is not enabled'
[[ -f "$user_unit" && ! -L "$user_unit" ]] || die 'managed user unit is missing'
python3 - "$user_unit" "$(id -u)" <<'PY'
import os
import stat
import sys
path, uid = sys.argv[1], int(sys.argv[2])
info = os.lstat(path)
assert stat.S_ISREG(info.st_mode) and not stat.S_ISLNK(info.st_mode)
assert info.st_uid == uid and stat.S_IMODE(info.st_mode) == 0o600
payload = open(path, encoding="utf-8").read()
assert payload.startswith("# Managed by WebCook Firewall. Do not edit.\n[Unit]\n")
assert '\nExecStart="/usr/bin/wcf-client"\n' in payload
PY
systemctl --user show wcf-client.service --property=LoadState --property=ActiveState \
  --property=UnitFileState --property=MainPID --property=InvocationID --property=FragmentPath \
  >"$evidence_dir/service-runtime-installed.txt"
wait_for_dashboard_state policy || die 'client did not accept current signed gateway policy'
wait_for_dashboard_state untrusted || \
  die 'fresh Linux service startup did not remain inactive and untrusted before explicit Enable'
cp -- "$evidence_dir/status-untrusted.json" "$evidence_dir/status-untrusted-install.json"
assert_security_clean || \
  die 'fresh Linux service startup created routing, trust, or environment residue before explicit Enable'
json_field_equals "$status_file" version "$expected_version" || die 'dashboard reports the wrong client version'
assert_background_service_autolaunch_suppressed candidate-install || \
  die 'candidate install service invocation auto-launched Chromium or omitted exact suppression evidence'
background_service_autolaunch_checks=$((background_service_autolaunch_checks + 1))
[[ -s "$policy_cache" && -s "$ca_cert" && -s "$ca_key" ]] || die 'policy cache or local CA pair is missing'
ca_fingerprint="$(openssl x509 -in "$ca_cert" -noout -fingerprint -sha256 | tr -d ':' | cut -d= -f2)"
ca_fingerprint="${ca_fingerprint^^}"
[[ -n "$ca_fingerprint" ]] || die 'could not determine WCF CA fingerprint'
nss_nickname="WebCook Firewall CA [$ca_fingerprint]"
printf '%s\n' "$ca_fingerprint" >"$evidence_dir/wcf-ca-sha256.txt"
python3 - "$policy_cache" "$corpus_file" "$evidence_dir/policy-capability-summary.json" <<'PY'
import json
import sys
cache = json.load(open(sys.argv[1], encoding="utf-8"))
corpus = json.load(open(sys.argv[2], encoding="utf-8"))
bundle = cache.get("bundle") or {}
managed = bundle.get("managed_rules") or []
custom = bundle.get("custom_rules") or []
assert bundle.get("schema_version") == 2
assert len(corpus) == 51 and {item["id"] for item in corpus} == {item["id"] for item in managed}
assert len(custom) == 6
assert all(rule.get("status") == "active" and rule.get("priority", 0) > 0 for rule in managed + custom)
assert all(rule.get("override_locked") is False for rule in managed)
assert all(rule.get("configured_action") in ("monitor", "block") for rule in managed + custom)
proof = bundle.get("evidence_proof") or {}
assert proof.get("version") == "1" and proof.get("key_id") and proof.get("signature")
summary = {
    "schema_version": bundle["schema_version"],
    "policy_version": bundle.get("policy_version"),
    "bundle_version": bundle.get("bundle_version"),
    "managed_rules": len(managed),
    "custom_rules": len(custom),
    "positive_priorities": True,
    "admin_overrides_unlocked": True,
    "signed_evidence": True,
}
with open(sys.argv[3], "w", encoding="utf-8") as stream:
    json.dump(summary, stream, indent=2, sort_keys=True)
    stream.write("\n")
PY

log_step 'Creating deterministic AI TLS upstream and exact listed/unlisted hosts mapping'
openssl req -new -newkey rsa:2048 -nodes -sha256 -subj '/CN=claude.ai' \
  -keyout "$work_dir/claude-upstream.key" -out "$work_dir/claude-upstream.csr" \
  >"$evidence_dir/openssl-leaf.stdout.log" 2>"$evidence_dir/openssl-leaf.stderr.log"
cat >"$work_dir/claude-upstream.ext" <<'EOF'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=DNS:claude.ai,DNS:unlisted-ai.test,DNS:excluded-ai.test
EOF
openssl x509 -req -sha256 -days 2 -set_serial 0x5743464645444f52 \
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
# WCF_LINUX_FEDORA_SMOKE_BEGIN_$run_token
127.0.0.1 claude.ai unlisted-ai.test excluded-ai.test
# WCF_LINUX_FEDORA_SMOKE_END_$run_token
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
wait_for_dashboard_state untrusted || \
  die 'pre-enable fixture setup did not preserve inactive and untrusted routing state'
cp -- "$evidence_dir/status-untrusted.json" "$evidence_dir/status-untrusted-before-enable.json"
assert_security_clean || \
  die 'pre-enable fixture setup created routing, trust, or environment residue'

log_step 'Enabling protection through the CSRF dashboard and validating KDE/RHEL/native NSS state'
routing_attempted=1
enable_code="$(dashboard_post /api/proxy-env '{"enable":true}' "$evidence_dir/routing-enable.json")"
[[ "$enable_code" == "200" ]] || die "routing enable returned HTTP $enable_code"
json_field_equals "$evidence_dir/routing-enable.json" ok true || die 'routing enable did not report success'
wait_for_dashboard_state ready || die 'client never reached exact enforceable routing/trust state'
[[ "$(kde_mode)" == "2" && "$(kde_pac)" == "$dashboard_url/proxy.pac" ]] || \
  die 'KDE kioslaverc does not contain the exact WCF PAC state'
cp -- "$kioslaverc" "$evidence_dir/kioslaverc-enabled"
assert_routing_environment_exact || die 'systemd/environment.d routing or CA bundle is incomplete'
[[ -f "$system_trust_anchor" && ! -L "$system_trust_anchor" ]] || die 'RHEL trust anchor is missing'
anchor_fingerprint="$(openssl x509 -in "$system_trust_anchor" -noout -fingerprint -sha256 | tr -d ':' | cut -d= -f2)"
[[ "${anchor_fingerprint^^}" == "$ca_fingerprint" ]] || die 'RHEL trust anchor identity is wrong'
bundle_has_exact_ca "$system_trust_bundle" "$ca_fingerprint" || die 'update-ca-trust effective bundle lacks exact WCF CA'
validate_system_trust_ownership || die 'protected RHEL trust ownership is not exact'
cp -- "$system_trust_ownership" "$evidence_dir/system-trust-ownership-enabled.json"
capture_nss_diagnostics || die 'native Chromium NSS diagnostics could not be captured'
validate_nss_ownership || die 'native Chromium NSS schema-v2 trust/provenance is not exact'
cp -- "$nss_ownership" "$evidence_dir/nss-ownership-enabled.json"
sudo -n ls -ldZ "$system_trust_anchor" "$system_trust_ownership" \
  >"$evidence_dir/selinux-trust-contexts.txt"
[[ "$(getenforce)" == "Enforcing" ]] || die 'SELinux left Enforcing mode during trust setup'
anchor_hash_before_restart="$(sha256sum "$system_trust_anchor" | awk '{print $1}')"
system_ownership_hash_before_restart="$(sha256sum "$system_trust_ownership" | awk '{print $1}')"
nss_ownership_hash_before_restart="$(sha256sum "$nss_ownership" | awk '{print $1}')"

log_step 'Restarting the installed service and proving durable routing and current gateway policy'
invocation_before="$(systemctl --user show -p InvocationID --value wcf-client.service)"
systemctl --user restart wcf-client.service
wait_for_dashboard_state policy || die 'restarted service did not resynchronize current signed policy'
wait_for_dashboard_state ready || die 'restarted service did not restore exact enforcement readiness'
invocation_after="$(systemctl --user show -p InvocationID --value wcf-client.service)"
[[ -n "$invocation_before" && -n "$invocation_after" && "$invocation_before" != "$invocation_after" ]] || \
  die 'systemd restart did not produce a new service invocation'
assert_background_service_autolaunch_suppressed candidate-restart || \
  die 'candidate restarted service auto-launched Chromium or omitted exact suppression evidence'
background_service_autolaunch_checks=$((background_service_autolaunch_checks + 1))
assert_routing_environment_exact || die 'service restart lost process routing state'
validate_system_trust_ownership || die 'service restart lost distro trust ownership'
validate_nss_ownership || die 'service restart lost native NSS ownership'
[[ "$(sha256sum "$system_trust_anchor" | awk '{print $1}')" == "$anchor_hash_before_restart" ]] || \
  die 'service restart changed the RHEL trust anchor'
[[ "$(sha256sum "$system_trust_ownership" | awk '{print $1}')" == \
  "$system_ownership_hash_before_restart" ]] || die 'service restart changed RHEL trust ownership'
[[ "$(sha256sum "$nss_ownership" | awk '{print $1}')" == "$nss_ownership_hash_before_restart" ]] || \
  die 'service restart changed native Chromium NSS ownership'
printf 'anchor=%s\nsystem_ownership=%s\nnss_ownership=%s\n' \
  "$anchor_hash_before_restart" "$system_ownership_hash_before_restart" \
  "$nss_ownership_hash_before_restart" \
  >"$evidence_dir/protected-restart-trust-sha256.txt"

log_step 'Executing all 51 managed, six custom, exception, baseline, and exact gateway Activity cases'
run_policy_traffic || die 'complete managed/custom traffic and gateway Activity validation failed'

log_step 'Qualifying the exact native notify-only updater and restoring service, environment, package, browser, and Activity state'
mkdir -p -- "$browser_root"
printf '%s\n' "$run_token" >"$browser_root/.wcf-linux-fedora-smoke-owner"
browser_root_created=1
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

log_step 'Proving Python Requests uses the systemd user proxy and aggregate RHEL trust bundle'
cat >"$work_dir/python-requests-smoke.py" <<'PY'
import os
import requests

assert os.environ["https_proxy"] == "http://localhost:8400"
assert os.environ["REQUESTS_CA_BUNDLE"] == os.environ["SSL_CERT_FILE"]
assert os.environ["SSL_CERT_FILE"] == "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem"
assert os.environ["NODE_EXTRA_CA_CERTS"] != os.environ["SSL_CERT_FILE"]
response = requests.get("https://claude.ai/fedora-python-requests", timeout=8)
response.raise_for_status()
assert "WCF Linux browser upstream OK" in response.text
print("fedora-python-requests-proxy-trust=ok")
PY
systemd-run --user --wait --pipe --collect --quiet --property=UMask=0077 \
  --unit "wcf-linux-fedora-requests-$run_token.service" \
  /usr/bin/python3 "$work_dir/python-requests-smoke.py" \
  | tee "$evidence_dir/python-requests-smoke.txt"
wait_for_activity fedora-python-requests || die 'Python Requests did not appear in client Activity'
wait_for_gateway_activity fedora-python-requests || die 'Python Requests did not appear in gateway Activity'

log_step 'Launching two fresh native Chromium profiles with KDE PAC discovery and no proxy override'
[[ -d "$browser_root" && ! -L "$browser_root" \
  && -f "$browser_root/.wcf-linux-fedora-smoke-owner" \
  && ! -L "$browser_root/.wcf-linux-fedora-smoke-owner" ]] || \
  die 'native updater qualification did not preserve the owned browser root'
[[ "$(<"$browser_root/.wcf-linux-fedora-smoke-owner")" == "$run_token" ]] || \
  die 'native updater qualification changed the browser root ownership marker'
run_chromium_profile 1 || die 'first native Chromium profile did not prove KDE PAC, proxy, TLS, and Activity'
run_chromium_profile 2 || die 'second native Chromium profile did not prove KDE PAC, proxy, TLS, and Activity'
pgrep -u "$(id -u)" -f '(^|/)(chromium|chromium-browser)( |$)' >/dev/null 2>&1 && \
  die 'native Chromium remained running after the controlled profiles exited'

log_step 'Qualifying a visible native Chromium window in the logged-in KDE session'
run_headed_browser_qualification success candidate-routing-active \
  'https://claude.ai/fedora-headed-browser-candidate-routing-active' \
  'WCF Linux browser upstream OK' || \
  die 'headed native Chromium did not prove visible-window PAC, proxy, TLS, and body evidence'
wait_for_activity fedora-headed-browser-candidate-routing-active || \
  die 'headed native Chromium request did not appear in client Activity'
wait_for_gateway_activity fedora-headed-browser-candidate-routing-active || \
  die 'headed native Chromium request did not appear in gateway Activity'
headed_success_qualified=true

if [[ -n "$extension_zip" ]]; then
  log_step 'Qualifying the release extension in two fresh native Chromium profiles and after restart'
  if ! "$extension_smoke_helper" \
    --browser-mode native \
    --browser "$chromium_binary" \
    --extension-zip "$extension_zip" \
    --corpus "$corpus_file" \
    --desktop-report "$traffic_report" \
    --evidence-dir "$evidence_dir" \
    --state-parent "$work_dir" \
    --gateway-url "$gateway_url" \
    --app-id smoke-new-app \
    --profile-prefix fedora-extension \
    --expected-version "$expected_extension_version" \
    --page-base-url 'https://claude.ai/extension-e2e' \
    > >(tee "$evidence_dir/fedora-extension-smoke.stdout.log") \
    2> >(tee "$evidence_dir/fedora-extension-smoke.stderr.log" >&2); then
    die 'release extension native Chromium qualification failed'
  fi
  python3 - "$evidence_dir/extension-package.json" \
    "$evidence_dir/fedora-extension-summary.json" \
    "$evidence_dir/fedora-extension-gateway-report.json" \
    "$expected_extension_version" <<'PY'
import json
import sys

package_path, summary_path, report_path, expected_version = sys.argv[1:]
with open(package_path, encoding="utf-8") as stream:
    package = json.load(stream)
with open(summary_path, encoding="utf-8") as stream:
    summary = json.load(stream)
with open(report_path, encoding="utf-8") as stream:
    report = json.load(stream)
assert package.get("ok") is True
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
  if find "$work_dir" -mindepth 1 -maxdepth 1 -name 'wcf-extension-smoke.*' \
      -print -quit | grep -q .; then
    die 'extension qualification retained disposable browser state'
  fi
  pgrep -u "$(id -u)" -f '(^|/)(chromium|chromium-browser)( |$)' >/dev/null 2>&1 && \
    die 'extension qualification left native Chromium running'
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

log_step 'Stopping the gateway, restarting, and proving persisted-LKG offline blocking'
stop_gateway
systemctl --user restart wcf-client.service
wait_for_dashboard_state offline || die 'client did not restore persisted_lkg policy with gateway offline'
offline_before="$(awk 'NF {count++} END {print count+0}' "$upstream_hits")"
cat >"$work_dir/offline-block.py" <<'PY'
import json
import urllib.error
import urllib.request

payload = json.dumps({"model":"claude-wcf-linux-smoke","max_tokens":8,
    "messages":[{"role":"user","content":"wcf-release-smoke-block [wcf-linux-case:fedora-offline-cache]"}]}).encode()
request = urllib.request.Request("https://claude.ai/v1/messages", data=payload,
    headers={"Content-Type":"application/json"}, method="POST")
try:
    urllib.request.urlopen(request, timeout=8)
except urllib.error.HTTPError as error:
    assert error.code == 403
    print("fedora-offline-cache-block=ok")
else:
    raise AssertionError("offline cached policy did not block")
PY
systemd-run --user --wait --pipe --collect --quiet --property=UMask=0077 \
  --unit "wcf-linux-fedora-offline-$run_token.service" \
  /usr/bin/python3 "$work_dir/offline-block.py" | tee "$evidence_dir/offline-cache-block.txt"
offline_after="$(awk 'NF {count++} END {print count+0}' "$upstream_hits")"
[[ "$offline_after" == "$offline_before" ]] || die 'offline blocked request reached upstream'
wait_for_activity fedora-offline-cache release-smoke-block || \
  die 'offline cached-policy block did not appear with exact signed-rule Activity evidence'

log_step 'Disabling through the dashboard and proving exact routing, distro trust, and NSS cleanup'
refresh_csrf || die 'dashboard CSRF session was unavailable after offline restart'
disable_code="$(dashboard_post /api/proxy-env '{"enable":false}' "$evidence_dir/routing-disable.json")"
[[ "$disable_code" == "200" ]] || die "routing disable returned HTTP $disable_code"
wait_for_dashboard_state disabled || die 'dashboard disable did not reach inactive/untrusted state'
assert_security_clean || die 'KDE, systemd, RHEL trust, or native NSS cleanup was not exact'
security_cleanup_verified=1
routing_attempted=0
compare_kde_foreign_state || die 'KDE cleanup changed unrelated kioslaverc state'

log_step 'Proving fresh native Chromium rejects the WCF-signed origin after trust removal'
if ((classic_nss_root_preexisting == 0)); then
  [[ ! -e "$classic_nss_root" && ! -L "$classic_nss_root" ]] || \
    die 'product-created classic NSS root remains before rejection test'
  mkdir -m 0700 -- "$classic_nss_root"
  printf '%s\n' "$run_token" >"$classic_nss_root/.wcf-linux-fedora-smoke-owner"
  post_removal_nss_root_created=1
fi
failure_profile="$browser_root/post-removal"
mkdir -p -- "$failure_profile"
printf '%s\n' "$run_token" >"$failure_profile/.wcf-linux-fedora-smoke-owner"
set +e
env -u HTTP_PROXY -u HTTPS_PROXY -u http_proxy -u https_proxy -u ALL_PROXY -u all_proxy \
  -u NO_PROXY -u no_proxy -u SSL_CERT_FILE -u REQUESTS_CA_BUNDLE -u NODE_EXTRA_CA_CERTS \
  timeout --signal=TERM --kill-after=3s 25s "$chromium_binary" \
  --headless=new --password-store=basic --disable-gpu --disable-background-networking --disable-component-update \
  --disable-default-apps --disable-sync --no-first-run --no-default-browser-check \
  --user-data-dir="$failure_profile" --dump-dom 'https://claude.ai/fedora-post-trust-removal' \
  >"$evidence_dir/chromium-post-removal.dom.html" \
  2>"$evidence_dir/chromium-post-removal.stderr.log"
chromium_failure_status=$?
set -e
if grep -Fq 'WCF Linux browser upstream OK' "$evidence_dir/chromium-post-removal.dom.html"; then
  die 'native Chromium still trusted the removed WCF CA'
fi
if ! grep -Eqi 'ERR_CERT_AUTHORITY_INVALID|net_error -202|privacy error|connection is not private' \
  "$evidence_dir/chromium-post-removal.dom.html" "$evidence_dir/chromium-post-removal.stderr.log"; then
  die "native Chromium failed with status $chromium_failure_status but did not prove certificate rejection"
fi
pgrep -u "$(id -u)" -f '(^|/)(chromium|chromium-browser)( |$)' >/dev/null 2>&1 && \
  die 'native Chromium remained running after certificate rejection test'

log_step 'Proving a visible native Chromium window renders the exact certificate failure after trust removal'
run_headed_browser_qualification certificate-error post-trust-removal \
  'https://claude.ai/fedora-headed-browser-post-trust-removal' \
  'WCF Linux browser upstream OK' || \
  die 'headed native Chromium did not render the exact untrusted-authority failure'
headed_certificate_error_qualified=true
if ((post_removal_nss_root_created == 1)); then
  remove_owned_tree "$classic_nss_root" "$classic_nss_root/.wcf-linux-fedora-smoke-owner" \
    "$classic_nss_root" || die 'post-removal browser NSS root lost its exact test ownership marker'
  post_removal_nss_root_created=0
fi

log_step 'Removing service, product security state, and RPM in the safe documented order'
capture_diagnostics before-removal
/usr/bin/wcf-client --remove >"$evidence_dir/service-remove.stdout.log" \
  2>"$evidence_dir/service-remove.stderr.log"
service_installed=0
[[ ! -e "$user_unit" && ! -L "$user_unit" ]] || die 'service removal retained the managed user unit'
systemctl --user is-active --quiet wcf-client.service && die 'service removal left wcf-client active'
systemctl --user is-enabled --quiet wcf-client.service 2>/dev/null && die 'service removal left wcf-client enabled'
/usr/bin/wcf-client --uninstall-cleanup >"$evidence_dir/uninstall-cleanup.stdout.log" \
  2>"$evidence_dir/uninstall-cleanup.stderr.log"
for sensitive in "$HOME/.wcf/client-config.json" "$policy_cache" "$ca_cert" "$ca_key"; do
  [[ ! -e "$sensitive" && ! -L "$sensitive" ]] || die "uninstall cleanup retained sensitive state: $sensitive"
done
assert_security_clean || die 'security state returned after uninstall cleanup'
cleanup_runtime_residue_exact || die 'unexpected product runtime residue remained'
sudo -n dnf -y remove --no-autoremove wcf-client >"$evidence_dir/dnf-remove.stdout.log" \
  2>"$evidence_dir/dnf-remove.stderr.log"
package_installed=0
rpm -q wcf-client >/dev/null 2>&1 && die 'dnf removal left wcf-client installed'
[[ ! -e "$HOME/.wcf" && ! -L "$HOME/.wcf" ]] || \
  die 'dnf removal recreated WCF runtime state after exact cleanup'
for payload_path in "${package_payload_paths[@]}"; do
  [[ ! -e "$payload_path" && ! -L "$payload_path" ]] || die "dnf removal retained payload: $payload_path"
done
systemctl --user daemon-reload
rpm -qa --qf '%{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}\n' | sort \
  >"$evidence_dir/rpm-packages-after.txt"
cmp -s -- "$evidence_dir/rpm-packages-before.txt" "$evidence_dir/rpm-packages-after.txt" || \
  die 'dnf install/remove changed packages other than the test-owned candidate RPM'

log_step 'Restoring only exact test-owned VM state and writing the qualification result'
sudo -n systemctl stop "$upstream_unit"
sudo -n systemctl reset-failed "$upstream_unit" >/dev/null 2>&1 || true
upstream_active=0
restore_hosts_exact || die '/etc/hosts changed concurrently; refusing non-exact restore'
remove_polkit_exact || die 'polkit rule changed concurrently; refusing non-exact removal'
manager_unset_exact WCF_DISABLE_UPDATE_CHECK 1 || die 'test-owned update environment changed concurrently'
manager_update_env_set=0
remove_owned_tree "$browser_root" "$browser_root/.wcf-linux-fedora-smoke-owner" \
  "$HOME/wcf-linux-fedora-smoke-browser-" || die 'browser profile root lost its exact ownership marker'
browser_root_created=0
restore_native_nss_state || die 'native Chromium NSS prestate was not restored exactly'
sha256sum /etc/hosts >"$evidence_dir/hosts-after.sha256"
sudo -n stat -c '%u %g %a %y %C' /etc/hosts >"$evidence_dir/hosts-after.stat"
hosts_before_hash="$(awk '{print $1}' "$evidence_dir/hosts-before.sha256")"
hosts_after_hash="$(awk '{print $1}' "$evidence_dir/hosts-after.sha256")"
[[ "$hosts_before_hash" == "$hosts_after_hash" ]] || die '/etc/hosts was not restored byte-for-byte'
cmp -s -- "$evidence_dir/hosts-before.stat" "$evidence_dir/hosts-after.stat" || \
  die '/etc/hosts ownership, mode, timestamp, or SELinux context was not restored exactly'
compare_kde_foreign_state || die 'final KDE state changed unrelated kioslaverc content'
kde_snapshot_captured=0
assert_security_clean || die 'final security-state verification failed'
[[ "$(getenforce)" == "Enforcing" ]] || die 'SELinux is not Enforcing at qualification completion'
[[ "$background_service_autolaunch_checks" -eq 2 ]] || \
  die 'background-service browser-autolaunch suppression was not proved for install and restart invocations'
[[ "$native_update_qualified" == true && -n "$native_update_future_version" \
  && "$native_update_artifact_sha256" =~ ^[0-9a-f]{64}$ ]] || \
  die 'native updater qualification evidence was not completed'
[[ "$headed_success_qualified" == true && "$headed_certificate_error_qualified" == true ]] || \
  die 'headed KDE Chromium success and certificate-error evidence was not completed'

cat >"$evidence_dir/result.json" <<EOF
{
  "ok": true,
  "distribution": "fedora",
  "architecture": "aarch64",
  "desktop": "kde",
  "selinux": "Enforcing",
  "version": "$expected_version",
  "build": "$expected_build",
  "ca_sha256": "$ca_fingerprint",
  "managed_rules_tested": 51,
  "custom_rules_tested": 6,
  "native_chromium_profiles": 2,
  "browser_qualification": {
    "headless": {
      "success_profiles": 2,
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
  "native_nss_database": "$nss_database",
  "native_nss_prestate_restored": true,
  "policy_capability": "rule_priority_admin_v1",
  "security_cleanup_verified": true,
  "package_removed": true,
  "package_documentation_directory_removed": true,
  "hosts_restored_byte_for_byte": true
}
EOF

remove_owned_tree "$work_dir" "$work_dir/.wcf-linux-fedora-smoke-owner" \
  "/tmp/wcf-linux-fedora-smoke." || die 'temporary work directory lost its exact ownership marker'
if [[ "$parity_qualified" == true ]]; then
  printf 'Fedora KDE native client and extension parity qualification passed. Evidence retained at %s\n' \
    "$evidence_dir"
else
  printf 'Fedora KDE native client desktop-only smoke passed; full parity was not qualified without --extension-zip. Evidence retained at %s\n' \
    "$evidence_dir"
fi
