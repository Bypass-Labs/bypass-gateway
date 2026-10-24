#!/usr/bin/env bash
set -Eeuo pipefail

umask 077
export LC_ALL=C
script_dir="$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"

usage() {
  cat <<'EOF'
Usage: scripts/qa/linux-client-fedora-legacy-upgrade-smoke.sh [options]

Required options:
  --legacy-package FILE
  --legacy-checksums FILE
  --legacy-checksums-sha256 SHA256
  --legacy-wrapper-label LABEL
  --current-package FILE
  --gateway FILE
  --evidence-dir DIR
  --legacy-version VERSION
  --legacy-build BUILD
  --legacy-binary-sha256 SHA256
  --current-version VERSION
  --current-build BUILD
  --current-binary-sha256 SHA256

This Fedora ARM64/KDE disposable-VM test proves that a qualification-only RPM
wrapper around the exact published Linux ARM64 predecessor remains safely
unsupported, preserves enrolled durable state across an in-place RPM upgrade,
and becomes fully routable/trusted with the candidate. It intentionally mutates
package, systemd-user, KDE routing, RHEL/NSS trust, and local client state, then
requires exact cleanup. The required wrapper label is:
  qualification-only-published-v1.0.16-wrapper
EOF
}

die() {
  printf 'linux-client-fedora-legacy-upgrade-smoke: %s\n' "$*" >&2
  exit 1
}

require_value() {
  [[ $# -ge 2 && -n "$2" ]] || die "missing value for $1"
}

legacy_package=''
legacy_checksums=''
legacy_checksums_sha256=''
legacy_wrapper_label=''
current_package=''
gateway_binary=''
evidence_dir=''
legacy_version=''
legacy_build=''
legacy_binary_sha256=''
current_version=''
current_build=''
current_binary_sha256=''

while (($#)); do
  case "$1" in
    --legacy-package) require_value "$@"; legacy_package="$2"; shift 2 ;;
    --legacy-checksums) require_value "$@"; legacy_checksums="$2"; shift 2 ;;
    --legacy-checksums-sha256)
      require_value "$@"; legacy_checksums_sha256="$(printf '%s' "$2" | tr '[:upper:]' '[:lower:]')"; shift 2 ;;
    --legacy-wrapper-label)
      require_value "$@"; legacy_wrapper_label="$2"; shift 2 ;;
    --current-package) require_value "$@"; current_package="$2"; shift 2 ;;
    --gateway) require_value "$@"; gateway_binary="$2"; shift 2 ;;
    --evidence-dir) require_value "$@"; evidence_dir="$2"; shift 2 ;;
    --legacy-version) require_value "$@"; legacy_version="$2"; shift 2 ;;
    --legacy-build) require_value "$@"; legacy_build="$2"; shift 2 ;;
    --legacy-binary-sha256)
      require_value "$@"; legacy_binary_sha256="$(printf '%s' "$2" | tr '[:upper:]' '[:lower:]')"; shift 2 ;;
    --current-version) require_value "$@"; current_version="$2"; shift 2 ;;
    --current-build) require_value "$@"; current_build="$2"; shift 2 ;;
    --current-binary-sha256)
      require_value "$@"; current_binary_sha256="$(printf '%s' "$2" | tr '[:upper:]' '[:lower:]')"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) usage >&2; die "unknown argument: $1" ;;
  esac
done

for required in legacy_package legacy_checksums legacy_checksums_sha256 \
  legacy_wrapper_label current_package gateway_binary evidence_dir \
  legacy_version legacy_build legacy_binary_sha256 current_version current_build \
  current_binary_sha256; do
  [[ -n "${!required}" ]] || { usage >&2; die "${required//_/-} is required"; }
done
[[ "$legacy_binary_sha256" =~ ^[0-9a-f]{64}$ ]] || die 'legacy binary SHA-256 is invalid'
[[ "$legacy_checksums_sha256" =~ ^[0-9a-f]{64}$ ]] || \
  die 'legacy checksums file SHA-256 is invalid'
[[ "$current_binary_sha256" =~ ^[0-9a-f]{64}$ ]] || die 'current binary SHA-256 is invalid'
[[ "$legacy_version" == '1.0.16' ]] || die 'the published legacy version must be exactly 1.0.16'
[[ "$legacy_build" == 'ff6fd731260278d3335c74937f59af0f3f47af2d' ]] || \
  die 'legacy build does not match the published v1.0.16 commit'
[[ "$legacy_binary_sha256" == \
  '189e245facc0f719527814721a84648354aeaef3d092b4fa3dfe2658ea4faf13' ]] || \
  die 'legacy binary SHA-256 does not match the published v1.0.16 ARM64 asset'
[[ "$legacy_checksums_sha256" == \
  'd276ec6b4b8a6da97b1812fc9e282597dc89b6c90ff5cbb4e8ca40956b4c3585' ]] || \
  die 'legacy checksums SHA-256 does not match the published v1.0.16 manifest'
[[ "$legacy_wrapper_label" == 'qualification-only-published-v1.0.16-wrapper' ]] || \
  die 'legacy wrapper label is not the required qualification-only provenance label'
for version in "$legacy_version" "$current_version"; do
  [[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "invalid numeric version: $version"
done
for build in "$legacy_build" "$current_build"; do
  [[ "$build" =~ ^[A-Za-z0-9][A-Za-z0-9._+-]{0,255}$ ]] || \
    die "invalid build identifier: $build"
done

[[ "${WCF_LINUX_FEDORA_LEGACY_UPGRADE_DISPOSABLE:-}" == 1 ]] || \
  die 'refusing destructive smoke without WCF_LINUX_FEDORA_LEGACY_UPGRADE_DISPOSABLE=1'
((EUID != 0)) || die 'run as the normal KDE user, never as root'
[[ "$(uname -s)" == Linux ]] || die 'this smoke requires Linux'
[[ "$(uname -m)" == aarch64 || "$(uname -m)" == arm64 ]] || \
  die "this smoke requires ARM64, detected $(uname -m)"
[[ -r /etc/os-release ]] || die '/etc/os-release is unavailable'
# shellcheck disable=SC1091
source /etc/os-release
[[ "${ID:-}" == fedora ]] || die 'this legacy upgrade smoke requires Fedora'
for command in awk certutil cmp cpio curl cut dnf file find getenforce grep install \
  journalctl openssl pgrep python3 realpath rpm rpm2cpio sed seq sha256sum sort ss \
  stat sudo systemctl tee tr update-ca-trust; do
  command -v "$command" >/dev/null 2>&1 || die "required command is unavailable: $command"
done
sudo -n true >/dev/null 2>&1 || die 'passwordless sudo is required in the disposable VM'
[[ "$(getenforce)" == Enforcing ]] || die 'SELinux must be Enforcing'
[[ -n "${DBUS_SESSION_BUS_ADDRESS:-}" && -n "${XDG_RUNTIME_DIR:-}" ]] || \
  die 'an interactive systemd/DBus user session is required'
[[ -z "${XDG_CONFIG_HOME:-}" && -z "${XDG_DATA_HOME:-}" ]] || \
  die 'default XDG config/data homes are required'
[[ "$HOME" == /* && -d "$HOME" && ! -L "$HOME" ]] || die 'HOME must be a real absolute directory'
[[ "$(realpath -e -- "$HOME")" == "$HOME" ]] || die 'HOME must be canonical'
desktop="${XDG_CURRENT_DESKTOP:-}:${DESKTOP_SESSION:-}"
[[ "${desktop,,}" == *kde* || "${desktop,,}" == *plasma* ]] || \
  die "a KDE Plasma desktop session is required (detected $desktop)"
[[ "${desktop,,}" != *gnome* && "${desktop,,}" != *unity* \
  && "${desktop,,}" != *cinnamon* ]] || die "ambiguous desktop session: $desktop"
kde_session_version="${KDE_SESSION_VERSION:-}"
[[ "$kde_session_version" == 5 || "$kde_session_version" == 6 ]] || \
  die 'KDE_SESSION_VERSION must identify Plasma 5 or 6'
kde_read="$(command -v "kreadconfig$kde_session_version" || true)"
kde_write="$(command -v "kwriteconfig$kde_session_version" || true)"
[[ -n "$kde_read" && -n "$kde_write" ]] || \
  die 'matching KDE kreadconfig/kwriteconfig tools are required'
[[ "$(id -un)" =~ ^[A-Za-z_][A-Za-z0-9_-]*\$?$ ]] || die 'username is unsafe for polkit'

legacy_package="$(realpath -e -- "$legacy_package")"
legacy_checksums="$(realpath -e -- "$legacy_checksums")"
current_package="$(realpath -e -- "$current_package")"
gateway_binary="$(realpath -e -- "$gateway_binary")"
evidence_dir="$(realpath -m -- "$evidence_dir")"
for package in "$legacy_package" "$current_package"; do
  [[ -f "$package" && ! -L "$package" && "$package" == *.rpm ]] || \
    die "package must be a regular non-symlink RPM: $package"
done
[[ -f "$legacy_checksums" && ! -L "$legacy_checksums" ]] || \
  die 'legacy checksums input must be a regular non-symlink file'
[[ -f "$gateway_binary" && ! -L "$gateway_binary" && -x "$gateway_binary" ]] || \
  die 'gateway must be a regular non-symlink executable'
python3 - "$legacy_package" "$legacy_checksums" "$current_package" "$gateway_binary" \
  "$(id -u)" <<'PY'
import os
import stat
import sys

expected_uid = int(sys.argv[-1])
for path in sys.argv[1:-1]:
    info = os.lstat(path)
    assert stat.S_ISREG(info.st_mode) and not stat.S_ISLNK(info.st_mode), path
    assert info.st_uid in {0, expected_uid}, (path, info.st_uid)
    assert not (stat.S_IMODE(info.st_mode) & 0o022), (path, oct(stat.S_IMODE(info.st_mode)))
PY
[[ ! -e "$evidence_dir" && ! -L "$evidence_dir" ]] || \
  die "evidence directory already exists: $evidence_dir"
mkdir -m 0700 -- "$evidence_dir"
exec > >(tee "$evidence_dir/smoke.log") 2>&1

run_token="$(printf '%s-%s-%s' "$(id -u)" "$$" "$(date +%s)" | \
  sha256sum | awk '{print substr($1,1,16)}')"
work_dir="$(mktemp -d "/tmp/wcf-linux-fedora-legacy-upgrade.${run_token}.XXXXXX")"
printf '%s\n' "$run_token" >"$work_dir/.wcf-linux-fedora-legacy-upgrade-owner"
gateway_url='http://127.0.0.1:18431'
dashboard_url='http://127.0.0.1:8401'
proxy_url='http://localhost:8400'
cookie_jar="$work_dir/dashboard.cookies"
status_file="$work_dir/status.json"
state_dir="$HOME/.wcf"
config_file="$state_dir/client-config.json"
policy_cache="$state_dir/policy-v2-lkg.json"
ca_cert="$state_dir/ca/wfca.crt"
ca_key="$state_dir/ca/wfca.key"
environment_file="$HOME/.config/environment.d/90-wcf-client.conf"
user_unit="$HOME/.config/systemd/user/wcf-client.service"
system_trust_anchor=/etc/pki/ca-trust/source/anchors/webcook-firewall.crt
system_trust_bundle=/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem
system_trust_ownership=/var/lib/wcf-client/ca-trust-ownership.json
nss_ownership="$state_dir/linux-nss-ca-trust-ownership.json"
nss_transaction="$state_dir/linux-nss-ca-trust-transaction.json"
classic_nss_root="$HOME/.pki"
classic_nss_database="$classic_nss_root/nssdb"
xdg_nss_root="$HOME/.local/share/pki"
xdg_nss_database="$xdg_nss_root/nssdb"
kioslaverc="$HOME/.config/kioslaverc"
kioslaverc_before="$work_dir/kioslaverc.before"
polkit_rule="/etc/polkit-1/rules.d/49-wcf-linux-fedora-legacy-upgrade-$run_token.rules"
gateway_pid=''
gateway_generation=0
package_attempted=0
service_attempted=0
routing_attempted=0
polkit_installed=0
manager_update_env_set=0
cleanup_failure=0
security_cleanup_verified=0
qualification_complete=0
routing_ca_bundle=''
gateway_sha256=''
ca_fingerprint=''
nss_nickname=''
kde_snapshot_captured=0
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

log_step() {
  printf '\n==> %s\n' "$*"
}

sleep_briefly() {
  sleep 0.1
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

port_is_listening() {
  local port="$1"
  ss -H -ltn | awk -v wanted=":$port" '$4 ~ wanted "$" {found=1} END {exit !found}'
}

assert_no_client_listeners() {
  ! port_is_listening 8400 && ! port_is_listening 8401
}

capture_client_listeners() {
  local output="$1" raw="$work_dir/client-listeners-raw.txt" main_pid
  main_pid="$(systemctl --user show -p MainPID --value wcf-client.service)" || return 1
  [[ "$main_pid" =~ ^[1-9][0-9]*$ ]] || return 1
  ss -H -ltnp >"$raw" || return 1
  python3 - "$raw" "$main_pid" "$output" <<'PY'
import re
import sys

raw_path, expected_pid, output_path = sys.argv[1:]
expected_pid = int(expected_pid)
rows = []
for line in open(raw_path, encoding="utf-8"):
    parts = line.split()
    if len(parts) < 4:
        continue
    local = parts[3]
    match = re.search(r":(8400|8401)$", local)
    if not match:
        continue
    port = int(match.group(1))
    address = local[:-(len(match.group(1)) + 1)]
    assert address in {"127.0.0.1", "[::1]", "::1"}, (port, address)
    pids = {int(value) for value in re.findall(r"pid=(\d+)", line)}
    assert pids == {expected_pid}, (port, pids, expected_pid)
    rows.append((port, address, expected_pid))
assert sorted(port for port, _, _ in rows) == [8400, 8401], rows
with open(output_path, "w", encoding="utf-8") as stream:
    for port, address, pid in sorted(rows):
        stream.write(f"port={port}|address={address}|pid={pid}\n")
PY
}

assert_gateway_listener() {
  local raw="$work_dir/gateway-listener-raw.txt"
  [[ "$gateway_pid" =~ ^[1-9][0-9]*$ ]] || return 1
  ss -H -ltnp >"$raw" || return 1
  python3 - "$raw" "$gateway_pid" <<'PY'
import re
import sys

expected_pid = int(sys.argv[2])
matches = []
for line in open(sys.argv[1], encoding="utf-8"):
    parts = line.split()
    if len(parts) < 4 or not re.search(r":18431$", parts[3]):
        continue
    address = parts[3][:-len(":18431")]
    assert address in {"127.0.0.1", "[::1]", "::1"}, address
    assert {int(value) for value in re.findall(r"pid=(\d+)", line)} == {expected_pid}
    matches.append(address)
assert len(matches) == 1, matches
PY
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
expected = sys.argv[3]
actual = "true" if value is True else "false" if value is False else str(value)
raise SystemExit(0 if actual == expected else 1)
PY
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
  curl --noproxy '*' --silent --show-error --max-time 20 \
    --output "$output" --write-out '%{http_code}' --cookie "$cookie_jar" \
    --header "X-WCF-CSRF: $csrf_token" --header 'Content-Type: application/json' \
    --request POST --data "$body" "$dashboard_url$path"
}

wait_for_http() {
  local url="$1"
  for _attempt in $(seq 1 150); do
    curl --noproxy '*' --silent --fail --max-time 2 "$url" >/dev/null 2>&1 && return 0
    sleep_briefly
  done
  return 1
}

wait_for_status() {
  local wanted="$1" expected_version="$2" output="$3"
  for _attempt in $(seq 1 200); do
    if refresh_csrf >/dev/null 2>&1 && dashboard_get /api/status "$status_file" >/dev/null 2>&1; then
      if python3 - "$status_file" "$wanted" "$expected_version" <<'PY'
import json
import sys
status = json.load(open(sys.argv[1], encoding="utf-8"))
wanted, version = sys.argv[2:]
base = (status.get("version") == version and status.get("mode") == "org"
        and status.get("enrolled") is True and status.get("authenticated") is True)
checks = {
    "legacy_unsupported": base
        and status.get("policy_sync_ready") is True
        and status.get("routing_state") == "unsupported"
        and status.get("routing_code") == "routing_unsupported"
        and status.get("system_proxy_auto_supported") is False
        and status.get("system_proxy_set") is False
        and status.get("routing_partial") is False
        and status.get("tls_trusted") is False
        and status.get("enforcement_ready") is False,
    "candidate_cached": base
        and status.get("policy_sync_ready") is True
        and status.get("policy_source") == "persisted_lkg"
        and status.get("system_proxy_set") is False
        and status.get("tls_trusted") is False,
    "candidate_gateway": base
        and status.get("policy_sync_ready") is True
        and status.get("policy_source") == "gateway"
        and status.get("system_proxy_set") is False
        and status.get("tls_trusted") is False,
    "candidate_ready": base
        and status.get("policy_sync_ready") is True
        and status.get("routing_state") == "ready"
        and status.get("system_proxy_set") is True
        and status.get("routing_partial") is False
        and status.get("tls_trusted") is True
        and status.get("enforcement_ready") is True,
    "candidate_disabled": base
        and status.get("system_proxy_set") is False
        and status.get("routing_partial") is False
        and status.get("tls_trusted") is False
        and status.get("routing_state") in {"inactive", "unsupported", "deployment_blocked"},
}
raise SystemExit(0 if checks.get(wanted, False) else 1)
PY
      then
        cp -- "$status_file" "$output"
        return 0
      fi
    fi
    sleep_briefly
  done
  return 1
}

start_gateway() {
  local expected_version="$1" expected_build="$2"
  [[ -n "${gateway_sha256:-}" \
    && "$(sha256sum "$gateway_binary" | awk '{print $1}')" == "$gateway_sha256" ]] || \
    return 1
  gateway_generation=$((gateway_generation + 1))
  "$gateway_binary" --listen 127.0.0.1:18431 \
    --expected-version "$expected_version" --expected-build "$expected_build" \
    >"$evidence_dir/gateway-$gateway_generation.stdout.log" \
    2>"$evidence_dir/gateway-$gateway_generation.stderr.log" &
  gateway_pid=$!
  wait_for_http "$gateway_url/health" && assert_gateway_listener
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
  gateway_pid=''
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
  sha256sum "${mode_evidence[@]}" >"$evidence_dir/systemd-user-parent-modes-sha256.txt" || return 1
  systemd_user_parent_modes_restored=1
}

record_mode_state() {
  {
    printf 'captured=%s\n' "$systemd_user_parent_modes_captured"
    printf 'normalized=%s\n' "$systemd_user_parent_modes_normalized"
    printf 'restored=%s\n' "$systemd_user_parent_modes_restored"
    printf 'changed_paths=%s\n' "$systemd_user_parent_modes_changed_count"
    printf 'created_paths=%s\n' "$systemd_user_parent_created_count"
  } >"$evidence_dir/systemd-user-parent-mode-state.txt"
}

assert_no_trust_residue() {
  local path
  for path in "$system_trust_anchor" /usr/local/share/ca-certificates/webcook-firewall.crt \
    /etc/ssl/certs/webcook-firewall.pem \
    "$system_trust_ownership" "$state_dir/ca-trust-identity.json" \
    "$state_dir/linux-ca-trust-cleanup-required.json" "$nss_ownership" "$nss_transaction" \
    "$classic_nss_root" "$xdg_nss_root" /var/lib/wcf-client; do
    [[ ! -e "$path" && ! -L "$path" ]] || return 1
  done
  if [[ -n "$ca_fingerprint" ]] && bundle_has_exact_ca "$system_trust_bundle" "$ca_fingerprint"; then
    return 1
  fi
  return 0
}

assert_security_clean() {
  local name mode
  mode="$(kde_mode)"
  [[ -z "$mode" || "$mode" == 0 ]] || return 1
  [[ -z "$(kde_pac)" ]] || return 1
  [[ ! -e "$environment_file" && ! -L "$environment_file" ]] || return 1
  for name in HTTP_PROXY HTTPS_PROXY http_proxy https_proxy NO_PROXY no_proxy \
    NODE_EXTRA_CA_CERTS REQUESTS_CA_BUNDLE SSL_CERT_FILE; do
    [[ -z "$(manager_value "$name" 2>/dev/null || true)" ]] || return 1
  done
  [[ "$(getenforce)" == Enforcing ]] || return 1
  assert_no_trust_residue
}

capture_security_snapshot() {
  local output="$1" name path mode
  mode="$(kde_mode)"
  # KDE represents the inactive proxy state as either an absent ProxyType key
  # or the explicit value 0. Canonicalize both before comparing snapshots;
  # clearLinuxDesktop intentionally publishes 0 when it removes WCF's PAC.
  [[ -n "$mode" ]] || mode=0
  {
    printf 'kde_mode=%s\n' "$mode"
    printf 'kde_pac=%s\n' "$(kde_pac)"
    printf 'selinux=%s\n' "$(getenforce)"
    for name in HTTP_PROXY HTTPS_PROXY http_proxy https_proxy NO_PROXY no_proxy \
      NODE_EXTRA_CA_CERTS REQUESTS_CA_BUNDLE SSL_CERT_FILE; do
      printf 'manager_%s=%s\n' "$name" "$(manager_value "$name" 2>/dev/null || true)"
    done
    sha256sum /etc/hosts "$system_trust_bundle"
    for path in "$environment_file" "$system_trust_anchor" \
      /usr/local/share/ca-certificates/webcook-firewall.crt \
      /etc/ssl/certs/webcook-firewall.pem "$system_trust_ownership" \
      "$nss_ownership" "$nss_transaction" "$classic_nss_root" "$xdg_nss_root" \
      /var/lib/wcf-client; do
      if [[ -e "$path" || -L "$path" ]]; then
        stat -c '%n|uid=%u|gid=%g|mode=%a|type=%F|device=%d|inode=%i' -- "$path"
      else
        printf '%s|absent\n' "$path"
      fi
    done
    python3 - "$kioslaverc" <<'PY'
import hashlib
import os
import sys

path = sys.argv[1]
foreign = []
in_proxy = False
if os.path.exists(path):
    assert os.path.isfile(path) and not os.path.islink(path)
    for raw in open(path, encoding="utf-8").read().splitlines():
        stripped = raw.strip()
        if stripped.startswith("[") and stripped.endswith("]"):
            in_proxy = stripped == "[Proxy Settings]"
            if in_proxy:
                continue
        if in_proxy and (stripped.startswith("ProxyType=") or
                         stripped.startswith("Proxy Config Script=")):
            continue
        if stripped:
            foreign.append(raw)
payload = ("\n".join(foreign) + ("\n" if foreign else "")).encode()
print("kioslaverc_foreign_sha256=" + hashlib.sha256(payload).hexdigest())
PY
  } >"$output"
}

compare_kde_foreign_state() {
  local after="$work_dir/kioslaverc.after"
  if [[ -e "$kioslaverc" ]]; then
    [[ -f "$kioslaverc" && ! -L "$kioslaverc" && -O "$kioslaverc" ]] || return 1
    cp -- "$kioslaverc" "$after" || return 1
  else
    : >"$after"
  fi
  python3 - "$kioslaverc_before" "$after" <<'PY'
import sys

def foreign_lines(path):
    result = []
    in_proxy = False
    for raw in open(path, encoding="utf-8").read().splitlines():
        stripped = raw.strip()
        if stripped.startswith("[") and stripped.endswith("]"):
            in_proxy = stripped == "[Proxy Settings]"
            if in_proxy:
                continue
        if in_proxy and (stripped.startswith("ProxyType=") or
                         stripped.startswith("Proxy Config Script=")):
            continue
        if stripped:
            result.append(raw)
    return result

assert foreign_lines(sys.argv[1]) == foreign_lines(sys.argv[2])
PY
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
for block in re.findall(b"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", payload, re.S):
    result = subprocess.run(
        ["openssl", "x509", "-noout", "-fingerprint", "-sha256"],
        input=block + b"\n", stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
    )
    if result.returncode == 0:
        actual = result.stdout.decode().strip().split("=", 1)[-1].replace(":", "").upper()
        if actual == wanted:
            raise SystemExit(0)
raise SystemExit(1)
PY
}

nss_database_has_exact_ca() {
  local certificate actual listing
  [[ -d "$classic_nss_database" && -n "$nss_nickname" && -n "$ca_fingerprint" ]] || return 1
  certificate="$(certutil -L -d "sql:$classic_nss_database" -n "$nss_nickname" -a 2>/dev/null)" || \
    return 1
  actual="$(printf '%s\n' "$certificate" | openssl x509 -noout -fingerprint -sha256 \
    2>/dev/null | tr -d ':' | cut -d= -f2)"
  [[ "${actual^^}" == "${ca_fingerprint^^}" ]] || return 1
  listing="$(certutil -L -d "sql:$classic_nss_database" 2>/dev/null)" || return 1
  python3 - "$nss_nickname" "$listing" <<'PY'
import sys
nickname = sys.argv[1]
matches = []
for line in sys.argv[2].splitlines():
    stripped = line.rstrip()
    if not stripped or stripped.startswith("Certificate Nickname") or stripped.startswith("SSL,S/MIME"):
        continue
    parts = stripped.rsplit(None, 1)
    if len(parts) == 2 and parts[0] == nickname and parts[1] == "C,,":
        matches.append(line)
assert len(matches) == 1, matches
PY
}

validate_system_trust_ownership() {
  [[ -f "$system_trust_ownership" && ! -L "$system_trust_ownership" ]] || return 1
  python3 - "$system_trust_ownership" "$(id -u)" "$state_dir" "$ca_fingerprint" <<'PY'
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
assert info.st_uid == 0 and info.st_gid == 0 and stat.S_IMODE(info.st_mode) == 0o644
record = json.load(open(path, encoding="utf-8"))
assert record.get("schema_version") == 1
assert record.get("owner_uid") == int(uid)
assert record.get("state_dir") == state_dir
assert record.get("backend") == "rhel"
identity = record.get("identity") or {}
assert identity.get("schema_version") == 1
assert identity.get("sha256", "").upper() == fingerprint.upper()
PY
}

validate_nss_ownership() {
  [[ -f "$nss_ownership" && ! -L "$nss_ownership" \
    && ! -e "$nss_transaction" && ! -L "$nss_transaction" ]] || return 1
  python3 - "$nss_ownership" "$(id -u)" "$state_dir" "$HOME" \
    "$classic_nss_database" "$nss_nickname" "$ca_fingerprint" <<'PY' || return 1
import json
import os
import stat
import sys

path, uid, state_dir, home, database, nickname, fingerprint = sys.argv[1:]
uid = int(uid)
info = os.lstat(path)
assert stat.S_ISREG(info.st_mode) and not stat.S_ISLNK(info.st_mode)
assert info.st_uid == uid and stat.S_IMODE(info.st_mode) == 0o600
record = json.load(open(path, encoding="utf-8"))
assert record.get("schema_version") == 2
assert record.get("owner_uid") == uid and record.get("state_dir") == state_dir
identity = record.get("identity") or {}
assert identity.get("schema_version") == 1
assert identity.get("sha256", "").upper() == fingerprint.upper()
certificates = record.get("certificates") or []
assert len(certificates) == 1
certificate = certificates[0]
assert certificate.get("store_id") == "native" and certificate.get("kind") == "native"
assert certificate.get("root") == home and certificate.get("database_dir") == database
assert certificate.get("nickname") == nickname and not certificate.get("revision")
assert (certificate.get("identity") or {}) == identity
expected = {
    os.path.join(home, ".pki"): "directory",
    database: "directory",
    os.path.join(database, "cert9.db"): "file",
    os.path.join(database, "key4.db"): "file",
    os.path.join(database, "pkcs11.txt"): "file",
}
created = record.get("created_paths") or []
assert {item.get("path") for item in created} == set(expected)
assert len(created) == len(expected)
for item in created:
    item_path = item["path"]
    assert item.get("store_id") == "native" and item.get("kind") == "native"
    assert item.get("root") == home and item.get("database_dir") == database
    assert item.get("object_type") == expected[item_path] and item.get("captured") is True
    current = os.lstat(item_path)
    assert current.st_uid == uid and current.st_dev == item.get("device")
    assert current.st_ino == item.get("inode") and stat.S_IMODE(current.st_mode) == item.get("mode")
    assert stat.S_IMODE(current.st_mode) & 0o077 == 0
PY
  nss_database_has_exact_ca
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
  python3 - "$environment_file" "$(id -u)" "$proxy_url" "$ca_cert" "$aggregate" <<'PY' || \
    return 1
import json
import os
import stat
import sys

path, uid, proxy, ca_cert, aggregate = sys.argv[1:]
info = os.lstat(path)
assert stat.S_ISREG(info.st_mode) and not stat.S_ISLNK(info.st_mode)
assert info.st_uid == int(uid) and stat.S_IMODE(info.st_mode) == 0o600
lines = open(path, encoding="utf-8").read().splitlines()
assert lines and lines.pop(0) == "# Managed by WebCook Firewall. Do not edit."
names = ["HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "NO_PROXY", "no_proxy",
         "NODE_EXTRA_CA_CERTS", "REQUESTS_CA_BUNDLE", "SSL_CERT_FILE"]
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
  bundle_has_exact_ca "$aggregate" "$ca_fingerprint" || return 1
  routing_ca_bundle="$aggregate"
}

install_polkit_exact() {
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
  sudo -n install -o root -g root -m 0644 "$work_dir/polkit.rules" "$polkit_rule" || return 1
  polkit_installed=1
  sudo -n cmp -s -- "$polkit_rule" "$work_dir/polkit.rules"
}

remove_polkit_exact() {
  ((polkit_installed == 1)) || return 0
  sudo -n cmp -s -- "$polkit_rule" "$work_dir/polkit.rules" || return 1
  sudo -n rm -f -- "$polkit_rule" || return 1
  polkit_installed=0
}

capture_preserved_state() {
  local prefix="$1" source_version="$2" path
  for path in "$config_file" "$policy_cache" "$ca_cert" "$ca_key" "$user_unit"; do
    [[ -f "$path" && ! -L "$path" ]] || return 1
  done
  python3 - "$(id -u)" "$config_file" "$policy_cache" "$ca_cert" "$ca_key" \
    "$user_unit" <<'PY' || return 1
import os
import stat
import sys

uid = int(sys.argv[1])
expected = [0o600, 0o600, 0o644, 0o600, 0o600]
for path, mode in zip(sys.argv[2:], expected):
    info = os.lstat(path)
    assert stat.S_ISREG(info.st_mode) and not stat.S_ISLNK(info.st_mode), path
    assert info.st_uid == uid and stat.S_IMODE(info.st_mode) == mode, path
PY
  sha256sum "$config_file" "$policy_cache" "$ca_cert" "$ca_key" "$user_unit" \
    >"$evidence_dir/preserved-state-$prefix.sha256" || return 1
  stat -c '%n|uid=%u|gid=%g|mode=%a|type=%F|device=%d|inode=%i' \
    "$config_file" "$policy_cache" "$ca_cert" "$ca_key" "$user_unit" \
    >"$evidence_dir/preserved-state-$prefix.metadata" || return 1
  cp -- "$policy_cache" "$evidence_dir/policy-cache-$prefix.json" || return 1
  python3 - "$config_file" "$source_version" >"$evidence_dir/config-$prefix-redacted.json" <<'PY'
import hashlib
import json
import sys
path, source_version = sys.argv[1:]
config = json.load(open(path, encoding="utf-8"))
assert config.get("mode") == "org"
assert config.get("app_id") == "smoke-new-app"
assert config.get("tenant_url") == "http://127.0.0.1:18431"
for field in ("tenant_id", "device_id", "auth_token", "refresh_token"):
    assert isinstance(config.get(field), str) and config[field], field
print(json.dumps({
    "app_id": config["app_id"],
    "auth_token_present": True,
    "auth_token_sha256": hashlib.sha256(config["auth_token"].encode()).hexdigest(),
    "device_id": config["device_id"],
    "mode": config["mode"],
    "refresh_token_present": True,
    "refresh_token_sha256": hashlib.sha256(config["refresh_token"].encode()).hexdigest(),
    "source_version": source_version,
    "tenant_id": config["tenant_id"],
    "tenant_url": config["tenant_url"],
}, indent=2, sort_keys=True))
PY
}

compare_preserved_state() {
  local prefix="$1" allow_config_inode_change="${2:-0}"
  python3 - \
    "$evidence_dir/preserved-state-legacy.sha256" \
    "$evidence_dir/preserved-state-$prefix.sha256" \
    "$evidence_dir/preserved-state-legacy.metadata" \
    "$evidence_dir/preserved-state-$prefix.metadata" \
    "$config_file" "$allow_config_inode_change" \
    "$evidence_dir/preserved-state-$prefix-comparison.json" <<'PY'
import json
import os
import sys

before_hash_path, after_hash_path, before_meta_path, after_meta_path, config_path, allow_raw, output = sys.argv[1:]
assert allow_raw in {"0", "1"}
allow_config_inode_change = allow_raw == "1"

def load_hashes(path):
    values = {}
    for line in open(path, encoding="utf-8"):
        digest, name = line.rstrip("\n").split(None, 1)
        values[name.strip()] = digest
    return values

def load_metadata(path):
    values = {}
    for line in open(path, encoding="utf-8"):
        parts = line.rstrip("\n").split("|")
        record = {}
        for field in parts[1:]:
            key, separator, value = field.partition("=")
            assert separator and key not in record
            record[key] = value
        values[parts[0]] = record
    return values

before_hashes = load_hashes(before_hash_path)
after_hashes = load_hashes(after_hash_path)
assert before_hashes == after_hashes
before_meta = load_metadata(before_meta_path)
after_meta = load_metadata(after_meta_path)
assert before_meta.keys() == after_meta.keys()
stable_fields = ("uid", "gid", "mode", "type", "device")
for path, before in before_meta.items():
    after = after_meta[path]
    for field in stable_fields:
        assert before.get(field) == after.get(field), (path, field, before.get(field), after.get(field))
    if path != config_path or not allow_config_inode_change:
        assert before.get("inode") == after.get("inode"), (path, "inode", before.get("inode"), after.get("inode"))

payload = {
    "ok": True,
    "content_sha256_unchanged": True,
    "stable_metadata_fields": list(stable_fields),
    "config_inode_change_allowed": allow_config_inode_change,
    "config_inode_before": int(before_meta[config_path]["inode"]),
    "config_inode_after": int(after_meta[config_path]["inode"]),
    "all_other_inodes_unchanged": True,
}
with open(output, "x", encoding="utf-8") as stream:
    json.dump(payload, stream, indent=2, sort_keys=True)
    stream.write("\n")
os.chmod(output, 0o600)
PY
}

compare_reconnected_preserved_state() {
  python3 - \
    "$evidence_dir/preserved-state-legacy.sha256" \
    "$evidence_dir/preserved-state-candidate-reconnected.sha256" \
    "$config_file" "$ca_cert" "$ca_key" "$user_unit" <<'PY' || return 1
import sys

before_path, after_path, *stable_paths = sys.argv[1:]
def load(path):
    values = {}
    for line in open(path, encoding="utf-8"):
        digest, name = line.rstrip("\n").split(None, 1)
        values[name.strip()] = digest
    return values

before, after = load(before_path), load(after_path)
for path in stable_paths:
    assert before.get(path) == after.get(path), path
PY
  python3 - \
    "$evidence_dir/policy-cache-legacy.json" \
    "$evidence_dir/policy-cache-candidate-reconnected.json" \
    "$evidence_dir/policy-cache-upgrade-comparison.json" <<'PY'
import datetime
import copy
import hashlib
import json
import os
import re
import sys

before = json.load(open(sys.argv[1], encoding="utf-8"))
after = json.load(open(sys.argv[2], encoding="utf-8"))
expected_cache_keys = {"schema_version", "enrollment", "signing_key", "bundle", "synced_at"}
assert set(before) == set(after) == expected_cache_keys
for key in ("schema_version", "enrollment", "signing_key"):
    assert after.get(key) == before.get(key), key

before_bundle = before["bundle"]
after_bundle = after["bundle"]
assert re.fullmatch(r"pb_[0-9a-f]{32}", before_bundle.get("bundle_version", ""))
assert re.fullmatch(r"pb_[0-9a-f]{32}", after_bundle.get("bundle_version", ""))
assert after_bundle["bundle_version"] != before_bundle["bundle_version"]

def normalized_policy(bundle):
    value = copy.deepcopy(bundle)
    value.pop("bundle_version")
    value.pop("evidence_proof")
    for collection in ("managed_rules", "custom_rules"):
        for rule in value.get(collection, []):
            rule.pop("priority", None)
    return value

before_policy = normalized_policy(before_bundle)
after_policy = normalized_policy(after_bundle)
assert after_policy == before_policy
before_rules = before_bundle.get("managed_rules", []) + before_bundle.get("custom_rules", [])
after_rules = after_bundle.get("managed_rules", []) + after_bundle.get("custom_rules", [])
assert len(before_bundle.get("managed_rules", [])) == 51
assert len(before_bundle.get("custom_rules", [])) == 6
assert all("priority" not in rule for rule in before_rules)
assert all(isinstance(rule.get("priority"), int) and rule["priority"] > 0 for rule in after_rules)
assert all(rule.get("override_locked") is False for rule in after_bundle.get("managed_rules", []))

before_proof = before_bundle.get("evidence_proof") or {}
after_proof = after_bundle.get("evidence_proof") or {}
assert set(before_proof) == set(after_proof) == {"version", "key_id", "signature"}
assert after_proof["version"] == before_proof["version"] == "1"
assert after_proof["key_id"] == before_proof["key_id"] == after["signing_key"]["kid"]
assert after_proof["signature"] != before_proof["signature"]

def timestamp(value):
    assert isinstance(value, str) and value
    return datetime.datetime.fromisoformat(value.replace("Z", "+00:00"))

before_synced = timestamp(before.get("synced_at"))
after_synced = timestamp(after.get("synced_at"))
assert after_synced >= before_synced
canonical = json.dumps(after_policy, sort_keys=True, separators=(",", ":")).encode()
with open(sys.argv[3], "w", encoding="utf-8") as stream:
    json.dump({
        "enrollment_preserved": True,
        "signing_key_preserved": True,
        "signed_policy_semantics_preserved": True,
        "capability_transition": "v1.0.16_no_priority_to_rule_priority_admin_v1",
        "before_bundle_version": before_bundle["bundle_version"],
        "after_bundle_version": after_bundle["bundle_version"],
        "managed_priorities_added": len(after_bundle["managed_rules"]),
        "custom_priorities_added": len(after_bundle["custom_rules"]),
        "before_synced_at": before["synced_at"],
        "after_synced_at": after["synced_at"],
        "normalized_policy_sha256": hashlib.sha256(canonical).hexdigest(),
    }, stream, indent=2, sort_keys=True)
os.chmod(sys.argv[3], 0o600)
PY
}

capture_package_inventory() {
  rpm -qa --qf '%{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}\n' | LC_ALL=C sort >"$1"
}

compare_package_inventory_without_client() {
  local left="$1" right="$2"
  sed '/^wcf-client-/d' "$left" >"$work_dir/inventory-left.txt" || return 1
  sed '/^wcf-client-/d' "$right" >"$work_dir/inventory-right.txt" || return 1
  cmp -s -- "$work_dir/inventory-left.txt" "$work_dir/inventory-right.txt"
}

installed_runtime_is_known() {
  local version digest verification
  rpm -q wcf-client >/dev/null 2>&1 || return 1
  [[ -x /usr/bin/wcf-client && ! -L /usr/bin/wcf-client ]] || return 1
  [[ "$(rpm -q --qf '%{NAME} %{ARCH}' wcf-client 2>/dev/null)" == 'wcf-client aarch64' ]] || \
    return 1
  [[ "$(rpm -qf --qf '%{NAME}' /usr/bin/wcf-client 2>/dev/null)" == wcf-client ]] || return 1
  version="$(rpm -q --qf '%{VERSION}' wcf-client 2>/dev/null)" || return 1
  digest="$(sha256sum /usr/bin/wcf-client | awk '{print $1}')" || return 1
  case "$version:$digest" in
    "$legacy_version:$legacy_binary_sha256"|"$current_version:$current_binary_sha256") ;;
    *) return 1 ;;
  esac
  verification="$(rpm -V wcf-client 2>/dev/null)" || return 1
  [[ -z "$verification" ]]
}

cleanup_runtime_residue_exact() {
  local entry relative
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

remove_owned_work_dir() {
  [[ ! -e "$work_dir" && ! -L "$work_dir" ]] && return 0
  [[ "$work_dir" == "/tmp/wcf-linux-fedora-legacy-upgrade.${run_token}."* \
    && -d "$work_dir" && ! -L "$work_dir" && \
    -f "$work_dir/.wcf-linux-fedora-legacy-upgrade-owner" && \
    "$(cat "$work_dir/.wcf-linux-fedora-legacy-upgrade-owner")" == "$run_token" ]] || return 1
  rm -rf -- "$work_dir"
}

capture_diagnostics() {
  local name
  systemctl --user status wcf-client.service --no-pager \
    >"$evidence_dir/service-status.txt" 2>&1 || true
  journalctl --user -u wcf-client.service --no-pager \
    >"$evidence_dir/client-journal.log" 2>&1 || true
  rpm -q --qf '%{NAME} %{VERSION}-%{RELEASE} %{ARCH}\n' wcf-client \
    >"$evidence_dir/rpm-exit.txt" 2>&1 || true
  ss -H -ltnp >"$evidence_dir/listeners-exit.txt" 2>&1 || true
  {
    for name in XDG_CURRENT_DESKTOP DESKTOP_SESSION KDE_SESSION_VERSION \
      DBUS_SESSION_BUS_ADDRESS WCF_DISABLE_UPDATE_CHECK HTTP_PROXY HTTPS_PROXY \
      http_proxy https_proxy NO_PROXY no_proxy NODE_EXTRA_CA_CERTS \
      REQUESTS_CA_BUNDLE SSL_CERT_FILE; do
      printf '%s=%s\n' "$name" "$(manager_value "$name" 2>/dev/null || true)"
    done
  } >"$evidence_dir/systemd-user-environment-exit.txt" 2>&1 || true
  {
    printf 'desktop=%s\n' "$desktop"
    printf 'mode=%s\n' "$(kde_mode 2>/dev/null || true)"
    printf 'pac=%s\n' "$(kde_pac 2>/dev/null || true)"
    printf 'selinux=%s\n' "$(getenforce 2>/dev/null || true)"
  } >"$evidence_dir/kde-routing-exit.txt"
}

on_exit() {
  local original_status=$?
  local runtime_known=0
  trap - EXIT INT TERM
  set +e

  if ((qualification_complete == 1)); then
    if ! remove_owned_work_dir; then
      printf '%s\n' 'Completed qualification lost its temporary ownership marker.' \
        | tee "$evidence_dir/SECURITY-CLEANUP-FAILED.txt" >&2
      exit 1
    fi
    exit "$original_status"
  fi

  capture_diagnostics
  if ((package_attempted == 1)) && rpm -q wcf-client >/dev/null 2>&1; then
    if installed_runtime_is_known; then
      runtime_known=1
    else
      cleanup_failure=1
    fi
  fi

  if ((runtime_known == 1)); then
    if ((routing_attempted == 1)) && refresh_csrf >/dev/null 2>&1; then
      dashboard_post /api/proxy-env '{"enable":false}' \
        "$work_dir/trap-disable.json" >/dev/null 2>&1 || cleanup_failure=1
    fi
    if [[ -e "$user_unit" ]] || systemctl --user is-active --quiet wcf-client.service \
      || systemctl --user is-enabled --quiet wcf-client.service 2>/dev/null; then
      /usr/bin/wcf-client --remove >"$evidence_dir/trap-remove.stdout.log" \
        2>"$evidence_dir/trap-remove.stderr.log" || cleanup_failure=1
    fi
    if [[ -e "$config_file" || -e "$state_dir" ]]; then
      /usr/bin/wcf-client --uninstall-cleanup \
        >"$evidence_dir/trap-uninstall-cleanup.stdout.log" \
        2>"$evidence_dir/trap-uninstall-cleanup.stderr.log" || cleanup_failure=1
    fi
  elif ((package_attempted == 1)) && \
    [[ -e "$state_dir" || -L "$state_dir" || -e "$user_unit" || -L "$user_unit" ]]; then
    cleanup_failure=1
  fi

  stop_gateway
  remove_polkit_exact || cleanup_failure=1
  if ((manager_update_env_set == 1)); then
    manager_unset_exact WCF_DISABLE_UPDATE_CHECK 1 || cleanup_failure=1
    manager_update_env_set=0
  fi
  if ((package_attempted == 1)) && \
    { ((runtime_known == 1)) || ! rpm -q wcf-client >/dev/null 2>&1; }; then
    cleanup_runtime_residue_exact || cleanup_failure=1
    assert_security_clean || cleanup_failure=1
    assert_no_client_listeners || cleanup_failure=1
  fi
  if ((kde_snapshot_captured == 1)); then
    compare_kde_foreign_state || cleanup_failure=1
  fi
  restore_systemd_user_parent_modes_exact || cleanup_failure=1
  record_mode_state || cleanup_failure=1

  if ((package_attempted == 1)) && rpm -q wcf-client >/dev/null 2>&1; then
    if ((runtime_known == 1 && cleanup_failure == 0)); then
      sudo -n dnf -y remove --no-autoremove wcf-client \
        >"$evidence_dir/trap-dnf-remove.stdout.log" \
        2>"$evidence_dir/trap-dnf-remove.stderr.log" || cleanup_failure=1
    else
      cleanup_failure=1
    fi
  fi
  if ((package_attempted == 1)) && ! rpm -q wcf-client >/dev/null 2>&1; then
    for path in /usr/bin/wcf-client /usr/lib/systemd/user/wcf-client.service \
      /usr/share/applications/wcf-client.desktop /usr/share/doc/wcf-client \
      /usr/share/doc/wcf-client/README.Linux; do
      [[ ! -e "$path" && ! -L "$path" ]] || cleanup_failure=1
    done
    if [[ -f "$evidence_dir/rpm-packages-before.txt" ]]; then
      capture_package_inventory "$evidence_dir/rpm-packages-trap-final.txt" || cleanup_failure=1
      cmp -s -- "$evidence_dir/rpm-packages-before.txt" \
        "$evidence_dir/rpm-packages-trap-final.txt" || cleanup_failure=1
    fi
  fi

  if ((cleanup_failure == 0)); then
    remove_owned_work_dir || cleanup_failure=1
  fi
  if ((cleanup_failure == 1)); then
    printf '%s\n' \
      "Fedora legacy-upgrade cleanup was not exact. Recovery state is preserved at $work_dir." \
      | tee "$evidence_dir/SECURITY-CLEANUP-FAILED.txt" >&2
    exit 1
  fi
  exit "$original_status"
}
trap on_exit EXIT INT TERM

audit_rpm() {
  local package="$1" expected_version="$2" prefix="$3" payload_contract="$4" dependency
  [[ "$(rpm -qp --qf '%{NAME}' "$package")" == wcf-client ]] || return 1
  [[ "$(rpm -qp --qf '%{VERSION}' "$package")" == "$expected_version" ]] || return 1
  [[ "$(rpm -qp --qf '%{RELEASE}' "$package")" == 1 ]] || return 1
  [[ "$(rpm -qp --qf '%{ARCH}' "$package")" == aarch64 ]] || return 1
  rpm -qp --qf '%{NAME} %{VERSION}-%{RELEASE} %{ARCH}\n' "$package" \
    >"$evidence_dir/rpm-$prefix-metadata.txt" || return 1
  rpm -qp --requires "$package" | LC_ALL=C sort -u \
    >"$evidence_dir/rpm-$prefix-requires.txt" || return 1
  for dependency in systemd ca-certificates polkit nss-tools xdg-utils; do
    grep -Fxq "$dependency" "$evidence_dir/rpm-$prefix-requires.txt" || return 1
  done
  rpm -qp --scripts "$package" >"$evidence_dir/rpm-$prefix-scripts.txt" || return 1
  python3 "$script_dir/linux-package-reload-smoke.py" --rpm-package "$package" \
    >"$evidence_dir/rpm-$prefix-reload-validation.txt" || return 1
  case "$payload_contract" in
    legacy-implicit-doc-directory|current-owned-doc-directory) ;;
    *) return 1 ;;
  esac
  printf '%s\n' "$payload_contract" >"$evidence_dir/rpm-$prefix-payload-contract.txt" || return 1
  rpm -qpl "$package" | LC_ALL=C sort >"$evidence_dir/rpm-$prefix-payload.txt" || return 1
  python3 - "$evidence_dir/rpm-$prefix-payload.txt" "$payload_contract" <<'PY' || return 1
import sys

payload_path, payload_contract = sys.argv[1:]
actual = set(open(payload_path, encoding="utf-8").read().splitlines())
expected = {
    "/usr/bin/wcf-client",
    "/usr/lib/systemd/user/wcf-client.service",
    "/usr/share/applications/wcf-client.desktop",
    "/usr/share/doc/wcf-client/README.Linux",
}
if payload_contract == "current-owned-doc-directory":
    expected.add("/usr/share/doc/wcf-client")
elif payload_contract != "legacy-implicit-doc-directory":
    raise SystemExit(f"unsupported RPM payload contract: {payload_contract!r}")
if actual != expected:
    raise SystemExit(
        f"RPM payload mismatch: actual={sorted(actual)!r} expected={sorted(expected)!r}"
    )
PY
  rpm -qplv "$package" >"$evidence_dir/rpm-$prefix-payload-metadata.txt" || return 1
}

extract_rpm() {
  local package="$1" root="$2"
  mkdir -m 0700 -- "$root" || return 1
  rpm2cpio "$package" | (
    cd -- "$root"
    umask 022
    cpio -idmu --quiet --no-absolute-filenames
  )
}

log_step 'Preflight: validating published provenance, RPMs, Fedora, KDE, SELinux, and pristine state'
actual_checksums_sha256="$(sha256sum "$legacy_checksums" | awk '{print $1}')"
[[ "$actual_checksums_sha256" == "$legacy_checksums_sha256" ]] || \
  die 'legacy checksums file does not match its required SHA-256'
python3 - "$legacy_checksums" "$legacy_binary_sha256" <<'PY'
import re
import sys

path, expected = sys.argv[1:]
entries = {}
for line in open(path, encoding="utf-8").read().splitlines():
    match = re.fullmatch(r"([0-9a-f]{64})  ([A-Za-z0-9._-]+)", line)
    assert match, line
    digest, name = match.groups()
    assert name not in entries, name
    entries[name] = digest
assert entries.get("wcf-client-linux-arm64") == expected
PY

audit_rpm "$legacy_package" "$legacy_version" legacy legacy-implicit-doc-directory || \
  die 'qualification-only legacy wrapper RPM metadata/payload is invalid'
audit_rpm "$current_package" "$current_version" current current-owned-doc-directory || \
  die 'candidate RPM metadata/payload is invalid'
[[ "$legacy_package" != "$current_package" ]] || die 'legacy and candidate RPM paths must differ'

legacy_extract="$work_dir/legacy-rpm"
current_extract="$work_dir/current-rpm"
extract_rpm "$legacy_package" "$legacy_extract" || die 'could not safely extract legacy RPM'
extract_rpm "$current_package" "$current_extract" || die 'could not safely extract candidate RPM'
python3 - "$legacy_extract" "$current_extract" <<'PY'
import os
import stat
import sys

expected = {
    "usr/bin/wcf-client": 0o755,
    "usr/lib/systemd/user/wcf-client.service": 0o644,
    "usr/share/applications/wcf-client.desktop": 0o644,
    "usr/share/doc/wcf-client/README.Linux": 0o644,
}
for root in sys.argv[1:]:
    actual = set()
    for current, directories, files in os.walk(root, followlinks=False):
        for name in directories:
            path = os.path.join(current, name)
            info = os.lstat(path)
            assert stat.S_ISDIR(info.st_mode) and not stat.S_ISLNK(info.st_mode), path
        for name in files:
            path = os.path.join(current, name)
            relative = os.path.relpath(path, root)
            info = os.lstat(path)
            assert stat.S_ISREG(info.st_mode) and not stat.S_ISLNK(info.st_mode), path
            assert stat.S_IMODE(info.st_mode) == expected.get(relative), (relative, oct(stat.S_IMODE(info.st_mode)))
            actual.add(relative)
    assert actual == set(expected), (actual, set(expected))
PY
legacy_extracted_binary="$legacy_extract/usr/bin/wcf-client"
current_extracted_binary="$current_extract/usr/bin/wcf-client"
[[ -f "$legacy_extracted_binary" && ! -L "$legacy_extracted_binary" \
  && -f "$current_extracted_binary" && ! -L "$current_extracted_binary" ]] || \
  die 'an extracted package binary is not a real regular file'
[[ "$(sha256sum "$legacy_extracted_binary" | awk '{print $1}')" == \
  "$legacy_binary_sha256" ]] || \
  die 'legacy wrapper does not contain the exact published Linux ARM64 binary'
[[ "$(sha256sum "$current_extracted_binary" | awk '{print $1}')" == \
  "$current_binary_sha256" ]] || die 'candidate RPM contains the wrong binary'
for relative in usr/lib/systemd/user/wcf-client.service \
  usr/share/applications/wcf-client.desktop usr/share/doc/wcf-client/README.Linux; do
  cmp -s -- "$legacy_extract/$relative" "$current_extract/$relative" || \
    die "qualification wrapper packaging asset differs from candidate: /$relative"
done
sha256sum \
  "$legacy_extract/usr/lib/systemd/user/wcf-client.service" \
  "$legacy_extract/usr/share/applications/wcf-client.desktop" \
  "$legacy_extract/usr/share/doc/wcf-client/README.Linux" \
  >"$evidence_dir/qualification-wrapper-assets.sha256"
file "$legacy_extracted_binary" "$current_extracted_binary" "$gateway_binary" \
  >"$evidence_dir/input-file-types.txt"
for binary in "$legacy_extracted_binary" "$current_extracted_binary" "$gateway_binary"; do
  description="$(file -b -- "$binary")"
  [[ "$description" == ELF\ 64-bit* && "$description" == *'ARM aarch64'* \
    && "$description" == *'statically linked'* ]] || \
    die "input is not a static ARM64 ELF: $binary"
done

legacy_package_sha256="$(sha256sum "$legacy_package" | awk '{print $1}')"
current_package_sha256="$(sha256sum "$current_package" | awk '{print $1}')"
gateway_sha256="$(sha256sum "$gateway_binary" | awk '{print $1}')"
sha256sum "$legacy_package" "$legacy_checksums" "$current_package" "$gateway_binary" \
  >"$evidence_dir/input-sha256.txt"
cp -- "$legacy_checksums" "$evidence_dir/published-v1.0.16-checksums.txt"
cat >"$evidence_dir/legacy-wrapper-provenance.json" <<EOF
{
  "qualification_only": true,
  "published_release_artifact": false,
  "wrapper_kind": "qualification_only_published_raw_wrapper",
  "wrapper_label": "$legacy_wrapper_label",
  "published_asset_name": "wcf-client-linux-arm64",
  "published_binary_sha256": "$legacy_binary_sha256",
  "published_checksums_sha256": "$legacy_checksums_sha256",
  "wrapper_rpm_sha256": "$legacy_package_sha256"
}
EOF

manager_desktop="$(manager_value XDG_CURRENT_DESKTOP 2>/dev/null || true):$(manager_value DESKTOP_SESSION 2>/dev/null || true)"
[[ "${manager_desktop,,}" == *kde* || "${manager_desktop,,}" == *plasma* ]] || \
  die "systemd user manager does not identify KDE Plasma: $manager_desktop"
[[ "${manager_desktop,,}" != *gnome* && "${manager_desktop,,}" != *unity* \
  && "${manager_desktop,,}" != *cinnamon* ]] || die 'systemd manager desktop is ambiguous'
[[ "$(manager_value KDE_SESSION_VERSION 2>/dev/null || true)" == "$kde_session_version" ]] || \
  die 'systemd manager KDE_SESSION_VERSION differs from this process'
[[ -n "$(manager_value DBUS_SESSION_BUS_ADDRESS 2>/dev/null || true)" ]] || \
  die 'systemd manager has no DBus session address'

for name in HTTP_PROXY HTTPS_PROXY http_proxy https_proxy NO_PROXY no_proxy ALL_PROXY all_proxy \
  NODE_EXTRA_CA_CERTS REQUESTS_CA_BUNDLE SSL_CERT_FILE WCF_DISABLE_UPDATE_CHECK; do
  [[ -z "${!name:-}" ]] || die "inherited foreign environment value exists: $name"
  [[ -z "$(manager_value "$name" 2>/dev/null || true)" ]] || \
    die "systemd user environment already owns $name"
done
rpm -q chromium >/dev/null 2>&1 || die 'native Fedora Chromium must be installed'
rpm -q nss-tools >/dev/null 2>&1 || die 'nss-tools must be installed'
for dependency in systemd ca-certificates polkit xdg-utils; do
  rpm -q "$dependency" >/dev/null 2>&1 || die "required installed dependency is missing: $dependency"
done
[[ -f "$system_trust_bundle" && ! -L "$system_trust_bundle" ]] || \
  die 'RHEL extracted trust bundle must be a real regular file'
rpm -q wcf-client >/dev/null 2>&1 && die 'wcf-client is already installed'
for path in /usr/bin/wcf-client /usr/lib/systemd/user/wcf-client.service \
  /usr/share/applications/wcf-client.desktop /usr/share/doc/wcf-client \
  /usr/share/doc/wcf-client/README.Linux \
  "$state_dir" "$environment_file" "$user_unit" "$system_trust_anchor" \
  /usr/local/share/ca-certificates/webcook-firewall.crt \
  /etc/ssl/certs/webcook-firewall.pem "$system_trust_ownership" /var/lib/wcf-client \
  "$classic_nss_root" "$xdg_nss_root" "$polkit_rule"; do
  [[ ! -e "$path" && ! -L "$path" ]] || die "pre-existing state exists: $path"
done
assert_security_clean || die 'pre-existing KDE routing or trust state exists'
! systemctl --user is-active --quiet wcf-client.service || die 'pre-existing service is active'
! systemctl --user is-enabled --quiet wcf-client.service 2>/dev/null || \
  die 'pre-existing service is enabled'
! pgrep -u "$(id -u)" -f '(^|/)(chromium|chromium-browser)( |$)' >/dev/null 2>&1 || \
  die 'native Chromium is already running'
for port in 8400 8401 18431; do
  ! port_is_listening "$port" || die "TCP port $port is already listening"
done
kde_initial_mode="$(kde_mode)"
[[ -z "$kde_initial_mode" || "$kde_initial_mode" == 0 ]] || \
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
capture_package_inventory "$evidence_dir/rpm-packages-before.txt"

log_step 'Normalizing the exact systemd user parent fixture'
normalize_systemd_user_parent_modes || die 'systemd user parent normalization failed'
capture_security_snapshot "$evidence_dir/security-baseline.txt"
sha256sum "$system_trust_bundle" >"$evidence_dir/rhel-bundle-baseline.sha256"

log_step 'Installing the qualification-only published-binary wrapper through dnf'
[[ "$(sha256sum "$legacy_package" | awk '{print $1}')" == "$legacy_package_sha256" ]] || \
  die 'legacy wrapper changed after provenance audit'
package_attempted=1
sudo -n dnf -y --disablerepo='*' install "$legacy_package" \
  >"$evidence_dir/dnf-install-legacy.stdout.log" \
  2>"$evidence_dir/dnf-install-legacy.stderr.log"
installed_runtime_is_known || die 'installed legacy wrapper runtime is not exact'
[[ "$(rpm -q --qf '%{VERSION}-%{RELEASE} %{ARCH}' wcf-client)" == \
  "$legacy_version-1 aarch64" ]] || die 'installed legacy RPM identity mismatch'
[[ "$(/usr/bin/wcf-client --version)" == "wcf-client $legacy_version" ]] || \
  die 'installed legacy binary version mismatch'
rpm -q --qf '%{NAME} %{VERSION}-%{RELEASE} %{ARCH}\n' wcf-client \
  >"$evidence_dir/rpm-installed-legacy.txt"
rpm -V wcf-client >"$evidence_dir/rpm-verify-legacy.txt"
[[ ! -s "$evidence_dir/rpm-verify-legacy.txt" ]] || die 'legacy RPM verification failed'
rpm -q --scripts wcf-client >"$evidence_dir/rpm-installed-legacy-scripts.txt"
[[ ! -s "$evidence_dir/rpm-installed-legacy-scripts.txt" ]] || \
  die 'legacy RPM unexpectedly has lifecycle scripts'
[[ ! -e "$state_dir" && ! -L "$state_dir" \
  && ! -e "$user_unit" && ! -L "$user_unit" \
  && ! -e "$environment_file" && ! -L "$environment_file" ]] || \
  die 'legacy RPM lifecycle mutated per-user state'
assert_no_client_listeners || die 'legacy RPM lifecycle opened client listeners'
! port_is_listening 18431 || die 'legacy RPM lifecycle opened the gateway port'
! systemctl --user is-active --quiet wcf-client.service || \
  die 'legacy RPM lifecycle started the user service'
! systemctl --user is-enabled --quiet wcf-client.service 2>/dev/null || \
  die 'legacy RPM lifecycle enabled the user service'
capture_security_snapshot "$evidence_dir/security-after-legacy-rpm-install.txt"
cmp -s -- "$evidence_dir/security-baseline.txt" \
  "$evidence_dir/security-after-legacy-rpm-install.txt" || \
  die 'legacy RPM lifecycle changed OS routing or trust'
capture_package_inventory "$evidence_dir/rpm-packages-legacy.txt"
compare_package_inventory_without_client "$evidence_dir/rpm-packages-before.txt" \
  "$evidence_dir/rpm-packages-legacy.txt" || die 'legacy RPM install changed other packages'
sudo -n ls -lZ /usr/bin/wcf-client /usr/lib/systemd/user/wcf-client.service \
  >"$evidence_dir/selinux-package-contexts-legacy.txt"
[[ "$(getenforce)" == Enforcing ]] || die 'SELinux left Enforcing mode'

log_step 'Enrolling and starting the published unsupported Linux predecessor'
start_gateway "$legacy_version" "$legacy_build" || die 'legacy gateway did not become ready'
assert_no_client_listeners || die 'gateway startup unexpectedly opened client listeners'
WCF_DISABLE_UPDATE_CHECK=1 /usr/bin/wcf-client --enroll-only \
  --tenant-url "$gateway_url" --app-id smoke-new-app \
  >"$evidence_dir/enroll-legacy.stdout.log" 2>"$evidence_dir/enroll-legacy.stderr.log"
[[ -s "$config_file" ]] || die 'legacy enrollment did not persist configuration'
systemctl --user set-environment WCF_DISABLE_UPDATE_CHECK=1
manager_update_env_set=1
service_attempted=1
/usr/bin/wcf-client --install >"$evidence_dir/service-install-legacy.stdout.log" \
  2>"$evidence_dir/service-install-legacy.stderr.log"
systemctl --user is-active --quiet wcf-client.service || die 'legacy service is not active'
systemctl --user is-enabled --quiet wcf-client.service || die 'legacy service is not enabled'
wait_for_status legacy_unsupported "$legacy_version" \
  "$evidence_dir/status-legacy-unsupported.json" || die 'legacy unsupported status was not exact'
[[ -s "$policy_cache" && -s "$ca_cert" && -s "$ca_key" ]] || \
  die 'legacy durable policy/CA state is missing'
ca_fingerprint="$(openssl x509 -in "$ca_cert" -noout -fingerprint -sha256 | tr -d ':' | cut -d= -f2)"
ca_fingerprint="${ca_fingerprint^^}"
[[ -n "$ca_fingerprint" ]] || die 'could not identify preserved WCF CA'
nss_nickname="WebCook Firewall CA [$ca_fingerprint]"
printf '%s\n' "$ca_fingerprint" >"$evidence_dir/preserved-ca-sha256.txt"
cert_public_key_sha256="$(openssl x509 -in "$ca_cert" -pubkey -noout \
  | openssl pkey -pubin -outform DER 2>/dev/null | sha256sum | awk '{print $1}')"
key_public_key_sha256="$(openssl pkey -in "$ca_key" -pubout -outform DER 2>/dev/null \
  | sha256sum | awk '{print $1}')"
[[ -n "$cert_public_key_sha256" && "$cert_public_key_sha256" == "$key_public_key_sha256" ]] || \
  die 'preserved local CA certificate/private-key pair does not match'
openssl verify -CAfile "$ca_cert" "$ca_cert" >"$evidence_dir/preserved-ca-self-verify.txt"
printf '%s\n' "$cert_public_key_sha256" >"$evidence_dir/preserved-ca-public-key.sha256"
capture_client_listeners "$evidence_dir/listeners-legacy-before-refusal.txt" || \
  die 'legacy listeners are not loopback-only and owned by MainPID'
capture_security_snapshot "$evidence_dir/security-legacy-started.txt"
cmp -s -- "$evidence_dir/security-baseline.txt" "$evidence_dir/security-legacy-started.txt" || \
  die 'legacy startup mutated OS routing or trust state'

log_step 'Proving the legacy routing request fails closed without mutation'
refresh_csrf || die 'legacy dashboard CSRF bootstrap failed'
routing_attempted=1
legacy_enable_code="$(dashboard_post /api/proxy-env '{"enable":true}' \
  "$evidence_dir/routing-enable-legacy-unsupported.json")"
[[ "$legacy_enable_code" == 501 ]] || die "legacy enable returned HTTP $legacy_enable_code"
json_field_equals "$evidence_dir/routing-enable-legacy-unsupported.json" code routing_unsupported || \
  die 'legacy enable returned the wrong typed refusal'
wait_for_status legacy_unsupported "$legacy_version" \
  "$evidence_dir/status-legacy-after-refusal.json" || die 'legacy status changed after refusal'
capture_client_listeners "$evidence_dir/listeners-legacy-after-refusal.txt" || \
  die 'legacy refusal changed listener ownership'
cmp -s -- "$evidence_dir/listeners-legacy-before-refusal.txt" \
  "$evidence_dir/listeners-legacy-after-refusal.txt" || \
  die 'legacy routing refusal changed the listener set'
capture_security_snapshot "$evidence_dir/security-legacy-after-refusal.txt"
cmp -s -- "$evidence_dir/security-baseline.txt" \
  "$evidence_dir/security-legacy-after-refusal.txt" || \
  die 'legacy routing refusal mutated OS routing or trust state'
routing_attempted=0
curl --noproxy '*' --silent --show-error --fail --max-time 3 "$gateway_url/report" \
  >"$evidence_dir/gateway-report-legacy.json"
python3 - "$evidence_dir/gateway-report-legacy.json" <<'PY'
import json
import sys
report = json.load(open(sys.argv[1], encoding="utf-8"))
scenario = (report.get("scenarios") or {}).get("smoke-new-app") or {}
assert scenario.get("attempts") == 1
PY
capture_preserved_state legacy "$legacy_version" || die 'could not snapshot legacy durable state'

log_step 'Stopping legacy, upgrading in place, and proving transaction-time preservation'
systemctl --user stop wcf-client.service
assert_no_client_listeners || die 'legacy listeners remained after service stop'
stop_gateway
! port_is_listening 18431 || die 'legacy gateway listener remained after stop'
[[ "$(sha256sum "$current_package" | awk '{print $1}')" == "$current_package_sha256" ]] || \
  die 'candidate RPM changed after provenance audit'
sudo -n dnf -y --disablerepo='*' install "$current_package" \
  >"$evidence_dir/dnf-upgrade-current.stdout.log" \
  2>"$evidence_dir/dnf-upgrade-current.stderr.log"
systemctl --user daemon-reload
installed_runtime_is_known || die 'installed candidate runtime is not exact after upgrade'
[[ "$(sha256sum /usr/bin/wcf-client | awk '{print $1}')" == \
  "$current_binary_sha256" ]] || die 'installed candidate binary SHA-256 mismatch'
[[ "$(/usr/bin/wcf-client --version)" == "wcf-client $current_version" ]] || \
  die 'installed candidate binary version mismatch'
[[ "$(rpm -q --qf '%{VERSION}-%{RELEASE} %{ARCH}' wcf-client)" == \
  "$current_version-1 aarch64" ]] || die 'installed candidate RPM identity mismatch'
rpm -q --qf '%{NAME} %{VERSION}-%{RELEASE} %{ARCH}\n' wcf-client \
  >"$evidence_dir/rpm-installed-current.txt"
rpm -V wcf-client >"$evidence_dir/rpm-verify-current.txt"
[[ ! -s "$evidence_dir/rpm-verify-current.txt" ]] || die 'candidate RPM verification failed'
rpm -q --scripts wcf-client >"$evidence_dir/rpm-installed-current-scripts.txt"
[[ ! -s "$evidence_dir/rpm-installed-current-scripts.txt" ]] || \
  die 'candidate RPM unexpectedly has lifecycle scripts'
sudo -n ls -lZ /usr/bin/wcf-client /usr/lib/systemd/user/wcf-client.service \
  >"$evidence_dir/selinux-package-contexts-current.txt"
[[ "$(getenforce)" == Enforcing ]] || die 'SELinux left Enforcing mode during RPM upgrade'
assert_no_client_listeners || die 'RPM upgrade unexpectedly started the client'
capture_preserved_state candidate-transaction "$current_version" || \
  die 'could not snapshot state immediately after RPM transaction'
compare_preserved_state candidate-transaction 0 || \
  die 'RPM transaction changed config, signed cache, CA pair, or user unit'
capture_security_snapshot "$evidence_dir/security-after-rpm-upgrade.txt"
cmp -s -- "$evidence_dir/security-baseline.txt" \
  "$evidence_dir/security-after-rpm-upgrade.txt" || \
  die 'RPM upgrade transaction changed OS routing or trust'
capture_package_inventory "$evidence_dir/rpm-packages-current.txt"
compare_package_inventory_without_client "$evidence_dir/rpm-packages-before.txt" \
  "$evidence_dir/rpm-packages-current.txt" || die 'RPM upgrade changed another package'

log_step 'Starting the candidate offline from the exact persisted LKG'
systemctl --user restart wcf-client.service
wait_for_status candidate_cached "$current_version" \
  "$evidence_dir/status-candidate-offline-cache.json" || \
  die 'candidate did not start from the preserved offline policy cache'
capture_client_listeners "$evidence_dir/listeners-candidate-offline.txt" || \
  die 'offline candidate listeners are not exact'
capture_preserved_state candidate-offline "$current_version" || \
  die 'could not snapshot candidate offline state'
compare_preserved_state candidate-offline 1 || \
  die 'offline startup changed protected content or metadata beyond an atomic config replacement'

log_step 'Reconnecting the candidate without re-enrollment'
start_gateway "$current_version" "$current_build" || die 'candidate gateway did not become ready'
wait_for_status candidate_gateway "$current_version" \
  "$evidence_dir/status-candidate-gateway.json" || \
  die 'candidate did not reconnect with preserved enrollment'
curl --noproxy '*' --silent --show-error --fail --max-time 3 "$gateway_url/report" \
  >"$evidence_dir/gateway-report-candidate.json"
python3 - "$evidence_dir/gateway-report-candidate.json" <<'PY'
import json
import sys
report = json.load(open(sys.argv[1], encoding="utf-8"))
assert not (report.get("scenarios") or {}), report.get("scenarios")
PY
capture_preserved_state candidate-reconnected "$current_version" || \
  die 'candidate durable state disappeared after reconnect'
compare_reconnected_preserved_state || \
  die 'candidate reconnect did not perform the exact capability-only signed policy refresh'

log_step 'Enabling current Fedora KDE routing, RHEL trust, and native Chromium NSS trust'
install_polkit_exact || die 'could not install exact candidate trust authorization'
capture_client_listeners "$evidence_dir/listeners-candidate-before-enable.txt" || \
  die 'candidate listener baseline is invalid'
refresh_csrf || die 'candidate dashboard CSRF bootstrap failed'
routing_attempted=1
candidate_enable_code="$(dashboard_post /api/proxy-env '{"enable":true}' \
  "$evidence_dir/routing-enable-candidate.json")"
[[ "$candidate_enable_code" == 200 ]] || die "candidate enable returned HTTP $candidate_enable_code"
json_field_equals "$evidence_dir/routing-enable-candidate.json" ok true || \
  die 'candidate routing enable did not report success'
wait_for_status candidate_ready "$current_version" "$evidence_dir/status-candidate-ready.json" || \
  die 'candidate never reached exact ready routing/trust state'
capture_client_listeners "$evidence_dir/listeners-candidate-ready.txt" || \
  die 'candidate ready listeners are not exact'
cmp -s -- "$evidence_dir/listeners-candidate-before-enable.txt" \
  "$evidence_dir/listeners-candidate-ready.txt" || \
  die 'routing enable changed the service listener set'
[[ "$(kde_mode)" == 2 && "$(kde_pac)" == "$dashboard_url/proxy.pac" ]] || \
  die 'candidate KDE PAC is not exact'
assert_routing_environment_exact || die 'candidate process routing environment is incomplete'
[[ -f "$system_trust_anchor" && ! -L "$system_trust_anchor" ]] || \
  die 'candidate RHEL trust anchor is missing'
python3 - "$system_trust_anchor" <<'PY'
import os
import stat
import sys
info = os.lstat(sys.argv[1])
assert stat.S_ISREG(info.st_mode) and not stat.S_ISLNK(info.st_mode)
assert info.st_uid == 0 and info.st_gid == 0 and stat.S_IMODE(info.st_mode) == 0o644
PY
anchor_fingerprint="$(openssl x509 -in "$system_trust_anchor" -noout -fingerprint -sha256 \
  | tr -d ':' | cut -d= -f2)"
[[ "${anchor_fingerprint^^}" == "$ca_fingerprint" ]] || \
  die 'candidate installed the wrong RHEL CA identity'
bundle_has_exact_ca "$system_trust_bundle" "$ca_fingerprint" || \
  die 'RHEL effective trust bundle lacks the exact WCF CA'
validate_system_trust_ownership || die 'protected RHEL trust ownership is invalid'
validate_nss_ownership || die 'native Chromium NSS trust/provenance is invalid'
cp -- "$system_trust_ownership" "$evidence_dir/system-trust-ownership-enabled.json"
cp -- "$nss_ownership" "$evidence_dir/nss-trust-ownership-enabled.json"
certutil -L -d "sql:$classic_nss_database" >"$evidence_dir/nss-certutil-listing.txt"
ls -ldZ "$classic_nss_root" "$classic_nss_database" \
  "$classic_nss_database/cert9.db" "$classic_nss_database/key4.db" \
  "$classic_nss_database/pkcs11.txt" >"$evidence_dir/nss-selinux-contexts.txt"
sudo -n ls -ldZ "$system_trust_anchor" "$system_trust_ownership" \
  >"$evidence_dir/selinux-trust-contexts.txt"
[[ "$(getenforce)" == Enforcing ]] || die 'SELinux left Enforcing mode during trust setup'

log_step 'Disabling routing/trust and proving exact Fedora security cleanup'
candidate_disable_code="$(dashboard_post /api/proxy-env '{"enable":false}' \
  "$evidence_dir/routing-disable-candidate.json")"
[[ "$candidate_disable_code" == 200 ]] || die "candidate disable returned HTTP $candidate_disable_code"
json_field_equals "$evidence_dir/routing-disable-candidate.json" ok true || \
  die 'candidate routing disable did not report success'
wait_for_status candidate_disabled "$current_version" "$evidence_dir/status-candidate-disabled.json" || \
  die 'candidate did not return to disabled routing/trust state'
assert_security_clean || die 'candidate disable left KDE, RHEL, or NSS security residue'
compare_kde_foreign_state || die 'candidate cleanup changed unrelated kioslaverc state'
capture_client_listeners "$evidence_dir/listeners-candidate-disabled.txt" || \
  die 'candidate service listeners changed during disable'
cmp -s -- "$evidence_dir/listeners-candidate-ready.txt" \
  "$evidence_dir/listeners-candidate-disabled.txt" || \
  die 'candidate disable changed the service listener set'
capture_security_snapshot "$evidence_dir/security-candidate-disabled.txt"
cmp -s -- "$evidence_dir/security-baseline.txt" \
  "$evidence_dir/security-candidate-disabled.txt" || \
  die 'candidate disable did not restore the security baseline'
routing_attempted=0
security_cleanup_verified=1

log_step 'Removing service, sensitive state, RPM, and exact test fixtures'
/usr/bin/wcf-client --remove >"$evidence_dir/service-remove.stdout.log" \
  2>"$evidence_dir/service-remove.stderr.log"
service_attempted=0
[[ ! -e "$user_unit" && ! -L "$user_unit" ]] || die 'service unit remained after removal'
! systemctl --user is-active --quiet wcf-client.service || die 'service remained active'
! systemctl --user is-enabled --quiet wcf-client.service 2>/dev/null || \
  die 'service remained enabled'
assert_no_client_listeners || die 'client listeners remained after service removal'
/usr/bin/wcf-client --uninstall-cleanup >"$evidence_dir/uninstall-cleanup.stdout.log" \
  2>"$evidence_dir/uninstall-cleanup.stderr.log"
for path in "$config_file" "$policy_cache" "$ca_cert" "$ca_key"; do
  [[ ! -e "$path" && ! -L "$path" ]] || die "sensitive state remained: $path"
done
cleanup_runtime_residue_exact || die 'unexpected product runtime residue remained'
assert_security_clean || die 'security state returned after uninstall cleanup'
sudo -n dnf -y remove --no-autoremove wcf-client \
  >"$evidence_dir/dnf-remove-current.stdout.log" \
  2>"$evidence_dir/dnf-remove-current.stderr.log"
! rpm -q wcf-client >/dev/null 2>&1 || die 'candidate RPM remained installed'
for path in /usr/bin/wcf-client /usr/lib/systemd/user/wcf-client.service \
  /usr/share/applications/wcf-client.desktop /usr/share/doc/wcf-client \
  /usr/share/doc/wcf-client/README.Linux; do
  [[ ! -e "$path" && ! -L "$path" ]] || die "RPM removal retained payload: $path"
done
systemctl --user daemon-reload
capture_package_inventory "$evidence_dir/rpm-packages-after.txt"
cmp -s -- "$evidence_dir/rpm-packages-before.txt" "$evidence_dir/rpm-packages-after.txt" || \
  die 'RPM install/upgrade/remove changed another package'
remove_polkit_exact || die 'polkit fixture changed or could not be removed'
manager_unset_exact WCF_DISABLE_UPDATE_CHECK 1 || die 'update-check environment changed'
manager_update_env_set=0
stop_gateway
assert_no_client_listeners || die 'final client listeners are not closed'
! port_is_listening 18431 || die 'final gateway listener is not closed'
restore_systemd_user_parent_modes_exact || die 'systemd parent modes were not restored exactly'
record_mode_state || die 'mode restoration evidence could not be recorded'
capture_security_snapshot "$evidence_dir/security-final.txt"
cmp -s -- "$evidence_dir/security-baseline.txt" "$evidence_dir/security-final.txt" || \
  die 'final security state differs from the pristine baseline'
compare_kde_foreign_state || die 'final KDE foreign state differs from baseline'
kde_snapshot_captured=0
[[ "$(getenforce)" == Enforcing ]] || die 'SELinux is not Enforcing at completion'
capture_diagnostics

cat >"$evidence_dir/result.json" <<EOF
{
  "ok": true,
  "qualification_contract": "fedora_published_legacy_upgrade_v1",
  "distribution": "fedora",
  "architecture": "aarch64",
  "desktop": "kde",
  "selinux": "Enforcing",
  "legacy_version": "$legacy_version",
  "legacy_build": "$legacy_build",
  "legacy_binary_sha256": "$legacy_binary_sha256",
  "legacy_package_sha256": "$legacy_package_sha256",
  "legacy_published_asset_name": "wcf-client-linux-arm64",
  "legacy_published_checksums_sha256": "$legacy_checksums_sha256",
  "legacy_wrapper_kind": "qualification_only_published_raw_wrapper",
  "legacy_wrapper_label": "$legacy_wrapper_label",
  "legacy_wrapper_is_published_release_artifact": false,
  "legacy_wrapper_nonbinary_assets_match_candidate": true,
  "legacy_package_lifecycle_inert": true,
  "legacy_routing_state": "unsupported",
  "legacy_routing_code": "routing_unsupported",
  "legacy_enable_http_status": 501,
  "legacy_no_routing_or_trust_mutation": true,
  "legacy_listener_ownership_and_stability_verified": true,
  "current_version": "$current_version",
  "current_build": "$current_build",
  "current_binary_sha256": "$current_binary_sha256",
  "current_package_sha256": "$current_package_sha256",
  "gateway_sha256": "$gateway_sha256",
  "package_transaction_in_place_verified": true,
  "package_lifecycle_scripts_absent": true,
  "enrollment_preserved": true,
  "config_and_token_identity_preserved": true,
  "policy_cache_preserved": true,
  "ca_preserved": true,
  "ca_pair_preserved": true,
  "service_unit_preserved": true,
  "offline_persisted_lkg_verified": true,
  "reconnected_without_reenrollment": true,
  "current_kde_routing_verified": true,
  "current_rhel_trust_verified": true,
  "current_native_nss_trust_verified": true,
  "current_routing_and_trust_verified": true,
  "current_listener_ownership_verified": true,
  "manager_kde_session_verified": true,
  "kde_foreign_state_preserved": true,
  "rhel_bundle_baseline_restored": true,
  "listener_cleanup_verified": true,
  "systemd_user_parent_modes_normalized": true,
  "systemd_user_parent_modes_restored": true,
  "rpm_package_inventory_restored": true,
  "nss_pristine_state_restored": true,
  "security_cleanup_verified": true,
  "package_removed": true,
  "package_documentation_directory_removed": true
}
EOF
python3 - "$evidence_dir" <<'PY'
import hashlib
import os
import sys

root = sys.argv[1]
output = os.path.join(root, "evidence-sha256.txt")
with open(output, "w", encoding="utf-8") as stream:
    for name in sorted(os.listdir(root)):
        path = os.path.join(root, name)
        if name in {"evidence-sha256.txt", "smoke.log"} or not os.path.isfile(path):
            continue
        digest = hashlib.sha256()
        with open(path, "rb") as source:
            for chunk in iter(lambda: source.read(1024 * 1024), b""):
                digest.update(chunk)
        stream.write(f"{digest.hexdigest()}  {name}\n")
PY
qualification_complete=1
printf 'Published %s unsupported-to-%s Fedora upgrade qualification passed. Evidence: %s\n' \
  "$legacy_version" "$current_version" "$evidence_dir"
