#!/usr/bin/env bash
set -Eeuo pipefail

umask 077

usage() {
  cat <<'EOF'
Usage: scripts/qa/linux-client-legacy-upgrade-smoke.sh [options]

Required options:
  --legacy-package FILE
  --current-package FILE
  --gateway FILE
  --evidence-dir DIR
  --legacy-version VERSION
  --legacy-build BUILD
  --legacy-binary-sha256 SHA256
  --current-version VERSION
  --current-build BUILD
  --current-binary-sha256 SHA256

This Ubuntu-only disposable-VM test proves that an exact published raw-Linux
predecessor remains safely unsupported, preserves enrolled durable state across
the package upgrade, and becomes fully routable/trusted with the candidate.
It intentionally mutates package, systemd-user, GNOME routing, environment,
system/NSS trust, and local client state, then requires exact cleanup.
EOF
}

die() {
  printf 'linux-client-legacy-upgrade-smoke: %s\n' "$*" >&2
  exit 1
}

require_value() {
  [[ $# -ge 2 && -n "$2" ]] || die "missing value for $1"
}

legacy_package=''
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
    --current-package) require_value "$@"; current_package="$2"; shift 2 ;;
    --gateway) require_value "$@"; gateway_binary="$2"; shift 2 ;;
    --evidence-dir) require_value "$@"; evidence_dir="$2"; shift 2 ;;
    --legacy-version) require_value "$@"; legacy_version="$2"; shift 2 ;;
    --legacy-build) require_value "$@"; legacy_build="$2"; shift 2 ;;
    --legacy-binary-sha256)
      require_value "$@"; legacy_binary_sha256="${2,,}"; shift 2 ;;
    --current-version) require_value "$@"; current_version="$2"; shift 2 ;;
    --current-build) require_value "$@"; current_build="$2"; shift 2 ;;
    --current-binary-sha256)
      require_value "$@"; current_binary_sha256="${2,,}"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) usage >&2; die "unknown argument: $1" ;;
  esac
done

for required in legacy_package current_package gateway_binary evidence_dir \
  legacy_version legacy_build legacy_binary_sha256 current_version current_build \
  current_binary_sha256; do
  [[ -n "${!required}" ]] || { usage >&2; die "${required//_/-} is required"; }
done
[[ "$legacy_binary_sha256" =~ ^[0-9a-f]{64}$ ]] || die 'legacy binary SHA-256 is invalid'
[[ "$current_binary_sha256" =~ ^[0-9a-f]{64}$ ]] || die 'current binary SHA-256 is invalid'
[[ "$legacy_version" == '1.0.16' ]] || die 'the published legacy version must be exactly 1.0.16'
[[ "$legacy_build" == 'ff6fd731260278d3335c74937f59af0f3f47af2d' ]] || \
  die 'legacy build does not match the published v1.0.16 commit'
[[ "$legacy_binary_sha256" == \
  '80faa59daa7aba406d78e30192ed9832d1f799860a20ecc1c15dcd0bb748f721' ]] || \
  die 'legacy binary SHA-256 does not match the published v1.0.16 AMD64 asset'

[[ "${WCF_LINUX_LEGACY_UPGRADE_DISPOSABLE:-}" == 1 ]] || \
  die 'refusing destructive smoke without WCF_LINUX_LEGACY_UPGRADE_DISPOSABLE=1'
((EUID != 0)) || die 'run as the normal GNOME user, never as root'
[[ "$(uname -s)" == Linux ]] || die 'this smoke requires Linux'
. /etc/os-release
[[ "${ID:-}" == ubuntu ]] || die 'this legacy upgrade smoke requires Ubuntu'
for command in awk cmp curl dpkg dpkg-deb dpkg-query find gsettings openssl pgrep \
  python3 realpath sha256sum ss stat sudo systemctl; do
  command -v "$command" >/dev/null 2>&1 || die "required command is unavailable: $command"
done
sudo -n true >/dev/null 2>&1 || die 'passwordless sudo is required in the disposable VM'
[[ -n "${DBUS_SESSION_BUS_ADDRESS:-}" && -n "${XDG_RUNTIME_DIR:-}" ]] || \
  die 'an interactive systemd/DBus user session is required'
[[ -z "${XDG_CONFIG_HOME:-}" && -z "${XDG_DATA_HOME:-}" ]] || \
  die 'default XDG config/data homes are required'
[[ "$HOME" == /* && -d "$HOME" && ! -L "$HOME" ]] || die 'HOME must be a real absolute directory'
[[ "$(realpath -e -- "$HOME")" == "$HOME" ]] || die 'HOME must be canonical'
desktop="${XDG_CURRENT_DESKTOP:-}:${DESKTOP_SESSION:-}"
[[ "${desktop,,}" == *gnome* || "${desktop,,}" == *ubuntu* ]] || \
  die "a GNOME desktop session is required (detected $desktop)"
[[ "$(id -un)" =~ ^[A-Za-z_][A-Za-z0-9_-]*\$?$ ]] || die 'username is unsafe for polkit'

legacy_package="$(realpath -e -- "$legacy_package")"
current_package="$(realpath -e -- "$current_package")"
gateway_binary="$(realpath -e -- "$gateway_binary")"
evidence_dir="$(realpath -m -- "$evidence_dir")"
for package in "$legacy_package" "$current_package"; do
  [[ -f "$package" && ! -L "$package" && "$package" == *.deb ]] || \
    die "package must be a regular non-symlink DEB: $package"
done
[[ -f "$gateway_binary" && ! -L "$gateway_binary" && -x "$gateway_binary" ]] || \
  die 'gateway must be a regular non-symlink executable'
[[ ! -e "$evidence_dir" && ! -L "$evidence_dir" ]] || \
  die "evidence directory already exists: $evidence_dir"
mkdir -m 0700 -- "$evidence_dir"
exec > >(tee "$evidence_dir/smoke.log") 2>&1

run_token="$(printf '%s-%s-%s' "$(id -u)" "$$" "$(date +%s)" | \
  sha256sum | awk '{print substr($1,1,16)}')"
work_dir="$(mktemp -d "/tmp/wcf-linux-legacy-upgrade.${run_token}.XXXXXX")"
printf '%s\n' "$run_token" >"$work_dir/.wcf-linux-legacy-upgrade-owner"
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
system_trust_anchor=/usr/local/share/ca-certificates/webcook-firewall.crt
system_trust_ownership=/var/lib/wcf-client/ca-trust-ownership.json
nss_ownership="$state_dir/linux-nss-ca-trust-ownership.json"
nss_transaction="$state_dir/linux-nss-ca-trust-transaction.json"
polkit_rule="/etc/polkit-1/rules.d/49-wcf-linux-legacy-upgrade-$run_token.rules"
gateway_pid=''
gateway_generation=0
package_attempted=0
service_attempted=0
routing_attempted=0
polkit_installed=0
manager_update_env_set=0
manager_desktop_baseline_captured=0
manager_desktop_env_attempted=0
manager_xdg_desktop_present=0
manager_desktop_session_present=0
manager_xdg_desktop_before=""
manager_desktop_session_before=""
cleanup_failure=0
security_cleanup_verified=0
routing_ca_bundle=''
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

gnome_mode() {
  gsettings get org.gnome.system.proxy mode | \
    python3 -c 'import ast,sys; print(ast.literal_eval(sys.stdin.read().strip()))'
}

gnome_pac() {
  gsettings get org.gnome.system.proxy autoconfig-url | \
    python3 -c 'import ast,sys; print(ast.literal_eval(sys.stdin.read().strip()))'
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

port_is_listening() {
  local port="$1"
  ss -H -ltn | awk -v wanted=":$port" '$4 ~ wanted "$" {found=1} END {exit !found}'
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
  gateway_generation=$((gateway_generation + 1))
  "$gateway_binary" --listen 127.0.0.1:18431 \
    --expected-version "$expected_version" --expected-build "$expected_build" \
    >"$evidence_dir/gateway-$gateway_generation.stdout.log" \
    2>"$evidence_dir/gateway-$gateway_generation.stderr.log" &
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
  for path in "$system_trust_anchor" /etc/ssl/certs/webcook-firewall.pem \
    "$system_trust_ownership" "$state_dir/ca-trust-identity.json" \
    "$state_dir/linux-ca-trust-cleanup-required.json" "$nss_ownership" "$nss_transaction"; do
    [[ ! -e "$path" && ! -L "$path" ]] || return 1
  done
  if find /etc/ssl/certs -maxdepth 1 -type l \
    \( -name 'webcook-firewall.pem' -o -lname 'webcook-firewall.pem' \
      -o -lname '*/webcook-firewall.crt' \) -print -quit 2>/dev/null | grep -q .; then
    return 1
  fi
  return 0
}

assert_security_clean() {
  local name
  [[ "$(gnome_mode)" == none && -z "$(gnome_pac)" ]] || return 1
  [[ ! -e "$environment_file" && ! -L "$environment_file" ]] || return 1
  for name in HTTP_PROXY HTTPS_PROXY http_proxy https_proxy NO_PROXY no_proxy \
    NODE_EXTRA_CA_CERTS REQUESTS_CA_BUNDLE SSL_CERT_FILE; do
    [[ -z "$(manager_value "$name" 2>/dev/null || true)" ]] || return 1
  done
  assert_no_trust_residue
}

capture_security_snapshot() {
  local output="$1" name path
  {
    printf 'gnome_mode=%s\n' "$(gnome_mode)"
    printf 'gnome_pac=%s\n' "$(gnome_pac)"
    for name in HTTP_PROXY HTTPS_PROXY http_proxy https_proxy NO_PROXY no_proxy \
      NODE_EXTRA_CA_CERTS REQUESTS_CA_BUNDLE SSL_CERT_FILE; do
      printf 'manager_%s=%s\n' "$name" "$(manager_value "$name" 2>/dev/null || true)"
    done
    sha256sum /etc/hosts /etc/ssl/certs/ca-certificates.crt
    for path in "$environment_file" "$system_trust_anchor" \
      /etc/ssl/certs/webcook-firewall.pem "$system_trust_ownership" \
      "$nss_ownership" "$nss_transaction" "$HOME/.pki" \
      "$HOME/.local/share/pki/nssdb" "$HOME/snap/chromium"; do
      if [[ -e "$path" || -L "$path" ]]; then
        stat -c '%n|uid=%u|gid=%g|mode=%a|type=%F|device=%d|inode=%i' -- "$path"
      else
        printf '%s|absent\n' "$path"
      fi
    done
    find /etc/ssl/certs -maxdepth 1 -type l -printf '%f|%l\n' | LC_ALL=C sort | sha256sum
  } >"$output"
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
  [[ -f "$aggregate" && "$aggregate" != "$ca_cert" ]] || return 1
  [[ "$(manager_value REQUESTS_CA_BUNDLE 2>/dev/null || true)" == "$aggregate" ]] || return 1
  [[ -f "$environment_file" && ! -L "$environment_file" ]] || return 1
  openssl verify -CAfile "$aggregate" "$ca_cert" >/dev/null 2>&1 || return 1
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
  sha256sum "$config_file" "$policy_cache" "$ca_cert" "$ca_key" "$user_unit" \
    >"$evidence_dir/preserved-state-$prefix.sha256"
  stat -c '%n|uid=%u|gid=%g|mode=%a|type=%F|device=%d|inode=%i' \
    "$config_file" "$policy_cache" "$ca_cert" "$ca_key" "$user_unit" \
    >"$evidence_dir/preserved-state-$prefix.metadata"
  cp -- "$policy_cache" "$evidence_dir/policy-cache-$prefix.json"
  python3 - "$config_file" "$source_version" >"$evidence_dir/config-$prefix-redacted.json" <<'PY'
import hashlib
import json
import sys
path, source_version = sys.argv[1:]
config = json.load(open(path, encoding="utf-8"))
assert config.get("mode") == "org"
assert config.get("app_id") == "smoke-new-app"
assert config.get("tenant_url") == "http://127.0.0.1:18431"
assert isinstance(config.get("auth_token"), str) and config["auth_token"]
print(json.dumps({
    "app_id": config["app_id"],
    "auth_token_present": True,
    "auth_token_sha256": hashlib.sha256(config["auth_token"].encode()).hexdigest(),
    "mode": config["mode"],
    "source_version": source_version,
    "tenant_url": config["tenant_url"],
}, indent=2, sort_keys=True))
PY
}

compare_preserved_state() {
  local before="$evidence_dir/preserved-state-legacy.sha256"
  local after="$evidence_dir/preserved-state-candidate-offline.sha256"
  cmp -s -- "$before" "$after"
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
  [[ -d "$work_dir" && ! -L "$work_dir" && \
    -f "$work_dir/.wcf-linux-legacy-upgrade-owner" && \
    "$(cat "$work_dir/.wcf-linux-legacy-upgrade-owner")" == "$run_token" ]] || return 1
  rm -rf -- "$work_dir"
}

capture_diagnostics() {
  systemctl --user status wcf-client.service --no-pager \
    >"$evidence_dir/service-status.txt" 2>&1 || true
  journalctl --user -u wcf-client.service --no-pager \
    >"$evidence_dir/client-journal.log" 2>&1 || true
  dpkg-query -W -f='${Package} ${Version} ${Status}\n' wcf-client \
    >"$evidence_dir/dpkg-exit.txt" 2>&1 || true
  systemctl --user show-environment >"$evidence_dir/systemd-user-environment-exit.txt" 2>&1 || true
  {
    printf 'mode=%s\n' "$(gnome_mode 2>/dev/null || true)"
    printf 'pac=%s\n' "$(gnome_pac 2>/dev/null || true)"
  } >"$evidence_dir/gnome-routing-exit.txt"
}

on_exit() {
  local original_status=$?
  trap - EXIT INT TERM
  set +e
  capture_diagnostics
  if ((routing_attempted == 1)) && [[ -x /usr/bin/wcf-client ]]; then
    if refresh_csrf >/dev/null 2>&1; then
      dashboard_post /api/proxy-env '{"enable":false}' "$work_dir/trap-disable.json" >/dev/null 2>&1 || true
    fi
  fi
  if ((service_attempted == 1)) && [[ -x /usr/bin/wcf-client ]]; then
    /usr/bin/wcf-client --remove >"$evidence_dir/trap-remove.stdout.log" \
      2>"$evidence_dir/trap-remove.stderr.log" || cleanup_failure=1
  fi
  if [[ -x /usr/bin/wcf-client ]]; then
    /usr/bin/wcf-client --uninstall-cleanup >"$evidence_dir/trap-uninstall-cleanup.stdout.log" \
      2>"$evidence_dir/trap-uninstall-cleanup.stderr.log" || cleanup_failure=1
  fi
  stop_gateway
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
  if ((package_attempted == 1)); then
    sudo -n env DEBIAN_FRONTEND=noninteractive apt-get purge -y wcf-client \
      >"$evidence_dir/trap-package-purge.log" 2>&1 || cleanup_failure=1
  fi
  cleanup_runtime_residue_exact || cleanup_failure=1
  assert_security_clean || cleanup_failure=1
  [[ ! -e "$HOME/snap/chromium" && ! -L "$HOME/snap/chromium" ]] || cleanup_failure=1
  restore_systemd_user_parent_modes_exact || cleanup_failure=1
  record_mode_state || cleanup_failure=1
  remove_owned_work_dir || cleanup_failure=1
  if ((cleanup_failure == 1)); then
    printf '%s\n' 'Legacy upgrade cleanup was not exact.' \
      | tee "$evidence_dir/SECURITY-CLEANUP-FAILED.txt" >&2
    exit 1
  fi
  exit "$original_status"
}
trap on_exit EXIT INT TERM

log_step 'Preflight: refusing all pre-existing product, routing, trust, and browser state'
capture_manager_desktop_environment_observation \
  "$evidence_dir/manager-desktop-environment-pristine.json" || \
  die 'could not capture the systemd manager desktop-environment baseline'
manager_desktop_baseline_captured=1
[[ "$(dpkg-deb -f "$legacy_package" Package)" == wcf-client ]] || die 'legacy package name mismatch'
[[ "$(dpkg-deb -f "$current_package" Package)" == wcf-client ]] || die 'current package name mismatch'
[[ "$(dpkg-deb -f "$legacy_package" Version)" == "$legacy_version" ]] || die 'legacy DEB version mismatch'
[[ "$(dpkg-deb -f "$current_package" Version)" == "$current_version" ]] || die 'current DEB version mismatch'
host_arch="$(dpkg --print-architecture)"
[[ "$(dpkg-deb -f "$legacy_package" Architecture)" == "$host_arch" ]] || die 'legacy architecture mismatch'
[[ "$(dpkg-deb -f "$current_package" Architecture)" == "$host_arch" ]] || die 'current architecture mismatch'
! dpkg-query -W -f='${Status}' wcf-client 2>/dev/null | grep -q 'install ok installed' || \
  die 'wcf-client is already installed'
for path in "$state_dir" "$environment_file" "$user_unit" "$system_trust_anchor" \
  "$system_trust_ownership" /etc/ssl/certs/webcook-firewall.pem "$HOME/.pki" \
  "$HOME/.local/share/pki/nssdb" "$HOME/snap/chromium" "$polkit_rule"; do
  [[ ! -e "$path" && ! -L "$path" ]] || die "pre-existing state exists: $path"
done
assert_security_clean || die 'pre-existing routing or trust state exists'
! systemctl --user is-active --quiet wcf-client.service || die 'pre-existing service is active'
! systemctl --user is-enabled --quiet wcf-client.service 2>/dev/null || die 'pre-existing service is enabled'
! pgrep -u "$(id -u)" -f '(^|/)(chromium|chrome)( |$)' >/dev/null 2>&1 || \
  die 'Chromium is already running'
for port in 8400 8401 18431; do
  ! port_is_listening "$port" || die "TCP port $port is already listening"
done

log_step 'Normalizing the exact systemd user parent fixture'
normalize_systemd_user_parent_modes || die 'systemd user parent normalization failed'
capture_security_snapshot "$evidence_dir/security-baseline.txt"
sha256sum "$legacy_package" "$current_package" "$gateway_binary" >"$evidence_dir/input-sha256.txt"
dpkg-deb -I "$legacy_package" >"$evidence_dir/legacy-package.txt"
dpkg-deb -I "$current_package" >"$evidence_dir/current-package.txt"

log_step 'Installing the exact published legacy binary package'
package_attempted=1
sudo -n env DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "$legacy_package"
[[ "$(sha256sum /usr/bin/wcf-client | awk '{print $1}')" == "$legacy_binary_sha256" ]] || \
  die 'installed legacy binary does not match the published SHA-256'
[[ "$(/usr/bin/wcf-client --version)" == "wcf-client $legacy_version" ]] || \
  die 'installed legacy binary version mismatch'
dpkg-query -W -f='${Package} ${Version} ${Status}\n' wcf-client >"$evidence_dir/dpkg-legacy.txt"

log_step 'Enrolling and starting the published unsupported Linux predecessor'
start_gateway "$legacy_version" "$legacy_build" || die 'legacy gateway did not become ready'
WCF_DISABLE_UPDATE_CHECK=1 /usr/bin/wcf-client --enroll-only \
  --tenant-url "$gateway_url" --app-id smoke-new-app \
  >"$evidence_dir/enroll-legacy.stdout.log" 2>"$evidence_dir/enroll-legacy.stderr.log"
[[ -s "$config_file" ]] || die 'legacy enrollment did not persist configuration'
configure_service_desktop_environment || \
  die 'could not import and bind the GNOME desktop environment for the user service'
capture_manager_desktop_environment_observation \
  "$evidence_dir/manager-desktop-environment-service-bound.json" || \
  die 'could not capture the bound systemd manager desktop environment'
systemctl --user set-environment WCF_DISABLE_UPDATE_CHECK=1
manager_update_env_set=1
service_attempted=1
/usr/bin/wcf-client --install >"$evidence_dir/service-install-legacy.stdout.log" \
  2>"$evidence_dir/service-install-legacy.stderr.log"
wait_for_status legacy_unsupported "$legacy_version" \
  "$evidence_dir/status-legacy-unsupported.json" || die 'legacy unsupported status was not exact'
[[ -s "$policy_cache" && -s "$ca_cert" && -s "$ca_key" ]] || \
  die 'legacy durable policy/CA state is missing'
capture_security_snapshot "$evidence_dir/security-legacy-started.txt"
cmp -s "$evidence_dir/security-baseline.txt" "$evidence_dir/security-legacy-started.txt" || \
  die 'legacy startup mutated OS routing or trust state'

log_step 'Proving the legacy routing request fails closed without mutation'
refresh_csrf || die 'legacy dashboard CSRF bootstrap failed'
legacy_enable_code="$(dashboard_post /api/proxy-env '{"enable":true}' \
  "$evidence_dir/routing-enable-legacy-unsupported.json")"
[[ "$legacy_enable_code" == 501 ]] || die "legacy enable returned HTTP $legacy_enable_code"
json_field_equals "$evidence_dir/routing-enable-legacy-unsupported.json" code routing_unsupported || \
  die 'legacy enable returned the wrong typed refusal'
wait_for_status legacy_unsupported "$legacy_version" \
  "$evidence_dir/status-legacy-after-refusal.json" || die 'legacy status changed after refusal'
capture_security_snapshot "$evidence_dir/security-legacy-after-refusal.txt"
cmp -s "$evidence_dir/security-baseline.txt" "$evidence_dir/security-legacy-after-refusal.txt" || \
  die 'legacy routing refusal mutated OS routing or trust state'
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

log_step 'Upgrading in place and proving offline durable-state preservation'
systemctl --user stop wcf-client.service
sudo -n env DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "$current_package"
[[ "$(sha256sum /usr/bin/wcf-client | awk '{print $1}')" == "$current_binary_sha256" ]] || \
  die 'installed candidate binary SHA-256 mismatch'
[[ "$(/usr/bin/wcf-client --version)" == "wcf-client $current_version" ]] || \
  die 'installed candidate binary version mismatch'
dpkg-query -W -f='${Package} ${Version} ${Status}\n' wcf-client >"$evidence_dir/dpkg-current.txt"
stop_gateway
systemctl --user restart wcf-client.service
wait_for_status candidate_cached "$current_version" \
  "$evidence_dir/status-candidate-offline-cache.json" || \
  die 'candidate did not start from the preserved offline policy cache'
capture_preserved_state candidate-offline "$current_version" || \
  die 'could not snapshot candidate preserved state'
compare_preserved_state || die 'config, policy cache, CA pair, or user unit changed during upgrade'

log_step 'Reconnecting the candidate without re-enrollment'
start_gateway "$current_version" "$current_build" || die 'candidate gateway did not become ready'
wait_for_status candidate_gateway "$current_version" \
  "$evidence_dir/status-candidate-gateway.json" || die 'candidate did not reconnect with preserved enrollment'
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

log_step 'Enabling current Ubuntu routing and trust with the preserved CA'
install_polkit_exact || die 'could not install exact candidate trust authorization'
ca_fingerprint="$(openssl x509 -in "$ca_cert" -noout -fingerprint -sha256 | tr -d ':' | cut -d= -f2)"
[[ -n "$ca_fingerprint" ]] || die 'could not identify the preserved CA'
printf '%s\n' "$ca_fingerprint" >"$evidence_dir/preserved-ca-sha256.txt"
refresh_csrf || die 'candidate dashboard CSRF bootstrap failed'
routing_attempted=1
candidate_enable_code="$(dashboard_post /api/proxy-env '{"enable":true}' \
  "$evidence_dir/routing-enable-candidate.json")"
[[ "$candidate_enable_code" == 200 ]] || die "candidate enable returned HTTP $candidate_enable_code"
json_field_equals "$evidence_dir/routing-enable-candidate.json" ok true || \
  die 'candidate routing enable did not report success'
wait_for_status candidate_ready "$current_version" "$evidence_dir/status-candidate-ready.json" || \
  die 'candidate never reached exact ready routing/trust state'
[[ "$(gnome_mode)" == auto && "$(gnome_pac)" == "$dashboard_url/proxy.pac" ]] || \
  die 'candidate GNOME PAC is not exact'
assert_routing_environment_exact || die 'candidate process routing environment is incomplete'
[[ -f "$system_trust_anchor" && ! -L "$system_trust_anchor" ]] || \
  die 'candidate system trust anchor is missing'
anchor_fingerprint="$(openssl x509 -in "$system_trust_anchor" -noout -fingerprint -sha256 | tr -d ':' | cut -d= -f2)"
[[ "$anchor_fingerprint" == "$ca_fingerprint" ]] || die 'candidate installed the wrong CA identity'
[[ -f "$system_trust_ownership" && ! -L "$system_trust_ownership" ]] || \
  die 'candidate system trust ownership is missing'
[[ -f "$nss_ownership" && ! -L "$nss_ownership" ]] || \
  die 'candidate NSS trust ownership is missing'
cp -- "$system_trust_ownership" "$evidence_dir/system-trust-ownership-enabled.json"
cp -- "$nss_ownership" "$evidence_dir/nss-trust-ownership-enabled.json"

log_step 'Disabling routing/trust and proving exact candidate cleanup'
candidate_disable_code="$(dashboard_post /api/proxy-env '{"enable":false}' \
  "$evidence_dir/routing-disable-candidate.json")"
[[ "$candidate_disable_code" == 200 ]] || die "candidate disable returned HTTP $candidate_disable_code"
json_field_equals "$evidence_dir/routing-disable-candidate.json" ok true || \
  die 'candidate routing disable did not report success'
wait_for_status candidate_disabled "$current_version" "$evidence_dir/status-candidate-disabled.json" || \
  die 'candidate did not return to disabled routing/trust state'
assert_security_clean || die 'candidate disable left routing or trust residue'
[[ ! -e "$HOME/snap/chromium" && ! -L "$HOME/snap/chromium" ]] || \
  die 'candidate cleanup retained its test-created snap Chromium state'
routing_attempted=0

log_step 'Removing service, sensitive state, package, and exact test fixtures'
/usr/bin/wcf-client --remove >"$evidence_dir/service-remove.stdout.log" \
  2>"$evidence_dir/service-remove.stderr.log"
service_attempted=0
[[ ! -e "$user_unit" && ! -L "$user_unit" ]] || die 'service unit remained after removal'
! systemctl --user is-active --quiet wcf-client.service || die 'service remained active'
/usr/bin/wcf-client --uninstall-cleanup >"$evidence_dir/uninstall-cleanup.stdout.log" \
  2>"$evidence_dir/uninstall-cleanup.stderr.log"
for path in "$config_file" "$policy_cache" "$ca_cert" "$ca_key"; do
  [[ ! -e "$path" && ! -L "$path" ]] || die "sensitive state remained: $path"
done
sudo -n env DEBIAN_FRONTEND=noninteractive apt-get purge -y wcf-client
package_attempted=0
! dpkg-query -W -f='${Status}' wcf-client 2>/dev/null | grep -q 'install ok installed' || \
  die 'package remained installed'
remove_polkit_exact || die 'polkit fixture changed or could not be removed'
manager_unset_exact WCF_DISABLE_UPDATE_CHECK 1 || die 'update-check environment changed'
manager_update_env_set=0
restore_service_desktop_environment || \
  die 'systemd manager desktop environment changed concurrently'
capture_manager_desktop_environment_observation \
  "$evidence_dir/manager-desktop-environment-after-cleanup.json" || \
  die 'could not capture the restored systemd manager desktop environment'
cmp -s -- "$evidence_dir/manager-desktop-environment-pristine.json" \
  "$evidence_dir/manager-desktop-environment-after-cleanup.json" || \
  die 'systemd manager desktop environment was not restored exactly'
stop_gateway
cleanup_runtime_residue_exact || die 'unexpected runtime residue remained'
[[ ! -e "$state_dir" && ! -L "$state_dir" ]] || \
  die 'bounded product runtime-residue cleanup did not remove the state directory'
assert_security_clean || die 'final routing/trust cleanup was not exact'
restore_systemd_user_parent_modes_exact || die 'systemd parent modes were not restored exactly'
record_mode_state || die 'mode restoration evidence could not be recorded'
capture_security_snapshot "$evidence_dir/security-final.txt"
cmp -s "$evidence_dir/security-baseline.txt" "$evidence_dir/security-final.txt" || \
  die 'final security state differs from the pristine baseline'
security_cleanup_verified=1

cat >"$evidence_dir/result.json" <<EOF
{
  "ok": true,
  "qualification_contract": "ubuntu_published_legacy_upgrade_v1",
  "legacy_version": "$legacy_version",
  "legacy_build": "$legacy_build",
  "legacy_binary_sha256": "$legacy_binary_sha256",
  "legacy_routing_state": "unsupported",
  "legacy_enable_http_status": 501,
  "legacy_no_routing_or_trust_mutation": true,
  "current_version": "$current_version",
  "current_build": "$current_build",
  "current_binary_sha256": "$current_binary_sha256",
  "enrollment_preserved": true,
  "policy_cache_preserved": true,
  "ca_preserved": true,
  "service_unit_preserved": true,
  "current_routing_and_trust_verified": true,
  "systemd_user_parent_modes_normalized": true,
  "systemd_user_parent_modes_restored": true,
  "security_cleanup_verified": true
}
EOF

remove_owned_work_dir || die 'temporary work directory lost its ownership marker'
printf 'Published %s unsupported-to-%s Ubuntu upgrade qualification passed. Evidence: %s\n' \
  "$legacy_version" "$current_version" "$evidence_dir"
