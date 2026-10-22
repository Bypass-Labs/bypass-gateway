#!/usr/bin/env bash
set -Eeuo pipefail

umask 077

usage() {
  cat <<'EOF'
Usage: scripts/qa/linux-installed-product-journey.sh [options]

Required options:
  --candidate-deb FILE              Exact release candidate .deb
  --candidate-sha256 SHA256         Expected SHA-256 of the candidate .deb
  --demo-binary FILE                Exact Linux aifw-demo executable
  --demo-sha256 SHA256              Expected SHA-256 of the demo executable
  --extension-zip FILE              Release-shaped wcf-sensor-chrome.zip
  --extension-sha256 SHA256         Expected SHA-256 of the extension ZIP
  --expected-client-version VERSION Expected installed wcf-client version
  --expected-client-build BUILD     Expected enrolled wcf-client build ID
  --expected-extension-version VER  Expected extension manifest version
  --evidence-dir DIR                New directory in which evidence is retained

Optional:
  --configs-dir DIR                 Exact demo config tree (default: configs/demo)
  --download-release-version VER    Overall strict x.y.z release tag version
                                     (default: expected client version when strict semver)

This is a destructive installed-product acceptance test. It installs a package,
changes GNOME routing, installs WCF CA trust, changes /etc/hosts, installs a
temporary polkit rule, and starts native Chromium profiles. It runs only when
WCF_LINUX_INSTALLED_PRODUCT_DISPOSABLE=1 and refuses root, a non-GNOME session,
interactive sudo, or any pre-existing WCF/browser/routing state. Run it only as
the normal desktop user in a disposable Ubuntu GNOME VM. A running local
PostgreSQL server and passwordless `sudo -u postgres` are required; the harness
creates and later drops one randomly named, test-owned role and database.

The harness starts the supplied real aifw-demo binary on 127.0.0.1, creates a
real account, organization, and two active custom rules through Playwright,
enrolls the installed client, enables protection through the local dashboard
UI, drives native browser and two-profile extension traffic (including a real
application-only block and traffic after both profiles restart), and verifies the exact sanitized sixteen-event
journey in the real admin Activity UI. A parity result
is written only after every product assertion and exact cleanup has passed.
EOF
}

die() {
  printf 'linux-installed-product-journey: %s\n' "$*" >&2
  exit 1
}

require_value() {
  [[ $# -ge 2 && -n "$2" ]] || die "missing value for $1"
}

candidate_deb=""
candidate_sha256=""
demo_binary=""
demo_sha256=""
extension_zip=""
extension_sha256=""
expected_client_version=""
expected_client_build=""
expected_extension_version=""
download_release_version=""
evidence_dir=""
configs_dir=""

while (($#)); do
  case "$1" in
    --candidate-deb) require_value "$@"; candidate_deb="$2"; shift 2 ;;
    --candidate-sha256)
      require_value "$@"; candidate_sha256="$(printf '%s' "$2" | tr '[:upper:]' '[:lower:]')"; shift 2 ;;
    --demo-binary) require_value "$@"; demo_binary="$2"; shift 2 ;;
    --demo-sha256)
      require_value "$@"; demo_sha256="$(printf '%s' "$2" | tr '[:upper:]' '[:lower:]')"; shift 2 ;;
    --extension-zip) require_value "$@"; extension_zip="$2"; shift 2 ;;
    --extension-sha256)
      require_value "$@"; extension_sha256="$(printf '%s' "$2" | tr '[:upper:]' '[:lower:]')"; shift 2 ;;
    --expected-client-version)
      require_value "$@"; expected_client_version="$2"; shift 2 ;;
    --expected-client-build)
      require_value "$@"; expected_client_build="$2"; shift 2 ;;
    --expected-extension-version)
      require_value "$@"; expected_extension_version="$2"; shift 2 ;;
    --download-release-version)
      require_value "$@"; download_release_version="$2"; shift 2 ;;
    --evidence-dir) require_value "$@"; evidence_dir="$2"; shift 2 ;;
    --configs-dir) require_value "$@"; configs_dir="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) usage >&2; die "unknown argument: $1" ;;
  esac
done

for required in candidate_deb candidate_sha256 demo_binary demo_sha256 extension_zip \
  extension_sha256 expected_client_version expected_client_build \
  expected_extension_version evidence_dir; do
  [[ -n "${!required}" ]] || { usage >&2; die "${required//_/-} is required"; }
done

[[ "${WCF_LINUX_INSTALLED_PRODUCT_DISPOSABLE:-}" == 1 ]] || \
  die 'refusing destructive UAT without WCF_LINUX_INSTALLED_PRODUCT_DISPOSABLE=1'
((EUID != 0)) || die 'run as the normal GNOME desktop user, never as root'
[[ "$(uname -s)" == Linux ]] || die 'this UAT requires Linux'

for command in apt-get awk bash cat certutil chmod cmp cp curl cut date dirname \
  dpkg dpkg-deb dpkg-query env file find grep gsettings id install journalctl ln \
  mkdir mkfifo mktemp node npm openssl pg_isready pgrep pkexec psql python3 readlink \
  realpath rm rmdir seq setsid sha256sum sleep snap ss stat sudo systemctl \
  systemd-run tee timeout touch tr uname; do
  command -v "$command" >/dev/null 2>&1 || die "required command is unavailable: $command"
done
[[ -x /usr/bin/python3 ]] || die 'the exact system Python executable /usr/bin/python3 is required'
node_binary="$(realpath -e -- "$(command -v node)")"
npm_cli="$(realpath -e -- "$(command -v npm)")"
if ! /usr/bin/python3 -I - "$node_binary" "$npm_cli" <<'PY'
import os
import stat
import sys

uid = os.getuid()
node_binary, npm_cli = sys.argv[1:]
for path in (node_binary, npm_cli):
    info = os.lstat(path)
    if not stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode):
        raise SystemExit(f"runtime is not a canonical regular file: {path}")
    if info.st_uid not in {0, uid}:
        raise SystemExit(f"runtime has an unsafe owner: {path}")
    if stat.S_IMODE(info.st_mode) & 0o022:
        raise SystemExit(f"runtime is group/world writable: {path}")
if not os.access(node_binary, os.X_OK):
    raise SystemExit(f"Node.js runtime is not executable: {node_binary}")
PY
then
  die 'Node.js or npm resolves to an unsafe runtime file'
fi
ubuntu_id="$(awk -F= '$1 == "ID" {gsub(/^\"|\"$/, "", $2); print $2}' /etc/os-release 2>/dev/null)"
[[ "$ubuntu_id" == ubuntu ]] || die 'this installed-product journey requires Ubuntu'
sudo -n true >/dev/null 2>&1 || die 'passwordless sudo is required in the disposable VM'
[[ -n "${DBUS_SESSION_BUS_ADDRESS:-}" && -n "${XDG_RUNTIME_DIR:-}" ]] || \
  die 'an interactive systemd/DBus user session is required'
systemctl --user show-environment >/dev/null 2>&1 || die 'the systemd user manager is unavailable'
[[ -z "${XDG_CONFIG_HOME:-}" && -z "${XDG_DATA_HOME:-}" ]] || \
  die 'default XDG config/data homes are required for exact cleanup'
[[ "$HOME" == /* && -d "$HOME" && ! -L "$HOME" && "$(realpath -e -- "$HOME")" == "$HOME" ]] || \
  die 'HOME must be an absolute canonical directory, not a symlink'
[[ "$(stat -c '%u' -- "$HOME")" == "$(id -u)" ]] || die 'HOME is not owned by the current user'
desktop="${XDG_CURRENT_DESKTOP:-}:${DESKTOP_SESSION:-}"
[[ "${desktop,,}" == *gnome* || "${desktop,,}" == *ubuntu* ]] || \
  die "a GNOME desktop session is required (detected $desktop)"
[[ "$(id -un)" =~ ^[A-Za-z_][A-Za-z0-9_-]*\$?$ ]] || die 'username is unsafe for a polkit rule'

for digest in "$candidate_sha256" "$demo_sha256" "$extension_sha256"; do
  [[ "$digest" =~ ^[0-9a-f]{64}$ ]] || die 'every expected SHA-256 must be exactly 64 hexadecimal characters'
done
[[ "$expected_client_version" =~ ^[0-9]+(\.[0-9]+){2,3}$ ]] || \
  die 'expected client version must contain three or four numeric components'
[[ "$expected_extension_version" =~ ^[0-9]+(\.[0-9]+){1,3}$ ]] || \
  die 'expected extension version must contain two to four numeric components'
if [[ -z "$download_release_version" ]]; then download_release_version="$expected_client_version"; fi
[[ "$download_release_version" =~ ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]] || \
  die 'download release version must be strict three-component semver'
[[ "$expected_client_build" =~ ^[A-Za-z0-9][A-Za-z0-9._+-]{0,127}$ ]] || \
  die 'expected client build contains unsafe characters'

for input in "$candidate_deb" "$demo_binary" "$extension_zip"; do
  [[ -f "$input" && ! -L "$input" ]] || die "input is not a regular non-symlink file: $input"
done
candidate_deb="$(realpath -e -- "$candidate_deb")"
demo_binary="$(realpath -e -- "$demo_binary")"
extension_zip="$(realpath -e -- "$extension_zip")"
[[ "$candidate_deb" == *.deb && -f "$candidate_deb" && ! -L "$candidate_deb" ]] || \
  die 'candidate must be a regular non-symlink .deb'
[[ -x "$demo_binary" && -f "$demo_binary" && ! -L "$demo_binary" ]] || \
  die 'demo binary must be a regular executable non-symlink file'
[[ "$extension_zip" == *.zip && -f "$extension_zip" && ! -L "$extension_zip" ]] || \
  die 'extension must be a regular non-symlink .zip'

script_dir="$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
repo_root="$(realpath -e -- "$script_dir/../..")"
[[ "$script_dir" == "$repo_root/scripts/qa" ]] || die 'harness is not in the expected repository location'
if [[ -z "$configs_dir" ]]; then configs_dir="$repo_root/configs/demo"; fi
[[ -d "$configs_dir" && ! -L "$configs_dir" ]] || die 'demo configs must be a real directory'
configs_dir="$(realpath -e -- "$configs_dir")"
[[ -d "$configs_dir" && ! -L "$configs_dir" ]] || die 'demo configs path is invalid'

dashboard_helper="$script_dir/linux-dashboard-cdp.py"
dashboard_test="$script_dir/test_linux_dashboard_cdp.py"
traffic_helper="$script_dir/linux-browser-product-traffic.py"
extension_helper="$script_dir/linux-extension-product-journey.py"
cdp_helper="$script_dir/linux-extension-cdp.py"
upstream_helper="$script_dir/linux-fake-ai-upstream.py"
upstream_test="$script_dir/test_linux_fake_ai_upstream.py"
release_fixture_helper="$script_dir/linux-release-download-fixture.py"
product_spec="$repo_root/cmd/aifw-demo/webdemo/test/activity-linux-installed-real.spec.ts"
playwright_config="$repo_root/playwright.config.ts"
package_json="$repo_root/package.json"
package_lock="$repo_root/package-lock.json"
qa_inputs=(
  "$dashboard_helper" "$dashboard_test" "$traffic_helper" "$extension_helper" "$cdp_helper"
  "$upstream_helper" "$upstream_test" "$release_fixture_helper" "$product_spec" "$playwright_config"
  "$package_json" "$package_lock"
)
for helper in "${qa_inputs[@]}"; do
  [[ -f "$helper" && ! -L "$helper" ]] || die "trusted QA input is missing or a symlink: $helper"
done

if ! python3 - "$candidate_deb" "$demo_binary" "$extension_zip" "${qa_inputs[@]}" <<'PY'
import os
import stat
import sys

uid = os.getuid()
for path in sys.argv[1:]:
    info = os.lstat(path)
    assert stat.S_ISREG(info.st_mode) and not stat.S_ISLNK(info.st_mode), path
    assert info.st_uid in {0, uid}, (path, info.st_uid)
    assert not (stat.S_IMODE(info.st_mode) & 0o022), (path, oct(stat.S_IMODE(info.st_mode)))
PY
then
  die 'an artifact or QA input has unsafe ownership, type, or permissions'
fi
bash -n "${BASH_SOURCE[0]}" || die 'harness failed its own shell syntax check'
for helper in "$dashboard_helper" "$dashboard_test" "$traffic_helper" "$extension_helper" "$cdp_helper" \
  "$upstream_helper" "$upstream_test" "$release_fixture_helper"; do
  python3 - "$helper" <<'PY' || die "Python helper failed syntax validation: $helper"
import sys
path = sys.argv[1]
with open(path, encoding="utf-8") as stream:
    compile(stream.read(), path, "exec")
PY
done

env -u NODE_OPTIONS -u NODE_PATH \
  "$node_binary" -e 'const [major,minor]=process.versions.node.split(".").map(Number);process.exit(major>20||(major===20&&minor>=19)?0:1)' || \
  die 'Node.js 20.19 or newer is required'
env -u NODE_OPTIONS -u NODE_PATH "$node_binary" "$npm_cli" --version >/dev/null || \
  die 'npm is not runnable with the validated Node.js runtime'

evidence_dir="$(realpath -m -- "$evidence_dir")"
evidence_parent="$(dirname -- "$evidence_dir")"
[[ -d "$evidence_parent" && ! -L "$evidence_parent" && \
  "$(realpath -e -- "$evidence_parent")" == "$evidence_parent" ]] || \
  die 'evidence parent must be an existing canonical directory'
[[ "$(stat -c '%u' -- "$evidence_parent")" == "$(id -u)" ]] || \
  die 'evidence parent must be owned by the current user'
evidence_parent_mode="$(stat -c '%a' -- "$evidence_parent")"
(( (8#$evidence_parent_mode & 8#022) == 0 )) || die 'evidence parent must not be group/world writable'
[[ ! -e "$evidence_dir" && ! -L "$evidence_dir" ]] || \
  die "evidence directory already exists: $evidence_dir"
mkdir -m 0700 -- "$evidence_dir"
{
  printf 'node_binary=%s\n' "$node_binary"
  printf 'node_version=%s\n' "$(env -u NODE_OPTIONS -u NODE_PATH "$node_binary" --version)"
  printf 'node_sha256=%s\n' "$(sha256sum "$node_binary" | awk '{print $1}')"
  printf 'npm_cli=%s\n' "$npm_cli"
  printf 'npm_version=%s\n' \
    "$(env -u NODE_OPTIONS -u NODE_PATH "$node_binary" "$npm_cli" --version)"
  printf 'npm_cli_sha256=%s\n' "$(sha256sum "$npm_cli" | awk '{print $1}')"
} >"$evidence_dir/node-runtime.txt"
python3 "$dashboard_test" >"$evidence_dir/dashboard-helper-tests.stdout.log" \
  2>"$evidence_dir/dashboard-helper-tests.stderr.log" || \
  die 'dashboard CDP helper regression tests failed'
python3 "$upstream_test" >"$evidence_dir/upstream-helper-tests.stdout.log" \
  2>"$evidence_dir/upstream-helper-tests.stderr.log" || \
  die 'Linux browser fixture regression tests failed'

log_step() {
  printf '\n==> %s\n' "$*"
}

actual_candidate_sha="$(sha256sum "$candidate_deb" | awk '{print $1}')"
actual_demo_sha="$(sha256sum "$demo_binary" | awk '{print $1}')"
actual_extension_sha="$(sha256sum "$extension_zip" | awk '{print $1}')"
[[ "$actual_candidate_sha" == "$candidate_sha256" ]] || die 'candidate .deb SHA-256 mismatch'
[[ "$actual_demo_sha" == "$demo_sha256" ]] || die 'aifw-demo SHA-256 mismatch'
[[ "$actual_extension_sha" == "$extension_sha256" ]] || die 'extension ZIP SHA-256 mismatch'
{
  sha256sum "$candidate_deb" "$demo_binary" "$extension_zip"
} >"$evidence_dir/artifact-sha256.txt"
sha256sum "${qa_inputs[@]}" "${BASH_SOURCE[0]}" >"$evidence_dir/qa-input-sha256.txt"
file "$candidate_deb" "$demo_binary" "$extension_zip" >"$evidence_dir/input-file-types.txt"

python3 - "$configs_dir" "$(id -u)" >"$evidence_dir/demo-config-sha256.json" <<'PY'
import hashlib
import json
import os
import stat
import sys

root, expected_uid = sys.argv[1], int(sys.argv[2])
records = []
for current, directories, files in os.walk(root, topdown=True, followlinks=False):
    for name in [*directories, *files]:
        path = os.path.join(current, name)
        info = os.lstat(path)
        if stat.S_ISLNK(info.st_mode):
            raise SystemExit(f"symlink forbidden in demo configs: {path}")
        if info.st_uid not in {0, expected_uid} or stat.S_IMODE(info.st_mode) & 0o022:
            raise SystemExit(f"unsafe demo config ownership/mode: {path}")
        if name in files:
            if not stat.S_ISREG(info.st_mode):
                raise SystemExit(f"special demo config forbidden: {path}")
            digest = hashlib.sha256()
            with open(path, "rb") as stream:
                for chunk in iter(lambda: stream.read(1 << 20), b""):
                    digest.update(chunk)
            records.append({"path": os.path.relpath(path, root), "sha256": digest.hexdigest()})
        elif not stat.S_ISDIR(info.st_mode):
            raise SystemExit(f"special demo config directory forbidden: {path}")
if not records:
    raise SystemExit("demo config tree is empty")
print(json.dumps({"schema_version": 1, "files": sorted(records, key=lambda x: x["path"])}, indent=2))
PY

run_token="$(printf '%s-%s-%s' "$(id -u)" "$$" "$(date +%s%N)" | sha256sum | awk '{print substr($1,1,20)}')"
work_dir="$(mktemp -d "/tmp/wcf-linux-product.${run_token}.XXXXXX")"
printf '%s\n' "$run_token" >"$work_dir/.wcf-linux-product-owner"
[[ -d "$work_dir" && ! -L "$work_dir" && "$(realpath -e -- "$work_dir")" == "$work_dir" && \
  "$(stat -c '%u:%a' -- "$work_dir")" == "$(id -u):700" ]] || \
  die 'owned work directory failed its creation-time identity check'
work_dir_device="$(stat -c %d -- "$work_dir")"
work_dir_inode="$(stat -c %i -- "$work_dir")"
[[ "$work_dir_device" =~ ^[0-9]+$ && "$work_dir_inode" =~ ^[0-9]+$ ]] || \
  die 'could not bind the owned work-directory identity'
journey_log_fifo="$work_dir/journey-log.fifo"
secret_file="$work_dir/journey-secret.json"
secret_temp_file="${secret_file}.tmp.json"
downloaded_extension_zip="$work_dir/ui-downloaded-wcf-sensor-chrome.zip"
traffic_file="$evidence_dir/linux-product-traffic.json"
desktop_output="$evidence_dir/linux-product-desktop.json"
dashboard_output="$evidence_dir/linux-product-dashboard-routing.json"
upstream_hits="$evidence_dir/linux-product-upstream-hits.jsonl"
hosts_backup="$work_dir/hosts.before"
hosts_candidate="$work_dir/hosts.with-product-fixture"
cookie_jar="$work_dir/dashboard.cookies"
status_file="$work_dir/client-status.json"
demo_url='http://127.0.0.1:48082'
download_fixture_url='http://127.0.0.1:48083'
dashboard_url='http://127.0.0.1:8401'
proxy_url='http://localhost:8400'
polkit_rule="/etc/polkit-1/rules.d/49-wcf-linux-installed-product-${run_token}.rules"
upstream_unit="wcf-linux-installed-product-${run_token}.service"
environment_file="$HOME/.config/environment.d/90-wcf-client.conf"
system_trust_ownership='/var/lib/wcf-client/ca-trust-ownership.json'
root_state_dir='/var/lib/wcf-client'
root_state_marker="$root_state_dir/.wcf-linux-product-owner"
client_state="$HOME/.wcf"
client_state_marker="$client_state/.wcf-linux-product-owner"
client_config="$client_state/client-config.json"
policy_cache="$client_state/policy-v2-lkg.json"
ca_cert="$client_state/ca/wfca.crt"
ca_key="$client_state/ca/wfca.key"
nss_ownership="$client_state/linux-nss-ca-trust-ownership.json"
nss_transaction="$client_state/linux-nss-ca-trust-transaction.json"

demo_pid=""
demo_process_start=""
demo_executable_identity=""
download_fixture_pid=""
download_fixture_process_start=""
download_fixture_executable_identity=""
upstream_active=0
hosts_installed=0
polkit_installed=0
package_installed=0
service_installed=0
manager_update_env_set=0
manager_baseline_captured=0
product_secret_created=0
journey_email=""
journey_password=""
journey_token=""
journey_app_id=""
manager_desktop_env_attempted=0
manager_xdg_desktop_present=0
manager_desktop_session_present=0
manager_xdg_desktop_before=""
manager_desktop_session_before=""
routing_attempted=0
client_state_owned=0
root_state_owned=0
snap_root_owned=0
snap_parent_created=0
cleanup_verified=0
journey_verified=0
cleanup_failure=0
journey_log_fifo_created=0
journey_log_open=0
journey_log_fifo_device=""
journey_log_fifo_inode=""
journey_log_writer_open=0
journey_tee_pid=""
journey_tee_started=0
journey_tee_binary=""
journey_tee_process_start=""
journey_tee_executable_identity=""
journey_terminal_fds_saved=0
browser_pids=()
created_systemd_dirs=()
default_systemd_wants="$HOME/.config/systemd/user/default.target.wants"
user_service_unit="$HOME/.config/systemd/user/wcf-client.service"
user_service_wants_link="$default_systemd_wants/wcf-client.service"
default_systemd_wants_preexisted=0
snap_revision=""
snap_parent="$HOME/snap"
snap_root="$HOME/snap/chromium"
snap_user_root=""
snap_alias=""
snap_nss_db=""
browser_root=""
extension_dir=""
snap_root_marker=""
snap_root_device=""
snap_root_inode=""
ca_fingerprint=""
nss_nickname=""
routing_ca_bundle=""
database_owned=0
database_name="wcf_product_${run_token}"
database_role="wcf_product_role_${run_token}"
database_password=""
database_url=""
audit_hmac_key=""
download_fixture_python="$(realpath -e -- /usr/bin/python3)"
download_fixture_command=(
  /usr/bin/python3 "$release_fixture_helper"
  --listen 127.0.0.1 --port 48083
  --extension-zip "$extension_zip" --extension-sha256 "$extension_sha256"
  --release-version "$download_release_version"
)

gnome_value() {
  python3 -c 'import ast,sys; print(ast.literal_eval(sys.stdin.read().strip()))'
}

gnome_mode() {
  gsettings get org.gnome.system.proxy mode | gnome_value
}

gnome_pac() {
  gsettings get org.gnome.system.proxy autoconfig-url | gnome_value
}

port_is_listening() {
  local port="$1"
  ss -H -ltn | awk -v wanted=":$port" '$4 ~ wanted "$" {found=1} END {exit !found}'
}

process_start_time() {
  python3 - "$1" <<'PY'
import sys
with open(f"/proc/{int(sys.argv[1])}/stat", encoding="utf-8") as stream:
    tail = stream.read().rstrip().rsplit(") ", 1)[1].split()
assert len(tail) > 19 and tail[19].isdigit()
print(tail[19])
PY
}

process_executable_identity() {
  local pid="$1"
  # /proc/PID/exe is a procfs magic symlink. Always dereference it so the
  # identity is the executable target, not an unstable procfs link inode.
  stat -L -c '%d:%i' -- "/proc/$pid/exe"
}

wait_for_process_quiescent() {
  local pid="$1" attempts="$2"
  local attempt state=""
  for ((attempt = 0; attempt < attempts; attempt++)); do
    [[ -r "/proc/$pid/stat" ]] || return 0
    state="$(process_state "$pid" 2>/dev/null || true)"
    [[ "$state" == Z ]] && return 0
    sleep 0.05
  done
  [[ ! -r "/proc/$pid/stat" || "$(process_state "$pid" 2>/dev/null || true)" == Z ]]
}

journey_tee_is_exact() {
  [[ -n "$journey_tee_pid" && -n "$journey_tee_binary" && \
    -n "$journey_tee_process_start" && -n "$journey_tee_executable_identity" && \
    -e "/proc/$journey_tee_pid/exe" && \
    "$(realpath -e -- "/proc/$journey_tee_pid/exe" 2>/dev/null)" == "$journey_tee_binary" && \
    "$(process_start_time "$journey_tee_pid" 2>/dev/null)" == "$journey_tee_process_start" && \
    "$(process_executable_identity "$journey_tee_pid" 2>/dev/null)" == \
      "$journey_tee_executable_identity" ]]
}

process_command_exact() {
  local pid="$1"
  shift
  python3 - "/proc/$pid/cmdline" "$@" <<'PY'
import sys

path, *expected = sys.argv[1:]
with open(path, "rb") as stream:
    actual = [part.decode() for part in stream.read().split(b"\0") if part]
raise SystemExit(0 if actual == expected else 1)
PY
}

process_state() {
  local pid="$1" stat_line tail state
  [[ "$pid" =~ ^[1-9][0-9]*$ ]] || return 1
  IFS= read -r stat_line <"/proc/$pid/stat" || return 1
  # The comm field may itself contain spaces or right parentheses. Match the
  # final ") " delimiter, just like rsplit(") ", 1), then read the state byte.
  tail="${stat_line##*) }"
  [[ "$tail" != "$stat_line" ]] || return 1
  state="${tail%% *}"
  [[ "$state" =~ ^[A-Z]$ ]] || return 1
  printf '%s\n' "$state"
}

manager_value() {
  local name="$1"
  systemctl --user show-environment | awk -F= -v wanted="$name" \
    '$1 == wanted {sub(/^[^=]*=/, ""); print; found=1} END {exit !found}'
}

manager_unset_exact() {
  local name="$1" expected="$2" current
  if ! current="$(manager_value "$name" 2>/dev/null)"; then return 0; fi
  [[ "$current" == "$expected" ]] || return 1
  systemctl --user unset-environment "$name"
}

start_journey_log() {
  ((journey_log_fifo_created == 0 && journey_tee_started == 0 && \
    journey_terminal_fds_saved == 0 && journey_log_writer_open == 0 && \
    journey_log_open == 0)) || return 1
  mkfifo -m 0600 -- "$journey_log_fifo" || return 1
  journey_log_fifo_created=1
  journey_log_fifo_device="$(stat -c %d -- "$journey_log_fifo")" || return 1
  journey_log_fifo_inode="$(stat -c %i -- "$journey_log_fifo")" || return 1
  exec 3>&1 4>&2
  journey_terminal_fds_saved=1
  journey_tee_binary="$(realpath -e -- "$(command -v tee)")" || return 1
  tee "$evidence_dir/journey.log" <"$journey_log_fifo" >&3 2>&4 3>&- 4>&- 5>&- &
  journey_tee_pid=$!
  journey_tee_started=1
  exec 5>"$journey_log_fifo" || return 1
  journey_log_writer_open=1
  local actual=""
  for _attempt in $(seq 1 100); do
    actual="$(realpath -e -- "/proc/$journey_tee_pid/exe" 2>/dev/null || true)"
    [[ "$actual" == "$journey_tee_binary" ]] && break
    kill -0 "$journey_tee_pid" >/dev/null 2>&1 || return 1
    sleep 0.1
  done
  journey_tee_process_start="$(process_start_time "$journey_tee_pid")" || return 1
  journey_tee_executable_identity="$(process_executable_identity "$journey_tee_pid")" || return 1
  [[ "$actual" == "$journey_tee_binary" && \
    "$journey_tee_process_start" =~ ^[0-9]+$ && \
    "$journey_tee_executable_identity" =~ ^[0-9]+:[0-9]+$ && \
    "$(stat -c '%u:%a:%d:%i' -- "$journey_log_fifo" 2>/dev/null)" == \
      "$(id -u):600:${journey_log_fifo_device}:${journey_log_fifo_inode}" && \
    -p "$journey_log_fifo" && ! -L "$journey_log_fifo" ]] || return 1
  rm -f -- "$journey_log_fifo" || return 1
  [[ ! -e "$journey_log_fifo" && ! -L "$journey_log_fifo" ]] || return 1
  journey_log_fifo_created=0
  exec 1>&5 2>&1 || return 1
  journey_log_open=1
}

close_journey_log() {
  local tee_status=0 writer_was_open="$journey_log_writer_open"
  local tee_quiescent=0 tee_forced=0 tee_wait_status=0
  local quiescence_attempts=1
  if ((journey_terminal_fds_saved == 1)); then
    # Closing both pipe writers before waiting makes journey.log immutable for
    # the final credential scans. Restore the original terminal descriptors so
    # cleanup failures and the final result remain visible to the operator.
    exec 1>&3 2>&4
    exec 3>&- 4>&-
    journey_terminal_fds_saved=0
  fi
  journey_log_open=0
  if ((journey_log_writer_open == 1)); then
    exec 5>&-
    journey_log_writer_open=0
  fi
  if ((journey_tee_started == 1)); then
    if ((writer_was_open == 0)); then
      # Only a partially started logger can lack an owned writer. Its reader
      # may still be blocked opening the FIFO, so terminate that exact child.
      tee_status=1
    fi
    # A normal logger receives EOF once every owned writer is closed. Keep the
    # wait bounded in case a rejected child retained a writer: only signal the
    # exact tee process, and only reap it after /proc proves it exited or is a
    # zombie. This makes cleanup fail closed without ever hanging indefinitely.
    if ((writer_was_open == 1)); then quiescence_attempts=100; fi
    if wait_for_process_quiescent "$journey_tee_pid" "$quiescence_attempts"; then
      tee_quiescent=1
    else
      tee_status=1
      tee_forced=1
      if journey_tee_is_exact; then
        kill -TERM "$journey_tee_pid" >/dev/null 2>&1 || tee_status=1
        wait_for_process_quiescent "$journey_tee_pid" 40 && tee_quiescent=1
      fi
    fi
    if ((tee_quiescent == 0)); then
      tee_status=1
      tee_forced=1
      if journey_tee_is_exact; then
        kill -KILL "$journey_tee_pid" >/dev/null 2>&1 || tee_status=1
        wait_for_process_quiescent "$journey_tee_pid" 40 && tee_quiescent=1
      fi
    fi
    if ((tee_quiescent == 1)); then
      wait "$journey_tee_pid" || tee_wait_status=$?
      journey_tee_started=0
      if ((tee_forced == 0 && tee_wait_status != 0)); then tee_status=1; fi
    fi
  fi
  if ((journey_log_fifo_created == 1)); then
    if [[ -p "$journey_log_fifo" && ! -L "$journey_log_fifo" && \
        "$(stat -c '%u:%a' -- "$journey_log_fifo" 2>/dev/null)" == "$(id -u):600" ]]; then
      rm -f -- "$journey_log_fifo" || tee_status=1
    else
      tee_status=1
    fi
    [[ ! -e "$journey_log_fifo" && ! -L "$journey_log_fifo" ]] || tee_status=1
    journey_log_fifo_created=0
  fi
  return "$tee_status"
}

capture_manager_environment_observation() {
  local output="$1"
  python3 - "$output" <<'PY'
import hashlib
import json
import os
import subprocess
import sys

output = sys.argv[1]
allowed = (
    "XDG_CURRENT_DESKTOP", "DESKTOP_SESSION", "WCF_DISABLE_UPDATE_CHECK",
    "HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "NO_PROXY", "no_proxy",
    "ALL_PROXY", "all_proxy", "NODE_EXTRA_CA_CERTS", "REQUESTS_CA_BUNDLE", "SSL_CERT_FILE",
)
raw = subprocess.run(
    ["systemctl", "--user", "show-environment"], check=True,
    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
).stdout.splitlines()
environment = {}
for line in raw:
    name, separator, value = line.partition("=")
    if separator and name in allowed:
        environment[name] = value
hashed = {"XDG_CURRENT_DESKTOP", "DESKTOP_SESSION"}
observation = {
    "schema_version": 1,
    "fields": {
        name: {
            "present": name in environment,
            **({"sha256": hashlib.sha256(environment[name].encode()).hexdigest()}
               if name in environment and name in hashed else {}),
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

refresh_csrf() {
  rm -f -- "$cookie_jar"
  curl --noproxy '*' --silent --show-error --fail --max-time 3 \
    --cookie-jar "$cookie_jar" "$dashboard_url/api/health" >/dev/null || return 1
  csrf_token="$(awk '$6 == "wcf_csrf" {value=$7} END {print value}' "$cookie_jar")"
  [[ -n "$csrf_token" ]]
}

dashboard_post() {
  local path="$1" body="$2" output="$3"
  curl --noproxy '*' --silent --show-error --max-time 30 --output "$output" \
    --write-out '%{http_code}' --cookie "$cookie_jar" --header "X-WCF-CSRF: $csrf_token" \
    --header 'Content-Type: application/json' --request POST --data "$body" \
    "$dashboard_url$path"
}

wait_for_http() {
  local url="$1"
  for _attempt in $(seq 1 2400); do
    if curl --noproxy '*' --silent --fail --max-time 2 "$url" >/dev/null 2>&1; then return 0; fi
    sleep 0.1
  done
  return 1
}

wait_for_process_executable() {
  local pid="$1" expected="$2" actual
  for _attempt in $(seq 1 500); do
    kill -0 "$pid" >/dev/null 2>&1 || return 1
    actual="$(realpath -e -- "/proc/$pid/exe" 2>/dev/null || true)"
    [[ "$actual" == "$expected" ]] && return 0
    sleep 0.01
  done
  return 1
}

write_client_status_observation() {
  local output="${1:-$evidence_dir/client-policy-status-last.json}"
  local expected_state="${2:-inactive}"
  [[ "$output" == "$evidence_dir/"* && ! -L "$output" ]] || return 1
  if [[ -e "$output" ]]; then
    [[ -f "$output" && "$(stat -c '%u:%a' -- "$output")" == "$(id -u):600" ]] || return 1
  fi
  [[ "$expected_state" == inactive || "$expected_state" == protected ]] || return 1
  python3 - "$status_file" "$output" "$expected_client_version" "$expected_state" <<'PY'
import json
import os
import sys

source, output, expected_version, expected_state = sys.argv[1:]
with open(source, encoding="utf-8") as stream:
    status = json.load(stream)
allowed = (
    "mode", "enrolled", "authenticated", "platform", "version", "enforcement_on",
    "enforcement_ready", "routing_busy",
    "policy_sync_ready", "policy_sync_error", "policy_version", "bundle_version",
    "policy_source", "system_proxy_set", "system_proxy_auto_supported",
    "routing_state", "routing_code",
    "routing_detail", "routing_partial", "tls_trusted", "tls_trust_state",
    "tls_trust_code", "tls_trust_detail", "tls_trust_cleanup_required",
    "active_policies",
)
observation = {key: status[key] for key in allowed if key in status}
temporary = f"{output}.tmp-{os.getpid()}"
descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
    json.dump(observation, stream, indent=2, sort_keys=True)
    stream.write("\n")
    stream.flush()
    os.fsync(stream.fileno())
os.replace(temporary, output)
common_ok = (
    status.get("mode") == "org" and status.get("enrolled") is True
    and status.get("authenticated") is True and status.get("platform") == "linux"
    and status.get("version") == expected_version and status.get("enforcement_on") is True
    and status.get("policy_sync_ready") is True and bool(status.get("policy_version"))
    and bool(status.get("bundle_version")) and status.get("policy_source") == "gateway"
    and not status.get("policy_sync_error")
    and status.get("system_proxy_auto_supported") is True
    and status.get("tls_trust_cleanup_required") is False
)
if expected_state == "inactive":
    state_ok = (
        status.get("system_proxy_set") is False
        and status.get("routing_state") == "inactive"
        and status.get("tls_trusted") is False
    )
else:
    state_ok = (
        status.get("enforcement_ready") is True and not status.get("routing_busy")
        and status.get("system_proxy_set") is True
        and status.get("routing_state") == "ready"
        and status.get("routing_partial") is False
        and status.get("tls_trusted") is True
    )
ok = common_ok and state_ok
raise SystemExit(0 if ok else 1)
PY
}

wait_for_client_policy() {
  local session_ready=0
  for _attempt in $(seq 1 300); do
    if ((session_ready == 0)); then
      if refresh_csrf >/dev/null 2>&1; then
        session_ready=1
      else
        sleep 0.1
        continue
      fi
    fi
    if curl --noproxy '*' --silent --fail --max-time 2 --cookie "$cookie_jar" \
        --header "X-WCF-CSRF: $csrf_token" "$dashboard_url/api/status" \
        >"$status_file" 2>/dev/null && \
        write_client_status_observation; then
      return 0
    fi
    session_ready=0
    sleep 0.1
  done
	return 1
}

wait_for_client_protection() {
  local session_ready=0
  for _attempt in $(seq 1 300); do
    if ((session_ready == 0)); then
      if refresh_csrf >/dev/null 2>&1; then
        session_ready=1
      else
        sleep 0.1
        continue
      fi
    fi
    if curl --noproxy '*' --silent --fail --max-time 2 --cookie "$cookie_jar" \
        --header "X-WCF-CSRF: $csrf_token" "$dashboard_url/api/status" \
        >"$status_file" 2>/dev/null && \
        python3 - "$status_file" "$expected_client_version" <<'PY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as stream:
    status = json.load(stream)
ok = (
    status.get("mode") == "org" and status.get("enrolled") is True
    and status.get("authenticated") is True and status.get("platform") == "linux"
    and status.get("version") == sys.argv[2] and status.get("enforcement_on") is True
    and status.get("policy_sync_ready") is True and status.get("enforcement_ready") is True
    and not status.get("policy_sync_error") and not status.get("routing_busy")
    and status.get("system_proxy_set") is True and status.get("system_proxy_auto_supported") is True
    and status.get("routing_state") == "ready" and status.get("routing_partial") is False
    and status.get("tls_trusted") is True
    and status.get("tls_trust_cleanup_required") is False
)
raise SystemExit(0 if ok else 1)
PY
    then
      return 0
    fi
    session_ready=0
    sleep 0.1
  done
  return 1
}

capture_background_service_evidence() {
  local phase="$1" expected_invocation="$2"
  local current_invocation main_pid raw checked output
  [[ "$phase" == install || "$phase" == restart || "$phase" == protected-restart ]] || return 1
  [[ "$expected_invocation" =~ ^[0-9a-fA-F]{32}$ && \
    "$expected_invocation" != 00000000000000000000000000000000 ]] || return 1
  current_invocation="$(systemctl --user show wcf-client.service \
    --property=InvocationID --value)" || return 1
  main_pid="$(systemctl --user show wcf-client.service \
    --property=MainPID --value)" || return 1
  [[ "$current_invocation" == "$expected_invocation" && \
    "$main_pid" =~ ^[1-9][0-9]*$ && -r "/proc/$main_pid/environ" ]] || return 1
  raw="$work_dir/background-service-$phase.journal.jsonl"
  checked="$work_dir/background-service-$phase.json"
  output="$evidence_dir/background-service-$phase.json"
  [[ ! -e "$output" && ! -L "$output" ]] || return 1

  for _attempt in $(seq 1 50); do
    journalctl --user --no-pager -o json \
      "_SYSTEMD_INVOCATION_ID=$expected_invocation" >"$raw" 2>/dev/null || return 1
    rm -f -- "$checked"
    if python3 - "$raw" "/proc/$main_pid/environ" "$checked" \
        "$phase" "$expected_invocation" "$main_pid" <<'PY' 2>/dev/null
import json
import os
import shlex
import sys

journal_path, environ_path, output_path, phase, invocation, main_pid = sys.argv[1:]
events = []
with open(journal_path, encoding="utf-8") as stream:
    for line in stream:
        if not line.strip():
            continue
        record = json.loads(line)
        assert record.get("_SYSTEMD_INVOCATION_ID") == invocation
        message = record.get("MESSAGE", "")
        event = reason = ""
        try:
            payload = json.loads(message)
        except (TypeError, json.JSONDecodeError):
            try:
                fields = {}
                for token in shlex.split(str(message)):
                    key, separator, value = token.partition("=")
                    if separator:
                        fields[key] = value
                event, reason = fields.get("msg", ""), fields.get("reason", "")
            except ValueError:
                continue
        else:
            if isinstance(payload, dict):
                event, reason = payload.get("msg", ""), payload.get("reason", "")
        if event in ("browser_autolaunch", "browser_autolaunch_skipped"):
            events.append({"event": event, "reason": reason})
assert events == [{"event": "browser_autolaunch_skipped", "reason": "background_service"}]
with open(environ_path, "rb") as stream:
    environment = {}
    for field in stream.read().split(b"\0"):
        name, separator, value = field.partition(b"=")
        if separator:
            environment[name.decode()] = value.decode()
assert environment.get("SYSTEMD_EXEC_PID") == main_pid
result = {
    "schema_version": 1,
    "ok": True,
    "phase": phase,
    "invocation_id": invocation,
    "main_pid": int(main_pid),
    "systemd_exec_pid_matches": True,
    "journal_events": events,
    "browser_autolaunch_events": 0,
    "browser_autolaunch_skipped_events": 1,
    "browser_processes_after_service_start": 0,
}
descriptor = os.open(output_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
    json.dump(result, stream, indent=2, sort_keys=True)
    stream.write("\n")
PY
    then
      if pgrep -u "$(id -u)" \
          -f '(^|/)(chromium|chromium-browser|chrome)( |$)' >/dev/null 2>&1; then
        return 1
      fi
      install -m 0600 "$checked" "$output" || return 1
      return 0
    fi
    sleep 0.1
  done
  return 1
}

ensure_owned_directory() {
  local path="$1" parent
  parent="$(dirname -- "$path")"
  [[ -d "$parent" && ! -L "$parent" ]] || return 1
  if [[ ! -e "$path" && ! -L "$path" ]]; then
    mkdir -m 0700 -- "$path" || return 1
    created_systemd_dirs+=("$path")
    return 0
  fi
  [[ -d "$path" && ! -L "$path" && "$(realpath -e -- "$path")" == "$path" ]] || return 1
  local uid mode
  uid="$(stat -c '%u' -- "$path")" || return 1
  mode="$(stat -c '%a' -- "$path")" || return 1
  [[ "$uid" == "$(id -u)" && $((8#$mode & 8#022)) -eq 0 ]]
}

prepare_systemd_user_chain() {
  local path
  for path in "$HOME/.config" "$HOME/.config/systemd" "$HOME/.config/systemd/user"; do
    ensure_owned_directory "$path" || return 1
  done
  if [[ -e "$default_systemd_wants" || -L "$default_systemd_wants" ]]; then
    ensure_owned_directory "$default_systemd_wants" || return 1
    default_systemd_wants_preexisted=1
  fi
}

remove_created_systemd_dirs() {
  local index path
  if ((default_systemd_wants_preexisted == 0)) && \
    [[ -e "$default_systemd_wants" || -L "$default_systemd_wants" ]]; then
    [[ -d "$default_systemd_wants" && ! -L "$default_systemd_wants" && \
      "$(realpath -e -- "$default_systemd_wants")" == "$default_systemd_wants" && \
      "$(stat -c '%u' -- "$default_systemd_wants")" == "$(id -u)" && \
      -z "$(find "$default_systemd_wants" -mindepth 1 -maxdepth 1 -print -quit)" ]] || return 1
    rmdir -- "$default_systemd_wants" || return 1
  fi
  for ((index=${#created_systemd_dirs[@]} - 1; index >= 0; index--)); do
    path="${created_systemd_dirs[$index]}"
    [[ -d "$path" && ! -L "$path" && "$(realpath -e -- "$path")" == "$path" ]] || return 1
    rmdir -- "$path" || return 1
  done
  created_systemd_dirs=()
}

prepare_snap_root() {
  local uid mode type marker="$work_dir/snap-root.owner"
  [[ ! -e "$snap_root" && ! -L "$snap_root" ]] || return 1
  if [[ ! -e "$snap_parent" && ! -L "$snap_parent" ]]; then
    mkdir -m 0700 -- "$snap_parent" || return 1
    snap_parent_created=1
  else
    [[ -d "$snap_parent" && ! -L "$snap_parent" && \
      "$(realpath -e -- "$snap_parent")" == "$snap_parent" ]] || return 1
    read -r uid mode type < <(stat -c '%u %a %F' -- "$snap_parent") || return 1
    [[ "$uid" == "$(id -u)" && "$type" == directory && $((8#$mode & 8#022)) -eq 0 ]] || return 1
  fi
  mkdir -m 0700 -- "$snap_root" || return 1
  printf '%s\n' "$run_token" >"$marker"
  snap_root_marker="$snap_root/.wcf-linux-product-owner"
  printf '%s\n' "$run_token" >"$snap_root_marker" || return 1
  snap_root_device="$(stat -c '%d' -- "$snap_root")" || return 1
  snap_root_inode="$(stat -c '%i' -- "$snap_root")" || return 1
  snap_root_owned=1
  mkdir -m 0700 -- "$snap_user_root" || return 1
  ln -s -- "$snap_revision" "$snap_alias" || return 1
  [[ -L "$snap_alias" && "$(readlink -- "$snap_alias")" == "$snap_revision" ]] || return 1
  mkdir -m 0700 -- "$browser_root" || return 1
  printf '%s\n' "$run_token" >"$browser_root/.wcf-linux-product-owner"
}

remove_snap_root() {
  local marker="$work_dir/snap-root.owner"
  ((snap_root_owned == 1)) || return 0
  [[ -d "$snap_root" && ! -L "$snap_root" && "$snap_root" == "$HOME/snap/chromium" \
    && -f "$marker" && ! -L "$marker" && "$(<"$marker")" == "$run_token" ]] || return 1
  [[ "$(realpath -e -- "$snap_root")" == "$snap_root" && \
    "$(stat -c '%d' -- "$snap_root")" == "$snap_root_device" && \
    "$(stat -c '%i' -- "$snap_root")" == "$snap_root_inode" && \
    -f "$snap_root_marker" && ! -L "$snap_root_marker" && \
    "$(<"$snap_root_marker")" == "$run_token" ]] || return 1
  rm -rf -- "$snap_root" || return 1
  [[ ! -e "$snap_root" && ! -L "$snap_root" ]] || return 1
  snap_root_owned=0
  if ((snap_parent_created == 1)); then
    [[ -d "$snap_parent" && ! -L "$snap_parent" ]] || return 1
    rmdir -- "$snap_parent" || return 1
    snap_parent_created=0
  fi
}

prepare_client_state() {
  [[ ! -e "$client_state" && ! -L "$client_state" ]] || return 1
  mkdir -m 0700 -- "$client_state" || return 1
  printf '%s\n' "$run_token" >"$client_state_marker"
  client_state_owned=1
}

remove_client_state() {
  ((client_state_owned == 1)) || return 0
  [[ -d "$client_state" && ! -L "$client_state" && "$client_state" == "$HOME/.wcf" \
    && -f "$client_state_marker" && ! -L "$client_state_marker" \
    && "$(<"$client_state_marker")" == "$run_token" ]] || return 1
  rm -rf -- "$client_state" || return 1
  [[ ! -e "$client_state" && ! -L "$client_state" ]] || return 1
  client_state_owned=0
}

prepare_root_state() {
  [[ ! -e "$root_state_dir" && ! -L "$root_state_dir" ]] || return 1
  sudo -n install -d -o root -g root -m 0755 "$root_state_dir" || return 1
  printf '%s\n' "$run_token" >"$work_dir/root-state.owner"
  sudo -n install -o root -g root -m 0600 "$work_dir/root-state.owner" "$root_state_marker" || return 1
  root_state_owned=1
}

remove_root_state() {
  ((root_state_owned == 1)) || return 0
  [[ -d "$root_state_dir" && ! -L "$root_state_dir" && \
    "$(stat -c '%u:%g:%a' -- "$root_state_dir")" == '0:0:755' ]] || return 1
  sudo -n cmp -s -- "$root_state_marker" "$work_dir/root-state.owner" || return 1
  local entries
  entries="$(sudo -n find "$root_state_dir" -mindepth 1 -maxdepth 1 -printf '%f\n')" || return 1
  [[ "$entries" == '.wcf-linux-product-owner' ]] || return 1
  sudo -n rm -f -- "$root_state_marker" || return 1
  sudo -n rmdir -- "$root_state_dir" || return 1
  root_state_owned=0
}

stop_browsers() {
  local pid
  for pid in "${browser_pids[@]:-}"; do
    [[ -n "$pid" ]] || continue
    kill -TERM -- "-$pid" >/dev/null 2>&1 || true
  done
  for pid in "${browser_pids[@]:-}"; do
    [[ -n "$pid" ]] || continue
    for _attempt in $(seq 1 100); do
      kill -0 -- "-$pid" >/dev/null 2>&1 || break
      sleep 0.1
    done
    if kill -0 -- "-$pid" >/dev/null 2>&1; then
      kill -KILL -- "-$pid" >/dev/null 2>&1 || true
      cleanup_failure=1
    fi
    wait "$pid" 2>/dev/null || true
  done
  browser_pids=()
}

launch_browser() {
  local profile="$1" log_prefix="$2" initial_url="$3" proxy_mode="$4"
  shift 4
  local -a args=(
    --headless=new
    # This profile is credential-free, harness-owned, and deleted on exit.
    # Keep OS keyring prompts out of deterministic product qualification.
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
    --user-data-dir="$profile"
  )
  [[ "$profile" == "$browser_root/"* && ! -L "$profile" ]] || return 1
  mkdir -p -- "$profile" || return 1
  printf '%s\n' "$run_token" >"$profile/.wcf-linux-product-owner"
  rm -f -- "$profile/DevToolsActivePort"
  if [[ "$proxy_mode" == direct ]]; then
    args+=(--no-proxy-server)
  elif [[ "$proxy_mode" != system ]]; then
    return 1
  fi
  args+=("$@" "$initial_url")
  setsid env -u HTTP_PROXY -u HTTPS_PROXY -u http_proxy -u https_proxy \
    -u ALL_PROXY -u all_proxy -u NO_PROXY -u no_proxy \
    snap run chromium "${args[@]}" \
    >"$evidence_dir/${log_prefix}.stdout.log" \
    2>"$evidence_dir/${log_prefix}.stderr.log" \
    3>&- 4>&- 5>&- &
  local pid=$!
  browser_pids+=("$pid")
  for _attempt in $(seq 1 200); do
    [[ -s "$profile/DevToolsActivePort" ]] && return 0
    kill -0 "$pid" >/dev/null 2>&1 || return 1
    sleep 0.1
  done
  return 1
}

nss_db_has_exact_ca() {
  local db="$1" nickname="$2" expected_fingerprint="$3"
  local exported="$work_dir/nss-export.pem" got
  [[ -d "$db" && ! -L "$db" && -n "$nickname" && -n "$expected_fingerprint" ]] || return 1
  certutil -L -d "sql:$db" -n "$nickname" -a >"$exported" 2>/dev/null || return 1
  got="$(openssl x509 -in "$exported" -noout -fingerprint -sha256 2>/dev/null | tr -d ':' | cut -d= -f2)"
  [[ -n "$got" && "${got^^}" == "${expected_fingerprint^^}" ]] || return 1
  certutil -L -d "sql:$db" 2>/dev/null | python3 -c '
import sys
nickname = sys.argv[1]
matches = [line for line in sys.stdin.read().splitlines()
           if line.rstrip().endswith("C,,") and line.rstrip()[:-3].rstrip() == nickname]
raise SystemExit(0 if len(matches) == 1 else 1)
' "$nickname"
}

assert_no_trust_residue() {
  local anchor linked_anchor
  for anchor in /usr/local/share/ca-certificates/webcook-firewall.crt \
    /etc/pki/ca-trust/source/anchors/webcook-firewall.crt \
    /etc/ssl/certs/webcook-firewall.pem; do
    [[ "$(privileged_path_state "$anchor")" == absent ]] || return 1
  done
  linked_anchor="$(sudo -n find /etc/ssl/certs -maxdepth 1 -type l \
    \( -name 'webcook-firewall.pem' -o -lname 'webcook-firewall.pem' \
      -o -lname '*/webcook-firewall.crt' \) -print -quit 2>/dev/null)" || return 1
  [[ -z "$linked_anchor" ]] || return 1
  [[ "$(privileged_path_state "$system_trust_ownership")" == absent ]] || return 1
  [[ ! -e "$client_state/ca-trust-identity.json" && \
    ! -L "$client_state/ca-trust-identity.json" ]] || return 1
  [[ ! -e "$client_state/linux-ca-trust-cleanup-required.json" && \
    ! -L "$client_state/linux-ca-trust-cleanup-required.json" ]] || return 1
  [[ ! -e "$nss_ownership" && ! -L "$nss_ownership" && \
    ! -e "$nss_transaction" && ! -L "$nss_transaction" ]] || return 1
  if [[ -n "$snap_nss_db" && -n "$nss_nickname" && -n "$ca_fingerprint" ]] && \
    nss_db_has_exact_ca "$snap_nss_db" "$nss_nickname" "$ca_fingerprint"; then
    return 1
  fi
  return 0
}

assert_routing_environment_exact() {
  local name aggregate
  for name in HTTP_PROXY HTTPS_PROXY http_proxy https_proxy; do
    [[ "$(manager_value "$name" 2>/dev/null || true)" == "$proxy_url" ]] || return 1
  done
  for name in NO_PROXY no_proxy; do
    [[ "$(manager_value "$name" 2>/dev/null || true)" == 'localhost,127.0.0.1,::1' ]] || return 1
  done
  for name in ALL_PROXY all_proxy; do
    [[ -z "$(manager_value "$name" 2>/dev/null || true)" ]] || return 1
  done
  [[ "$(manager_value NODE_EXTRA_CA_CERTS 2>/dev/null || true)" == "$ca_cert" ]] || return 1
  aggregate="$(manager_value SSL_CERT_FILE 2>/dev/null || true)"
  [[ -f "$aggregate" && ! -L "$aggregate" && "$aggregate" != "$ca_cert" ]] || return 1
  [[ "$(manager_value REQUESTS_CA_BUNDLE 2>/dev/null || true)" == "$aggregate" ]] || return 1
  [[ -f "$environment_file" && ! -L "$environment_file" ]] || return 1
  python3 - "$environment_file" "$(id -u)" "$proxy_url" "$ca_cert" "$aggregate" <<'PY' || return 1
import json, os, stat, sys
path, uid, proxy, cert, aggregate = sys.argv[1:]
info = os.lstat(path)
assert stat.S_ISREG(info.st_mode) and not stat.S_ISLNK(info.st_mode)
assert info.st_uid == int(uid) and stat.S_IMODE(info.st_mode) == 0o600
with open(path, encoding="utf-8") as stream:
    lines = stream.read().splitlines()
assert lines and lines.pop(0) == "# Managed by WebCook Firewall. Do not edit."
names = ["HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "NO_PROXY", "no_proxy",
         "NODE_EXTRA_CA_CERTS", "REQUESTS_CA_BUNDLE", "SSL_CERT_FILE"]
expected = {name: proxy for name in names[:4]}
expected.update({"NO_PROXY": "localhost,127.0.0.1,::1", "no_proxy": "localhost,127.0.0.1,::1",
                 "NODE_EXTRA_CA_CERTS": cert, "REQUESTS_CA_BUNDLE": aggregate,
                 "SSL_CERT_FILE": aggregate})
assert len(lines) == len(names)
for line, name in zip(lines, names):
    key, separator, encoded = line.partition("=")
    assert separator and key == name and json.loads(encoded) == expected[name]
PY
  openssl verify -CAfile "$aggregate" "$ca_cert" >/dev/null 2>&1 || return 1
  routing_ca_bundle="$aggregate"
}

assert_security_clean() {
  local name
  [[ "$(gnome_mode)" == none && -z "$(gnome_pac)" ]] || return 1
  [[ ! -e "$environment_file" && ! -L "$environment_file" ]] || return 1
  for name in HTTP_PROXY HTTPS_PROXY http_proxy https_proxy NO_PROXY no_proxy \
    ALL_PROXY all_proxy NODE_EXTRA_CA_CERTS REQUESTS_CA_BUNDLE SSL_CERT_FILE \
    WCF_DISABLE_UPDATE_CHECK; do
    ! manager_value "$name" >/dev/null 2>&1 || return 1
  done
  assert_no_trust_residue
}

restore_hosts_exact() {
  ((hosts_installed == 1)) || return 0
  if sudo -n cmp -s -- /etc/hosts "$hosts_backup"; then
    hosts_installed=0
    return 0
  fi
  sudo -n cmp -s -- /etc/hosts "$hosts_candidate" || return 1
  sudo -n cp -- "$hosts_backup" /etc/hosts || return 1
  hosts_installed=0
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

assert_user_service_absent() {
  local load_state
  systemctl --user is-active --quiet wcf-client.service && return 1
  [[ ! -e "$user_service_unit" && ! -L "$user_service_unit" && \
    ! -e "$user_service_wants_link" && ! -L "$user_service_wants_link" ]] || return 1
  load_state="$(systemctl --user show wcf-client.service \
    --property=LoadState --value 2>/dev/null)" || return 1
  [[ -z "$load_state" || "$load_state" == not-found ]]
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

stop_demo() {
  [[ -n "$demo_pid" ]] || return 0
  if kill -0 "$demo_pid" >/dev/null 2>&1; then
    [[ -e "/proc/$demo_pid/exe" && \
      "$(realpath -e -- "/proc/$demo_pid/exe")" == "$demo_binary" && \
      "$(process_executable_identity "$demo_pid")" == "$demo_executable_identity" && \
      "$(process_start_time "$demo_pid")" == "$demo_process_start" ]] || return 1
    kill -TERM "$demo_pid" >/dev/null 2>&1 || return 1
    for _attempt in $(seq 1 100); do
      kill -0 "$demo_pid" >/dev/null 2>&1 || break
      sleep 0.1
    done
    if kill -0 "$demo_pid" >/dev/null 2>&1; then
      kill -KILL "$demo_pid" >/dev/null 2>&1 || true
      wait "$demo_pid" 2>/dev/null || true
      demo_pid=""
      return 1
    fi
  fi
  wait "$demo_pid" 2>/dev/null || true
  demo_pid=""
}

stop_download_fixture() {
  [[ -n "$download_fixture_pid" ]] || return 0
  if [[ "$(process_state "$download_fixture_pid" 2>/dev/null || true)" == Z ]]; then
    wait "$download_fixture_pid" 2>/dev/null || true
    download_fixture_pid=""
    return 0
  fi
  if kill -0 "$download_fixture_pid" >/dev/null 2>&1; then
    [[ -e "/proc/$download_fixture_pid/exe" && \
      "$(realpath -e -- "/proc/$download_fixture_pid/exe")" == "$download_fixture_python" && \
      "$(process_executable_identity "$download_fixture_pid")" == \
        "$download_fixture_executable_identity" && \
      "$(process_start_time "$download_fixture_pid")" == "$download_fixture_process_start" ]] || return 1
    process_command_exact "$download_fixture_pid" "${download_fixture_command[@]}" || return 1
    kill -TERM "$download_fixture_pid" >/dev/null 2>&1 || return 1
    for _attempt in $(seq 1 100); do
      [[ "$(process_state "$download_fixture_pid" 2>/dev/null || true)" != Z ]] || break
      kill -0 "$download_fixture_pid" >/dev/null 2>&1 || break
      sleep 0.1
    done
    if kill -0 "$download_fixture_pid" >/dev/null 2>&1 && \
        [[ "$(process_state "$download_fixture_pid" 2>/dev/null || true)" != Z ]]; then
      kill -KILL "$download_fixture_pid" >/dev/null 2>&1 || true
      wait "$download_fixture_pid" 2>/dev/null || true
      download_fixture_pid=""
      return 1
    fi
  fi
  wait "$download_fixture_pid" 2>/dev/null || true
  download_fixture_pid=""
}

cleanup_database() {
  ((database_owned == 1)) || return 0
  [[ "$database_name" =~ ^wcf_product_[0-9a-f]{20}$ && \
    "$database_role" =~ ^wcf_product_role_[0-9a-f]{20}$ ]] || return 1
  local database_owner database_count role_count
  database_count="$(sudo -n -u postgres psql -X -Atq --dbname postgres \
    -c "SELECT count(*) FROM pg_database WHERE datname = '$database_name'")" || return 1
  role_count="$(sudo -n -u postgres psql -X -Atq --dbname postgres \
    -c "SELECT count(*) FROM pg_roles WHERE rolname = '$database_role'")" || return 1
  if [[ "$database_count" == 1 ]]; then
    database_owner="$(sudo -n -u postgres psql -X -Atq --dbname postgres \
      -c "SELECT pg_get_userbyid(datdba) FROM pg_database WHERE datname = '$database_name'")" || return 1
    [[ "$database_owner" == "$database_role" ]] || return 1
    sudo -n -u postgres psql -X -v ON_ERROR_STOP=1 --dbname postgres \
      -c "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = '$database_name' AND pid <> pg_backend_pid()" \
      >"$evidence_dir/postgres-terminate.stdout.log" \
      2>"$evidence_dir/postgres-terminate.stderr.log" || return 1
    sudo -n -u postgres psql -X -v ON_ERROR_STOP=1 --dbname postgres \
      -c "DROP DATABASE $database_name" \
      >"$evidence_dir/postgres-drop-database.stdout.log" \
      2>"$evidence_dir/postgres-drop-database.stderr.log" || return 1
  elif [[ "$database_count" != 0 ]]; then
    return 1
  fi
  if [[ "$role_count" == 1 ]]; then
    sudo -n -u postgres psql -X -v ON_ERROR_STOP=1 --dbname postgres \
      -c "DROP ROLE $database_role" \
      >"$evidence_dir/postgres-drop-role.stdout.log" \
      2>"$evidence_dir/postgres-drop-role.stderr.log" || return 1
  elif [[ "$role_count" != 0 ]]; then
    return 1
  fi
  database_count="$(sudo -n -u postgres psql -X -Atq --dbname postgres \
    -c "SELECT count(*) FROM pg_database WHERE datname = '$database_name'")" || return 1
  role_count="$(sudo -n -u postgres psql -X -Atq --dbname postgres \
    -c "SELECT count(*) FROM pg_roles WHERE rolname = '$database_role'")" || return 1
  [[ "$database_count" == 0 && "$role_count" == 0 ]] || return 1
  printf 'database=%s\nrole=%s\ndatabase_count=0\nrole_count=0\n' \
    "$database_name" "$database_role" >"$evidence_dir/postgres-after-cleanup.txt"
  database_owned=0
}

scan_evidence_credentials() {
  local credential_kind="$1"
  shift
  python3 - "$evidence_dir" "$credential_kind" "$@" <<'PY'
import json
import os
import stat
import sys

root, credential_kind, *secret_sources = sys.argv[1:]
if credential_kind == "database":
    replacement = b"[REDACTED-EPHEMERAL-DB-SECRET]"
    marker_name = "EPHEMERAL-DB-SECRET-SCAN-FAILED.txt"
elif credential_kind == "product":
    replacement = b"[REDACTED-EPHEMERAL-PRODUCT-CREDENTIAL]"
    marker_name = "EPHEMERAL-PRODUCT-CREDENTIAL-SCAN-FAILED.txt"
else:
    raise SystemExit(1)

raw_values = [
    value for number in range(1, 4)
    if isinstance((value := os.environ.get(f"WCF_QA_SECRET_{number}", "")), str) and value
]
pre_scan_failures = []
if credential_kind == "product" and len(raw_values) < 3:
    for secret_source in secret_sources:
        if not os.path.lexists(secret_source):
            continue
        try:
            info = os.lstat(secret_source)
            if not stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode):
                raise OSError("unsafe product secret source")
            with open(secret_source, encoding="utf-8") as stream:
                secret = json.load(stream)
        except (OSError, ValueError, TypeError):
            pre_scan_failures.append("product-secret-source-error")
            continue
        for name in ("password", "token", "app_id"):
            value = secret.get(name)
            if isinstance(value, str) and value:
                raw_values.append(value)
if not raw_values:
    raise SystemExit(1)
values = sorted({value.encode() for value in raw_values}, key=len, reverse=True)
maximum_value_length = max(map(len, values))
structural_failures = list(pre_scan_failures)
redacted_files = 0


def record_walk_error(_error):
    structural_failures.append("walk-error")


def open_verified(path, expected):
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(path, flags)
    actual = os.fstat(descriptor)
    if (not stat.S_ISREG(actual.st_mode)
            or (actual.st_dev, actual.st_ino) != (expected.st_dev, expected.st_ino)):
        os.close(descriptor)
        raise OSError("evidence file identity changed")
    return os.fdopen(descriptor, "rb")


def contains_credential(path, expected):
    overlap = b""
    with open_verified(path, expected) as stream:
        for chunk in iter(lambda: stream.read(1 << 20), b""):
            payload = overlap + chunk
            if any(value in payload for value in values):
                return True
            overlap = payload[-(maximum_value_length - 1):] if maximum_value_length > 1 else b""
    return False


def redact_credentials(path, expected):
    temporary = f"{path}.redacted-{os.getpid()}"
    descriptor = os.open(
        temporary,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_CLOEXEC", 0),
        0o600,
    )
    try:
        with open_verified(path, expected) as source:
            with os.fdopen(descriptor, "wb") as target:
                descriptor = None
                pending = b""
                while True:
                    chunk = source.read(1 << 20)
                    at_eof = not chunk
                    pending += chunk
                    while pending:
                        safe_starts = len(pending) if at_eof else max(
                            0, len(pending) - maximum_value_length + 1
                        )
                        if safe_starts == 0:
                            break
                        match_position = None
                        matched_value = None
                        for value in values:
                            position = pending.find(value)
                            if position < 0 or position >= safe_starts:
                                continue
                            if (match_position is None or position < match_position
                                    or (position == match_position and len(value) > len(matched_value))):
                                match_position = position
                                matched_value = value
                        if match_position is None:
                            target.write(pending[:safe_starts])
                            pending = pending[safe_starts:]
                        else:
                            target.write(pending[:match_position])
                            target.write(replacement)
                            pending = pending[match_position + len(matched_value):]
                    if at_eof:
                        break
                target.flush()
                os.fsync(target.fileno())
        current = os.lstat(path)
        if (stat.S_ISLNK(current.st_mode) or not stat.S_ISREG(current.st_mode)
                or (current.st_dev, current.st_ino) != (expected.st_dev, expected.st_ino)):
            raise OSError("evidence file changed before redaction")
        os.chmod(temporary, stat.S_IMODE(expected.st_mode))
        os.replace(temporary, path)
    except BaseException:
        if descriptor is not None:
            os.close(descriptor)
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass
        raise


try:
    root_info = os.lstat(root)
except OSError:
    structural_failures.append("root-lstat-error")
else:
    if stat.S_ISLNK(root_info.st_mode) or not stat.S_ISDIR(root_info.st_mode):
        structural_failures.append("unsafe-root")
    else:
        for current, directories, files in os.walk(
                root, topdown=True, followlinks=False, onerror=record_walk_error):
            safe_directories = []
            for name in directories:
                path = os.path.join(current, name)
                try:
                    info = os.lstat(path)
                except OSError:
                    structural_failures.append("directory-lstat-error")
                    continue
                if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
                    structural_failures.append("unsafe-directory")
                    continue
                safe_directories.append(name)
            directories[:] = safe_directories
            for name in files:
                path = os.path.join(current, name)
                try:
                    info = os.lstat(path)
                except OSError:
                    structural_failures.append("file-lstat-error")
                    continue
                if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
                    structural_failures.append("unsafe-file")
                    continue
                if info.st_uid != os.getuid():
                    structural_failures.append("unexpected-file-owner")
                try:
                    leaked = contains_credential(path, info)
                except OSError:
                    structural_failures.append("file-read-error")
                    continue
                if not leaked:
                    continue
                try:
                    redact_credentials(path, info)
                except OSError:
                    structural_failures.append("file-redaction-error")
                else:
                    redacted_files += 1

if redacted_files or structural_failures:
    marker = os.path.join(root, marker_name)
    try:
        descriptor = os.open(marker, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        pass
    else:
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            stream.write(
                f"Credential evidence scan redacted {redacted_files} file(s) and "
                f"encountered {len(structural_failures)} structural error(s); "
                "qualification failed.\n"
            )
    raise SystemExit(1)
PY
}

assert_database_secrets_absent_from_evidence() {
  [[ -n "$database_password" || -n "$database_url" || -n "$audit_hmac_key" ]] || return 0
  WCF_QA_SECRET_1="$database_password" \
    WCF_QA_SECRET_2="$database_url" \
    WCF_QA_SECRET_3="$audit_hmac_key" \
    scan_evidence_credentials database
}

assert_product_credentials_absent_from_evidence() {
  local coordination_path
  if ((product_secret_created == 0)); then
    if [[ ! -e "$secret_file" && ! -L "$secret_file" && \
        ! -e "$secret_temp_file" && ! -L "$secret_temp_file" ]]; then
      [[ -n "$journey_password" || -n "$journey_token" || -n "$journey_app_id" ]] || return 0
    else
      # Bootstrap can write the controlled secret and then fail before setting
      # product_secret_created. Load it only when it is still an owned regular
      # file at the exact work-directory path, so every readable credential can
      # still be redacted before the work directory is removed.
      for coordination_path in "$secret_file" "$secret_temp_file"; do
        if [[ -e "$coordination_path" || -L "$coordination_path" ]]; then
          [[ -f "$coordination_path" && ! -L "$coordination_path" && \
            "$(stat -c %u -- "$coordination_path")" == "$(id -u)" ]] || return 1
        fi
      done
    fi
  fi
  WCF_QA_SECRET_1="$journey_password" \
    WCF_QA_SECRET_2="$journey_token" \
    WCF_QA_SECRET_3="$journey_app_id" \
    scan_evidence_credentials product "$secret_file" "$secret_temp_file"
}

validate_product_coordination_record() {
  python3 - "$1" <<'PY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as stream:
    record = json.load(stream)
if record.get("schema_version") != 1:
    raise SystemExit(1)
checkpoint = record.get("checkpoint")
if checkpoint == "credentials":
    required = {"schema_version", "checkpoint", "email", "password"}
elif checkpoint == "enrolled":
    required = {
        "schema_version", "checkpoint", "email", "password", "token", "tenant_id", "app_id",
    }
elif checkpoint is None:
    required = {
        "schema_version", "email", "password", "token", "tenant_id", "app_id",
        "application_id", "application_domain", "monitor_rule_id", "monitor_keyword",
        "block_rule_id", "block_keyword",
    }
else:
    raise SystemExit(1)
if set(record) != required:
    raise SystemExit(1)
for name in required - {"schema_version", "checkpoint"}:
    value = record.get(name)
    if not isinstance(value, str) or not value or "\n" in value or "\r" in value:
        raise SystemExit(1)
PY
}

capture_diagnostics() {
  if ((service_installed == 1)); then
    systemctl --user status wcf-client.service --no-pager \
      >"$evidence_dir/client-service-status.txt" 2>&1 || true
    journalctl --user -u wcf-client.service --no-pager \
      >"$evidence_dir/client-journal.log" 2>&1 || true
  fi
  if ((upstream_active == 1)); then
    sudo -n journalctl -u "$upstream_unit" --no-pager \
      >"$evidence_dir/upstream-journal.log" 2>&1 || true
  fi
  if refresh_csrf >/dev/null 2>&1 && \
      curl --noproxy '*' --silent --fail --max-time 2 --cookie "$cookie_jar" \
        --header "X-WCF-CSRF: $csrf_token" "$dashboard_url/api/status" \
        >"$status_file" 2>/dev/null; then
    write_client_status_observation >/dev/null 2>&1 || true
  fi
  capture_manager_environment_observation \
    "$evidence_dir/manager-environment-before-cleanup.json" 2>/dev/null || true
  {
    printf 'mode=%s\n' "$(gnome_mode 2>/dev/null || true)"
    printf 'pac=%s\n' "$(gnome_pac 2>/dev/null || true)"
  } >"$evidence_dir/gnome-routing-before-cleanup.txt"
}

cleanup_all() {
  local disable_code before_hash after_hash upstream_load_state
  set +e
  stop_browsers

  if ((routing_attempted == 1)) && [[ -x /usr/bin/wcf-client ]]; then
    if refresh_csrf >/dev/null 2>&1; then
      disable_code="$(dashboard_post /api/proxy-env '{"enable":false}' \
        "$evidence_dir/routing-disable-cleanup.json" 2>/dev/null)"
      [[ "$disable_code" == 200 ]] || cleanup_failure=1
    else
      cleanup_failure=1
    fi
  fi

  if ((service_installed == 1)); then
    if [[ -x /usr/bin/wcf-client ]]; then
      /usr/bin/wcf-client --remove >"$evidence_dir/service-remove.stdout.log" \
        2>"$evidence_dir/service-remove.stderr.log" || cleanup_failure=1
    else
      cleanup_failure=1
    fi
    if ! systemctl --user is-active --quiet wcf-client.service && \
      [[ ! -e "$user_service_unit" && ! -L "$user_service_unit" && \
        ! -e "$user_service_wants_link" && ! -L "$user_service_wants_link" ]]; then
      service_installed=0
    else
      cleanup_failure=1
    fi
  fi

  if [[ -x /usr/bin/wcf-client ]] && ((client_state_owned == 1)); then
    /usr/bin/wcf-client --uninstall-cleanup \
      >"$evidence_dir/uninstall-cleanup.stdout.log" \
      2>"$evidence_dir/uninstall-cleanup.stderr.log" || cleanup_failure=1
  fi

  if ! remove_polkit_exact; then
    {
      printf 'path=%s\n' "$polkit_rule"
      sudo -n stat -c 'actual=%F %u:%g:%a %s bytes' -- "$polkit_rule" 2>/dev/null || true
      sudo -n sha256sum -- "$polkit_rule" 2>/dev/null || true
      sha256sum -- "$work_dir/polkit.rules" 2>/dev/null || true
    } >"$evidence_dir/cleanup-polkit-error.txt"
    cleanup_failure=1
  fi

  if ((manager_update_env_set == 1)); then
    if manager_unset_exact WCF_DISABLE_UPDATE_CHECK 1; then
      manager_update_env_set=0
    else
      cleanup_failure=1
    fi
  fi

  restore_service_desktop_environment || cleanup_failure=1

  if ((package_installed == 1)); then
    sudo -n env DEBIAN_FRONTEND=noninteractive apt-get purge -y wcf-client \
      >"$evidence_dir/package-purge.stdout.log" \
      2>"$evidence_dir/package-purge.stderr.log" || cleanup_failure=1
    if ! dpkg-query -W wcf-client >/dev/null 2>&1 && \
      [[ ! -e /usr/bin/wcf-client && ! -L /usr/bin/wcf-client && \
        ! -e /usr/lib/systemd/user/wcf-client.service && \
        ! -L /usr/lib/systemd/user/wcf-client.service && \
        ! -e /usr/share/applications/wcf-client.desktop && \
        ! -L /usr/share/applications/wcf-client.desktop && \
        ! -e /usr/share/doc/wcf-client && ! -L /usr/share/doc/wcf-client ]]; then
      package_installed=0
    else
      cleanup_failure=1
    fi
  fi
  systemctl --user daemon-reload >/dev/null 2>&1 || cleanup_failure=1

  if ((upstream_active == 1)); then
    upstream_load_state="$(sudo -n systemctl show "$upstream_unit" \
      --property=LoadState --value 2>/dev/null || true)"
    if [[ -n "$upstream_load_state" && "$upstream_load_state" != not-found ]]; then
      sudo -n systemctl stop "$upstream_unit" >/dev/null 2>&1 || cleanup_failure=1
      sudo -n systemctl reset-failed "$upstream_unit" >/dev/null 2>&1 || true
      for _attempt in $(seq 1 50); do
        upstream_load_state="$(sudo -n systemctl show "$upstream_unit" \
          --property=LoadState --value 2>/dev/null || true)"
        [[ -z "$upstream_load_state" || "$upstream_load_state" == not-found ]] && break
        sleep 0.1
      done
      [[ -z "$upstream_load_state" || "$upstream_load_state" == not-found ]] || cleanup_failure=1
    fi
    upstream_active=0
  fi

  restore_hosts_exact || cleanup_failure=1
  stop_demo || cleanup_failure=1
  stop_download_fixture || cleanup_failure=1
  assert_database_secrets_absent_from_evidence || cleanup_failure=1
  cleanup_database || cleanup_failure=1

  remove_client_state || cleanup_failure=1
  remove_root_state || cleanup_failure=1
  remove_snap_root || cleanup_failure=1
  remove_created_systemd_dirs || cleanup_failure=1

  assert_security_clean || cleanup_failure=1
  assert_user_service_absent || cleanup_failure=1
  ((service_installed == 0)) || cleanup_failure=1
  [[ "$(privileged_path_state "$polkit_rule")" == absent ]] || cleanup_failure=1
  [[ ! -e "$client_state" && ! -L "$client_state" ]] || cleanup_failure=1
  [[ ! -e "$snap_root" && ! -L "$snap_root" ]] || cleanup_failure=1
  [[ ! -e "$HOME/.pki" && ! -L "$HOME/.pki" ]] || cleanup_failure=1
  [[ ! -e "$HOME/.local/share/pki/nssdb" && \
    ! -L "$HOME/.local/share/pki/nssdb" ]] || cleanup_failure=1
  [[ ! -e "$root_state_dir" && ! -L "$root_state_dir" ]] || cleanup_failure=1
  ((database_owned == 0)) || cleanup_failure=1
  [[ "$(gnome_mode 2>/dev/null)" == none && -z "$(gnome_pac 2>/dev/null)" ]] || cleanup_failure=1
  for port in 443 8400 8401 48082 48083; do
    port_is_listening "$port" && cleanup_failure=1
  done
  pgrep -u "$(id -u)" -f "$run_token" >/dev/null 2>&1 && cleanup_failure=1

  sha256sum /etc/hosts >"$evidence_dir/hosts-after.sha256" 2>/dev/null || cleanup_failure=1
  if [[ -f "$evidence_dir/hosts-before.sha256" ]]; then
    before_hash="$(awk '{print $1}' "$evidence_dir/hosts-before.sha256")"
    after_hash="$(awk '{print $1}' "$evidence_dir/hosts-after.sha256")"
    [[ -n "$before_hash" && "$before_hash" == "$after_hash" ]] || cleanup_failure=1
  fi
  capture_manager_environment_observation \
    "$evidence_dir/manager-environment-after-cleanup.json" || cleanup_failure=1
  if ((manager_baseline_captured == 1)); then
    if [[ -f "$evidence_dir/manager-environment-pristine.json" ]]; then
      cmp -s -- "$evidence_dir/manager-environment-pristine.json" \
        "$evidence_dir/manager-environment-after-cleanup.json" || cleanup_failure=1
    else
      cleanup_failure=1
    fi
  elif ((manager_desktop_env_attempted == 1 || manager_update_env_set == 1 || routing_attempted == 1)); then
    cleanup_failure=1
  fi
  {
    printf 'mode=%s\n' "$(gnome_mode 2>/dev/null || true)"
    printf 'pac=%s\n' "$(gnome_pac 2>/dev/null || true)"
  } >"$evidence_dir/gnome-routing-after-cleanup.txt"

  # Make the asynchronous journey logger quiescent before the final scans.
  # Keep ephemeral values in memory until this point so neither pending tee
  # bytes nor database cleanup logs can bypass credential detection.
  close_journey_log || cleanup_failure=1
  assert_database_secrets_absent_from_evidence || cleanup_failure=1
  assert_product_credentials_absent_from_evidence || cleanup_failure=1
  local product_secret_final_found=0 coordination_path
  for coordination_path in "$secret_file" "$secret_temp_file"; do
    if [[ ! -e "$coordination_path" && ! -L "$coordination_path" ]]; then continue; fi
    [[ "$coordination_path" != "$secret_file" ]] || product_secret_final_found=1
    if [[ -f "$coordination_path" && ! -L "$coordination_path" && \
        "$(stat -c '%u:%a' -- "$coordination_path")" == "$(id -u):600" ]]; then
      validate_product_coordination_record "$coordination_path" || cleanup_failure=1
      rm -f -- "$coordination_path" || cleanup_failure=1
    else
      cleanup_failure=1
    fi
    [[ ! -e "$coordination_path" && ! -L "$coordination_path" ]] || cleanup_failure=1
  done
  if ((product_secret_created == 1 && product_secret_final_found == 0)); then
    cleanup_failure=1
  fi
  product_secret_created=0
  journey_password=""
  journey_token=""
  journey_app_id=""
  database_password=""
  database_url=""
  audit_hmac_key=""

  if [[ -d "$work_dir" && ! -L "$work_dir" && \
    "$(realpath -e -- "$work_dir" 2>/dev/null)" == "$work_dir" && \
    "$(stat -c '%u:%a:%d:%i' -- "$work_dir" 2>/dev/null)" == \
      "$(id -u):700:${work_dir_device}:${work_dir_inode}" && \
    -f "$work_dir/.wcf-linux-product-owner" && \
    ! -L "$work_dir/.wcf-linux-product-owner" && \
    "$(stat -c '%u:%a' -- "$work_dir/.wcf-linux-product-owner" 2>/dev/null)" == \
      "$(id -u):600" && \
    "$(<"$work_dir/.wcf-linux-product-owner")" == "$run_token" && \
    "$work_dir" == "/tmp/wcf-linux-product.${run_token}."* ]]; then
    rm -rf -- "$work_dir" || cleanup_failure=1
  else
    cleanup_failure=1
  fi
  [[ ! -e "$work_dir" && ! -L "$work_dir" ]] || cleanup_failure=1

  if ((cleanup_failure == 0)); then
    cleanup_verified=1
  fi
  if ((cleanup_failure == 0)); then
    set -e
    return 0
  fi
  set -e
  return 1
}

on_exit() {
  local status=$?
  trap - EXIT INT TERM
  set +e
  if ((journey_verified == 0)); then capture_diagnostics; fi
  if ! cleanup_all; then :; fi
  if ((cleanup_failure != 0)); then
    printf 'status=%s\ncleanup_verified=false\n' "$status" \
      >"$evidence_dir/SECURITY-CLEANUP-FAILED.txt"
    printf 'Installed-product cleanup was not exact; inspect %s immediately.\n' "$evidence_dir" >&2
    exit 1
  fi
  if ((status != 0)); then
    printf 'status=%s\ncleanup_verified=true\nparity_qualified=false\n' "$status" \
      >"$evidence_dir/FAILED.txt"
  fi
  exit "$status"
}
trap on_exit EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
start_journey_log || die 'could not start the owned journey evidence logger'

log_step 'Preflight: proving disposable, pristine GNOME/WCF/browser state'
capture_manager_environment_observation "$evidence_dir/manager-environment-pristine.json" || \
  die 'could not capture the allowlisted systemd manager environment baseline'
manager_baseline_captured=1
case ":${XDG_CURRENT_DESKTOP:-}:" in
  *:GNOME:*) ;;
  *) die 'the installed-product journey requires an explicit GNOME desktop session' ;;
esac
[[ -n "${DESKTOP_SESSION:-}" ]] || die 'DESKTOP_SESSION is required for the installed-product journey'
[[ "$(dpkg-deb -f "$candidate_deb" Package)" == wcf-client ]] || die 'candidate package name is not wcf-client'
[[ "$(dpkg-deb -f "$candidate_deb" Version)" == "$expected_client_version" ]] || \
  die 'candidate Debian version does not match the expected client version'
host_arch="$(dpkg --print-architecture)"
[[ "$(dpkg-deb -f "$candidate_deb" Architecture)" == "$host_arch" ]] || \
  die 'candidate Debian architecture does not match the host'
demo_description="$(file -b -- "$demo_binary")"
case "$host_arch" in
  amd64) demo_arch_marker='x86-64' ;;
  arm64) demo_arch_marker='ARM aarch64' ;;
  *) die "unsupported Ubuntu architecture for this journey: $host_arch" ;;
esac
[[ "$demo_description" == ELF\ 64-bit* && "$demo_description" == *"$demo_arch_marker"* ]] || \
  die 'supplied aifw-demo is not a Linux ELF for the candidate host architecture'
apt-get --simulate install --no-install-recommends "$candidate_deb" \
  >"$evidence_dir/candidate-install-simulation.txt" 2>&1 || \
  die 'candidate Debian dependency simulation failed'
if awk '$1 == "Inst" && $2 != "wcf-client" {print; found=1} END {exit found?0:1}' \
    "$evidence_dir/candidate-install-simulation.txt" | grep -q .; then
  die 'candidate installation would add or upgrade a non-WCF package; provision dependencies first'
fi
if dpkg-query -W wcf-client >/dev/null 2>&1; then
  die 'pre-existing wcf-client package state exists (installed or residual)'
fi
for reserved_path in /usr/bin/wcf-client /usr/lib/systemd/user/wcf-client.service \
  /usr/share/applications/wcf-client.desktop /usr/share/doc/wcf-client; do
  [[ ! -e "$reserved_path" && ! -L "$reserved_path" ]] || \
    die "reserved package path already exists: $reserved_path"
done
snap list chromium >/dev/null 2>&1 || die 'the strict Chromium snap is required'
snap list chromium >"$evidence_dir/snap-chromium.txt"
snap_mount_current="$(realpath -e -- /snap/chromium/current)"
[[ "$(dirname -- "$snap_mount_current")" == /snap/chromium ]] || die 'Chromium snap current link escapes /snap/chromium'
snap_revision="${snap_mount_current##*/}"
[[ "$snap_revision" =~ ^([0-9]+|x[0-9]+)$ ]] || die 'Chromium snap revision is invalid'
grep -Fxq 'confinement: strict' "$snap_mount_current/meta/snap.yaml" || die 'Chromium snap must use strict confinement'
snap_user_root="$snap_root/$snap_revision"
snap_alias="$snap_root/current"
snap_nss_db="$snap_user_root/.pki/nssdb"
browser_root="$snap_user_root/wcf-installed-product-$run_token"
extension_dir="$browser_root/extension"

[[ ! -e "$client_state" && ! -L "$client_state" ]] || die 'pre-existing ~/.wcf state exists'
[[ ! -e "$environment_file" && ! -L "$environment_file" ]] || die 'pre-existing WCF environment file exists'
assert_user_service_absent || die 'pre-existing or stale WCF user service state exists'
[[ ! -e "$snap_root" && ! -L "$snap_root" ]] || die 'pre-existing snap Chromium user state exists'
[[ ! -e "$HOME/.pki" && ! -L "$HOME/.pki" ]] || die 'pre-existing native NSS state exists'
[[ ! -e "$HOME/.local/share/pki/nssdb" && \
  ! -L "$HOME/.local/share/pki/nssdb" ]] || die 'pre-existing alternate NSS state exists'
[[ ! -e "$root_state_dir" && ! -L "$root_state_dir" ]] || die 'pre-existing machine WCF state exists'
[[ "$(gnome_mode)" == none && -z "$(gnome_pac)" ]] || die 'GNOME proxy state is not pristine/inactive'
for name in HTTP_PROXY HTTPS_PROXY http_proxy https_proxy NO_PROXY no_proxy ALL_PROXY all_proxy \
  NODE_EXTRA_CA_CERTS REQUESTS_CA_BUNDLE SSL_CERT_FILE WCF_DISABLE_UPDATE_CHECK; do
  [[ -z "${!name:-}" ]] || die "inherited routing/update environment exists: $name"
  ! manager_value "$name" >/dev/null 2>&1 || die "systemd user environment already owns: $name"
done
pgrep -u "$(id -u)" -f '(^|/)(chromium|chromium-browser|chrome)( |$)' \
  >/dev/null 2>&1 && die 'Chromium is already running'
existing_polkit_rule="$(sudo -n find /etc/polkit-1/rules.d -mindepth 1 -maxdepth 1 \
  \( -iname '*wcf*.rules' -o -iname '*webcook*.rules' \) -print -quit)" || \
  die 'could not prove the polkit authorization baseline'
[[ -z "$existing_polkit_rule" ]] || die 'pre-existing WCF/WebCook polkit authorization exists'
awk '!/^[[:space:]]*#/ {for(i=2;i<=NF;i++) if($i=="claude.ai") found=1} END {exit found?0:1}' \
  /etc/hosts && die '/etc/hosts already maps claude.ai'
for port in 443 8400 8401 48082 48083; do
  port_is_listening "$port" && die "TCP port $port is already listening"
done
pg_isready -h 127.0.0.1 -p 5432 >/dev/null 2>&1 || die 'local PostgreSQL is not accepting TCP connections'
sudo -n -u postgres psql -X -Atq --dbname postgres -c 'SELECT 1' >/dev/null || \
  die 'passwordless local PostgreSQL administration as postgres is required'
database_count_before="$(sudo -n -u postgres psql -X -Atq --dbname postgres \
  -c "SELECT count(*) FROM pg_database WHERE datname = '$database_name'")"
role_count_before="$(sudo -n -u postgres psql -X -Atq --dbname postgres \
  -c "SELECT count(*) FROM pg_roles WHERE rolname = '$database_role'")"
[[ "$database_count_before" == 0 && "$role_count_before" == 0 ]] || \
  die 'randomly selected PostgreSQL qualification identity already exists'
printf 'database=%s\nrole=%s\ndatabase_count=0\nrole_count=0\n' \
  "$database_name" "$database_role" >"$evidence_dir/postgres-before.txt"
assert_no_trust_residue || die 'pre-existing WCF trust residue exists'
prepare_systemd_user_chain || die 'systemd user-unit parent chain is unsafe'
prepare_client_state || die 'could not prepare owned client state'
prepare_root_state || die 'could not prepare owned machine trust state'
prepare_snap_root || die 'could not prepare owned snap Chromium state'

log_step 'Read-only validating the supplied release-shaped extension ZIP'
python3 - "$extension_zip" "$expected_extension_version" \
  "$extension_sha256" >"$evidence_dir/extension-source-package.json" <<'PY'
import hashlib
import io
import json
import os
import stat
import sys
import zipfile

archive, expected_version, expected_sha = sys.argv[1:]
if os.path.getsize(archive) > 64 << 20:
    raise SystemExit("extension ZIP exceeds 64 MiB")
seen = set()
expanded = 0
with zipfile.ZipFile(archive) as bundle:
    infos = bundle.infolist()
    if not infos or len(infos) > 2048:
        raise SystemExit("extension ZIP entry count is outside the safe bound")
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
            raise SystemExit(f"encrypted extension ZIP entry: {name}")
        object_type = (info.external_attr >> 16) & 0o170000
        if object_type not in {0, stat.S_IFREG, stat.S_IFDIR}:
            raise SystemExit(f"special extension ZIP entry: {name}")
        if info.file_size > 16 << 20:
            raise SystemExit(f"oversized extension ZIP entry: {name}")
        expanded += info.file_size
        if expanded > 64 << 20:
            raise SystemExit("extension ZIP expands beyond 64 MiB")
    if ("manifest.json" not in seen or not any(name.startswith("dist/") for name in seen)
            or not any(name.startswith("icons/") for name in seen)):
        raise SystemExit("extension ZIP is not release-shaped")
    with bundle.open("manifest.json") as raw_manifest:
        with io.TextIOWrapper(raw_manifest, encoding="utf-8") as stream:
            manifest = json.load(stream)
if manifest.get("name") != "Bypass Gateway Sensor" or manifest.get("version") != expected_version:
    raise SystemExit("extension manifest identity/version is wrong")
digest = hashlib.sha256()
with open(archive, "rb") as stream:
    for chunk in iter(lambda: stream.read(1 << 20), b""):
        digest.update(chunk)
if digest.hexdigest() != expected_sha:
    raise SystemExit("extension ZIP changed after preflight")
print(json.dumps({
    "schema_version": 1,
    "ok": True,
    "archive_sha256": digest.hexdigest(),
    "entries": len(seen),
    "expanded_bytes": expanded,
    "name": manifest["name"],
    "version": manifest["version"],
    "validation": "supplied_zip_read_only_before_ui_download",
}, indent=2, sort_keys=True))
PY

log_step 'Installing self-contained Playwright dependencies outside repository node_modules'
playwright_root="$work_dir/playwright"
playwright_tmp="$work_dir/playwright-tmp"
playwright_home="$work_dir/playwright-home"
playwright_browsers="$playwright_root/browsers"
mkdir -m 0700 -- "$playwright_root" "$playwright_tmp" "$playwright_home"
mkdir -p -- "$playwright_root/cmd/aifw-demo/webdemo/test"
install -m 0600 "$package_json" "$playwright_root/package.json"
install -m 0600 "$package_lock" "$playwright_root/package-lock.json"
install -m 0600 "$playwright_config" "$playwright_root/playwright.config.ts"
install -m 0600 "$product_spec" \
  "$playwright_root/cmd/aifw-demo/webdemo/test/activity-linux-installed-real.spec.ts"
(
  cd "$playwright_root"
  HOME="$playwright_home" TMPDIR="$playwright_tmp" npm_config_cache="$work_dir/npm-cache" \
    timeout --signal=TERM --kill-after=10s 600s \
    env -u NODE_OPTIONS -u NODE_PATH \
      "$node_binary" "$npm_cli" ci --ignore-scripts --no-audit --no-fund
) >"$evidence_dir/npm-ci.stdout.log" 2>"$evidence_dir/npm-ci.stderr.log"
playwright_bin="$playwright_root/node_modules/.bin/playwright"
[[ -x "$playwright_bin" ]] || die 'self-contained Playwright installation is incomplete'
HOME="$playwright_home" TMPDIR="$playwright_tmp" PLAYWRIGHT_BROWSERS_PATH="$playwright_browsers" \
  timeout --signal=TERM --kill-after=10s 600s env -u NODE_OPTIONS -u NODE_PATH \
    "$node_binary" "$playwright_bin" install chromium \
  >"$evidence_dir/playwright-browser-install.stdout.log" \
  2>"$evidence_dir/playwright-browser-install.stderr.log"
[[ -d "$playwright_browsers" && ! -L "$playwright_browsers" ]] || \
  die 'Playwright Chromium was not installed into the owned work directory'

log_step 'Creating an isolated PostgreSQL audit/activity database for the real demo'
database_password="$(openssl rand -hex 32)"
audit_hmac_key="$(openssl rand -hex 32)"
[[ "$database_password" =~ ^[0-9a-f]{64}$ && "$audit_hmac_key" =~ ^[0-9a-f]{64}$ ]] || \
  die 'could not generate bounded PostgreSQL/audit secrets'
database_owned=1
printf "CREATE ROLE %s LOGIN PASSWORD '%s';\n" "$database_role" "$database_password" | \
  sudo -n -u postgres psql -X -v ON_ERROR_STOP=1 --dbname postgres \
  >"$evidence_dir/postgres-create-role.stdout.log" \
  2>"$evidence_dir/postgres-create-role.stderr.log"
printf 'CREATE DATABASE %s OWNER %s;\n' "$database_name" "$database_role" | \
  sudo -n -u postgres psql -X -v ON_ERROR_STOP=1 --dbname postgres \
  >"$evidence_dir/postgres-create-database.stdout.log" \
  2>"$evidence_dir/postgres-create-database.stderr.log"
database_url="postgres://$database_role:$database_password@127.0.0.1:5432/$database_name?sslmode=disable&connect_timeout=5"
PGPASSWORD="$database_password" psql -X -h 127.0.0.1 -p 5432 \
  --username "$database_role" --dbname "$database_name" -Atq \
  -c 'SELECT current_database(), current_user' \
  >"$evidence_dir/postgres-owned-connection.txt"
[[ "$(<"$evidence_dir/postgres-owned-connection.txt")" == "$database_name|$database_role" ]] || \
  die 'isolated PostgreSQL database ownership is wrong'

run_product_spec_phase() {
  local phase="$1" traffic_input="$2"
  local -a environment=(
    "PATH=/usr/local/bin:/usr/bin:/bin"
    "HOME=$playwright_home"
    "USER=$(id -un)"
    'LANG=C.UTF-8'
    "TMPDIR=$playwright_tmp"
    "XDG_RUNTIME_DIR=$XDG_RUNTIME_DIR"
    "DBUS_SESSION_BUS_ADDRESS=$DBUS_SESSION_BUS_ADDRESS"
    "PLAYWRIGHT_BROWSERS_PATH=$playwright_browsers"
    'PLAYWRIGHT_START_SERVER=0'
    "DEMO_URL=$demo_url"
    'AIFW_LINUX_PRODUCT_E2E=1'
    "AIFW_LINUX_PRODUCT_PHASE=$phase"
    "AIFW_LINUX_PRODUCT_EVIDENCE_DIR=$evidence_dir"
    "AIFW_LINUX_PRODUCT_SECRET_FILE=$secret_file"
    "AIFW_LINUX_PRODUCT_TRAFFIC_FILE=$traffic_input"
    "AIFW_LINUX_PRODUCT_EXPECTED_EXTENSION_ZIP=$extension_zip"
    "AIFW_LINUX_PRODUCT_EXTENSION_SHA256=$extension_sha256"
    "AIFW_LINUX_PRODUCT_EXTENSION_VERSION=$expected_extension_version"
    "AIFW_LINUX_PRODUCT_DOWNLOAD_RELEASE_VERSION=$download_release_version"
    "AIFW_LINUX_PRODUCT_DOWNLOADED_EXTENSION_ZIP=$downloaded_extension_zip"
  )
  (
    cd "$playwright_root"
    timeout --signal=TERM --kill-after=10s 240s env -i "${environment[@]}" \
      "$node_binary" "$playwright_bin" test \
      cmd/aifw-demo/webdemo/test/activity-linux-installed-real.spec.ts \
      --config "$playwright_root/playwright.config.ts" --reporter=line
  ) >"$evidence_dir/playwright-${phase}.stdout.log" \
    2>"$evidence_dir/playwright-${phase}.stderr.log"
}

log_step 'Starting the owned immutable release-download fixture on numeric loopback'
"${download_fixture_command[@]}" \
  >"$evidence_dir/release-download-fixture.stdout.log" \
  2>"$evidence_dir/release-download-fixture.stderr.log" \
  3>&- 4>&- 5>&- &
download_fixture_pid=$!
wait_for_process_executable "$download_fixture_pid" "$download_fixture_python" || \
  die 'release-download fixture did not start under the exact system Python executable'
download_fixture_process_start="$(process_start_time "$download_fixture_pid")"
download_fixture_executable_identity="$(process_executable_identity "$download_fixture_pid")"
[[ "$download_fixture_process_start" =~ ^[0-9]+$ && \
  "$download_fixture_executable_identity" =~ ^[0-9]+:[0-9]+$ ]] || \
  die 'could not bind the exact release-download fixture process identity'
process_command_exact "$download_fixture_pid" "${download_fixture_command[@]}" || \
  die 'release-download fixture command line is not exact'
wait_for_http "$download_fixture_url/readyz" || \
  die 'release-download fixture did not become ready'
kill -0 "$download_fixture_pid" >/dev/null 2>&1 || \
  die 'release-download fixture exited after readiness'

log_step 'Starting the exact real aifw-demo binary on numeric loopback'
env -i PATH=/usr/local/bin:/usr/bin:/bin HOME="$HOME" USER="$(id -un)" LANG=C.UTF-8 \
  AIFW_DEMO_IGNORE_ENV_FILE=1 AIFW_DEMO_SCRIPTED_ONLY=1 \
  AIFW_DEMO_ALLOW_UNVERIFIED_NATIVE_SIGNUP=1 \
  WCF_DOWNLOAD_BASE_URL="$download_fixture_url/latest" \
  AIFW_DEMO_DATABASE_URL="$database_url" AIFW_DEMO_AUDIT_HMAC_KEY="$audit_hmac_key" \
  "$demo_binary" -addr 127.0.0.1:48082 -firewall-addr 127.0.0.1:0 \
  -fake-llm-addr 127.0.0.1:0 -configs "$configs_dir" \
  >"$evidence_dir/aifw-demo.stdout.log" 2>"$evidence_dir/aifw-demo.stderr.log" \
  3>&- 4>&- 5>&- &
demo_pid=$!
wait_for_process_executable "$demo_pid" "$demo_binary" || \
  die 'launched demo process is not the exact supplied binary'
demo_process_start="$(process_start_time "$demo_pid")"
demo_executable_identity="$(process_executable_identity "$demo_pid")"
[[ "$demo_process_start" =~ ^[0-9]+$ && \
  "$demo_executable_identity" =~ ^[0-9]+:[0-9]+$ ]] || \
  die 'could not bind exact demo process identity'
wait_for_http "$demo_url/readyz" || die 'real aifw-demo did not become ready'
kill -0 "$demo_pid" >/dev/null 2>&1 || die 'real aifw-demo exited after readiness'
[[ "$(realpath -e -- "/proc/$demo_pid/exe")" == "$demo_binary" && \
  "$(process_start_time "$demo_pid")" == "$demo_process_start" ]] || \
  die 'ready demo process identity changed after launch'

log_step 'Creating a real account, organization, and active monitor/block rules through the UI'
run_product_spec_phase bootstrap '' || die 'Playwright account/organization/rule bootstrap failed'
[[ -f "$secret_file" && ! -L "$secret_file" && \
  "$(stat -c '%u:%a' -- "$secret_file")" == "$(id -u):600" ]] || \
  die 'bootstrap did not create an exact mode-0600 ephemeral secret'
product_secret_created=1
[[ -f "$downloaded_extension_zip" && ! -L "$downloaded_extension_zip" && \
  "$(stat -c '%u:%a' -- "$downloaded_extension_zip")" == "$(id -u):600" ]] || \
  die 'UI extension download is not an exact owned mode-0600 regular file'
[[ "$(sha256sum "$downloaded_extension_zip" | awk '{print $1}')" == "$extension_sha256" ]] || \
  die 'UI extension download SHA-256 differs from the supplied release ZIP'
cmp -s -- "$downloaded_extension_zip" "$extension_zip" || \
  die 'UI extension download bytes differ from the supplied release ZIP'
sha256sum "$downloaded_extension_zip" >"$evidence_dir/ui-downloaded-extension-sha256.txt"

log_step 'Safely unpacking the exact UI-downloaded extension for both native profiles'
[[ ! -e "$extension_dir" && ! -L "$extension_dir" ]] || \
  die 'extension installation directory unexpectedly exists before UI download extraction'
mkdir -m 0700 -- "$extension_dir"
[[ -d "$extension_dir" && ! -L "$extension_dir" && \
  "$(realpath -e -- "$extension_dir")" == "$extension_dir" && \
  "$(stat -c '%u:%a' -- "$extension_dir")" == "$(id -u):700" ]] || \
  die 'extension installation directory ownership is not exact'
python3 - "$downloaded_extension_zip" "$extension_dir" "$expected_extension_version" \
  "$extension_sha256" >"$evidence_dir/extension-package.json" <<'PY'
import hashlib
import json
import os
import stat
import sys
import zipfile

archive, destination, expected_version, expected_sha = sys.argv[1:]
archive_info = os.lstat(archive)
if (not stat.S_ISREG(archive_info.st_mode) or stat.S_ISLNK(archive_info.st_mode)
        or archive_info.st_uid != os.getuid()
        or stat.S_IMODE(archive_info.st_mode) != 0o600):
    raise SystemExit("UI-downloaded extension ZIP ownership is not exact")
if os.path.getsize(archive) > 64 << 20:
    raise SystemExit("extension ZIP exceeds 64 MiB")
seen = set()
expanded = 0
with zipfile.ZipFile(archive) as bundle:
    infos = bundle.infolist()
    if not infos or len(infos) > 2048:
        raise SystemExit("extension ZIP entry count is outside the safe bound")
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
            raise SystemExit(f"encrypted extension ZIP entry: {name}")
        object_type = (info.external_attr >> 16) & 0o170000
        if object_type not in {0, stat.S_IFREG, stat.S_IFDIR}:
            raise SystemExit(f"special extension ZIP entry: {name}")
        if info.file_size > 16 << 20:
            raise SystemExit(f"oversized extension ZIP entry: {name}")
        expanded += info.file_size
        if expanded > 64 << 20:
            raise SystemExit("extension ZIP expands beyond 64 MiB")
    if ("manifest.json" not in seen or not any(name.startswith("dist/") for name in seen)
            or not any(name.startswith("icons/") for name in seen)):
        raise SystemExit("extension ZIP is not release-shaped")
    bundle.extractall(destination)
with open(os.path.join(destination, "manifest.json"), encoding="utf-8") as stream:
    manifest = json.load(stream)
if manifest.get("name") != "Bypass Gateway Sensor" or manifest.get("version") != expected_version:
    raise SystemExit("extension manifest identity/version is wrong")
for current, directories, files in os.walk(destination, followlinks=False):
    for name in [*directories, *files]:
        info = os.lstat(os.path.join(current, name))
        if not (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode)):
            raise SystemExit("extension extraction produced a non-regular object")
        if info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) & 0o022:
            raise SystemExit("extension extraction produced unsafe ownership or permissions")
digest = hashlib.sha256()
with open(archive, "rb") as stream:
    for chunk in iter(lambda: stream.read(1 << 20), b""):
        digest.update(chunk)
if digest.hexdigest() != expected_sha:
    raise SystemExit("UI-downloaded extension ZIP changed before extraction")
print(json.dumps({
    "schema_version": 1,
    "ok": True,
    "archive_sha256": digest.hexdigest(),
    "entries": len(seen),
    "expanded_bytes": expanded,
    "name": manifest["name"],
    "version": manifest["version"],
    "installation_source": "real_onboarding_ui_download",
    "exact_supplied_release_bytes": True,
}, indent=2, sort_keys=True))
PY

mapfile -t journey_fields < <(python3 - "$secret_file" <<'PY'
import json, os, stat, sys
path = sys.argv[1]
info = os.lstat(path)
assert stat.S_ISREG(info.st_mode) and not stat.S_ISLNK(info.st_mode)
with open(path, encoding="utf-8") as stream:
    secret = json.load(stream)
assert secret.get("schema_version") == 1
assert secret.get("application_id") == "claude"
assert secret.get("application_domain") == "claude.ai"
for field in ("email", "password", "token", "app_id", "monitor_rule_id", "monitor_keyword",
              "block_rule_id", "block_keyword"):
    value = secret.get(field)
    assert isinstance(value, str) and value and "\n" not in value and "\r" not in value
    print(value)
PY
)
[[ "${#journey_fields[@]}" == 8 ]] || die 'bootstrap secret coordination fields are incomplete'
journey_email="${journey_fields[0]}"
journey_password="${journey_fields[1]}"
journey_token="${journey_fields[2]}"
journey_app_id="${journey_fields[3]}"
monitor_rule_id="${journey_fields[4]}"
monitor_keyword="${journey_fields[5]}"
block_rule_id="${journey_fields[6]}"
block_keyword="${journey_fields[7]}"

log_step 'Installing and byte-verifying the exact candidate Debian package'
dpkg-deb -I "$candidate_deb" >"$evidence_dir/candidate-package.txt"
mkdir -m 0700 -- "$work_dir/candidate-extracted"
dpkg-deb -x "$candidate_deb" "$work_dir/candidate-extracted"
[[ -x "$work_dir/candidate-extracted/usr/bin/wcf-client" ]] || \
  die 'candidate package does not contain the client executable'
package_installed=1
sudo -n env DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
  "$candidate_deb" >"$evidence_dir/package-install.stdout.log" \
  2>"$evidence_dir/package-install.stderr.log"
[[ -x /usr/bin/wcf-client && ! -L /usr/bin/wcf-client ]] || die 'candidate did not install /usr/bin/wcf-client'
cmp -s -- /usr/bin/wcf-client "$work_dir/candidate-extracted/usr/bin/wcf-client" || \
  die 'installed client bytes differ from the exact candidate package'
[[ "$(/usr/bin/wcf-client --version)" == "wcf-client $expected_client_version" ]] || \
  die 'installed client reported the wrong version'
dpkg-query -W -f='${Package} ${Version} ${Architecture} ${Status}\n' wcf-client \
  >"$evidence_dir/dpkg-installed.txt"
sha256sum /usr/bin/wcf-client >"$evidence_dir/installed-client-sha256.txt"

log_step 'Installing exact disposable-VM authorization for the dashboard trust transaction'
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
polkit_installed=1
sudo -n install -o root -g root -m 0644 "$work_dir/polkit.rules" "$polkit_rule"
sudo -n cmp -s -- "$polkit_rule" "$work_dir/polkit.rules" || die 'polkit rule installation was not exact'

log_step 'Enrolling the installed binary in the UI-created organization and installing its user service'
WCF_DISABLE_UPDATE_CHECK=1 /usr/bin/wcf-client --enroll-only \
  --tenant-url "$demo_url" --app-id "$journey_app_id" \
  >"$evidence_dir/client-enroll.stdout.log" \
  2>"$evidence_dir/client-enroll.stderr.log"
grep -Fxq "Enrollment completed (schema 1, client $expected_client_version, build $expected_client_build)." \
  "$evidence_dir/client-enroll.stdout.log" || die 'installed enrollment did not report the expected client build identity'
[[ -f "$client_config" && ! -L "$client_config" && \
  "$(stat -c '%u:%a' -- "$client_config")" == "$(id -u):600" ]] || \
  die 'installed enrollment did not persist a protected client config'
manager_update_env_set=1
configure_service_desktop_environment || \
  die 'could not import and bind the GNOME desktop environment for the user service'
systemctl --user set-environment WCF_DISABLE_UPDATE_CHECK=1
service_installed=1
/usr/bin/wcf-client --install >"$evidence_dir/service-install.stdout.log" \
  2>"$evidence_dir/service-install.stderr.log"
service_invocation_initial="$(systemctl --user show wcf-client.service \
  --property=InvocationID --value)"
wait_for_client_policy || die 'installed service did not synchronize the real signed organization policy'
capture_background_service_evidence install "$service_invocation_initial" || \
  die 'installed systemd service did not prove exact background browser-autolaunch suppression'
[[ -s "$policy_cache" && -s "$ca_cert" && -s "$ca_key" ]] || \
  die 'installed client policy cache or local CA pair is missing'
if ! python3 - "$evidence_dir/aifw-demo.stderr.log" "$expected_client_build" <<'PY'
import sys
payload = open(sys.argv[1], encoding="utf-8", errors="replace").read().splitlines()
expected = sys.argv[2]
assert any("client_enrolled" in line and "client_build" in line and expected in line for line in payload)
PY
then
  die 'real demo did not observe the expected client build during enrollment'
fi

log_step 'Creating the WCF-signed local claude.ai fixture and exact hosts mapping'
ca_fingerprint="$(openssl x509 -in "$ca_cert" -noout -fingerprint -sha256 | tr -d ':' | cut -d= -f2)"
[[ "$ca_fingerprint" =~ ^[0-9A-Fa-f]{64}$ ]] || die 'could not determine the WCF CA fingerprint'
nss_nickname="WebCook Firewall CA [${ca_fingerprint^^}]"
printf '%s\n' "$ca_fingerprint" >"$evidence_dir/wcf-ca-sha256.txt"
openssl req -new -newkey rsa:2048 -nodes -sha256 -subj '/CN=claude.ai' \
  -keyout "$work_dir/claude-upstream.key" -out "$work_dir/claude-upstream.csr" \
  >"$evidence_dir/openssl-leaf.stdout.log" 2>"$evidence_dir/openssl-leaf.stderr.log"
cat >"$work_dir/claude-upstream.ext" <<'EOF'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=DNS:claude.ai
EOF
openssl x509 -req -sha256 -days 2 -set_serial 0x57434650524f4455 \
  -in "$work_dir/claude-upstream.csr" -CA "$ca_cert" -CAkey "$ca_key" \
  -extfile "$work_dir/claude-upstream.ext" -out "$work_dir/claude-upstream.crt" \
  >>"$evidence_dir/openssl-leaf.stdout.log" 2>>"$evidence_dir/openssl-leaf.stderr.log"
openssl verify -CAfile "$ca_cert" -verify_hostname claude.ai "$work_dir/claude-upstream.crt" \
  >"$evidence_dir/upstream-cert-verify.txt"

sudo -n cp -- /etc/hosts "$hosts_backup"
sha256sum "$hosts_backup" >"$evidence_dir/hosts-before.sha256"
cp -- "$hosts_backup" "$hosts_candidate"
cat >>"$hosts_candidate" <<EOF
# WCF_LINUX_INSTALLED_PRODUCT_BEGIN_$run_token
127.0.0.1 claude.ai
# WCF_LINUX_INSTALLED_PRODUCT_END_$run_token
EOF
hosts_installed=1
sudo -n cp -- "$hosts_candidate" /etc/hosts
sudo -n cmp -s -- /etc/hosts "$hosts_candidate" || die '/etc/hosts update was not exact'
touch "$upstream_hits"
chmod 0600 "$upstream_hits"
upstream_active=1
sudo -n systemd-run --unit "$upstream_unit" --collect --quiet \
  --property=NoNewPrivileges=true --property=PrivateDevices=true \
  /usr/bin/python3 "$upstream_helper" --listen 127.0.0.1 --port 443 \
  --cert "$work_dir/claude-upstream.crt" --key "$work_dir/claude-upstream.key" \
  --hit-log "$upstream_hits"
for _attempt in $(seq 1 100); do
  if curl --noproxy '*' --silent --show-error --fail --max-time 2 --cacert "$ca_cert" \
      https://claude.ai/health >"$evidence_dir/upstream-health.json" 2>/dev/null; then break; fi
  sleep 0.1
done
[[ -s "$evidence_dir/upstream-health.json" ]] || die 'local WCF-signed claude.ai upstream did not become ready'

resolver_invocation_before="$(systemctl --user show wcf-client.service --property=InvocationID --value)"
systemctl --user restart wcf-client.service
wait_for_client_policy || die 'installed client did not recover signed policy after the hosts fixture restart'
resolver_invocation_after="$(systemctl --user show wcf-client.service --property=InvocationID --value)"
[[ -n "$resolver_invocation_before" && -n "$resolver_invocation_after" && \
  "$resolver_invocation_before" != "$resolver_invocation_after" ]] || \
  die 'service invocation did not change after the hosts fixture was installed'
capture_background_service_evidence restart "$resolver_invocation_after" || \
  die 'restarted systemd service did not prove exact background browser-autolaunch suppression'
systemctl --user show wcf-client.service --property=InvocationID --property=MainPID \
  --property=ActiveState --property=FragmentPath \
  >"$evidence_dir/service-runtime-after-hosts.txt"

log_step 'Enabling routing and trust through an actual local dashboard click in snap Chromium'
dashboard_profile="$browser_root/dashboard-profile"
launch_browser "$dashboard_profile" dashboard-routing "$dashboard_url/" system || \
  die 'native dashboard Chromium did not start'
routing_attempted=1
env -u HTTP_PROXY -u HTTPS_PROXY -u http_proxy -u https_proxy \
  -u ALL_PROXY -u all_proxy -u NO_PROXY -u no_proxy \
  python3 "$dashboard_helper" --profile-dir "$dashboard_profile" \
  --dashboard-url "$dashboard_url/" --action routing-enable --output "$dashboard_output" \
  >"$evidence_dir/dashboard-routing-helper.stdout.log" \
  2>"$evidence_dir/dashboard-routing-helper.stderr.log" || \
  die 'actual dashboard routing enable interaction failed'
stop_browsers
python3 - "$dashboard_output" <<'PY' || die 'dashboard helper did not prove the exact UI routing transition'
import json, sys
with open(sys.argv[1], encoding="utf-8") as stream:
    result = json.load(stream)
assert result.get("ok") is True and result.get("action") == "routing-enable"
evidence = result.get("evidence") or {}
before, after = evidence.get("status_before") or {}, evidence.get("status_after") or {}
assert before.get("policy_sync_ready") is True and before.get("system_proxy_set") is False
assert before.get("tls_trusted") is False and before.get("enforcement_ready") is False
assert after.get("system_proxy_set") is True and after.get("routing_state") == "ready"
assert after.get("tls_trusted") is True and after.get("enforcement_ready") is True
PY
assert_routing_environment_exact || die 'dashboard UI left incomplete process routing state'
[[ "$(gnome_mode)" == auto && "$(gnome_pac)" == "$dashboard_url/proxy.pac" ]] || \
  die 'GNOME did not publish the exact WCF PAC after the UI click'
[[ -f /usr/local/share/ca-certificates/webcook-firewall.crt && \
  ! -L /usr/local/share/ca-certificates/webcook-firewall.crt ]] || \
  die 'dashboard UI did not install the Debian trust anchor'
anchor_fingerprint="$(openssl x509 -in /usr/local/share/ca-certificates/webcook-firewall.crt \
  -noout -fingerprint -sha256 | tr -d ':' | cut -d= -f2)"
[[ "${anchor_fingerprint^^}" == "${ca_fingerprint^^}" ]] || die 'installed Debian trust anchor has the wrong identity'
sudo -n install -o "$(id -u)" -g "$(id -g)" -m 0600 "$system_trust_ownership" \
  "$evidence_dir/system-trust-ownership-enabled.json"
install -m 0600 "$nss_ownership" "$evidence_dir/nss-trust-ownership-enabled.json"
snap_nss_matches=()
for candidate in "$snap_user_root/.pki/nssdb" \
  "$snap_user_root/.local/share/pki/nssdb"; do
  if nss_db_has_exact_ca "$candidate" "$nss_nickname" "$ca_fingerprint"; then
    snap_nss_matches+=("$candidate")
  fi
done
((${#snap_nss_matches[@]} == 1)) || \
  die 'exactly one supported snap Chromium NSS database must contain the exact WCF CA'
snap_nss_db="${snap_nss_matches[0]}"
printf '%s\n' "$snap_nss_db" >"$evidence_dir/snap-nss-database-path.txt"
python3 - "$system_trust_ownership" "$nss_ownership" "$(id -u)" \
  "$client_state" "$snap_revision" "$snap_user_root" "$snap_nss_db" \
  "$nss_nickname" "$ca_fingerprint" <<'PY' || die 'machine/NSS trust ownership evidence is invalid'
import json, os, stat, sys
system_path, nss_path, uid, state_dir, revision, root, database, nickname, fingerprint = sys.argv[1:]
uid = int(uid)
system_info = os.lstat(system_path)
assert stat.S_ISREG(system_info.st_mode) and not stat.S_ISLNK(system_info.st_mode)
assert system_info.st_uid == 0 and stat.S_IMODE(system_info.st_mode) == 0o644
with open(system_path, encoding="utf-8") as stream:
    system = json.load(stream)
assert system.get("schema_version") == 1 and system.get("owner_uid") == uid
assert system.get("state_dir") == state_dir
assert (system.get("identity") or {}).get("sha256", "").upper() == fingerprint.upper()
nss_info = os.lstat(nss_path)
assert stat.S_ISREG(nss_info.st_mode) and not stat.S_ISLNK(nss_info.st_mode)
assert nss_info.st_uid == uid and stat.S_IMODE(nss_info.st_mode) & 0o077 == 0
with open(nss_path, encoding="utf-8") as stream:
    nss = json.load(stream)
assert nss.get("schema_version") == 2 and nss.get("owner_uid") == uid
assert nss.get("state_dir") == state_dir
assert (nss.get("identity") or {}).get("sha256", "").upper() == fingerprint.upper()
certificates = nss.get("certificates") or []
assert len(certificates) == 1
record = certificates[0]
assert record.get("store_id") == "snap:chromium:" + revision
assert record.get("kind") == "snap" and record.get("root") == root
assert record.get("database_dir") == database and record.get("revision") == revision
assert record.get("nickname") == nickname
PY

log_step 'Restarting after explicit Enable and proving routing restore without privileged trust mutation'
anchor_hash_before_restart="$(sha256sum /usr/local/share/ca-certificates/webcook-firewall.crt | awk '{print $1}')"
system_ownership_hash_before_restart="$(sha256sum "$system_trust_ownership" | awk '{print $1}')"
nss_ownership_hash_before_restart="$(sha256sum "$nss_ownership" | awk '{print $1}')"
protected_invocation_before="$(systemctl --user show wcf-client.service --property=InvocationID --value)"
systemctl --user restart wcf-client.service
wait_for_client_protection || die 'trusted service restart did not restore exact enforceable routing'
protected_invocation_after="$(systemctl --user show wcf-client.service --property=InvocationID --value)"
[[ -n "$protected_invocation_before" && -n "$protected_invocation_after" && \
  "$protected_invocation_before" != "$protected_invocation_after" ]] || \
  die 'trusted service restart did not produce a new invocation'
capture_background_service_evidence protected-restart "$protected_invocation_after" || \
  die 'trusted service restart did not prove background browser-autolaunch suppression'
assert_routing_environment_exact || die 'trusted service restart lost exact process routing state'
[[ "$(gnome_mode)" == auto && "$(gnome_pac)" == "$dashboard_url/proxy.pac" ]] || \
  die 'trusted service restart did not restore the exact GNOME PAC'
[[ "$(sha256sum /usr/local/share/ca-certificates/webcook-firewall.crt | awk '{print $1}')" == \
  "$anchor_hash_before_restart" ]] || die 'trusted service restart changed the system trust anchor'
[[ "$(sha256sum "$system_trust_ownership" | awk '{print $1}')" == \
  "$system_ownership_hash_before_restart" ]] || \
  die 'trusted service restart changed protected system trust ownership'
[[ "$(sha256sum "$nss_ownership" | awk '{print $1}')" == \
  "$nss_ownership_hash_before_restart" ]] || \
  die 'trusted service restart changed Chromium NSS trust ownership'
write_client_status_observation "$evidence_dir/status-protected-restart.json" protected || \
  die 'protected restart status could not be sanitized and revalidated'
printf 'anchor=%s\nsystem_ownership=%s\nnss_ownership=%s\n' \
  "$anchor_hash_before_restart" "$system_ownership_hash_before_restart" \
  "$nss_ownership_hash_before_restart" \
  >"$evidence_dir/protected-restart-trust-sha256.txt"

log_step 'Driving real desktop Chromium navigation and monitor/block custom-rule traffic'
desktop_profile="$browser_root/desktop-profile"
launch_browser "$desktop_profile" desktop-product-traffic \
  'about:blank' system || \
  die 'native desktop traffic Chromium did not start'
env -u HTTP_PROXY -u HTTPS_PROXY -u http_proxy -u https_proxy \
  -u ALL_PROXY -u all_proxy -u NO_PROXY -u no_proxy \
  python3 "$traffic_helper" --profile-dir "$desktop_profile" \
  --dashboard "$dashboard_url" --client-config "$client_config" \
  --candidate-version "$expected_client_version" --upstream-hits "$upstream_hits" \
  --application-id claude --application-domain claude.ai \
  --monitor-rule-id "$monitor_rule_id" --monitor-keyword "$monitor_keyword" \
  --block-rule-id "$block_rule_id" --block-keyword "$block_keyword" \
  --output "$desktop_output" \
  >"$evidence_dir/desktop-traffic-helper.stdout.log" \
  2>"$evidence_dir/desktop-traffic-helper.stderr.log" || \
  die 'installed-client native browser product traffic failed'
stop_browsers
if ! python3 - "$desktop_output" "$expected_client_version" <<'PY'
import json, sys
with open(sys.argv[1], encoding="utf-8") as stream:
    output = json.load(stream)
assert output.get("schema_version") == 1 and output.get("ok") is True
assert output.get("candidate_version") == sys.argv[2]
assert isinstance(output.get("device_id"), str) and output["device_id"]
assert isinstance(output.get("navigation_request_id"), str) and output["navigation_request_id"]
cases = output.get("cases") or []
assert [case.get("id") for case in cases] == ["baseline", "custom_monitor", "custom_block"]
assert [case.get("status") for case in cases] == [200, 200, 403]
assert [case.get("upstream_hit_delta") for case in cases] == [1, 1, 0]
assert len({case.get("request_id") for case in cases}) == 3
PY
then
  die 'desktop traffic output is incomplete'
fi
python3 - "$upstream_hits" <<'PY' || die 'desktop fixture received unexpected or duplicate traffic'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as stream:
    records = [json.loads(line) for line in stream if line.strip()]
assert [(record.get("method"), record.get("path")) for record in records] == [
    ("GET", "/health"),
    ("GET", "/extension-e2e/linux-product"),
    ("POST", "/extension-e2e/linux-product/v1/chat/completions"),
    ("POST", "/extension-e2e/linux-product/v1/chat/completions"),
]
PY

log_step 'Publishing a real denylist application-only block through the admin policy API'
run_product_spec_phase enable-application-block '' || \
  die 'Playwright application-only block publication failed'

log_step 'Installing/enrolling the exact extension ZIP in two simultaneous snap Chromium profiles'
extension_profiles=("$browser_root/extension-profile-1" "$browser_root/extension-profile-2")
for number in 1 2; do
  launch_browser "${extension_profiles[$((number - 1))]}" \
    "extension-profile-${number}-initial" about:blank direct \
    --disable-extensions-except="$extension_dir" --load-extension="$extension_dir" || \
    die "extension profile $number did not start"
done
for number in 1 2; do
  profile_name="ubuntu-product-$number"
  env -u HTTP_PROXY -u HTTPS_PROXY -u http_proxy -u https_proxy \
    -u ALL_PROXY -u all_proxy -u NO_PROXY -u no_proxy \
    python3 "$extension_helper" \
    --profile-dir "${extension_profiles[$((number - 1))]}" \
    --gateway-url "$demo_url" --app-id "$journey_app_id" --email "$journey_email" \
    --profile-name "$profile_name" --expected-extension-version "$expected_extension_version" \
    --application-id claude --application-domain claude.ai \
    --monitor-rule-id "$monitor_rule_id" --monitor-keyword "$monitor_keyword" \
    --block-rule-id "$block_rule_id" --block-keyword "$block_keyword" \
    --redact-enrollment --phase application-block \
    --output "$evidence_dir/extension-profile-${number}-application-block.json" \
    >"$evidence_dir/extension-profile-${number}-application-block-helper.stdout.log" \
    2>"$evidence_dir/extension-profile-${number}-application-block-helper.stderr.log" || \
    die "extension profile $number application-only block journey failed"
done

log_step 'Restoring monitor-only application policy before custom-rule traffic'
run_product_spec_phase restore-application-monitor '' || \
  die 'Playwright application Monitor restoration failed'

for number in 1 2; do
  profile_name="ubuntu-product-$number"
  env -u HTTP_PROXY -u HTTPS_PROXY -u http_proxy -u https_proxy \
    -u ALL_PROXY -u all_proxy -u NO_PROXY -u no_proxy \
    python3 "$extension_helper" \
    --profile-dir "${extension_profiles[$((number - 1))]}" \
    --gateway-url "$demo_url" --app-id "$journey_app_id" --email "$journey_email" \
    --profile-name "$profile_name" --expected-extension-version "$expected_extension_version" \
    --application-id claude --application-domain claude.ai \
    --monitor-rule-id "$monitor_rule_id" --monitor-keyword "$monitor_keyword" \
    --block-rule-id "$block_rule_id" --block-keyword "$block_keyword" \
    --redact-enrollment --phase initial \
    --output "$evidence_dir/extension-profile-${number}-initial.json" \
    >"$evidence_dir/extension-profile-${number}-initial-helper.stdout.log" \
    2>"$evidence_dir/extension-profile-${number}-initial-helper.stderr.log" || \
    die "extension profile $number initial monitor/custom-rule journey failed"
done
stop_browsers

log_step 'Restarting both extension browser instances and proving enrollment/policy resume'
for number in 1 2; do
  launch_browser "${extension_profiles[$((number - 1))]}" \
    "extension-profile-${number}-restart" about:blank direct \
    --disable-extensions-except="$extension_dir" --load-extension="$extension_dir" || \
    die "extension profile $number did not restart"
done
for number in 1 2; do
  profile_name="ubuntu-product-$number"
  env -u HTTP_PROXY -u HTTPS_PROXY -u http_proxy -u https_proxy \
    -u ALL_PROXY -u all_proxy -u NO_PROXY -u no_proxy \
    python3 "$extension_helper" \
    --profile-dir "${extension_profiles[$((number - 1))]}" \
    --gateway-url "$demo_url" --app-id "$journey_app_id" --email "$journey_email" \
    --profile-name "$profile_name" --expected-extension-version "$expected_extension_version" \
    --application-id claude --application-domain claude.ai \
    --monitor-rule-id "$monitor_rule_id" --monitor-keyword "$monitor_keyword" \
    --block-rule-id "$block_rule_id" --block-keyword "$block_keyword" \
    --redact-enrollment \
    --output "$evidence_dir/extension-profile-${number}-restart.json" --phase restart \
    >"$evidence_dir/extension-profile-${number}-restart-helper.stdout.log" \
    2>"$evidence_dir/extension-profile-${number}-restart-helper.stderr.log" || \
    die "extension profile $number restart/resume product journey failed"
done
stop_browsers

log_step 'Synthesizing coordination-only traffic identity from real helper outputs'
python3 - "$desktop_output" \
  "$evidence_dir/extension-profile-1-application-block.json" \
  "$evidence_dir/extension-profile-1-initial.json" \
  "$evidence_dir/extension-profile-1-restart.json" \
  "$evidence_dir/extension-profile-2-application-block.json" \
  "$evidence_dir/extension-profile-2-initial.json" \
  "$evidence_dir/extension-profile-2-restart.json" \
  "$expected_client_version" "$traffic_file" <<'PY'
import json
import os
import stat
import sys

(
    desktop_path,
    application_one_path, initial_one_path, restart_one_path,
    application_two_path, initial_two_path, restart_two_path,
    version, output_path,
) = sys.argv[1:]


def load(path):
    info = os.lstat(path)
    assert stat.S_ISREG(info.st_mode) and not stat.S_ISLNK(info.st_mode)
    with open(path, encoding="utf-8") as stream:
        return json.load(stream)


desktop = load(desktop_path)
assert desktop.get("ok") is True and desktop.get("candidate_version") == version
desktop_cases = desktop.get("cases") or []
assert [case.get("id") for case in desktop_cases] == ["baseline", "custom_monitor", "custom_block"]
desktop_ids = {case["id"]: case.get("request_id") for case in desktop_cases}
assert all(isinstance(value, str) and value for value in desktop_ids.values())
assert len(set(desktop_ids.values())) == 3
assert isinstance(desktop.get("navigation_request_id"), str) and desktop["navigation_request_id"]
assert desktop["navigation_request_id"] not in set(desktop_ids.values())

extensions = []
devices = set()
for expected_profile, application_path, initial_path, restart_path in (
    ("ubuntu-product-1", application_one_path, initial_one_path, restart_one_path),
    ("ubuntu-product-2", application_two_path, initial_two_path, restart_two_path),
):
    application, initial, restart = load(application_path), load(initial_path), load(restart_path)
    assert application.get("schema_version") == 1 and application.get("ok") is True
    assert application.get("profile") == expected_profile
    assert application.get("phase") == "application-block" and application.get("resumed") is False
    assert [case.get("id") for case in application.get("cases") or []] == ["application-block"]
    application_case = application["cases"][0]
    assert application_case.get("expected_block") is True
    assert application_case.get("expected_matched_rules") == ["application-policy"]
    assert application_case.get("expected_rule_outcomes") == []
    assert application_case.get("path") == f"/extension-e2e/{expected_profile}/application-block"
    assert application_case.get("expected_application") == {
        "service_id": "claude", "intent": "block", "disposition": "block",
        "reason_code": "application_denylisted",
    }
    assert application.get("final_queue_length") == 0
    assert initial.get("schema_version") == 1 and initial.get("ok") is True
    assert initial.get("profile") == expected_profile and initial.get("phase") == "initial"
    assert initial.get("resumed") is False
    assert [case.get("id") for case in initial.get("cases") or []] == [
        "baseline", "custom-monitor", "custom-block",
    ]
    assert initial.get("final_queue_length") == 0
    assert restart.get("schema_version") == 1 and restart.get("ok") is True
    assert restart.get("profile") == expected_profile and restart.get("phase") == "restart"
    assert restart.get("resumed") is True
    assert [case.get("id") for case in restart.get("cases") or []] == [
        "restart-baseline", "restart-custom-block",
    ]
    assert [case.get("expected_block") for case in restart.get("cases") or []] == [False, True]
    assert restart.get("final_queue_length") == 0
    device = (application.get("state") or {}).get("device_id")
    assert (application.get("state") or {}).get("app_id_matches") is True
    assert (application.get("state") or {}).get("gateway_url_matches") is True
    assert "app_id" not in (application.get("state") or {})
    assert "gateway_url" not in (application.get("state") or {})
    application_bundle = (application.get("state") or {}).get("bundle") or {}
    assert (application_bundle.get("application_policy") or {}).get("mode") == "denylist"
    blocked_services = [service for service in
                        (application_bundle.get("application_policy") or {}).get("services") or []
                        if service.get("id") == "claude"]
    assert len(blocked_services) == 1 and blocked_services[0].get("intent") == "block"
    assert (initial.get("state") or {}).get("app_id_matches") is True
    assert (initial.get("state") or {}).get("gateway_url_matches") is True
    assert "app_id" not in (initial.get("state") or {})
    assert "gateway_url" not in (initial.get("state") or {})
    assert isinstance(device, str) and device.startswith("ext-") and device not in devices
    assert (initial.get("state") or {}).get("device_id") == device
    assert (restart.get("state") or {}).get("device_id") == device
    assert (restart.get("state") or {}).get("app_id_matches") is True
    assert (restart.get("state") or {}).get("gateway_url_matches") is True
    assert "app_id" not in (restart.get("state") or {})
    assert "gateway_url" not in (restart.get("state") or {})
    assert (restart.get("state") or {}).get("bundle") == (initial.get("state") or {}).get("bundle")
    monitor_bundle = (initial.get("state") or {}).get("bundle") or {}
    assert (monitor_bundle.get("application_policy") or {}).get("mode") == "monitor_only"
    assert monitor_bundle.get("policy_version") != application_bundle.get("policy_version")
    devices.add(device)
    extensions.append({"device_id": device, "profile": expected_profile})

coordination = {
    "schema_version": 1,
    "candidate_version": version,
    "desktop": {
        "device_id": desktop["device_id"],
        "navigation_request_id": desktop["navigation_request_id"],
        "request_ids": {
            "baseline": desktop_ids["baseline"],
            "custom_monitor": desktop_ids["custom_monitor"],
            "custom_block": desktop_ids["custom_block"],
        },
    },
    "extensions": extensions,
}
descriptor = os.open(output_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
    json.dump(coordination, stream, indent=2, sort_keys=True)
    stream.write("\n")
PY

log_step 'Verifying the exact sixteen sanitized events through the real admin Activity UI'
kill -0 "$demo_pid" >/dev/null 2>&1 || die 'real demo exited before Activity verification'
wait_for_http "$demo_url/readyz" || die 'real demo lost readiness before Activity verification'
run_product_spec_phase verify "$traffic_file" || die 'Playwright admin Activity verification failed'
journey_report="$evidence_dir/linux-product-journey-report.json"
python3 - "$journey_report" "$traffic_file" "$expected_client_version" \
  "$expected_extension_version" "$download_release_version" "$extension_sha256" \
  "$evidence_dir" "$secret_file" "$downloaded_extension_zip" <<'PY' || \
  die 'sanitized installed-product journey report validation failed'
import hashlib
import json
import os
import stat
import sys

(
    report_path, traffic_path, version, extension_version, release_version,
    extension_sha256, evidence_dir, secret_path, downloaded_extension_path,
) = sys.argv[1:]
download_evidence_path = os.path.join(evidence_dir, "linux-product-extension-ui-download.json")
application_block_policy_path = os.path.join(
    evidence_dir, "linux-product-application-block-policy.json",
)
application_monitor_policy_path = os.path.join(
    evidence_dir, "linux-product-application-monitor-policy.json",
)
for path in (
    report_path, traffic_path, secret_path, downloaded_extension_path, download_evidence_path,
    application_block_policy_path, application_monitor_policy_path,
):
    info = os.lstat(path)
    assert stat.S_ISREG(info.st_mode) and not stat.S_ISLNK(info.st_mode)
    assert stat.S_IMODE(info.st_mode) & 0o077 == 0
with open(report_path, encoding="utf-8") as stream:
    report = json.load(stream)
with open(traffic_path, encoding="utf-8") as stream:
    traffic = json.load(stream)
with open(secret_path, encoding="utf-8") as stream:
    secret = json.load(stream)
with open(download_evidence_path, encoding="utf-8") as stream:
    download_evidence = json.load(stream)
with open(application_block_policy_path, encoding="utf-8") as stream:
    application_block_policy = json.load(stream)
with open(application_monitor_policy_path, encoding="utf-8") as stream:
    application_monitor_policy = json.load(stream)
assert report.get("schema_version") == 1 and report.get("ok") is True
assert report.get("candidate_version") == version
assert report.get("extension_version") == extension_version
assert report.get("credentials_recorded_in_report") is False
assert report.get("activity_counts") == {"total": 16, "linux": 4, "extension": 12}
devices = report.get("devices") or {}
assert devices.get("linux") == traffic["desktop"]["device_id"]
assert devices.get("extension") == [item["device_id"] for item in traffic["extensions"]]
request_ids = report.get("request_ids") or []
assert len(request_ids) == 16 and len(set(request_ids)) == 16
desktop = traffic["desktop"]
for request_id in [desktop["navigation_request_id"], *desktop["request_ids"].values()]:
    assert request_id in request_ids
assert report.get("evidence_trust") == "client_reported_policy_verified"
assert report.get("tenant_id") == secret.get("tenant_id")
assert report.get("monitor_rule_id") == secret.get("monitor_rule_id")
assert report.get("block_rule_id") == secret.get("block_rule_id")
assert report.get("application_id") == secret.get("application_id") == "claude"
assert application_block_policy.get("schema_version") == 1
assert application_block_policy.get("ok") is True
assert application_block_policy.get("tenant_id") == secret.get("tenant_id")
assert application_block_policy.get("application_id") == "claude"
assert application_block_policy.get("application_domain") == "claude.ai"
assert application_block_policy.get("application_mode") == "denylist"
assert application_block_policy.get("application_intent") == "block"
assert application_block_policy.get("application_effective_state") == "block"
assert application_block_policy.get("credentials_recorded") is False
assert application_monitor_policy.get("schema_version") == 1
assert application_monitor_policy.get("ok") is True
assert application_monitor_policy.get("tenant_id") == secret.get("tenant_id")
assert application_monitor_policy.get("application_id") == "claude"
assert application_monitor_policy.get("application_domain") == "claude.ai"
assert application_monitor_policy.get("application_mode") == "monitor_only"
assert application_monitor_policy.get("application_intent") == "inherit"
assert application_monitor_policy.get("application_effective_state") == "monitor"
assert application_monitor_policy.get("credentials_recorded") is False
assert application_monitor_policy.get("before_revision") == application_block_policy.get("revision")
assert application_monitor_policy.get("revision") == application_block_policy.get("revision") + 1
with open(downloaded_extension_path, "rb") as stream:
    downloaded_digest = hashlib.sha256(stream.read()).hexdigest()
assert downloaded_digest == extension_sha256
assert download_evidence == {
    "schema_version": 1,
    "ok": True,
    "onboarding_route": "/downloads/wcf-sensor-chrome.zip",
    "immutable_release_path": f"/v{release_version}/wcf-sensor-chrome.zip",
    "suggested_filename": "wcf-sensor-chrome.zip",
    "download_release_version": release_version,
    "extension_version": extension_version,
    "sha256": extension_sha256,
    "bytes": os.path.getsize(downloaded_extension_path),
    "exact_bytes_match": True,
    "credentials_recorded": False,
}
with open(secret_path, "rb") as stream:
    secret_digest = hashlib.sha256(stream.read()).hexdigest()
assert report.get("secret_file_sha256") == secret_digest
assert report.get("journey") == {
    "account_registration": "real_ui",
    "organization_provisioning": "real_ui",
    "custom_monitor_rule_publication": "real_ui",
    "custom_block_rule_publication": "real_ui",
    "application_policy_block_publication": "real_admin_api",
    "application_policy_monitor_restore": "real_admin_api",
    "linux_package_enrollment": "installed_binary",
    "routing_enablement": "real_local_dashboard_ui",
    "desktop_traffic": "native_chromium_through_system_routing",
    "extension_installation": "ui_downloaded_release_zip_in_two_native_chromium_profiles",
    "extension_download": "real_onboarding_ui_exact_release_bytes",
    "extension_enrollment": "real_popup_ui",
    "activity_verification": "real_admin_ui",
}
assert report.get("screenshots") == [
    "linux-product-activity-list.png", "linux-product-activity-block-detail.png",
    "linux-product-activity-application-block-detail.png",
]
for screenshot in ["linux-product-custom-rules.png", *report["screenshots"]]:
    path = os.path.join(evidence_dir, screenshot)
    info = os.lstat(path)
    assert stat.S_ISREG(info.st_mode) and not stat.S_ISLNK(info.st_mode) and info.st_size > 0


def reject_credentials(value):
    if isinstance(value, dict):
        forbidden = {"email", "password", "token", "app_id", "auth_token", "refresh_token"}
        assert not (set(value) & forbidden), set(value) & forbidden
        for nested in value.values():
            reject_credentials(nested)
    elif isinstance(value, list):
        for nested in value:
            reject_credentials(nested)


reject_credentials(report)
PY
journey_verified=1

log_step 'Proving credential-safe evidence and exact product/security cleanup'
capture_diagnostics
[[ -f "$secret_file" && ! -L "$secret_file" ]] || die 'ephemeral secret disappeared before controlled cleanup'
if ! cleanup_all; then
  trap - EXIT INT TERM
  printf 'status=1\ncleanup_verified=false\n' >"$evidence_dir/SECURITY-CLEANUP-FAILED.txt"
  die 'installed-product cleanup was not exact; no parity result was written'
fi
[[ "$cleanup_verified" == 1 ]] || die 'cleanup verification flag was not set'
trap - EXIT INT TERM

python3 - "$evidence_dir/result.json" "$candidate_sha256" "$demo_sha256" \
  "$extension_sha256" "$expected_client_version" "$expected_client_build" \
  "$expected_extension_version" "$download_release_version" <<'PY'
import json
import os
import sys

(
    path, candidate_sha, demo_sha, extension_sha, client_version, client_build,
    extension_version, download_release_version,
) = sys.argv[1:]
result = {
    "schema_version": 1,
    "ok": True,
    "qualification_contract": "linux_installed_product_journey_v1",
    "parity_qualified": True,
    "native_execution_required": True,
    "candidate": {
        "version": client_version,
        "build": client_build,
        "deb_sha256": candidate_sha,
    },
    "demo_sha256": demo_sha,
    "extension": {
        "version": extension_version,
        "zip_sha256": extension_sha,
        "download_release_version": download_release_version,
        "installation_source": "real_onboarding_ui_download",
    },
    "journey": {
        "real_ui_account_and_org": True,
        "real_ui_monitor_and_block_rules": True,
        "real_application_policy_only_block": True,
        "installed_client_enrollment": True,
        "systemd_browser_autolaunch_suppressed": True,
        "dashboard_ui_routing_enable": True,
        "native_chromium_desktop_traffic": True,
        "two_native_extension_profiles": True,
        "real_ui_extension_download_exact_bytes": True,
        "profiles_loaded_ui_downloaded_bytes": True,
        "extension_restart_resume": True,
        "extension_restart_traffic": True,
        "sanitized_activity_events": 16,
        "real_admin_activity_ui": True,
    },
    "cleanup": {
        "routing_and_trust": True,
        "service_and_config": True,
        "package": True,
        "hosts_and_polkit": True,
        "browser_demo_and_database": True,
        "ephemeral_secret": True,
    },
}
descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
    json.dump(result, stream, indent=2, sort_keys=True)
    stream.write("\n")
PY

printf 'Installed Ubuntu/GNOME client + two-profile extension product journey passed. Evidence: %s\n' \
  "$evidence_dir"
