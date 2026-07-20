#!/usr/bin/env bash
set -Eeuo pipefail

umask 077

usage() {
  cat <<'EOF'
Usage: scripts/qa/linux-native-update-qualification.sh [options]

Required options:
  --distro ubuntu|fedora       Native distribution under qualification
  --artifact FILE              Exact installed candidate DEB or RPM artifact
  --artifact-name NAME         Release filename selected by the updater
  --current-version VERSION    Exact installed client version (for example 1.0.17)
  --future-version VERSION     Next fixture version (must be current patch + 1)
  --dashboard-url URL          Enrolled local dashboard numeric-loopback URL
  --browser-executable FILE    Executable used to launch Chromium
  --browser-root DIR           Existing empty safe child of HOME for browser state
  --evidence-dir DIR           New directory in which redacted evidence is retained

Repeatable browser options:
  --browser-prefix ARG         Argument before Chromium flags (snap: run, chromium)
  --browser-arg ARG            Additional Chromium flag (for example --no-sandbox)

Optional:
  --fixture-listen HOST:PORT   First numeric-loopback fixture port (default 127.0.0.1:18432);
                               the published phase uses PORT+1 to avoid socket reuse
  --client-config FILE         Client config (default $HOME/.wcf/client-config.json)
  --fixture-helper FILE        Update fixture server override
  --dashboard-helper FILE      Existing dashboard CDP helper override
  --cdp-support FILE           Existing low-level CDP helper override
  --evidence-helper FILE       Qualification evidence helper override
  --self-test                  Run bounded adversarial helper tests only

The exact candidate must already be installed, authenticated, enrolled,
enforcement-ready, and routing-ready. Chromium must be closed before invocation.
This harness restarts only wcf-client.service, temporarily changes two systemd
user-manager variables, exercises the real dashboard, and restores its owned
browser/config/environment state. Each cold start establishes a zeroed,
phase-local Activity/counter baseline and proves the updater leaves it unchanged;
traffic from earlier client invocations does not need to be absent. It refuses
to run unless WCF_LINUX_UPDATE_QUALIFICATION_DISPOSABLE=1.

Ubuntu snap example browser command:
  --browser-executable /usr/bin/snap --browser-prefix run --browser-prefix chromium

Fedora native example browser command:
  --browser-executable /usr/bin/chromium-browser
EOF
}

die() {
  printf 'linux-native-update-qualification: %s\n' "$*" >&2
  exit 1
}

require_value() {
  [[ $# -ge 2 && -n "$2" ]] || die "missing value for $1"
}

script_dir="$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
fixture_helper="$script_dir/linux-update-fixture-server.py"
dashboard_helper="$script_dir/linux-dashboard-cdp.py"
cdp_support="$script_dir/linux-extension-cdp.py"
evidence_helper="$script_dir/linux-native-update-evidence.py"

if (($# == 1)) && [[ "$1" == --self-test ]]; then
  python3 "$evidence_helper" self-test
  exit 0
fi

distro=""
artifact=""
artifact_name=""
current_version=""
future_version=""
dashboard_url=""
browser_executable=""
browser_root=""
evidence_dir=""
fixture_listen="127.0.0.1:18432"
client_config="$HOME/.wcf/client-config.json"
browser_prefix=()
browser_extra_args=()

while (($#)); do
  case "$1" in
    --distro) require_value "$@"; distro="$2"; shift 2 ;;
    --artifact) require_value "$@"; artifact="$2"; shift 2 ;;
    --artifact-name) require_value "$@"; artifact_name="$2"; shift 2 ;;
    --current-version) require_value "$@"; current_version="$2"; shift 2 ;;
    --future-version) require_value "$@"; future_version="$2"; shift 2 ;;
    --dashboard-url) require_value "$@"; dashboard_url="$2"; shift 2 ;;
    --browser-executable) require_value "$@"; browser_executable="$2"; shift 2 ;;
    --browser-prefix) require_value "$@"; browser_prefix+=("$2"); shift 2 ;;
    --browser-arg) require_value "$@"; browser_extra_args+=("$2"); shift 2 ;;
    --browser-root) require_value "$@"; browser_root="$2"; shift 2 ;;
    --evidence-dir) require_value "$@"; evidence_dir="$2"; shift 2 ;;
    --fixture-listen) require_value "$@"; fixture_listen="$2"; shift 2 ;;
    --client-config) require_value "$@"; client_config="$2"; shift 2 ;;
    --fixture-helper) require_value "$@"; fixture_helper="$2"; shift 2 ;;
    --dashboard-helper) require_value "$@"; dashboard_helper="$2"; shift 2 ;;
    --cdp-support) require_value "$@"; cdp_support="$2"; shift 2 ;;
    --evidence-helper) require_value "$@"; evidence_helper="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) usage >&2; die "unknown argument: $1" ;;
  esac
done

for required in distro artifact artifact_name current_version future_version dashboard_url \
  browser_executable browser_root evidence_dir; do
  [[ -n "${!required}" ]] || { usage >&2; die "${required//_/-} is required"; }
done

[[ "${WCF_LINUX_UPDATE_QUALIFICATION_DISPOSABLE:-}" == 1 ]] || \
  die 'set WCF_LINUX_UPDATE_QUALIFICATION_DISPOSABLE=1 inside the disposable native VM'
((EUID != 0)) || die 'run as the enrolled desktop user, never as root'
[[ "$(uname -s)" == Linux ]] || die 'native updater qualification requires Linux'
[[ "$distro" == ubuntu || "$distro" == fedora ]] || die '--distro must be ubuntu or fedora'
[[ -n "${DBUS_SESSION_BUS_ADDRESS:-}" && -n "${XDG_RUNTIME_DIR:-}" ]] || \
  die 'an interactive systemd/DBus user session is required'
[[ "$HOME" == /* && -d "$HOME" && ! -L "$HOME" ]] || die 'HOME must be an absolute real directory'

for command in awk cmp cp curl date find grep id journalctl kill mkdir mktemp mv ps python3 \
  realpath rm rmdir sed seq setsid sha256sum sleep sort ss stat systemctl tee timeout touch tr wc xargs; do
  command -v "$command" >/dev/null 2>&1 || die "required command is unavailable: $command"
done

for helper in "$fixture_helper" "$dashboard_helper" "$cdp_support" "$evidence_helper"; do
  [[ -f "$helper" && ! -L "$helper" ]] || die "trusted helper is missing or a symlink: $helper"
  [[ "$(stat -c %u -- "$helper")" == "$(id -u)" ]] || die "trusted helper has the wrong owner: $helper"
  helper_mode="$(stat -c %a -- "$helper")"
  (( (8#$helper_mode & 8#022) == 0 )) || die "trusted helper is group/world writable: $helper"
done

[[ -f "$artifact" && ! -L "$artifact" ]] || die 'candidate artifact must be a regular non-symlink file'
artifact="$(realpath -e -- "$artifact")"
[[ -f "$client_config" && ! -L "$client_config" ]] || die 'client config must be a regular non-symlink file'
client_config="$(realpath -e -- "$client_config")"
[[ "$(stat -c %u -- "$client_config")" == "$(id -u)" ]] || die 'client config has the wrong owner'
[[ -x "$browser_executable" && ! -d "$browser_executable" ]] || die 'browser executable is invalid'
browser_executable="$(realpath -e -- "$browser_executable")"
[[ -d "$browser_root" && ! -L "$browser_root" ]] || die 'browser root must be an existing real directory'
browser_root="$(realpath -e -- "$browser_root")"
[[ "$(stat -c %u -- "$browser_root")" == "$(id -u)" && -w "$browser_root" ]] || \
  die 'browser root must be owned and writable by the desktop user'
browser_root_mode="$(stat -c %a -- "$browser_root")"
(( (8#$browser_root_mode & 8#022) == 0 )) || die 'browser root must not be group/world writable'
[[ "$browser_root" != / && "$browser_root" != "$HOME" && "$browser_root" == "$HOME/"* ]] || \
  die 'browser root must be a dedicated child of HOME'
if find "$browser_root" -mindepth 1 -maxdepth 1 -print -quit | grep -q .; then
  die 'browser root must be empty so its restoration is exact'
fi
read -r browser_root_atime_ns browser_root_mtime_ns < <(python3 - "$browser_root" <<'PY'
import os
import sys
info = os.stat(sys.argv[1], follow_symlinks=False)
print(info.st_atime_ns, info.st_mtime_ns)
PY
)

evidence_dir="$(realpath -m -- "$evidence_dir")"
evidence_parent="$(dirname -- "$evidence_dir")"
[[ -d "$evidence_parent" && ! -L "$evidence_parent" && -w "$evidence_parent" && \
   "$(stat -c %u -- "$evidence_parent")" == "$(id -u)" ]] || \
  die 'evidence parent must be an existing user-owned real writable directory'
evidence_parent_mode="$(stat -c %a -- "$evidence_parent")"
(( (8#$evidence_parent_mode & 8#022) == 0 )) || die 'evidence parent must not be group/world writable'
[[ ! -e "$evidence_dir" && ! -L "$evidence_dir" ]] || die "evidence directory already exists: $evidence_dir"
[[ "$evidence_dir" != "$browser_root" && "$evidence_dir" != "$browser_root/"* ]] || \
  die 'evidence directory must be outside the disposable browser root'

read -r fixture_host fixture_omit_port fixture_present_port fixture_omit_base fixture_present_base \
  immutable_url dashboard_host dashboard_port < <(
  python3 - "$fixture_listen" "$dashboard_url" "$future_version" "$artifact_name" <<'PY'
import ipaddress
import re
import sys
import urllib.parse

listen, dashboard, version, artifact = sys.argv[1:]
try:
    host, raw_port = listen.rsplit(":", 1)
    address = ipaddress.ip_address(host)
    port = int(raw_port)
except ValueError as error:
    raise SystemExit(f"invalid fixture listen address: {error}")
assert address.version == 4 and address.is_loopback and 1 <= port <= 65535
parsed = urllib.parse.urlsplit(dashboard)
assert parsed.scheme == "http" and parsed.username is None and parsed.password is None
dashboard_address = ipaddress.ip_address(parsed.hostname or "")
assert dashboard_address.version == 4 and dashboard_address.is_loopback
assert parsed.port and parsed.path in ("", "/") and not parsed.query and not parsed.fragment
assert re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version)
assert re.fullmatch(r"wcf-client-linux-(amd64|arm64)\.(deb|rpm)", artifact)
present_port = port + 1
assert present_port <= 65535 and port != parsed.port and present_port != parsed.port
omit_base = f"http://{address}:{port}/latest"
present_base = f"http://{address}:{present_port}/latest"
immutable = f"http://{address}:{present_port}/v{version}/{artifact}"
print(address, port, present_port, omit_base, present_base, immutable, dashboard_address, parsed.port)
PY
) || die 'fixture/dashboard URL validation failed'
fixture_base="$fixture_omit_base"

python3 - "$current_version" "$future_version" <<'PY' || die 'future version must be the next patch after current version'
import re
import sys
values = []
for raw in sys.argv[1:]:
    assert re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", raw)
    values.append(tuple(map(int, raw.split("."))))
current, future = values
assert future[:2] == current[:2] and future[2] == current[2] + 1
PY

machine="$(uname -m)"
case "$machine" in
  x86_64|amd64) release_arch=amd64 ;;
  aarch64|arm64) release_arch=arm64 ;;
  *) die "unsupported native architecture: $machine" ;;
esac
expected_artifact_name="wcf-client-linux-$release_arch.$([[ "$distro" == ubuntu ]] && printf deb || printf rpm)"
[[ "$artifact_name" == "$expected_artifact_name" ]] || \
  die "artifact name does not match native distro/architecture: expected $expected_artifact_name"
[[ "$artifact" == *".${expected_artifact_name##*.}" ]] || die 'candidate artifact has the wrong package suffix'

[[ -r /etc/os-release ]] || die '/etc/os-release is unavailable'
os_id="$(awk -F= '$1=="ID" {gsub(/^"|"$/, "", $2); print tolower($2); exit}' /etc/os-release)"
[[ "$os_id" == "$distro" ]] || die "--distro $distro does not match native OS ID $os_id"

if [[ "$distro" == ubuntu ]]; then
  for command in dpkg dpkg-deb dpkg-query; do command -v "$command" >/dev/null || die "$command is required"; done
  [[ "$(dpkg --print-architecture)" == "$release_arch" ]] || die 'dpkg architecture does not match the kernel'
  [[ "$(dpkg-deb -f "$artifact" Package)" == wcf-client ]] || die 'DEB package name is not wcf-client'
  [[ "$(dpkg-deb -f "$artifact" Version)" == "$current_version" ]] || die 'DEB candidate version is wrong'
  [[ "$(dpkg-deb -f "$artifact" Architecture)" == "$release_arch" ]] || die 'DEB candidate architecture is wrong'
  [[ "$(dpkg-query -W -f='${Status}' wcf-client 2>/dev/null)" == 'install ok installed' ]] || \
    die 'wcf-client DEB is not installed'
  [[ "$(dpkg-query -W -f='${Version}' wcf-client)" == "$current_version" ]] || \
    die 'installed DEB version is not the candidate version'
else
  command -v rpm >/dev/null || die 'rpm is required'
  [[ "$(rpm -qp --qf '%{NAME}' "$artifact")" == wcf-client ]] || die 'RPM package name is not wcf-client'
  [[ "$(rpm -qp --qf '%{VERSION}' "$artifact")" == "$current_version" ]] || die 'RPM candidate version is wrong'
  expected_rpm_arch="$([[ "$release_arch" == amd64 ]] && printf x86_64 || printf aarch64)"
  [[ "$(rpm -qp --qf '%{ARCH}' "$artifact")" == "$expected_rpm_arch" ]] || die 'RPM candidate architecture is wrong'
  [[ "$(rpm -q --qf '%{VERSION}' wcf-client 2>/dev/null)" == "$current_version" ]] || \
    die 'installed RPM version is not the candidate version'
  [[ "$(rpm -qf --qf '%{NAME}' /usr/bin/wcf-client 2>/dev/null)" == wcf-client ]] || \
    die '/usr/bin/wcf-client is not owned by the installed RPM'
  rpm -V wcf-client >/dev/null || die 'installed RPM payload verification failed'
fi

[[ -x /usr/bin/wcf-client && ! -L /usr/bin/wcf-client ]] || die 'installed client binary is invalid'
[[ "$(/usr/bin/wcf-client --version)" == "wcf-client $current_version" ]] || \
  die 'running candidate binary reports the wrong version'
[[ "$(systemctl --user show -p LoadState --value wcf-client.service)" == loaded ]] || \
  die 'wcf-client user service is not loaded'
[[ "$(systemctl --user is-active wcf-client.service)" == active ]] || die 'wcf-client service is not active'
service_substate_before="$(systemctl --user show -p SubState --value wcf-client.service)"
service_unit_state_before="$(systemctl --user show -p UnitFileState --value wcf-client.service)"
[[ "$service_substate_before" == running ]] || die "unexpected service substate: $service_substate_before"
service_invocation_initial="$(systemctl --user show -p InvocationID --value wcf-client.service)"
[[ -n "$service_invocation_initial" ]] || die 'initial service invocation ID is empty'
service_main_pid_initial="$(systemctl --user show -p MainPID --value wcf-client.service)"
[[ "$service_main_pid_initial" =~ ^[1-9][0-9]*$ && -r "/proc/$service_main_pid_initial/environ" ]] || \
  die 'initial service process environment is unavailable'

browser_processes_running() {
  python3 - <<'PY'
import os
import pathlib

names = {
    "chrome", "chrome_crashpad_handler", "chromium", "chromium-browser",
    "google-chrome", "google-chrome-stable",
}
uid = os.getuid()
matches = []
for entry in pathlib.Path("/proc").iterdir():
    if not entry.name.isdigit():
        continue
    try:
        if entry.stat().st_uid != uid:
            continue
        raw = (entry / "cmdline").read_bytes().split(b"\0")
        argv0 = os.path.basename(raw[0].decode(errors="replace")) if raw and raw[0] else ""
        executable = os.path.basename(os.readlink(entry / "exe"))
    except (FileNotFoundError, PermissionError, ProcessLookupError, OSError):
        continue
    if argv0.lower() in names or executable.lower() in names:
        matches.append(int(entry.name))
raise SystemExit(0 if matches else 1)
PY
}

if browser_processes_running; then
  die 'close all Chromium/Chrome processes before updater qualification'
fi

python3 - <<'PY' "$fixture_host" "$fixture_omit_port" "$fixture_present_port" || \
  die 'one of the two fixture listen addresses is already occupied'
import socket
import sys
for raw_port in sys.argv[2:]:
    sock = socket.socket()
    try:
        sock.bind((sys.argv[1], int(raw_port)))
    finally:
        sock.close()
PY

mkdir -p -- "$evidence_dir"
evidence_marker="$evidence_dir/.wcf-native-update-evidence-owner"
run_token="$(printf '%s-%s-%s' "$(id -u)" "$$" "$(date +%s%N)" | sha256sum | awk '{print substr($1,1,20)}')"
printf '%s\n' "$run_token" >"$evidence_marker"
exec > >(tee "$evidence_dir/qualification.log") 2>&1

printf 'Native updater qualification: %s %s, candidate %s -> fixture %s\n' \
  "$distro" "$release_arch" "$current_version" "$future_version"

run_root="$(mktemp -d "$browser_root/wcf-native-update.$run_token.XXXXXX")"
run_marker="$run_root/.wcf-native-update-owner"
printf '%s\n' "$run_token" >"$run_marker"

early_cleanup() {
  local status=$?
  trap - EXIT INT TERM
  if [[ -d "$run_root" && ! -L "$run_root" && "$run_root" == "$browser_root/wcf-native-update.$run_token."* && \
        -f "$run_marker" && ! -L "$run_marker" && "$(<"$run_marker")" == "$run_token" ]]; then
    rm -rf -- "$run_root" || true
    python3 - "$browser_root" "$browser_root_atime_ns" "$browser_root_mtime_ns" <<'PY' || true
import os
import sys
os.utime(sys.argv[1], ns=(int(sys.argv[2]), int(sys.argv[3])), follow_symlinks=False)
PY
  fi
  exit "$status"
}
trap early_cleanup EXIT INT TERM

profile_dir="$run_root/chromium-profile"
mkdir -p -- "$profile_dir"
printf '%s\n' "$run_token" >"$profile_dir/.wcf-native-update-profile-owner"

artifact_sha256="$(sha256sum "$artifact" | awk '{print $1}')"
artifact_size="$(stat -c %s -- "$artifact")"
((artifact_size > 0 && artifact_size <= 268435456)) || die 'candidate artifact size is outside the fixture bound'
installed_binary_sha256="$(sha256sum /usr/bin/wcf-client | awk '{print $1}')"

if [[ "$distro" == ubuntu ]]; then
  package_extract="$run_root/package-extract"
  mkdir -p -- "$package_extract"
  dpkg-deb -x "$artifact" "$package_extract"
  [[ -f "$package_extract/usr/bin/wcf-client" && ! -L "$package_extract/usr/bin/wcf-client" ]] || \
    die 'candidate DEB does not contain a real /usr/bin/wcf-client'
  [[ "$(sha256sum "$package_extract/usr/bin/wcf-client" | awk '{print $1}')" == "$installed_binary_sha256" ]] || \
    die 'installed binary bytes do not match the exact candidate DEB'
else
  rpm_digest_algo="$(rpm -qp --qf '%{FILEDIGESTALGO}' "$artifact")"
  [[ "$rpm_digest_algo" == 8 ]] || die 'candidate RPM does not use SHA-256 file digests'
  package_binary_sha256="$(rpm -qp --qf '[%{FILENAMES}\t%{FILEDIGESTS}\n]' "$artifact" | \
    awk -F '\t' '$1=="/usr/bin/wcf-client" {print tolower($2); found=1} END {exit !found}')"
  [[ "$package_binary_sha256" == "$installed_binary_sha256" ]] || \
    die 'installed binary bytes do not match the exact candidate RPM'
fi

python3 - "$evidence_dir/candidate.json" "$distro" "$release_arch" "$artifact_name" \
  "$current_version" "$future_version" "$artifact_sha256" "$artifact_size" "$installed_binary_sha256" <<'PY'
import json
import sys
path, distro, arch, name, current, future, artifact_sha, size, binary_sha = sys.argv[1:]
with open(path, "x", encoding="utf-8") as stream:
    json.dump({
        "artifact_name": name,
        "artifact_sha256": artifact_sha,
        "artifact_size": int(size),
        "current_version": current,
        "distro": distro,
        "future_version": future,
        "installed_binary_matches_artifact": True,
        "installed_binary_sha256": binary_sha,
        "release_arch": arch,
    }, stream, indent=2, sort_keys=True)
    stream.write("\n")
PY

python3 - "$evidence_dir/helper-hashes.json" "$fixture_helper" "$dashboard_helper" \
  "$cdp_support" "$evidence_helper" <<'PY'
import hashlib
import json
import os
import sys
output, *paths = sys.argv[1:]
records = []
for path in paths:
    hasher = hashlib.sha256()
    with open(path, "rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            hasher.update(block)
    digest = hasher.hexdigest()
    records.append({"name": os.path.basename(path), "sha256": digest})
with open(output, "x", encoding="utf-8") as stream:
    json.dump({"helpers": records}, stream, indent=2, sort_keys=True)
    stream.write("\n")
PY

config_backup="$run_root/client-config.original"
cp --preserve=all -- "$client_config" "$config_backup"
config_sha256_before="$(sha256sum "$client_config" | awk '{print $1}')"
config_metadata_before="$(stat -c '%a:%u:%g:%s:%Y' -- "$client_config")"
read -r config_parent_atime_ns config_parent_mtime_ns < <(python3 - "$(dirname -- "$client_config")" <<'PY'
import os
import sys
info = os.stat(sys.argv[1], follow_symlinks=False)
print(info.st_atime_ns, info.st_mtime_ns)
PY
)
original_dismissed_version="$(python3 - "$client_config" <<'PY'
import json
import sys
with open(sys.argv[1], encoding="utf-8") as stream:
    value = json.load(stream).get("dismissed_version", "")
assert isinstance(value, str) and (not value or all(c.isdigit() or c == "." for c in value))
print(value)
PY
)" || die 'client dismissed-version state is invalid'
[[ "$original_dismissed_version" != "$future_version" ]] || \
  die 'future fixture version is already dismissed in the installed client config'

manager_snapshot="$run_root/manager-environment.original"
systemctl --user show-environment >"$manager_snapshot"
service_environment_snapshot="$run_root/service-environment.original"
python3 - "/proc/$service_main_pid_initial/environ" "$service_environment_snapshot" <<'PY'
import os
import sys
payload = open(sys.argv[1], "rb").read()
descriptor = os.open(
    sys.argv[2], os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600
)
try:
    os.write(descriptor, payload)
    os.fsync(descriptor)
finally:
    os.close(descriptor)
PY
service_unit_snapshot="$run_root/wcf-client.service.original"
systemctl --user --no-pager cat wcf-client.service >"$service_unit_snapshot"
[[ -s "$service_unit_snapshot" ]] || die 'loaded service unit snapshot is empty'
service_unit_sha256="$(sha256sum "$service_unit_snapshot" | awk '{print $1}')"

manager_value() {
  local name="$1"
  systemctl --user show-environment | awk -F= -v wanted="$name" \
    '$1 == wanted {sub(/^[^=]*=/, ""); print; found=1} END {exit !found}'
}

manager_capture() {
  local name="$1" presence_name="$2" value_name="$3" value
  if value="$(manager_value "$name" 2>/dev/null)"; then
    printf -v "$presence_name" '%s' 1
    printf -v "$value_name" '%s' "$value"
  else
    printf -v "$presence_name" '%s' 0
    printf -v "$value_name" '%s' ''
  fi
}

manager_capture WCF_DOWNLOAD_BASE_URL original_download_present original_download_value
manager_capture WCF_DISABLE_UPDATE_CHECK original_disable_present original_disable_value
manager_capture PATH original_path_present original_path_value
((original_path_present == 1)) || die 'systemd user manager PATH is required for exact service-state proof'
[[ "$original_path_value" == /* && "$original_path_value" != *$'\n'* ]] || die 'systemd manager PATH is unsafe'
read -r original_service_path original_systemd_exec_pid < <(python3 - "$service_environment_snapshot" <<'PY'
import sys
values = {}
with open(sys.argv[1], "rb") as stream:
    for field in stream.read().split(b"\0"):
        name, separator, value = field.partition(b"=")
        if separator:
            values[name.decode()] = value.decode()
print(values.get("PATH", ""), values.get("SYSTEMD_EXEC_PID", ""))
PY
)
[[ -n "$original_service_path" && "$original_service_path" == "$original_path_value" ]] || \
  die 'running service PATH differs from the manager PATH'
[[ "$original_systemd_exec_pid" == "$service_main_pid_initial" ]] || \
  die 'installed client is not running as a correctly identified systemd background service'

python3 - "$evidence_dir/prior-state.json" "$service_substate_before" "$service_unit_state_before" \
  "$service_invocation_initial" "$original_download_present" "$original_download_value" \
  "$original_disable_present" "$original_disable_value" "$config_sha256_before" \
  "$service_unit_sha256" <<'PY'
import hashlib
import json
import sys
path, substate, unit_state, invocation, download_present, download, disable_present, disable, config_sha, unit_sha = sys.argv[1:]
def digest(present, value):
    return hashlib.sha256(value.encode()).hexdigest() if present == "1" else ""
with open(path, "x", encoding="utf-8") as stream:
    json.dump({
        "client_config_sha256": config_sha,
        "manager_environment": {
            "WCF_DISABLE_UPDATE_CHECK": {"present": disable_present == "1", "value_sha256": digest(disable_present, disable)},
            "WCF_DOWNLOAD_BASE_URL": {"present": download_present == "1", "value_sha256": digest(download_present, download)},
        },
        "service": {
            "invocation_id": invocation,
            "substate": substate,
            "unit_file_state": unit_state,
            "unit_sha256": unit_sha,
        },
    }, stream, indent=2, sort_keys=True)
    stream.write("\n")
PY

fixture_pid=""
browser_pgid=""
environment_mutated=0
service_mutated=0
state_restored=0
cleanup_failed=0
last_invocation=""
restored_invocation=""

stop_fixture() {
  local pid="${fixture_pid:-}"
  [[ -n "$pid" ]] || return 0
  if kill -0 "$pid" 2>/dev/null; then kill -TERM "$pid" 2>/dev/null || true; fi
  for _attempt in $(seq 1 50); do
    kill -0 "$pid" 2>/dev/null || break
    sleep 0.1
  done
  if kill -0 "$pid" 2>/dev/null; then kill -KILL "$pid" 2>/dev/null || return 1; fi
  wait "$pid" 2>/dev/null || true
  fixture_pid=""
}

wait_for_browser_process_group() {
  local pid="$1" observation observed_pgid observed_state
  [[ "$pid" =~ ^[1-9][0-9]*$ ]] || return 1
  # The parent can resume immediately after `$!`, before the child has run
  # setsid(2). A one-shot PGID assertion therefore flakes under scheduler
  # pressure even though Chromium is healthy. Keep the identity gate, but
  # allow the owned child a short bounded interval to establish its session.
  for _attempt in $(seq 1 100); do
    kill -0 "$pid" 2>/dev/null || return 1
    observation="$(ps -o pgid=,stat= -p "$pid" 2>/dev/null)" || observation=""
    observed_pgid=""
    observed_state=""
    if [[ -n "$observation" ]]; then
      read -r observed_pgid observed_state <<<"$observation"
    fi
    [[ "$observed_state" == Z* ]] && return 1
    [[ "$observed_pgid" == "$pid" ]] && return 0
    sleep 0.05
  done
  return 1
}

stop_unsettled_browser() {
  local pid="${browser_pgid:-}" state
  [[ -n "$pid" ]] || return 0
  if kill -0 "$pid" 2>/dev/null; then kill -TERM "$pid" 2>/dev/null || true; fi
  for _attempt in $(seq 1 50); do
    kill -0 "$pid" 2>/dev/null || break
    state="$(ps -o stat= -p "$pid" 2>/dev/null | tr -d ' ')" || state=""
    [[ "$state" == Z* ]] && break
    sleep 0.1
  done
  state="$(ps -o stat= -p "$pid" 2>/dev/null | tr -d ' ')" || state=""
  if kill -0 "$pid" 2>/dev/null && [[ "$state" != Z* ]]; then
    kill -KILL "$pid" 2>/dev/null || return 1
  fi
  wait "$pid" 2>/dev/null || true
  browser_pgid=""
  ! browser_processes_running
}

stop_browser() {
  local pgid="${browser_pgid:-}"
  [[ -n "$pgid" ]] || return 0
  if kill -0 -- "-$pgid" 2>/dev/null; then kill -TERM -- "-$pgid" 2>/dev/null || true; fi
  for _attempt in $(seq 1 80); do
    kill -0 -- "-$pgid" 2>/dev/null || break
    sleep 0.1
  done
  if kill -0 -- "-$pgid" 2>/dev/null; then kill -KILL -- "-$pgid" 2>/dev/null || return 1; fi
  wait "$pgid" 2>/dev/null || true
  browser_pgid=""
  ! browser_processes_running
}

remove_owned_run_root() {
  [[ -n "${run_root:-}" ]] || return 0
  if [[ -e "$run_root" || -L "$run_root" ]]; then
    [[ -d "$run_root" && ! -L "$run_root" && "$run_root" == "$browser_root/wcf-native-update.$run_token."* ]] || return 1
    [[ -f "$run_marker" && ! -L "$run_marker" && "$(<"$run_marker")" == "$run_token" ]] || return 1
    rm -rf -- "$run_root" || return 1
  fi
  [[ ! -e "$run_root" && ! -L "$run_root" ]] || return 1
  if find "$browser_root" -mindepth 1 -maxdepth 1 -print -quit | grep -q .; then return 1; fi
  python3 - "$browser_root" "$browser_root_atime_ns" "$browser_root_mtime_ns" <<'PY'
import os
import sys
os.utime(sys.argv[1], ns=(int(sys.argv[2]), int(sys.argv[3])), follow_symlinks=False)
PY
}

restore_config_if_needed() {
  local current_sha temp
  [[ -f "$config_backup" && ! -L "$config_backup" ]] || return 1
  [[ -f "$client_config" && ! -L "$client_config" ]] || return 1
  current_sha="$(sha256sum "$client_config" | awk '{print $1}')"
  if [[ "$current_sha" != "$config_sha256_before" ]]; then
    python3 - "$config_backup" "$client_config" "$future_version" <<'PY' || return 1
import json
import sys
with open(sys.argv[1], encoding="utf-8") as stream:
    before = json.load(stream)
with open(sys.argv[2], encoding="utf-8") as stream:
    after = json.load(stream)
expected = dict(after)
expected["dismissed_version"] = before.get("dismissed_version", "")
assert expected == before, "client config changed beyond the test-owned dismissed_version field"
assert after.get("dismissed_version", "") in (before.get("dismissed_version", ""), sys.argv[3])
PY
    systemctl --user stop wcf-client.service || return 1
    temp="$(dirname -- "$client_config")/.wcf-update-restore-$run_token"
    [[ ! -e "$temp" && ! -L "$temp" ]] || return 1
    cp --preserve=all -- "$config_backup" "$temp" || return 1
    mv -- "$temp" "$client_config" || return 1
  else
    touch -r "$config_backup" -- "$client_config" || return 1
  fi
  [[ "$(sha256sum "$client_config" | awk '{print $1}')" == "$config_sha256_before" ]] || return 1
  [[ "$(stat -c '%a:%u:%g:%s:%Y' -- "$client_config")" == "$config_metadata_before" ]]
}

restore_config_metadata() {
  [[ -f "$client_config" && ! -L "$client_config" ]] || return 1
  [[ "$(sha256sum "$client_config" | awk '{print $1}')" == "$config_sha256_before" ]] || return 1
  touch -r "$config_backup" -- "$client_config" || return 1
  python3 - "$(dirname -- "$client_config")" "$config_parent_atime_ns" "$config_parent_mtime_ns" <<'PY' || return 1
import os
import sys
os.utime(sys.argv[1], ns=(int(sys.argv[2]), int(sys.argv[3])), follow_symlinks=False)
PY
  [[ "$(stat -c '%a:%u:%g:%s:%Y' -- "$client_config")" == "$config_metadata_before" ]]
}

restore_manager_environment() {
  local current_download_present current_download_value
  local current_disable_present current_disable_value
  if ((environment_mutated == 0)); then return 0; fi
  manager_capture WCF_DOWNLOAD_BASE_URL current_download_present current_download_value
  if ! { [[ "$current_download_present" == 1 && "$current_download_value" == "$fixture_base" ]] ||
         [[ "$current_download_present" == "$original_download_present" &&
            "$current_download_value" == "$original_download_value" ]]; }; then
    return 1
  fi
  if ((original_download_present == 1)); then
    systemctl --user set-environment "WCF_DOWNLOAD_BASE_URL=$original_download_value" || return 1
  else
    systemctl --user unset-environment WCF_DOWNLOAD_BASE_URL || return 1
  fi
  manager_capture WCF_DISABLE_UPDATE_CHECK current_disable_present current_disable_value
  if ! { [[ "$current_disable_present" == 0 ]] ||
         [[ "$current_disable_present" == "$original_disable_present" &&
            "$current_disable_value" == "$original_disable_value" ]]; }; then
    return 1
  fi
  if ((original_disable_present == 1)); then
    systemctl --user set-environment "WCF_DISABLE_UPDATE_CHECK=$original_disable_value" || return 1
  else
    systemctl --user unset-environment WCF_DISABLE_UPDATE_CHECK || return 1
  fi
  manager_capture WCF_DOWNLOAD_BASE_URL current_download_present current_download_value
  [[ "$current_download_present" == "$original_download_present" &&
     "$current_download_value" == "$original_download_value" ]] || return 1
  manager_capture WCF_DISABLE_UPDATE_CHECK current_disable_present current_disable_value
  [[ "$current_disable_present" == "$original_disable_present" &&
     "$current_disable_value" == "$original_disable_value" ]] || return 1
  environment_mutated=0
}

wait_service_active() {
  for _attempt in $(seq 1 150); do
    if systemctl --user is-active --quiet wcf-client.service && \
       curl --noproxy '*' --silent --show-error --fail --max-time 1 "$dashboard_url/api/health" >/dev/null 2>&1; then
      return 0
    fi
    sleep 0.1
  done
  return 1
}

wait_service_ready() {
  local status_file="$run_root/status-ready.json"
  for _attempt in $(seq 1 300); do
    if refresh_dashboard_status "$status_file" 2>/dev/null && \
       python3 - "$status_file" "$current_version" <<'PY' >/dev/null 2>&1
import json
import sys
with open(sys.argv[1], encoding="utf-8") as stream:
    status = json.load(stream)
assert status.get("version") == sys.argv[2]
assert status.get("authenticated") is True and status.get("enrolled") is True
assert status.get("enforcement_ready") is True and status.get("routing_state") == "ready"
assert status.get("tls_inspect") is True and status.get("tls_trusted") is True
PY
    then
      return 0
    fi
    rm -f -- "$status_file"
    sleep 0.1
  done
  return 1
}

verify_restored_service_environment() {
  local main_pid
  main_pid="$(systemctl --user show -p MainPID --value wcf-client.service)" || return 1
  [[ "$main_pid" =~ ^[1-9][0-9]*$ && -r "/proc/$main_pid/environ" ]] || return 1
  python3 - "$service_environment_snapshot" "/proc/$main_pid/environ" "$main_pid" <<'PY'
import sys

expected = {}
with open(sys.argv[1], "rb") as stream:
    for field in stream.read().split(b"\0"):
        name, separator, value = field.partition(b"=")
        if separator:
            expected[name.decode()] = value.decode()
with open(sys.argv[2], "rb") as stream:
    actual = {}
    for field in stream.read().split(b"\0"):
        name, separator, value = field.partition(b"=")
        if separator:
            actual[name.decode()] = value.decode()
for name in ("PATH", "WCF_DISABLE_UPDATE_CHECK", "WCF_DOWNLOAD_BASE_URL"):
    assert (name in actual) == (name in expected), name
    if name in expected:
        assert actual[name] == expected[name], name
assert actual.get("SYSTEMD_EXEC_PID") == sys.argv[3]
PY
}

verify_service_unit_unchanged() {
  local current="$run_root/wcf-client.service.current"
  rm -f -- "$current"
  systemctl --user --no-pager cat wcf-client.service >"$current" || return 1
  [[ "$(sha256sum "$current" | awk '{print $1}')" == "$service_unit_sha256" ]] || return 1
  cmp -s -- "$service_unit_snapshot" "$current" || return 1
  rm -f -- "$current"
}

verify_phase_service_environment() {
  local phase="$1" main_pid
  [[ "$phase" == update-omitted || "$phase" == update-present ]] || return 1
  main_pid="$(systemctl --user show -p MainPID --value wcf-client.service)" || return 1
  [[ "$main_pid" =~ ^[1-9][0-9]*$ && -r "/proc/$main_pid/environ" ]] || return 1
  python3 - "/proc/$main_pid/environ" "$original_service_path" "$fixture_base" "$main_pid" \
    "$phase" "$evidence_dir/service-environment-$phase.json" <<'PY'
import hashlib
import json
import sys
values = {}
with open(sys.argv[1], "rb") as stream:
    for field in stream.read().split(b"\0"):
        name, separator, value = field.partition(b"=")
        if separator:
            values[name.decode()] = value.decode()
assert values.get("PATH") == sys.argv[2]
assert values.get("WCF_DOWNLOAD_BASE_URL") == sys.argv[3]
assert "WCF_DISABLE_UPDATE_CHECK" not in values
assert values.get("SYSTEMD_EXEC_PID") == sys.argv[4]
with open(sys.argv[6], "x", encoding="utf-8") as stream:
    json.dump({
        "download_base": sys.argv[3],
        "path_sha256": hashlib.sha256(sys.argv[2].encode()).hexdigest(),
        "path_unchanged": True,
        "phase": sys.argv[5],
        "systemd_exec_pid_matches": True,
        "update_check_disabled_present": False,
    }, stream, indent=2, sort_keys=True)
    stream.write("\n")
PY
}

capture_background_service_evidence() {
  local phase="$1" invocation="$2"
  local raw="$run_root/journal-$phase.jsonl"
  local checked="$run_root/background-service-$phase.json"
  [[ "$phase" == update-omitted || "$phase" == update-present || "$phase" == restored ]] || return 1
  for _attempt in $(seq 1 50); do
    journalctl --user --no-pager -o json "_SYSTEMD_INVOCATION_ID=$invocation" >"$raw" 2>/dev/null || return 1
    rm -f -- "$checked"
    if python3 "$evidence_helper" journal \
      --journal "$raw" --phase "$phase" --invocation "$invocation" --output "$checked" \
      >/dev/null 2>&1
    then
      if browser_processes_running; then
        return 1
      fi
      [[ ! -e "$evidence_dir/background-service-$phase.json" && \
         ! -L "$evidence_dir/background-service-$phase.json" ]] || return 1
      mv -- "$checked" "$evidence_dir/background-service-$phase.json"
      return 0
    fi
    sleep 0.1
  done
  return 1
}

restore_state() {
  local failed=0 restarted=0
  stop_browser || failed=1
  stop_fixture || failed=1
  restore_config_if_needed || failed=1
  restore_manager_environment || failed=1
  if ((service_mutated == 1)) || ! systemctl --user is-active --quiet wcf-client.service; then
    if systemctl --user restart wcf-client.service && wait_service_active && wait_service_ready; then
      restarted=1
      restored_invocation="$(systemctl --user show -p InvocationID --value wcf-client.service)"
      [[ -n "$restored_invocation" ]] || failed=1
    else
      failed=1
    fi
  fi
  [[ "$(systemctl --user show -p SubState --value wcf-client.service)" == "$service_substate_before" ]] || failed=1
  [[ "$(systemctl --user show -p UnitFileState --value wcf-client.service)" == "$service_unit_state_before" ]] || failed=1
  verify_service_unit_unchanged || failed=1
  verify_restored_service_environment || failed=1
  restore_config_metadata || failed=1
  [[ "$(sha256sum "$client_config" | awk '{print $1}')" == "$config_sha256_before" ]] || failed=1
  if browser_processes_running; then failed=1; fi
  if ((restarted == 1 && failed == 0)); then
    capture_background_service_evidence restored "$restored_invocation" || failed=1
  fi
  ((failed == 0)) || return 1
  service_mutated=0
  remove_owned_run_root || return 1
  state_restored=1
}

cleanup() {
  local status=$?
  trap - EXIT INT TERM
  if ((state_restored == 0)); then
    if ! restore_state; then
      cleanup_failed=1
      printf 'Exact cleanup failed; inspect the retained evidence and disposable VM before reuse.\n' \
        >"$evidence_dir/CLEANUP-FAILED.txt"
    fi
  fi
  if ((status == 0 && cleanup_failed != 0)); then status=1; fi
  exit "$status"
}
trap cleanup EXIT INT TERM

refresh_dashboard_status() {
  local output="$1" cookie="$run_root/dashboard-cookie.txt" csrf
  rm -f -- "$cookie"
  curl --noproxy '*' --silent --show-error --fail --max-time 3 \
    --cookie-jar "$cookie" "$dashboard_url/api/health" >/dev/null
  csrf="$(awk '$6 == "wcf_csrf" {value=$7} END {print value}' "$cookie")"
  [[ -n "$csrf" ]] || return 1
  curl --noproxy '*' --silent --show-error --fail --max-time 5 \
    --cookie "$cookie" --header "X-WCF-CSRF: $csrf" "$dashboard_url/api/status" >"$output"
}

capture_phase_activity_baseline() {
  local phase="$1"
  local cookie="$run_root/activity-baseline-$phase.cookie" csrf
  local raw_status="$run_root/activity-baseline-$phase-status.json"
  local raw_requests="$run_root/activity-baseline-$phase-requests.json"
  rm -f -- "$cookie"
  curl --noproxy '*' --silent --show-error --fail --max-time 3 \
    --cookie-jar "$cookie" "$dashboard_url/api/health" >/dev/null || return 1
  csrf="$(awk '$6 == "wcf_csrf" {value=$7} END {print value}' "$cookie")"
  [[ -n "$csrf" ]] || return 1
  curl --noproxy '*' --silent --show-error --fail --max-time 5 \
    --cookie "$cookie" --header "X-WCF-CSRF: $csrf" "$dashboard_url/api/status" >"$raw_status" || return 1
  curl --noproxy '*' --silent --show-error --fail --max-time 5 \
    --cookie "$cookie" --header "X-WCF-CSRF: $csrf" "$dashboard_url/api/requests" >"$raw_requests" || return 1
  python3 - "$raw_status" "$raw_requests" "$evidence_dir/activity-baseline-$phase.json" \
    "$phase" "$current_version" <<'PY'
import json
import sys
status_path, requests_path, output, phase, version = sys.argv[1:]
with open(status_path, encoding="utf-8") as stream:
    status = json.load(stream)
with open(requests_path, encoding="utf-8") as stream:
    requests = json.load(stream)
stats = status.get("stats") or {}
expected = {"proxied": 0, "direct": 0, "blocked": 0, "errors": 0, "ai_requests": 0}
assert status.get("version") == version
assert {key: stats.get(key) for key in expected} == expected
assert requests == []
with open(output, "x", encoding="utf-8") as stream:
    json.dump({
        "activity_entries": 0,
        "phase": phase,
        "proxy_counters": expected,
        "version": version,
        "zeroed_after_cold_start": True,
    }, stream, indent=2, sort_keys=True)
    stream.write("\n")
PY
}

preflight_status="$run_root/preflight-status.json"
refresh_dashboard_status "$preflight_status" || die 'could not read installed dashboard status'
python3 - "$preflight_status" "$current_version" "$fixture_omit_port" "$fixture_present_port" \
  "$dashboard_port" <<'PY' || \
  die 'installed client is not ready for updater qualification'
import json
import sys
with open(sys.argv[1], encoding="utf-8") as stream:
    status = json.load(stream)
assert status.get("version") == sys.argv[2]
assert status.get("authenticated") is True and status.get("enrolled") is True
assert status.get("enforcement_ready") is True and status.get("routing_state") == "ready"
assert status.get("tls_inspect") is True and status.get("tls_trusted") is True
proxy_port = int(str(status.get("proxy_addr", "")).rsplit(":", 1)[-1])
assert proxy_port not in (int(sys.argv[3]), int(sys.argv[4]), int(sys.argv[5]))
PY

environment_mutated=1
systemctl --user set-environment "WCF_DOWNLOAD_BASE_URL=$fixture_base"
systemctl --user unset-environment WCF_DISABLE_UPDATE_CHECK
[[ "$(manager_value WCF_DOWNLOAD_BASE_URL)" == "$fixture_base" ]] || die 'fixture base did not reach systemd manager'
! manager_value WCF_DISABLE_UPDATE_CHECK >/dev/null 2>&1 || die 'update-disable variable remained in systemd manager'

start_fixture() {
  local phase="$1" omit="$2"
  local request_log="$evidence_dir/$phase-requests.jsonl"
  local manifest="$evidence_dir/$phase-manifest.json" stdout_log="$evidence_dir/$phase-fixture.stdout.log"
  local stderr_log="$evidence_dir/$phase-fixture.stderr.log" listen port
  if [[ "$omit" == 1 ]]; then
    listen="$fixture_host:$fixture_omit_port"
    port="$fixture_omit_port"
  else
    listen="$fixture_host:$fixture_present_port"
    port="$fixture_present_port"
  fi
  fixture_args=(
    --listen "$listen"
    --version "$future_version"
    --artifact-name "$artifact_name"
    --artifact "$artifact"
    --request-log "$request_log"
    --manifest-output "$manifest"
  )
  [[ "$omit" == 1 ]] && fixture_args+=(--omit-artifact)
  env -u HTTP_PROXY -u HTTPS_PROXY -u http_proxy -u https_proxy -u ALL_PROXY -u all_proxy \
    -u NO_PROXY -u no_proxy python3 "$fixture_helper" "${fixture_args[@]}" \
    >"$stdout_log" 2>"$stderr_log" &
  fixture_pid=$!
  for _attempt in $(seq 1 50); do
    kill -0 "$fixture_pid" 2>/dev/null || return 1
    if ss -H -ltn | awk -v wanted=":$port" '$4 ~ wanted "$" {found=1} END {exit !found}'; then return 0; fi
    sleep 0.1
  done
  return 1
}

wait_for_exact_requests() {
  local log="$1" expected="$2" count
  for _attempt in $(seq 1 250); do
    if [[ -f "$log" && ! -L "$log" ]]; then
      count="$(wc -l <"$log")"
      if [[ "$count" == "$expected" ]]; then sleep 0.5; [[ "$(wc -l <"$log")" == "$expected" ]]; return; fi
      ((count < expected)) || return 1
    fi
    sleep 0.1
  done
  return 1
}

cold_restart() {
  local phase="$1" before after
  local status_file="$run_root/status-$phase.json"
  before="$(systemctl --user show -p InvocationID --value wcf-client.service)"
  service_mutated=1
  systemctl --user restart wcf-client.service
  wait_service_active || return 1
  capture_phase_activity_baseline "$phase" || return 1
  after="$(systemctl --user show -p InvocationID --value wcf-client.service)"
  [[ -n "$before" && -n "$after" && "$before" != "$after" ]] || return 1
  wait_service_ready || return 1
  refresh_dashboard_status "$status_file" || return 1
  verify_phase_service_environment "$phase" || return 1
  capture_background_service_evidence "$phase" "$after" || return 1
  last_invocation="$after"
}

launch_browser() {
  local phase="$1"
  rm -f -- "$profile_dir/DevToolsActivePort"
  browser_command=("$browser_executable" "${browser_prefix[@]}")
  common_args=(
    --headless=new
    # Every profile is harness-owned and deleted. Avoid an interactive
    # KWallet/libsecret prompt from stalling deterministic browser traffic.
    --password-store=basic
    --remote-debugging-port=0
    --remote-allow-origins=http://127.0.0.1
    --disable-gpu
    --disable-background-networking
    --disable-component-update
    --disable-default-apps
    --disable-sync
    --no-first-run
    --no-default-browser-check
    --no-proxy-server
    --user-data-dir="$profile_dir"
    "${browser_extra_args[@]}"
    about:blank
  )
  printf '%q ' "${browser_command[@]}" "${common_args[@]}" >"$evidence_dir/$phase-browser-command.txt"
  printf '\n' >>"$evidence_dir/$phase-browser-command.txt"
  setsid env -u HTTP_PROXY -u HTTPS_PROXY -u http_proxy -u https_proxy -u ALL_PROXY -u all_proxy \
    -u NO_PROXY -u no_proxy "${browser_command[@]}" "${common_args[@]}" \
    >"$evidence_dir/$phase-browser.stdout.log" 2>"$evidence_dir/$phase-browser.stderr.log" &
  browser_pgid=$!
  if ! wait_for_browser_process_group "$browser_pgid"; then
    stop_unsettled_browser || return 1
    return 1
  fi
  for _attempt in $(seq 1 150); do
    kill -0 "$browser_pgid" 2>/dev/null || return 1
    [[ -f "$profile_dir/DevToolsActivePort" && ! -L "$profile_dir/DevToolsActivePort" ]] && return 0
    sleep 0.1
  done
  return 1
}

printf 'Phase 1/2: future manifest intentionally omits this platform artifact\n'
start_fixture update-omitted 1 || die 'omitted-artifact fixture did not start'
cold_restart update-omitted || die 'omitted-artifact cold restart failed'
phase_omit_invocation="$last_invocation"
wait_for_exact_requests "$evidence_dir/update-omitted-requests.jsonl" 1 || \
  die 'omitted-artifact phase did not make exactly one manifest request'
launch_browser update-omitted || die 'controlled Chromium did not start for omitted-artifact phase'
python3 "$evidence_helper" cdp \
  --action absence \
  --profile-dir "$profile_dir" \
  --dashboard-url "$dashboard_url" \
  --dashboard-helper "$dashboard_helper" \
  --cdp-support "$cdp_support" \
  --expected-current-version "$current_version" \
  --output "$evidence_dir/dashboard-update-omitted.json"
stop_browser || die 'controlled Chromium did not stop after omitted-artifact phase'
stop_fixture || die 'omitted-artifact fixture did not stop'

printf 'Phase 2/2: exact native package artifact is published\n'
systemctl --user set-environment "WCF_DOWNLOAD_BASE_URL=$fixture_present_base"
fixture_base="$fixture_present_base"
[[ "$(manager_value WCF_DOWNLOAD_BASE_URL)" == "$fixture_base" ]] || \
  die 'published fixture base did not reach systemd manager'
start_fixture update-present 0 || die 'published-artifact fixture did not start'
cold_restart update-present || die 'published-artifact cold restart failed'
phase_present_invocation="$last_invocation"
[[ "$phase_present_invocation" != "$phase_omit_invocation" ]] || die 'two phases reused one service invocation'
wait_for_exact_requests "$evidence_dir/update-present-requests.jsonl" 1 || \
  die 'published-artifact phase did not make exactly one manifest request before UI proof'
launch_browser update-present || die 'controlled Chromium did not start for published-artifact phase'

positive_raw="$run_root/dashboard-update-present.raw.json"
python3 "$dashboard_helper" \
  --profile-dir "$profile_dir" \
  --dashboard-url "$dashboard_url" \
  --cdp-support "$cdp_support" \
  --action update \
  --expected-update-version "$future_version" \
  --expected-update-url "$immutable_url" \
  --output "$positive_raw"

python3 - "$positive_raw" "$evidence_dir/dashboard-update-present.json" "$current_version" \
  "$future_version" "$immutable_url" <<'PY'
import json
import sys
source, destination, current, future, expected_url = sys.argv[1:]
with open(source, encoding="utf-8") as stream:
    raw = json.load(stream)
assert raw.get("ok") is True and raw.get("action") == "update"
evidence = raw.get("evidence") or {}
banner = evidence.get("banner") or {}
opened = evidence.get("opened") or {}
status = evidence.get("status_after_dismiss") or {}
assert banner.get("version") == future and banner.get("url") == expected_url
assert future in str(banner.get("text")) and banner.get("buttonVisible") is True
assert opened == {"target": "_blank", "url": expected_url}
assert status.get("version") == current and status.get("update_available") is False
sanitized = {
    "ok": True,
    "banner": {key: banner.get(key) for key in ("buttonVisible", "hidden", "text", "url", "version")},
    "opened": opened,
    "status_after_dismiss": {
        "update_available": status.get("update_available"),
        "version": status.get("version"),
    },
    "dismissal_persisted_after_reload": True,
}
with open(destination, "x", encoding="utf-8") as stream:
    json.dump(sanitized, stream, indent=2, sort_keys=True)
    stream.write("\n")
PY

downloaded_artifact="$run_root/downloaded-$artifact_name"
download_curl="$run_root/download-curl.txt"
env -u HTTP_PROXY -u HTTPS_PROXY -u http_proxy -u https_proxy -u ALL_PROXY -u all_proxy \
  -u NO_PROXY -u no_proxy curl --noproxy '*' --proto '=http' --silent --show-error --fail \
  --max-time 120 --max-redirs 0 --output "$downloaded_artifact" \
  --write-out '%{http_code}\n%{url_effective}\n%{num_redirects}\n%{size_download}\n' \
  "$immutable_url" >"$download_curl"

python3 - "$downloaded_artifact" "$download_curl" "$evidence_dir/direct-download.json" \
  "$immutable_url" "$artifact_sha256" "$artifact_size" <<'PY'
import hashlib
import json
import os
import sys
download, metadata, output, expected_url, expected_sha, expected_size = sys.argv[1:]
with open(metadata, encoding="utf-8") as stream:
    lines = stream.read().splitlines()
assert len(lines) == 4
status, effective, redirects, reported_size = lines
with open(download, "rb") as stream:
    hasher = hashlib.sha256()
    for block in iter(lambda: stream.read(1024 * 1024), b""):
        hasher.update(block)
digest = hasher.hexdigest()
size = os.path.getsize(download)
assert int(status) == 200 and effective == expected_url and int(redirects) == 0
assert digest == expected_sha and size == int(expected_size) and int(float(reported_size)) == size
with open(output, "x", encoding="utf-8") as stream:
    json.dump({
        "expected_url": expected_url,
        "http_status": int(status),
        "redirects": int(redirects),
        "reported_size": int(float(reported_size)),
        "sha256": digest,
        "size": size,
        "url_effective": effective,
    }, stream, indent=2, sort_keys=True)
    stream.write("\n")
PY
wait_for_exact_requests "$evidence_dir/update-present-requests.jsonl" 2 || \
  die 'published-artifact phase request count changed after direct download'

python3 "$evidence_helper" cdp \
  --action snapshot \
  --profile-dir "$profile_dir" \
  --dashboard-url "$dashboard_url" \
  --dashboard-helper "$dashboard_helper" \
  --cdp-support "$cdp_support" \
  --expected-current-version "$current_version" \
  --output "$evidence_dir/dashboard-update-activity-final.json"

python3 "$evidence_helper" cdp \
  --action restore-dismissed \
  --dismissed-version "$original_dismissed_version" \
  --profile-dir "$profile_dir" \
  --dashboard-url "$dashboard_url" \
  --dashboard-helper "$dashboard_helper" \
  --cdp-support "$cdp_support" \
  --expected-current-version "$current_version" \
  --output "$evidence_dir/dismissed-version-restored.json"

[[ "$(sha256sum "$client_config" | awk '{print $1}')" == "$config_sha256_before" ]] || \
  die 'restoring dismissed_version did not restore the exact client config bytes'
touch -r "$config_backup" -- "$client_config"
[[ "$(stat -c '%a:%u:%g:%s:%Y' -- "$client_config")" == "$config_metadata_before" ]] || \
  die 'restoring dismissed_version did not restore client config metadata'

stop_browser || die 'controlled Chromium did not stop after published-artifact phase'
stop_fixture || die 'published-artifact fixture did not stop'

python3 "$evidence_helper" validate \
  --omit-request-log "$evidence_dir/update-omitted-requests.jsonl" \
  --present-request-log "$evidence_dir/update-present-requests.jsonl" \
  --artifact-name "$artifact_name" \
  --future-version "$future_version" \
  --download "$evidence_dir/direct-download.json" \
  --artifact-sha256 "$artifact_sha256" \
  --artifact-size "$artifact_size" \
  --output "$evidence_dir/request-evidence.json"

python3 - "$evidence_dir/update-omitted-manifest.json" "$evidence_dir/update-present-manifest.json" \
  "$evidence_dir/manifest-evidence.json" "$artifact_name" "$future_version" "$artifact_sha256" "$artifact_size" <<'PY'
import json
import sys
omitted_path, present_path, output, artifact, version, digest, size = sys.argv[1:]
with open(omitted_path, encoding="utf-8") as stream:
    omitted = json.load(stream)
with open(present_path, encoding="utf-8") as stream:
    present = json.load(stream)
for manifest in (omitted, present):
    assert manifest.get("schema_version") == 3
    assert manifest.get("version") == version and manifest.get("tag") == "v" + version
assert omitted.get("artifacts") == {}
assert present.get("artifacts") == {artifact: {"sha256": digest, "size": int(size)}}
with open(output, "x", encoding="utf-8") as stream:
    json.dump({
        "artifact_name": artifact,
        "artifact_sha256": digest,
        "artifact_size": int(size),
        "omit_artifacts": 0,
        "present_artifacts": 1,
        "schema_version": 3,
        "version": version,
    }, stream, indent=2, sort_keys=True)
    stream.write("\n")
PY

[[ "$(sha256sum "$artifact" | awk '{print $1}')" == "$artifact_sha256" && \
   "$(stat -c %s -- "$artifact")" == "$artifact_size" ]] || die 'candidate artifact changed during qualification'

restore_state || die 'exact native updater state restoration failed'

final_invocation="$restored_invocation"
[[ -n "$final_invocation" && "$final_invocation" != "$phase_present_invocation" ]] || \
  die 'restoration did not cold-start the service under its original environment'

python3 - "$evidence_dir/restoration-evidence.json" "$final_invocation" "$config_sha256_before" \
  "$service_unit_sha256" <<'PY'
import json
import sys
with open(sys.argv[1], "x", encoding="utf-8") as stream:
    json.dump({
        "browser_processes_restored": True,
        "client_config_restored": True,
        "client_config_sha256": sys.argv[3],
        "manager_environment_restored": True,
        "service_environment_restored": True,
        "service_invocation_id": sys.argv[2],
        "service_state_restored": True,
        "service_unit_sha256": sys.argv[4],
        "service_unit_unchanged": True,
        "test_owned_files_removed": True,
    }, stream, indent=2, sort_keys=True)
    stream.write("\n")
PY

python3 - "$evidence_dir/result.json" "$evidence_dir" "$distro" "$release_arch" "$artifact_name" \
  "$current_version" "$future_version" "$artifact_sha256" "$artifact_size" \
  "$service_invocation_initial" "$phase_omit_invocation" "$phase_present_invocation" "$final_invocation" <<'PY'
import json
import os
import sys
(path, evidence_dir, distro, arch, artifact, current, future, digest, size,
 initial, omitted, present, final) = sys.argv[1:]
def load(name):
    with open(os.path.join(evidence_dir, name), encoding="utf-8") as stream:
        return json.load(stream)
request_evidence = load("request-evidence.json")
omitted_ui = load("dashboard-update-omitted.json")
present_ui = load("dashboard-update-present.json")
final_activity = load("dashboard-update-activity-final.json")
baseline_omit = load("activity-baseline-update-omitted.json")
baseline_present = load("activity-baseline-update-present.json")
background_omit = load("background-service-update-omitted.json")
background_present = load("background-service-update-present.json")
background_restored = load("background-service-restored.json")
environment_omit = load("service-environment-update-omitted.json")
environment_present = load("service-environment-update-present.json")
restoration = load("restoration-evidence.json")
dismissal_restore = load("dismissed-version-restored.json")
assert request_evidence.get("ok") is True
assert omitted_ui.get("ok") is True
assert present_ui.get("ok") is True and present_ui.get("dismissal_persisted_after_reload") is True
assert final_activity.get("ok") is True and final_activity.get("evidence", {}).get("activity_entries") == 0
assert baseline_omit.get("zeroed_after_cold_start") is True
assert baseline_present.get("zeroed_after_cold_start") is True
for background in (background_omit, background_present, background_restored):
    assert background.get("browser_autolaunch_events") == 0
    assert background.get("browser_autolaunch_skipped_events") == 1
    assert background.get("browser_processes_after_cold_start") == 0
    assert background.get("reason") == "background_service"
    assert background.get("systemd_exec_pid_matches") is True
assert (background_omit.get("phase"), background_omit.get("invocation_id")) == ("update-omitted", omitted)
assert (background_present.get("phase"), background_present.get("invocation_id")) == ("update-present", present)
assert (background_restored.get("phase"), background_restored.get("invocation_id")) == ("restored", final)
assert environment_omit.get("phase") == "update-omitted" and environment_omit.get("path_unchanged") is True
assert environment_present.get("phase") == "update-present" and environment_present.get("path_unchanged") is True
assert environment_omit.get("update_check_disabled_present") is False
assert environment_present.get("update_check_disabled_present") is False
assert all(restoration.get(key) is True for key in (
    "browser_processes_restored", "client_config_restored", "manager_environment_restored",
    "service_environment_restored", "service_state_restored", "service_unit_unchanged",
    "test_owned_files_removed",
))
assert dismissal_restore.get("ok") is True and dismissal_restore.get("evidence", {}).get("restored") is True
with open(path, "x", encoding="utf-8") as stream:
    json.dump({
        "artifact": {"name": artifact, "sha256": digest, "size": int(size)},
        "background_service_autolaunch_checks": 3,
        "background_service_autolaunch_suppressed": True,
        "candidate_version": current,
        "cleanup_verified": True,
        "cold_start_invocations": {
            "initial": initial, "omitted_artifact": omitted, "published_artifact": present, "restored": final,
        },
        "dashboard_user_journey": {
            "absence_when_unpublished": True,
            "dismissal_persisted_after_reload": True,
            "exact_update_button_target": True,
        },
        "direct_download_verified": True,
        "distro": distro,
        "future_version": future,
        "local_activity_unchanged": True,
        "phase_local_activity_baselines_zero": True,
        "manager_environment_restored": True,
        "native_package_selection_verified": True,
        "ok": True,
        "qualification_contract": "linux_native_notify_only_updater_v1",
        "release_arch": arch,
        "request_counts": {
            "omitted_artifact": {"artifact": 0, "manifest": 1},
            "published_artifact": {"artifact": 1, "manifest": 1},
        },
        "service_path_unchanged": True,
        "service_state_restored": True,
        "service_unit_unchanged": True,
    }, stream, indent=2, sort_keys=True)
    stream.write("\n")
PY

(
  cd "$evidence_dir"
  find . -type f ! -name SHA256SUMS ! -name qualification.log -print0 | sort -z | \
    xargs -0 sha256sum >SHA256SUMS
)

printf 'linux-native-update-qualification: PASS (%s %s, %s -> %s, exact notify-only updater journey)\n' \
  "$distro" "$release_arch" "$current_version" "$future_version"
