#!/bin/bash
# Destructive, fail-closed qualification of the exact macOS installer package.
# Run only as the normal signed-in user of a disposable macOS machine.
set -Eeuo pipefail
trap 'smoke_error_status=$?; if [[ $- == *e* ]]; then printf "macos-client-smoke: command failed at line %s (exit %s)\n" "$LINENO" "$smoke_error_status" >&2; fi' ERR

umask 077

usage() {
  cat <<'EOF'
Usage: scripts/qa/macos-client-smoke.sh [options]

Required:
  --package FILE              Exact universal .pkg candidate
  --extension-zip FILE        Exact release-shaped Chrome extension ZIP
  --extension-sha256 HEX      Expected SHA-256 of the extension ZIP
  --expected-extension-version X.Y.Z
                              Version in the extension manifest
  --expected-version X.Y.Z    Version reported by the installed client
  --expected-build BUILD      Build identity sent during enrollment

Optional:
  --evidence-dir DIR          New retained evidence directory

This journey installs and uninstalls a package, edits /etc/hosts, installs and
removes the generated CA, changes PAC/launchd proxy state, runs two isolated
Chrome profiles, and exercises every managed and custom rule. It refuses to run
unless WCF_MACOS_SMOKE_DISPOSABLE=1, the user is a non-root administrator with
pre-authorized non-interactive sudo, and the machine has no pre-existing WCF or
proxy state. Prime the normal sudo timestamp before invocation; this script
never displays or reads a sudo password prompt.

Unsigned local packages additionally require WCF_MACOS_SMOKE_ALLOW_ADHOC=1.
Public release candidates must be Developer ID signed, notarized, and stapled
before this script is invoked.
EOF
}

die() {
  printf 'macos-client-smoke: %s\n' "$*" >&2
  exit 1
}

require_value() {
  [[ $# -ge 2 && -n "$2" ]] || die "missing value for $1"
}

package=""
extension_zip=""
extension_sha256=""
expected_extension_version=""
expected_version=""
expected_build=""
evidence_dir=""
while (($#)); do
  case "$1" in
    --package) require_value "$@"; package="$2"; shift 2 ;;
    --extension-zip) require_value "$@"; extension_zip="$2"; shift 2 ;;
    --extension-sha256) require_value "$@"; extension_sha256="$2"; shift 2 ;;
    --expected-extension-version) require_value "$@"; expected_extension_version="$2"; shift 2 ;;
    --expected-version) require_value "$@"; expected_version="$2"; shift 2 ;;
    --expected-build) require_value "$@"; expected_build="$2"; shift 2 ;;
    --evidence-dir) require_value "$@"; evidence_dir="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) usage >&2; die "unknown argument: $1" ;;
  esac
done

[[ -n "$package" && -n "$extension_zip" && -n "$extension_sha256" && \
  -n "$expected_extension_version" && -n "$expected_version" && -n "$expected_build" ]] || {
  usage >&2
  die 'package, extension identity, expected versions, and expected build are required'
}
[[ "${WCF_MACOS_SMOKE_DISPOSABLE:-}" == "1" ]] || \
  die 'refusing native mutation without WCF_MACOS_SMOKE_DISPOSABLE=1'
case "${WCF_MACOS_SAFARI_WEBDRIVER:-0}" in
  0|1) ;;
  *) die 'WCF_MACOS_SAFARI_WEBDRIVER must be exactly 0 or 1' ;;
esac
[[ "$(uname -s)" == "Darwin" ]] || die 'this qualification requires macOS'
((EUID != 0)) || die 'run as the signed-in desktop user, never as root'
id -Gn | tr ' ' '\n' | grep -x admin >/dev/null || die 'the signed-in user must be a macOS administrator'

for command_name in bash codesign curl file git go launchctl lipo lsof networksetup node openssl \
  pgrep pkgutil plutil python3 rg security shasum sudo xcrun; do
  command -v "$command_name" >/dev/null 2>&1 || die "required command is unavailable: $command_name"
done
/usr/bin/sudo -n /usr/bin/true >/dev/null 2>&1 || \
  die 'pre-authorized non-interactive sudo is required; run sudo -v before invoking this harness'
[[ "$expected_version" =~ ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]] || \
  die 'expected version must be strict X.Y.Z'
[[ "$expected_build" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{6,127}$ ]] || die 'expected build identity is invalid'

canonical_path() {
  python3 - "$1" <<'PY'
import os
import sys
print(os.path.realpath(sys.argv[1]))
PY
}

package="$(canonical_path "$package")"
[[ -f "$package" && ! -L "$package" && "$package" == *.pkg ]] || \
  die 'package must be a regular, non-symlink .pkg file'
package_filename="${package##*/}"
[[ "$package_filename" =~ ^[A-Za-z0-9_.-]+\.pkg$ ]] || die 'package filename is not release-safe'
extension_zip="$(canonical_path "$extension_zip")"
[[ -f "$extension_zip" && ! -L "$extension_zip" && "$extension_zip" == *.zip ]] || \
  die 'extension must be a regular, non-symlink .zip file'
extension_sha256="$(printf '%s' "$extension_sha256" | tr '[:upper:]' '[:lower:]')"
[[ "$extension_sha256" =~ ^[0-9a-f]{64}$ ]] || die 'extension SHA-256 is invalid'
[[ "$(shasum -a 256 "$extension_zip" | awk '{print $1}')" == "$extension_sha256" ]] || \
  die 'extension ZIP does not match its expected SHA-256'
python3 - "$extension_zip" "$expected_extension_version" <<'PY'
import json
import os
import stat
import sys
import zipfile

archive, expected_version = sys.argv[1:]
if os.path.getsize(archive) > 64 << 20:
    raise SystemExit("extension ZIP exceeds 64 MiB")
with zipfile.ZipFile(archive) as bundle:
    infos = bundle.infolist()
    names = [item.filename.rstrip("/") for item in infos]
    if not infos or len(infos) > 4096 or len(names) != len(set(names)):
        raise SystemExit("extension ZIP inventory is invalid")
    for item, name in zip(infos, names):
        parts = name.split("/") if name else []
        mode = (item.external_attr >> 16) & 0o170000
        if (not name or item.filename.startswith("/") or "\\" in item.filename
                or any(part in {"", ".", ".."} for part in parts)
                or mode not in {0, stat.S_IFREG, stat.S_IFDIR}):
            raise SystemExit("extension ZIP contains an unsafe entry")
    if "manifest.json" not in names or not any(name.startswith("dist/") for name in names) \
            or not any(name.startswith("icons/") for name in names):
        raise SystemExit("extension ZIP is not release-shaped")
    manifest = json.loads(bundle.read("manifest.json"))
if manifest.get("manifest_version") != 3 or manifest.get("name") != "Bypass Gateway Sensor" \
        or manifest.get("version") != expected_version:
    raise SystemExit("extension manifest identity/version is wrong")
PY

invoked_smoke_source="${BASH_SOURCE[0]}"
[[ -f "$invoked_smoke_source" && ! -L "$invoked_smoke_source" ]] || \
  die 'native qualification must execute a regular non-symlink smoke harness'
running_smoke_source="$(canonical_path "$invoked_smoke_source")"
script_dir="$(CDPATH= cd -- "$(dirname -- "$invoked_smoke_source")" && pwd -P)"
repo_root="$(CDPATH= cd -- "$script_dir/../.." && pwd -P)"
[[ "$running_smoke_source" == "$script_dir/macos-client-smoke.sh" ]] || \
  die 'native qualification must execute the canonical macos-client-smoke.sh path'
source_commit="$(/usr/bin/git -C "$repo_root" rev-parse HEAD)"
[[ "$source_commit" =~ ^[0-9a-f]{40}$ ]] || die 'source checkout does not have a canonical Git commit identity'
[[ "$expected_build" == "$source_commit" ]] || \
  die "expected build must equal the source commit ($source_commit)"
corpus="$repo_root/internal/detection/rules/builtin/testdata/managed-rule-corpus.json"
traffic_helper="$script_dir/linux-client-traffic.py"
policy_helper="$script_dir/linux-client-policy-phases.py"
role_routing_helper="$script_dir/linux-client-role-routing-phases.py"
upstream_helper="$script_dir/linux-fake-ai-upstream.py"
watchdog="$script_dir/macos-routing-watchdog.py"
watchdog_verifier="$script_dir/verify-macos-routing-watchdog.py"
root_source_helper="$script_dir/macos-root-source-stage.py"
dashboard_enrollment_helper="$script_dir/macos-dashboard-enrollment.py"
native_curl_helper="$script_dir/macos-native-curl-probe.py"
chrome_profiles_helper="$script_dir/macos-chrome-profiles.py"
extension_smoke_helper="$script_dir/linux-extension-native-smoke.sh"
extension_install_helper="$script_dir/macos-chrome-extension-install.py"
extension_cdp_helper="$script_dir/linux-extension-cdp.py"
proxy_env_probe="$script_dir/macos-proxy-env-probe.py"
hosts_helper="$script_dir/macos-hosts-owned-block.py"
hosts_helper_test="$script_dir/test_macos_hosts_owned_block.py"
safari_helper="$script_dir/macos-safari-webdriver.py"
uninstaller="$repo_root/deployments/macos/uninstall.sh"
commit_hosts_helper_sha256=""
commit_upstream_helper_sha256=""
commit_watchdog_sha256=""
commit_root_source_helper_sha256=""
commit_smoke_sha256=""
smoke_source_dev=""
smoke_source_ino=""
for helper in "$corpus" "$traffic_helper" "$policy_helper" "$role_routing_helper" \
  "$upstream_helper" "$watchdog" "$watchdog_verifier" "$dashboard_enrollment_helper" "$native_curl_helper" \
  "$root_source_helper" \
  "$chrome_profiles_helper" "$extension_smoke_helper" "$extension_install_helper" \
  "$extension_cdp_helper" \
  "$proxy_env_probe" "$hosts_helper" "$hosts_helper_test" \
  "$safari_helper" "$uninstaller"; do
  [[ -f "$helper" && ! -L "$helper" ]] || die "QA dependency is missing or unsafe: $helper"
done
[[ -x /usr/bin/nscurl ]] || die 'native macOS CFNetwork client /usr/bin/nscurl is required'
[[ -x '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome' ]] || \
  die 'Google Chrome is required for dashboard and two-profile browser qualification'
command -v node >/dev/null 2>&1 || die 'Node.js is required to execute the exact PAC before routing'

assert_source_checkout_exact() {
  /usr/bin/git -C "$repo_root" diff --quiet --ignore-submodules -- &&
    /usr/bin/git -C "$repo_root" diff --cached --quiet --ignore-submodules -- ||
    die 'native qualification requires tracked bytes to match the expected source commit'
  local untracked
  while IFS= read -r untracked; do
    [[ -z "$untracked" ]] && continue
    case "$untracked" in
      wcf-client-macos-universal.pkg|macos-candidate-provenance.json) ;;
      *) die "native qualification found an untracked source input: $untracked" ;;
    esac
  done < <(/usr/bin/git -C "$repo_root" ls-files --others --exclude-standard)
  local dependency
  local commit_sha256
  for dependency in \
    scripts/qa/macos-client-smoke.sh \
    scripts/qa/macos-hosts-owned-block.py \
    scripts/qa/linux-fake-ai-upstream.py \
    scripts/qa/macos-routing-watchdog.py \
    scripts/qa/macos-root-source-stage.py; do
    /usr/bin/git -C "$repo_root" ls-files --error-unmatch -- "$dependency" >/dev/null 2>&1 ||
      die "privilege-bound QA dependency is not tracked at the expected commit: $dependency"
    /usr/bin/git -C "$repo_root" show "$source_commit:$dependency" | \
      /usr/bin/cmp -s - "$repo_root/$dependency" ||
      die "privilege-bound QA dependency differs from the expected commit: $dependency"
    commit_sha256="$(/usr/bin/git -C "$repo_root" show "$source_commit:$dependency" | \
      /usr/bin/shasum -a 256 | awk '{print $1}')"
    [[ "$commit_sha256" =~ ^[0-9a-f]{64}$ ]] ||
      die "privilege-bound QA dependency has no commit-derived hash: $dependency"
    case "$dependency" in
      scripts/qa/macos-hosts-owned-block.py) commit_hosts_helper_sha256="$commit_sha256" ;;
      scripts/qa/linux-fake-ai-upstream.py) commit_upstream_helper_sha256="$commit_sha256" ;;
      scripts/qa/macos-routing-watchdog.py) commit_watchdog_sha256="$commit_sha256" ;;
      scripts/qa/macos-root-source-stage.py) commit_root_source_helper_sha256="$commit_sha256" ;;
      scripts/qa/macos-client-smoke.sh) commit_smoke_sha256="$commit_sha256" ;;
    esac
  done
  [[ "$commit_hosts_helper_sha256" =~ ^[0-9a-f]{64}$ && \
    "$commit_upstream_helper_sha256" =~ ^[0-9a-f]{64}$ && \
    "$commit_watchdog_sha256" =~ ^[0-9a-f]{64}$ && \
    "$commit_root_source_helper_sha256" =~ ^[0-9a-f]{64}$ && \
    "$commit_smoke_sha256" =~ ^[0-9a-f]{64}$ ]] ||
    die 'privilege-bound QA helper hashes are incomplete'
}
assert_source_checkout_exact

assert_running_smoke_source_exact() {
  local current_identity
  local current_sha256
  local current_dev
  local current_ino
  [[ -f "$running_smoke_source" && ! -L "$running_smoke_source" ]] || return 1
  current_identity="$(/usr/bin/stat -f '%d:%i:%u:%Lp:%l' \
    "$running_smoke_source" 2>/dev/null)" || return 1
  [[ "$current_identity" =~ ^([1-9][0-9]*):([1-9][0-9]*):$(id -u):755:1$ ]] || return 1
  current_dev="${BASH_REMATCH[1]}"
  current_ino="${BASH_REMATCH[2]}"
  current_sha256="$(/usr/bin/shasum -a 256 "$running_smoke_source" | awk '{print $1}')"
  [[ "$current_sha256" == "$commit_smoke_sha256" ]] || return 1
  if [[ -z "$smoke_source_dev" && -z "$smoke_source_ino" ]]; then
    smoke_source_dev="$current_dev"
    smoke_source_ino="$current_ino"
  else
    [[ "$current_dev:$current_ino" == \
      "$smoke_source_dev:$smoke_source_ino" ]] || return 1
  fi
}
assert_running_smoke_source_exact || die 'running native harness is not the exact committed source inode'

if [[ -z "$evidence_dir" ]]; then
  evidence_parent="${RUNNER_TEMP:-${TMPDIR:-/tmp}}"
  evidence_dir="$evidence_parent/wcf-macos-smoke-evidence"
fi
evidence_dir="$(canonical_path "$evidence_dir")"
[[ ! -e "$evidence_dir" && ! -L "$evidence_dir" ]] || die "evidence directory exists: $evidence_dir"
mkdir -m 0700 "$evidence_dir"
[[ "$(stat -f '%u:%Lp' "$evidence_dir")" == "$(id -u):700" ]] || \
  die 'evidence directory owner or mode is unsafe'
exec > >(tee "$evidence_dir/smoke.log") 2>&1

work_dir="$(mktemp -d "${TMPDIR:-/tmp}/wcf-macos-smoke.XXXXXX")"
chmod 0700 "$work_dir"
root_stage_dir=""
root_stage_dev=""
root_stage_ino=""
root_stage_owned=0
root_package=""
root_package_sha256=""
root_source_archive=""
root_source_archive_sha256=""
root_source_dir=""
root_source_dev=""
root_source_ino=""
root_gateway_binary=""
root_gateway_sha256=""
source_inventory_sha256=""
source_file_count=""
source_go_version=""
source_go_toolchain=""
root_upstream_cert=""
root_upstream_cert_sha256=""
root_upstream_key=""
root_upstream_key_sha256=""
root_upstream_hits=""
root_upstream_hits_dev=""
root_upstream_hits_ino=""
installed_binary='/Library/Application Support/WebCook/WCF Client/wcf-client'
installed_link='/Library/Application Support/WebCook/WCF Client/bin/wcf-client'
installed_uninstaller='/Library/Application Support/WebCook/WCF Client/uninstall.sh'
installed_uninstall_link='/Library/Application Support/WebCook/WCF Client/bin/wcf-client-uninstall'
installed_owner='/Library/Application Support/WebCook/WCF Client/installation-owner'
installed_uninstall_recovery='/Library/Application Support/WebCook/WCF Client/uninstall-recovery'
installed_mutator='/Library/Application Support/WebCook/WCF Client/wcf-routing-mutator'
installed_launcher_app='/Applications/WebCook Firewall.app'
installed_launcher_executable="$installed_launcher_app/Contents/MacOS/WebCook Firewall"
installed_launcher_info="$installed_launcher_app/Contents/Info.plist"
installed_launcher_resources="$installed_launcher_app/Contents/_CodeSignature/CodeResources"
broker_label='ai.webcook.wcf-client.routing-broker'
broker_target="system/$broker_label"
broker_plist="/Library/LaunchDaemons/$broker_label.plist"
broker_runtime='/Library/Application Support/WebCook/WCF Client/Run'
broker_socket="$broker_runtime/routing.sock"
broker_lock="$broker_runtime/routing.lock"
broker_state='/Library/Application Support/WebCook/WCF Client/Routing Broker'
broker_journal="$broker_state/pac-transaction.json"
install_transaction_root='/private/var/db/ai.webcook.wcf-client.install-transaction'
install_transaction_active="$install_transaction_root/active"
install_request_root='/private/var/db/ai.webcook.wcf-client.install-request'
package_id='ai.webcook.wcf-client'
launch_label='ai.webcook.wcf-client'
launch_domain="gui/$(id -u)"
launch_target="$launch_domain/$launch_label"
launch_plist="$HOME/Library/LaunchAgents/$launch_label.plist"
wcf_dir="$HOME/.wcf"
client_config="$wcf_dir/client-config.json"
policy_cache="$wcf_dir/policy-v2-lkg.json"
quota_state="$wcf_dir/quota-state.json"
ca_cert="$wcf_dir/ca/wfca.crt"
ca_key="$wcf_dir/ca/wfca.key"
managed_preferences_dir='/Library/Managed Preferences'
managed_preferences_path="$managed_preferences_dir/ai.webcook.wcf-client.plist"
dashboard_url='http://127.0.0.1:8401'
gateway_url='http://127.0.0.1:18431'
proxy_url='http://127.0.0.1:8400'
pac_url='http://127.0.0.1:8401/proxy.pac'
fixture_initial_no_proxy='excluded-ai.test,.excluded-ai.test,openai.com,.openai.com,chatgpt.com,.chatgpt.com,oaistatic.com,.oaistatic.com,oaiusercontent.com,.oaiusercontent.com'
gateway_binary=""
chrome='/Applications/Google Chrome.app/Contents/MacOS/Google Chrome'
cookie_jar="$work_dir/dashboard.cookies"
routing_before="$work_dir/routing-before.json"
routing_after="$work_dir/routing-after.json"
hosts_before="$work_dir/hosts.before"
hosts_after="$work_dir/hosts.after"
retained_upstream_hits="$evidence_dir/upstream-hits.jsonl"
upstream_hits=""
gateway_pid=""
upstream_pid=""
upstream_http_pid=""
upstream_fixture_trust_owned=0
upstream_fixture_sha256=""
watchdog_pid=""
enrollment_pid=""
foreground_upgrade_pid=""
launcher_open_pid=""
install_transaction_monitor_pid=""
install_transaction_monitor_control=""
sudo_keepalive_pid=""
sudo_keepalive_failed="$work_dir/sudo-keepalive.failed"
watchdog_ready_file=""
watchdog_finish_file=""
watchdog_event_log=""
watchdog_sequence=0
watchdog_summaries=()
hosts_changed=0
package_installed=0
cleanup_failed=0
main_complete=0
routing_snapshot_accepted=0
dashboard_mutation_inflight=0
managed_preferences_dir_created=0
managed_preferences_dir_dev=""
managed_preferences_dir_ino=""
managed_preferences_parent_identity_bound=0
managed_preferences_owned=0
managed_preferences_sha256=""
managed_preferences_dev=""
managed_preferences_ino=""
managed_preferences_creation_inflight=0
managed_update_env_owned=0
managed_preferences_fixture_token="$(openssl rand -hex 16)"
[[ "$managed_preferences_fixture_token" =~ ^[0-9a-f]{32}$ ]] || \
  die 'could not create a bounded managed-preferences fixture token'
managed_native_app_id_value="managed-native-smoke-$managed_preferences_fixture_token"
managed_sensitive_patterns="$work_dir/managed-sensitive-patterns.txt"
managed_rejection_patterns="$work_dir/managed-rejection-patterns.txt"
managed_private_patterns="$work_dir/managed-private-patterns.txt"
managed_status_patterns="$work_dir/managed-status-patterns.txt"
{
  printf '%s\n' "$managed_native_app_id_value"
  printf '%s\n' 'https://managed-smoke.invalid'
  printf '%s\n' 'https://local-existing.invalid'
  printf '%s\n' 'local-existing-tenant'
  printf '%s\n' 'local-existing-app'
  printf '%s\n' 'synthetic-local-auth-token'
  printf '%s\n' 'synthetic-local-refresh-token'
  printf '%s\n' 'local-existing@example.invalid'
  printf '%s\n' "$managed_preferences_path"
  printf '%s\n' 'https://foreign-partial.invalid'
  printf '%s\n' 'foreign-partial-app'
  printf '%s\n' 'synthetic-partial-auth-token'
} >"$managed_sensitive_patterns"
{
  printf '%s\n' "$managed_native_app_id_value"
  printf '%s\n' 'https://managed-smoke.invalid'
  printf '%s\n' "$managed_preferences_path"
} >"$managed_rejection_patterns"
{
  printf '%s\n' "$managed_native_app_id_value"
  printf '%s\n' 'local-existing-tenant'
  printf '%s\n' 'local-existing-app'
  printf '%s\n' 'synthetic-local-auth-token'
  printf '%s\n' 'synthetic-local-refresh-token'
  printf '%s\n' 'local-existing@example.invalid'
  printf '%s\n' "$managed_preferences_path"
  printf '%s\n' 'foreign-partial-app'
  printf '%s\n' 'synthetic-partial-auth-token'
} >"$managed_private_patterns"
{
  printf '%s\n' "$managed_native_app_id_value"
  printf '%s\n' 'local-existing-tenant'
  printf '%s\n' 'local-existing-app'
  printf '%s\n' 'synthetic-local-auth-token'
  printf '%s\n' 'synthetic-local-refresh-token'
  printf '%s\n' "$managed_preferences_path"
  printf '%s\n' 'foreign-partial-app'
  printf '%s\n' 'synthetic-partial-auth-token'
} >"$managed_status_patterns"
for managed_pattern_file in "$managed_sensitive_patterns" "$managed_rejection_patterns" \
  "$managed_private_patterns" "$managed_status_patterns"; do
  chmod 0600 "$managed_pattern_file"
  [[ -f "$managed_pattern_file" && ! -L "$managed_pattern_file" && \
    "$(stat -f '%u:%Lp' "$managed_pattern_file")" == "$(id -u):600" ]] || \
    die 'managed-preferences private pattern file is unsafe'
done
unset managed_native_app_id_value
hosts_token="$(openssl rand -hex 16)"
[[ "$hosts_token" =~ ^[0-9a-f]{32}$ ]] || die 'could not create a bounded hosts ownership token'
hosts_entries=(
  '127.0.0.1 claude.ai unlisted-ai.test excluded-ai.test'
  '127.0.0.1 secure.example.test wcf-http.api.cohere.ai'
  '127.0.0.1 wcf-operator-probe.openai.com wcf-operator-probe.chatgpt.com'
  '127.0.0.1 wcf-operator-probe.oaistatic.com wcf-operator-probe.oaiusercontent.com'
)
hosts_entry_args=()
for hosts_entry in "${hosts_entries[@]}"; do
  hosts_entry_args+=(--entry "$hosts_entry")
done

environment_names=(
  HTTP_PROXY HTTPS_PROXY http_proxy https_proxy ALL_PROXY all_proxy NO_PROXY no_proxy
  NODE_EXTRA_CA_CERTS REQUESTS_CA_BUNDLE SSL_CERT_FILE CURL_CA_BUNDLE GIT_SSL_CAINFO AWS_CA_BUNDLE
)

capture_routing() {
  local output="$1"
  python3 - "$output" "${environment_names[@]}" <<'PY'
import json
import subprocess
import sys

output = sys.argv[1]
environment_names = sys.argv[2:]

def run(*args):
    completed = subprocess.run(args, text=True, stdout=subprocess.PIPE,
                               stderr=subprocess.STDOUT, check=False)
    if completed.returncode:
        raise RuntimeError(f"{args[0]} {args[1]} failed with exit {completed.returncode}")
    return completed.stdout

lines = run("/usr/sbin/networksetup", "-listallnetworkservices").splitlines()
services = []
for raw in lines:
    value = raw.strip()
    if not value or value.startswith("An asterisk") or value.startswith("*"):
        continue
    services.append(value)
if not services or len(services) != len(set(services)):
    raise RuntimeError("networksetup returned an invalid active service set")
state = {"services": [], "environment": {}}
for service in services:
    state["services"].append({
        "name": service,
        "auto": run("/usr/sbin/networksetup", "-getautoproxyurl", service),
        "http": run("/usr/sbin/networksetup", "-getwebproxy", service),
        "https": run("/usr/sbin/networksetup", "-getsecurewebproxy", service),
        "socks": run("/usr/sbin/networksetup", "-getsocksfirewallproxy", service),
    })
for name in environment_names:
    completed = subprocess.run(["/bin/launchctl", "getenv", name], text=True,
                               stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=False)
    value = completed.stdout.rstrip("\n") if completed.returncode == 0 else ""
    if "\x00" in value or "\n" in value or "\r" in value:
        raise RuntimeError(f"launchctl returned an invalid value for {name}")
    state["environment"][name] = value
with open(output, "x", encoding="utf-8") as stream:
    json.dump(state, stream, indent=2, sort_keys=True)
    stream.write("\n")
PY
}

assert_pristine_routing() {
  python3 - "$routing_before" "$pac_url" <<'PY'
import json
import re
import sys
with open(sys.argv[1], encoding="utf-8") as stream:
    state = json.load(stream)
for service in state["services"]:
    auto = service["auto"]
    url_match = re.search(r"(?m)^URL: (.*)$", auto)
    url = url_match.group(1).strip() if url_match else ""
    if url == "(null)":
        url = ""
    if url not in ("", sys.argv[2]) or not re.search(r"(?m)^Enabled: No$", auto):
        raise SystemExit(f"network service {service['name']} has pre-existing PAC state")
    for kind in ("http", "https", "socks"):
        if not re.search(r"(?m)^Enabled: No$", service[kind]):
            raise SystemExit(f"network service {service['name']} has an enabled {kind} proxy")
foreign = [name for name, value in state["environment"].items() if value]
if foreign:
    raise SystemExit("pre-existing launchd routing/CA environment: " + ", ".join(foreign))
PY
}

install_lifecycle_recovery_present() {
  if /usr/bin/sudo -n /bin/test -e "$install_transaction_active" || \
     /usr/bin/sudo -n /bin/test -L "$install_transaction_active" || \
     /usr/bin/sudo -n /bin/test -e "$install_request_root" || \
     /usr/bin/sudo -n /bin/test -L "$install_request_root"; then
    return 0
  fi
  if /usr/bin/sudo -n /bin/test -e "$install_transaction_root" || \
     /usr/bin/sudo -n /bin/test -L "$install_transaction_root"; then
    /usr/bin/sudo -n /bin/test -d "$install_transaction_root" && \
      /usr/bin/sudo -n /bin/test ! -L "$install_transaction_root" && \
      [[ "$(/usr/bin/sudo -n /usr/bin/stat -f '%u:%Lp' "$install_transaction_root" 2>/dev/null)" == '0:700' ]] && \
      [[ -z "$(/usr/bin/sudo -n /usr/bin/find "$install_transaction_root" \
        -mindepth 1 -maxdepth 1 -print -quit 2>/dev/null)" ]] && return 1
    return 0
  fi
  return 1
}

remove_empty_install_transaction_root() {
  if /usr/bin/sudo -n /bin/test ! -e "$install_transaction_root" && \
     /usr/bin/sudo -n /bin/test ! -L "$install_transaction_root"; then
    return 0
  fi
  /usr/bin/sudo -n /bin/test -d "$install_transaction_root" && \
    /usr/bin/sudo -n /bin/test ! -L "$install_transaction_root" && \
    [[ "$(/usr/bin/sudo -n /usr/bin/stat -f '%u:%Lp' "$install_transaction_root" 2>/dev/null)" == '0:700' ]] && \
    [[ -z "$(/usr/bin/sudo -n /usr/bin/find "$install_transaction_root" \
      -mindepth 1 -maxdepth 1 -print -quit 2>/dev/null)" ]] && \
    /usr/bin/sudo -n /bin/rmdir "$install_transaction_root" && \
    /usr/bin/sudo -n /bin/test ! -e "$install_transaction_root" && \
    /usr/bin/sudo -n /bin/test ! -L "$install_transaction_root"
}

assert_reconciled_install_transaction() {
  /usr/bin/sudo -n /bin/test -d "$install_transaction_root" && \
    /usr/bin/sudo -n /bin/test ! -L "$install_transaction_root" && \
    [[ "$(/usr/bin/sudo -n /usr/bin/stat -f '%u:%Lp' "$install_transaction_root" 2>/dev/null)" == '0:700' ]] && \
    [[ -z "$(/usr/bin/sudo -n /usr/bin/find "$install_transaction_root" \
      -mindepth 1 -maxdepth 1 -print -quit 2>/dev/null)" ]] && \
    /usr/bin/sudo -n /bin/test ! -e "$install_request_root" && \
    /usr/bin/sudo -n /bin/test ! -L "$install_request_root"
}

capture_install_transaction_once() {
  local output="$1"
  local operation="$2"
  local entries="$work_dir/install-transaction-$operation.entries"
  local first="$work_dir/install-transaction-$operation.first"
  local second="$work_dir/install-transaction-$operation.second"
    if /usr/bin/sudo -n /bin/test -d "$install_transaction_active" && \
       /usr/bin/sudo -n /bin/test ! -L "$install_transaction_active" && \
       [[ "$(/usr/bin/sudo -n /usr/bin/stat -f '%u:%Lp' "$install_transaction_root" 2>/dev/null)" == '0:700' ]] && \
       [[ "$(/usr/bin/sudo -n /usr/bin/stat -f '%u:%Lp' "$install_transaction_active" 2>/dev/null)" == '0:700' ]] && \
       /usr/bin/sudo -n /usr/bin/find "$install_transaction_active" -mindepth 1 -maxdepth 1 -print \
         >"$entries" 2>/dev/null && \
       [[ "$(sed '/^$/d' "$entries" | wc -l | tr -d ' ')" == 1 ]]; then
      local marker
      marker="$(cat "$entries")"
      local marker_name="${marker##*/}"
      if [[ "$marker_name" =~ ^[0-9a-f]{32}\.marker$ ]] && \
         /usr/bin/sudo -n /bin/test -f "$marker" && /usr/bin/sudo -n /bin/test ! -L "$marker" && \
         [[ "$(/usr/bin/sudo -n /usr/bin/stat -f '%u:%Lp' "$marker" 2>/dev/null)" == '0:600' ]] && \
         [[ "$(/usr/bin/sudo -n /usr/bin/stat -f '%z' "$marker" 2>/dev/null)" =~ ^[1-9][0-9]{0,3}$ ]] && \
         /usr/bin/sudo -n /usr/bin/head -c 4097 "$marker" >"$first" 2>/dev/null; then
        sleep 0.02
        if /usr/bin/sudo -n /usr/bin/head -c 4097 "$marker" >"$second" 2>/dev/null && \
           cmp "$first" "$second" >/dev/null 2>&1 && \
           python3 - "$first" "$marker_name" "$operation" "$output" <<'PY'
import hashlib
import json
import os
import re
import sys

source, marker_name, operation, output = sys.argv[1:]
payload = open(source, "rb").read()
if len(payload) > 4096 or b"\x00" in payload or b"\r" in payload:
    raise SystemExit("install transaction evidence bytes are invalid")
try:
    text = payload.decode("utf-8")
except UnicodeDecodeError as error:
    raise SystemExit("install transaction evidence is not UTF-8") from error
lines = text.split("\n")
keys = [
    "phase", "owner_user", "owner_uid", "owner_home", "owner_generated_uid",
    "prior_install", "prior_package_version", "prior_client_state", "prior_broker_state",
    "prior_binary_sha256", "prior_binary_mode", "prior_binary_version",
    "prior_uninstaller_sha256", "prior_uninstaller_mode", "prior_mutator_sha256",
    "prior_mutator_mode", "prior_broker_plist_sha256", "prior_broker_plist_mode",
    "prior_launcher_state", "prior_launcher_sha256", "prior_launcher_mode",
    "prior_launcher_info_sha256", "prior_launcher_info_mode",
    "prior_launcher_resources_sha256", "prior_launcher_resources_mode",
    "candidate_package_version", "candidate_binary_sha256", "candidate_uninstaller_sha256",
    "candidate_mutator_sha256", "candidate_broker_plist_sha256", "candidate_launcher_sha256",
    "candidate_launcher_info_sha256", "candidate_launcher_resources_sha256",
    "landed_binary_sha256", "landed_binary_version", "landed_uninstaller_sha256",
    "landed_mutator_sha256", "landed_broker_plist_sha256", "landed_launcher_sha256",
    "landed_launcher_info_sha256", "landed_launcher_resources_sha256", "transaction_id",
]
if len(lines) != 45 or lines[0] != "schema=3" or lines[-2:] != ["end=1", ""]:
    raise SystemExit("install transaction evidence is not canonical")
values = {}
for key, line in zip(keys, lines[1:-2]):
    prefix = key + "="
    if not line.startswith(prefix):
        raise SystemExit("install transaction field order is invalid")
    values[key] = line[len(prefix):]
    if line != prefix + values[key] or "\n" in values[key]:
        raise SystemExit("install transaction field is invalid")
if values["phase"] not in {"prepared", "quiesced", "recovery_pending", "awaiting_receipt"}:
    raise SystemExit("install transaction phase is invalid")
if marker_name != values["transaction_id"] + ".marker" or not re.fullmatch(r"[0-9a-f]{32}", values["transaction_id"]):
    raise SystemExit("install transaction ID binding is invalid")
version_pattern = r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)"
hash_pattern = r"[0-9a-f]{64}"
owner_user = values["owner_user"]
owner_uid = values["owner_uid"]
owner_home = values["owner_home"]
if (len(owner_user) > 255 or owner_user in {"", "root", "loginwindow"} or
        not re.fullmatch(r"[A-Za-z0-9._-]+", owner_user)):
    raise SystemExit("install transaction owner user is invalid")
if not re.fullmatch(r"[1-9][0-9]*", owner_uid) or int(owner_uid) > 0xffffffff:
    raise SystemExit("install transaction owner UID is invalid")
if (not os.path.isabs(owner_home) or owner_home == "/" or
        os.path.normpath(owner_home) != owner_home or owner_home.startswith("//")):
    raise SystemExit("install transaction owner home is invalid")
if not re.fullmatch(r"[0-9A-F]{8}(?:-[0-9A-F]{4}){3}-[0-9A-F]{12}",
                    values["owner_generated_uid"]):
    raise SystemExit("install transaction owner GeneratedUID is invalid")
if values["prior_client_state"] not in {"absent", "unloaded", "loaded", "foreground"}:
    raise SystemExit("install transaction prior client state is invalid")
if values["prior_broker_state"] not in {"absent", "loaded"}:
    raise SystemExit("install transaction prior broker state is invalid")
if values["prior_launcher_state"] not in {"absent", "owned"}:
    raise SystemExit("install transaction prior launcher state is invalid")
if not re.fullmatch(version_pattern, values["candidate_package_version"]):
    raise SystemExit("install transaction candidate version is invalid")
candidate_keys = ["candidate_binary_sha256", "candidate_uninstaller_sha256",
                  "candidate_mutator_sha256", "candidate_broker_plist_sha256",
                  "candidate_launcher_sha256", "candidate_launcher_info_sha256",
                  "candidate_launcher_resources_sha256"]
if any(not re.fullmatch(hash_pattern, values[key]) for key in candidate_keys):
    raise SystemExit("install transaction candidate hashes are invalid")
prior_identities = [
    ("prior_binary_sha256", "prior_binary_mode"),
    ("prior_uninstaller_sha256", "prior_uninstaller_mode"),
    ("prior_mutator_sha256", "prior_mutator_mode"),
    ("prior_broker_plist_sha256", "prior_broker_plist_mode"),
    ("prior_launcher_sha256", "prior_launcher_mode"),
    ("prior_launcher_info_sha256", "prior_launcher_info_mode"),
    ("prior_launcher_resources_sha256", "prior_launcher_resources_mode"),
]
for hash_key, mode_key in prior_identities:
    prior_hash, prior_mode = values[hash_key], values[mode_key]
    if bool(prior_hash) != bool(prior_mode):
        raise SystemExit("install transaction prior identity is incomplete")
    if prior_hash and (not re.fullmatch(hash_pattern, prior_hash) or
                       prior_mode not in {"600", "644", "700", "755"}):
        raise SystemExit("install transaction prior identity is invalid")
prior = values["prior_install"]
prior_version = values["prior_package_version"]
binary_present = bool(values["prior_binary_sha256"])
uninstaller_present = bool(values["prior_uninstaller_sha256"])
mutator_present = bool(values["prior_mutator_sha256"])
plist_present = bool(values["prior_broker_plist_sha256"])
launcher_present = bool(values["prior_launcher_sha256"])
launcher_info_present = bool(values["prior_launcher_info_sha256"])
launcher_resources_present = bool(values["prior_launcher_resources_sha256"])
launcher_complete = launcher_present and launcher_info_present and launcher_resources_present
if values["prior_launcher_state"] == "absent":
    if launcher_present or launcher_info_present or launcher_resources_present:
        raise SystemExit("absent prior launcher has identities")
elif (not launcher_complete or values["prior_launcher_mode"] != "755" or
      values["prior_launcher_info_mode"] != "644" or
      values["prior_launcher_resources_mode"] != "644"):
    raise SystemExit("owned prior launcher is incomplete")
if prior == "fresh":
    if (prior_version or binary_present or uninstaller_present or mutator_present or plist_present or
            values["prior_launcher_state"] != "absent" or
            values["prior_client_state"] != "absent" or values["prior_broker_state"] != "absent"):
        raise SystemExit("fresh install transaction invents prior state")
elif prior == "legacy_raw":
    if (prior_version or not binary_present or uninstaller_present or mutator_present or plist_present or
            values["prior_launcher_state"] != "absent" or
            values["prior_broker_state"] != "absent"):
        raise SystemExit("legacy install transaction prior state is invalid")
elif prior == "package_without_broker":
    if (not re.fullmatch(version_pattern, prior_version) or not binary_present or
            not uninstaller_present or mutator_present or plist_present or
            values["prior_launcher_state"] != "absent" or
            values["prior_broker_state"] != "absent"):
        raise SystemExit("broker-less install transaction prior state is invalid")
elif prior == "package_with_broker":
    if (not re.fullmatch(version_pattern, prior_version) or not binary_present or
            not uninstaller_present or not mutator_present or not plist_present):
        raise SystemExit("broker install transaction prior state is invalid")
else:
    raise SystemExit("install transaction prior install kind is invalid")
prior_binary_version = values["prior_binary_version"]
if binary_present != bool(prior_binary_version) or (
        prior_binary_version and not re.fullmatch(version_pattern, prior_binary_version)):
    raise SystemExit("install transaction prior binary version is invalid")
landed = [values["landed_binary_sha256"], values["landed_binary_version"],
          values["landed_uninstaller_sha256"], values["landed_mutator_sha256"],
          values["landed_broker_plist_sha256"], values["landed_launcher_sha256"],
          values["landed_launcher_info_sha256"], values["landed_launcher_resources_sha256"]]
complete = landed == [values["candidate_binary_sha256"], values["candidate_package_version"],
                      values["candidate_uninstaller_sha256"], values["candidate_mutator_sha256"],
                      values["candidate_broker_plist_sha256"], values["candidate_launcher_sha256"],
                      values["candidate_launcher_info_sha256"],
                      values["candidate_launcher_resources_sha256"]]
empty = not any(landed)
if values["phase"] in {"prepared", "quiesced"} and not empty:
    raise SystemExit("preinstall phase invents landed identities")
if values["phase"] == "recovery_pending" and not (empty or complete):
    raise SystemExit("recovery phase has partial landed identities")
if values["phase"] == "awaiting_receipt" and not complete:
    raise SystemExit("receipt phase lacks exact landed identities")
owner_binding = "\0".join(values[key] for key in
                           ("owner_user", "owner_uid", "owner_home", "owner_generated_uid"))
evidence = {
    "ok": True,
    "qualification_contract": "macos_package_lifecycle_transaction_v1",
    "operation": operation,
    "phase_observed": values["phase"],
    "prior_install": values["prior_install"],
    "candidate_package_version": values["candidate_package_version"],
    "candidate_binary_sha256": values["candidate_binary_sha256"],
    "candidate_uninstaller_sha256": values["candidate_uninstaller_sha256"],
    "candidate_mutator_sha256": values["candidate_mutator_sha256"],
    "candidate_broker_plist_sha256": values["candidate_broker_plist_sha256"],
    "candidate_launcher_sha256": values["candidate_launcher_sha256"],
    "candidate_launcher_info_sha256": values["candidate_launcher_info_sha256"],
    "candidate_launcher_resources_sha256": values["candidate_launcher_resources_sha256"],
    "prior_launcher_state": values["prior_launcher_state"],
    "landed_matches_candidate": complete,
    "owner_binding_sha256": hashlib.sha256(owner_binding.encode()).hexdigest(),
    "transaction_id_sha256": hashlib.sha256(values["transaction_id"].encode()).hexdigest(),
}
descriptor = os.open(output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
    json.dump(evidence, stream, indent=2, sort_keys=True)
    stream.write("\n")
PY
        then
          return 0
        fi
      fi
    fi
  return 1
}

# The observer is armed before the one installer invocation and remains live
# until it captures exact evidence or that invocation ends. The outer harness
# already bounds the installation; there is no independent, earlier expiry.
capture_install_transaction() {
  local output="$1"
  local operation="$2"
  local control="$3"
  : >"$control/ready" || return 1
  while :; do
    if capture_install_transaction_once "$output" "$operation"; then
      return 0
    fi
    [[ ! -e "$control/stop" ]] || return 1
    sleep 0.05
  done
}

stop_install_transaction_monitor() {
  local cancel="${1:-}"
  local status=0
  local child_status=0
  [[ -n "$install_transaction_monitor_pid" ]] || return 0
  : >"$install_transaction_monitor_control/stop" || status=1
  if [[ "$cancel" == cancel ]] || ((status != 0)); then
    # Bash tracks this child even after it exits. Avoid sending a signal to a
    # completed observer's numeric PID, which could have been reused.
    if jobs -pr | grep -Fx -- "$install_transaction_monitor_pid" >/dev/null; then
      kill -TERM "$install_transaction_monitor_pid" >/dev/null 2>&1 || true
    fi
  fi
  wait "$install_transaction_monitor_pid" || child_status=$?
  install_transaction_monitor_pid=""
  install_transaction_monitor_control=""
  ((child_status == 0)) || return "$child_status"
  return "$status"
}

record_install_observer() {
  python3 - "$@" <<'OBSERVER_PY'
import json
import os
import sys

output, operation, phase, started, finished, installer_exit, observer_exit, reconciled = sys.argv[1:]
if operation not in {"initial", "same-version", "foreground-active"} or phase not in {
    "observer_failed", "installer_failed", "marker_missing", "reconciliation_failed", "complete",
}:
    raise SystemExit("invalid install observer evidence classification")
started, finished, installer_exit, observer_exit = map(int, (started, finished, installer_exit, observer_exit))
if started < 0 or finished < started or not -1 <= installer_exit <= 255 or not -1 <= observer_exit <= 255:
    raise SystemExit("invalid install observer evidence values")
if reconciled not in {"true", "false"}:
    raise SystemExit("invalid install observer reconciliation state")
payload = {
    "qualification_contract": "macos_install_transaction_observer_v1",
    "operation": operation, "phase": phase,
    "package_verified_before_observer": True,
    "observation_lifetime": "single_installer_invocation",
    "installer_started_unix": started, "installer_finished_unix": finished,
    "installer_exit": installer_exit, "observer_exit": observer_exit,
    "marker_observed": observer_exit == 0, "reconciled": reconciled == "true",
}
descriptor = os.open(output, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
with os.fdopen(descriptor, "w") as stream:
    json.dump(payload, stream, indent=2, sort_keys=True)
    stream.write("\n")
OBSERVER_PY
}

assert_root_object_acl_free() {
  local path="$1"
  local listing
  local mode
  [[ -n "$path" && "$path" != *$'\n'* && "$path" != *$'\r'* ]] || return 1
  listing="$(/usr/bin/sudo -n /usr/bin/env -i LANG=C LC_ALL=C \
    PATH=/usr/bin:/bin:/usr/sbin:/sbin /bin/ls -lde -- "$path" 2>/dev/null)" || return 1
  ((${#listing} <= 32768)) || return 1
  [[ "$listing" != *$'\n'* ]] || return 1
  mode="${listing%% *}"
  [[ "$mode" =~ ^[bcdlps-][rwxStTs-]{9}@?$ && "$mode" != *+* ]]
}

assert_root_stage_identity() {
  ((root_stage_owned == 1)) || die 'root-stage directory is not owned by this run'
  [[ "$root_stage_dev" =~ ^[1-9][0-9]*$ && "$root_stage_ino" =~ ^[1-9][0-9]*$ ]] || \
    die 'root-stage directory has no recorded identity'
  [[ "$(/usr/bin/sudo -n /usr/bin/stat -f '%d:%i:%u:%g:%Lp' \
    "$root_stage_dir" 2>/dev/null)" == \
    "$root_stage_dev:$root_stage_ino:0:0:711" ]] || \
    die 'root-stage directory identity changed before use'
  assert_root_object_acl_free "$root_stage_dir" || \
    die 'root-stage directory gained an extended ACL before use'
}

assert_root_source_identity() {
  [[ -n "$root_source_dir" && "$root_source_dev" =~ ^[1-9][0-9]*$ && \
    "$root_source_ino" =~ ^[1-9][0-9]*$ ]] || return 1
  assert_root_stage_identity
  [[ "$(/usr/bin/sudo -n /usr/bin/stat -f '%d:%i:%u:%g:%Lp' \
    "$root_source_dir" 2>/dev/null)" == \
    "$root_source_dev:$root_source_ino:0:0:555" ]] || return 1
  assert_root_object_acl_free "$root_source_dir"
}

stage_root_file() {
  local source="$1"
  local leaf="$2"
  local mode="$3"
  local expected_sha256="$4"
  local destination="$root_stage_dir/$leaf"
  local actual_sha256
  [[ -f "$source" && ! -L "$source" ]] || die "root-stage source is unsafe: $source"
  [[ "$leaf" == candidate.pkg || "$leaf" == extension.zip || \
    "$leaf" == hosts-helper.py || "$leaf" == upstream-helper.py || \
    "$leaf" == routing-watchdog.py || "$leaf" == upstream.crt || \
    "$leaf" == upstream.key || "$leaf" == source.tar || \
    "$leaf" == root-source-stage.py || \
    "$leaf" == enrollment-smoke-gateway ]] || die 'root-stage leaf is not allowlisted'
  [[ "$mode" == 0400 || "$mode" == 0444 || "$mode" == 0500 || "$mode" == 0555 ]] || \
    die 'root-stage file mode is invalid'
  [[ "$expected_sha256" =~ ^[0-9a-f]{64}$ ]] || die 'root-stage expected hash is invalid'
  assert_root_stage_identity
  /usr/bin/sudo -n /usr/bin/install -o root -g wheel -m "$mode" \
    "$source" "$destination" || die "could not publish root-stage file: $leaf"
  /usr/bin/sudo -n /bin/chmod -N "$destination" && \
    /usr/bin/sudo -n /bin/chmod "$mode" "$destination" || \
    die "could not remove inherited ACLs from root-stage file: $leaf"
  assert_root_object_acl_free "$destination" || \
    die "root-stage file has an extended ACL: $leaf"
  /usr/bin/sudo -n /bin/test -f "$destination" && \
    /usr/bin/sudo -n /bin/test ! -L "$destination" && \
    [[ "$(/usr/bin/sudo -n /usr/bin/stat -f '%u:%g:%Lp:%l' "$destination" 2>/dev/null)" == \
      "0:0:${mode#0}:1" ]] || die "root-stage file metadata is unsafe: $leaf"
  actual_sha256="$(/usr/bin/sudo -n /usr/bin/shasum -a 256 "$destination" | awk '{print $1}')"
  [[ "$actual_sha256" == "$expected_sha256" ]] || \
    die "root-stage file changed while publishing: $leaf"
  assert_root_stage_identity
  printf '%s\n' "$destination"
}

stage_upstream_runtime_assets() {
  local certificate_source="$1"
  local key_source="$2"
  local log_identity
  local log_mode
  [[ -z "$root_upstream_cert" && -z "$root_upstream_key" && -z "$root_upstream_hits" ]] || \
    die 'root-staged upstream assets already exist'
  root_upstream_cert_sha256="$(/usr/bin/shasum -a 256 "$certificate_source" | awk '{print $1}')"
  root_upstream_key_sha256="$(/usr/bin/shasum -a 256 "$key_source" | awk '{print $1}')"
  [[ "$root_upstream_cert_sha256" =~ ^[0-9a-f]{64}$ && \
    "$root_upstream_key_sha256" =~ ^[0-9a-f]{64}$ ]] || \
    die 'dynamic upstream TLS assets have no canonical identity'
  root_upstream_cert="$(stage_root_file "$certificate_source" upstream.crt 0444 \
    "$root_upstream_cert_sha256")"
  root_upstream_key="$(stage_root_file "$key_source" upstream.key 0400 \
    "$root_upstream_key_sha256")"
  root_upstream_hits="$root_stage_dir/upstream-hits.jsonl"
  assert_root_stage_identity
  /usr/bin/sudo -n /usr/bin/install -o root -g wheel -m 0644 /dev/null \
    "$root_upstream_hits" || die 'could not publish the protected upstream hit log'
  /usr/bin/sudo -n /bin/chmod -N "$root_upstream_hits" && \
    /usr/bin/sudo -n /bin/chmod 0644 "$root_upstream_hits" || \
    die 'could not remove inherited ACLs from the protected upstream hit log'
  assert_root_object_acl_free "$root_upstream_hits" || \
    die 'protected upstream hit log has an extended ACL'
  log_identity="$(/usr/bin/sudo -n /usr/bin/stat -f '%d:%i:%u:%g:%Lp:%l' \
    "$root_upstream_hits" 2>/dev/null)"
  [[ "$log_identity" =~ ^([1-9][0-9]*):([1-9][0-9]*):0:0:644:1$ ]] || \
    die 'protected upstream hit-log identity is unsafe'
  root_upstream_hits_dev="${BASH_REMATCH[1]}"
  root_upstream_hits_ino="${BASH_REMATCH[2]}"
  upstream_hits="$root_upstream_hits"
  assert_root_stage_identity
  python3 - "$evidence_dir/root-upstream-stage.json" "$root_stage_dev" "$root_stage_ino" \
    "$root_upstream_cert_sha256" "$root_upstream_key_sha256" \
    "$root_upstream_hits_dev" "$root_upstream_hits_ino" <<'PY'
import json
import os
import re
import sys

output, stage_dev, stage_ino, certificate_sha256, key_sha256, log_dev, log_ino = sys.argv[1:]
if any(not value.isdigit() or int(value) <= 0 for value in
       (stage_dev, stage_ino, log_dev, log_ino)):
    raise SystemExit("root upstream stage has an invalid filesystem identity")
if any(re.fullmatch(r"[0-9a-f]{64}", value) is None for value in
       (certificate_sha256, key_sha256)):
    raise SystemExit("root upstream stage has an invalid TLS identity")
payload = {
    "ok": True,
    "qualification_contract": "macos_root_upstream_stage_v1",
    "root_stage_device": stage_dev,
    "root_stage_inode": stage_ino,
    "certificate_sha256": certificate_sha256,
    "private_key_sha256": key_sha256,
    "hit_log_device": log_dev,
    "hit_log_inode": log_ino,
    "root_owned_tls_assets": True,
    "root_owned_hit_log": True,
    "extended_acl_absent": True,
    "hit_log_no_follow_open": True,
    "hit_log_descriptor_reused_per_server": True,
}
descriptor = os.open(output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
    json.dump(payload, stream, indent=2, sort_keys=True)
    stream.write("\n")
PY
}

retain_upstream_hits() {
  [[ -n "$root_upstream_hits" && -n "$root_upstream_hits_dev" && \
    -n "$root_upstream_hits_ino" ]] || return 0
  [[ ! -e "$retained_upstream_hits" && ! -L "$retained_upstream_hits" ]] || return 0
  /usr/bin/python3 - "$root_upstream_hits" "$root_upstream_hits_dev" \
    "$root_upstream_hits_ino" "$retained_upstream_hits" <<'PY'
import os
import stat
import sys

source, raw_dev, raw_ino, destination = sys.argv[1:]
expected = (int(raw_dev), int(raw_ino))
descriptor = os.open(source, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
try:
    before = os.fstat(descriptor)
    if ((before.st_dev, before.st_ino) != expected or not stat.S_ISREG(before.st_mode) or
            before.st_uid != 0 or before.st_gid != 0 or
            stat.S_IMODE(before.st_mode) != 0o644 or before.st_nlink != 1 or
            before.st_size < 0 or before.st_size > 64 * 1024 * 1024):
        raise SystemExit("protected upstream hit-log metadata is invalid")
    payload = bytearray()
    while len(payload) < before.st_size:
        chunk = os.read(descriptor, min(65536, before.st_size - len(payload)))
        if not chunk:
            raise SystemExit("protected upstream hit log changed while reading")
        payload.extend(chunk)
    if os.read(descriptor, 1):
        raise SystemExit("protected upstream hit log grew while reading")
    after = os.fstat(descriptor)
    linked = os.lstat(source)
finally:
    os.close(descriptor)
identity = lambda item: (
    item.st_dev, item.st_ino, item.st_mode, item.st_nlink, item.st_uid,
    item.st_gid, item.st_size, item.st_mtime_ns, item.st_ctime_ns,
)
if identity(before) != identity(after) or (linked.st_dev, linked.st_ino) != expected:
    raise SystemExit("protected upstream hit-log identity changed while retaining evidence")
output = os.open(
    destination,
    os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW,
    0o600,
)
try:
    view = memoryview(payload)
    while view:
        written = os.write(output, view)
        if written <= 0:
            raise OSError("retained upstream hit-log write made no progress")
        view = view[written:]
    os.fsync(output)
finally:
    os.close(output)
PY
}

create_root_stage() {
  local source_package_sha256
  local source_extension_sha256
  local source_hosts_sha256
  local source_upstream_sha256
  local source_watchdog_sha256
  local source_root_helper_sha256
  local stage_identity
  ((root_stage_owned == 0)) || die 'root-stage directory already exists'
  source_package_sha256="$(/usr/bin/shasum -a 256 "$package" | awk '{print $1}')"
  source_extension_sha256="$(/usr/bin/shasum -a 256 "$extension_zip" | awk '{print $1}')"
  source_hosts_sha256="$commit_hosts_helper_sha256"
  source_upstream_sha256="$commit_upstream_helper_sha256"
  source_watchdog_sha256="$commit_watchdog_sha256"
  source_root_helper_sha256="$commit_root_source_helper_sha256"
  for source_hash in "$source_package_sha256" "$source_extension_sha256" \
    "$source_hosts_sha256" "$source_upstream_sha256" "$source_watchdog_sha256" \
    "$source_root_helper_sha256"; do
    [[ "$source_hash" =~ ^[0-9a-f]{64}$ ]] || die 'root-stage source hash is invalid'
  done
  [[ "$source_extension_sha256" == "$extension_sha256" ]] || \
    die 'extension changed after initial verification'
  root_stage_dir="$(/usr/bin/sudo -n /usr/bin/mktemp -d \
    /private/var/tmp/wcf-macos-smoke.XXXXXX)" || \
    die 'could not create root-owned native-smoke staging'
  [[ "$root_stage_dir" =~ ^/private/var/tmp/wcf-macos-smoke\.[A-Za-z0-9]{6,}$ ]] || \
    die 'root-stage directory path is unsafe'
  root_stage_owned=1
  [[ "$(/usr/bin/sudo -n /usr/bin/stat -f '%u:%g:%Lp' "$root_stage_dir" 2>/dev/null)" == \
    '0:0:700' ]] || die 'new root-stage directory metadata is unsafe'
  /usr/bin/sudo -n /bin/chmod -N "$root_stage_dir" || \
    die 'could not remove inherited ACLs from the root-stage directory'
  assert_root_object_acl_free "$root_stage_dir" || \
    die 'new root-stage directory has an extended ACL'
  /usr/bin/sudo -n /bin/chmod 0711 "$root_stage_dir" || \
    die 'could not publish the immutable root-stage directory'
  stage_identity="$(/usr/bin/sudo -n /usr/bin/stat -f '%d:%i:%u:%g:%Lp' \
    "$root_stage_dir" 2>/dev/null)"
  [[ "$stage_identity" =~ ^([1-9][0-9]*):([1-9][0-9]*):0:0:711$ ]] || \
    die 'published root-stage directory identity is unsafe'
  root_stage_dev="${BASH_REMATCH[1]}"
  root_stage_ino="${BASH_REMATCH[2]}"

  root_package="$(stage_root_file "$package" candidate.pkg 0444 "$source_package_sha256")"
  root_package_sha256="$source_package_sha256"
  extension_zip="$(stage_root_file "$extension_zip" extension.zip 0444 \
    "$source_extension_sha256")"
  hosts_helper="$(stage_root_file "$hosts_helper" hosts-helper.py 0500 "$source_hosts_sha256")"
  upstream_helper="$(stage_root_file "$upstream_helper" upstream-helper.py 0500 \
    "$source_upstream_sha256")"
  watchdog="$(stage_root_file "$watchdog" routing-watchdog.py 0555 \
    "$source_watchdog_sha256")"
  root_source_helper="$(stage_root_file "$root_source_helper" root-source-stage.py 0500 \
    "$source_root_helper_sha256")"
  package="$root_package"
  python3 - "$evidence_dir/root-stage.json" "$root_stage_dev" "$root_stage_ino" \
    "$source_package_sha256" "$source_extension_sha256" "$source_hosts_sha256" \
    "$source_upstream_sha256" "$source_watchdog_sha256" \
    "$source_root_helper_sha256" <<'PY'
import json
import os
import re
import sys

output, dev, ino, *hashes = sys.argv[1:]
if not dev.isdigit() or not ino.isdigit() or any(
        re.fullmatch(r"[0-9a-f]{64}", value) is None for value in hashes):
    raise SystemExit("root-stage evidence identity is invalid")
payload = {
    "ok": True,
    "qualification_contract": "macos_root_stage_v2",
    "directory_identity_bound": True,
    "directory_device": dev,
    "directory_inode": ino,
    "package_sha256": hashes[0],
    "extension_sha256": hashes[1],
    "privileged_helper_sha256": hashes[2:],
    "root_owned_immutable_files": True,
    "extended_acl_absent": True,
    "verified_use_toctou_closed": True,
}
descriptor = os.open(output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
    json.dump(payload, stream, indent=2, sort_keys=True)
    stream.write("\n")
PY
}

create_committed_source_stage() {
  local archive_source="$work_dir/committed-source.tar"
  local extraction_evidence="$work_dir/committed-source-extraction.json"
  local gateway_candidate="$work_dir/enrollment-smoke-gateway.candidate"
  local go_binary
  local go_binary_dir
  local go_build_home="$work_dir/go-build-home"
  local go_cache="$work_dir/go-build-cache"
  local go_path="$work_dir/go-build-path"
  local observed_go_version
  local immutable_dependency
  assert_running_smoke_source_exact || \
    die 'running native harness changed before committed source staging'
  [[ ! -e "$archive_source" && ! -L "$archive_source" ]] || \
    die 'committed source archive path already exists'
  /usr/bin/git -C "$repo_root" archive --format=tar -o "$archive_source" "$source_commit" || \
    die 'could not create the exact committed source archive'
  chmod 0600 "$archive_source"
  [[ -f "$archive_source" && ! -L "$archive_source" && \
    "$(stat -f '%u:%Lp:%l' "$archive_source")" == "$(id -u):600:1" ]] || \
    die 'committed source archive metadata is unsafe'
  [[ "$(/usr/bin/git get-tar-commit-id <"$archive_source")" == "$source_commit" ]] || \
    die 'committed source archive does not identify the expected commit'
  root_source_archive_sha256="$(/usr/bin/shasum -a 256 "$archive_source" | awk '{print $1}')"
  [[ "$root_source_archive_sha256" =~ ^[0-9a-f]{64}$ ]] || \
    die 'committed source archive has no canonical SHA-256'
  root_source_archive="$(stage_root_file "$archive_source" source.tar 0444 \
    "$root_source_archive_sha256")"
  root_source_dir="$root_stage_dir/source"
  assert_running_smoke_source_exact || \
    die 'running native harness changed before source extraction'
  /usr/bin/sudo -n /usr/bin/python3 -I "$root_source_helper" \
    --archive "$root_source_archive" \
    --expected-archive-sha256 "$root_source_archive_sha256" \
    --source-commit "$source_commit" \
    --stage "$root_stage_dir" --stage-dev "$root_stage_dev" \
    --stage-ino "$root_stage_ino" --destination "$root_source_dir" \
    >"$extraction_evidence" || die 'could not materialize the protected committed source tree'
  [[ -f "$extraction_evidence" && ! -L "$extraction_evidence" && \
    "$(stat -f '%u:%Lp' "$extraction_evidence")" == "$(id -u):600" ]] || \
    die 'committed source extraction evidence is unsafe'
  /usr/bin/sudo -n /bin/chmod -RN "$root_source_dir" || \
    die 'could not remove inherited ACLs from the committed source tree'
  /usr/bin/sudo -n /bin/chmod 0555 "$root_source_dir" || \
    die 'could not restore the protected committed source root mode'
  assert_root_object_acl_free "$root_source_dir" || \
    die 'committed source root has an extended ACL'
  read -r source_file_count source_inventory_sha256 root_source_dev root_source_ino < <(
    /usr/bin/python3 - "$extraction_evidence" "$source_commit" \
      "$root_source_archive_sha256" "$root_stage_dev" "$root_stage_ino" <<'PY'
import json
import re
import sys

path, commit, archive_sha256, stage_dev, stage_ino = sys.argv[1:]
payload = json.load(open(path, encoding="utf-8"))
expected = {
    "ok": True,
    "qualification_contract": "macos_committed_source_tree_v1",
    "source_commit": commit,
    "source_archive_sha256": archive_sha256,
    "root_stage_device": stage_dev,
    "root_stage_inode": stage_ino,
    "root_owned_read_only_tree": True,
    "symlinks_and_special_files_absent": True,
}
if any(payload.get(key) != value for key, value in expected.items()):
    raise SystemExit("committed source extraction evidence is incomplete")
count = payload.get("source_file_count")
inventory = payload.get("source_inventory_sha256", "")
source_dev = payload.get("source_tree_device", "")
source_ino = payload.get("source_tree_inode", "")
if isinstance(count, bool) or not isinstance(count, int) or count <= 0 or \
        re.fullmatch(r"[0-9a-f]{64}", inventory) is None or \
        not str(source_dev).isdigit() or int(source_dev) <= 0 or \
        not str(source_ino).isdigit() or int(source_ino) <= 0 or \
        str(source_dev) != stage_dev:
    raise SystemExit("committed source inventory identity is invalid")
print(count, inventory, source_dev, source_ino)
PY
  )
  [[ "$source_file_count" =~ ^[1-9][0-9]*$ && \
    "$source_inventory_sha256" =~ ^[0-9a-f]{64}$ && \
    "$root_source_dev" =~ ^[1-9][0-9]*$ && "$root_source_ino" =~ ^[1-9][0-9]*$ ]] || \
    die 'committed source extraction did not return a canonical inventory'
  assert_root_source_identity || \
    die 'committed source tree identity changed after extraction'

  corpus="$root_source_dir/internal/detection/rules/builtin/testdata/managed-rule-corpus.json"
  traffic_helper="$root_source_dir/scripts/qa/linux-client-traffic.py"
  policy_helper="$root_source_dir/scripts/qa/linux-client-policy-phases.py"
  role_routing_helper="$root_source_dir/scripts/qa/linux-client-role-routing-phases.py"
  watchdog_verifier="$root_source_dir/scripts/qa/verify-macos-routing-watchdog.py"
  dashboard_enrollment_helper="$root_source_dir/scripts/qa/macos-dashboard-enrollment.py"
  native_curl_helper="$root_source_dir/scripts/qa/macos-native-curl-probe.py"
  chrome_profiles_helper="$root_source_dir/scripts/qa/macos-chrome-profiles.py"
  extension_smoke_helper="$root_source_dir/scripts/qa/linux-extension-native-smoke.sh"
  extension_install_helper="$root_source_dir/scripts/qa/macos-chrome-extension-install.py"
  extension_cdp_helper="$root_source_dir/scripts/qa/linux-extension-cdp.py"
  proxy_env_probe="$root_source_dir/scripts/qa/macos-proxy-env-probe.py"
  hosts_helper_test="$root_source_dir/scripts/qa/test_macos_hosts_owned_block.py"
  safari_helper="$root_source_dir/scripts/qa/macos-safari-webdriver.py"
  uninstaller="$root_source_dir/deployments/macos/uninstall.sh"
  for immutable_dependency in "$corpus" "$traffic_helper" "$policy_helper" \
    "$role_routing_helper" "$watchdog_verifier" "$dashboard_enrollment_helper" "$native_curl_helper" \
    "$chrome_profiles_helper" "$extension_smoke_helper" "$extension_install_helper" \
    "$extension_cdp_helper" \
    "$proxy_env_probe" "$hosts_helper_test" "$safari_helper" "$uninstaller"; do
    [[ -f "$immutable_dependency" && ! -L "$immutable_dependency" && \
      "$(stat -f '%u:%g:%l' "$immutable_dependency")" == '0:0:1' ]] || \
      die "committed source dependency is unsafe: $immutable_dependency"
    assert_root_object_acl_free "$immutable_dependency" || \
      die "committed source dependency has an extended ACL: $immutable_dependency"
  done
  /usr/bin/python3 - "$traffic_helper" "$policy_helper" "$role_routing_helper" \
    "$watchdog_verifier" "$dashboard_enrollment_helper" "$native_curl_helper" "$chrome_profiles_helper" \
    "$extension_install_helper" "$extension_cdp_helper" "$proxy_env_probe" "$hosts_helper_test" \
    "$safari_helper" <<'PY'
import os
import sys

for path in sys.argv[1:]:
    descriptor = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
    with os.fdopen(descriptor, encoding="utf-8") as stream:
        source = stream.read()
    compile(source, path, "exec")
PY
  /usr/bin/python3 "$hosts_helper_test" >/dev/null
  "$proxy_env_probe" --self-test >/dev/null
  "$role_routing_helper" --self-test >/dev/null
  assert_root_source_identity || \
    die 'committed source tree identity changed while qualifying helpers'

  source_go_version="$(/usr/bin/python3 - "$root_source_dir/go.mod" <<'PY'
import re
import sys

matches = []
for line in open(sys.argv[1], encoding="utf-8"):
    match = re.fullmatch(r"go ([0-9]+\.[0-9]+\.[0-9]+)\n", line)
    if match:
        matches.append(match.group(1))
if len(matches) != 1:
    raise SystemExit("committed go.mod does not pin one exact patch toolchain")
print(matches[0])
PY
)"
  [[ "$source_go_version" == '1.26.11' ]] || \
    die "committed gateway toolchain pin is not the required Go 1.26.11: $source_go_version"
  source_go_toolchain="go$source_go_version"
  go_binary="$(canonical_path "$(command -v go)")"
  [[ -x "$go_binary" && -f "$go_binary" && ! -L "$go_binary" ]] || \
    die 'Go bootstrap command is not a canonical executable'
  go_binary_dir="$(dirname "$go_binary")"
  mkdir -m 0700 "$go_build_home" "$go_cache" "$go_path"
  go_environment=(
    /usr/bin/env -i
    "HOME=$go_build_home"
    "PATH=$go_binary_dir:/usr/bin:/bin:/usr/sbin:/sbin"
    "GOTOOLCHAIN=$source_go_toolchain"
    'GOENV=off'
    'GOWORK=off'
    'GOFLAGS=-mod=readonly'
    'GOSUMDB=sum.golang.org'
    'GOPROXY=https://proxy.golang.org,direct'
    "GOCACHE=$go_cache"
    "GOPATH=$go_path"
    'CGO_ENABLED=0'
  )
  observed_go_version="$("${go_environment[@]}" "$go_binary" env GOVERSION)"
  [[ "$observed_go_version" == "$source_go_toolchain" ]] || \
    die "gateway compiler drifted from go.mod: $observed_go_version"
  (
    assert_root_source_identity || \
      die 'committed source tree identity changed before gateway compilation'
    cd "$root_source_dir"
    "${go_environment[@]}" "$go_binary" build -buildvcs=false -trimpath \
      -o "$gateway_candidate" ./cmd/enrollment-smoke-gateway
  ) || die 'could not compile the gateway from the immutable committed source tree'
  [[ -f "$gateway_candidate" && -x "$gateway_candidate" && ! -L "$gateway_candidate" && \
    "$(stat -f '%u:%l' "$gateway_candidate")" == "$(id -u):1" ]] || \
    die 'immutable-source gateway candidate metadata is unsafe'
  root_gateway_sha256="$(/usr/bin/shasum -a 256 "$gateway_candidate" | awk '{print $1}')"
  [[ "$root_gateway_sha256" =~ ^[0-9a-f]{64}$ ]] || \
    die 'immutable-source gateway has no canonical SHA-256'
  root_gateway_binary="$(stage_root_file "$gateway_candidate" enrollment-smoke-gateway 0555 \
    "$root_gateway_sha256")"
  gateway_binary="$root_gateway_binary"
  assert_root_source_identity || \
    die 'committed source tree identity changed after gateway compilation'
  /usr/bin/python3 - "$evidence_dir/committed-source-stage.json" \
    "$extraction_evidence" "$root_source_dir" "$source_commit" \
    "$root_source_archive_sha256" "$source_file_count" "$source_inventory_sha256" \
    "$source_go_version" "$observed_go_version" "$root_gateway_sha256" \
    "$commit_smoke_sha256" "$smoke_source_dev" "$smoke_source_ino" \
    "$root_source_dev" "$root_source_ino" <<'PY'
import hashlib
import json
import os
import re
import stat
import sys

(output, extraction_path, source_root, source_commit, archive_sha256, raw_count,
 inventory_sha256, go_mod_version, compiler_version, gateway_sha256,
 smoke_sha256, smoke_dev, smoke_ino, source_dev, source_ino) = sys.argv[1:]
extraction = json.load(open(extraction_path, encoding="utf-8"))
relative_dependencies = [
    "go.mod", "go.sum",
    "scripts/qa/macos-client-smoke.sh",
    "scripts/qa/macos-root-source-stage.py",
    "scripts/qa/macos-hosts-owned-block.py",
    "scripts/qa/linux-fake-ai-upstream.py",
    "scripts/qa/macos-routing-watchdog.py",
    "scripts/qa/verify-macos-routing-watchdog.py",
    "scripts/qa/macos-dashboard-enrollment.py",
    "scripts/qa/macos-native-curl-probe.py",
    "scripts/qa/macos-chrome-profiles.py",
    "scripts/qa/linux-extension-native-smoke.sh",
    "scripts/qa/macos-chrome-extension-install.py",
    "scripts/qa/linux-extension-cdp.py",
    "scripts/qa/macos-proxy-env-probe.py",
    "scripts/qa/test_macos_hosts_owned_block.py",
    "scripts/qa/macos-safari-webdriver.py",
    "scripts/qa/linux-client-traffic.py",
    "scripts/qa/linux-client-policy-phases.py",
    "scripts/qa/linux-client-role-routing-phases.py",
    "internal/detection/rules/builtin/testdata/managed-rule-corpus.json",
    "deployments/macos/uninstall.sh",
]
dependencies = {}
for relative in relative_dependencies:
    path = os.path.join(source_root, relative)
    descriptor = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
    try:
        view = os.fstat(descriptor)
        if (not stat.S_ISREG(view.st_mode) or view.st_uid != 0 or view.st_gid != 0 or
                stat.S_IMODE(view.st_mode) not in {0o444, 0o555} or view.st_nlink != 1):
            raise SystemExit(f"immutable dependency metadata is unsafe: {relative}")
        digest = hashlib.sha256()
        while True:
            chunk = os.read(descriptor, 65536)
            if not chunk:
                break
            digest.update(chunk)
        after = os.fstat(descriptor)
    finally:
        os.close(descriptor)
    identity = lambda item: (
        item.st_dev, item.st_ino, item.st_mode, item.st_nlink, item.st_uid,
        item.st_gid, item.st_size, item.st_mtime_ns, item.st_ctime_ns,
    )
    if identity(view) != identity(after):
        raise SystemExit(f"immutable dependency changed while hashing: {relative}")
    dependencies[relative] = digest.hexdigest()
if dependencies["scripts/qa/macos-client-smoke.sh"] != smoke_sha256:
    raise SystemExit("staged smoke source differs from the running committed source")
source_descriptor = os.open(
    source_root,
    os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW,
)
try:
    source_view = os.fstat(source_descriptor)
finally:
    os.close(source_descriptor)
if ((str(source_view.st_dev), str(source_view.st_ino)) != (source_dev, source_ino) or
        source_view.st_uid != 0 or source_view.st_gid != 0 or
        stat.S_IMODE(source_view.st_mode) != 0o555):
    raise SystemExit("committed source root identity changed while binding evidence")
payload = {
    "ok": True,
    "qualification_contract": "macos_committed_source_gateway_v1",
    "source_commit": source_commit,
    "source_archive_sha256": archive_sha256,
    "source_file_count": int(raw_count),
    "source_inventory_sha256": inventory_sha256,
    "go_mod_version": go_mod_version,
    "compiler_go_version": compiler_version,
    "gateway_sha256": gateway_sha256,
    "running_smoke_sha256": smoke_sha256,
    "running_smoke_device": smoke_dev,
    "running_smoke_inode": smoke_ino,
    "source_tree_device": source_dev,
    "source_tree_inode": source_ino,
    "executed_dependency_sha256": dependencies,
    "root_owned_read_only_source_tree": True,
    "recursive_extended_acl_removal_applied": True,
    "source_root_extended_acl_absent": True,
    "gateway_built_from_immutable_tree": True,
    "gateway_root_staged_before_execution": True,
}
expected_extraction = {
    "source_commit": source_commit,
    "source_archive_sha256": archive_sha256,
    "source_file_count": int(raw_count),
    "source_inventory_sha256": inventory_sha256,
    "source_tree_device": source_dev,
    "source_tree_inode": source_ino,
}
if any(extraction.get(key) != value for key, value in expected_extraction.items()):
    raise SystemExit("source extraction and gateway evidence differ")
if any(re.fullmatch(r"[0-9a-f]{64}", value) is None for value in
       (archive_sha256, inventory_sha256, gateway_sha256, smoke_sha256)):
    raise SystemExit("source/gateway evidence hash is invalid")
descriptor = os.open(output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
    json.dump(payload, stream, indent=2, sort_keys=True)
    stream.write("\n")
PY
  assert_running_smoke_source_exact || \
    die 'running native harness changed while staging committed execution inputs'
}

assert_root_gateway_identity() {
  assert_root_stage_identity
  [[ -x "$gateway_binary" && "$gateway_binary" == "$root_gateway_binary" && \
    "$(/usr/bin/sudo -n /usr/bin/stat -f '%u:%g:%Lp:%l' "$gateway_binary" 2>/dev/null)" == \
    '0:0:555:1' && \
    "$(/usr/bin/sudo -n /usr/bin/shasum -a 256 "$gateway_binary" | awk '{print $1}')" == \
    "$root_gateway_sha256" ]] && assert_root_object_acl_free "$gateway_binary"
}

remove_root_stage() {
  ((root_stage_owned == 1)) || return 0
  assert_running_smoke_source_exact || return 1
  assert_root_object_acl_free "$root_stage_dir" || return 1
  if [[ -n "$root_source_dir" ]]; then
    assert_root_object_acl_free "$root_source_dir" || return 1
  fi
  /usr/bin/sudo -n /usr/bin/python3 -I - "$root_stage_dir" \
    "$root_stage_dev" "$root_stage_ino" <<'PY'
import os
import re
import stat
import sys

path, raw_dev, raw_ino = sys.argv[1:]
if re.fullmatch(r"/private/var/tmp/wcf-macos-smoke\.[A-Za-z0-9]{6,}", path) is None:
    raise SystemExit("refusing unsafe root-stage cleanup path")
expected_identity = (int(raw_dev), int(raw_ino))
expected = {
    "candidate.pkg": 0o444,
    "extension.zip": 0o444,
    "hosts-helper.py": 0o500,
    "upstream-helper.py": 0o500,
    "routing-watchdog.py": 0o555,
    "upstream.crt": 0o444,
    "upstream.key": 0o400,
    "upstream-hits.jsonl": 0o644,
    "source.tar": 0o444,
    "root-source-stage.py": 0o500,
    "enrollment-smoke-gateway": 0o555,
}
source_name = "source"

visited = [0]
def remove_source_tree(parent_fd, name):
    tree = os.open(
        name,
        os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK,
        dir_fd=parent_fd,
    )
    try:
        root = os.fstat(tree)
        if (not stat.S_ISDIR(root.st_mode) or root.st_uid != 0 or root.st_gid != 0 or
                stat.S_IMODE(root.st_mode) not in {0o555, 0o700}):
            raise SystemExit("refusing unsafe committed source directory during cleanup")
        names = os.listdir(tree)
        if len(names) != len(set(names)):
            raise SystemExit("refusing duplicate committed source directory entries")
        for child in names:
            if not child or child in {".", ".."} or "/" in child or "\\" in child:
                raise SystemExit("refusing unsafe committed source leaf")
            visited[0] += 1
            if visited[0] > 100_000:
                raise SystemExit("committed source cleanup inventory exceeds its bound")
            view = os.stat(child, dir_fd=tree, follow_symlinks=False)
            if stat.S_ISDIR(view.st_mode):
                remove_source_tree(tree, child)
            elif (stat.S_ISREG(view.st_mode) and view.st_uid == 0 and view.st_gid == 0 and
                  view.st_nlink == 1 and stat.S_IMODE(view.st_mode) in {0o444, 0o555, 0o600}):
                os.unlink(child, dir_fd=tree)
            else:
                raise SystemExit("refusing unsafe committed source object during cleanup")
        os.fsync(tree)
    finally:
        os.close(tree)
    linked = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
    if ((linked.st_dev, linked.st_ino) != (root.st_dev, root.st_ino) or
            not stat.S_ISDIR(linked.st_mode)):
        raise SystemExit("committed source directory identity changed during cleanup")
    os.rmdir(name, dir_fd=parent_fd)

directory = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW)
try:
    before = os.fstat(directory)
    if (before.st_dev, before.st_ino) != expected_identity or before.st_uid != 0 or \
            before.st_gid != 0 or stat.S_IMODE(before.st_mode) not in {0o700, 0o711}:
        raise SystemExit("refusing changed root-stage directory")
    names = os.listdir(directory)
    if len(names) != len(set(names)) or any(
            name not in expected and name != source_name for name in names):
        raise SystemExit("refusing root-stage directory with unexpected entries")
    for name in names:
        view = os.stat(name, dir_fd=directory, follow_symlinks=False)
        if name == source_name:
            if (not stat.S_ISDIR(view.st_mode) or view.st_uid != 0 or view.st_gid != 0 or
                    stat.S_IMODE(view.st_mode) not in {0o555, 0o700}):
                raise SystemExit("refusing changed committed source tree")
            continue
        if not stat.S_ISREG(view.st_mode) or view.st_uid != 0 or view.st_gid != 0 or \
                view.st_nlink != 1 or stat.S_IMODE(view.st_mode) != expected[name]:
            raise SystemExit("refusing changed root-stage file")
    if source_name in names:
        remove_source_tree(directory, source_name)
    for name in names:
        if name != source_name:
            os.unlink(name, dir_fd=directory)
    os.fsync(directory)
finally:
    os.close(directory)
linked = os.lstat(path)
if (linked.st_dev, linked.st_ino) != expected_identity:
    raise SystemExit("root-stage path identity changed during cleanup")
os.rmdir(path)
PY
  root_stage_owned=0
  root_stage_dir=""
  root_stage_dev=""
  root_stage_ino=""
  root_package=""
  root_package_sha256=""
  root_source_archive=""
  root_source_archive_sha256=""
  root_source_helper=""
  root_source_dir=""
  root_source_dev=""
  root_source_ino=""
  root_gateway_binary=""
  root_gateway_sha256=""
  root_upstream_cert=""
  root_upstream_cert_sha256=""
  root_upstream_key=""
  root_upstream_key_sha256=""
  root_upstream_hits=""
  root_upstream_hits_dev=""
  root_upstream_hits_ino=""
}

wait_for_install_reconciliation() {
  local operation="$1"
  local deadline=$((SECONDS + 15))
  until assert_reconciled_install_transaction; do
    if ((SECONDS >= deadline)); then
      printf 'macos-client-smoke: timed out waiting for package lifecycle receipt reconciliation (%s)\n' \
        "$operation" >&2
      return 1
    fi
    sleep 1
  done
}

install_exact_package_with_lifecycle_evidence() {
  local installer_log="$1"
  local lifecycle_evidence="$2"
  local operation="$3"
  local observer_evidence="$evidence_dir/install-observer-$operation.json"
  local installer_status=0
  local observer_status=0
  local installer_started=0
  local installer_finished=0
  local system_installer_log="$evidence_dir/installer-system-$operation.log"
  local install_log_device=""
  local install_log_inode=""
  local install_log_size=""
  local current_install_log_device=""
  local current_install_log_inode=""
  local current_install_log_size=""
  local install_log_delta=""
  if /usr/bin/sudo -n /bin/test -f /var/log/install.log &&
     ! /usr/bin/sudo -n /bin/test -L /var/log/install.log; then
    read -r install_log_device install_log_inode install_log_size < <(
      /usr/bin/sudo -n /usr/bin/stat -f '%d %i %z' /var/log/install.log 2>/dev/null || true
    )
  fi
  [[ -n "$root_package" && "$package" == "$root_package" ]] || \
    die 'package installation attempted outside the immutable root stage'
  assert_root_stage_identity
  [[ "$(/usr/bin/sudo -n /usr/bin/stat -f '%u:%g:%Lp:%l' "$root_package" 2>/dev/null)" == \
    '0:0:444:1' ]] || die 'root-staged package metadata changed before installation'
  [[ "$(/usr/bin/sudo -n /usr/bin/shasum -a 256 "$root_package" | awk '{print $1}')" == \
    "$root_package_sha256" ]] || die 'root-staged package hash changed before installation'
  install_transaction_monitor_control="$work_dir/install-transaction-$operation.control"
  mkdir -m 700 "$install_transaction_monitor_control" || return 1
  capture_install_transaction "$lifecycle_evidence" "$operation" "$install_transaction_monitor_control" &
  install_transaction_monitor_pid=$!
  while [[ ! -f "$install_transaction_monitor_control/ready" ]]; do
    if ! kill -0 "$install_transaction_monitor_pid" >/dev/null 2>&1; then
      stop_install_transaction_monitor || observer_status=$?
      record_install_observer "$observer_evidence" "$operation" observer_failed 0 0 -1 "$observer_status" false || true
      return 1
    fi
    sleep 0.05
  done
  installer_started="$(date +%s)"
  if [[ "${WCF_MACOS_BACKGROUND_QA:-0}" == 1 ]]; then
    [[ "${WCF_MACOS_SMOKE_ALLOW_ADHOC:-0}" == 1 && "$(id -un)" == webcook-runner ]] ||
      die 'background installation requires the dedicated ad-hoc QA account'
    assert_root_source_identity || die 'immutable installer handoff source changed'
    /usr/bin/sudo -n /usr/bin/python3 -I \
      "$root_source_dir/scripts/qa/macos-install-owner-request.py" \
      --package "$root_package" --package-sha256 "$root_package_sha256" \
      --expected-version "$expected_version" >"$installer_log" 2>&1 || installer_status=$?
  else
    /usr/bin/sudo -n /usr/sbin/installer -verboseR -dumplog \
      -pkg "$root_package" -target / >"$installer_log" 2>&1 || installer_status=$?
  fi
  installer_finished="$(date +%s)"
  if ((installer_status == 0)); then
    package_installed=1
  fi
  stop_install_transaction_monitor || observer_status=$?
  if ((installer_status != 0)); then
    : >"$system_installer_log"
    if [[ "$install_log_size" =~ ^[0-9]+$ ]]; then
      read -r current_install_log_device current_install_log_inode current_install_log_size < <(
        /usr/bin/sudo -n /usr/bin/stat -f '%d %i %z' /var/log/install.log 2>/dev/null || true
      )
      if [[ "$current_install_log_device" == "$install_log_device" &&
            "$current_install_log_inode" == "$install_log_inode" &&
            "$current_install_log_size" =~ ^[0-9]+$ &&
            "$current_install_log_size" -ge "$install_log_size" ]]; then
        install_log_delta=$((current_install_log_size - install_log_size))
        if ((install_log_delta > 1048576)); then
          printf 'installer system log delta exceeded 1 MiB; retaining its bounded tail\n' \
            >>"$system_installer_log"
          /usr/bin/sudo -n /usr/bin/tail -c 1048576 /var/log/install.log \
            >>"$system_installer_log" 2>&1 || true
        elif ((install_log_delta > 0)); then
          /usr/bin/sudo -n /usr/bin/tail -c "+$((install_log_size + 1))" \
            /var/log/install.log >"$system_installer_log" 2>&1 || true
        else
          printf 'installer system log did not publish a new entry before capture\n' \
            >"$system_installer_log"
        fi
      else
        printf 'installer system log rotated or changed identity before capture\n' \
          >"$system_installer_log"
      fi
    else
      printf 'installer system log identity was unavailable before installation\n' \
        >"$system_installer_log"
    fi
    record_install_observer "$observer_evidence" "$operation" installer_failed \
      "$installer_started" "$installer_finished" "$installer_status" "$observer_status" false || true
    return "$installer_status"
  fi
  if ((observer_status != 0)); then
    record_install_observer "$observer_evidence" "$operation" marker_missing \
      "$installer_started" "$installer_finished" 0 "$observer_status" false || true
    return 1
  fi
  if ! wait_for_install_reconciliation "$operation"; then
    record_install_observer "$observer_evidence" "$operation" reconciliation_failed \
      "$installer_started" "$installer_finished" 0 0 false || true
    return 1
  fi
  record_install_observer "$observer_evidence" "$operation" complete \
    "$installer_started" "$installer_finished" 0 0 true
}

force_pristine_routing() {
  # A captured snapshot is not proof that the host belongs to this harness.
  # Only mutate routing after the pristine-state preflight has accepted it.
  ((routing_snapshot_accepted == 1)) || return 0
  [[ -f "$routing_before" ]] || return 0
  /usr/bin/python3 - "$routing_before" <<'PY' || return 1
import json
import subprocess
import sys
with open(sys.argv[1], encoding="utf-8") as stream:
    state = json.load(stream)
failed = []
for service in state["services"]:
    name = service["name"]
    for args in (
        ("/usr/sbin/networksetup", "-setautoproxystate", name, "off"),
        ("/usr/sbin/networksetup", "-setwebproxystate", name, "off"),
        ("/usr/sbin/networksetup", "-setsecurewebproxystate", name, "off"),
        ("/usr/sbin/networksetup", "-setsocksfirewallproxystate", name, "off"),
    ):
        completed = subprocess.run(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
        if completed.returncode:
            completed = subprocess.run(("/usr/bin/sudo", "-n") + args, stdout=subprocess.DEVNULL,
                                       stderr=subprocess.DEVNULL, check=False)
        if completed.returncode:
            failed.append(" ".join(args[:2]) + ":" + name)
for name in state["environment"]:
    completed = subprocess.run(("/bin/launchctl", "unsetenv", name), stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL, check=False)
    if completed.returncode:
        failed.append("launchctl unsetenv:" + name)
if failed:
    raise SystemExit("; ".join(failed))
PY
}

assert_effective_routing_restored() {
  python3 - "$routing_before" "$routing_after" "$pac_url" <<'PY'
import json
import re
import sys
before = json.load(open(sys.argv[1], encoding="utf-8"))
after = json.load(open(sys.argv[2], encoding="utf-8"))
assert before["environment"] == after["environment"]
assert [s["name"] for s in before["services"]] == [s["name"] for s in after["services"]]
for old, new in zip(before["services"], after["services"]):
    for kind in ("http", "https", "socks"):
        assert old[kind] == new[kind], f"{old['name']} {kind} proxy changed"
    assert re.search(r"(?m)^Enabled: No$", old["auto"])
    assert re.search(r"(?m)^Enabled: No$", new["auto"])
    def pac_url(value):
        match = re.search(r"(?m)^URL: (.*)$", value)
        result = match.group(1).strip() if match else ""
        return "" if result == "(null)" else result
    old_url, new_url = pac_url(old["auto"]), pac_url(new["auto"])
    assert new_url == old_url or (old_url == "" and new_url == sys.argv[3]), \
        f"{old['name']} retained unexpected PAC metadata: {new_url!r}"
PY
}

start_sudo_keepalive() {
  [[ -z "$sudo_keepalive_pid" ]] || die 'sudo keepalive is already active'
  /usr/bin/python3 - "$$" /usr/bin/sudo "$sudo_keepalive_failed" \
    >/dev/null 2>&1 <<'PY' &
import os
import signal
import subprocess
import sys
import time

parent_pid = int(sys.argv[1])
sudo = sys.argv[2]
failure_path = sys.argv[3]
stopping = False

def stop(_signal, _frame):
    global stopping
    stopping = True

for signal_number in (signal.SIGHUP, signal.SIGINT, signal.SIGTERM):
    signal.signal(signal_number, stop)

while not stopping:
    for _ in range(20):
        if stopping:
            break
        time.sleep(1)
    if stopping:
        break
    try:
        os.kill(parent_pid, 0)
        completed = subprocess.run(
            [sudo, "-n", "/usr/bin/true"], stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            timeout=10, check=False,
        )
        if completed.returncode == 0:
            continue
    except (OSError, subprocess.TimeoutExpired):
        pass
    try:
        descriptor = os.open(failure_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        os.close(descriptor)
    except FileExistsError:
        pass
    raise SystemExit(1)
PY
  sudo_keepalive_pid=$!
}

stop_sudo_keepalive() {
  if [[ -n "$sudo_keepalive_pid" ]]; then
    kill -TERM "$sudo_keepalive_pid" >/dev/null 2>&1 || true
    wait "$sudo_keepalive_pid" >/dev/null 2>&1 || true
    sudo_keepalive_pid=""
  fi
}

remove_owned_hosts_block() {
  /usr/bin/sudo -n /usr/bin/python3 -I "$hosts_helper" remove --path /etc/hosts \
    --token "$hosts_token" --require-root-owner "${hosts_entry_args[@]}"
}

capture_hosts_baseline() {
  cp /etc/hosts "$hosts_before"
  chmod 0600 "$hosts_before"
  hosts_baseline_sha256="$(shasum -a 256 "$hosts_before" | awk '{print $1}')"
  [[ "$hosts_baseline_sha256" =~ ^[0-9a-f]{64}$ ]] || die 'could not identify the /etc/hosts baseline'
  if grep -Eq '(^|[[:space:]])(claude\.ai|unlisted-ai\.test|excluded-ai\.test|secure\.example\.test|wcf-http\.api\.cohere\.ai|wcf-operator-probe\.(openai|chatgpt|oaistatic|oaiusercontent)\.com)([[:space:]]|$)' \
    "$hosts_before"; then
    die 'deterministic smoke hostnames already exist in /etc/hosts'
  fi
}

assert_managed_preferences_parent_protected() {
  local protected_identity
  protected_identity="$(/usr/bin/python3 - "$managed_preferences_dir" <<'PY'
import os
import stat
import subprocess
import sys

path = sys.argv[1]
descriptor = os.open(
    path,
    os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK,
)
try:
    before = os.fstat(descriptor)
    if (not stat.S_ISDIR(before.st_mode) or before.st_uid != 0 or before.st_gid != 0 or
            stat.S_IMODE(before.st_mode) != 0o755):
        raise SystemExit("managed preferences parent is not the exact root-owned 0755 directory")
    completed = subprocess.run(
        ["/bin/ls", "-lde", "--", path],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        env={"LANG": "C", "LC_ALL": "C", "PATH": "/usr/bin:/bin"},
        timeout=3,
        check=False,
    )
    if completed.returncode != 0 or len(completed.stdout) > 32 * 1024:
        raise SystemExit("managed preferences parent ACL inspection failed")
    try:
        first_line = completed.stdout.decode("utf-8", errors="strict").split("\n", 1)[0]
    except UnicodeDecodeError as error:
        raise SystemExit("managed preferences parent ACL output is invalid") from error
    fields = first_line.split()
    if len(fields) < 2 or len(fields[0]) < 10 or not fields[0].startswith("d"):
        raise SystemExit("managed preferences parent ACL output is invalid")
    if "+" in fields[0]:
        raise SystemExit("managed preferences parent has an extended ACL")
    if os.access(path, os.W_OK):
        raise SystemExit("managed preferences parent is writable by the signed-in user")
    after = os.fstat(descriptor)
    linked = os.lstat(path)
finally:
    os.close(descriptor)
identity = lambda item: (
    item.st_dev, item.st_ino, item.st_mode, item.st_nlink, item.st_uid, item.st_gid,
)
if identity(before) != identity(after) or identity(before) != identity(linked):
    raise SystemExit("managed preferences parent identity changed during protection probes")
print(f"{before.st_dev}:{before.st_ino}")
PY
)" || return 1
  [[ "$protected_identity" =~ ^([1-9][0-9]*):([1-9][0-9]*)$ ]] || return 1
  if ((managed_preferences_parent_identity_bound == 0)); then
    managed_preferences_dir_dev="${BASH_REMATCH[1]}"
    managed_preferences_dir_ino="${BASH_REMATCH[2]}"
    managed_preferences_parent_identity_bound=1
  else
    [[ "$protected_identity" == \
      "$managed_preferences_dir_dev:$managed_preferences_dir_ino" ]] || return 1
  fi
}

ensure_managed_preferences_directory() {
  if [[ ! -e "$managed_preferences_dir" && ! -L "$managed_preferences_dir" ]]; then
    managed_preferences_dir_created=1
    if ! /usr/bin/sudo -n /bin/mkdir -m 0755 "$managed_preferences_dir"; then
      die 'could not create the managed preferences fixture directory'
    fi
  fi
  assert_managed_preferences_parent_protected || \
    die 'managed preferences directory is not protected from the signed-in user'
}

create_managed_preferences_fixture() {
  local mode="$1"
  local variant="$2"
  local expected_sha256
  local created_record
  local created_sha256
  local created_dev
  local created_ino
  [[ "$mode" == 0600 || "$mode" == 0644 || "$mode" == 0666 ]] || \
    die 'managed preferences fixture mode is invalid'
  [[ "$variant" == full || "$variant" == binary-full || \
    "$variant" == tenant-only || "$variant" == app-only || \
    "$variant" == update-only || "$variant" == malformed-xml || \
    "$variant" == unknown-key || "$variant" == type-confused || \
    "$variant" == integer-zero-full || "$variant" == allow-true-full || \
    "$variant" == allow-one-full ]] || \
    die 'managed preferences fixture variant is invalid'
  ((managed_preferences_owned == 0)) || die 'managed preferences fixture is already owned'
  ensure_managed_preferences_directory
  expected_sha256="$(python3 - "$variant" "$managed_sensitive_patterns" <<'PY'
import hashlib
import os
import plistlib
import sys
variant, values_path = sys.argv[1:]
descriptor = os.open(values_path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
with os.fdopen(descriptor, encoding="utf-8") as stream:
    values_list = stream.read(4097).splitlines()
if len(values_list) != 12:
    raise SystemExit("managed preferences private values are invalid")
app_id, tenant_url = values_list[:2]
update_check = {
    "allow-true-full": True,
    "allow-one-full": 1,
    "integer-zero-full": 0,
}.get(variant, False)
values = {"UpdateCheck": update_check}
if variant in {"full", "binary-full", "integer-zero-full", "allow-true-full", "allow-one-full", "tenant-only", "malformed-xml", "unknown-key", "type-confused"}:
    values["TenantURL"] = tenant_url
if variant in {"full", "binary-full", "integer-zero-full", "allow-true-full", "allow-one-full", "app-only", "malformed-xml", "unknown-key", "type-confused"}:
    values["AppID"] = app_id
if variant == "unknown-key":
    values["UnsupportedManagedKey"] = "rejected"
elif variant == "type-confused":
    values["UpdateCheck"] = "false"
payload_format = plistlib.FMT_BINARY if variant == "binary-full" else plistlib.FMT_XML
payload = plistlib.dumps(values, fmt=payload_format, sort_keys=True)
if variant == "malformed-xml":
    payload = payload.removesuffix(b"</plist>\n")
print(hashlib.sha256(payload).hexdigest())
PY
)"
  [[ "$expected_sha256" =~ ^[0-9a-f]{64}$ ]] || \
    die 'managed preferences fixture has no canonical expected identity'
  managed_preferences_creation_inflight=1
  assert_running_smoke_source_exact || \
    die 'running native harness changed before managed-preferences fixture creation'
  if ! created_record="$(/usr/bin/sudo -n /usr/bin/python3 -I - "$managed_preferences_path" "$mode" \
    "$variant" "$managed_sensitive_patterns" <<'PY'
import hashlib
import os
import plistlib
import stat
import sys

path, raw_mode, variant, values_path = sys.argv[1:]
mode = int(raw_mode, 8)
values_descriptor = os.open(values_path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
with os.fdopen(values_descriptor, encoding="utf-8") as stream:
    values_list = stream.read(4097).splitlines()
if len(values_list) != 12:
    raise SystemExit("managed preferences private values are invalid")
app_id, tenant_url = values_list[:2]
update_check = {
    "allow-true-full": True,
    "allow-one-full": 1,
    "integer-zero-full": 0,
}.get(variant, False)
values = {"UpdateCheck": update_check}
if variant in {"full", "binary-full", "integer-zero-full", "allow-true-full", "allow-one-full", "tenant-only", "malformed-xml", "unknown-key", "type-confused"}:
    values["TenantURL"] = tenant_url
if variant in {"full", "binary-full", "integer-zero-full", "allow-true-full", "allow-one-full", "app-only", "malformed-xml", "unknown-key", "type-confused"}:
    values["AppID"] = app_id
if variant == "unknown-key":
    values["UnsupportedManagedKey"] = "rejected"
elif variant == "type-confused":
    values["UpdateCheck"] = "false"
payload_format = plistlib.FMT_BINARY if variant == "binary-full" else plistlib.FMT_XML
payload = plistlib.dumps(values, fmt=payload_format, sort_keys=True)
if variant == "malformed-xml":
    payload = payload.removesuffix(b"</plist>\n")
descriptor = -1
created_identity = None
try:
    descriptor = os.open(
        path,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW,
        mode,
    )
    view = os.fstat(descriptor)
    created_identity = (view.st_dev, view.st_ino)
    os.fchmod(descriptor, mode)
    os.fchown(descriptor, 0, 0)
    view = os.fstat(descriptor)
    if not stat.S_ISREG(view.st_mode) or view.st_uid != 0 or view.st_gid != 0 or \
            stat.S_IMODE(view.st_mode) != mode or view.st_nlink != 1:
        raise SystemExit("managed preferences fixture metadata is invalid")
    offset = 0
    while offset < len(payload):
        written = os.write(descriptor, payload[offset:])
        if written <= 0:
            raise OSError("managed preferences fixture write made no progress")
        offset += written
    os.fsync(descriptor)
except BaseException:
    if descriptor >= 0:
        os.close(descriptor)
        descriptor = -1
    if created_identity is not None:
        try:
            current = os.lstat(path)
            if (current.st_dev, current.st_ino) == created_identity:
                os.unlink(path)
        except FileNotFoundError:
            pass
    raise
if descriptor >= 0:
    os.close(descriptor)
print(hashlib.sha256(payload).hexdigest(), created_identity[0], created_identity[1])
PY
)"; then
    managed_preferences_creation_inflight=0
    managed_preferences_sha256=""
    managed_preferences_dev=""
    managed_preferences_ino=""
    managed_preferences_owned=0
    return 1
  fi
  managed_preferences_creation_inflight=0
  read -r created_sha256 created_dev created_ino <<<"$created_record"
  [[ "$created_sha256" == "$expected_sha256" ]] || \
    die 'managed preferences fixture content identity changed during creation'
  [[ "$created_dev" =~ ^[1-9][0-9]*$ && "$created_ino" =~ ^[1-9][0-9]*$ ]] || \
    die 'managed preferences fixture has no canonical creation identity'
  managed_preferences_sha256="$expected_sha256"
  managed_preferences_dev="$created_dev"
  managed_preferences_ino="$created_ino"
  managed_preferences_owned=1
}

remove_managed_preferences_fixture() {
  if ((managed_preferences_owned == 1)); then
    assert_managed_preferences_parent_protected || return 1
    assert_running_smoke_source_exact || return 1
    if ! /usr/bin/sudo -n /usr/bin/python3 -I - "$managed_preferences_path" \
      "$managed_preferences_sha256" "$managed_preferences_dev" \
      "$managed_preferences_ino" "$managed_preferences_dir_dev" \
      "$managed_preferences_dir_ino" <<'PY'
import hashlib
import os
import stat
import sys

path, expected, raw_dev, raw_ino, raw_parent_dev, raw_parent_ino = sys.argv[1:]
expected_identity = (int(raw_dev), int(raw_ino))
expected_parent_identity = (int(raw_parent_dev), int(raw_parent_ino))
parent, leaf = os.path.split(path)
try:
    directory = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW)
except FileNotFoundError:
    raise SystemExit(0)
try:
    parent_before = os.fstat(directory)
    if ((parent_before.st_dev, parent_before.st_ino) != expected_parent_identity or
            not stat.S_ISDIR(parent_before.st_mode) or parent_before.st_uid != 0 or
            parent_before.st_gid != 0 or stat.S_IMODE(parent_before.st_mode) != 0o755):
        raise SystemExit("refusing changed managed preferences parent directory")
    linked_parent = os.lstat(parent)
    if ((linked_parent.st_dev, linked_parent.st_ino) != expected_parent_identity or
            linked_parent.st_mode != parent_before.st_mode or
            linked_parent.st_uid != parent_before.st_uid or
            linked_parent.st_gid != parent_before.st_gid):
        raise SystemExit("managed preferences parent path identity changed")
    try:
        descriptor = os.open(
            leaf, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK,
            dir_fd=directory,
        )
    except FileNotFoundError:
        raise SystemExit(0)
    try:
        before = os.fstat(descriptor)
        if (before.st_dev, before.st_ino) != expected_identity:
            raise SystemExit("refusing to remove a replaced managed preferences fixture")
        if not stat.S_ISREG(before.st_mode) or before.st_uid != 0 or before.st_gid != 0 or \
                stat.S_IMODE(before.st_mode) not in {0o600, 0o644, 0o666} or before.st_nlink != 1 or \
                before.st_size <= 0 or before.st_size > 64 * 1024:
            raise SystemExit("refusing to remove an unowned managed preferences object")
        payload = b""
        while len(payload) < before.st_size:
            chunk = os.read(descriptor, before.st_size - len(payload))
            if not chunk:
                raise SystemExit("managed preferences fixture changed while reading")
            payload += chunk
        after = os.fstat(descriptor)
        identity = lambda item: (
            item.st_dev, item.st_ino, item.st_mode, item.st_nlink, item.st_uid,
            item.st_gid, item.st_size, item.st_mtime_ns, item.st_ctime_ns,
        )
        if identity(before) != identity(after) or hashlib.sha256(payload).hexdigest() != expected:
            raise SystemExit("refusing to remove a changed managed preferences fixture")
        linked = os.stat(leaf, dir_fd=directory, follow_symlinks=False)
        if linked.st_dev != before.st_dev or linked.st_ino != before.st_ino:
            raise SystemExit("managed preferences fixture path identity changed")
        parent_before_unlink = os.fstat(directory)
        linked_parent_before_unlink = os.lstat(parent)
        if ((parent_before_unlink.st_dev, parent_before_unlink.st_ino) != expected_parent_identity or
                (linked_parent_before_unlink.st_dev, linked_parent_before_unlink.st_ino) !=
                expected_parent_identity or parent_before_unlink.st_mode != parent_before.st_mode or
                linked_parent_before_unlink.st_mode != parent_before.st_mode):
            raise SystemExit("managed preferences parent changed before fixture unlink")
        os.unlink(leaf, dir_fd=directory)
        os.fsync(directory)
    finally:
        os.close(descriptor)
    parent_after = os.fstat(directory)
    linked_parent_after = os.lstat(parent)
    if ((parent_after.st_dev, parent_after.st_ino) != expected_parent_identity or
            (linked_parent_after.st_dev, linked_parent_after.st_ino) != expected_parent_identity or
            parent_after.st_mode != parent_before.st_mode or
            linked_parent_after.st_mode != parent_before.st_mode):
        raise SystemExit("managed preferences parent changed during fixture unlink")
finally:
    os.close(directory)
PY
    then
      return 1
    fi
    managed_preferences_owned=0
    managed_preferences_sha256=""
    managed_preferences_dev=""
    managed_preferences_ino=""
    managed_preferences_creation_inflight=0
  fi
  if ((managed_preferences_dir_created == 1)); then
    if [[ -e "$managed_preferences_dir" || -L "$managed_preferences_dir" ]]; then
      assert_managed_preferences_parent_protected || return 1
      assert_running_smoke_source_exact || return 1
      if ! /usr/bin/sudo -n /usr/bin/python3 -I - "$managed_preferences_dir" \
        "$managed_preferences_dir_dev" "$managed_preferences_dir_ino" <<'PY'
import os
import stat
import sys

path, raw_dev, raw_ino = sys.argv[1:]
expected = (int(raw_dev), int(raw_ino))
directory = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW)
try:
    view = os.fstat(directory)
    linked = os.lstat(path)
    if (not stat.S_ISDIR(view.st_mode) or stat.S_IMODE(view.st_mode) != 0o755 or
            view.st_uid != 0 or view.st_gid != 0 or
            (view.st_dev, view.st_ino) != expected or
            (linked.st_dev, linked.st_ino) != expected or linked.st_mode != view.st_mode):
        raise SystemExit("refusing to remove a replaced managed preferences directory")
    if os.listdir(directory):
        raise SystemExit("refusing to remove a non-empty managed preferences directory")
    os.rmdir(path)
finally:
    os.close(directory)
PY
      then
        return 1
      fi
    fi
    managed_preferences_dir_created=0
    managed_preferences_dir_dev=""
    managed_preferences_dir_ino=""
    managed_preferences_parent_identity_bound=0
  fi
  return 0
}

remove_upstream_fixture_trust() {
  ((upstream_fixture_trust_owned == 1)) || return 0
  assert_root_stage_identity || return 1
  [[ "$(shasum -a 256 "$root_upstream_cert" | awk '{print $1}')" == \
    "$root_upstream_cert_sha256" && "$upstream_fixture_sha256" =~ ^[0-9A-F]{64}$ ]] || return 1
  security remove-trusted-cert "$root_upstream_cert" || return 1
  security delete-certificate -Z "$upstream_fixture_sha256" "$login_keychain" || return 1
  if (keychain_has_owned_ca "$upstream_fixture_sha256" "$login_keychain"); then
    return 1
  else
    [[ $? == 1 ]] || return 1
  fi
  upstream_fixture_trust_owned=0
}

cleanup() {
  local original_status=$?
  local preserve_client_recovery="$dashboard_mutation_inflight"
  set +e
  if ! assert_running_smoke_source_exact; then
    cleanup_failed=1
    preserve_client_recovery=1
    printf '%s\n' \
      'macos-client-smoke: running harness source identity changed; destructive product cleanup is disabled' >&2
  fi
  if ((dashboard_mutation_inflight == 1)); then
    cleanup_failed=1
    printf '%s\n' \
      'macos-client-smoke: dashboard mutation completion is unproven; the watchdog will fail closed and destructive product cleanup is disabled' >&2
  fi
  if [[ -n "$install_transaction_monitor_pid" ]]; then
    stop_install_transaction_monitor cancel >/dev/null 2>&1 || true
  fi
  if [[ -n "$enrollment_pid" ]]; then
    kill "$enrollment_pid" >/dev/null 2>&1
    wait "$enrollment_pid" >/dev/null 2>&1
    enrollment_pid=""
  fi
  if [[ -n "$foreground_upgrade_pid" ]]; then
    kill "$foreground_upgrade_pid" >/dev/null 2>&1
    wait "$foreground_upgrade_pid" >/dev/null 2>&1
    foreground_upgrade_pid=""
  fi
  if [[ -n "$launcher_open_pid" ]]; then
    kill "$launcher_open_pid" >/dev/null 2>&1
    wait "$launcher_open_pid" >/dev/null 2>&1
    launcher_open_pid=""
  fi
  if ((managed_update_env_owned == 1)); then
    if launchctl unsetenv WCF_DISABLE_UPDATE_CHECK; then
      managed_update_env_owned=0
    else
      cleanup_failed=1
    fi
  fi
  if ! remove_managed_preferences_fixture; then
    cleanup_failed=1
    preserve_client_recovery=1
  fi
  if [[ -e "$managed_preferences_path" || -L "$managed_preferences_path" ]]; then
    cleanup_failed=1
    preserve_client_recovery=1
    printf 'macos-client-smoke: retained an unowned or interrupted managed preference domain for manual recovery: %s\n' \
      "$managed_preferences_path" >&2
  fi
  if install_lifecycle_recovery_present; then
    cleanup_failed=1
    preserve_client_recovery=1
    printf '%s\n' \
      'macos-client-smoke: retained the package lifecycle transaction, installed client, and broker recovery assets for exact retry' >&2
  elif ! remove_empty_install_transaction_root; then
    cleanup_failed=1
    preserve_client_recovery=1
    printf '%s\n' \
      'macos-client-smoke: could not safely remove the empty package lifecycle transaction root' >&2
  fi
  # The fixture watchdog needs the live client's PAC endpoint to verify its
  # shutdown. Disable routing through the owning client first, then finish the
  # watchdog before --remove can take that endpoint away. An unproven mutation
  # or shutdown must preserve recovery assets and retain emergency cleanup.
  if ((preserve_client_recovery == 0)) && [[ -n "$watchdog_pid" && -x "$installed_binary" ]] && \
      kill -0 "$watchdog_pid" >/dev/null 2>&1; then
    if ! (dashboard_post '/api/proxy-env' '{"enable":false}' &&
          wait_until 'routing disabled during cleanup' 45 routing_disabled); then
      cleanup_failed=1
      preserve_client_recovery=1
    elif ! finish_routing_watchdog cleanup-safe; then
      cleanup_failed=1
      preserve_client_recovery=1
    fi
  fi
  # Quiesce launchd KeepAlive before fixture teardown, so it cannot restart
  # the client and reactivate cached routing during cleanup. All preservation
  # guards above must continue to veto this mutation when proof is missing.
  if ((preserve_client_recovery == 0)) && [[ -x "$installed_binary" ]]; then
    if ! "$installed_binary" --remove >/dev/null 2>&1; then
      cleanup_failed=1
      preserve_client_recovery=1
    fi
  fi
  if [[ -n "$watchdog_pid" ]]; then
    if kill -0 "$watchdog_pid" >/dev/null 2>&1; then
      kill -TERM "$watchdog_pid" >/dev/null 2>&1
    fi
    wait "$watchdog_pid" >/dev/null 2>&1 || cleanup_failed=1
    watchdog_pid=""
  fi
  if [[ -n "$gateway_pid" ]]; then
    kill "$gateway_pid" >/dev/null 2>&1
    wait "$gateway_pid" >/dev/null 2>&1
    gateway_pid=""
  fi
  if [[ -n "$upstream_pid" ]]; then
    /usr/bin/sudo -n /bin/kill "$upstream_pid" >/dev/null 2>&1
    wait "$upstream_pid" >/dev/null 2>&1
    upstream_pid=""
  fi
  if [[ -n "$upstream_http_pid" ]]; then
    /usr/bin/sudo -n /bin/kill "$upstream_http_pid" >/dev/null 2>&1
    wait "$upstream_http_pid" >/dev/null 2>&1
    upstream_http_pid=""
  fi
  if [[ -n "$root_upstream_hits" && ! -e "$retained_upstream_hits" && \
    ! -L "$retained_upstream_hits" ]]; then
    retain_upstream_hits || cleanup_failed=1
  fi
  if ! remove_upstream_fixture_trust; then
    cleanup_failed=1
    preserve_client_recovery=1
  fi
  if ((preserve_client_recovery == 0)) && [[ -x "$installed_binary" ]]; then
    if ! "$installed_binary" --uninstall-cleanup >/dev/null 2>&1; then
      cleanup_failed=1
      preserve_client_recovery=1
    fi
    if ! "$installed_binary" --darwin-routing-broker-recover >/dev/null 2>&1 || \
       ! "$installed_binary" --darwin-routing-broker-probe >/dev/null 2>&1 || \
       ! /usr/bin/sudo -n /bin/test ! -e "$broker_journal" || \
       ! /usr/bin/sudo -n /bin/test ! -L "$broker_journal"; then
      cleanup_failed=1
      preserve_client_recovery=1
    fi
  fi
  if ((preserve_client_recovery == 0)) && [[ -x "$installed_uninstaller" ]]; then
    if ! "$installed_uninstaller" >/dev/null 2>&1; then
      cleanup_failed=1
      preserve_client_recovery=1
    else
      package_installed=0
    fi
  fi
  if ((preserve_client_recovery == 0)); then
    force_pristine_routing || cleanup_failed=1
  fi
  if ((hosts_changed == 1)) && [[ -f "$hosts_before" ]]; then
    if remove_owned_hosts_block >/dev/null 2>&1; then
      hosts_changed=0
    else
      cleanup_failed=1
    fi
  fi
  if ((preserve_client_recovery == 0)) && \
      { ((package_installed == 1)) || [[ -e "$installed_binary" || -L "$installed_link" || \
        -e "$broker_plist" || -e "$installed_mutator" || -e "$broker_socket" || \
        -e "$installed_launcher_app" || -L "$installed_launcher_app" ]]; }; then
    cleanup_failed=1
    preserve_client_recovery=1
  fi
  if ((preserve_client_recovery == 0)) && [[ -d "$wcf_dir" && ! -L "$wcf_dir" ]]; then
    rm -rf "$wcf_dir" >/dev/null 2>&1 || cleanup_failed=1
  fi
  [[ ! -e "$sudo_keepalive_failed" ]] || cleanup_failed=1
  if ((upstream_fixture_trust_owned == 0)); then
    remove_root_stage >/dev/null 2>&1 || cleanup_failed=1
  else
    cleanup_failed=1
    printf '%s\n' 'macos-client-smoke: retained exact upstream certificate assets for trust cleanup' >&2
  fi
  stop_sudo_keepalive
  if ((upstream_fixture_trust_owned == 0)); then
    rm -rf "$work_dir" >/dev/null 2>&1 || true
  fi
  if ((cleanup_failed == 1)); then
    if ((preserve_client_recovery == 1)); then
      printf 'macos-client-smoke: retained the installed client, broker recovery assets, uninstaller, and %s for cleanup retry\n' \
        "$wcf_dir" >&2
    fi
    printf 'macos-client-smoke: cleanup did not restore every owned resource; inspect %s\n' "$evidence_dir" >&2
    exit 1
  fi
  if ((original_status != 0 || main_complete != 1)); then
    if ((original_status == 0)); then
      original_status=1
    fi
    exit "$original_status"
  fi
}
trap cleanup EXIT
trap 'exit 130' HUP INT TERM
start_sudo_keepalive

wait_until() {
  local description="$1"
  local timeout_seconds="$2"
  shift 2
  local deadline=$((SECONDS + timeout_seconds))
  until "$@"; do
    ((SECONDS < deadline)) || die "timed out waiting for $description"
    sleep 1
  done
}

broker_pid() {
  launchctl print "$broker_target" 2>/dev/null | awk '/^[[:space:]]*pid = [0-9]+/ && !found {print $3; found=1}'
}

broker_ready() {
  local state="$work_dir/broker-state.txt"
  broker_readiness_stage=launchd_service
  launchctl print "$broker_target" >"$state" 2>&1 || return 1
  broker_readiness_stage=launchd_plist
  [[ "$(sed -n 's/^[[:space:]]*path = //p' "$state")" == "$broker_plist" ]] || return 1
  broker_readiness_stage=launchd_program
  [[ "$(sed -n 's/^[[:space:]]*program = //p' "$state")" == "$installed_binary" ]] || return 1
  local pid
  broker_readiness_stage=launchd_pid
  pid="$(sed -n 's/^[[:space:]]*pid = //p' "$state")"
  [[ "$pid" =~ ^[0-9]+$ ]] || return 1
  broker_readiness_stage=process_owner
  [[ "$(ps -p "$pid" -o uid= 2>/dev/null | tr -d ' ')" == 0 ]] || return 1
  broker_readiness_stage=process_executable
  [[ "$(/usr/bin/sudo -n /usr/sbin/lsof -a -p "$pid" -d txt -Fn 2>/dev/null | \
    sed -n 's/^n//p' | sed '\|^/usr/lib/dyld$|d')" == "$installed_binary" ]] || return 1
  broker_readiness_stage=socket_identity
  [[ -S "$broker_socket" && "$(stat -f '%u:%Lp' "$broker_socket" 2>/dev/null)" == "$(id -u):600" ]] || return 1
  broker_readiness_stage=ready
}

broker_journal_present() {
  /usr/bin/sudo -n /bin/test -f "$broker_journal" && \
    [[ "$(/usr/bin/sudo -n /usr/bin/stat -f '%u:%Lp' "$broker_journal" 2>/dev/null)" == '0:600' ]]
}

broker_journal_absent() {
  /usr/bin/sudo -n /bin/test ! -e "$broker_journal" && /usr/bin/sudo -n /bin/test ! -L "$broker_journal"
}

broker_active_journal_sha256() {
  assert_running_smoke_source_exact || return 1
  /usr/bin/sudo -n /usr/bin/python3 -I - "$broker_journal" <<'PY'
import hashlib
import json
import os
import re
import stat
import sys

path = sys.argv[1]
descriptor = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
try:
    before = os.fstat(descriptor)
    if (not stat.S_ISREG(before.st_mode) or before.st_uid != 0 or
            stat.S_IMODE(before.st_mode) != 0o600 or before.st_nlink != 1 or
            before.st_size <= 0 or before.st_size > 64 * 1024):
        raise SystemExit("protected routing journal metadata is invalid")
    chunks = []
    remaining = before.st_size
    while remaining:
        chunk = os.read(descriptor, remaining)
        if not chunk:
            raise SystemExit("protected routing journal changed while reading")
        chunks.append(chunk)
        remaining -= len(chunk)
    if os.read(descriptor, 1):
        raise SystemExit("protected routing journal grew while reading")
    after = os.fstat(descriptor)
finally:
    os.close(descriptor)
identity = lambda item: (
    item.st_dev, item.st_ino, item.st_mode, item.st_nlink, item.st_uid,
    item.st_gid, item.st_size, item.st_mtime_ns, item.st_ctime_ns,
)
if identity(before) != identity(after):
    raise SystemExit("protected routing journal identity changed while reading")
payload = b"".join(chunks)
journal = json.loads(payload)
if journal.get("phase") != "active" or not re.fullmatch(r"[0-9a-f]{32}", journal.get("session_id", "")):
    raise SystemExit("protected routing journal is not an active canonical session")
print(hashlib.sha256(payload).hexdigest())
PY
}

broker_clean_ready() {
  broker_ready && broker_journal_absent && \
    "$installed_binary" --darwin-routing-broker-probe >/dev/null 2>&1
}

gateway_ready() {
  curl --noproxy '*' -fsS --max-time 2 "$gateway_url/health" >/dev/null 2>&1
}

dashboard_status() {
  curl --noproxy '*' -fsS --max-time 3 -b "$cookie_jar" -c "$cookie_jar" \
    "$dashboard_url/api/status" >"$work_dir/status.json" 2>/dev/null
}

dashboard_unavailable() {
  ! curl --noproxy '*' -fsS --max-time 1 "$dashboard_url/api/health" >/dev/null 2>&1
}

client_profile_unlocked() {
  # Dashboard shutdown precedes routing cleanup and profile-lock release. Do
  # not launch the foreground fixture into that still-owned shutdown interval.
  python3 - "$wcf_dir/.client-instance.lock" <<'PROFILE_UNLOCKED' >/dev/null 2>&1
import fcntl
import os
import stat
import sys

descriptor = os.open(sys.argv[1], os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
try:
    info = os.fstat(descriptor)
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or \
            stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1:
        raise SystemExit(1)
    fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
    current = os.stat(sys.argv[1], follow_symlinks=False)
    if (info.st_dev, info.st_ino) != (current.st_dev, current.st_ino):
        raise SystemExit(1)
finally:
    os.close(descriptor)
PROFILE_UNLOCKED
}

managed_log_event_count() {
  local event="$1"
  local log_file="$wcf_dir/logs/wcf-client.err"
  if [[ ! -f "$log_file" || -L "$log_file" ]]; then
    printf '0\n'
    return 0
  fi
  awk -v event="$event" 'index($0, event) {count++} END {print count + 0}' "$log_file"
}

managed_log_event_count_greater_than() {
  local event="$1"
  local baseline="$2"
  [[ "$(managed_log_event_count "$event")" -gt "$baseline" ]]
}

managed_log_event_count_delta_is() {
  local event="$1"
  local baseline="$2"
  local delta="$3"
  [[ "$baseline" =~ ^[0-9]+$ && "$delta" =~ ^[0-9]+$ ]] || return 1
  [[ "$(managed_log_event_count "$event")" -eq $((baseline + delta)) ]]
}

policy_ready() {
  dashboard_status || return 1
  python3 - "$work_dir/status.json" <<'PY' >/dev/null 2>&1
import json, sys
s = json.load(open(sys.argv[1], encoding="utf-8"))
assert s["platform"] == "darwin" and s["enrolled"] and s["authenticated"]
assert s["policy_sync_ready"] and s["enforcement_on"]
PY
}

initial_gateway_policy_ready() {
  dashboard_status || return 1
  python3 - "$work_dir/status.json" "$expected_version" <<'PY' >/dev/null 2>&1
import json, sys
s = json.load(open(sys.argv[1], encoding="utf-8"))
assert s["platform"] == "darwin" and s["enrolled"] and s["authenticated"]
assert s["version"] == sys.argv[2] and s["policy_source"] == "gateway"
assert s["policy_sync_ready"] and s["enforcement_on"]
assert s["tls_inspect"] and not s["tls_trusted"] and not s["system_proxy_set"]
assert not s["enforcement_ready"] and not s["routing_partial"]
assert not s["tls_trust_cleanup_required"] and s["routing_state"] == "inactive"
PY
}

retain_initial_gateway_policy_failure() {
  dashboard_status || return 0
  python3 - "$work_dir/status.json" \
    "$evidence_dir/initial-gateway-policy-failure.json" <<'PY'
import json
import os
import sys

status = json.load(open(sys.argv[1], encoding="utf-8"))
allowed = (
    "platform", "version", "enrolled", "authenticated", "policy_sync_ready",
    "enforcement_on", "policy_source", "policy_sync_error", "tls_inspect",
    "tls_trusted", "system_proxy_set", "enforcement_ready", "routing_state",
    "routing_code", "routing_partial", "routing_busy", "routing_operation",
    "tls_trust_state", "tls_trust_cleanup_required",
)
payload = {
    "ok": False,
    "qualification_contract": "macos_initial_gateway_policy_failure_v1",
    "status": {key: status[key] for key in allowed if key in status},
}
descriptor = os.open(sys.argv[2], os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
    json.dump(payload, stream, indent=2, sort_keys=True)
    stream.write("\n")
PY
}

wait_for_initial_gateway_policy() {
  local deadline=$((SECONDS + 45))
  until initial_gateway_policy_ready; do
    if ((SECONDS >= deadline)); then
      retain_initial_gateway_policy_failure
      return 1
    fi
    sleep 1
  done
}

enforcement_ready() {
  dashboard_status || return 1
  python3 - "$work_dir/status.json" <<'PY' >/dev/null 2>&1
import json, sys
s = json.load(open(sys.argv[1], encoding="utf-8"))
assert s["enforcement_ready"] and s["system_proxy_set"] and s["tls_trusted"]
assert s["routing_state"] == "ready" and not s["routing_partial"] and not s["tls_trust_cleanup_required"]
PY
}

persisted_lkg_ready() {
  dashboard_status || return 1
  python3 - "$work_dir/status.json" <<'PY' >/dev/null 2>&1
import json, sys
s = json.load(open(sys.argv[1], encoding="utf-8"))
assert s["enforcement_ready"] and s["policy_sync_ready"]
assert s["policy_source"] == "persisted_lkg" and s.get("policy_sync_error")
PY
}

remote_policy_ready() {
  dashboard_status || return 1
  python3 - "$work_dir/status.json" <<'PY' >/dev/null 2>&1
import json, sys
s = json.load(open(sys.argv[1], encoding="utf-8"))
assert s["enforcement_ready"] and s["policy_sync_ready"]
assert s["policy_source"] == "gateway" and not s.get("policy_sync_error")
PY
}

routing_disabled() {
  dashboard_status || return 1
  python3 - "$work_dir/status.json" <<'PY' >/dev/null 2>&1
import json, sys
s = json.load(open(sys.argv[1], encoding="utf-8"))
assert not s["system_proxy_set"] and not s["tls_trusted"] and not s["tls_trust_cleanup_required"]
assert s["routing_state"] == "inactive" and not s["routing_partial"]
PY
}

routing_watchdog_ready() {
  [[ -n "$watchdog_pid" && -n "$watchdog_ready_file" && -s "$watchdog_ready_file" ]] &&
    kill -0 "$watchdog_pid" >/dev/null 2>&1
}

routing_watchdog_stopped() {
  [[ -z "$watchdog_pid" ]] || ! kill -0 "$watchdog_pid" >/dev/null 2>&1
}

start_routing_watchdog() {
  local label="$1"
  [[ -z "$watchdog_pid" ]] || die 'routing watchdog is already active'
  watchdog_sequence=$((watchdog_sequence + 1))
  watchdog_ready_file="$work_dir/routing-watchdog-$watchdog_sequence.ready"
  watchdog_finish_file="$work_dir/routing-watchdog-$watchdog_sequence.finish"
  watchdog_event_log="$evidence_dir/routing-watchdog-$watchdog_sequence-$label.jsonl"
  /usr/bin/python3 "$watchdog" \
    --parent-pid "$$" \
    --dashboard-url "$dashboard_url" \
    --gateway-url "$gateway_url" \
    --pac-url "$pac_url" \
    --proxy-url "$proxy_url" \
    --node-ca-path "$ca_cert" \
    --event-log "$watchdog_event_log" \
    --ready-file "$watchdog_ready_file" \
    --finish-file "$watchdog_finish_file" \
    --networksetup /usr/sbin/networksetup \
    --launchctl /bin/launchctl \
    --sudo /usr/bin/sudo \
    --node "$(command -v node)" \
    --proxy-env-probe "$proxy_env_probe" \
    --proxy-env-probe-url 'http://wcf-operator-probe.openai.com/wcf-operator-no-proxy/openai' \
    --proxy-env-probe-url 'http://wcf-operator-probe.chatgpt.com/wcf-operator-no-proxy/chatgpt' \
    --proxy-env-probe-url 'http://wcf-operator-probe.oaistatic.com/wcf-operator-no-proxy/oaistatic' \
    --proxy-env-probe-url 'http://wcf-operator-probe.oaiusercontent.com/wcf-operator-no-proxy/oaiusercontent' \
    >"$evidence_dir/routing-watchdog-$watchdog_sequence-$label.stdout.log" \
    2>"$evidence_dir/routing-watchdog-$watchdog_sequence-$label.stderr.log" &
  watchdog_pid=$!
}

finish_routing_watchdog() {
  local label="$1"
  local summary="$evidence_dir/routing-watchdog-$watchdog_sequence-$label-summary.json"
  if [[ -z "$watchdog_pid" || -z "$watchdog_finish_file" || -z "$watchdog_event_log" ]]; then
    printf 'macos-client-smoke: routing watchdog is not active\n' >&2
    return 1
  fi
  python3 - "$watchdog_finish_file" <<'PY' || return 1
import os, sys
descriptor = os.open(sys.argv[1], os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
with os.fdopen(descriptor, "wb") as stream:
    stream.write(b"finish\n")
PY
  # Return failures to cleanup instead of exiting before its emergency path.
  (wait_until 'routing watchdog authenticated shutdown' 10 routing_watchdog_stopped) || return 1
  if ! wait "$watchdog_pid"; then
    printf 'macos-client-smoke: routing watchdog reported an unsafe native PAC interval\n' >&2
    return 1
  fi
  if ! "$watchdog_verifier" \
    --event-log "$watchdog_event_log" \
    --summary "$summary" \
    --max-unsafe-seconds 20; then
    printf 'macos-client-smoke: routing watchdog evidence did not prove four-family DIRECT protection\n' >&2
    return 1
  fi
  watchdog_pid=""
  watchdog_summaries+=("$summary")
  watchdog_ready_file=""
  watchdog_finish_file=""
  watchdog_event_log=""
}

launchagent_pid() {
  launchctl print "$launch_target" 2>/dev/null | awk '/^[[:space:]]*pid = [0-9]+/ && !found {print $3; found=1}'
}

dashboard_response_code_is() {
  local expected="$1"
  python3 - "$work_dir/dashboard-post.json" "$expected" <<'PY' >/dev/null 2>&1
import json
import sys

with open(sys.argv[1], encoding="utf-8") as stream:
    response = json.load(stream)
if not isinstance(response, dict) or response.get("code") != sys.argv[2]:
    raise SystemExit(1)
PY
}

retain_dashboard_mutation_failure() {
  local path="$1"
  local http_status="$2"
  local attempts="$3"
  local timed_out="$4"
  python3 - "$work_dir/dashboard-post.json" \
    "$evidence_dir/dashboard-mutation-failure.json" \
    "$path" "$http_status" "$attempts" "$timed_out" <<'PY'
import json
import os
import re
import sys

response_path, output_path, path, http_status, attempts, timed_out = sys.argv[1:]
try:
    with open(response_path, encoding="utf-8") as stream:
        response = json.load(stream)
except (OSError, json.JSONDecodeError):
    response = {}
if not isinstance(response, dict):
    response = {}

def safe_code(key):
    value = response.get(key)
    if isinstance(value, str) and re.fullmatch(r"[a-z0-9_]{1,64}", value):
        return value
    return ""

payload = {
    "ok": False,
    "qualification_contract": "macos_dashboard_mutation_failure_v1",
    "path": path if path in ("/api/proxy-env", "/api/tls-inspect") else "redacted",
    "http_status": int(http_status),
    "attempts": int(attempts),
    "timed_out": timed_out == "true",
    "response": {
        "code": safe_code("code"),
        "routing_state": safe_code("routing_state"),
        "routing_code": safe_code("routing_code"),
        "tls_trust_state": safe_code("tls_trust_state"),
        "routing_partial": response.get("routing_partial")
        if isinstance(response.get("routing_partial"), bool) else None,
        "tls_trust_cleanup_required": response.get("tls_trust_cleanup_required")
        if isinstance(response.get("tls_trust_cleanup_required"), bool) else None,
    },
}
descriptor = os.open(output_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
    json.dump(payload, stream, indent=2, sort_keys=True)
    stream.write("\n")
PY
}

dashboard_post() {
  local path="$1"
  local body="$2"
  local code
  local curl_status
  local attempts=0
  local routing_retry_deadline=$((SECONDS + 45))
  # Each login-Keychain add/remove/delete mutation deliberately allows five
  # minutes for a person to review and answer macOS authorization UI. Removal
  # can require two such commands after three separately bounded 75-second
  # routing cleanup/recovery steps and native trust inspections. Keep the HTTP
  # client alive beyond the expected successful server bound. The explicit
  # successful response is the completion proof. If curl abandons a request,
  # even an idle status sample could race a handler that has not started yet,
  # so EXIT cleanup retains the installed recovery assets unconditionally
  # instead of racing that handler with removal or uninstall.
  # A background LaunchAgent can still be finishing its fail-safe startup
  # routing inspection after fresh gateway policy becomes visible. That
  # transaction deliberately rejects concurrent mutations with one exact 409
  # code. Retry only that documented transient conflict; every other response
  # remains fail-closed and is retained without error/detail or tenant values.
  while true; do
    # Health seeds the same CSRF cookie without inspecting native routing/trust.
    # The phase-specific status checks still verify those native postconditions.
    code="$(curl --noproxy '*' -fsS --max-time 3 -o /dev/null -w '%{http_code}' \
      -b "$cookie_jar" -c "$cookie_jar" "$dashboard_url/api/health" 2>/dev/null)" || {
      curl_status=$?
      die "dashboard health request failed while seeding CSRF state (curl status $curl_status, HTTP $code)"
    }
    local csrf
    csrf="$(awk '$6 == "wcf_csrf" {value=$7} END {print value}' "$cookie_jar")"
    [[ -n "$csrf" ]] || die 'dashboard did not issue a CSRF cookie'
    attempts=$((attempts + 1))
    dashboard_mutation_inflight=1
    if code="$(curl --noproxy '*' -sS --max-time 1440 -o "$work_dir/dashboard-post.json" -w '%{http_code}' \
      -b "$cookie_jar" -c "$cookie_jar" -H "X-WCF-CSRF: $csrf" \
      -H 'Content-Type: application/json' -X POST --data "$body" "$dashboard_url$path")"; then
      dashboard_mutation_inflight=0
    else
      curl_status=$?
      die "dashboard mutation $path transport failed with curl status $curl_status and server completion is unproven; retaining installed recovery assets"
    fi
    [[ "$code" == "200" ]] && break
    if [[ "$code" == "409" ]] && \
        dashboard_response_code_is 'routing_operation_in_progress'; then
      if ((SECONDS >= routing_retry_deadline)); then
        retain_dashboard_mutation_failure "$path" "$code" "$attempts" true
        die "dashboard mutation $path timed out waiting for the startup routing operation"
      fi
      sleep 1
      continue
    fi
    retain_dashboard_mutation_failure "$path" "$code" "$attempts" false
    die "dashboard mutation $path returned non-retryable HTTP $code"
  done
  python3 - "$work_dir/dashboard-post.json" <<'PY' >/dev/null
import json, sys
assert json.load(open(sys.argv[1], encoding="utf-8")).get("ok") is True
PY
}

reset_managed_preferences_client_phase() {
  local label="$1"
  local remove_stdout="$work_dir/managed-$label-remove.stdout.log"
  local remove_stderr="$work_dir/managed-$label-remove.stderr.log"
  local retained_stdout="$evidence_dir/managed-$label-remove-failure.stdout.log"
  local retained_stderr="$evidence_dir/managed-$label-remove-failure.stderr.log"
  if ! "$installed_binary" --remove >"$remove_stdout" 2>"$remove_stderr"; then
    assert_managed_pattern_file_absent "$label failed removal output" \
      "$managed_sensitive_patterns" "$remove_stdout" "$remove_stderr"
    /bin/cp "$remove_stdout" "$retained_stdout"
    /bin/cp "$remove_stderr" "$retained_stderr"
    /bin/chmod 0600 "$retained_stdout" "$retained_stderr"
    if [[ -s "$retained_stderr" ]]; then
      /bin/cat "$retained_stderr" >&2
    fi
    die "could not stop the managed-preferences $label LaunchAgent"
  fi
  assert_managed_literal_absent "$label removal managed read" managed_preferences_ignored \
    "$remove_stdout" "$remove_stderr"
  assert_managed_literal_absent "$label removal update disable" update_check_disabled \
    "$remove_stdout" "$remove_stderr"
  assert_managed_literal_absent "$label removal update enable" update_check_enabled \
    "$remove_stdout" "$remove_stderr"
  assert_managed_pattern_file_absent "$label removal output" \
    "$managed_sensitive_patterns" "$remove_stdout" "$remove_stderr" \
    "$wcf_dir/wcf-client.log" "$wcf_dir/logs/wcf-client.err" \
    "$wcf_dir/logs/wcf-client.log"
  wait_until "managed-preferences $label dashboard shutdown" 20 dashboard_unavailable
  ! launchctl print "$launch_target" >/dev/null 2>&1 || \
    die "managed-preferences $label LaunchAgent remained loaded"
  [[ ! -e "$launch_plist" && ! -L "$launch_plist" ]] || \
    die "managed-preferences $label LaunchAgent plist remained"
  remove_managed_preferences_fixture
  local routing_snapshot="$work_dir/managed-$label-routing.json"
  capture_routing "$routing_snapshot"
  python3 - "$routing_before" "$routing_snapshot" <<'PY'
import json, sys
before = json.load(open(sys.argv[1], encoding="utf-8"))
after = json.load(open(sys.argv[2], encoding="utf-8"))
if before != after:
    raise SystemExit("managed-preferences phase changed native routing or launchd CA environment")
PY
  [[ -z "$(security find-certificate -a -c 'WebCook Firewall CA' \
    /Library/Keychains/System.keychain 2>/dev/null)" ]] || \
    die "managed-preferences $label phase changed System Keychain trust"
  [[ -z "$(security find-certificate -a -c 'WebCook Firewall CA' \
    "$login_keychain" 2>/dev/null)" ]] || \
    die "managed-preferences $label phase changed login-Keychain trust"
  assert_managed_broker_clean "$label" stopped
  [[ -d "$wcf_dir" && ! -L "$wcf_dir" && \
    "$(stat -f '%u:%Lp' "$wcf_dir")" == "$(id -u):700" ]] || \
    die "managed-preferences $label profile directory is unsafe"
  rm -rf -- "$wcf_dir"
  [[ ! -e "$wcf_dir" && ! -L "$wcf_dir" ]] || \
    die "managed-preferences $label profile was not removed"
  rm -f -- "$cookie_jar"
}

managed_scan_sequence=0

assert_managed_pattern_file_absent() {
  local label="$1"
  local pattern_file="$2"
  shift 2
  local target
  local scan_output
  local scan_status
  (($# > 0)) || die "managed privacy scan $label has no targets"
  [[ -f "$pattern_file" && ! -L "$pattern_file" ]] || \
    die 'managed privacy pattern file changed identity'
  for target in "$@"; do
    [[ -f "$target" && ! -L "$target" ]] || \
      die "managed privacy scan $label target is missing or unsafe: $target"
  done
  managed_scan_sequence=$((managed_scan_sequence + 1))
  scan_output="$work_dir/managed-pattern-scan-$managed_scan_sequence.paths"
  set +e
  rg -a -lF -f "$pattern_file" -- "$@" >"$scan_output" 2>/dev/null
  scan_status=$?
  set -e
  case "$scan_status" in
    0)
      printf 'macos-client-smoke: managed privacy scan %s found retained values in:\n' "$label" >&2
      sed 's/^/  /' "$scan_output" >&2
      exit 1
      ;;
    1) ;;
    *) die "managed privacy scan $label failed with rg status $scan_status" ;;
  esac
}

assert_managed_literal_absent() {
  local label="$1"
  local literal="$2"
  shift 2
  local target
  local scan_status
  (($# > 0)) || die "managed literal scan $label has no targets"
  for target in "$@"; do
    [[ -f "$target" && ! -L "$target" ]] || \
      die "managed literal scan $label target is missing or unsafe: $target"
  done
  set +e
  rg -a -lF -- "$literal" "$@" >/dev/null 2>&1
  scan_status=$?
  set -e
  case "$scan_status" in
    0) die "managed literal scan $label found a forbidden event" ;;
    1) ;;
    *) die "managed literal scan $label failed with rg status $scan_status" ;;
  esac
}

assert_managed_patterns_absent_from_evidence() {
  local inventory="$work_dir/managed-evidence-inventory.txt"
  local matches="$work_dir/managed-evidence-value-paths.txt"
  local scan_status
  python3 - "$evidence_dir" "$inventory" <<'PY'
import os
import stat
import sys

root, output = sys.argv[1:]
paths = []
for current, directories, files in os.walk(root, topdown=True, followlinks=False):
    for name in directories:
        path = os.path.join(current, name)
        if os.path.islink(path) or not stat.S_ISDIR(os.lstat(path).st_mode):
            raise SystemExit("retained evidence contains an unsafe directory entry")
    for name in files:
        path = os.path.join(current, name)
        view = os.lstat(path)
        if stat.S_ISLNK(view.st_mode) or not stat.S_ISREG(view.st_mode):
            raise SystemExit("retained evidence contains an unsafe file entry")
        paths.append(path)
with open(output, "w", encoding="utf-8") as stream:
    for path in sorted(paths):
        stream.write(path + "\n")
PY
  [[ -s "$inventory" ]] || die 'retained evidence inventory is empty'
  set +e
  rg --no-ignore --hidden -a -lF -f "$managed_sensitive_patterns" -- "$evidence_dir" \
    >"$matches" 2>/dev/null
  scan_status=$?
  set -e
  case "$scan_status" in
    0)
      printf 'macos-client-smoke: managed enrollment value leaked into retained evidence:\n' >&2
      sed 's/^/  /' "$matches" >&2
      exit 1
      ;;
    1) ;;
    *) die "retained-evidence privacy scan failed with rg status $scan_status" ;;
  esac
}

# Preserve the first failed predicate before cleanup removes transient logs.
# A refused probe alone does not establish that native routing changed: the
# broker serializes maintenance requests through the same claim as active leases.
# Keep this assertion single-shot, including lease_busy and transport failures.
assert_managed_broker_clean() {
  local label="$1" phase="$2" stage=service_identity status=0
  local stdout="$work_dir/managed-$label-$phase-broker.stdout.log"
  local stderr="$work_dir/managed-$label-$phase-broker.stderr.log"
  if broker_ready; then
    stage=journal_absence
    if broker_journal_absent; then
      stage=probe
      if "$installed_binary" --darwin-routing-broker-probe >"$stdout" 2>"$stderr"; then
        return 0
      else
        status=$?
      fi
    fi
  else
    stage="${broker_readiness_stage:-service_identity}"
  fi
  python3 - "$label" "$phase" "$stage" "$status" "$stdout" "$stderr" \
    "$managed_sensitive_patterns" "$evidence_dir/managed-$label-$phase-broker-failure.json" <<'PYTHON' || true
import hashlib
import json
import os
import re
import stat
import sys

label, phase, stage, status, stdout, stderr, patterns, output = sys.argv[1:]
if not re.fullmatch(r"[a-z-]{1,64}", label) or phase not in {"live", "stopped"}:
    raise SystemExit("invalid managed broker diagnostic context")
if stage not in {"service_identity", "launchd_service", "launchd_plist", "launchd_program",
                 "launchd_pid", "process_owner", "process_executable", "socket_identity",
                 "journal_absence", "probe"}:
    raise SystemExit("invalid managed broker diagnostic predicate")

def read_private(path):
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        view = os.fstat(descriptor)
        if not stat.S_ISREG(view.st_mode) or view.st_uid != os.geteuid() or view.st_size > 65536:
            raise ValueError("unsafe diagnostic input")
        data = os.read(descriptor, 65537)
        if len(data) > 65536:
            raise ValueError("diagnostic input grew")
        return data
    finally:
        os.close(descriptor)

record = {"qualification_contract": "macos_managed_broker_failure_v1", "ok": False,
          "label": label, "phase": phase, "failed_predicate": stage,
          "probe_attempted": stage == "probe", "probe_exit": int(status) if stage == "probe" else None}
if stage == "probe":
    try:
        secrets = [value for value in read_private(patterns).splitlines() if value]
        if not secrets:
            raise ValueError("missing privacy patterns")
        for name, path in (("stdout", stdout), ("stderr", stderr)):
            raw = read_private(path)
            redacted = raw
            for value in sorted(secrets, key=len, reverse=True):
                redacted = redacted.replace(value, b"[REDACTED]")
            record[name] = {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
                            "redacted_text": redacted.decode("utf-8", errors="replace")}
        record["probe_output_available"] = True
    except (OSError, ValueError):
        record.pop("stdout", None)
        record.pop("stderr", None)
        record["probe_output_available"] = False
fd = os.open(output, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
with os.fdopen(fd, "w", encoding="utf-8") as stream:
    json.dump(record, stream, indent=2, sort_keys=True)
    stream.write("\n")
PYTHON
  die "managed-preferences $label $phase broker readiness failed at $stage"
}

assert_managed_preferences_live_isolation() {
  local label="$1"
  local routing_snapshot="$work_dir/managed-$label-live-routing.json"
  capture_routing "$routing_snapshot"
  python3 - "$routing_before" "$routing_snapshot" <<'PY'
import json, sys
before = json.load(open(sys.argv[1], encoding="utf-8"))
after = json.load(open(sys.argv[2], encoding="utf-8"))
if before != after:
    raise SystemExit("running managed-preferences phase changed native routing or launchd CA environment")
PY
  [[ -z "$(security find-certificate -a -c 'WebCook Firewall CA' \
    /Library/Keychains/System.keychain 2>/dev/null)" ]] || \
    die "managed-preferences $label phase changed System Keychain trust while running"
  [[ -z "$(security find-certificate -a -c 'WebCook Firewall CA' \
    "$login_keychain" 2>/dev/null)" ]] || \
    die "managed-preferences $label phase changed login-Keychain trust while running"
  assert_managed_broker_clean "$label" live
}

assert_managed_runtime_privacy() {
  local label="$1"
  local pid
  local process_snapshot="$work_dir/managed-$label-process.txt"
  local launchd_snapshot="$work_dir/managed-$label-launchd.txt"
  pid="$(launchagent_pid)"
  [[ "$pid" =~ ^[0-9]+$ ]] || die "managed-preferences $label LaunchAgent has no PID"
  ps -p "$pid" -o command= >"$process_snapshot" || \
    die "could not inspect the managed-preferences $label process command"
  launchctl print "$launch_target" >"$launchd_snapshot" || \
    die "could not inspect the managed-preferences $label launchd service"
  assert_managed_pattern_file_absent "$label process and launchd" "$managed_sensitive_patterns" \
    "$process_snapshot" "$launchd_snapshot" "$launch_plist"
  assert_managed_pattern_file_absent "$label status" "$managed_status_patterns" \
    "$work_dir/status.json"
}

start_managed_preferences_launchagent() {
  local label="$1"
  local phase_stdout="$2"
  local phase_stderr="$3"
  local retained_stdout="$evidence_dir/managed-$label-install-failure.stdout.log"
  local retained_stderr="$evidence_dir/managed-$label-install-failure.stderr.log"
  if "$installed_binary" --install >"$phase_stdout" 2>"$phase_stderr"; then
    return
  fi
  assert_managed_pattern_file_absent "$label failed startup output" \
    "$managed_sensitive_patterns" "$phase_stdout" "$phase_stderr"
  /bin/cp "$phase_stdout" "$retained_stdout"
  /bin/cp "$phase_stderr" "$retained_stderr"
  chmod 0600 "$retained_stdout" "$retained_stderr"
  if [[ -s "$phase_stderr" ]]; then
    printf 'macos-client-smoke: sanitized installed-client startup failure:\n' >&2
    sed 's/^/  /' "$phase_stderr" >&2
  fi
  die "could not start managed-preferences $label phase"
}

qualify_rejected_managed_preferences_phase() {
  local label="$1"
  local ignored_before
  local enabled_before
  local phase_stdout="$work_dir/managed-$label-install.stdout.log"
  local phase_stderr="$work_dir/managed-$label-install.stderr.log"
  local -a phase_logs
  ignored_before="$(managed_log_event_count managed_preferences_ignored)"
  enabled_before="$(managed_log_event_count update_check_enabled)"
  start_managed_preferences_launchagent "$label" "$phase_stdout" "$phase_stderr"
  wait_until "rejected managed-preferences $label LaunchAgent dashboard" 30 dashboard_status
  wait_until "rejected managed-preferences $label signal" 15 \
    managed_log_event_count_greater_than managed_preferences_ignored "$ignored_before"
  wait_until "rejected managed-preferences $label startup completion" 15 \
    managed_log_event_count_greater_than update_check_enabled "$enabled_before"
  managed_log_event_count_delta_is managed_preferences_ignored "$ignored_before" 1 || \
    die "rejected managed-preferences $label warning count is not exact"
  managed_log_event_count_delta_is update_check_enabled "$enabled_before" 1 || \
    die "rejected managed-preferences $label enabled-event count is not exact"
  [[ -f "$client_config" && ! -L "$client_config" && \
    "$(stat -f '%u:%Lp' "$client_config")" == "$(id -u):600" ]] || \
    die "rejected managed-preferences $label phase did not persist a private config"
  python3 - "$client_config" <<'PY'
import json, sys
config = json.load(open(sys.argv[1], encoding="utf-8"))
if config.get("tenant_url") or config.get("app_id") or config.get("mode"):
    raise SystemExit("rejected root-managed preference domain changed enrollment")
PY
  assert_managed_preferences_live_isolation "$label"
  assert_managed_runtime_privacy "$label"
  phase_logs=(
    "$phase_stdout"
    "$phase_stderr"
    "$wcf_dir/wcf-client.log"
    "$wcf_dir/logs/wcf-client.err"
    "$wcf_dir/logs/wcf-client.log"
  )
  local phase_log
  for phase_log in "${phase_logs[@]}"; do
    [[ -f "$phase_log" && ! -L "$phase_log" ]] || \
      die "rejected managed-preferences $label log is missing or unsafe: $phase_log"
  done
  rg -qF 'managed_preferences_ignored' "${phase_logs[@]}" || \
    die "rejected root-managed preference $label produced no generic signal"
  assert_managed_pattern_file_absent "$label logs" "$managed_sensitive_patterns" \
    "${phase_logs[@]}"
  assert_managed_literal_absent "$label update opt-out" update_check_disabled "${phase_logs[@]}"
  reset_managed_preferences_client_phase "$label"
}

seed_managed_preferences_existing_identity() {
  [[ ! -e "$wcf_dir" && ! -L "$wcf_dir" ]] || \
    die 'cannot seed managed-preferences provenance over an existing profile'
  /bin/mkdir -m 0700 "$wcf_dir"
  python3 - "$client_config" "$managed_sensitive_patterns" <<'PY'
import json
import os
import sys

with open(sys.argv[2], encoding="utf-8") as stream:
    values = stream.read(4097).splitlines()
if len(values) != 12:
    raise SystemExit("managed preferences private values are invalid")
payload = {
    "mode": "org",
    "tenant_url": values[2],
    "tenant_id": values[3],
    "app_id": values[4],
    "auth_token": values[5],
    "refresh_token": values[6],
    "email": values[7],
}
descriptor = os.open(
    sys.argv[1],
    os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW,
    0o600,
)
with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
    json.dump(payload, stream, separators=(",", ":"), sort_keys=True)
    stream.write("\n")
    stream.flush()
    os.fsync(stream.fileno())
PY
}

seed_managed_preferences_partial_identity() {
  local kind="$1"
  [[ "$kind" == matching-tenant || "$kind" == matching-app || \
    "$kind" == foreign-tenant || "$kind" == foreign-app || \
    "$kind" == credential-partial ]] || die 'managed partial-provenance fixture kind is invalid'
  [[ ! -e "$wcf_dir" && ! -L "$wcf_dir" ]] || \
    die 'cannot seed managed partial provenance over an existing profile'
  /bin/mkdir -m 0700 "$wcf_dir"
  python3 - "$client_config" "$managed_sensitive_patterns" "$kind" <<'PY'
import json
import os
import sys

path, values_path, kind = sys.argv[1:]
with open(values_path, encoding="utf-8") as stream:
    values = stream.read(4097).splitlines()
if len(values) != 12:
    raise SystemExit("managed preferences private values are invalid")
payload = {"mode": "org"}
if kind == "matching-tenant":
    payload["tenant_url"] = values[1]
elif kind == "matching-app":
    payload["app_id"] = values[0]
elif kind == "foreign-tenant":
    payload["tenant_url"] = values[9]
elif kind == "foreign-app":
    payload["app_id"] = values[10]
elif kind == "credential-partial":
    payload["app_id"] = values[10]
    payload["auth_token"] = values[11]
else:
    raise SystemExit("managed partial-provenance fixture kind is invalid")
descriptor = os.open(
    path,
    os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW,
    0o600,
)
with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
    json.dump(payload, stream, separators=(",", ":"), sort_keys=True)
    stream.write("\n")
    stream.flush()
    os.fsync(stream.fileno())
PY
}

qualify_managed_preferences_partial_provenance_phase() {
  local kind="$1"
  local disabled_before
  local phase_stdout="$work_dir/managed-$kind-install.stdout.log"
  local phase_stderr="$work_dir/managed-$kind-install.stderr.log"
  local -a phase_logs
  create_managed_preferences_fixture 0600 full
  seed_managed_preferences_partial_identity "$kind"
  disabled_before="$(managed_log_event_count update_check_disabled)"
  start_managed_preferences_launchagent "$kind" "$phase_stdout" "$phase_stderr"
  wait_until "managed partial-provenance $kind dashboard" 30 dashboard_status
  wait_until "managed partial-provenance $kind UpdateCheck opt-out" 15 \
    managed_log_event_count_greater_than update_check_disabled "$disabled_before"
  managed_log_event_count_delta_is update_check_disabled "$disabled_before" 1 || \
    die "managed partial-provenance $kind opt-out count is not exact"
  [[ -f "$client_config" && ! -L "$client_config" && \
    "$(stat -f '%u:%Lp' "$client_config")" == "$(id -u):600" ]] || \
    die "managed partial-provenance $kind config is missing or unsafe"
  python3 - "$client_config" "$managed_sensitive_patterns" "$kind" <<'PY'
import json
import sys

config_path, values_path, kind = sys.argv[1:]
config = json.load(open(config_path, encoding="utf-8"))
with open(values_path, encoding="utf-8") as stream:
    values = stream.read(4097).splitlines()
if len(values) != 12 or config.get("mode") != "org":
    raise SystemExit("managed partial-provenance fixture is invalid")
expected = {
    "matching-tenant": (values[1], values[0], ""),
    "matching-app": (values[1], values[0], ""),
    "foreign-tenant": (values[9], "", ""),
    "foreign-app": ("", values[10], ""),
    "credential-partial": ("", values[10], values[11]),
}
tenant_url, app_id, auth_token = expected[kind]
if config.get("tenant_url", "") != tenant_url or config.get("app_id", "") != app_id or \
        config.get("auth_token", "") != auth_token:
    raise SystemExit("managed partial target violated enrollment provenance")
if any(config.get(key) for key in ("tenant_id", "refresh_token", "email")):
    raise SystemExit("managed partial target invented credential identity")
PY
  python3 - "$work_dir/status.json" "$kind" <<'PY'
import json
import sys

status = json.load(open(sys.argv[1], encoding="utf-8"))
kind = sys.argv[2]
matching = kind in {"matching-tenant", "matching-app"}
credential = kind == "credential-partial"
if status.get("platform") != "darwin" or status.get("mode") != "org" or \
        status.get("enrolled") is not matching or status.get("authenticated") is not credential:
    raise SystemExit("managed partial-provenance runtime status is invalid")
if "app_id" in status:
    raise SystemExit("managed partial-provenance App ID entered dashboard status")
PY
  assert_managed_preferences_live_isolation "$kind"
  assert_managed_runtime_privacy "$kind"
  phase_logs=(
    "$phase_stdout"
    "$phase_stderr"
    "$wcf_dir/wcf-client.log"
    "$wcf_dir/logs/wcf-client.err"
    "$wcf_dir/logs/wcf-client.log"
  )
  local phase_log
  for phase_log in "${phase_logs[@]}"; do
    [[ -f "$phase_log" && ! -L "$phase_log" ]] || \
      die "managed partial-provenance $kind log is missing or unsafe: $phase_log"
  done
  assert_managed_literal_absent "$kind rejection" managed_preferences_ignored "${phase_logs[@]}"
  rg -qF 'update_check_disabled' "${phase_logs[@]}" || \
    die "managed partial-provenance $kind did not apply UpdateCheck=false"
  assert_managed_pattern_file_absent "$kind logs" "$managed_sensitive_patterns" \
    "${phase_logs[@]}"
  reset_managed_preferences_client_phase "$kind"
}

seed_managed_preferences_explicit_mode() {
  local mode="$1"
  [[ "$mode" == guest || "$mode" == selfserve ]] || \
    die 'managed explicit-mode fixture is invalid'
  [[ ! -e "$wcf_dir" && ! -L "$wcf_dir" ]] || \
    die 'cannot seed a managed explicit mode over an existing profile'
  /bin/mkdir -m 0700 "$wcf_dir"
  python3 - "$client_config" "$mode" <<'PY'
import json
import os
import sys

path, mode = sys.argv[1:]
if mode not in {"guest", "selfserve"}:
    raise SystemExit("managed explicit-mode fixture is invalid")
descriptor = os.open(
    path,
    os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW,
    0o600,
)
with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
    json.dump({"mode": mode}, stream, separators=(",", ":"), sort_keys=True)
    stream.write("\n")
    stream.flush()
    os.fsync(stream.fileno())
PY
}

retain_managed_startup_failure() {
  python3 - "$1" "$2" "$work_dir/status.json" \
    "$wcf_dir/logs/wcf-client.err" "$evidence_dir/managed-explicit-$1-startup-failure.json" <<'PY'
import datetime
import json
import os
import re
import stat
import sys

mode, baseline, status_path, log_path, output = sys.argv[1:]
if mode not in {"guest", "selfserve"} or not baseline.isdecimal():
    raise SystemExit("managed startup diagnostic arguments are invalid")

def bounded_read(path):
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        view = os.fstat(descriptor)
        if not stat.S_ISREG(view.st_mode) or view.st_uid != os.geteuid() or view.st_size > 1024 * 1024:
            raise ValueError("unsafe diagnostic input")
        payload = os.read(descriptor, 1024 * 1024 + 1)
        if len(payload) > 1024 * 1024:
            raise ValueError("diagnostic input grew")
        return payload.decode("utf-8")
    finally:
        os.close(descriptor)

payload = {
    "qualification_contract": "macos_managed_startup_failure_v1",
    "ok": False,
    "mode": mode,
    "expected_event": "update_check_disabled",
    "disabled_count_before": int(baseline),
    "captured_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
    "status_source": "last_successful_dashboard_read",
    "status": {},
    "events": [],
}
try:
    status = json.loads(bounded_read(status_path))
    if not isinstance(status, dict):
        raise ValueError("invalid status")
    for name in ("authenticated", "enrolled", "routing_busy", "routing_partial",
                 "system_proxy_set", "tls_trusted", "tls_trust_cleanup_required",
                 "enforcement_ready"):
        if isinstance(status.get(name), bool):
            payload["status"][name] = status[name]
    for name, allowed in {
        "mode": {"guest", "selfserve", "org"},
        "routing_state": {"inactive", "ready", "partial", "error", "deployment_blocked", "unsupported"},
        "routing_operation": {"", "activating_startup_routing", "reconciling_policy_routing"},
    }.items():
        value = status.get(name)
        if isinstance(value, str) and value in allowed:
            payload["status"][name] = value
    payload["status_available"] = True
except (OSError, ValueError, UnicodeError):
    payload["status_available"] = False

allowed_events = {
    "wcf_client_starting", "ca_trust_check_failed", "ca_trust_cleanup_marker_invalid",
    "ca_trust_ownership_invalid", "ca_trust_certificate_invalid",
    "managed_preferences_ignored", "update_check_disabled", "update_check_enabled",
    "proxy_listening", "dashboard_listening", "auto_proxy_setup_failed",
    "auto_proxy_enabled", "auto_proxy_skipped", "wcf_client_up", "shutting_down",
}
try:
    for line in bounded_read(log_path).splitlines():
        try:
            event = json.loads(line)
        except ValueError:
            # The native client currently uses slog's text handler. Parse only
            # its leading timestamp/level/message; never copy arbitrary fields.
            match = re.match(r'^time=(\S+) level=\S+ msg=(?:"([^"]*)"|(\S+))(?: |$)', line)
            if match is None:
                continue
            event = {"time": match[1], "msg": match[2] or match[3]}
        if not isinstance(event, dict) or not isinstance(event.get("msg"), str) or event["msg"] not in allowed_events:
            continue
        entry = {"event": event["msg"]}
        timestamp = event.get("time")
        if isinstance(timestamp, str) and re.fullmatch(r"[0-9T:.+Z-]{10,40}", timestamp):
            entry["time"] = timestamp
        payload["events"].append(entry)
    payload["events"] = payload["events"][-64:]
    payload["runtime_log_available"] = True
except (OSError, ValueError, UnicodeError, TypeError):
    payload["runtime_log_available"] = False

descriptor = os.open(output, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
    json.dump(payload, stream, indent=2, sort_keys=True)
    stream.write("\n")
PY
}

wait_for_managed_explicit_mode_opt_out() {
  local mode="$1"
  local baseline="$2"
  local deadline=$((SECONDS + 15))
  until managed_log_event_count_greater_than update_check_disabled "$baseline"; do
    if ((SECONDS >= deadline)); then
      retain_managed_startup_failure "$mode" "$baseline" || true
      die "timed out waiting for managed explicit-mode $mode UpdateCheck opt-out"
    fi
    sleep 1
  done
}

qualify_managed_preferences_explicit_mode_phase() {
  local mode="$1"
  local label="explicit-$mode"
  local disabled_before
  local phase_stdout="$work_dir/managed-$label-install.stdout.log"
  local phase_stderr="$work_dir/managed-$label-install.stderr.log"
  local -a phase_logs
  [[ "$mode" == guest || "$mode" == selfserve ]] || \
    die 'managed explicit-mode phase is invalid'
  create_managed_preferences_fixture 0600 full
  seed_managed_preferences_explicit_mode "$mode"
  disabled_before="$(managed_log_event_count update_check_disabled)"
  start_managed_preferences_launchagent "$label" "$phase_stdout" "$phase_stderr"
  wait_until "managed explicit-mode $mode dashboard" 30 dashboard_status
  wait_for_managed_explicit_mode_opt_out "$mode" "$disabled_before"
  managed_log_event_count_delta_is update_check_disabled "$disabled_before" 1 || \
    die "managed explicit-mode $mode opt-out count is not exact"
  [[ -f "$client_config" && ! -L "$client_config" && \
    "$(stat -f '%u:%Lp' "$client_config")" == "$(id -u):600" ]] || \
    die "managed explicit-mode $mode config is missing or unsafe"
  python3 - "$client_config" "$mode" <<'PY'
import json
import sys

config = json.load(open(sys.argv[1], encoding="utf-8"))
mode = sys.argv[2]
if config.get("mode") != mode:
    raise SystemExit("managed defaults changed the explicit local mode")
if any(config.get(key) for key in (
    "tenant_url", "tenant_id", "app_id", "auth_token", "refresh_token", "email"
)):
    raise SystemExit("managed defaults applied organization identity to an explicit local mode")
PY
  python3 - "$work_dir/status.json" "$mode" <<'PY'
import json
import sys

status = json.load(open(sys.argv[1], encoding="utf-8"))
mode = sys.argv[2]
if status.get("platform") != "darwin" or status.get("mode") != mode or \
        status.get("enrolled") is not False or status.get("authenticated") is not False:
    raise SystemExit("managed explicit-mode runtime status is invalid")
if "app_id" in status:
    raise SystemExit("managed explicit-mode App ID entered dashboard status")
PY
  assert_managed_preferences_live_isolation "$label"
  assert_managed_runtime_privacy "$label"
  phase_logs=(
    "$phase_stdout"
    "$phase_stderr"
    "$wcf_dir/wcf-client.log"
    "$wcf_dir/logs/wcf-client.err"
    "$wcf_dir/logs/wcf-client.log"
  )
  local phase_log
  for phase_log in "${phase_logs[@]}"; do
    [[ -f "$phase_log" && ! -L "$phase_log" ]] || \
      die "managed explicit-mode $mode log is missing or unsafe: $phase_log"
  done
  assert_managed_literal_absent "$label rejection" managed_preferences_ignored \
    "${phase_logs[@]}"
  rg -qF 'update_check_disabled' "${phase_logs[@]}" || \
    die "managed explicit-mode $mode did not apply UpdateCheck=false"
  assert_managed_pattern_file_absent "$label logs" "$managed_sensitive_patterns" \
    "${phase_logs[@]}"
  reset_managed_preferences_client_phase "$label"
}

qualify_managed_preferences_safe_variant() {
  local label="$1"
  local variant="$2"
  local expected_update_state="$3"
  local expected_update_value
  local update_event
  local opposite_update_event
  local update_before
  local phase_stdout="$work_dir/managed-$label-install.stdout.log"
  local phase_stderr="$work_dir/managed-$label-install.stderr.log"
  local -a phase_logs
  case "$variant" in
    binary-full|full|update-only) expected_update_value=false ;;
    integer-zero-full) expected_update_value=0 ;;
    allow-true-full) expected_update_value=true ;;
    allow-one-full) expected_update_value=1 ;;
    *) die 'safe managed-preferences variant is invalid' ;;
  esac
  case "$expected_update_state" in
    disabled)
      update_event=update_check_disabled
      opposite_update_event=update_check_enabled
      ;;
    enabled)
      update_event=update_check_enabled
      opposite_update_event=update_check_disabled
      ;;
    *) die 'safe managed-preferences expected update state is invalid' ;;
  esac
  create_managed_preferences_fixture 0600 "$variant"
  [[ "$(/usr/bin/sudo -n /usr/bin/plutil -extract UpdateCheck raw -o - \
    "$managed_preferences_path")" == \
    "$expected_update_value" ]] || die "managed-preferences $label UpdateCheck type/value is wrong"
  if [[ "$variant" == binary-full ]]; then
    [[ "$(/usr/bin/sudo -n /usr/bin/head -c 8 "$managed_preferences_path")" == 'bplist00' ]] || \
      die 'binary managed-preferences fixture is not a native binary plist'
  fi
  update_before="$(managed_log_event_count "$update_event")"
  start_managed_preferences_launchagent "$label" "$phase_stdout" "$phase_stderr"
  wait_until "safe managed-preferences $label dashboard" 30 dashboard_status
  wait_until "safe managed-preferences $label UpdateCheck $expected_update_state state" 15 \
    managed_log_event_count_greater_than "$update_event" "$update_before"
  managed_log_event_count_delta_is "$update_event" "$update_before" 1 || \
    die "safe managed-preferences $label update-event count is not exact"
  python3 - "$client_config" "$managed_sensitive_patterns" "$variant" <<'PY'
import json, sys
config = json.load(open(sys.argv[1], encoding="utf-8"))
with open(sys.argv[2], encoding="utf-8") as stream:
    values = stream.read(4097).splitlines()
variant = sys.argv[3]
if len(values) != 12:
    raise SystemExit("managed preferences private values are invalid")
if variant == "update-only":
    if config.get("mode") or config.get("tenant_url") or config.get("app_id"):
        raise SystemExit("UpdateCheck-only managed profile changed enrollment")
elif config.get("mode") != "org" or config.get("tenant_url") != values[1] or \
        config.get("app_id") != values[0]:
    raise SystemExit("safe root-managed enrollment tuple was not applied atomically")
if any(config.get(key) for key in ("tenant_id", "auth_token", "refresh_token", "email")):
    raise SystemExit("safe managed enrollment invented an authenticated identity")
PY
  python3 - "$work_dir/status.json" "$variant" <<'PY'
import json, sys
status = json.load(open(sys.argv[1], encoding="utf-8"))
variant = sys.argv[2]
expected_mode = "" if variant == "update-only" else "org"
expected_enrolled = variant != "update-only"
if status.get("platform") != "darwin" or status.get("mode", "") != expected_mode or \
        status.get("enrolled") is not expected_enrolled or status.get("authenticated"):
    raise SystemExit("safe managed enrollment runtime status is invalid")
if "app_id" in status:
    raise SystemExit("safe managed App ID entered dashboard status")
PY
  assert_managed_preferences_live_isolation "$label"
  assert_managed_runtime_privacy "$label"
  phase_logs=(
    "$phase_stdout"
    "$phase_stderr"
    "$wcf_dir/wcf-client.log"
    "$wcf_dir/logs/wcf-client.err"
    "$wcf_dir/logs/wcf-client.log"
  )
  local phase_log
  for phase_log in "${phase_logs[@]}"; do
    [[ -f "$phase_log" && ! -L "$phase_log" ]] || \
      die "safe managed-preferences $label log is missing or unsafe: $phase_log"
  done
  assert_managed_literal_absent "$label rejection" managed_preferences_ignored "${phase_logs[@]}"
  rg -qF "$update_event" "${phase_logs[@]}" || \
    die "safe managed-preferences $label did not reach its expected UpdateCheck state"
  assert_managed_literal_absent "$label opposite update state" "$opposite_update_event" \
    "${phase_logs[@]}"
  assert_managed_pattern_file_absent "$label logs" "$managed_sensitive_patterns" \
    "${phase_logs[@]}"
  reset_managed_preferences_client_phase "$label"
}

printf '==> Validating pristine disposable host and exact package\n'
managed_profiles_status="$work_dir/mdm-enrollment-status.txt"
LC_ALL=C /usr/bin/profiles status -type enrollment >"$managed_profiles_status" 2>&1 || \
  die 'could not prove that managed-preferences fixture delivery is inactive'
rg -qx 'Enrolled via DEP: No' "$managed_profiles_status" && \
  rg -qx 'MDM enrollment: No' "$managed_profiles_status" || \
  die 'managed-preferences native fixture phases require a disposable Mac with no active MDM/DEP enrollment'
managed_profiles_inventory="$work_dir/configuration-profiles.txt"
LC_ALL=C /usr/bin/sudo -n /usr/bin/profiles show -type configuration -all \
  >"$managed_profiles_inventory" 2>&1 || \
  die 'could not inspect installed configuration profiles before managed-preferences fixture phases'
assert_managed_literal_absent configuration-profile-domain ai.webcook.wcf-client \
  "$managed_profiles_inventory"
[[ -z "$(launchctl getenv WCF_DISABLE_UPDATE_CHECK 2>/dev/null)" ]] || \
  die 'pre-existing launchd update-check override prevents exact managed-preferences qualification'
[[ ! -e "$wcf_dir" && ! -L "$wcf_dir" ]] || die "pre-existing WCF profile exists: $wcf_dir"
[[ ! -e "$launch_plist" && ! -L "$launch_plist" ]] || die "pre-existing LaunchAgent exists: $launch_plist"
[[ ! -e "$installed_binary" && ! -L "$installed_binary" ]] || die 'pre-existing installed client exists'
[[ ! -e "$installed_link" && ! -L "$installed_link" ]] || die 'pre-existing WCF command link exists'
[[ ! -e "$installed_uninstaller" && ! -L "$installed_uninstaller" ]] || die 'pre-existing WCF uninstaller exists'
applications_metadata_before="$(stat -f '%u:%g:%Lp' /Applications)"
case "$applications_metadata_before" in
  0:80:775|0:0:755) ;;
  *) die 'system Applications directory is not a supported safe authority' ;;
esac
[[ ! -e "$installed_launcher_app" && ! -L "$installed_launcher_app" ]] || \
  die 'pre-existing WebCook Firewall application exists'
[[ ! -e "$installed_owner" && ! -L "$installed_owner" ]] || die 'pre-existing WCF installation owner exists'
[[ ! -e "$installed_uninstall_recovery" && ! -L "$installed_uninstall_recovery" ]] || \
  die 'pre-existing WCF uninstall recovery marker exists'
/usr/bin/sudo -n /bin/test ! -e "$install_transaction_root" && \
  /usr/bin/sudo -n /bin/test ! -L "$install_transaction_root" || \
  die 'pre-existing WCF install lifecycle transaction root exists'
/usr/bin/sudo -n /bin/test ! -e "$install_request_root" && \
  /usr/bin/sudo -n /bin/test ! -L "$install_request_root" || \
  die 'pre-existing WCF protected install owner request exists'
[[ ! -e "$installed_uninstall_link" && ! -L "$installed_uninstall_link" ]] || \
  die 'pre-existing WCF uninstall command exists'
if [[ -e "$managed_preferences_dir" || -L "$managed_preferences_dir" ]]; then
  assert_managed_preferences_parent_protected || \
    die 'pre-existing managed preferences directory is unsafe, writable, or ACL-extended'
fi
[[ ! -e "$managed_preferences_path" && ! -L "$managed_preferences_path" ]] || \
  die 'pre-existing WCF managed preference domain exists'
for reserved in "$installed_mutator" "$broker_plist" "$broker_runtime" "$broker_state"; do
  [[ ! -e "$reserved" && ! -L "$reserved" ]] || die "pre-existing routing broker path exists: $reserved"
done
! pkgutil --pkg-info "$package_id" >/dev/null 2>&1 || die 'pre-existing WCF package receipt exists'
! launchctl print "$launch_target" >/dev/null 2>&1 || die 'pre-existing WCF LaunchAgent is loaded'
! launchctl print "$broker_target" >/dev/null 2>&1 || die 'pre-existing WCF routing broker is loaded'
! pgrep -x wcf-client >/dev/null 2>&1 || die 'a WCF client process is already running'
required_ports=(80 443 8400 8401 18431)
if [[ "${WCF_MACOS_SAFARI_WEBDRIVER:-0}" == "1" ]]; then
  required_ports+=(18432)
fi
for port in "${required_ports[@]}"; do
  ! lsof -nP -iTCP:"$port" -sTCP:LISTEN >/dev/null 2>&1 || die "TCP port $port is already in use"
done
[[ -z "$(security find-certificate -a -c 'WebCook Firewall CA' \
  /Library/Keychains/System.keychain 2>/dev/null)" ]] || \
  die 'a WebCook CA already exists in the System keychain'
login_keychain="$(security default-keychain -d user | tr -d '"' | xargs)"
[[ -n "$login_keychain" ]] || die 'could not resolve the login keychain'
[[ -z "$(security find-certificate -a -c 'WebCook Firewall CA' "$login_keychain" 2>/dev/null)" ]] || \
  die 'a WebCook CA already exists in the login keychain'
capture_routing "$routing_before"
assert_pristine_routing
routing_snapshot_accepted=1
shasum -a 256 "$routing_before" >"$evidence_dir/routing-before.sha256"
capture_hosts_baseline

create_root_stage
create_committed_source_stage
expanded="$work_dir/expanded"
pkgutil --expand-full "$package" "$expanded"
component="$expanded/wcf-client-component.pkg"
payload_root="$component/Payload"
payload_binary="$payload_root/Library/Application Support/WebCook/WCF Client/wcf-client"
[[ -x "$payload_binary" ]] || die 'package payload client is missing or not executable'
[[ -L "$payload_root/Library/Application Support/WebCook/WCF Client/bin/wcf-client" ]] || \
  die 'package payload command is not a symlink'
[[ "$(readlink "$payload_root/Library/Application Support/WebCook/WCF Client/bin/wcf-client")" == "$installed_binary" ]] || \
  die 'package payload command points outside the stable install path'
payload_uninstaller="$payload_root/Library/Application Support/WebCook/WCF Client/uninstall.sh"
payload_mutator="$payload_root/Library/Application Support/WebCook/WCF Client/wcf-routing-mutator"
payload_broker_plist="$payload_root/Library/LaunchDaemons/$broker_label.plist"
payload_launcher_app="$payload_root/Applications/WebCook Firewall.app"
payload_launcher_executable="$payload_launcher_app/Contents/MacOS/WebCook Firewall"
payload_launcher_info="$payload_launcher_app/Contents/Info.plist"
payload_launcher_resources="$payload_launcher_app/Contents/_CodeSignature/CodeResources"
payload_binary_sha256="$(shasum -a 256 "$payload_binary" | awk '{print $1}')"
payload_uninstaller_sha256="$(shasum -a 256 "$payload_uninstaller" | awk '{print $1}')"
payload_mutator_sha256="$(shasum -a 256 "$payload_mutator" | awk '{print $1}')"
payload_broker_plist_sha256="$(shasum -a 256 "$payload_broker_plist" | awk '{print $1}')"
payload_launcher_sha256="$(shasum -a 256 "$payload_launcher_executable" | awk '{print $1}')"
payload_launcher_info_sha256="$(shasum -a 256 "$payload_launcher_info" | awk '{print $1}')"
payload_launcher_resources_sha256="$(shasum -a 256 "$payload_launcher_resources" | awk '{print $1}')"
for payload_hash in "$payload_binary_sha256" "$payload_uninstaller_sha256" \
  "$payload_mutator_sha256" "$payload_broker_plist_sha256" "$payload_launcher_sha256" \
  "$payload_launcher_info_sha256" "$payload_launcher_resources_sha256"; do
  [[ "$payload_hash" =~ ^[0-9a-f]{64}$ ]] || die 'package payload has an invalid SHA-256 identity'
done
[[ -x "$payload_uninstaller" && \
  -L "$payload_root/Library/Application Support/WebCook/WCF Client/bin/wcf-client-uninstall" ]] || \
  die 'package payload does not contain its protected uninstaller command'
[[ "$(readlink "$payload_root/Library/Application Support/WebCook/WCF Client/bin/wcf-client-uninstall")" == "$installed_uninstaller" ]] || \
  die 'package uninstall command points outside the stable install path'
sh -n "$payload_uninstaller"
for package_script in preinstall postinstall postinstall-policy; do
  [[ -x "$component/Scripts/$package_script" && ! -L "$component/Scripts/$package_script" ]] || \
    die "package omitted protected $package_script"
  sh -n "$component/Scripts/$package_script"
done
python3 - "$payload_root" <<'PY'
import os
import pathlib
import stat
import sys

root = pathlib.Path(sys.argv[1])
expected_dirs = {
    "Applications", "Applications/WebCook Firewall.app",
    "Applications/WebCook Firewall.app/Contents",
    "Applications/WebCook Firewall.app/Contents/MacOS",
    "Applications/WebCook Firewall.app/Contents/_CodeSignature",
    "Library", "Library/Application Support", "Library/Application Support/WebCook",
    "Library/Application Support/WebCook/WCF Client",
    "Library/Application Support/WebCook/WCF Client/bin",
    "Library/Application Support/WebCook/WCF Client/Run",
    "Library/Application Support/WebCook/WCF Client/Routing Broker",
    "Library/LaunchDaemons",
}
expected_files = {
    "Applications/WebCook Firewall.app/Contents/Info.plist",
    "Applications/WebCook Firewall.app/Contents/MacOS/WebCook Firewall",
    "Applications/WebCook Firewall.app/Contents/_CodeSignature/CodeResources",
    "Library/Application Support/WebCook/WCF Client/wcf-client",
    "Library/Application Support/WebCook/WCF Client/uninstall.sh",
    "Library/Application Support/WebCook/WCF Client/wcf-routing-mutator",
    "Library/LaunchDaemons/ai.webcook.wcf-client.routing-broker.plist",
}
expected_links = {
    "Library/Application Support/WebCook/WCF Client/bin/wcf-client": "/Library/Application Support/WebCook/WCF Client/wcf-client",
    "Library/Application Support/WebCook/WCF Client/bin/wcf-client-uninstall": "/Library/Application Support/WebCook/WCF Client/uninstall.sh",
}
dirs, files, links = set(), set(), {}
for base, names, filenames in os.walk(root, followlinks=False):
    base_path = pathlib.Path(base)
    for name in names:
        path = base_path / name
        relative = str(path.relative_to(root))
        if path.is_symlink():
            links[relative] = os.readlink(path)
        else:
            dirs.add(relative)
    for name in filenames:
        path = base_path / name
        relative = str(path.relative_to(root))
        if path.is_symlink():
            links[relative] = os.readlink(path)
        elif path.is_file():
            if path.lstat().st_nlink != 1:
                raise SystemExit(f"hard-linked payload file: {relative}")
            files.add(relative)
        else:
            raise SystemExit(f"unsafe payload object: {relative}")
if (dirs, files, links) != (expected_dirs, expected_files, expected_links):
    raise SystemExit("package payload inventory is not exact")
expected_modes = {
    "Applications": 0o775,
    "Applications/WebCook Firewall.app": 0o755,
    "Applications/WebCook Firewall.app/Contents": 0o755,
    "Applications/WebCook Firewall.app/Contents/MacOS": 0o755,
    "Applications/WebCook Firewall.app/Contents/_CodeSignature": 0o755,
    "Applications/WebCook Firewall.app/Contents/Info.plist": 0o644,
    "Applications/WebCook Firewall.app/Contents/MacOS/WebCook Firewall": 0o755,
    "Applications/WebCook Firewall.app/Contents/_CodeSignature/CodeResources": 0o644,
    "Library/Application Support/WebCook/WCF Client/Run": 0o755,
    "Library/Application Support/WebCook/WCF Client/Routing Broker": 0o700,
    "Library/Application Support/WebCook/WCF Client/wcf-routing-mutator": 0o700,
    "Library/LaunchDaemons/ai.webcook.wcf-client.routing-broker.plist": 0o644,
}
for relative, mode in expected_modes.items():
    if stat.S_IMODE((root / relative).lstat().st_mode) != mode:
        raise SystemExit(f"payload mode mismatch: {relative}")
PY
payload_bom="$component/Bom"
[[ -f "$payload_bom" && ! -L "$payload_bom" ]] || die 'package payload BOM is missing or unsafe'
LC_ALL=C lsbom -p fMUG "$payload_bom" >"$work_dir/payload-bom.txt"
python3 - "$work_dir/payload-bom.txt" <<'PY'
import sys

rows = {}
for line in open(sys.argv[1], encoding="utf-8"):
    fields = line.rstrip("\n").split("\t")
    if fields and fields[0].startswith("./Applications"):
        rows[fields[0]] = fields[1:]
expected = {
    "./Applications": ["drwxrwxr-x ", "root", "admin"],
    "./Applications/WebCook Firewall.app": ["drwxr-xr-x ", "root", "wheel"],
    "./Applications/WebCook Firewall.app/Contents": ["drwxr-xr-x ", "root", "wheel"],
    "./Applications/WebCook Firewall.app/Contents/Info.plist": ["-rw-r--r-- ", "root", "wheel"],
    "./Applications/WebCook Firewall.app/Contents/MacOS": ["drwxr-xr-x ", "root", "wheel"],
    "./Applications/WebCook Firewall.app/Contents/MacOS/WebCook Firewall": ["-rwxr-xr-x ", "root", "wheel"],
    "./Applications/WebCook Firewall.app/Contents/_CodeSignature": ["drwxr-xr-x ", "root", "wheel"],
    "./Applications/WebCook Firewall.app/Contents/_CodeSignature/CodeResources": ["-rw-r--r-- ", "root", "wheel"],
}
if rows != expected:
    raise SystemExit("package BOM launcher ownership, modes, or topology are not exact")
PY
[[ -f "$payload_mutator" && ! -L "$payload_mutator" && "$(stat -f '%Lp' "$payload_mutator")" == 700 ]] || \
  die 'package routing mutator is missing or unsafe'
[[ -f "$payload_broker_plist" && ! -L "$payload_broker_plist" && "$(stat -f '%Lp' "$payload_broker_plist")" == 644 ]] || \
  die 'package routing broker LaunchDaemon is missing or unsafe'
[[ "$(plutil -extract Label raw -o - "$payload_broker_plist")" == "$broker_label" && \
  "$(plutil -extract ProgramArguments.0 raw -o - "$payload_broker_plist")" == "$installed_binary" && \
  "$(plutil -extract ProgramArguments.1 raw -o - "$payload_broker_plist")" == '--darwin-routing-broker' && \
  "$(plutil -extract UserName raw -o - "$payload_broker_plist")" == root && \
  "$(plutil -extract GroupName raw -o - "$payload_broker_plist")" == wheel ]] || \
  die 'package routing broker LaunchDaemon identity is invalid'
! plutil -extract ProgramArguments.2 raw -o - "$payload_broker_plist" >/dev/null 2>&1 || \
  die 'package routing broker LaunchDaemon has extra arguments'
[[ "$("$payload_binary" --version)" == "wcf-client $expected_version" ]] || die 'package payload version is wrong'
architectures="$(lipo -archs "$payload_binary")"
[[ " $architectures " == *' arm64 '* && " $architectures " == *' x86_64 '* ]] || \
  die "package payload is not universal: $architectures"
[[ "$(wc -w <<<"$architectures" | tr -d ' ')" == "2" ]] || die 'package payload has unexpected slices'
[[ "$(xcrun vtool -show-build "$payload_binary" | grep -c '^[[:space:]]*minos 12\.0$')" == "2" ]] || \
  die 'package payload does not target macOS 12.0 in both slices'
launcher_architectures="$(lipo -archs "$payload_launcher_executable")"
[[ " $launcher_architectures " == *' arm64 '* && " $launcher_architectures " == *' x86_64 '* && \
  "$(wc -w <<<"$launcher_architectures" | tr -d ' ')" == 2 ]] || \
  die "package launcher is not exactly universal: $launcher_architectures"
[[ "$(xcrun vtool -show-build "$payload_launcher_executable" | grep -c '^[[:space:]]*minos 12\.0$')" == 2 ]] || \
  die 'package launcher does not target macOS 12.0 in both slices'
python3 - "$payload_launcher_info" "$expected_version" <<'PY'
import plistlib
import sys

with open(sys.argv[1], "rb") as stream:
    payload = plistlib.load(stream)
expected = {
    "CFBundleDevelopmentRegion": "en",
    "CFBundleDisplayName": "Bypass Gateway Client",
    "CFBundleExecutable": "WebCook Firewall",
    "CFBundleIdentifier": "ai.webcook.wcf-client.launcher",
    "CFBundleInfoDictionaryVersion": "6.0",
    "CFBundleName": "Bypass Gateway Client",
    "CFBundlePackageType": "APPL",
    "CFBundleShortVersionString": sys.argv[2],
    "CFBundleVersion": sys.argv[2],
    "LSMinimumSystemVersion": "12.0",
    "LSUIElement": True,
    "NSHighResolutionCapable": True,
    "NSPrincipalClass": "NSApplication",
}
if payload != expected:
    raise SystemExit("package launcher Info.plist identity is not exact")
PY
codesign --verify --strict --verbose=2 "$payload_binary"
codesign --verify --strict --verbose=2 "$payload_mutator"
codesign --verify --strict --verbose=2 "$payload_launcher_app"
if pkgutil --check-signature "$package" >"$evidence_dir/package-signature.txt" 2>&1; then
  spctl --assess --type install --verbose=4 "$package" >"$evidence_dir/package-gatekeeper.txt" 2>&1
  xcrun stapler validate "$package" >"$evidence_dir/package-stapler.txt" 2>&1
  package_trust='developer_id_notarized'
else
  [[ "${WCF_MACOS_SMOKE_ALLOW_ADHOC:-}" == "1" ]] || \
    die 'package is unsigned; only explicit local ad-hoc qualification may continue'
  codesign -dv --verbose=4 "$payload_binary" 2>"$evidence_dir/payload-codesign.txt"
  grep -q '^Signature=adhoc$' "$evidence_dir/payload-codesign.txt" || \
    die 'unsigned local package payload is not ad-hoc signed'
  codesign -dv --verbose=4 "$payload_mutator" 2>"$evidence_dir/payload-mutator-codesign.txt"
  grep -q '^Signature=adhoc$' "$evidence_dir/payload-mutator-codesign.txt" || \
    die 'unsigned local package routing mutator is not ad-hoc signed'
  codesign -dv --verbose=4 "$payload_launcher_app" 2>"$evidence_dir/payload-launcher-codesign.txt"
  grep -q '^Signature=adhoc$' "$evidence_dir/payload-launcher-codesign.txt" || \
    die 'unsigned local package application launcher is not ad-hoc signed'
  package_trust='local_adhoc'
fi
# Bind the protected staged bytes to the original artifact's release filename.
# The root-stage copy deliberately has the internal name candidate.pkg.
package_digest="$(shasum -a 256 "$package" | awk '{print $1}')"
printf '%s  %s\n' "$package_digest" "$package_filename" >"$evidence_dir/package.sha256"

printf '==> Installing package and starting the deterministic enrollment gateway\n'
assert_root_gateway_identity || die 'committed-source gateway changed before execution'
"$gateway_binary" --listen 127.0.0.1:18431 --expected-version "$expected_version" \
  --expected-build "$expected_build" --macos-operator-safe-routing \
  >"$evidence_dir/gateway.stdout.log" \
  2>"$evidence_dir/gateway.stderr.log" &
gateway_pid=$!
wait_until 'enrollment gateway' 15 gateway_ready
curl --noproxy '*' -fsS --max-time 5 -X POST \
  "$gateway_url/control/traffic-exclusions?platform=macos&stage=initial" >/dev/null
curl --noproxy '*' -fsS --max-time 5 -X POST \
  "$gateway_url/control/traffic-mode?platform=macos&mode=all_plus_exclusions" >/dev/null
install_exact_package_with_lifecycle_evidence \
  "$evidence_dir/installer.log" "$evidence_dir/install-lifecycle-initial.json" initial || \
  die 'package install did not publish and reconcile an exact lifecycle transaction'
[[ -x "$installed_binary" && -L "$installed_link" && -x "$installed_uninstaller" && \
  -L "$installed_uninstall_link" && -f "$installed_mutator" && ! -L "$installed_mutator" && \
  -f "$broker_plist" && -d "$installed_launcher_app" && ! -L "$installed_launcher_app" && \
  -x "$installed_launcher_executable" && -f "$installed_launcher_info" && \
  -f "$installed_launcher_resources" ]] || \
  die 'package install paths are incomplete'
[[ "$(stat -f '%u:%g:%Lp' /Applications)" == "$applications_metadata_before" ]] || \
  die 'package install changed the pre-existing safe Applications directory authority'
for installed_launcher_directory in \
  "$installed_launcher_app" "$installed_launcher_app/Contents" \
  "$installed_launcher_app/Contents/MacOS" "$installed_launcher_app/Contents/_CodeSignature"; do
  [[ -d "$installed_launcher_directory" && ! -L "$installed_launcher_directory" && \
    "$(stat -f '%u:%g:%Lp' "$installed_launcher_directory")" == '0:0:755' ]] || \
    die "installed application directory is unsafe: $installed_launcher_directory"
done
for installed_launcher_file_spec in \
  "$installed_launcher_executable:755:$payload_launcher_sha256" \
  "$installed_launcher_info:644:$payload_launcher_info_sha256" \
  "$installed_launcher_resources:644:$payload_launcher_resources_sha256"; do
  installed_launcher_file="${installed_launcher_file_spec%%:*}"
  installed_launcher_remainder="${installed_launcher_file_spec#*:}"
  installed_launcher_mode="${installed_launcher_remainder%%:*}"
  installed_launcher_hash="${installed_launcher_remainder#*:}"
  [[ -f "$installed_launcher_file" && ! -L "$installed_launcher_file" && \
    "$(stat -f '%u:%g:%Lp:%l' "$installed_launcher_file")" == "0:0:$installed_launcher_mode:1" && \
    "$(shasum -a 256 "$installed_launcher_file" | awk '{print $1}')" == "$installed_launcher_hash" ]] || \
    die "installed application file identity is invalid: $installed_launcher_file"
done
[[ "$(find "$installed_launcher_app" -mindepth 1 -print | wc -l | tr -d ' ')" == 6 && \
  "$(find "$installed_launcher_app/Contents" -mindepth 1 -maxdepth 1 \
    \( -name Info.plist -o -name MacOS -o -name _CodeSignature \) -print | wc -l | tr -d ' ')" == 3 ]] || \
  die 'installed application topology is not exact'
[[ -f "$installed_owner" && ! -L "$installed_owner" && \
  "$(stat -f '%u:%Lp' "$installed_owner")" == '0:600' ]] || \
  die 'package installation owner record is missing or unsafe'
owner_generated_uid="$(dscl . -read "/Users/$(id -un)" GeneratedUID | sed -n 's/^GeneratedUID: //p')"
[[ "$owner_generated_uid" =~ ^[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}$ ]] || \
  die 'test account GeneratedUID is invalid'
expected_owner_record="$(printf 'schema=2\nuser=%s\nuid=%s\nhome=%s\ngenerated_uid=%s\nend=1' \
  "$(id -un)" "$(id -u)" "$HOME" "$owner_generated_uid")"
owner_snapshot="$(/usr/bin/sudo -n /usr/bin/head -c 4097 "$installed_owner")"
[[ "$owner_snapshot" == "$expected_owner_record" ]] || \
  die 'package installation owner record does not bind the exact test user'
[[ "$("$installed_binary" --version)" == "wcf-client $expected_version" ]] || die 'installed version is wrong'
[[ "$(pkgutil --pkg-info-plist "$package_id" | plutil -extract pkg-version raw -)" == "$expected_version" ]] || \
  die 'installed receipt version is wrong'
codesign --verify --strict --verbose=2 "$installed_binary"
/usr/bin/sudo -n /usr/bin/codesign --verify --strict --verbose=2 "$installed_mutator"
/usr/bin/sudo -n /usr/bin/codesign --verify --strict --verbose=2 "$installed_launcher_app"
installed_launcher_architectures="$(lipo -archs "$installed_launcher_executable")"
[[ " $installed_launcher_architectures " == *' arm64 '* && \
  " $installed_launcher_architectures " == *' x86_64 '* && \
  "$(wc -w <<<"$installed_launcher_architectures" | tr -d ' ')" == 2 ]] || \
  die 'installed application launcher is not exactly universal'
[[ "$(xcrun vtool -show-build "$installed_launcher_executable" | \
  grep -c '^[[:space:]]*minos 12\.0$')" == 2 ]] || \
  die 'installed application launcher deployment targets are invalid'
python3 - "$installed_launcher_info" "$expected_version" <<'PY'
import plistlib
import sys

with open(sys.argv[1], "rb") as stream:
    payload = plistlib.load(stream)
expected = {
    "CFBundleDevelopmentRegion": "en",
    "CFBundleDisplayName": "Bypass Gateway Client",
    "CFBundleExecutable": "WebCook Firewall",
    "CFBundleIdentifier": "ai.webcook.wcf-client.launcher",
    "CFBundleInfoDictionaryVersion": "6.0",
    "CFBundleName": "Bypass Gateway Client",
    "CFBundlePackageType": "APPL",
    "CFBundleShortVersionString": sys.argv[2],
    "CFBundleVersion": sys.argv[2],
    "LSMinimumSystemVersion": "12.0",
    "LSUIElement": True,
    "NSHighResolutionCapable": True,
    "NSPrincipalClass": "NSApplication",
}
if payload != expected:
    raise SystemExit("installed launcher Info.plist identity is not exact")
PY
[[ "$(stat -f '%u:%Lp' "$installed_mutator")" == '0:700' && \
  "$(stat -f '%u:%Lp' "$broker_plist")" == '0:644' && \
  "$(stat -f '%u:%Lp' "$broker_runtime")" == '0:755' && \
  "$(stat -f '%u:%Lp' "$broker_state")" == '0:700' ]] || \
  die 'installed routing broker payload modes are invalid'
wait_until 'installed routing broker readiness' 20 broker_clean_ready
receipt_metadata="$work_dir/installed-receipt.plist"
receipt_files="$work_dir/installed-receipt.files"
receipt_bom="$work_dir/installed-receipt.bom"
pkgutil --pkg-info-plist "$package_id" >"$receipt_metadata" && \
  pkgutil --files "$package_id" >"$receipt_files" && \
  pkgutil --lsbom "$package_id" >"$receipt_bom" || \
  die 'installed package receipt metadata, paths, or BOM are unavailable'
python3 - "$receipt_metadata" "$receipt_files" "$receipt_bom" "$expected_version" <<'PY'
import os
import plistlib
import sys

metadata_path, files_path, bom_path, expected_version = sys.argv[1:]
for path in (metadata_path, files_path, bom_path):
    view = os.lstat(path)
    if not os.path.isfile(path) or os.path.islink(path) or view.st_size <= 0 or view.st_size > 65536:
        raise SystemExit("installed receipt evidence file is unsafe")
with open(metadata_path, "rb") as stream:
    metadata = plistlib.load(stream)
if metadata.get("pkgid") != "ai.webcook.wcf-client" or \
        metadata.get("pkg-version") != expected_version or \
        metadata.get("volume") != "/" or metadata.get("install-location") not in ("", "/"):
    raise SystemExit("installed package receipt metadata is invalid")
expected = {
    "Applications", "Applications/WebCook Firewall.app",
    "Applications/WebCook Firewall.app/Contents",
    "Applications/WebCook Firewall.app/Contents/Info.plist",
    "Applications/WebCook Firewall.app/Contents/MacOS",
    "Applications/WebCook Firewall.app/Contents/MacOS/WebCook Firewall",
    "Applications/WebCook Firewall.app/Contents/_CodeSignature",
    "Applications/WebCook Firewall.app/Contents/_CodeSignature/CodeResources",
    "Library", "Library/Application Support", "Library/Application Support/WebCook",
    "Library/Application Support/WebCook/WCF Client",
    "Library/Application Support/WebCook/WCF Client/Routing Broker",
    "Library/Application Support/WebCook/WCF Client/Run",
    "Library/Application Support/WebCook/WCF Client/bin",
    "Library/Application Support/WebCook/WCF Client/bin/wcf-client",
    "Library/Application Support/WebCook/WCF Client/bin/wcf-client-uninstall",
    "Library/Application Support/WebCook/WCF Client/uninstall.sh",
    "Library/Application Support/WebCook/WCF Client/wcf-client",
    "Library/Application Support/WebCook/WCF Client/wcf-routing-mutator",
    "Library/LaunchDaemons", "Library/LaunchDaemons/ai.webcook.wcf-client.routing-broker.plist",
}

def read_lines(path):
    payload = open(path, "rb").read()
    if not payload.endswith(b"\n") or b"\x00" in payload or b"\r" in payload:
        raise SystemExit("installed receipt inventory bytes are invalid")
    try:
        lines = payload[:-1].decode("utf-8").split("\n")
    except UnicodeDecodeError as error:
        raise SystemExit("installed receipt inventory is not UTF-8") from error
    if not lines or len(lines) != len(set(lines)):
        raise SystemExit("installed receipt inventory is empty or duplicated")
    return lines

files = read_lines(files_path)
if set(files) != expected or any(
        not path or path.startswith(("/", "./")) or
        any(part in {"", ".", ".."} for part in path.split("/")) for path in files):
    raise SystemExit("installed receipt path inventory is not exact")
bom_lines = read_lines(bom_path)
if bom_lines.count(".") != 1:
    raise SystemExit("installed receipt BOM root is invalid")
bom = []
for path in bom_lines:
    if path == ".":
        continue
    if not path.startswith("./"):
        raise SystemExit("installed receipt BOM path is not canonical")
    bom.append(path[2:])
if len(bom) != len(set(bom)) or set(bom) != expected or set(bom) != set(files):
    raise SystemExit("installed receipt path and BOM inventories differ")
PY
[[ "$(stat -f '%u:%Lp:%l' "$installed_binary")" == '0:755:1' && \
  "$(shasum -a 256 "$installed_binary" | awk '{print $1}')" == "$payload_binary_sha256" && \
  "$(stat -f '%u:%Lp:%l' "$installed_uninstaller")" == '0:755:1' && \
  "$(shasum -a 256 "$installed_uninstaller" | awk '{print $1}')" == "$payload_uninstaller_sha256" && \
  "$(stat -f '%u:%Lp:%l' "$installed_mutator")" == '0:700:1' && \
  "$(/usr/bin/sudo -n /usr/bin/shasum -a 256 "$installed_mutator" | awk '{print $1}')" == "$payload_mutator_sha256" && \
  "$(stat -f '%u:%Lp:%l' "$broker_plist")" == '0:644:1' && \
  "$(shasum -a 256 "$broker_plist" | awk '{print $1}')" == "$payload_broker_plist_sha256" ]] || \
  die 'installed core payload does not match the expanded candidate'

printf '==> Qualifying the fixed root-managed preferences domain through the installed LaunchAgent\n'
create_managed_preferences_fixture 0644 full
qualify_rejected_managed_preferences_phase locally-readable-mode

create_managed_preferences_fixture 0666 full
qualify_rejected_managed_preferences_phase world-writable-mode

create_managed_preferences_fixture 0600 tenant-only
qualify_rejected_managed_preferences_phase tenant-only

create_managed_preferences_fixture 0600 app-only
qualify_rejected_managed_preferences_phase app-only

create_managed_preferences_fixture 0600 malformed-xml
qualify_rejected_managed_preferences_phase malformed-xml

create_managed_preferences_fixture 0600 unknown-key
qualify_rejected_managed_preferences_phase unknown-key

create_managed_preferences_fixture 0600 type-confused
qualify_rejected_managed_preferences_phase type-confused

create_managed_preferences_fixture 0600 full
managed_acl_entry="$(id -un) allow write"
/usr/bin/sudo -n /bin/chmod +a "$managed_acl_entry" "$managed_preferences_path" || \
  die 'could not add the signed-in-user managed-preferences ACL fixture'
managed_acl_mode="$(/bin/ls -lde -- "$managed_preferences_path" | awk 'NR == 1 {print $1}')"
[[ "$managed_acl_mode" == *+ ]] || die 'managed-preferences ACL fixture has no extended ACL marker'
python3 - "$managed_preferences_path" "$managed_preferences_dev" "$managed_preferences_ino" <<'PY'
import os
import stat
import sys

path, raw_dev, raw_ino = sys.argv[1:]
expected = (int(raw_dev), int(raw_ino))
descriptor = os.open(path, os.O_WRONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
try:
    opened = os.fstat(descriptor)
    linked = os.lstat(path)
finally:
    os.close(descriptor)
if not stat.S_ISREG(opened.st_mode) or (opened.st_dev, opened.st_ino) != expected or \
        (linked.st_dev, linked.st_ino) != expected:
    raise SystemExit("signed-in-user ACL writability did not bind the created fixture inode")
PY
qualify_rejected_managed_preferences_phase extended-acl

qualify_managed_preferences_partial_provenance_phase matching-tenant
qualify_managed_preferences_partial_provenance_phase matching-app
qualify_managed_preferences_partial_provenance_phase foreign-tenant
qualify_managed_preferences_partial_provenance_phase foreign-app
qualify_managed_preferences_partial_provenance_phase credential-partial

qualify_managed_preferences_safe_variant update-only update-only disabled
qualify_managed_preferences_explicit_mode_phase guest
qualify_managed_preferences_explicit_mode_phase selfserve
qualify_managed_preferences_safe_variant binary binary-full disabled
qualify_managed_preferences_safe_variant integer-zero integer-zero-full disabled
qualify_managed_preferences_safe_variant allow-true-permit allow-true-full enabled
qualify_managed_preferences_safe_variant allow-one-permit allow-one-full enabled

launchctl setenv WCF_DISABLE_UPDATE_CHECK 1 || \
  die 'could not install the temporary launchd update-check opt-out'
managed_update_env_owned=1
[[ "$(launchctl getenv WCF_DISABLE_UPDATE_CHECK)" == 1 ]] || \
  die 'temporary launchd update-check opt-out did not become active'
qualify_managed_preferences_safe_variant allow-true-retain allow-true-full disabled
qualify_managed_preferences_safe_variant allow-one-retain allow-one-full disabled
launchctl unsetenv WCF_DISABLE_UPDATE_CHECK || \
  die 'could not remove the temporary launchd update-check opt-out'
managed_update_env_owned=0
[[ -z "$(launchctl getenv WCF_DISABLE_UPDATE_CHECK 2>/dev/null)" ]] || \
  die 'temporary launchd update-check opt-out remained after qualification'

create_managed_preferences_fixture 0600 full
seed_managed_preferences_existing_identity
managed_provenance_disabled_before="$(managed_log_event_count update_check_disabled)"
start_managed_preferences_launchagent provenance \
  "$work_dir/managed-provenance-install.stdout.log" \
  "$work_dir/managed-provenance-install.stderr.log"
wait_until 'credential-bound managed-preferences LaunchAgent dashboard' 30 dashboard_status
wait_until 'credential-bound managed UpdateCheck opt-out' 15 \
  managed_log_event_count_greater_than update_check_disabled \
  "$managed_provenance_disabled_before"
managed_log_event_count_delta_is update_check_disabled \
  "$managed_provenance_disabled_before" 1 || \
  die 'credential-bound managed-preferences opt-out count is not exact'
python3 - "$client_config" "$managed_sensitive_patterns" <<'PY'
import json, sys
config = json.load(open(sys.argv[1], encoding="utf-8"))
with open(sys.argv[2], encoding="utf-8") as stream:
    values = stream.read(4097).splitlines()
if len(values) != 12:
    raise SystemExit("managed preferences private values are invalid")
expected = {
    "mode": "org",
    "tenant_url": values[2],
    "tenant_id": values[3],
    "app_id": values[4],
    "auth_token": values[5],
    "refresh_token": values[6],
    "email": values[7],
}
if any(config.get(key) != value for key, value in expected.items()):
    raise SystemExit("managed defaults rebound a credential-bound local identity")
PY
python3 - "$work_dir/status.json" <<'PY'
import json, sys
status = json.load(open(sys.argv[1], encoding="utf-8"))
if status.get("platform") != "darwin" or status.get("mode") != "org" or \
        status.get("enrolled") is not True or status.get("authenticated") is not True:
    raise SystemExit("credential-bound managed-preferences runtime status is invalid")
if "app_id" in status:
    raise SystemExit("credential-bound App ID entered dashboard status")
PY
assert_managed_preferences_live_isolation provenance
assert_managed_runtime_privacy provenance
managed_provenance_logs=(
  "$work_dir/managed-provenance-install.stdout.log"
  "$work_dir/managed-provenance-install.stderr.log"
  "$wcf_dir/wcf-client.log"
  "$wcf_dir/logs/wcf-client.err"
  "$wcf_dir/logs/wcf-client.log"
)
for managed_provenance_log in "${managed_provenance_logs[@]}"; do
  [[ -f "$managed_provenance_log" && ! -L "$managed_provenance_log" ]] || \
    die "credential-bound managed-preferences log is missing or unsafe: $managed_provenance_log"
done
assert_managed_literal_absent provenance-rejection managed_preferences_ignored \
  "${managed_provenance_logs[@]}"
rg -qF 'update_check_disabled' "${managed_provenance_logs[@]}" || \
  die 'credential-bound managed-preferences domain did not apply UpdateCheck=false'
assert_managed_pattern_file_absent 'provenance logs' "$managed_sensitive_patterns" \
  "${managed_provenance_logs[@]}"
reset_managed_preferences_client_phase provenance

create_managed_preferences_fixture 0600 full
managed_valid_disabled_before="$(managed_log_event_count update_check_disabled)"
start_managed_preferences_launchagent valid \
  "$work_dir/managed-valid-install.stdout.log" \
  "$work_dir/managed-valid-install.stderr.log"
wait_until 'valid managed-preferences LaunchAgent dashboard' 30 dashboard_status
wait_until 'valid managed UpdateCheck opt-out startup application' 15 \
  managed_log_event_count_greater_than update_check_disabled \
  "$managed_valid_disabled_before"
managed_log_event_count_delta_is update_check_disabled "$managed_valid_disabled_before" 1 || \
  die 'valid managed-preferences first-run opt-out count is not exact'
[[ "$(stat -f '%u:%g:%Lp' "$managed_preferences_path")" == '0:0:600' ]] || \
  die 'valid managed-preferences domain is not root-only 0600'
python3 - "$client_config" "$managed_sensitive_patterns" <<'PY'
import json, sys
config = json.load(open(sys.argv[1], encoding="utf-8"))
with open(sys.argv[2], encoding="utf-8") as stream:
    values = stream.read(4097).splitlines()
if len(values) != 12:
    raise SystemExit("managed preferences private values are invalid")
if config.get("tenant_url") != values[1] or \
        config.get("app_id") != values[0] or config.get("mode") != "org":
    raise SystemExit("valid root-managed enrollment tuple was not applied atomically")
if any(config.get(key) for key in ("tenant_id", "auth_token", "refresh_token", "email")):
    raise SystemExit("managed enrollment defaults invented an authenticated identity")
PY
python3 - "$work_dir/status.json" <<'PY'
import json, sys
status = json.load(open(sys.argv[1], encoding="utf-8"))
if status.get("platform") != "darwin" or status.get("mode") != "org" or \
        status.get("enrolled") is not True or status.get("authenticated"):
    raise SystemExit("managed enrollment runtime status is invalid")
if "app_id" in status:
    raise SystemExit("managed App ID entered dashboard status")
PY
assert_managed_preferences_live_isolation valid
assert_managed_runtime_privacy valid
managed_valid_pid="$(launchagent_pid)"
[[ "$managed_valid_pid" =~ ^[0-9]+$ ]] || die 'valid managed-preferences LaunchAgent has no PID'
managed_disabled_before_restart="$(managed_log_event_count update_check_disabled)"
[[ "$managed_disabled_before_restart" =~ ^[1-9][0-9]*$ ]] || \
  die 'valid managed UpdateCheck opt-out has no first-run evidence'
launchctl kill SIGTERM "$launch_target"
wait_until 'valid managed-preferences LaunchAgent restart' 45 bash -c \
  'pid="$(launchctl print "$1" 2>/dev/null | awk '\''/^[[:space:]]*pid = [0-9]+/ && !found {print $3; found=1}'\'')"; [[ "$pid" =~ ^[0-9]+$ && "$pid" != "$2" ]]' \
  _ "$launch_target" "$managed_valid_pid"
wait_until 'valid managed preferences after LaunchAgent restart' 30 dashboard_status
wait_until 'managed UpdateCheck opt-out reapplication after LaunchAgent restart' 15 \
  managed_log_event_count_greater_than update_check_disabled "$managed_disabled_before_restart"
managed_log_event_count_delta_is update_check_disabled "$managed_disabled_before_restart" 1 || \
  die 'managed-preferences restart opt-out count is not exact'
managed_valid_logs=(
  "$work_dir/managed-valid-install.stdout.log"
  "$work_dir/managed-valid-install.stderr.log"
  "$wcf_dir/wcf-client.log"
  "$wcf_dir/logs/wcf-client.err"
  "$wcf_dir/logs/wcf-client.log"
)
for managed_valid_log in "${managed_valid_logs[@]}"; do
  [[ -f "$managed_valid_log" && ! -L "$managed_valid_log" ]] || \
    die "valid managed-preferences log is missing or unsafe: $managed_valid_log"
done
rg -qF 'update_check_disabled' "${managed_valid_logs[@]}" || \
  die 'valid root-managed UpdateCheck=false was not applied at runtime'
assert_managed_pattern_file_absent 'valid logs' "$managed_sensitive_patterns" \
  "${managed_valid_logs[@]}"
assert_managed_preferences_live_isolation valid-restarted
assert_managed_runtime_privacy valid-restarted
reset_managed_preferences_client_phase valid
python3 - "$evidence_dir/managed-preferences-native.json" <<'PY'
import json, os, sys
payload = {
    "ok": True,
    "qualification_contract": "macos_root_managed_preferences_native_v3",
    "active_mdm_delivery_excluded": True,
    "app_id_fixture_nonce_bound": True,
    "fixture_creation_inode_bound": True,
    "root_only_fixed_domain_verified": True,
    "broker_mediated_secret_retrieval_verified": True,
    "remove_path_managed_retrieval_skipped": True,
    "locally_readable_mode_domain_rejected_atomically": True,
    "world_writable_mode_domain_rejected_atomically": True,
    "extended_acl_domain_rejected_atomically": True,
    "tenant_only_domain_rejected_atomically": True,
    "app_id_only_domain_rejected_atomically": True,
    "malformed_xml_domain_rejected_atomically": True,
    "unknown_key_domain_rejected_atomically": True,
    "type_confused_domain_rejected_atomically": True,
    "whole_domain_rejection_including_update_check": True,
    "generic_value_free_warning_verified": True,
    "update_check_only_profile_applied": True,
    "guest_mode_preserved": True,
    "selfserve_mode_preserved": True,
    "complete_enrollment_tuple_applied": True,
    "binary_plist_enrollment_tuple_applied": True,
    "integer_zero_update_opt_out_applied": True,
    "true_and_one_permit_updates_without_other_opt_out": True,
    "true_and_one_preserve_other_update_opt_out": True,
    "matching_partial_targets_completed": True,
    "foreign_partial_targets_not_mixed": True,
    "credential_bound_partial_target_preserved": True,
    "credential_bound_identity_preserved": True,
    "update_opt_out_applied": True,
    "update_opt_out_reapplied_after_restart": True,
    "launchagent_restart_verified": True,
    "blank_target_phase_credentials_absent": True,
    "install_and_remove_outputs_scanned": True,
    "restricted_values_absent_from_process_launchd_logs_and_evidence": True,
    "status_app_ids_tokens_tenant_ids_and_fixed_path_absent": True,
    "routing_and_trust_unchanged_while_running_and_after_reset": True,
}
descriptor = os.open(sys.argv[1], os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
    json.dump(payload, stream, indent=2, sort_keys=True)
    stream.write("\n")
PY
assert_managed_patterns_absent_from_evidence

printf '==> Joining the mock organization through the installed dashboard UI\n'
WCF_BACKGROUND_SERVICE=1 "$installed_binary" \
  --listen 127.0.0.1:8400 --dashboard 127.0.0.1:8401 \
  >"$evidence_dir/enrollment-client.stdout.log" \
  2>"$evidence_dir/enrollment-client.stderr.log" &
enrollment_pid=$!
wait_until 'installed enrollment dashboard' 20 dashboard_status
ps -p "$enrollment_pid" -o command= >"$evidence_dir/enrollment-client-command.txt"
test_app_id='smoke-new-app'
enrollment_secret="$work_dir/dashboard-enrollment-secret.json"
python3 /dev/fd/3 "$enrollment_secret" "$gateway_url" <<<"$test_app_id" 3<<'PY'
import json, os, sys
app_id = sys.stdin.read().strip()
assert app_id
descriptor = os.open(sys.argv[1], os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
    json.dump({"tenant_url": sys.argv[2], "app_id": app_id}, stream, separators=(",", ":"))
    stream.write("\n")
PY
# This native gate already requires the dedicated QA desktop. Exercise its
# visible browser renderer; headless navigation can stall in the macOS VM.
"$dashboard_enrollment_helper" \
  --chrome "$chrome" \
  --visible-browser \
  --dashboard "$dashboard_url" \
  --profile-dir "$work_dir/chrome-enrollment-profile" \
  --secret-file "$enrollment_secret" \
  --evidence "$evidence_dir/dashboard-enrollment.json" \
  --chrome-stderr "$evidence_dir/dashboard-enrollment-chrome.stderr.log" \
  >"$evidence_dir/dashboard-enrollment.stdout.log" \
  2>"$evidence_dir/dashboard-enrollment.stderr.log"
[[ ! -e "$enrollment_secret" && ! -L "$enrollment_secret" ]] || \
  die 'dashboard enrollment helper retained its one-use App ID file'
printf '==> Restoring inactive routing and trust after completed enrollment\n'
dashboard_post '/api/proxy-env' '{"enable":false}'
wait_until 'post-enrollment routing and trust cleanup' 90 routing_disabled
python3 - "$work_dir/status.json" \
  "$evidence_dir/post-enrollment-routing-cleanup.json" <<'PY'
import json
import os
import sys

status = json.load(open(sys.argv[1], encoding="utf-8"))
assert not status["system_proxy_set"] and not status["tls_trusted"]
assert not status["tls_trust_cleanup_required"] and not status["routing_partial"]
assert status["routing_state"] == "inactive"
payload = {
    "ok": True,
    "qualification_contract": "macos_post_enrollment_routing_cleanup_v1",
    "enrollment_handler_completed": True,
    "routing_state": "inactive",
    "routing_partial": False,
    "system_proxy_set": False,
    "tls_trusted": False,
    "tls_trust_cleanup_required": False,
}
descriptor = os.open(sys.argv[2], os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
    json.dump(payload, stream, indent=2, sort_keys=True)
    stream.write("\n")
PY
[[ -f "$client_config" && "$(stat -f '%Lp' "$client_config")" == '600' ]] || \
  die 'enrollment config is missing or not private'
python3 - "$client_config" <<'PY' >"$evidence_dir/enrollment-summary.json"
import json, sys
c = json.load(open(sys.argv[1], encoding="utf-8"))
assert c["mode"] == "org" and c["tenant_url"] == "http://127.0.0.1:18431"
assert c["tenant_id"] == "tenant-new" and c["app_id"] == "smoke-new-app"
assert c["auth_token"] and c["refresh_token"] and c["device_id"]
json.dump({"mode": c["mode"], "tenant_id": c["tenant_id"], "device_id_present": True,
           "auth_token_present": True, "refresh_token_present": True}, sys.stdout, indent=2)
sys.stdout.write("\n")
PY
python3 - "$evidence_dir/dashboard-enrollment.json" <<'PY'
import json, sys
result = json.load(open(sys.argv[1], encoding="utf-8"))
assert result == {
    "app_id_entered": True,
    "app_id_in_browser_diagnostics": False,
    "app_id_in_process_arguments": False,
    "authenticated": True,
    "browser": "Google Chrome",
    "connect_clicked": True,
    "enrollment_post_completed": True,
    "enrolled": True,
    "isolated_profile": True,
    "javascript_exceptions": 0,
    "join_organization_clicked": True,
    "ok": True,
    "qualification_contract": "macos_installed_dashboard_enrollment_v2",
    "status_app_id_omitted": True,
    "tenant_url_entered": True,
}
PY
printf '==> Opening the installed Finder/Spotlight application through LaunchServices\n'
launcher_config_before="$(shasum -a 256 "$client_config" | awk '{print $1}')"
capture_routing "$work_dir/launcher-routing-before.json"
pgrep -x wcf-client | LC_ALL=C sort -n >"$work_dir/launcher-processes-before.txt"
launcher_canary="launcher-argument-must-not-arrive-$(openssl rand -hex 8)"
# The launcher opens the real default HTTP browser. Bind and normally close only
# that new application, including failed handoffs, before continuing qualification.
cat >"$work_dir/launcher-browser.swift" <<'LAUNCHER_SWIFT'
import AppKit
import Darwin
import Foundation

// BEGIN LAUNCHER BROWSER OWNERSHIP
struct BrowserIdentity: Equatable {
    let pid: Int32
    let uid: UInt32
    let launched: Double
    let started: Double
    let bundle: String
    let executable: String
}
enum BrowserFailure: Error { case refused(String) }

func claimBrowser(_ candidates: [NSRunningApplication], preexisting: Bool,
                  bundle: String, executable: String, uid: UInt32,
                  notBefore: Double) throws -> (NSRunningApplication, BrowserIdentity)? {
    guard !preexisting else { throw BrowserFailure.refused("default HTTP browser was already running") }
    guard candidates.count <= 1 else { throw BrowserFailure.refused("default HTTP browser identity is ambiguous") }
    guard let application = candidates.first else { return nil }
    // LaunchServices may publish the app before launchDate/executable/libproc
    // metadata is available. Leave it unclaimed until the bounded observer retries.
    guard let identity = browserIdentity(application) else { return nil }
    guard identity.uid == uid,
          identity.bundle == bundle, identity.executable == executable,
          identity.launched.isFinite, identity.launched > 0, identity.started >= notBefore,
          let current = currentBrowser(identity.pid), application.isEqual(current) else {
        throw BrowserFailure.refused("new default HTTP browser identity could not be bound")
    }
    return (application, identity)
}

struct LauncherIdentity: Equatable {
    let pid: Int32
    let bundle: String
    let executable: String
    let identifier: String
}

// A successful AppKit callback is the authority for this single launch request.
// A fast existing-client handoff can already have exited; do not require live
// libproc metadata after that legitimate exit. Available identity metadata must
// match the exact app; only the fully empty terminal sentinel below can use the
// successful same-request completion without claiming a process identity.
final class LauncherHandoff {
    let deadline: Double
    let bundle: String
    let executable: String
    let identifier: String
    let previous: [NSRunningApplication]
    private(set) var application: NSRunningApplication?
    private(set) var completionSeen = false
    private(set) var handoffObserved = false
    private(set) var identityAuthority: String?
    private(set) var failure: String?

    init(deadline: Double, bundle: String, executable: String, identifier: String,
         previous: [NSRunningApplication]) {
        self.deadline = deadline; self.bundle = bundle; self.executable = executable
        self.identifier = identifier; self.previous = previous
    }

    func complete(_ application: NSRunningApplication?, errorPresent: Bool) {
        guard !completionSeen else {
            failure = "LaunchServices returned a duplicate completion"; return
        }
        completionSeen = true
        guard browserNow() < deadline else {
            failure = "LaunchServices completion exceeded the handoff deadline"; return
        }
        guard !errorPresent, let application = application else {
            failure = "installed application failed through LaunchServices"; return
        }
        guard !previous.contains(where: { $0.isEqual(application) }) else {
            failure = "LaunchServices returned an unexpected application identity"; return
        }
        // AppKit can return this fully empty terminal object after a rapid exec
        // and exit. Authority is the successful callback for our exact prevalidated
        // bundle request, not a PID claim. Never signal this object.
        if terminalLauncherSentinel(application) {
            guard browserNow() < deadline else {
                failure = "LaunchServices completion exceeded the handoff deadline"; return
            }
            self.application = application
            identityAuthority = "successful_terminal_callback"
            handoffObserved = true
            return
        }
        guard let identity = launcherIdentity(application), identity.pid > 0,
              identity.bundle == bundle, identity.executable == executable,
              identity.identifier == identifier else {
            failure = "LaunchServices returned an unexpected application identity"; return
        }
        self.application = application
        let terminated = application.isTerminated
        guard browserNow() < deadline else {
            failure = "LaunchServices completion exceeded the handoff deadline"; return
        }
        identityAuthority = "exact_application_metadata"
        handoffObserved = terminated
    }

    func observe() throws -> Bool {
        if let failure = failure { throw BrowserFailure.refused(failure) }
        if handoffObserved { return true }
        guard browserNow() < deadline else {
            throw BrowserFailure.refused("installed application did not complete its bounded existing-client LaunchServices handoff")
        }
        if let application = application, application.isTerminated {
            guard browserNow() < deadline else {
                throw BrowserFailure.refused("installed application did not complete its bounded existing-client LaunchServices handoff")
            }
            handoffObserved = true
        }
        return handoffObserved
    }
}

func quitBrowser(_ application: NSRunningApplication, identity: BrowserIdentity,
                 observe: ((String, Bool, String) -> Void)? = nil) throws {
    func record(_ stage: String) {
        if let observe = observe {
            observe(stage, application.isTerminated, browserProcessState(identity))
        }
    }
    if application.isTerminated { record("already_terminated"); return }
    guard let current = currentBrowser(identity.pid), application.isEqual(current),
          browserIdentity(current) == identity else {
        throw BrowserFailure.refused("owned browser identity changed; refusing termination")
    }
    record("before_request")
    guard application.terminate() || application.isTerminated else {
        record("request_refused")
        throw BrowserFailure.refused("owned browser refused normal termination")
    }
    let deadline = browserNow() + 15
    record("request_returned")
    while true {
        // A late exit must not convert a missed deadline into success.
        guard browserNow() < deadline else {
            record("deadline")
            throw BrowserFailure.refused("owned browser did not exit after normal termination")
        }
        if application.isTerminated {
            guard browserNow() < deadline else {
                record("deadline")
                throw BrowserFailure.refused("owned browser did not exit after normal termination")
            }
            record("exit_observed"); return
        }
        browserPump()
    }
}
// END LAUNCHER BROWSER OWNERSHIP

func canonical(_ url: URL) -> String { url.resolvingSymlinksInPath().standardizedFileURL.path }
func browserNow() -> Double { ProcessInfo.processInfo.systemUptime }
func browserPump() { RunLoop.current.run(until: Date(timeIntervalSinceNow: 0.05)) }
func currentBrowser(_ pid: Int32) -> NSRunningApplication? { NSRunningApplication(processIdentifier: pid) }
func launcherIdentity(_ application: NSRunningApplication) -> LauncherIdentity? {
    guard let bundle = application.bundleURL, let executable = application.executableURL,
          let identifier = application.bundleIdentifier else { return nil }
    return LauncherIdentity(pid: application.processIdentifier, bundle: canonical(bundle),
                           executable: canonical(executable), identifier: identifier)
}
func terminalLauncherSentinel(_ application: NSRunningApplication) -> Bool {
    application.isTerminated && application.processIdentifier == -1 &&
        application.bundleURL == nil && application.executableURL == nil &&
        application.bundleIdentifier == nil
}
// Diagnostic only: absence must be an explicit kernel ESRCH, never unreadable
// metadata. This snapshot does not authorize signalling or change pass/fail.
func browserProcessState(_ identity: BrowserIdentity) -> String {
    var info = proc_bsdinfo()
    let size = MemoryLayout<proc_bsdinfo>.size
    errno = 0
    guard proc_pidinfo(identity.pid, PROC_PIDTBSDINFO, 0, &info, Int32(size)) == size else {
        return errno == ESRCH ? "absent" : "unreadable"
    }
    let started = Double(info.pbi_start_tvsec) + Double(info.pbi_start_tvusec) / 1_000_000
    guard info.pbi_uid == identity.uid, started == identity.started else { return "changed" }
    var path = [CChar](repeating: 0, count: 4 * Int(MAXPATHLEN))
    guard proc_pidpath(identity.pid, &path, UInt32(path.count)) > 0 else { return "unreadable" }
    return canonical(URL(fileURLWithPath: String(cString: path))) == identity.executable ? "same" : "changed"
}
func browserIdentity(_ application: NSRunningApplication) -> BrowserIdentity? {
    guard let launched = application.launchDate, let bundle = application.bundleURL,
          let executable = application.executableURL, application.processIdentifier > 0 else { return nil }
    var info = proc_bsdinfo()
    let size = MemoryLayout<proc_bsdinfo>.size
    guard proc_pidinfo(application.processIdentifier, PROC_PIDTBSDINFO, 0, &info, Int32(size)) == size else { return nil }
    var path = [CChar](repeating: 0, count: 4 * Int(MAXPATHLEN))
    guard proc_pidpath(application.processIdentifier, &path, UInt32(path.count)) > 0,
          canonical(URL(fileURLWithPath: String(cString: path))) == canonical(executable) else { return nil }
    return BrowserIdentity(pid: application.processIdentifier, uid: info.pbi_uid,
        launched: launched.timeIntervalSince1970,
        started: Double(info.pbi_start_tvsec) + Double(info.pbi_start_tvusec) / 1_000_000,
        bundle: canonical(bundle), executable: canonical(executable))
}

guard CommandLine.arguments.count == 5 else {
    FileHandle.standardError.write(Data("launcher browser: invalid phase arguments\n".utf8))
    exit(1)
}
var handoff: LauncherHandoff?
var owned: (NSRunningApplication, BrowserIdentity)?
var failure: String?
var interrupted = false
var result: [String: Any] = ["ok": false, "preexisting_browser_absent": false,
    "normal_browser_exit_observed": false, "qualification_contract": "macos_launcher_browser_ownership_v2"]
// Receive cooperative harness cleanup on the run loop; never signal the browser by PID.
let signals = [SIGTERM, SIGINT, SIGHUP].map { number -> DispatchSourceSignal in
    signal(number, SIG_IGN)
    let source = DispatchSource.makeSignalSource(signal: number, queue: .main)
    source.setEventHandler { interrupted = true }
    source.resume()
    return source
}

do {
    guard let dashboard = URL(string: CommandLine.arguments[3]), dashboard.scheme == "http",
          dashboard.host == "127.0.0.1",
          let handler = NSWorkspace.shared.urlForApplication(toOpen: dashboard),
          let bundle = Bundle(url: handler), let identifier = bundle.bundleIdentifier,
          let executable = bundle.executableURL else {
        throw BrowserFailure.refused("default HTTP browser could not be resolved")
    }
    let bundlePath = canonical(handler), executablePath = canonical(executable)
    func candidates() -> [NSRunningApplication] {
        NSWorkspace.shared.runningApplications.filter {
            $0.bundleIdentifier == identifier || $0.bundleURL.map(canonical) == bundlePath ||
                $0.executableURL.map(canonical) == executablePath
        }
    }
    _ = try claimBrowser([], preexisting: !candidates().isEmpty, bundle: bundlePath,
                         executable: executablePath, uid: getuid(), notBefore: 0)
    result["preexisting_browser_absent"] = true
    result["default_http_bundle"] = bundlePath
    result["default_http_executable"] = executablePath
    result["default_http_identifier"] = identifier
    // Kernel process-start time establishes freshness. Keep the exact AppKit
    // launchDate as an additional identity field without assuming its precision.
    let started = Date().timeIntervalSince1970
    let launcherURL = URL(fileURLWithPath: CommandLine.arguments[1])
    guard let launcherBundle = Bundle(url: launcherURL),
          let launcherExecutable = launcherBundle.executableURL,
          let launcherIdentifier = launcherBundle.bundleIdentifier else {
        throw BrowserFailure.refused("installed application bundle identity could not be resolved")
    }
    let observer = LauncherHandoff(deadline: browserNow() + 15,
        bundle: canonical(launcherURL), executable: canonical(launcherExecutable),
        identifier: launcherIdentifier, previous: NSWorkspace.shared.runningApplications)
    handoff = observer
    let configuration = NSWorkspace.OpenConfiguration()
    configuration.createsNewApplicationInstance = true
    // Preserve the original ignored/canary arguments. The production launcher
    // must discard them; the post-launch assertions below still verify that.
    configuration.arguments = ["ignored", "--tenant-url", "https://launcher.invalid",
                               "--app-id", CommandLine.arguments[2]]
    let browserDeadline = browserNow() + 60
    NSWorkspace.shared.openApplication(at: launcherURL, configuration: configuration) { application, error in
        // AppKit's completion runs on a concurrent queue. All observer state and
        // NSRunningApplication observations belong to the helper's main run loop.
        DispatchQueue.main.async { observer.complete(application, errorPresent: error != nil) }
    }
    var handoffComplete = false
    repeat {
        browserPump()
        let observed = try claimBrowser(candidates(), preexisting: false, bundle: bundlePath,
            executable: executablePath, uid: getuid(), notBefore: started)
        if let previous = owned, let observed = observed {
            guard previous.0.isEqual(observed.0), previous.1 == observed.1 else {
                throw BrowserFailure.refused("default HTTP browser changed during application launch")
            }
        }
        if owned == nil { owned = observed }
        if interrupted { failure = "LaunchServices phase interrupted" }
        if NSWorkspace.shared.urlForApplication(toOpen: dashboard).map(canonical) != bundlePath {
            failure = "default HTTP handler changed during application launch"
        }
        if failure == nil {
            do { handoffComplete = try observer.observe() }
            catch BrowserFailure.refused(let message) { failure = message }
        }
        // A failed handoff can already have queued a browser launch. Continue
        // the same bounded observation so cleanup can bind only that new app.
        if owned?.0.isTerminated == true {
            throw BrowserFailure.refused("new default HTTP browser exited before launch completed")
        }
        guard browserNow() < browserDeadline else {
            throw BrowserFailure.refused("new default HTTP browser did not finish launching within 60 seconds")
        }
    } while (failure == nil && !handoffComplete) || owned?.0.isFinishedLaunching != true
} catch BrowserFailure.refused(let message) {
    failure = (failure.map { $0 + "; " } ?? "") + message
} catch {
    failure = (failure.map { $0 + "; " } ?? "") + "LaunchServices phase failed (\(type(of: error)))"
}
// Both success and failure converge here before any later launcher assertions.
if let handoff = handoff {
    result["launchservices_completion_observed"] = handoff.completionSeen
    result["launchservices_handoff_observed"] = handoff.handoffObserved
    if let authority = handoff.identityAuthority { result["launchservices_identity_authority"] = authority }
    if failure == nil, let lateFailure = handoff.failure { failure = lateFailure }
}
if let (application, identity) = owned {
    result["pid"] = identity.pid
    result["uid"] = identity.uid
    result["launch_time"] = identity.launched
    result["process_start_time"] = identity.started
    do {
        var quitObservations: [[String: Any]] = []
        let quitStarted = browserNow()
        defer { result["browser_quit_observations"] = quitObservations }
        try quitBrowser(application, identity: identity) { stage, terminated, processState in
            // At most four fixed-stage scalar snapshots; no paths or error text.
            quitObservations.append(["stage": stage, "elapsed_seconds": browserNow() - quitStarted,
                                     "appkit_terminated": terminated, "owned_process_state": processState])
        }
        result["normal_browser_exit_observed"] = true
    } catch BrowserFailure.refused(let message) {
        failure = (failure.map { $0 + "; " } ?? "") + message
    } catch { failure = "owned browser cleanup failed" }
}
result["ok"] = failure == nil
if let failure = failure {
    result["failure"] = failure
    FileHandle.standardError.write(Data(("launcher browser: " + failure + "\n").utf8))
}
do {
    let data = try JSONSerialization.data(withJSONObject: result, options: [.prettyPrinted, .sortedKeys])
    try data.write(to: URL(fileURLWithPath: CommandLine.arguments[4]), options: .withoutOverwriting)
} catch {
    FileHandle.standardError.write(Data("launcher browser: could not retain ownership evidence\n".utf8))
    exit(1)
}
withExtendedLifetime(signals) {}
exit(failure == nil ? 0 : 1)
LAUNCHER_SWIFT
xcrun swiftc -module-cache-path "$work_dir/launcher-swift-modules" \
  "$work_dir/launcher-browser.swift" -o "$work_dir/launcher-browser"
"$work_dir/launcher-browser" "$installed_launcher_app" "$launcher_canary" "$dashboard_url" \
  "$evidence_dir/launcher-browser.json" \
  >"$evidence_dir/launcher-open.stdout.log" 2>"$evidence_dir/launcher-open.stderr.log" &
launcher_open_pid=$!
if ! wait "$launcher_open_pid"; then
  launcher_open_pid=""
  die 'installed application LaunchServices/browser ownership phase failed; inspect launcher-browser.json'
fi
launcher_open_pid=""
wait_until 'dashboard after installed application launch' 10 dashboard_status
kill -0 "$enrollment_pid" >/dev/null 2>&1 || \
  die 'installed application launch disrupted the enrolled client'
pgrep -x wcf-client | LC_ALL=C sort -n >"$work_dir/launcher-processes-after.txt"
cmp "$work_dir/launcher-processes-before.txt" "$work_dir/launcher-processes-after.txt" >/dev/null || \
  die 'installed application launch left a duplicate WCF client process'
[[ "$(shasum -a 256 "$client_config" | awk '{print $1}')" == "$launcher_config_before" ]] || \
  die 'installed application accepted launcher-supplied enrollment arguments'
! rg -F -- "$launcher_canary" "$wcf_dir/logs" "$evidence_dir/launcher-open.stdout.log" \
  "$evidence_dir/launcher-open.stderr.log" >/dev/null 2>&1 || \
  die 'installed application leaked or forwarded a launcher argument'
capture_routing "$work_dir/launcher-routing-after.json"
cmp "$work_dir/launcher-routing-before.json" "$work_dir/launcher-routing-after.json" >/dev/null || \
  die 'installed application launch changed native routing or launchd environment'
python3 - "$work_dir/status.json" "$evidence_dir/launcher-launchservices.json" \
  "$payload_launcher_sha256" "$payload_launcher_info_sha256" \
  "$payload_launcher_resources_sha256" <<'PY'
import json
import os
import sys

status = json.load(open(sys.argv[1], encoding="utf-8"))
if status.get("enrolled") is not True or status.get("authenticated") is not True:
    raise SystemExit("dashboard was not authenticated after LaunchServices launch")
payload = {
    "ok": True,
    "qualification_contract": "macos_installed_launcher_launchservices_v1",
    "bundle_identifier": "ai.webcook.wcf-client.launcher",
    "finder_spotlight_entrypoint_verified": True,
    "launchservices_open_exit": 0,
    "fixed_zero_argument_exec_verified": True,
    "unsafe_environment_scrubbing_verified": True,
    "existing_enrolled_client_preserved": True,
    "duplicate_client_absent": True,
    "dashboard_authenticated_after_launch": True,
    "enrollment_config_unchanged": True,
    "routing_and_launchd_environment_unchanged": True,
    "launcher_sha256": sys.argv[3],
    "info_plist_sha256": sys.argv[4],
    "code_resources_sha256": sys.argv[5],
}
descriptor = os.open(sys.argv[2], os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
    json.dump(payload, stream, indent=2, sort_keys=True)
    stream.write("\n")
PY
for enrollment_artifact in \
  "$evidence_dir/enrollment-client.stdout.log" \
  "$evidence_dir/enrollment-client.stderr.log" \
  "$evidence_dir/enrollment-client-command.txt" \
  "$evidence_dir/dashboard-enrollment.json" \
  "$evidence_dir/dashboard-enrollment.stdout.log" \
  "$evidence_dir/dashboard-enrollment.stderr.log" \
  "$evidence_dir/dashboard-enrollment-chrome.stderr.log" \
  "$evidence_dir/enrollment-summary.json"; do
  ! grep -Fq "$test_app_id" "$enrollment_artifact" || \
    die "App ID leaked into retained enrollment artifact: $(basename "$enrollment_artifact")"
done
kill "$enrollment_pid"
wait "$enrollment_pid" || true
enrollment_pid=""
wait_until 'one-time enrollment client shutdown' 15 dashboard_unavailable
"$installed_binary" --install >"$evidence_dir/service-install.stdout.log" \
  2>"$evidence_dir/service-install.stderr.log"
[[ -f "$launch_plist" && ! -L "$launch_plist" && "$(stat -f '%u:%Lp' "$launch_plist")" == "$(id -u):600" ]] || \
  die 'LaunchAgent plist is missing, foreign-owned, or not 0600'
plutil -lint "$launch_plist" >/dev/null
python3 - "$launch_plist" "$installed_binary" <<'PY'
import plistlib, sys
with open(sys.argv[1], "rb") as stream:
    p = plistlib.load(stream)
assert p["Label"] == "ai.webcook.wcf-client"
assert p["ProgramArguments"] == [sys.argv[2]]
assert p["EnvironmentVariables"] == {"WCF_BACKGROUND_SERVICE": "1"}
assert p["RunAtLoad"] is True and p["KeepAlive"] is True and p["ProcessType"] == "Background"
PY
! grep -Eq -- '--(app-id|tenant-url|mode|listen|dashboard|auth-token)' "$launch_plist" || \
  die 'LaunchAgent leaked mutable enrollment/runtime arguments'
wait_for_initial_gateway_policy || \
  die 'timed out waiting for LaunchAgent client and initial signed gateway policy'
[[ -f "$ca_cert" && -f "$ca_key" && "$(stat -f '%Lp' "$ca_key")" == '600' ]] || \
  die 'client CA material was not created privately'
python3 - "$work_dir/status.json" "$expected_version" <<'PY'
import json, sys
s = json.load(open(sys.argv[1], encoding="utf-8"))
assert s["version"] == sys.argv[2] and s["policy_source"] == "gateway"
assert s["tls_inspect"] and not s["tls_trusted"] and not s["system_proxy_set"]
assert not s["enforcement_ready"] and not s["routing_partial"]
assert not s["tls_trust_cleanup_required"] and s["routing_state"] == "inactive"
PY

printf '==> Creating the isolated TLS upstream and enabling native trust/routing\n'
openssl req -new -newkey rsa:2048 -nodes -sha256 -subj '/CN=claude.ai' \
  -keyout "$work_dir/upstream.key" -out "$work_dir/upstream.csr" >/dev/null 2>&1
openssl x509 -req -sha256 -days 2 -in "$work_dir/upstream.csr" -CA "$ca_cert" -CAkey "$ca_key" \
  -CAcreateserial -out "$work_dir/upstream.crt" \
  -extfile <(printf '%s\n' 'basicConstraints=critical,CA:FALSE' 'keyUsage=critical,digitalSignature,keyEncipherment' \
    'extendedKeyUsage=serverAuth' 'subjectKeyIdentifier=hash' 'authorityKeyIdentifier=keyid,issuer' \
    'subjectAltName=DNS:claude.ai,DNS:unlisted-ai.test,DNS:excluded-ai.test,DNS:secure.example.test,DNS:wcf-http.api.cohere.ai')
# Exercise strict chain and hostname verification with the runner's Python TLS
# library before changing native trust or opening the upstream listener.
python3 - "$ca_cert" "$work_dir/upstream.crt" "$work_dir/upstream.key" <<'PY'
import ssl
import sys

client_context = ssl.create_default_context(cafile=sys.argv[1])
client_context.verify_flags |= ssl.VERIFY_X509_STRICT
server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
server_context.load_cert_chain(sys.argv[2], sys.argv[3])
for hostname in ("claude.ai", "unlisted-ai.test", "excluded-ai.test", "secure.example.test",
                 "wcf-http.api.cohere.ai"):
    client_in, client_out, server_in, server_out = [ssl.MemoryBIO() for _ in range(4)]
    peers = [client_context.wrap_bio(client_in, client_out, server_hostname=hostname),
             server_context.wrap_bio(server_in, server_out, server_side=True)]
    completed = set()
    for _ in range(16):
        for index, peer in enumerate(peers):
            if index in completed:
                continue
            try:
                peer.do_handshake()
                completed.add(index)
            except (ssl.SSLWantReadError, ssl.SSLWantWriteError):
                pass
        for source, destination in ((client_out, server_in), (server_out, client_in)):
            if source.pending:
                destination.write(source.read())
        if len(completed) == 2:
            break
    else:
        raise SystemExit("strict upstream fixture TLS handshake did not converge")
PY
stage_upstream_runtime_assets "$work_dir/upstream.crt" "$work_dir/upstream.key"
# Enrollment and managed-preference tests take several minutes. Preserve benign
# host/VM updates made meanwhile, then bind insertion to this fresh snapshot.
# The helper still rejects any further change before its locked write.
capture_hosts_baseline
/usr/bin/sudo -n /usr/bin/python3 -I "$hosts_helper" add --path /etc/hosts \
  --token "$hosts_token" --baseline-sha256 "$hosts_baseline_sha256" \
  --require-root-owner "${hosts_entry_args[@]}"
hosts_changed=1
/usr/bin/sudo -n /usr/bin/python3 -I "$upstream_helper" --listen 127.0.0.1 --port 443 \
  --cert "$root_upstream_cert" --key "$root_upstream_key" --hit-log "$upstream_hits" \
  --require-root-owned-hit-log --expected-hit-log-dev "$root_upstream_hits_dev" \
  --expected-hit-log-ino "$root_upstream_hits_ino" \
  >"$evidence_dir/upstream.stdout.log" 2>"$evidence_dir/upstream.stderr.log" &
upstream_pid=$!
/usr/bin/sudo -n /usr/bin/python3 -I "$upstream_helper" --plain-http --listen 127.0.0.1 --port 80 \
  --cert "$root_upstream_cert" --key "$root_upstream_key" --hit-log "$upstream_hits" \
  --require-root-owned-hit-log --expected-hit-log-dev "$root_upstream_hits_dev" \
  --expected-hit-log-ino "$root_upstream_hits_ino" \
  >"$evidence_dir/upstream-http.stdout.log" 2>"$evidence_dir/upstream-http.stderr.log" &
upstream_http_pid=$!
wait_until 'isolated TLS upstream' 15 curl --noproxy '*' --cacert "$ca_cert" -fsS \
  --max-time 2 https://claude.ai/health
wait_until 'isolated HTTP upstream' 15 curl --noproxy '*' -fsS --max-time 2 http://claude.ai/health

printf '==> Proving the signed operator-safety route before enabling machine-wide PAC\n'
python3 - "$policy_cache" <<'PY'
import json, sys
bundle = json.load(open(sys.argv[1], encoding="utf-8"))["bundle"]
assert bundle["traffic_modes"]["macos"] == "all_plus_exclusions"
actual = bundle["traffic_exclusions"]["macos"]
for host in ("openai.com", "chatgpt.com", "oaistatic.com", "oaiusercontent.com"):
    assert {"type": "host", "value": host} in actual
proof = bundle.get("evidence_proof") or {}
assert proof.get("version") == "1" and proof.get("key_id") and proof.get("signature")
PY
curl --noproxy '*' -fsS --max-time 5 "$dashboard_url/proxy.pac" >"$work_dir/operator-safe.pac"
python3 - "$work_dir/operator-safe.pac" <<'PY'
import pathlib, subprocess, sys
pac = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
script = """function dnsDomainIs(host, domain) {
  return host.length >= domain.length && host.substring(host.length - domain.length) == domain;
}
""" + pac + """
for (const pair of [
  ["https://openai.com/", "openai.com"],
  ["https://api.openai.com/v1/responses", "api.openai.com"],
  ["https://chatgpt.com/", "chatgpt.com"],
  ["https://cdn.chatgpt.com/", "cdn.chatgpt.com"],
  ["https://oaistatic.com/", "oaistatic.com"],
  ["https://cdn.oaistatic.com/", "cdn.oaistatic.com"],
  ["https://oaiusercontent.com/", "oaiusercontent.com"],
  ["https://files.oaiusercontent.com/", "files.oaiusercontent.com"],
]) {
  if (FindProxyForURL(pair[0], pair[1]) !== "DIRECT") throw "OPERATOR_ROUTE_NOT_DIRECT";
}
"""
bootstrap = r"""
const vm = require("node:vm");
const program = require("node:fs").readFileSync(0, "utf8");
process.stdout.write("PAC_NODE_READY\n");
try {
  vm.runInNewContext(program, Object.create(null), {
    timeout: 5000, microtaskMode: "afterEvaluate",
  });
} catch (error) {
  process.exit(error === "OPERATOR_ROUTE_NOT_DIRECT" ? 41 :
    error && error.code === "ERR_SCRIPT_EXECUTION_TIMEOUT" ? 42 : 43);
}
"""
try:
    # The total allowance includes cold Node startup, compilation and IPC; JS gets only 5000ms.
    result = subprocess.run(["node", "-e", bootstrap], input=script, text=True,
                            capture_output=True, timeout=30)
except subprocess.TimeoutExpired as error:
    stage = ("Node ready marker observed" if b"PAC_NODE_READY\n" in (error.stdout or b"")
             else "Node ready marker absent")
    raise SystemExit("operator-safety PAC Node process exceeded 30s total budget (" + stage + ")") from None
except OSError:
    raise SystemExit("operator-safety PAC Node process could not start") from None
if result.returncode:
    raise SystemExit({
        41: "operator-safety PAC route is not DIRECT",
        42: "operator-safety PAC JavaScript exceeded 5000ms",
    }.get(result.returncode, "operator-safety PAC evaluation failed"))
if result.stdout != "PAC_NODE_READY\n":
    raise SystemExit("operator-safety PAC Node readiness marker missing")
PY
start_routing_watchdog initial-safe
dashboard_post '/api/proxy-env' '{"enable":true}'
wait_until 'CA trust, PAC, and complete enforcement' 60 enforcement_ready
wait_until 'independent routing watchdog' 10 routing_watchdog_ready
[[ "$(launchctl getenv HTTP_PROXY)" == "$proxy_url" ]] || die 'launchd HTTP_PROXY is not exact'
[[ "$(launchctl getenv HTTPS_PROXY)" == "$proxy_url" ]] || die 'launchd HTTPS_PROXY is not exact'
[[ "$(launchctl getenv NO_PROXY)" == "$fixture_initial_no_proxy" ]] || \
  die 'launchd NO_PROXY does not match the initial signed fixture exclusions'
[[ "$(launchctl getenv NODE_EXTRA_CA_CERTS)" == "$ca_cert" ]] || die 'launchd CA identity is not exact'
for name in http_proxy https_proxy ALL_PROXY all_proxy no_proxy REQUESTS_CA_BUNDLE \
  SSL_CERT_FILE CURL_CA_BUNDLE GIT_SSL_CAINFO AWS_CA_BUNDLE; do
  [[ -z "$(launchctl getenv "$name" 2>/dev/null || true)" ]] || die "foreign/replacement root environment survived: $name"
done
curl --noproxy '*' -fsS --max-time 10 https://example.com/ >/dev/null || \
  die 'public Web PKI failed after WCF trust installation'
python3 "$native_curl_helper" --proxy "$proxy_url" --evidence-dir "$evidence_dir" \
  --client-dir "$wcf_dir" || \
  die 'native curl inspected-connection probe failed; see native-curl-summary.json'

ownership="$wcf_dir/ca-trust-darwin-ownership.json"
[[ -f "$ownership" && "$(stat -f '%Lp' "$ownership")" == '600' ]] || die 'durable CA ownership is missing or unsafe'
read -r owned_keychain ca_fingerprint < <(python3 - "$ownership" "$login_keychain" <<'PY'
import json, sys
o = json.load(open(sys.argv[1], encoding="utf-8"))
assert o["schema_version"] == 1 and o["phase"] == "active" and o["store"] == "login"
assert o["keychain"] == sys.argv[2] and o["identity"]["sha256"]
print(o["keychain"], o["identity"]["sha256"])
PY
)
keychain_has_owned_ca() {
  local certificates
  local fingerprint="${1:-$ca_fingerprint}"
  local keychain="${2:-$owned_keychain}"
  certificates="$(security find-certificate -a -Z "$keychain")" || \
    die 'could not inspect the recorded CA keychain'
  # Consume the complete listing. grep -q can close its pipe after the hash
  # while security is still writing attributes, turning presence into SIGPIPE
  # under pipefail. Inspection errors must also never prove uninstall absence.
  LC_ALL=C /usr/bin/awk -v expected="$fingerprint" '
    $1 == "SHA-256" && $2 == "hash:" {
      candidate = $3
      gsub(":", "", candidate)
      if (toupper(candidate) == toupper(expected)) found = 1
    }
    END { exit !found }
  ' <<<"$certificates"
}
keychain_has_owned_ca || \
  die 'owned CA fingerprint is absent from the recorded keychain'
security verify-cert -q -L -l -p basic -c "$ca_cert" -N -k "$owned_keychain" || \
  die 'native trust evaluation rejected the owned CA'

helper_env=(
  env -u SSL_CERT_FILE -u REQUESTS_CA_BUNDLE -u http_proxy -u https_proxy -u ALL_PROXY -u all_proxy
  HTTP_PROXY="$proxy_url" HTTPS_PROXY="$proxy_url" NODE_EXTRA_CA_CERTS="$ca_cert"
)
printf '==> Qualifying signed all_plus_exclusions through native macOS routing\n'
# Observe policy convergence for 15s polling + four 75s routing lifecycle
# operations + 10s postcheck + 35s native IPC margin. Watchdog safety bounds stay unchanged.
"${helper_env[@]}" python3 "$role_routing_helper" --platform macos --ca-cert "$ca_cert" \
  --policy-timeout 360 \
  --macos-native-safe-only --dashboard "$dashboard_url" --gateway-url "$gateway_url" \
  --listed-url 'https://claude.ai/v1/messages' --unlisted-url 'https://unlisted-ai.test' \
  --excluded-url 'https://excluded-ai.test' --expected-proxy "$proxy_url" \
  --expected-version "$expected_version" --client-config "$client_config" \
  --policy-cache "$policy_cache" --quota-state "$quota_state" --upstream-hits "$upstream_hits" \
  --output "$evidence_dir/native-safe-routing.json"
python3 - "$evidence_dir/native-safe-routing.json" <<'PY'
import json, sys
result = json.load(open(sys.argv[1], encoding="utf-8"))
assert result["ok"] and result["qualification_contract"] == "macos_native_safe_routing_v1"
assert result["native_system_routing_verified"]
assert result["native_system_routing_modes_verified"] == ["all_plus_exclusions"]
assert result["isolated_pac_modes_verified"] == []
assert result["native_broad_mode_activation_verified"] is False
assert result["operator_safety_families_direct"]
PY

printf '==> Disabling host routing before mutable policy and isolated broad-mode qualification\n'
# Disable removes the product CA, which also signed this local HTTPS server.
# Trust only that exact non-CA leaf for SSL during isolated tests; this keeps
# upstream TLS verification intact without retaining product CA trust or PAC.
assert_root_stage_identity
[[ "$(shasum -a 256 "$root_upstream_cert" | awk '{print $1}')" == \
  "$root_upstream_cert_sha256" ]] || die 'upstream TLS fixture identity changed'
upstream_fixture_sha256="$(openssl x509 -in "$root_upstream_cert" -noout -fingerprint -sha256 | \
  tr -d ':' | cut -d= -f2)"
[[ "$upstream_fixture_sha256" =~ ^[0-9A-F]{64}$ ]] || die 'invalid upstream certificate fingerprint'
! keychain_has_owned_ca "$upstream_fixture_sha256" "$login_keychain" || \
  die 'upstream fixture certificate already exists in the login keychain'
upstream_fixture_trust_owned=1
security add-trusted-cert -r trustAsRoot -p ssl -k "$login_keychain" "$root_upstream_cert" || \
  die 'could not trust the exact isolated upstream leaf'
dashboard_post '/api/proxy-env' '{"enable":false}'
wait_until 'routing disabled for isolated policy qualification' 45 routing_disabled
finish_routing_watchdog pre-isolation-safe || die 'routing watchdog shutdown failed before isolation'
for hostname in claude.ai unlisted-ai.test excluded-ai.test secure.example.test wcf-http.api.cohere.ai; do
  security verify-cert -q -L -p ssl -n "$hostname" -c "$root_upstream_cert" -N -k "$login_keychain" || \
    die 'isolated upstream TLS verification failed after product CA removal'
done

printf '==> Exercising every managed/custom rule, policy phase, role, quota, and isolated broad mode\n'
"${helper_env[@]}" python3 "$traffic_helper" --platform macos --ca-cert "$ca_cert" \
  --macos-isolated \
  --verify-gateway-activity --gateway-url "$gateway_url" --client-config "$client_config" \
  --expected-version "$expected_version" --dashboard "$dashboard_url" --ai-url 'https://claude.ai/v1/messages' \
  --expected-proxy "$proxy_url" --corpus "$corpus" --policy-cache "$policy_cache" \
  --upstream-hits "$upstream_hits" --output "$evidence_dir/all-rules.json"
"${helper_env[@]}" python3 "$policy_helper" --platform macos --ca-cert "$ca_cert" \
  --macos-isolated \
  --dashboard "$dashboard_url" --gateway-url "$gateway_url" --listed-url 'https://claude.ai/v1/messages' \
  --expected-proxy "$proxy_url" --expected-version "$expected_version" --client-config "$client_config" \
  --policy-cache "$policy_cache" --corpus "$corpus" --upstream-hits "$upstream_hits" \
  --output "$evidence_dir/policy-phases.json"
rm -f "$quota_state"
"${helper_env[@]}" python3 "$role_routing_helper" --platform macos --ca-cert "$ca_cert" \
  --policy-timeout 360 \
  --dashboard "$dashboard_url" --gateway-url "$gateway_url" --listed-url 'https://claude.ai/v1/messages' \
  --unlisted-url 'https://unlisted-ai.test' --excluded-url 'https://excluded-ai.test' \
  --expected-proxy "$proxy_url" --expected-version "$expected_version" --client-config "$client_config" \
  --policy-cache "$policy_cache" --quota-state "$quota_state" --upstream-hits "$upstream_hits" \
  --output "$evidence_dir/role-routing-phases.json"
python3 - "$corpus" "$evidence_dir/all-rules.json" "$evidence_dir/policy-phases.json" \
  "$evidence_dir/role-routing-phases.json" "$evidence_dir/native-safe-routing.json" <<'PY'
import json, sys
corpus, rules, phases, roles, native = [json.load(open(p, encoding="utf-8")) for p in sys.argv[1:]]
assert rules["ok"] and rules["platform"] == "macos"
assert len(corpus) == 51 and rules["managed_rules_tested"] == len(corpus)
assert rules["managed_near_misses_tested"] == len(corpus)
assert rules["custom_positive_rules_tested"] == 7 and rules["custom_near_misses_tested"] == 7
assert rules["custom_exception_tests"] == 1
assert rules["custom_priority_override_verified"]
priority = rules["custom_priority_override"]
assert priority["scope"] == "local_deterministic_5_10_20"
assert priority["custom_priorities"] == [5, 10, 20]
assert priority["complete_priorities"] == [5, 10, 20, 40]
assert priority["override_applied"] is True
assert priority["not_a_substitute_for"] == "production_v2_descriptor_5_20_50"
assert rules["policy_version"] and rules["bundle_version"] and rules["application_policy_version"]
assert all(r["complete_ordered_outcomes_verified"] for r in rules["results"])
assert rules["gateway_activity_verified"] and rules["privacy_sanitized"]
assert phases["ok"] and phases["qualification_contract"] == "macos_desktop_policy_phases_v1"
assert phases["local_activity_verified"] and phases["gateway_activity_verified"] and phases["privacy_sanitized"]
assert roles["ok"] and roles["qualification_contract"] == "macos_desktop_role_routing_phases_v1"
assert roles["quota_dashboard_verified"] and roles["quota_state_verified"]
assert roles["local_activity_verified"] and roles["gateway_activity_verified"] and roles["privacy_sanitized"]
assert roles["native_system_routing_verified"] is False
assert roles["native_system_routing_modes_verified"] == []
assert roles["isolated_pac_modes_verified"] == ["ai_only", "all"]
assert roles["native_broad_mode_activation_verified"] is False
assert {r["traffic_mode"] for r in roles["routing_results"]} == {"ai_only", "all"}
assert all(r["routing_qualification"] == "isolated_pac_and_explicit_transport"
           and not r["native_system_routing_verified"] for r in roles["routing_results"])
assert any(r["id"] == "macos-routing-exclusion-lifecycle" and r["initial_types_executed"] ==
           ["host", "path", "contains", "regex"] and r["replacement_executed"] and r["removal_executed"]
           and r["operator_safety_exclusions_verified"] and r["native_system_routing_verified"]
           and r["native_exclusion_type"] == "host"
           and r["url_exclusion_qualification"] == "explicit_full_url_pac_evaluation"
           and r["replacement_native_proxy_direct_delta"] == 0
           and r["withdrawn_native_proxy_direct_delta"] == 1
           and r["removed_native_proxy_direct_delta"] == 1
           for r in native["routing_results"])
PY

printf '==> Installing the exact release extension in two isolated Google Chrome profiles and exercising the full rule matrix\n'
extension_evidence_dir="$evidence_dir/chrome-extension"
mkdir -m 0700 "$extension_evidence_dir"
"$extension_smoke_helper" \
  --browser-mode native \
  --browser "$chrome" \
  --extension-install-mode macos-ui \
  --extension-zip "$extension_zip" \
  --expected-version "$expected_extension_version" \
  --corpus "$corpus" \
  --desktop-report "$evidence_dir/all-rules.json" \
  --evidence-dir "$extension_evidence_dir" \
  --state-parent "$work_dir" \
  --gateway-url "$gateway_url" \
  --profile-prefix macos-extension
python3 - "$extension_evidence_dir/extension-package.json" \
  "$extension_evidence_dir/macos-extension-summary.json" \
  "$extension_sha256" "$expected_extension_version" <<'PY'
import json
import sys

package = json.load(open(sys.argv[1], encoding="utf-8"))
summary = json.load(open(sys.argv[2], encoding="utf-8"))
if (
    package.get("ok") is not True
    or package.get("archive_sha256") != sys.argv[3]
    or package.get("name") != "Bypass Gateway Sensor"
    or package.get("version") != sys.argv[4]
    or summary.get("ok") is not True
    or summary.get("qualification_contract") != "extension_full_rule_parity_v2"
    or summary.get("extension_install_mode") != "macos-ui"
    or summary.get("profile_count") != 2
    or summary.get("case_count") != 242
    or summary.get("extension_usage_events") != 170
    or summary.get("sensor_events") != 384
    or summary.get("application_policy_phases")
        != ["monitor", "denylist", "allowlist", "rule-controls"]
    or summary.get("telemetry_verified") is not True
    or summary.get("evidence_proof_verified") is not True
    or summary.get("refresh_verified") is not True
    or summary.get("cleanup_verified") is not True
):
    raise SystemExit("two-profile Google Chrome extension evidence is incomplete")
profiles = summary.get("profiles") or []
if len(profiles) != 2 or len({item.get("device_id") for item in profiles}) != 2 \
        or not all(item.get("restart_ok") is True and item.get("cases") == 121
                   for item in profiles):
    raise SystemExit("Google Chrome extension profile/restart evidence is incomplete")
PY

printf '==> Exercising two persistent Chrome profiles in isolated monitor, block, application, and routing cases\n'
python3 "$chrome_profiles_helper" --chrome "$chrome" --dashboard "$dashboard_url" \
  --gateway-url "$gateway_url" --proxy "$proxy_url" --client-config "$client_config" \
  --policy-cache "$policy_cache" --upstream-hits "$upstream_hits" \
  --profiles-dir "$work_dir/isolated-chrome-profiles" \
  --output "$evidence_dir/isolated-chrome-profiles.json"
python3 - "$evidence_dir/isolated-chrome-profiles.json" <<'PY'
import json, sys
result = json.load(open(sys.argv[1], encoding="utf-8"))
assert result["ok"] and result["qualification_contract"] == "macos_isolated_chrome_profiles_v1"
assert result["browser_profiles"] == 2 and result["cycles_per_profile"] == 2
assert result["profile_restart_verified"] and result["case_count"] == 12
assert result["case_classes"] == ["monitor", "application_block", "routing_direct"]
assert result["native_system_routing_verified"] is False
assert result["native_broad_mode_activation_verified"] is False
assert result["local_activity_verified"] and result["gateway_activity_verified"]
assert result["exact_upstream_counts_verified"] and result["privacy_sanitized"]
assert result["commands_contained_app_id"] is False and result["app_id_matches_expected"]
PY

printf '==> Restoring safety-signed native routing under a fresh watchdog\n'
remove_upstream_fixture_trust || die 'could not remove isolated upstream leaf trust'
start_routing_watchdog post-isolation-safe
dashboard_post '/api/proxy-env' '{"enable":true}'
wait_until 'restored CA trust and native routing' 60 enforcement_ready
wait_until 'fresh independent routing watchdog' 10 routing_watchdog_ready

printf '==> Verifying HTTP, HTTPS, WebSocket, and WSS through the installed proxy\n'
python3 - "$proxy_url" "$ca_cert" "$dashboard_url/api/requests" \
  "$work_dir/protocol-before.json" "$evidence_dir/protocol-responses.json" <<'PY'
import base64
import hashlib
import http.client
import json
import ssl
import sys
import urllib.parse
import urllib.request

proxy = urllib.parse.urlsplit(sys.argv[1])
if proxy.scheme != "http" or proxy.hostname not in ("127.0.0.1", "localhost") or proxy.port is None:
    raise SystemExit("the smoke proxy is not an explicit loopback HTTP endpoint")
direct = urllib.request.build_opener(urllib.request.ProxyHandler({}))
with direct.open(sys.argv[3], timeout=5) as response:
    before_rows = json.load(response)
with open(sys.argv[4], "x", encoding="utf-8") as stream:
    json.dump({
        "request_ids": sorted({
            row.get("request_id") for row in before_rows
            if isinstance(row.get("request_id"), str) and row.get("request_id")
        })
    }, stream, separators=(",", ":"), sort_keys=True)
    stream.write("\n")

tls_context = ssl.create_default_context(cafile=sys.argv[2])
tls_context.minimum_version = ssl.TLSVersion.TLSv1_2

def receive_exact(sock, length):
    chunks = []
    remaining = length
    while remaining:
        chunk = sock.recv(remaining)
        if not chunk:
            raise RuntimeError("websocket peer closed before completing the echo frame")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)

cases = [
    {"id": "proxy_http", "scheme": "http", "host": "claude.ai", "path": "/protocol-http",
     "status": 200, "upgrade": False},
    {"id": "proxy_https", "scheme": "https", "host": "claude.ai", "path": "/protocol-https",
     "status": 200, "upgrade": False},
    {"id": "websocket", "scheme": "http", "host": "claude.ai", "path": "/websocket-smoke-ws",
     "status": 101, "upgrade": True},
    {"id": "websocket_secure", "scheme": "https", "host": "claude.ai",
     "path": "/websocket-smoke-wss", "status": 101, "upgrade": True},
]
results = []
for case in cases:
    if case["scheme"] == "https":
        connection = http.client.HTTPSConnection(
            proxy.hostname, proxy.port, timeout=10, context=tls_context
        )
        connection.set_tunnel(case["host"], 443)
        target = case["path"]
    else:
        connection = http.client.HTTPConnection(proxy.hostname, proxy.port, timeout=10)
        target = f'http://{case["host"]}{case["path"]}'
    headers = {
        "Host": case["host"],
        "User-Agent": "wcf-macos-native-protocol-smoke/1",
        "Accept": "text/html,application/json",
    }
    websocket_accept = ""
    websocket_payload = b""
    websocket_frame_echo = False
    if case["upgrade"]:
        raw_key = hashlib.sha256(case["id"].encode("ascii")).digest()[:16]
        key = base64.b64encode(raw_key).decode("ascii")
        headers.update({
            "Connection": "Upgrade",
            "Upgrade": "websocket",
            "Sec-WebSocket-Version": "13",
            "Sec-WebSocket-Key": key,
        })
        websocket_accept = base64.b64encode(hashlib.sha1(
            (key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode("ascii")
        ).digest()).decode("ascii")
        websocket_payload = f'wcf-macos-websocket-smoke:{case["id"]}'.encode("utf-8")
    try:
        connection.request("GET", target, headers=headers)
        response = connection.getresponse()
        status = response.status
        response_headers = {name.lower(): value for name, value in response.getheaders()}
        if status != case["status"]:
            raise RuntimeError(f'{case["id"]}: HTTP {status}, expected {case["status"]}')
        if case["upgrade"]:
            if response_headers.get("upgrade", "").lower() != "websocket":
                raise RuntimeError(f'{case["id"]}: upstream omitted the WebSocket Upgrade response')
            if "upgrade" not in response_headers.get("connection", "").lower():
                raise RuntimeError(f'{case["id"]}: upstream omitted Connection: Upgrade')
            if response_headers.get("sec-websocket-accept") != websocket_accept:
                raise RuntimeError(f'{case["id"]}: Sec-WebSocket-Accept was invalid')
            if len(websocket_payload) > 125 or connection.sock is None:
                raise RuntimeError(f'{case["id"]}: websocket smoke client state is invalid')
            mask = hashlib.sha256((case["id"] + ":mask").encode("ascii")).digest()[:4]
            encoded = bytes(
                value ^ mask[index % 4] for index, value in enumerate(websocket_payload)
            )
            connection.sock.sendall(
                bytes((0x81, 0x80 | len(websocket_payload))) + mask + encoded
            )
            frame_header = receive_exact(connection.sock, 2)
            if frame_header != bytes((0x81, len(websocket_payload))):
                raise RuntimeError(f'{case["id"]}: echoed WebSocket frame header was invalid')
            if receive_exact(connection.sock, len(websocket_payload)) != websocket_payload:
                raise RuntimeError(f'{case["id"]}: echoed WebSocket text payload differed')
            websocket_frame_echo = True
            body = b""
        else:
            body = response.read(1 << 20)
    finally:
        connection.close()
    if not case["upgrade"] and b"WCF Linux browser upstream OK" not in body:
        raise SystemExit(f'{case["id"]}: deterministic upstream body was absent')
    results.append({
        "id": case["id"], "scheme": case["scheme"], "host": case["host"],
        "path": case["path"], "status": status,
        "websocket_upgrade_verified": case["upgrade"],
        "websocket_frame_echo_verified": websocket_frame_echo,
        "websocket_payload_sha256": (
            hashlib.sha256(websocket_payload).hexdigest() if websocket_payload else ""
        ),
    })
with open(sys.argv[5], "x", encoding="utf-8") as stream:
    json.dump({"ok": True, "cases": results}, stream, indent=2, sort_keys=True)
    stream.write("\n")
PY

printf '==> Verifying two persistent Chrome profiles before and after restart through the safe native PAC\n'
for cycle in 1 2; do
  chrome_pids=()
  browser_urls=(
    "https://claude.ai/browser-profile-1-cycle-$cycle"
    "http://wcf-http.api.cohere.ai/browser-profile-2-cycle-$cycle"
  )
  for profile_number in 1 2; do
    profile="$work_dir/native-chrome-profile-$profile_number"
    "$chrome" --headless=new --disable-gpu --disable-quic --disable-background-networking \
      --disable-background-mode --disable-component-update --disable-sync \
      --disable-features=HttpsUpgrades,HttpsFirstModeV2,HttpsFirstBalancedModeAutoEnable \
      --no-first-run --no-default-browser-check --user-data-dir="$profile" \
      --dump-dom "${browser_urls[$((profile_number - 1))]}" \
      >"$evidence_dir/native-chrome-profile-$profile_number-cycle-$cycle.dom.html" \
      2>"$evidence_dir/native-chrome-profile-$profile_number-cycle-$cycle.stderr.log" &
    chrome_pids+=("$!")
  done
  for chrome_pid in "${chrome_pids[@]}"; do
    wait "$chrome_pid" || die 'a Chrome profile failed the native system-routing journey'
  done
  for profile_number in 1 2; do
    grep -Fq 'WCF Linux browser upstream OK' \
      "$evidence_dir/native-chrome-profile-$profile_number-cycle-$cycle.dom.html" || \
      die "Chrome profile $profile_number cycle $cycle did not reach the isolated upstream"
  done
done
python3 - "$dashboard_url/api/requests" "$gateway_url/report" \
  "$work_dir/protocol-before.json" "$policy_cache" "$client_config" "$expected_version" \
  "$upstream_hits" "$evidence_dir/protocol-activity.json" \
  "$evidence_dir/protocol-responses.json" <<'PY'
import hashlib
import json
import re
import sys
import time
import urllib.request
import uuid

direct = urllib.request.build_opener(urllib.request.ProxyHandler({}))
before = set(json.load(open(sys.argv[3], encoding="utf-8"))["request_ids"])
cache = json.load(open(sys.argv[4], encoding="utf-8"))
bundle = cache.get("bundle") or {}
config = json.load(open(sys.argv[5], encoding="utf-8"))
proof = bundle.get("evidence_proof") or {}
response_evidence = json.load(open(sys.argv[9], encoding="utf-8"))
if not (proof.get("version") == "1" and proof.get("key_id") and proof.get("signature")):
    raise SystemExit("active policy cache has no signed evidence proof")
cases = [
    {"id": "proxy_http", "scheme": "http", "host": "claude.ai", "path": "/protocol-http",
     "status": 200, "provider": "Claude", "application_id": "claude"},
    {"id": "proxy_https", "scheme": "https", "host": "claude.ai", "path": "/protocol-https",
     "status": 200, "provider": "Claude", "application_id": "claude"},
    {"id": "websocket", "scheme": "http", "host": "claude.ai", "path": "/websocket-smoke-ws",
     "status": 101, "provider": "Claude", "application_id": "claude"},
    {"id": "websocket_secure", "scheme": "https", "host": "claude.ai",
     "path": "/websocket-smoke-wss", "status": 101, "provider": "Claude", "application_id": "claude"},
    {"id": "chrome_https_cycle_1", "scheme": "https", "host": "claude.ai",
     "path": "/browser-profile-1-cycle-1", "status": 200, "provider": "Claude",
     "application_id": "claude"},
    {"id": "chrome_http_cycle_1", "scheme": "http", "host": "wcf-http.api.cohere.ai",
     "path": "/browser-profile-2-cycle-1", "status": 200, "provider": "Cohere",
     "application_id": ""},
    {"id": "chrome_https_cycle_2", "scheme": "https", "host": "claude.ai",
     "path": "/browser-profile-1-cycle-2", "status": 200, "provider": "Claude",
     "application_id": "claude"},
    {"id": "chrome_http_cycle_2", "scheme": "http", "host": "wcf-http.api.cohere.ai",
     "path": "/browser-profile-2-cycle-2", "status": 200, "provider": "Cohere",
     "application_id": ""},
]
response_cases = {item.get("id"): item for item in response_evidence.get("cases") or []}
if response_evidence.get("ok") is not True or set(response_cases) != {
        "proxy_http", "proxy_https", "websocket", "websocket_secure"}:
    raise SystemExit("protocol response evidence is incomplete")
for case in cases[:4]:
    response_case = response_cases[case["id"]]
    for field in ("scheme", "host", "path", "status"):
        if response_case.get(field) != case[field]:
            raise SystemExit(f'{case["id"]}: protocol response {field} is wrong')
    is_websocket = case["status"] == 101
    websocket_payload = (f'wcf-macos-websocket-smoke:{case["id"]}'.encode("utf-8")
                         if is_websocket else b"")
    if response_case.get("websocket_upgrade_verified") != is_websocket or \
            response_case.get("websocket_frame_echo_verified") != is_websocket or \
            response_case.get("websocket_payload_sha256", "") != (
                hashlib.sha256(websocket_payload).hexdigest() if websocket_payload else ""
            ):
        raise SystemExit(f'{case["id"]}: WebSocket handshake/frame evidence is wrong')

def read_url(url):
    with direct.open(url, timeout=5) as response:
        return json.load(response)

# These are page visits and a non-generation WebSocket control payload. Keep
# their exact local transport evidence, without charging organization AI usage.
deadline = time.monotonic() + 15
observed_since = None
while True:
    rows = read_url(sys.argv[1])
    report = read_url(sys.argv[2])
    selected = {}
    for case in cases:
        matches = [row for row in rows if row.get("request_id") not in before and
                   row.get("host") == case["host"] and row.get("path") == case["path"]]
        expected_methods = ["GET", "WEBSOCKET"] if case["status"] == 101 else ["GET"]
        if any(row.get("method") not in expected_methods for row in matches) or any(
                sum(row.get("method") == method for row in matches) > 1
                for method in expected_methods):
            raise SystemExit(f'{case["id"]}: duplicate or unexpected local transport Activity')
        if len(matches) == len(expected_methods) and all(
                row.get("action") != "pending" for row in matches):
            selected[case["id"]] = matches
        request_ids = {row.get("request_id") for row in matches}
        events = [event for event in report.get("usage_events") or []
                  if event.get("path") == case["path"] or event.get("request_id") in request_ids]
        if events:
            raise SystemExit(f'{case["id"]}: non-generation transport incorrectly entered AI usage')
    if len(selected) == len(cases):
        if observed_since is None:
            observed_since = time.monotonic()
        if time.monotonic() - observed_since >= 1.5:
            break
    else:
        observed_since = None
    if time.monotonic() >= deadline:
        missing_local = [case["id"] for case in cases if case["id"] not in selected]
        raise SystemExit(f"protocol Activity timed out; local={missing_local}")
    time.sleep(.1)

safe_results = []
for case in cases:
    expected_application = {
        "application_policy_version": (bundle.get("application_policy") or {}).get("version"),
        "application_id": case["application_id"],
        "application_intent": "inherit",
        "application_disposition": "monitor",
        "application_reason": "application_monitor_only",
    }
    request_ids = []
    for local in selected[case["id"]]:
        try:
            uuid.UUID(local.get("request_id", ""))
        except ValueError as error:
            raise SystemExit(f'{case["id"]}: local Activity request ID is invalid') from error
        request_ids.append(local["request_id"])
        if local.get("status_code") != case["status"] or local.get("action") != "direct":
            raise SystemExit(f'{case["id"]}: local Activity transport result is wrong')
        if local.get("provider") != case["provider"] or local.get("verdict") != "observe":
            raise SystemExit(f'{case["id"]}: local Activity provider/verdict is wrong')
        if local.get("policy_version") != bundle.get("policy_version") or local.get("bundle_version") != bundle.get("bundle_version"):
            raise SystemExit(f'{case["id"]}: local Activity signed policy identity is wrong')
        if (local.get("matched_rules") or []) != ["application-policy"] or (local.get("rule_outcomes") or []):
            raise SystemExit(f'{case["id"]}: local Activity policy projection is wrong')
        if not local.get("full_url", "").startswith(case["scheme"] + "://"):
            raise SystemExit(f'{case["id"]}: expected {case["scheme"].upper()} was upgraded or downgraded')
        for field, expected in expected_application.items():
            if local.get(field, "") != expected:
                raise SystemExit(f'{case["id"]}: local Activity {field} is wrong')
    if len(set(request_ids)) != len(request_ids):
        raise SystemExit(f'{case["id"]}: handshake and frame reused an Activity request ID')
    safe_results.append({
        "id": case["id"], "scheme": case["scheme"], "host": case["host"],
        "path": case["path"], "status": case["status"], "request_ids": request_ids,
        "local_activity_verified": True, "gateway_activity_absence_verified": True,
        "signed_policy_identity_verified": True, "privacy_sanitized": True,
        "websocket_frame_echo_verified": case["status"] == 101,
        "websocket_frame_activity_verified": case["status"] == 101,
    })

case_hits = {case["id"]: [] for case in cases}
with open(sys.argv[7], encoding="utf-8") as stream:
    for line in stream:
        hit = json.loads(line)
        for case in cases:
            if hit.get("path") == case["path"]:
                case_hits[case["id"]].append(hit)
hit_counts = {case_id: len(hits) for case_id, hits in case_hits.items()}
if any(count != 1 for count in hit_counts.values()):
    raise SystemExit(f"protocol upstream hit counts are not exact: {hit_counts}")
for case in cases:
    payload = (f'wcf-macos-websocket-smoke:{case["id"]}'.encode("utf-8")
               if case["status"] == 101 else b"")
    hit = case_hits[case["id"]][0]
    if hit.get("body_bytes") != len(payload) or \
            hit.get("body_sha256") != hashlib.sha256(payload).hexdigest():
        raise SystemExit(f'{case["id"]}: upstream did not record the exact WebSocket payload')
with open(sys.argv[8], "x", encoding="utf-8") as stream:
    json.dump({
        "ok": True,
        "qualification_contract": "macos_native_protocol_activity_v2",
        "protocols": ["http", "https", "websocket", "wss"],
        "browser_profiles": 2,
        "browser_profile_cycles": 2,
        "browser_profile_restart_verified": True,
        "cases": safe_results,
    }, stream, indent=2, sort_keys=True)
    stream.write("\n")
PY

if [[ "${WCF_MACOS_SAFARI_WEBDRIVER:-0}" == "1" ]]; then
  printf '==> Verifying shipping Safari through the native PAC and login-Keychain trust\n'
  python3 "$safari_helper" \
    --package "$package" \
    --expected-version "$expected_version" \
    --expected-build "$expected_build" \
    --source-commit "$source_commit" \
    --dashboard-url "$dashboard_url" \
    --gateway-url "$gateway_url" \
    --client-config "$client_config" \
    --policy-cache "$policy_cache" \
    --ca-cert "$ca_cert" \
    --ca-ownership "$ownership" \
    --upstream-hits "$upstream_hits" \
    --pac-url "$pac_url" \
    --driver-port 18432 \
    --output "$evidence_dir/safari-attestation.json"
fi

printf '==> Proving root broker crash recovery from an active durable PAC journal\n'
broker_journal_present || die 'active enforcement has no protected broker recovery journal'
broker_journal_before_sha256="$(broker_active_journal_sha256)"
[[ "$broker_journal_before_sha256" =~ ^[0-9a-f]{64}$ ]] || \
  die 'active broker journal has no safe pre-crash identity'
broker_before_crash="$(broker_pid)"
[[ "$broker_before_crash" =~ ^[0-9]+$ ]] || die 'routing broker has no running PID before crash test'
client_before_broker_crash="$(launchagent_pid)"
[[ "$client_before_broker_crash" =~ ^[0-9]+$ ]] || die 'client has no running PID before broker crash test'
# Target the launchd service rather than a sampled privileged PID. This binds
# crash injection to the exact registered broker even if its PID exits or is
# reused between inspection and the privileged operation.
/usr/bin/sudo -n /bin/launchctl kill SIGKILL "$broker_target"
wait_until 'routing broker crash restart' 30 bash -c \
  'pid="$(launchctl print "$1" 2>/dev/null | awk '\''/^[[:space:]]*pid = [0-9]+/ && !found {print $3; found=1}'\'')"; [[ "$pid" =~ ^[0-9]+$ && "$pid" != "$2" ]]' \
  _ "$broker_target" "$broker_before_crash"
# Do not require a transient journal-absent/probe sample: the replacement
# client may legitimately reacquire immediately, and broker maintenance probes
# intentionally reject an active journal. Socket publication plus the changed
# client PID, fresh journal, signed-policy readiness, and correlated native-PAC
# Activity below prove the recovery sequence without that sampling race.
wait_until 'routing broker socket publication after crash' 30 broker_ready
broker_after_crash="$(broker_pid)"
wait_until 'automatic client restart after broker crash' 75 bash -c \
  'pid="$(launchctl print "$1" 2>/dev/null | awk '\''/^[[:space:]]*pid = [0-9]+/ && !found {print $3; found=1}'\'')"; [[ "$pid" =~ ^[0-9]+$ && "$pid" != "$2" ]]' \
  _ "$launch_target" "$client_before_broker_crash"
wait_until 'routing reacquisition after broker crash' 45 remote_policy_ready
wait_until 'fresh protected broker journal after reacquisition' 20 broker_journal_present
broker_journal_after_sha256="$(broker_active_journal_sha256)"
[[ "$broker_journal_after_sha256" =~ ^[0-9a-f]{64}$ && \
  "$broker_journal_after_sha256" != "$broker_journal_before_sha256" ]] || \
  die 'routing broker recovery did not publish a fresh active journal identity'
client_after_broker_crash="$(launchagent_pid)"
sleep 35
[[ "$(launchagent_pid)" == "$client_after_broker_crash" ]] || \
  die 'broker crash recovery caused a repeated client restart loop'
[[ "$(broker_pid)" == "$broker_after_crash" ]] || \
  die 'broker crash recovery caused a repeated broker restart loop'
broker_ready || die 'routing broker was not ready after the restart stability dwell'
broker_journal_present || die 'fresh protected broker journal disappeared after the restart stability dwell'
[[ "$(broker_active_journal_sha256)" == "$broker_journal_after_sha256" ]] || \
  die 'fresh active broker journal changed during the restart stability dwell'
remote_policy_ready || die 'native routing or signed policy was not ready after the restart stability dwell'
printf 'broker_before_pid=%s\nbroker_after_pid=%s\nclient_before_pid=%s\nclient_after_pid=%s\nrestart_stable_seconds=35\njournal_phase=active\njournal_before_sha256=%s\njournal_after_sha256=%s\njournal_fresh=true\n' \
  "$broker_before_crash" "$broker_after_crash" "$client_before_broker_crash" \
  "$client_after_broker_crash" "$broker_journal_before_sha256" \
  "$broker_journal_after_sha256" >"$evidence_dir/routing-broker-crash-recovery.txt"

curl -fsS "$dashboard_url/api/requests" >"$work_dir/broker-recovery-before.json"
broker_recovery_upstream_before="$(wc -l <"$upstream_hits" | tr -d ' ')"
"$chrome" --headless=new --disable-gpu --disable-quic --disable-background-networking \
  --disable-background-mode --disable-component-update --disable-sync \
  --disable-features=HttpsUpgrades,HttpsFirstModeV2,HttpsFirstBalancedModeAutoEnable \
  --no-first-run --no-default-browser-check \
  --user-data-dir="$work_dir/native-chrome-broker-recovery" \
  --dump-dom https://claude.ai/routing-broker-auto-recovery \
  >"$work_dir/broker-recovery-response.txt" \
  2>"$evidence_dir/routing-broker-native-chrome.stderr.log" || \
  die 'native Chrome traffic failed after automatic broker recovery'
grep -Fq '>WCF native generation recovery OK</output>' "$work_dir/broker-recovery-response.txt" || \
  die 'native PAC-routed traffic did not recover after the automatic client restart'
python3 - "$dashboard_url/api/requests" "$gateway_url/report" \
  "$work_dir/broker-recovery-before.json" "$policy_cache" "$client_config" \
  "$expected_version" "$upstream_hits" "$broker_recovery_upstream_before" \
  "$evidence_dir/routing-broker-activity-continuity.json" \
  "$broker_journal_before_sha256" "$broker_journal_after_sha256" <<'PY'
import hashlib
import json
import re
import sys
import time
import urllib.request
import uuid

direct = urllib.request.build_opener(urllib.request.ProxyHandler({}))
before = {row.get("request_id") for row in json.load(open(sys.argv[3], encoding="utf-8"))}
cache = json.load(open(sys.argv[4], encoding="utf-8"))
bundle = cache.get("bundle") or {}
config = json.load(open(sys.argv[5], encoding="utf-8"))
proof = bundle.get("evidence_proof") or {}

def read_url(url):
    with direct.open(url, timeout=5) as response:
        return json.load(response)

deadline = time.monotonic() + 15
while True:
    rows = [row for row in read_url(sys.argv[1])
            if row.get("request_id") not in before and
            row.get("host") == "claude.ai" and
            row.get("path") == "/routing-broker-auto-recovery/v1/messages"]
    if len(rows) > 1:
        raise SystemExit("automatic broker recovery duplicated local Activity")
    events = []
    if rows:
        events = [event for event in (read_url(sys.argv[2]).get("usage_events") or [])
                  if event.get("request_id") == rows[0].get("request_id")]
        if len(events) > 1:
            raise SystemExit("automatic broker recovery duplicated gateway Activity")
    if len(rows) == 1 and len(events) == 1:
        break
    if time.monotonic() >= deadline:
        raise SystemExit("automatic broker recovery Activity did not arrive exactly once")
    time.sleep(.1)

# A desktop usage request has a bounded five-second reporting context. Keep
# sampling beyond that complete retry/auth-refresh window so a delayed duplicate
# cannot arrive after this proof has already claimed exact-once delivery.
request_id = rows[0].get("request_id")
stability_deadline = time.monotonic() + 6
while time.monotonic() < stability_deadline:
    time.sleep(min(.1, max(0, stability_deadline - time.monotonic())))
    rows = [row for row in read_url(sys.argv[1])
            if row.get("request_id") not in before and
            row.get("host") == "claude.ai" and
            row.get("path") == "/routing-broker-auto-recovery/v1/messages"]
    events = [event for event in (read_url(sys.argv[2]).get("usage_events") or [])
              if event.get("request_id") == request_id]
    if len(rows) != 1 or rows[0].get("request_id") != request_id or len(events) != 1:
        raise SystemExit("automatic broker recovery Activity was not exact-once after retry dwell")

local = rows[0]
event = events[0]
uuid.UUID(local.get("request_id", ""))
expected_application = {
    "application_policy_version": (bundle.get("application_policy") or {}).get("version"),
    "application_id": "claude",
    "application_intent": "inherit",
    "application_disposition": "monitor",
    "application_reason": "application_monitor_only",
}
if local.get("host") != "claude.ai" or \
        local.get("path") != "/routing-broker-auto-recovery/v1/messages" or \
        local.get("method") != "POST" or local.get("status_code") != 200 or \
        local.get("action") != "direct" or local.get("provider") != "Claude" or \
        local.get("verdict") != "observe" or \
        (local.get("matched_rules") or []) != ["application-policy"] or \
        (local.get("rule_outcomes") or []) or \
        local.get("policy_version") != bundle.get("policy_version") or \
        local.get("bundle_version") != bundle.get("bundle_version") or \
        not local.get("full_url", "").startswith("https://"):
    raise SystemExit("automatic broker recovery local Activity has wrong enforcement evidence")
for field, expected in expected_application.items():
    if local.get(field, "") != expected:
        raise SystemExit(f"automatic broker recovery local Activity {field} is wrong")
if event.get("usage_schema_version") != 2 or event.get("source") != "macos" or \
        event.get("version") != sys.argv[6] or event.get("device_id") != config.get("device_id"):
    raise SystemExit("automatic broker recovery gateway Activity has wrong identity or privacy evidence")
for field in ("host", "path", "status_code", "provider", "verdict", "matched_rules",
              "rule_outcomes", "policy_version", "bundle_version"):
    empty = [] if field in {"matched_rules", "rule_outcomes"} else ""
    local_value, event_value = local.get(field, empty), event.get(field, empty)
    if field in {"matched_rules", "rule_outcomes"}:
        # The gateway report emits nil Go slices as null; local Activity can
        # omit empty slices. Normalize only absence, retaining strict list types.
        local_value = [] if local_value is None else local_value
        event_value = [] if event_value is None else event_value
        if not isinstance(local_value, list) or not isinstance(event_value, list):
            raise SystemExit(f"automatic broker recovery {field} is not a list")
    if event_value != local_value:
        raise SystemExit(f"automatic broker recovery gateway {field} differs from local Activity")
for field, expected in expected_application.items():
    if event.get(field, "") != expected:
        raise SystemExit(f"automatic broker recovery gateway {field} is wrong")
if event.get("evidence_proof") != proof or event.get("user_prompt", "") or \
        event.get("ai_response", ""):
    raise SystemExit("automatic broker recovery gateway Activity has wrong proof or privacy evidence")
hits = [json.loads(line) for line in open(sys.argv[7], encoding="utf-8")]
probe_hits = [hit for hit in hits if hit.get("path") == "/routing-broker-auto-recovery/v1/messages"]
page_hits = [hit for hit in hits if hit.get("path") == "/routing-broker-auto-recovery"]
if len(hits) != int(sys.argv[8]) + 2 or len(probe_hits) != 1 or len(page_hits) != 1:
    raise SystemExit("automatic broker recovery traffic did not reach the controlled upstream exactly once")
payload = json.dumps({"model": "claude-smoke", "messages": [
    {"role": "user", "content": "native broker recovery probe"}]}, separators=(",", ":")).encode()
if probe_hits[0].get("method") != "POST" or probe_hits[0].get("body_bytes") != len(payload) or \
        probe_hits[0].get("body_sha256") != hashlib.sha256(payload).hexdigest() or \
        page_hits[0].get("method") != "GET" or page_hits[0].get("body_bytes") != 0:
    raise SystemExit("automatic broker recovery did not send the exact native generation")
page_rows = [row for row in read_url(sys.argv[1]) if row.get("request_id") not in before and
             row.get("host") == "claude.ai" and row.get("path") == "/routing-broker-auto-recovery"]
if len(page_rows) != 1 or page_rows[0].get("method") != "GET" or \
        page_rows[0].get("status_code") != 200 or page_rows[0].get("action") != "direct":
    raise SystemExit("automatic broker recovery page has no exact successful local Activity")
if any(event.get("path") == "/routing-broker-auto-recovery" or
       event.get("request_id") == page_rows[0].get("request_id")
       for event in read_url(sys.argv[2]).get("usage_events") or []):
    raise SystemExit("automatic broker recovery page incorrectly entered AI usage")
with open(sys.argv[9], "x", encoding="utf-8") as stream:
    if not all(re.fullmatch(r"[0-9a-f]{64}", value) for value in sys.argv[10:12]) or \
            sys.argv[10] == sys.argv[11]:
        raise SystemExit("automatic broker recovery journal identity is not fresh")
    json.dump({
        "ok": True,
        "request_id": local["request_id"],
        "automatic_client_restart": True,
        "routing_reacquired": True,
        "native_pac_routed_chrome": True,
        "local_activity_verified": True,
        "gateway_activity_verified": True,
        "signed_evidence_verified": True,
        "privacy_sanitized": True,
        "upstream_hits": 2,
        "native_generation_verified": True,
        "page_gateway_activity_absence_verified": True,
        "activity_exact_once_dwell_seconds": 6,
        "post_retry_window_exact_once_verified": True,
        "journal_phase": "active",
        "journal_before_sha256": sys.argv[10],
        "journal_after_sha256": sys.argv[11],
        "fresh_journal_verified": True,
    }, stream, indent=2, sort_keys=True)
    stream.write("\n")
PY

printf '==> Proving LaunchAgent restart, offline LKG enforcement, recovery, and package upgrade restart\n'
first_pid="$(launchagent_pid)"
[[ "$first_pid" =~ ^[0-9]+$ ]] || die 'LaunchAgent has no running PID'
launchctl kill SIGTERM "$launch_target"
wait_until 'LaunchAgent restart' 30 bash -c \
  'pid="$(launchctl print "$1" 2>/dev/null | awk '\''/^[[:space:]]*pid = [0-9]+/ && !found {print $3; found=1}'\'')"; [[ "$pid" =~ ^[0-9]+$ && "$pid" != "$2" ]]' \
  _ "$launch_target" "$first_pid"
wait_until 'remote policy after LaunchAgent restart' 45 remote_policy_ready

kill "$gateway_pid"
wait "$gateway_pid" || true
gateway_pid=""
online_pid="$(launchagent_pid)"
launchctl kill SIGTERM "$launch_target"
wait_until 'offline LaunchAgent restart' 30 bash -c \
  'pid="$(launchctl print "$1" 2>/dev/null | awk '\''/^[[:space:]]*pid = [0-9]+/ && !found {print $3; found=1}'\'')"; [[ "$pid" =~ ^[0-9]+$ && "$pid" != "$2" ]]' \
  _ "$launch_target" "$online_pid"
wait_until 'persisted last-known-good policy' 45 persisted_lkg_ready
offline_before="$(wc -l <"$upstream_hits" | tr -d ' ')"
offline_status="$(curl --proxy "$proxy_url" --cacert "$ca_cert" -sS -o "$work_dir/offline-block.json" \
  -w '%{http_code}' --max-time 10 -H 'Content-Type: application/json' \
  --data '{"model":"claude-wcf-macos-smoke","messages":[{"role":"user","content":"wcf-release-smoke-block offline LKG"}]}' \
  https://claude.ai/v1/messages)"
[[ "$offline_status" == '403' ]] || die "offline LKG block returned HTTP $offline_status"
[[ "$(wc -l <"$upstream_hits" | tr -d ' ')" == "$offline_before" ]] || die 'offline blocked traffic reached upstream'

assert_root_gateway_identity || die 'committed-source gateway changed before recovery execution'
"$gateway_binary" --listen 127.0.0.1:18431 --expected-version "$expected_version" \
  --expected-build "$expected_build" --macos-operator-safe-routing \
  >"$evidence_dir/gateway-recovery.stdout.log" \
  2>"$evidence_dir/gateway-recovery.stderr.log" &
gateway_pid=$!
wait_until 'restarted enrollment gateway' 15 gateway_ready
wait_until 'remote policy recovery' 45 remote_policy_ready

printf '==> Expiring the desktop access token and proving bounded credential rotation\n'
python3 - "$client_config" "$gateway_url" "$dashboard_url/api/status" \
  "$evidence_dir/desktop-refresh.json" <<'PY'
import hashlib
import json
import os
import stat
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

config_path, gateway_url, status_url, evidence_path = sys.argv[1:]
direct = urllib.request.build_opener(urllib.request.ProxyHandler({}))

def read_config():
    with open(config_path, encoding="utf-8") as stream:
        value = json.load(stream)
    access = value.get("auth_token")
    refresh = value.get("refresh_token")
    if not isinstance(access, str) or not access or not isinstance(refresh, str) or not refresh:
        raise RuntimeError("client configuration has incomplete credentials")
    return value, access, refresh

def digest(value):
    return hashlib.sha256(value.encode("utf-8")).hexdigest()

initial, old_access, old_refresh = read_config()
if stat.S_IMODE(os.stat(config_path).st_mode) != 0o600:
    raise SystemExit("client configuration lost mode 0600 before refresh")
query = urllib.parse.urlencode({"app_id": initial.get("app_id", ""),
                                "device_id": initial.get("device_id", "")})
control = urllib.request.Request(
    gateway_url + "/control/desktop-token-expiry?" + query,
    data=b"", method="POST",
)
with direct.open(control, timeout=5) as response:
    control_result = json.load(response)
if control_result.get("ok") is not True or control_result.get("generation") != 1:
    raise SystemExit("desktop token-expiry control did not target generation one")

deadline = time.monotonic() + 45
rotated = None
status = None
report = None
while time.monotonic() < deadline:
    try:
        current, new_access, new_refresh = read_config()
        with direct.open(status_url, timeout=5) as response:
            status = json.load(response)
        with direct.open(gateway_url + "/report", timeout=5) as response:
            report = json.load(response)
    except (OSError, RuntimeError, ValueError, urllib.error.URLError):
        time.sleep(.1)
        continue
    devices = [item for item in report.get("desktop_devices") or []
               if item.get("app_id") == initial.get("app_id") and
               item.get("device_id") == initial.get("device_id")]
    refreshes = [item for item in report.get("desktop_refreshes") or []
                 if item.get("app_id") == initial.get("app_id") and
                 item.get("device_id") == initial.get("device_id")]
    if (new_access != old_access and new_refresh != old_refresh and
            status.get("policy_source") == "gateway" and status.get("policy_sync_ready") and
            len(devices) == 1 and devices[0].get("generation") == 2 and
            devices[0].get("refresh_count") == 1 and not devices[0].get("access_expired") and
            len(refreshes) == 1 and refreshes[0].get("generation") == 2):
        rotated = (current, new_access, new_refresh, devices[0], refreshes[0])
        break
    time.sleep(.1)
if rotated is None:
    raise SystemExit("client did not complete one exact desktop credential refresh within 45 seconds")
current, new_access, new_refresh, device, refresh_record = rotated
if current.get("app_id") != initial.get("app_id") or current.get("device_id") != initial.get("device_id"):
    raise SystemExit("desktop refresh changed the enrolled application or device identity")
if stat.S_IMODE(os.stat(config_path).st_mode) != 0o600:
    raise SystemExit("client configuration lost mode 0600 during refresh")
safe_evidence = {
    "ok": True,
    "qualification_contract": "macos_desktop_refresh_rotation_v1",
    "app_id_preserved": current.get("app_id") == initial.get("app_id"),
    "device_id": initial.get("device_id"),
    "old_auth_token_sha256": digest(old_access),
    "new_auth_token_sha256": digest(new_access),
    "old_refresh_token_sha256": digest(old_refresh),
    "new_refresh_token_sha256": digest(new_refresh),
    "access_token_rotated": True,
    "refresh_token_rotated": True,
    "generation": device["generation"],
    "refresh_count": device["refresh_count"],
    "access_expired": device["access_expired"],
    "refresh_records": 1,
    "policy_source": status["policy_source"],
    "policy_sync_ready": status["policy_sync_ready"],
}
encoded = json.dumps(safe_evidence, indent=2, sort_keys=True) + "\n"
if old_access in encoded or old_refresh in encoded or new_access in encoded or new_refresh in encoded:
    raise SystemExit("refresh evidence unexpectedly contains a credential value")
with open(evidence_path, "x", encoding="utf-8") as stream:
    stream.write(encoded)
PY
wait_until 'gateway policy after credential rotation' 10 remote_policy_ready
config_hash_before="$(shasum -a 256 "$client_config" | awk '{print $1}')"
ca_hash_before="$(shasum -a 256 "$ca_cert" | awk '{print $1}')"
pre_reinstall_pid="$(launchagent_pid)"
pre_reinstall_broker_pid="$(broker_pid)"
[[ "$pre_reinstall_broker_pid" =~ ^[0-9]+$ ]] || die 'routing broker has no PID before package reinstall'
pre_reinstall_cdhash="$(codesign -d --verbose=4 "$installed_binary" 2>&1 | sed -n 's/^CDHash=//p')"
[[ "$pre_reinstall_cdhash" =~ ^[0-9a-fA-F]{40}$ ]] || die 'installed client CDHash is invalid before reinstall'
printf '==> Proving same-version package reinstall stability (this is not upgrade evidence)\n'
install_exact_package_with_lifecycle_evidence \
  "$evidence_dir/same-version-reinstall.log" \
  "$evidence_dir/install-lifecycle-same-version.json" same-version || \
  die 'same-version reinstall did not publish and reconcile an exact lifecycle transaction'
wait_until 'package postinstall LaunchAgent restart' 30 bash -c \
  'pid="$(launchctl print "$1" 2>/dev/null | awk '\''/^[[:space:]]*pid = [0-9]+/ && !found {print $3; found=1}'\'')"; [[ "$pid" =~ ^[0-9]+$ && "$pid" != "$2" ]]' \
  _ "$launch_target" "$pre_reinstall_pid"
wait_until 'enforcement after package reinstall' 45 remote_policy_ready
wait_until 'routing broker after package reinstall' 30 broker_ready
post_reinstall_broker_pid="$(broker_pid)"
[[ "$post_reinstall_broker_pid" =~ ^[0-9]+$ && "$post_reinstall_broker_pid" != "$pre_reinstall_broker_pid" ]] || \
  die 'same-version package reinstall did not restart the root routing broker'
post_reinstall_cdhash="$(codesign -d --verbose=4 "$installed_binary" 2>&1 | sed -n 's/^CDHash=//p')"
[[ "$post_reinstall_cdhash" == "$pre_reinstall_cdhash" ]] || \
  die 'same-version package reinstall changed the exact client code identity'
broker_journal_present || die 'same-version reinstall did not reacquire the durable routing transaction'
[[ "$(shasum -a 256 "$client_config" | awk '{print $1}')" == "$config_hash_before" ]] || \
  die 'package reinstall changed enrollment credentials/configuration'
[[ "$(shasum -a 256 "$ca_cert" | awk '{print $1}')" == "$ca_hash_before" ]] || \
  die 'package reinstall rotated the active CA unexpectedly'
[[ "$("$installed_binary" --version)" == "wcf-client $expected_version" ]] || die 'reinstalled version is wrong'

printf '==> Proving package preflight quiesces an exact foreground client before replacement\n'
launchctl bootout "$launch_target" >/dev/null
wait_until 'LaunchAgent stopped for foreground replacement case' 15 dashboard_unavailable
wait_until 'LaunchAgent profile released for foreground replacement case' 15 client_profile_unlocked
WCF_BACKGROUND_SERVICE=1 "$installed_binary" \
  >"$evidence_dir/foreground-replacement-client.stdout.log" \
  2>"$evidence_dir/foreground-replacement-client.stderr.log" &
foreground_upgrade_pid=$!
wait_until 'foreground enforcement before package replacement' 30 remote_policy_ready
kill -0 "$foreground_upgrade_pid" >/dev/null 2>&1 || die 'foreground replacement fixture exited early'
foreground_preinstall_pid="$foreground_upgrade_pid"
config_hash_before_foreground_reinstall="$(shasum -a 256 "$client_config" | awk '{print $1}')"
install_exact_package_with_lifecycle_evidence \
  "$evidence_dir/foreground-active-reinstall.log" \
  "$evidence_dir/install-lifecycle-foreground.json" foreground-active || \
  die 'foreground-active reinstall did not publish and reconcile an exact lifecycle transaction'
if ! wait "$foreground_upgrade_pid"; then
  die 'package preinstall did not gracefully stop the exact foreground client'
fi
foreground_upgrade_pid=""
wait_until 'package postinstall foreground replacement' 30 bash -c \
  'pid="$(/usr/sbin/lsof -t "$1" 2>/dev/null | sort -u)"; [[ "$pid" =~ ^[0-9]+$ && "$pid" != "$2" && "$(ps -p "$pid" -o uid= | tr -d " ")" == "$3" && "$(ps -p "$pid" -o comm= | sed -E '\''s/^[[:space:]]+//;s/[[:space:]]+$//'\'')" == "$4" ]]' \
  _ "$HOME/.wcf/.client-instance.lock" "$foreground_preinstall_pid" "$(id -u)" "$installed_binary"
if foreground_service_state="$(launchctl print "$launch_target" 2>&1)"; then
  die 'foreground replacement unexpectedly created a loaded LaunchAgent'
else
  foreground_service_status=$?
  [[ "$foreground_service_status" == 113 ]] && \
    printf '%s\n' "$foreground_service_state" | grep -Fi 'could not find service' >/dev/null && \
    ! { printf '%s\n' "$foreground_service_state" | grep -Fi 'could not find domain' >/dev/null; } || \
    die 'foreground replacement service absence is ambiguous'
fi
wait_until 'enforcement after foreground-active package replacement' 45 remote_policy_ready
[[ "$(shasum -a 256 "$client_config" | awk '{print $1}')" == "$config_hash_before_foreground_reinstall" ]] || \
  die 'foreground-active package replacement changed enrollment credentials/configuration'

printf '==> Invoking the packaged uninstaller from fully active enforcement under the watchdog\n'
enforcement_ready || die 'packaged uninstaller qualification did not begin from active enforcement'
routing_watchdog_ready || die 'packaged uninstaller qualification has no active routing watchdog'
"$installed_uninstall_link" >"$evidence_dir/uninstall.stdout.log" 2>"$evidence_dir/uninstall.stderr.log"
package_installed=0
finish_routing_watchdog final-safe || die 'routing watchdog shutdown failed after uninstall'
[[ ! -e "$installed_binary" && ! -L "$installed_link" && ! -e "$installed_uninstaller" && \
  ! -L "$installed_uninstall_link" && ! -e "$installed_launcher_app" && \
  ! -L "$installed_launcher_app" ]] || die 'uninstall left package files or the application launcher'
[[ "$(stat -f '%u:%g:%Lp' /Applications)" == "$applications_metadata_before" ]] || \
  die 'uninstall changed the pre-existing safe Applications directory authority'
for broker_residue in "$installed_mutator" "$broker_plist" "$broker_socket" "$broker_lock" \
  "$broker_journal" "$broker_runtime" "$broker_state" "$installed_owner" "$installed_uninstall_recovery"; do
  /usr/bin/sudo -n /bin/test ! -e "$broker_residue" && /usr/bin/sudo -n /bin/test ! -L "$broker_residue" || \
    die "uninstall left routing broker residue: $broker_residue"
done
/usr/bin/sudo -n /bin/test ! -e "$install_transaction_root" && \
  /usr/bin/sudo -n /bin/test ! -L "$install_transaction_root" || \
  die 'packaged uninstall retained the lifecycle transaction root'
/usr/bin/sudo -n /bin/test ! -e "$install_request_root" && \
  /usr/bin/sudo -n /bin/test ! -L "$install_request_root" || \
  die 'packaged uninstall retained a protected install owner request'
! launchctl print "$broker_target" >/dev/null 2>&1 || die 'uninstall left the routing broker loaded'
[[ ! -e "$launch_plist" ]] || die 'uninstall left the LaunchAgent plist'
! launchctl print "$launch_target" >/dev/null 2>&1 || die 'uninstall left the LaunchAgent loaded'
! pkgutil --pkg-info "$package_id" >/dev/null 2>&1 || die 'uninstall left the package receipt'
for sensitive in "$client_config" "$policy_cache" "$quota_state" "$wcf_dir/ca" \
  "$wcf_dir/ca-trust-identity.json" "$wcf_dir/ca-trust-darwin-ownership.json" \
  "$wcf_dir/ca-trust-cleanup-required.json"; do
  [[ ! -e "$sensitive" && ! -L "$sensitive" ]] || die "uninstall retained sensitive state: $sensitive"
done
! keychain_has_owned_ca || \
  die 'packaged uninstall retained the owned CA certificate'
[[ -z "$(security find-certificate -a -c 'WebCook Firewall CA' \
  /Library/Keychains/System.keychain 2>/dev/null)" ]] || \
  die 'packaged uninstall retained a WebCook CA in the System keychain'
[[ -z "$(security find-certificate -a -c 'WebCook Firewall CA' "$login_keychain" 2>/dev/null)" ]] || \
  die 'packaged uninstall retained a WebCook CA in the login keychain'
for name in "${environment_names[@]}"; do
  [[ -z "$(launchctl getenv "$name" 2>/dev/null || true)" ]] || \
    die "launchd environment survived packaged uninstall: $name"
done
capture_routing "$routing_after"
assert_effective_routing_restored || \
  die 'packaged uninstaller did not restore the pristine effective routing state'

/usr/bin/sudo -n /bin/kill "$upstream_pid"
wait "$upstream_pid" || true
upstream_pid=""
/usr/bin/sudo -n /bin/kill "$upstream_http_pid"
wait "$upstream_http_pid" || true
upstream_http_pid=""
retain_upstream_hits || die 'could not retain the identity-bound upstream hit log'
kill "$gateway_pid"
wait "$gateway_pid" || true
gateway_pid=""
remove_owned_hosts_block
hosts_changed=0
cp /etc/hosts "$hosts_after"
chmod 0600 "$hosts_after"
python3 - "$hosts_before" "$hosts_after" "$evidence_dir/hosts-cleanup.json" <<'PY'
import hashlib, json, sys
before = open(sys.argv[1], "rb").read()
after = open(sys.argv[2], "rb").read()
for marker in (b"# WCF_MACOS_SMOKE_BEGIN ", b"# WCF_MACOS_SMOKE_END "):
    if marker in after:
        raise SystemExit("owned WCF hosts marker survived cleanup")
with open(sys.argv[3], "x", encoding="utf-8") as stream:
    json.dump({
        "ok": True,
        "exact_owned_block_removed": True,
        "whole_file_snapshot_restore_used": False,
        "concurrent_foreign_changes_preserved": before != after,
        "before_sha256": hashlib.sha256(before).hexdigest(),
        "after_sha256": hashlib.sha256(after).hexdigest(),
    }, stream, indent=2, sort_keys=True)
    stream.write("\n")
PY
[[ -z "$(security find-certificate -a -c 'WebCook Firewall CA' \
  /Library/Keychains/System.keychain 2>/dev/null)" ]] || die 'System keychain retained a WebCook CA'
[[ -z "$(security find-certificate -a -c 'WebCook Firewall CA' "$login_keychain" 2>/dev/null)" ]] || \
  die 'login keychain retained a WebCook CA'

if rg -lF -- "$test_app_id" "$evidence_dir" >"$work_dir/app-id-evidence-paths"; then
  printf 'macos-client-smoke: application ID leaked into retained evidence:\n' >&2
  sed 's/^/  /' "$work_dir/app-id-evidence-paths" >&2
  exit 1
fi

package_sha256="$(awk 'NR == 1 {print $1}' "$evidence_dir/package.sha256")"
[[ "$package_sha256" =~ ^[0-9a-f]{64}$ ]] || die 'package evidence has an invalid SHA-256 identity'
[[ ${#watchdog_summaries[@]} -eq 2 ]] || die 'expected exactly two clean native-routing watchdog lifecycles'
assert_running_smoke_source_exact || \
  die 'running native harness changed before final evidence binding'
python3 - "$evidence_dir/result.json" "$expected_version" "$expected_build" "$package_trust" \
  "$package_sha256" "$source_commit" "$evidence_dir/role-routing-phases.json" \
  "$evidence_dir/native-safe-routing.json" \
  "$extension_evidence_dir/macos-extension-summary.json" "$extension_sha256" \
  "$expected_extension_version" "$evidence_dir/routing-broker-activity-continuity.json" \
  "$evidence_dir/install-lifecycle-initial.json" \
  "$evidence_dir/install-lifecycle-same-version.json" \
  "$evidence_dir/install-lifecycle-foreground.json" \
  "${watchdog_summaries[0]}" "${watchdog_summaries[1]}" \
  "$payload_binary_sha256" "$payload_uninstaller_sha256" \
  "$payload_mutator_sha256" "$payload_broker_plist_sha256" \
  "$evidence_dir/managed-preferences-native.json" \
  "$payload_launcher_sha256" "$payload_launcher_info_sha256" \
  "$payload_launcher_resources_sha256" "$evidence_dir/launcher-launchservices.json" \
  "$evidence_dir/root-stage.json" "$evidence_dir/root-upstream-stage.json" \
  "$evidence_dir/committed-source-stage.json" "$root_gateway_sha256" <<'PY'
import json, platform, re, sys
if sys.argv[3] != sys.argv[6]:
    raise SystemExit("expected build and source commit differ")
roles = json.load(open(sys.argv[7], encoding="utf-8"))
native = json.load(open(sys.argv[8], encoding="utf-8"))
extension = json.load(open(sys.argv[9], encoding="utf-8"))
broker_recovery = json.load(open(sys.argv[12], encoding="utf-8"))
managed_preferences = json.load(open(sys.argv[22], encoding="utf-8"))
launcher = json.load(open(sys.argv[26], encoding="utf-8"))
root_stage = json.load(open(sys.argv[27], encoding="utf-8"))
root_upstream = json.load(open(sys.argv[28], encoding="utf-8"))
committed_source = json.load(open(sys.argv[29], encoding="utf-8"))
if (
    roles.get("isolated_pac_modes_verified") != ["ai_only", "all"]
    or roles.get("native_system_routing_verified") is not False
    or roles.get("native_broad_mode_activation_verified") is not False
    or native.get("native_system_routing_verified") is not True
    or native.get("native_system_routing_modes_verified") != ["all_plus_exclusions"]
    or native.get("native_broad_mode_activation_verified") is not False
):
    raise SystemExit("native/isolated routing evidence is incomplete")
if (
    extension.get("qualification_contract") != "extension_full_rule_parity_v2"
    or extension.get("extension_install_mode") != "macos-ui"
    or extension.get("profile_count") != 2
    or extension.get("case_count") != 242
    or extension.get("extension_usage_events") != 170
    or extension.get("sensor_events") != 384
    or extension.get("telemetry_verified") is not True
    or extension.get("evidence_proof_verified") is not True
    or extension.get("refresh_verified") is not True
    or extension.get("cleanup_verified") is not True
):
    raise SystemExit("Google Chrome extension evidence is incomplete")
if (
    broker_recovery.get("ok") is not True
    or broker_recovery.get("automatic_client_restart") is not True
    or broker_recovery.get("routing_reacquired") is not True
    or broker_recovery.get("native_pac_routed_chrome") is not True
    or broker_recovery.get("local_activity_verified") is not True
    or broker_recovery.get("gateway_activity_verified") is not True
    or broker_recovery.get("signed_evidence_verified") is not True
    or broker_recovery.get("privacy_sanitized") is not True
    or broker_recovery.get("upstream_hits") != 2
    or broker_recovery.get("native_generation_verified") is not True
    or broker_recovery.get("page_gateway_activity_absence_verified") is not True
    or broker_recovery.get("activity_exact_once_dwell_seconds") != 6
    or broker_recovery.get("post_retry_window_exact_once_verified") is not True
    or broker_recovery.get("journal_phase") != "active"
    or broker_recovery.get("fresh_journal_verified") is not True
    or not re.fullmatch(r"[0-9a-f]{64}", broker_recovery.get("journal_before_sha256", ""))
    or not re.fullmatch(r"[0-9a-f]{64}", broker_recovery.get("journal_after_sha256", ""))
    or broker_recovery.get("journal_before_sha256") == broker_recovery.get("journal_after_sha256")
):
    raise SystemExit("automatic routing broker recovery evidence is incomplete")
if managed_preferences != {
    "ok": True,
    "qualification_contract": "macos_root_managed_preferences_native_v3",
    "active_mdm_delivery_excluded": True,
    "app_id_fixture_nonce_bound": True,
    "fixture_creation_inode_bound": True,
    "root_only_fixed_domain_verified": True,
    "broker_mediated_secret_retrieval_verified": True,
    "remove_path_managed_retrieval_skipped": True,
    "locally_readable_mode_domain_rejected_atomically": True,
    "world_writable_mode_domain_rejected_atomically": True,
    "extended_acl_domain_rejected_atomically": True,
    "tenant_only_domain_rejected_atomically": True,
    "app_id_only_domain_rejected_atomically": True,
    "malformed_xml_domain_rejected_atomically": True,
    "unknown_key_domain_rejected_atomically": True,
    "type_confused_domain_rejected_atomically": True,
    "whole_domain_rejection_including_update_check": True,
    "generic_value_free_warning_verified": True,
    "update_check_only_profile_applied": True,
    "guest_mode_preserved": True,
    "selfserve_mode_preserved": True,
    "complete_enrollment_tuple_applied": True,
    "binary_plist_enrollment_tuple_applied": True,
    "integer_zero_update_opt_out_applied": True,
    "true_and_one_permit_updates_without_other_opt_out": True,
    "true_and_one_preserve_other_update_opt_out": True,
    "matching_partial_targets_completed": True,
    "foreign_partial_targets_not_mixed": True,
    "credential_bound_partial_target_preserved": True,
    "credential_bound_identity_preserved": True,
    "update_opt_out_applied": True,
    "update_opt_out_reapplied_after_restart": True,
    "launchagent_restart_verified": True,
    "blank_target_phase_credentials_absent": True,
    "install_and_remove_outputs_scanned": True,
    "restricted_values_absent_from_process_launchd_logs_and_evidence": True,
    "status_app_ids_tokens_tenant_ids_and_fixed_path_absent": True,
    "routing_and_trust_unchanged_while_running_and_after_reset": True,
}:
    raise SystemExit("native root-managed preferences evidence is incomplete")
expected_launcher = {
    "ok": True,
    "qualification_contract": "macos_installed_launcher_launchservices_v1",
    "bundle_identifier": "ai.webcook.wcf-client.launcher",
    "finder_spotlight_entrypoint_verified": True,
    "launchservices_open_exit": 0,
    "fixed_zero_argument_exec_verified": True,
    "unsafe_environment_scrubbing_verified": True,
    "existing_enrolled_client_preserved": True,
    "duplicate_client_absent": True,
    "dashboard_authenticated_after_launch": True,
    "enrollment_config_unchanged": True,
    "routing_and_launchd_environment_unchanged": True,
    "launcher_sha256": sys.argv[23],
    "info_plist_sha256": sys.argv[24],
    "code_resources_sha256": sys.argv[25],
}
if launcher != expected_launcher:
    raise SystemExit("installed Finder/Spotlight application evidence is incomplete")
if (
    root_stage.get("ok") is not True
    or root_stage.get("qualification_contract") != "macos_root_stage_v2"
    or root_stage.get("directory_identity_bound") is not True
    or not str(root_stage.get("directory_device", "")).isdigit()
    or not str(root_stage.get("directory_inode", "")).isdigit()
    or root_stage.get("package_sha256") != sys.argv[5]
    or root_stage.get("extension_sha256") != sys.argv[10]
    or root_stage.get("root_owned_immutable_files") is not True
    or root_stage.get("extended_acl_absent") is not True
    or root_stage.get("verified_use_toctou_closed") is not True
    or len(root_stage.get("privileged_helper_sha256") or []) != 4
    or any(re.fullmatch(r"[0-9a-f]{64}", value) is None
           for value in root_stage.get("privileged_helper_sha256") or [])
):
    raise SystemExit("immutable root-stage evidence is incomplete")
if (
    root_upstream.get("ok") is not True
    or root_upstream.get("qualification_contract") != "macos_root_upstream_stage_v1"
    or root_upstream.get("root_stage_device") != root_stage.get("directory_device")
    or root_upstream.get("root_stage_inode") != root_stage.get("directory_inode")
    or any(re.fullmatch(r"[0-9a-f]{64}", root_upstream.get(key, "")) is None
           for key in ("certificate_sha256", "private_key_sha256"))
    or any(not str(root_upstream.get(key, "")).isdigit() or int(root_upstream[key]) <= 0
           for key in ("hit_log_device", "hit_log_inode"))
    or root_upstream.get("root_owned_tls_assets") is not True
    or root_upstream.get("root_owned_hit_log") is not True
    or root_upstream.get("extended_acl_absent") is not True
    or root_upstream.get("hit_log_no_follow_open") is not True
    or root_upstream.get("hit_log_descriptor_reused_per_server") is not True
):
    raise SystemExit("protected upstream staging evidence is incomplete")
expected_source_dependencies = {
    "go.mod", "go.sum", "scripts/qa/macos-client-smoke.sh",
    "scripts/qa/macos-root-source-stage.py", "scripts/qa/macos-hosts-owned-block.py",
    "scripts/qa/linux-fake-ai-upstream.py", "scripts/qa/macos-routing-watchdog.py",
    "scripts/qa/verify-macos-routing-watchdog.py",
    "scripts/qa/macos-dashboard-enrollment.py", "scripts/qa/macos-chrome-profiles.py",
    "scripts/qa/macos-native-curl-probe.py",
    "scripts/qa/linux-extension-native-smoke.sh",
    "scripts/qa/macos-chrome-extension-install.py", "scripts/qa/linux-extension-cdp.py",
    "scripts/qa/macos-proxy-env-probe.py",
    "scripts/qa/test_macos_hosts_owned_block.py", "scripts/qa/macos-safari-webdriver.py",
    "scripts/qa/linux-client-traffic.py", "scripts/qa/linux-client-policy-phases.py",
    "scripts/qa/linux-client-role-routing-phases.py",
    "internal/detection/rules/builtin/testdata/managed-rule-corpus.json",
    "deployments/macos/uninstall.sh",
}
source_dependencies = committed_source.get("executed_dependency_sha256") or {}
if (
    committed_source.get("ok") is not True
    or committed_source.get("qualification_contract") != "macos_committed_source_gateway_v1"
    or committed_source.get("source_commit") != sys.argv[6]
    or committed_source.get("go_mod_version") != "1.26.11"
    or committed_source.get("compiler_go_version") != "go1.26.11"
    or committed_source.get("gateway_sha256") != sys.argv[30]
    or str(committed_source.get("source_tree_device", "")) !=
       str(root_stage.get("directory_device", ""))
    or not str(committed_source.get("source_tree_inode", "")).isdigit()
    or int(committed_source.get("source_tree_inode", 0)) <= 0
    or isinstance(committed_source.get("source_file_count"), bool)
    or not isinstance(committed_source.get("source_file_count"), int)
    or committed_source.get("source_file_count") <= 0
    or any(re.fullmatch(r"[0-9a-f]{64}", committed_source.get(key, "")) is None
           for key in ("source_archive_sha256", "source_inventory_sha256",
                       "gateway_sha256", "running_smoke_sha256"))
    or set(source_dependencies) != expected_source_dependencies
    or any(re.fullmatch(r"[0-9a-f]{64}", value) is None
           for value in source_dependencies.values())
    or committed_source.get("root_owned_read_only_source_tree") is not True
    or committed_source.get("recursive_extended_acl_removal_applied") is not True
    or committed_source.get("source_root_extended_acl_absent") is not True
    or committed_source.get("gateway_built_from_immutable_tree") is not True
    or committed_source.get("gateway_root_staged_before_execution") is not True
):
    raise SystemExit("committed source/gateway evidence is incomplete")
lifecycle = [json.load(open(path, encoding="utf-8")) for path in sys.argv[13:16]]
if [item.get("operation") for item in lifecycle] != ["initial", "same-version", "foreground-active"]:
    raise SystemExit("package lifecycle evidence operations are incomplete")
if [item.get("prior_install") for item in lifecycle] != [
    "fresh", "package_with_broker", "package_with_broker"
]:
    raise SystemExit("package lifecycle evidence prior-state sequence is invalid")
if [item.get("prior_launcher_state") for item in lifecycle] != ["absent", "owned", "owned"]:
    raise SystemExit("package lifecycle launcher prior-state sequence is invalid")
expected_candidate = {
    "candidate_binary_sha256": sys.argv[18],
    "candidate_uninstaller_sha256": sys.argv[19],
    "candidate_mutator_sha256": sys.argv[20],
    "candidate_broker_plist_sha256": sys.argv[21],
    "candidate_launcher_sha256": sys.argv[23],
    "candidate_launcher_info_sha256": sys.argv[24],
    "candidate_launcher_resources_sha256": sys.argv[25],
}
for item in lifecycle:
    if (
        item.get("ok") is not True
        or item.get("qualification_contract") != "macos_package_lifecycle_transaction_v1"
        or item.get("phase_observed") not in {"prepared", "quiesced", "recovery_pending", "awaiting_receipt"}
        or item.get("candidate_package_version") != sys.argv[2]
        or any(item.get(key) != value for key, value in expected_candidate.items())
        or not all(isinstance(item.get(key), str) and re.fullmatch(r"[0-9a-f]{64}", item[key])
                   for key in ("candidate_binary_sha256", "candidate_uninstaller_sha256",
                               "candidate_mutator_sha256", "candidate_broker_plist_sha256",
                               "candidate_launcher_sha256", "candidate_launcher_info_sha256",
                               "candidate_launcher_resources_sha256",
                               "owner_binding_sha256", "transaction_id_sha256"))
        or not isinstance(item.get("landed_matches_candidate"), bool)
    ):
        raise SystemExit("package lifecycle transaction evidence is incomplete")
if len({item["owner_binding_sha256"] for item in lifecycle}) != 1:
    raise SystemExit("package lifecycle owner binding changed across reinstalls")
if len({item["transaction_id_sha256"] for item in lifecycle}) != len(lifecycle):
    raise SystemExit("package lifecycle transaction ID was reused")
watchdogs = [json.load(open(path, encoding="utf-8")) for path in sys.argv[16:18]]
expected_families = ["openai.com", "chatgpt.com", "oaistatic.com", "oaiusercontent.com"]
for watchdog in watchdogs:
    if (
        watchdog.get("qualification_contract") != "macos_routing_watchdog_evidence_v1"
        or watchdog.get("watchdog_verified") is not True
        or watchdog.get("probe_contract") != "openai_chatgpt_direct_v1"
        or watchdog.get("direct_host_families") != expected_families
        or watchdog.get("unsafe_pac_grace_allowed") is not False
        or watchdog.get("proxy_environment_verified") is not True
        or watchdog.get("proxy_environment_probe_count") != 1
        or isinstance(watchdog.get("max_unsafe_interval"), bool)
        or not isinstance(watchdog.get("max_unsafe_interval"), (int, float))
        or watchdog["max_unsafe_interval"] != 0
        or isinstance(watchdog.get("max_unavailability_interval"), bool)
        or not isinstance(watchdog.get("max_unavailability_interval"), (int, float))
        or not 0 <= watchdog["max_unavailability_interval"] < 20
        or isinstance(watchdog.get("safe_probe_count"), bool)
        or not isinstance(watchdog.get("safe_probe_count"), int)
        or watchdog["safe_probe_count"] < 1
    ):
        raise SystemExit("routing watchdog summary is incomplete")
remaining_gates = [
    "production_enrollment",
    "safari_browser_journey",
    "true_prior_version_upgrade",
    "native_broad_mode_disposable_lab_attestation",
]
if sys.argv[4] != "developer_id_notarized":
    remaining_gates.append("developer_id_signing_notarization_and_stapling")
result = {
    "ok": True,
    "native_mock_qualified": True,
    "full_parity_qualified": False,
    "parity_qualified": False,
    "qualification_contract": "macos_desktop_package_native_mock_v2",
    "package_sha256": sys.argv[5],
    "source_commit": sys.argv[6],
    "expected_version": sys.argv[2],
    "expected_build": sys.argv[3],
    "version": sys.argv[2],
    "build": sys.argv[3],
    "package_trust": sys.argv[4],
    "host_macos": platform.mac_ver()[0],
    "host_architecture": platform.machine(),
    "enrollment": "deterministic_native_gateway",
    "enrollment_via_installed_dashboard_ui": True,
    "enrollment_app_id_absent_from_process_logs_and_evidence": True,
    "finder_spotlight_application_installed": True,
    "launchservices_application_open_verified": True,
    "launcher_zero_argument_exec_verified": True,
    "launcher_unsafe_environment_scrubbing_verified": True,
    "launcher_existing_enrolled_client_preserved": True,
    "launcher_sha256": sys.argv[23],
    "launcher_info_plist_sha256": sys.argv[24],
    "launcher_code_resources_sha256": sys.argv[25],
    "launchagent_restart": True,
    "broker_loss_automatic_launchagent_restart": True,
    "broker_loss_routing_reacquired": True,
    "broker_loss_activity_continuity_verified": True,
    "broker_loss_native_pac_traffic_verified": True,
    "broker_loss_restart_loop_absent": True,
    "broker_loss_fresh_journal_verified": True,
    "managed_preferences_native_qualified": True,
    "immutable_root_stage_qualified": True,
    "immutable_committed_source_tree_qualified": True,
    "gateway_compiler_go_version": committed_source["compiler_go_version"],
    "gateway_sha256": committed_source["gateway_sha256"],
    "root_staged_upstream_assets_qualified": True,
    "managed_rule_corpus": "complete",
    "custom_rule_classes": 7,
    "extension_zip_sha256": sys.argv[10],
    "extension_version": sys.argv[11],
    "chrome_extension_full_rule_parity": True,
    "chrome_extension_install_mode": extension["extension_install_mode"],
    "chrome_extension_profiles": extension["profile_count"],
    "chrome_extension_policy_cases": extension["case_count"],
    "chrome_extension_usage_events": extension["extension_usage_events"],
    "chrome_extension_sensor_events": extension["sensor_events"],
    "chrome_extension_restart_verified": all(
        item.get("restart_ok") is True for item in extension.get("profiles") or []
    ),
    "application_policy_phases": True,
    "role_and_quota_phases": True,
    "macos_traffic_modes_pac_evaluated": ["ai_only", "all", "all_plus_exclusions"],
    "native_system_routing_verified": native["native_system_routing_verified"],
    "native_system_routing_modes_verified": native["native_system_routing_modes_verified"],
    "isolated_pac_modes_verified": roles["isolated_pac_modes_verified"],
    "native_broad_mode_activation_verified": False,
    "native_broad_mode_external_attestation_required": True,
    "operator_openai_access_protected": all(w["watchdog_verified"] for w in watchdogs),
    "operator_proxy_environment_protected": all(
        w["proxy_environment_verified"] for w in watchdogs
    ),
    "operator_proxy_environment_probe_count": sum(
        w["proxy_environment_probe_count"] for w in watchdogs
    ),
    "watchdog_verified": all(w["watchdog_verified"] for w in watchdogs),
    "watchdog_lifecycles_verified": len(watchdogs),
    "max_unsafe_interval": max(w["max_unsafe_interval"] for w in watchdogs),
    "max_watchdog_unavailability_interval": max(
        w["max_unavailability_interval"] for w in watchdogs
    ),
    "operator_direct_host_families": expected_families,
    "traffic_exclusion_types": ["host", "path", "contains", "regex"],
    "traffic_exclusion_replacement_and_removal": True,
    "local_and_gateway_activity": True,
    "privacy_sanitized": True,
    "chrome_profiles": 2,
    "chrome_profile_cycles": 2,
    "chrome_profile_restart_verified": True,
    "chrome_isolated_monitor_application_block_and_routing_verified": True,
    "protocols_verified": ["http", "https", "websocket", "wss"],
    "websocket_frame_echo_verified": True,
    "wss_frame_echo_verified": True,
    "protocol_local_activity_verified": True,
    "protocol_gateway_signed_evidence_verified": True,
    "desktop_refresh_rotation_verified": True,
    "offline_lkg": True,
    "same_version_reinstall_restart_verified": True,
    "package_lifecycle_transactions_observed": len(lifecycle),
    "package_lifecycle_receipt_reconciliation_verified": True,
    "package_lifecycle_launcher_identity_verified": True,
    "package_lifecycle_permanent_root_pristine_after_install": True,
    "same_version_reinstall_is_upgrade_evidence": False,
    "prior_version_upgrade_verified": False,
    "packaged_uninstall_from_active_enforcement_verified": True,
    "packaged_uninstall_removed_application_launcher": True,
    "packaged_uninstall_watchdog_verified": True,
    "uninstall_cleanup": True,
    "preauthorized_noninteractive_sudo_keepalive_verified": True,
    "owned_hosts_block_removed_without_snapshot_restore": True,
    "foreign_hosts_changes_preservation_verified": True,
    "effective_routing_snapshot_restored": True,
    "production_enrollment": False,
    "safari_verified": False,
    "remaining_full_parity_gates": remaining_gates,
}
with open(sys.argv[1], "x", encoding="utf-8") as stream:
    json.dump(result, stream, indent=2, sort_keys=True)
    stream.write("\n")
PY

assert_running_smoke_source_exact || \
  die 'running native harness changed after final evidence binding'
assert_managed_patterns_absent_from_evidence
if [[ -d "$wcf_dir" && ! -L "$wcf_dir" ]]; then
  rm -rf "$wcf_dir"
fi
main_complete=1
printf 'macos-client-smoke: NATIVE MOCK PASS (%s; evidence: %s)\n' "$package_trust" "$evidence_dir"
