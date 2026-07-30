#!/usr/bin/env bash
set -Eeuo pipefail

umask 077

usage() {
  cat <<'EOF'
Usage: scripts/qa/linux-headless-acceptance.sh [options]

Required options:
  --candidate-deb FILE              Exact published AMD64 wcf-client .deb
  --candidate-sha256 SHA256         Expected SHA-256 of the published .deb
  --gateway-binary FILE             Exact enrollment-smoke-gateway executable
  --expected-client-version VER     Expected installed client version
  --expected-client-build BUILD     Expected enrolled client build identifier
  --evidence-dir DIR                New directory in which sanitized evidence is retained

Optional:
  --app-id APP_ID                   Enrollment App ID (default: smoke-new-app)

This is a destructive Linux headless acceptance test. It installs the supplied
package, starts the published client in `start --headless --foreground` mode,
installs and later removes WCF CA trust, changes /etc/hosts, binds a local TLS
fixture to 127.0.0.1:443, and removes the package during cleanup. It refuses to
run unless WCF_LINUX_HEADLESS_DISPOSABLE=1 and passwordless sudo are present.

The harness uses an isolated temporary HOME, the repository's deterministic
enrollment smoke gateway, and the repository's fake TLS upstream. It proves the
documented headless contract end to end: enrollment, exact process identity,
ready process-scoped enforcement, `doctor --headless`, `run --` through real
routing/TLS with Linux-source Activity recorded by the gateway, restart
persistence, sanitized retained evidence, and exact cleanup with a clean-state
assertion. `result.json` is written only after every assertion and cleanup step
has passed.
EOF
}

die() {
  printf 'linux-headless-acceptance: %s\n' "$*" >&2
  exit 1
}

log_step() {
  printf '\n[%s] %s\n' "$(date -u +%H:%M:%S)" "$*"
}

require_value() {
  [[ $# -ge 2 && -n "$2" ]] || die "missing value for $1"
}

candidate_deb=""
candidate_sha256=""
gateway_binary=""
expected_client_version=""
expected_client_build=""
evidence_dir=""
app_id="smoke-new-app"

while (($#)); do
  case "$1" in
    --candidate-deb) require_value "$@"; candidate_deb="$2"; shift 2 ;;
    --candidate-sha256)
      require_value "$@"; candidate_sha256="$(printf '%s' "$2" | tr '[:upper:]' '[:lower:]')"; shift 2 ;;
    --gateway-binary) require_value "$@"; gateway_binary="$2"; shift 2 ;;
    --expected-client-version) require_value "$@"; expected_client_version="$2"; shift 2 ;;
    --expected-client-build) require_value "$@"; expected_client_build="$2"; shift 2 ;;
    --evidence-dir) require_value "$@"; evidence_dir="$2"; shift 2 ;;
    --app-id) require_value "$@"; app_id="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) usage >&2; die "unknown argument: $1" ;;
  esac
done

for required in candidate_deb candidate_sha256 gateway_binary expected_client_version \
  expected_client_build evidence_dir app_id; do
  [[ -n "${!required}" ]] || { usage >&2; die "${required//_/-} is required"; }
done

[[ "${WCF_LINUX_HEADLESS_DISPOSABLE:-}" == 1 ]] || \
  die 'refusing destructive acceptance without WCF_LINUX_HEADLESS_DISPOSABLE=1'
((EUID != 0)) || die 'run as the normal Linux user, never as root'
[[ "$(uname -s)" == Linux ]] || die 'this acceptance harness requires Linux'
[[ "$(uname -m)" == "x86_64" ]] || die 'this acceptance harness requires an AMD64 Linux host'

for command in apt-get awk bash cat cmp cp curl cut date dirname dpkg dpkg-deb dpkg-query env \
  find grep id install mkdir mktemp openssl pgrep ps python3 readlink realpath rm sed seq \
  sha256sum sleep ss stat sudo systemctl systemd-run timeout tr uname update-ca-certificates wc; do
  command -v "$command" >/dev/null 2>&1 || die "required command is unavailable: $command"
done
sudo -n true >/dev/null 2>&1 || die 'passwordless sudo is required'
[[ "$candidate_sha256" =~ ^[0-9a-f]{64}$ ]] || die 'candidate SHA-256 must be 64 lowercase hexadecimal characters'
[[ "$expected_client_version" =~ ^[0-9]+(\.[0-9]+){2,3}$ ]] || \
  die 'expected client version must contain three or four numeric components'
[[ "$expected_client_build" =~ ^[A-Za-z0-9][A-Za-z0-9._+-]{0,127}$ ]] || \
  die 'expected client build contains unsafe characters'
[[ "$app_id" =~ ^[A-Za-z0-9][A-Za-z0-9._+-]{0,127}$ ]] || die 'app-id contains unsafe characters'

candidate_deb="$(realpath -e -- "$candidate_deb")"
gateway_binary="$(realpath -e -- "$gateway_binary")"
[[ -f "$candidate_deb" && ! -L "$candidate_deb" && "$candidate_deb" == *.deb ]] || \
  die 'candidate-deb must be a regular non-symlink .deb file'
[[ "$(dpkg-deb -f "$candidate_deb" Package)" == "wcf-client" ]] || \
  die 'candidate-deb package identity must be wcf-client'
[[ "$(dpkg-deb -f "$candidate_deb" Architecture)" == "amd64" ]] || \
  die 'candidate-deb architecture must be amd64'
[[ -f "$gateway_binary" && ! -L "$gateway_binary" && -x "$gateway_binary" ]] || \
  die 'gateway-binary must be a regular executable non-symlink file'

script_dir="$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
repo_root="$(realpath -e -- "$script_dir/../..")"
[[ "$script_dir" == "$repo_root/scripts/qa" ]] || die 'harness is not in the expected repository location'
upstream_helper="$script_dir/linux-fake-ai-upstream.py"
[[ -f "$upstream_helper" && ! -L "$upstream_helper" ]] || \
  die 'linux-fake-ai-upstream.py is missing or unsafe'

evidence_dir="$(realpath -m -- "$evidence_dir")"
evidence_parent="$(dirname -- "$evidence_dir")"
[[ -d "$evidence_parent" && ! -L "$evidence_parent" ]] || die 'evidence parent must be an existing directory'
[[ ! -e "$evidence_dir" && ! -L "$evidence_dir" ]] || die "evidence directory already exists: $evidence_dir"
mkdir -m 0700 -- "$evidence_dir"

bash -n "${BASH_SOURCE[0]}" || die 'harness failed its own shell syntax check'
python3 - "$upstream_helper" <<'PY' || die 'linux-fake-ai-upstream.py failed syntax validation'
import sys
path = sys.argv[1]
with open(path, encoding="utf-8") as stream:
    compile(stream.read(), path, "exec")
PY

work_dir="$(mktemp -d "${TMPDIR:-/tmp}/wcf-linux-headless.XXXXXX")"
sandbox_home="$work_dir/home"
mkdir -m 0700 -- "$sandbox_home"
config_path="$sandbox_home/.wcf/client-config.json"
upstream_hits="$work_dir/upstream-hits.jsonl"
upstream_unit="wcf-headless-upstream-$$"
gateway_url="http://127.0.0.1:18431"
hosts_backup="$work_dir/hosts.before"
hosts_candidate="$work_dir/hosts.with-headless-entry"
hosts_before_sha="$evidence_dir/hosts-before.sha256"
hosts_after_sha="$evidence_dir/hosts-after.sha256"
run_token="$(date -u +%Y%m%d%H%M%S)-$$"
installed_client="/usr/bin/wcf-client"
package_extract_dir="$work_dir/package"

package_install_attempted=0
hosts_installed=0
gateway_pid=""
wcf_pid=""
upstream_active=0
main_succeeded=0

dashboard_addr=""
dashboard_url=""
proxy_addr=""
ca_cert=""
ca_key=""
ca_fingerprint=""
initial_policy_version=""
initial_bundle_version=""
initial_policy_source=""
restart_policy_version=""
restart_bundle_version=""
restart_policy_source=""
initial_device_id=""
initial_tenant_id=""
restart_device_id=""
restart_tenant_id=""
first_request_id=""
second_request_id=""
gateway_usage_count=0

client_env() {
  env -u DISPLAY -u WAYLAND_DISPLAY -u XDG_CURRENT_DESKTOP -u DESKTOP_SESSION \
    -u KDE_SESSION_VERSION -u XDG_CONFIG_HOME -u XDG_DATA_HOME \
    HOME="$sandbox_home" WCF_DISABLE_UPDATE_CHECK=1 "$@"
}

ensure_port_free() {
  python3 - "$1" <<'PY' || return 1
import re
import subprocess
import sys

port = int(sys.argv[1])
raw = subprocess.check_output(["ss", "-ltnH"], text=True, errors="replace")
for line in raw.splitlines():
    fields = line.split()
    if len(fields) < 4:
        continue
    match = re.search(r":(\d+)$", fields[3].rstrip())
    if match and int(match.group(1)) == port:
        raise SystemExit(1)
PY
}

dashboard_get() {
  local path="$1" out="$2"
  curl --noproxy '*' --silent --show-error --fail --max-time 3 \
    "$dashboard_url$path" >"$out"
}

gateway_get() {
  local path="$1" out="$2"
  curl --noproxy '*' --silent --show-error --fail --max-time 3 \
    "$gateway_url$path" >"$out"
}

assert_sha256() {
  local path="$1" expected="$2" actual
  actual="$(sha256sum "$path" | awk '{print $1}')"
  [[ "$actual" == "$expected" ]] || die "SHA-256 mismatch for $path"
}

process_identity() {
  local pid="$1" out="$2" expected="$3"
  python3 - "$pid" "$out" "$expected" <<'PY'
import json
import pathlib
import subprocess
import sys
import time

pid = int(sys.argv[1])
out = pathlib.Path(sys.argv[2])
expected = sys.argv[3]
proc = pathlib.Path("/proc") / str(pid)
exe = proc / "exe"
cmdline = proc / "cmdline"
argv = ""
exe_target = None
for _attempt in range(100):
    if not proc.is_dir():
        time.sleep(0.05)
        continue
    try:
        exe_target = exe.resolve(strict=True)
        args = cmdline.read_bytes().rstrip(b"\0").split(b"\0")
        argv = " ".join(arg.decode("utf-8", errors="strict") for arg in args if arg)
        if argv == expected:
            break
    except FileNotFoundError:
        pass
    time.sleep(0.05)
assert proc.is_dir(), "process directory missing"
assert exe_target is not None, "process executable did not appear"
assert argv == expected, argv
started = subprocess.check_output(["ps", "-o", "lstart=", "-p", str(pid)], text=True).strip()
payload = {
    "pid": pid,
    "exe": str(exe_target),
    "cmdline": argv,
    "started_at": started,
}
out.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
PY
}

load_config_fields() {
  python3 - "$config_path" <<'PY'
import json
import pathlib
import sys

config = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
for field in (
    "tenant_url",
    "app_id",
    "device_id",
    "tenant_id",
    "proxy_addr",
    "dashboard_addr",
    "auth_token",
    "refresh_token",
):
    print(str(config.get(field, "")))
PY
}

sanitize_status() {
  local raw="$1" out="$2"
  python3 - "$raw" "$out" "$proxy_addr" "$ca_cert" <<'PY'
import json
import os
import pathlib
import sys

status = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
expected_proxy = sys.argv[3]
expected_ca = os.path.realpath(sys.argv[4])
validation_errors = []
checks = (
    ("enrolled", status.get("enrolled") is True),
    ("authenticated", status.get("authenticated") is True),
    ("gateway_connected", status.get("gateway_connected") is True),
    ("proxy_active", status.get("proxy_active") is True),
    ("tls_inspect", status.get("tls_inspect") is True),
    ("policy_sync_ready", status.get("policy_sync_ready") is True),
    ("coverage_mode=process", status.get("coverage_mode") == "process"),
    ("process_enforcement_ready", status.get("process_enforcement_ready") is True),
    ("host_routing_supported=false", status.get("host_routing_supported") is False),
    ("policy_source=gateway", status.get("policy_source") == "gateway"),
    ("ready", status.get("ready") is True),
    ("proxy_addr", status.get("proxy_addr") == expected_proxy),
    ("ca_cert_path", os.path.realpath(status.get("ca_cert_path", "")) == expected_ca),
    ("policy_version", bool(status.get("policy_version"))),
    ("bundle_version", bool(status.get("bundle_version"))),
)
validation_errors.extend(label for label, passed in checks if not passed)
payload = {
    "version": status.get("version"),
    "platform": status.get("platform"),
    "enrolled": status.get("enrolled"),
    "authenticated": status.get("authenticated"),
    "gateway_connected": status.get("gateway_connected"),
    "proxy_active": status.get("proxy_active"),
    "tls_inspect": status.get("tls_inspect"),
    "proxy_addr": status.get("proxy_addr"),
    "ca_cert_path": status.get("ca_cert_path"),
    "coverage_mode": status.get("coverage_mode"),
    "process_enforcement_ready": status.get("process_enforcement_ready"),
    "host_routing_supported": status.get("host_routing_supported"),
    "host_routing_ready": status.get("host_routing_ready"),
    "policy_sync_ready": status.get("policy_sync_ready"),
    "policy_version": status.get("policy_version"),
    "bundle_version": status.get("bundle_version"),
    "policy_source": status.get("policy_source"),
    "ready": status.get("ready"),
    "validation_errors": validation_errors,
}
pathlib.Path(sys.argv[2]).write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
if validation_errors:
    raise AssertionError(", ".join(validation_errors))

# Keep every release-contract assertion explicit after the safe diagnostic has
# been retained. This makes a failed published-package run actionable without
# ever retaining enrollment identity or credential fields.
assert status.get("enrolled") is True
assert status.get("authenticated") is True
assert status.get("gateway_connected") is True
assert status.get("proxy_active") is True
assert status.get("tls_inspect") is True
assert status.get("policy_sync_ready") is True
assert status.get("coverage_mode") == "process"
assert status.get("process_enforcement_ready") is True
assert status.get("host_routing_supported") is False
assert status.get("policy_source") == "gateway"
assert status.get("ready") is True
assert status.get("proxy_addr") == expected_proxy
assert os.path.realpath(status.get("ca_cert_path", "")) == expected_ca
assert status.get("policy_version")
assert status.get("bundle_version")
print(payload["policy_version"])
print(payload["bundle_version"])
print(payload["policy_source"])
PY
}

wait_for_ready_status() {
  local out="$1" raw="$work_dir/status.raw.json"
  local validated=""
  local -a fields=()
  for _attempt in $(seq 1 120); do
    if dashboard_get /api/status "$raw" 2>/dev/null; then
      if validated="$(sanitize_status "$raw" "$out" 2>/dev/null)"; then
        mapfile -t fields <<<"$validated"
        [[ "${#fields[@]}" -eq 3 ]] || {
          sleep 0.25
          continue
        }
        printf '%s\n' "${fields[@]}"
        return 0
      fi
    fi
    sleep 0.25
  done
  return 1
}

run_doctor_exact() {
  local out="$1"
  client_env "$installed_client" doctor --headless >"$out"
  python3 - "$out" <<'PY'
import pathlib
import sys

expected = [
    "PASS enrollment",
    "PASS gateway authentication",
    "PASS signed policy",
    "PASS local proxy",
    "PASS local TLS CA",
    "PASS process-scoped enforcement",
    "SKIP desktop routing — no supported GUI session detected",
    "coverage_mode=process ready=true",
]
actual = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8").splitlines()
assert actual == expected, actual
PY
}

count_upstream_hits() {
  python3 - "$upstream_hits" <<'PY'
import pathlib
import sys

path = pathlib.Path(sys.argv[1])
if not path.exists():
    print(0)
else:
    print(sum(1 for _ in path.open(encoding="utf-8")))
PY
}

wait_for_local_request() {
  local model="$1" out="$2"
  local raw="$work_dir/requests.raw.json"
  local validated=""
  local -a fields=()
  for _attempt in $(seq 1 80); do
    if dashboard_get /api/requests "$raw" 2>/dev/null; then
      if validated="$(python3 - "$raw" "$model" "$out" <<'PY'
import json
import pathlib
import sys

entries = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
model = sys.argv[2]
matches = [entry for entry in entries if entry.get("host") == "claude.ai" and entry.get("model") == model]
assert len(matches) == 1, matches
entry = matches[0]
assert entry.get("provider") == "Claude"
assert entry.get("path") == "/v1/messages"
assert entry.get("action") == "direct"
assert entry.get("status_code") == 200
assert entry.get("request_id")
assert entry.get("policy_version")
assert entry.get("bundle_version")
assert entry.get("application_id") == "claude"
assert entry.get("application_intent") == "inherit"
assert entry.get("application_disposition") == "monitor"
assert entry.get("application_reason") == "application_monitor_only"
assert entry.get("matched_rules") == ["application-policy"]
assert entry.get("rule_outcomes") in ([], None)
assert entry.get("input_tokens") == 3
assert entry.get("output_tokens") == 2
assert entry.get("total_tokens") == 5
payload = {
    "timestamp": entry.get("timestamp"),
    "host": entry.get("host"),
    "method": entry.get("method"),
    "path": entry.get("path"),
    "action": entry.get("action"),
    "provider": entry.get("provider"),
    "status_code": entry.get("status_code"),
    "duration_ms": entry.get("duration_ms"),
    "verdict": entry.get("verdict"),
    "matched_rules": entry.get("matched_rules"),
    "policy_version": entry.get("policy_version"),
    "bundle_version": entry.get("bundle_version"),
    "application_id": entry.get("application_id"),
    "application_intent": entry.get("application_intent"),
    "application_disposition": entry.get("application_disposition"),
    "application_reason": entry.get("application_reason"),
    "request_id": entry.get("request_id"),
    "model": entry.get("model"),
    "streaming": entry.get("streaming"),
    "input_tokens": entry.get("input_tokens"),
    "output_tokens": entry.get("output_tokens"),
    "total_tokens": entry.get("total_tokens"),
}
pathlib.Path(sys.argv[3]).write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
print(payload["request_id"])
print(payload["policy_version"])
print(payload["bundle_version"])
PY
)"; then
        mapfile -t fields <<<"$validated"
        [[ "${#fields[@]}" -eq 3 ]] || {
          sleep 0.25
          continue
        }
        printf '%s\n' "${fields[@]}"
        return 0
      fi
    fi
    sleep 0.25
  done
  return 1
}

wait_for_gateway_usage() {
  local model="$1" request_id="$2" out="$3"
  local raw="$work_dir/gateway-report.raw.json"
  local validated=""
  local -a fields=()
  for _attempt in $(seq 1 80); do
    if gateway_get /report "$raw" 2>/dev/null; then
      if validated="$(python3 - "$raw" "$model" "$request_id" "$expected_client_version" "$out" <<'PY'
import json
import pathlib
import sys

report = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
model = sys.argv[2]
request_id = sys.argv[3]
expected_version = sys.argv[4]
events = report.get("usage_events") or []
matches = [event for event in events if event.get("model") == model and event.get("request_id") == request_id]
assert len(matches) == 1, matches
event = matches[0]
assert event.get("source") == "linux"
assert event.get("version") == expected_version
assert event.get("provider") == "Claude"
assert event.get("host") == "claude.ai"
assert event.get("path") == "/v1/messages"
assert event.get("status_code") == 200
assert event.get("user_prompt") == ""
assert event.get("ai_response") == ""
payload = {
    "request_id": event.get("request_id"),
    "source": event.get("source"),
    "version": event.get("version"),
    "provider": event.get("provider"),
    "model": event.get("model"),
    "host": event.get("host"),
    "path": event.get("path"),
    "status_code": event.get("status_code"),
    "duration_ms": event.get("duration_ms"),
    "input_tokens": event.get("input_tokens"),
    "output_tokens": event.get("output_tokens"),
    "total_tokens": event.get("total_tokens"),
    "streaming": event.get("streaming"),
    "verdict": event.get("verdict"),
    "detection": event.get("detection"),
    "matched_rules": event.get("matched_rules"),
    "policy_version": event.get("policy_version"),
    "bundle_version": event.get("bundle_version"),
    "application_policy_version": event.get("application_policy_version"),
    "application_id": event.get("application_id"),
    "application_intent": event.get("application_intent"),
    "application_disposition": event.get("application_disposition"),
    "application_reason": event.get("application_reason"),
    "rule_outcomes": event.get("rule_outcomes"),
}
pathlib.Path(sys.argv[5]).write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
print(len(events))
PY
)"; then
        mapfile -t fields <<<"$validated"
        [[ "${#fields[@]}" -eq 1 ]] || {
          sleep 0.25
          continue
        }
        printf '%s\n' "${fields[@]}"
        return 0
      fi
    fi
    sleep 0.25
  done
  return 1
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

stop_gateway() {
  [[ -n "$gateway_pid" ]] || return 0
  if kill -0 "$gateway_pid" 2>/dev/null; then
    kill -TERM "$gateway_pid" 2>/dev/null || true
  fi
  wait "$gateway_pid" 2>/dev/null || true
  gateway_pid=""
}

stop_wcf() {
  [[ -n "$wcf_pid" ]] || return 0
  if kill -0 "$wcf_pid" 2>/dev/null; then
    kill -TERM "$wcf_pid" 2>/dev/null || true
  fi
  wait "$wcf_pid" 2>/dev/null || true
  wcf_pid=""
}

stop_upstream() {
  ((upstream_active == 1)) || return 0
  sudo -n systemctl stop "$upstream_unit" >/dev/null 2>&1 || true
  sudo -n systemctl reset-failed "$upstream_unit" >/dev/null 2>&1 || true
  upstream_active=0
}

remove_owned_system_ca() {
  local anchor="/usr/local/share/ca-certificates/webcook-firewall.crt"
  local named_link="/etc/ssl/certs/webcook-firewall.pem"
  local links_file="$work_dir/system-ca-links.nul"
  local installed_fingerprint link link_name

  find /etc/ssl/certs -maxdepth 1 -type l -lname "webcook-firewall.pem" -print0 \
    >"$links_file" || return 1
  if [[ ! -e "$anchor" && ! -L "$anchor" && ! -e "$named_link" && \
      ! -L "$named_link" && ! -s "$links_file" ]]; then
    return 0
  fi

  [[ -n "$ca_fingerprint" && -f "$ca_cert" && ! -L "$ca_cert" ]] || return 1
  installed_fingerprint="$(
    openssl x509 -in "$ca_cert" -noout -fingerprint -sha256 2>/dev/null \
      | cut -d= -f2 | tr -d ':'
  )" || return 1
  [[ "$installed_fingerprint" == "$ca_fingerprint" ]] || return 1

  if [[ -e "$anchor" || -L "$anchor" ]]; then
    [[ -f "$anchor" && ! -L "$anchor" ]] || return 1
    installed_fingerprint="$(
      openssl x509 -in "$anchor" -noout -fingerprint -sha256 2>/dev/null \
        | cut -d= -f2 | tr -d ':'
    )" || return 1
    [[ "$installed_fingerprint" == "$ca_fingerprint" ]] || return 1
    sudo -n rm -f -- "$anchor" || return 1
  fi
  sudo -n update-ca-certificates \
    >"$work_dir/remove-system-ca.stdout.log" \
    2>"$work_dir/remove-system-ca.stderr.log" || return 1

  if [[ -e "$named_link" || -L "$named_link" ]]; then
    [[ -L "$named_link" ]] || return 1
    [[ "$(readlink "$named_link")" == "$anchor" ]] || return 1
  fi
  find /etc/ssl/certs -maxdepth 1 -type l -lname "webcook-firewall.pem" -print0 \
    >"$links_file" || return 1
  while IFS= read -r -d '' link; do
    link_name="${link##*/}"
    [[ "$link_name" =~ ^[0-9a-f]{8}\.[0-9]+$ ]] || return 1
    [[ "$(readlink "$link")" == "webcook-firewall.pem" ]] || return 1
    sudo -n rm -f -- "$link" || return 1
  done <"$links_file"
  if [[ -L "$named_link" ]]; then
    sudo -n rm -f -- "$named_link" || return 1
  fi

  [[ ! -e "$anchor" && ! -L "$anchor" && ! -e "$named_link" && ! -L "$named_link" ]] || return 1
  find /etc/ssl/certs -maxdepth 1 -type l -lname "webcook-firewall.pem" -print0 \
    >"$links_file" || return 1
  [[ ! -s "$links_file" ]] || return 1
  ! openssl verify -CAfile /etc/ssl/certs/ca-certificates.crt "$ca_cert" \
    >/dev/null 2>&1
}

assert_clean_state() {
  [[ ! -e "$installed_client" ]] || {
    printf 'clean-state residue: installed client binary\n' >&2
    return 1
  }
  ! dpkg-query -W -f='${Status}' wcf-client 2>/dev/null | grep -Fq 'install ok installed' || {
    printf 'clean-state residue: installed wcf-client package\n' >&2
    return 1
  }
  [[ ! -e /usr/local/share/ca-certificates/webcook-firewall.crt ]] || {
    printf 'clean-state residue: system CA\n' >&2
    return 1
  }
  [[ ! -e "$sandbox_home/.wcf" ]] || {
    printf 'clean-state residue: isolated client home\n' >&2
    return 1
  }
  ! pgrep -u "$(id -u)" -x wcf-client >/dev/null 2>&1 || {
    printf 'clean-state residue: wcf-client process\n' >&2
    return 1
  }
  ! systemctl status "$upstream_unit" >/dev/null 2>&1 || {
    printf 'clean-state residue: upstream fixture unit\n' >&2
    return 1
  }
  ensure_port_free 18431 || {
    printf 'clean-state residue: port 18431\n' >&2
    return 1
  }
  ensure_port_free 8400 || {
    printf 'clean-state residue: port 8400\n' >&2
    return 1
  }
  ensure_port_free 8401 || {
    printf 'clean-state residue: port 8401\n' >&2
    return 1
  }
  ensure_port_free 443 || {
    printf 'clean-state residue: port 443\n' >&2
    return 1
  }
  if [[ -f "$hosts_before_sha" ]]; then
    sha256sum /etc/hosts >"$hosts_after_sha"
    [[ "$(awk '{print $1}' "$hosts_before_sha")" == "$(awk '{print $1}' "$hosts_after_sha")" ]] || {
      printf 'clean-state residue: /etc/hosts differs from the exact baseline\n' >&2
      return 1
    }
  else
    ! awk '!/^[[:space:]]*#/ {for(i=2;i<=NF;i++) if($i=="claude.ai") found=1} END {exit found?0:1}' \
      /etc/hosts || {
        printf 'clean-state residue: claude.ai mapping in /etc/hosts\n' >&2
        return 1
      }
  fi
}

wait_for_clean_state() {
  for _attempt in $(seq 1 40); do
    if assert_clean_state 2>/dev/null; then
      return 0
    fi
    sleep 0.25
  done
  assert_clean_state
}

write_result() {
  python3 - "$evidence_dir" "$candidate_sha256" "$expected_client_version" "$expected_client_build" \
    "$ca_fingerprint" "$initial_policy_version" "$initial_bundle_version" "$initial_policy_source" \
    "$restart_policy_version" "$restart_bundle_version" "$restart_policy_source" \
    "$first_request_id" "$second_request_id" "$gateway_usage_count" <<'PY'
import json
import pathlib
import sys

evidence_dir = pathlib.Path(sys.argv[1])
payload = {
    "ok": True,
    "candidate_sha256": sys.argv[2],
    "client_version": sys.argv[3],
    "client_build": sys.argv[4],
    "coverage_mode": "process",
    "headless_doctor_passed": True,
    "linux_gateway_usage_count": int(sys.argv[14]),
    "local_request_count": 2,
    "restart_persistence": {
        "policy_version_unchanged": sys.argv[6] == sys.argv[9],
        "bundle_version_unchanged": sys.argv[7] == sys.argv[10],
        "policy_source_unchanged": sys.argv[8] == sys.argv[11],
        "ca_fingerprint_unchanged": True,
    },
    "retained_evidence": [
        "doctor-before-restart.txt",
        "doctor-after-restart.txt",
        "process-identity-before-restart.json",
        "process-identity-after-restart.json",
        "status-before-restart.json",
        "status-after-restart.json",
        "local-request-before-restart.json",
        "local-request-after-restart.json",
        "gateway-usage-before-restart.json",
        "gateway-usage-after-restart.json",
        "run-before-restart.stdout.json",
        "run-after-restart.stdout.json",
        "upstream-hits.jsonl",
        "package.txt",
    ],
    "privacy": {
        "omitted_fields": [
            "tenant_id",
            "device_id",
            "auth_token",
            "refresh_token",
            "user_prompt",
            "ai_response",
            "raw_gateway_report",
            "raw_transport_errors",
        ]
    },
    "cleanup": {
        "package_removed": True,
        "hosts_restored": True,
        "system_ca_removed": True,
        "temp_home_removed": True,
        "ports_released": True,
    },
    "requests": [
        {"request_id": sys.argv[12], "phase": "before_restart"},
        {"request_id": sys.argv[13], "phase": "after_restart"},
    ],
}
(evidence_dir / "result.json").write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
PY
}

cleanup() {
  local exit_code=$? cleanup_failure=0 verify_clean_state=0
  set +e

  stop_wcf || {
    printf 'linux-headless-acceptance: cleanup failed: could not stop the headless client\n' >&2
    cleanup_failure=1
  }
  stop_gateway || {
    printf 'linux-headless-acceptance: cleanup failed: could not stop the smoke gateway\n' >&2
    cleanup_failure=1
  }
  stop_upstream || {
    printf 'linux-headless-acceptance: cleanup failed: could not stop the TLS upstream fixture\n' >&2
    cleanup_failure=1
  }
  restore_hosts_exact || {
    printf 'linux-headless-acceptance: cleanup failed: could not restore /etc/hosts exactly\n' >&2
    cleanup_failure=1
  }
  remove_owned_system_ca || {
    printf 'linux-headless-acceptance: cleanup failed: could not safely remove the harness-owned system CA\n' >&2
    cleanup_failure=1
  }

  if ((package_install_attempted == 1)); then
    verify_clean_state=1
    if [[ -x "$installed_client" ]]; then
      client_env "$installed_client" --uninstall-cleanup \
        >"$work_dir/uninstall-cleanup.stdout.log" 2>"$work_dir/uninstall-cleanup.stderr.log" || {
          printf 'linux-headless-acceptance: cleanup failed: installed client --uninstall-cleanup did not complete\n' >&2
          cleanup_failure=1
        }
    fi
    sudo -n apt-get remove -y wcf-client \
      >"$work_dir/apt-remove.stdout.log" 2>"$work_dir/apt-remove.stderr.log" || {
        printf 'linux-headless-acceptance: cleanup failed: apt-get remove wcf-client did not complete\n' >&2
        cleanup_failure=1
      }
    package_install_attempted=0
  fi

  # Enrollment state is deliberately isolated under the harness-owned
  # temporary HOME. The client's uninstall cleanup preserves enrollment state
  # by design, so remove that bounded fixture state before proving cleanliness.
  rm -rf -- "$sandbox_home/.wcf"

  [[ -f "$hosts_before_sha" ]] && verify_clean_state=1
  if ((verify_clean_state == 1)); then
    wait_for_clean_state || {
      printf 'linux-headless-acceptance: cleanup failed: restoration or clean-state verification did not pass\n' >&2
      cleanup_failure=1
    }
  fi

  if ((main_succeeded == 1)) && ((cleanup_failure == 0)) && ((exit_code == 0)); then
    cp -- "$upstream_hits" "$evidence_dir/upstream-hits.jsonl"
    write_result || cleanup_failure=1
  fi

  rm -rf -- "$work_dir"

  if ((cleanup_failure != 0)); then
    printf 'linux-headless-acceptance: cleanup failed: fixture was not proven clean\n' >&2
    exit 1
  fi
  exit "$exit_code"
}

trap cleanup EXIT

log_step 'Checking the exact preflight and package fixture state'
assert_sha256 "$candidate_deb" "$candidate_sha256"
ensure_port_free 18431 || die 'port 18431 is already in use'
ensure_port_free 8400 || die 'port 8400 is already in use'
ensure_port_free 8401 || die 'port 8401 is already in use'
ensure_port_free 443 || die 'port 443 is already in use'
! dpkg-query -W -f='${Status}' wcf-client 2>/dev/null | grep -Fq 'install ok installed' || \
  die 'wcf-client is already installed'
[[ ! -e /usr/local/share/ca-certificates/webcook-firewall.crt ]] || \
  die 'WCF Linux CA trust residue already exists'
awk '!/^[[:space:]]*#/ {for(i=2;i<=NF;i++) if($i=="claude.ai") found=1} END {exit found?0:1}' \
  /etc/hosts && die '/etc/hosts already maps claude.ai'
sha256sum "$candidate_deb" | awk '{print "candidate_sha256=" $1}' >"$evidence_dir/package.txt"
{
  printf 'expected_version=%s\n' "$expected_client_version"
  printf 'expected_build=%s\n' "$expected_client_build"
  printf 'gateway_binary=%s\n' "$gateway_binary"
  printf 'gateway_sha256=%s\n' "$(sha256sum "$gateway_binary" | awk '{print $1}')"
} >>"$evidence_dir/package.txt"

log_step 'Installing the exact published package and verifying the payload identity'
dpkg-deb -x "$candidate_deb" "$package_extract_dir"
package_install_attempted=1
sudo -n apt-get install -y --no-install-recommends "$candidate_deb" \
  >"$work_dir/apt-install.stdout.log" 2>"$work_dir/apt-install.stderr.log"
[[ -x "$installed_client" ]] || die 'installed client binary is missing'
cmp -s -- "$installed_client" "$package_extract_dir/usr/bin/wcf-client" || \
  die 'installed client bytes do not match the supplied package payload'
[[ "$("$installed_client" --version)" == "wcf-client $expected_client_version" ]] || \
  die 'installed client version does not match the expected published version'

log_step 'Starting the loopback enrollment smoke gateway'
"$gateway_binary" --listen 127.0.0.1:18431 \
  --expected-version "$expected_client_version" --expected-build "$expected_client_build" \
  >"$work_dir/gateway.stdout.log" 2>"$work_dir/gateway.stderr.log" &
gateway_pid=$!
for _attempt in $(seq 1 80); do
  if curl --noproxy '*' --silent --show-error --fail --max-time 2 \
      "$gateway_url/health" >"$work_dir/gateway.health.json" 2>/dev/null; then
    break
  fi
  kill -0 "$gateway_pid" 2>/dev/null || die 'enrollment smoke gateway exited before becoming healthy'
  sleep 0.1
done
[[ -s "$work_dir/gateway.health.json" ]] || die 'enrollment smoke gateway did not become healthy'

log_step 'Enrolling the exact published package into the owned smoke gateway'
client_env "$installed_client" enroll --tenant-url "$gateway_url" --app-id "$app_id" \
  >"$evidence_dir/enroll.stdout.txt" 2>"$work_dir/enroll.stderr.txt"
python3 - "$evidence_dir/enroll.stdout.txt" "$expected_client_version" "$expected_client_build" <<'PY'
import pathlib
import sys

expected = f"Enrollment completed (schema 1, client {sys.argv[2]}, build {sys.argv[3]})."
actual = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8").strip()
assert actual == expected, actual
PY
[[ -f "$config_path" ]] || die 'enrollment did not create the isolated client config'
initial_config_output="$(load_config_fields)" || die 'enrollment config could not be parsed'
mapfile -t initial_config_fields <<<"$initial_config_output"
[[ "${#initial_config_fields[@]}" -eq 8 ]] || die 'enrollment config was incomplete'
[[ "${initial_config_fields[0]}" == "$gateway_url" ]] || die 'enrolled tenant URL did not match the smoke gateway'
[[ "${initial_config_fields[1]}" == "$app_id" ]] || die 'enrolled App ID did not match the requested App ID'
[[ -n "${initial_config_fields[2]}" ]] || die 'enrollment did not record a device ID'
[[ -n "${initial_config_fields[3]}" ]] || die 'enrollment did not record a tenant ID'
[[ -n "${initial_config_fields[4]}" ]] || die 'enrollment did not persist the proxy address'
[[ -n "${initial_config_fields[5]}" ]] || die 'enrollment did not persist the dashboard address'
[[ -n "${initial_config_fields[6]}" ]] || die 'enrollment did not persist an auth token'
[[ -n "${initial_config_fields[7]}" ]] || die 'enrollment did not persist a refresh token'
initial_device_id="${initial_config_fields[2]}"
initial_tenant_id="${initial_config_fields[3]}"
proxy_addr="${initial_config_fields[4]}"
dashboard_addr="${initial_config_fields[5]}"
dashboard_url="http://$dashboard_addr"
ca_cert="$sandbox_home/.wcf/ca/wfca.crt"
ca_key="$sandbox_home/.wcf/ca/wfca.key"

log_step 'Starting the published client in exact headless foreground mode'
env -u DISPLAY -u WAYLAND_DISPLAY -u XDG_CURRENT_DESKTOP -u DESKTOP_SESSION \
  -u KDE_SESSION_VERSION -u XDG_CONFIG_HOME -u XDG_DATA_HOME \
  HOME="$sandbox_home" WCF_DISABLE_UPDATE_CHECK=1 \
  "$installed_client" start --headless --foreground \
  >"$work_dir/wcf-bootstrap.stdout.log" 2>"$work_dir/wcf-bootstrap.stderr.log" &
wcf_pid=$!
bootstrap_status_output="$(wait_for_ready_status "$work_dir/status-bootstrap.json")" || \
  die 'headless foreground client did not become ready'
mapfile -t bootstrap_status_fields <<<"$bootstrap_status_output"
[[ "${#bootstrap_status_fields[@]}" -eq 3 ]] || die 'headless bootstrap readiness status was incomplete'
[[ -f "$ca_cert" && -f "$ca_key" ]] || die 'headless startup did not create the expected local CA files'
ca_fingerprint="$(openssl x509 -in "$ca_cert" -noout -fingerprint -sha256 | tr -d ':' | cut -d= -f2)"
[[ "$ca_fingerprint" =~ ^[0-9A-Fa-f]{64}$ ]] || die 'could not determine the local WCF CA fingerprint'
printf '%s\n' "$ca_fingerprint" >"$evidence_dir/wcf-ca-sha256.txt"
stop_wcf

log_step 'Creating the WCF-signed local claude.ai TLS fixture and exact hosts mapping'
openssl req -new -newkey rsa:2048 -nodes -sha256 -subj '/CN=claude.ai' \
  -keyout "$work_dir/claude-upstream.key" -out "$work_dir/claude-upstream.csr" \
  >"$evidence_dir/openssl-leaf.stdout.log" 2>"$evidence_dir/openssl-leaf.stderr.log"
cat >"$work_dir/claude-upstream.ext" <<'EOF'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=DNS:claude.ai
EOF
openssl x509 -req -sha256 -days 2 -set_serial 0x574346484541444c \
  -in "$work_dir/claude-upstream.csr" -CA "$ca_cert" -CAkey "$ca_key" \
  -extfile "$work_dir/claude-upstream.ext" -out "$work_dir/claude-upstream.crt" \
  >>"$evidence_dir/openssl-leaf.stdout.log" 2>>"$evidence_dir/openssl-leaf.stderr.log"
openssl verify -CAfile "$ca_cert" -verify_hostname claude.ai "$work_dir/claude-upstream.crt" \
  >"$evidence_dir/upstream-cert-verify.txt"
sudo -n install -o root -g root -m 0644 "$ca_cert" \
  "/usr/local/share/ca-certificates/webcook-firewall.crt"
sudo -n update-ca-certificates \
  >"$work_dir/update-ca-certificates.stdout.log" 2>"$work_dir/update-ca-certificates.stderr.log"
[[ "$(openssl x509 -in /usr/local/share/ca-certificates/webcook-firewall.crt \
  -noout -fingerprint -sha256 | tr -d ':' | cut -d= -f2)" == "$ca_fingerprint" ]] || \
  die 'installed system CA fingerprint did not match the exact local WCF CA'
sudo -n cp -- /etc/hosts "$hosts_backup"
sha256sum "$hosts_backup" >"$hosts_before_sha"
cp -- "$hosts_backup" "$hosts_candidate"
cat >>"$hosts_candidate" <<EOF
# WCF_LINUX_HEADLESS_BEGIN_$run_token
127.0.0.1 claude.ai
# WCF_LINUX_HEADLESS_END_$run_token
EOF
sudo -n cp -- "$hosts_candidate" /etc/hosts
sudo -n cmp -s -- /etc/hosts "$hosts_candidate" || die '/etc/hosts update was not exact'
hosts_installed=1
sudo -n install -o root -g root -m 0644 /dev/null "$upstream_hits"
upstream_dev="$(stat -c '%d' "$upstream_hits")"
upstream_ino="$(stat -c '%i' "$upstream_hits")"
upstream_active=1
sudo -n systemd-run --unit "$upstream_unit" --collect --quiet \
  --property=NoNewPrivileges=true --property=PrivateDevices=true \
  /usr/bin/python3 "$upstream_helper" --listen 127.0.0.1 --port 443 \
  --cert "$work_dir/claude-upstream.crt" --key "$work_dir/claude-upstream.key" \
  --hit-log "$upstream_hits" --require-root-owned-hit-log \
  --expected-hit-log-dev "$upstream_dev" --expected-hit-log-ino "$upstream_ino"
for _attempt in $(seq 1 100); do
  if curl --noproxy '*' --silent --show-error --fail --max-time 2 --cacert "$ca_cert" \
      https://claude.ai/health >"$evidence_dir/upstream-health.json" 2>/dev/null; then
    break
  fi
  sleep 0.1
done
[[ -s "$evidence_dir/upstream-health.json" ]] || die 'local WCF-signed claude.ai upstream did not become ready'

log_step 'Restarting the client after activating the owned hosts fixture'
env -u DISPLAY -u WAYLAND_DISPLAY -u XDG_CURRENT_DESKTOP -u DESKTOP_SESSION \
  -u KDE_SESSION_VERSION -u XDG_CONFIG_HOME -u XDG_DATA_HOME \
  HOME="$sandbox_home" WCF_DISABLE_UPDATE_CHECK=1 \
  "$installed_client" start --headless --foreground \
  >"$work_dir/wcf.stdout.log" 2>"$work_dir/wcf.stderr.log" &
wcf_pid=$!
process_identity "$wcf_pid" "$evidence_dir/process-identity-before-restart.json" \
  "/usr/bin/wcf-client start --headless --foreground"
initial_status_output="$(wait_for_ready_status "$evidence_dir/status-before-restart.json")" || \
  die 'headless foreground client did not become ready with the owned hosts fixture active'
mapfile -t initial_status_fields <<<"$initial_status_output"
[[ "${#initial_status_fields[@]}" -eq 3 ]] || die 'headless readiness status was incomplete'
initial_policy_version="${initial_status_fields[0]}"
initial_bundle_version="${initial_status_fields[1]}"
initial_policy_source="${initial_status_fields[2]}"
[[ "$(openssl x509 -in "$ca_cert" -noout -fingerprint -sha256 | tr -d ':' | cut -d= -f2)" == "$ca_fingerprint" ]] || \
  die 'the local WCF CA identity changed while activating the owned hosts fixture'
run_doctor_exact "$evidence_dir/doctor-before-restart.txt"

run_headless_request() {
  local model="$1" stdout="$2" stderr="$3"
  local before_hits after_hits
  before_hits="$(count_upstream_hits)"
  client_env timeout --signal=TERM --kill-after=3s 20s \
    "$installed_client" run -- /usr/bin/python3 - "$model" <<'PY' \
    >"$stdout" 2>"$stderr"
import json
import sys
import urllib.request

model = sys.argv[1]
payload = json.dumps(
    {
        "model": model,
        "messages": [{"role": "user", "content": "headless acceptance marker"}],
    },
    separators=(",", ":"),
).encode("utf-8")
request = urllib.request.Request(
    "https://claude.ai/v1/messages",
    data=payload,
    headers={"Content-Type": "application/json"},
)
with urllib.request.urlopen(request, timeout=10) as response:
    body = json.loads(response.read().decode("utf-8"))
assert response.status == 200
assert body["id"] == "msg_wcf_linux_smoke"
assert body["content"][0]["text"] == "synthetic upstream response"
assert body["usage"] == {"input_tokens": 3, "output_tokens": 2}
print(json.dumps({"status": response.status, "id": body["id"]}, separators=(",", ":")))
PY
  after_hits="$(count_upstream_hits)"
  [[ $((after_hits - before_hits)) -eq 1 ]] || die 'exactly one upstream TLS hit was not recorded'
}

log_step 'Executing the first headless run through real routing and TLS'
first_model="claude-headless-before-restart"
run_headless_request "$first_model" "$evidence_dir/run-before-restart.stdout.json" \
  "$work_dir/run-before-restart.stderr.log"
first_request_output="$(wait_for_local_request "$first_model" \
  "$evidence_dir/local-request-before-restart.json")" || \
  die 'the first run did not appear in local Activity'
mapfile -t first_request_fields <<<"$first_request_output"
[[ "${#first_request_fields[@]}" -eq 3 ]] || die 'the first local Activity record was incomplete'
first_request_id="${first_request_fields[0]}"
[[ "${first_request_fields[1]}" == "$initial_policy_version" ]] || \
  die 'local Activity policy version did not match the ready headless status'
[[ "${first_request_fields[2]}" == "$initial_bundle_version" ]] || \
  die 'local Activity bundle version did not match the ready headless status'
first_gateway_output="$(wait_for_gateway_usage "$first_model" "$first_request_id" \
  "$evidence_dir/gateway-usage-before-restart.json")" || \
  die 'the first run did not appear in gateway Activity'
mapfile -t first_gateway_usage <<<"$first_gateway_output"
[[ "${#first_gateway_usage[@]}" -eq 1 ]] || die 'the first gateway Activity result was incomplete'

log_step 'Restarting the headless client and proving persistence'
stop_wcf
env -u DISPLAY -u WAYLAND_DISPLAY -u XDG_CURRENT_DESKTOP -u DESKTOP_SESSION \
  -u KDE_SESSION_VERSION -u XDG_CONFIG_HOME -u XDG_DATA_HOME \
  HOME="$sandbox_home" WCF_DISABLE_UPDATE_CHECK=1 \
  "$installed_client" start --headless --foreground \
  >"$work_dir/wcf-restart.stdout.log" 2>"$work_dir/wcf-restart.stderr.log" &
wcf_pid=$!
process_identity "$wcf_pid" "$evidence_dir/process-identity-after-restart.json" \
  "/usr/bin/wcf-client start --headless --foreground"
restart_status_output="$(wait_for_ready_status "$evidence_dir/status-after-restart.json")" || \
  die 'headless foreground client did not become ready after restart'
mapfile -t restart_status_fields <<<"$restart_status_output"
[[ "${#restart_status_fields[@]}" -eq 3 ]] || die 'restarted headless readiness status was incomplete'
restart_policy_version="${restart_status_fields[0]}"
restart_bundle_version="${restart_status_fields[1]}"
restart_policy_source="${restart_status_fields[2]}"
restart_config_output="$(load_config_fields)" || die 'restarted enrollment config could not be parsed'
mapfile -t restart_config_fields <<<"$restart_config_output"
[[ "${#restart_config_fields[@]}" -eq 8 ]] || die 'restarted enrollment config was incomplete'
restart_device_id="${restart_config_fields[2]}"
restart_tenant_id="${restart_config_fields[3]}"
[[ "$restart_device_id" == "$initial_device_id" ]] || die 'device identity did not persist across restart'
[[ "$restart_tenant_id" == "$initial_tenant_id" ]] || die 'tenant identity did not persist across restart'
[[ "$restart_policy_version" == "$initial_policy_version" ]] || die 'policy version did not persist across restart'
[[ "$restart_bundle_version" == "$initial_bundle_version" ]] || die 'bundle version did not persist across restart'
[[ "$restart_policy_source" == "$initial_policy_source" ]] || die 'policy source did not persist across restart'
[[ "$(openssl x509 -in "$ca_cert" -noout -fingerprint -sha256 | tr -d ':' | cut -d= -f2)" == "$ca_fingerprint" ]] || \
  die 'the local WCF CA identity changed across restart'
run_doctor_exact "$evidence_dir/doctor-after-restart.txt"

log_step 'Executing the second headless run after restart'
second_model="claude-headless-after-restart"
run_headless_request "$second_model" "$evidence_dir/run-after-restart.stdout.json" \
  "$work_dir/run-after-restart.stderr.log"
second_request_output="$(wait_for_local_request "$second_model" \
  "$evidence_dir/local-request-after-restart.json")" || \
  die 'the restarted run did not appear in local Activity'
mapfile -t second_request_fields <<<"$second_request_output"
[[ "${#second_request_fields[@]}" -eq 3 ]] || die 'the restarted local Activity record was incomplete'
second_request_id="${second_request_fields[0]}"
[[ "${second_request_fields[1]}" == "$restart_policy_version" ]] || \
  die 'restarted local Activity policy version did not match ready headless status'
[[ "${second_request_fields[2]}" == "$restart_bundle_version" ]] || \
  die 'restarted local Activity bundle version did not match ready headless status'
second_gateway_output="$(wait_for_gateway_usage "$second_model" "$second_request_id" \
  "$evidence_dir/gateway-usage-after-restart.json")" || \
  die 'the restarted run did not appear in gateway Activity'
mapfile -t second_gateway_usage <<<"$second_gateway_output"
[[ "${#second_gateway_usage[@]}" -eq 1 ]] || die 'the restarted gateway Activity result was incomplete'
gateway_usage_count="${second_gateway_usage[0]}"
[[ "$gateway_usage_count" == 2 ]] || die 'gateway did not record exactly two Linux usage events'

main_succeeded=1
