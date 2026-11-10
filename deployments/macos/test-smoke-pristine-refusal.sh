#!/bin/bash
set -Eeuo pipefail

[[ "$(uname -s)" == "Darwin" ]] || {
  echo "test-smoke-pristine-refusal: SKIP (macOS required)"
  exit 0
}

repo_root="$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)"
work="$(mktemp -d "${TMPDIR:-/tmp}/wcf-macos-pristine-refusal.XXXXXX")"
cleanup() {
  rm -rf "$work"
}
trap cleanup EXIT HUP INT TERM

fake_bin="$work/bin"
fake_home="$work/home"
mutation_log="$work/network-mutations.log"
package="$work/candidate.pkg"
extension="$work/wcf-sensor-chrome.zip"
mkdir -m 0700 "$fake_bin" "$fake_home"
: >"$mutation_log"
: >"$package"
/usr/bin/python3 - "$extension" <<'PY'
import json
import sys
import zipfile

with zipfile.ZipFile(sys.argv[1], "x") as bundle:
    bundle.writestr("manifest.json", json.dumps({
        "manifest_version": 3, "name": "Bypass Gateway Sensor", "version": "0.2.0",
    }))
    bundle.writestr("dist/background.js", "")
    bundle.writestr("icons/icon.png", b"fixture")
PY
extension_sha256="$(shasum -a 256 "$extension" | awk '{print $1}')"

make_fake() {
  local name="$1"
  shift
  {
    printf '#!/bin/sh\n'
    printf '%s\n' "$@"
  } >"$fake_bin/$name"
  chmod 0755 "$fake_bin/$name"
}

make_fake uname 'echo Darwin'
make_fake sudo 'exit 0'
make_fake pkgutil 'exit 1'
make_fake pgrep 'exit 1'
make_fake lsof 'exit 1'
make_fake security \
  'if [ "${1:-}" = default-keychain ]; then printf "\"%s/Library/Keychains/login.keychain-db\"\n" "$HOME"; fi' \
  'exit 0'
make_fake launchctl \
  'case "${1:-}" in' \
  '  print|getenv) exit 1 ;;' \
  '  unsetenv) printf "launchctl %s %s\n" "$1" "${2:-}" >>"$WCF_TEST_MUTATION_LOG"; exit 0 ;;' \
  'esac' \
  'exit 0'
make_fake networksetup \
  'case "${1:-}" in' \
  '  -listallnetworkservices)' \
  '    printf "An asterisk (*) denotes that a network service is disabled.\nWi-Fi\n" ;;' \
  '  -getautoproxyurl)' \
  '    printf "URL: https://corp.example/proxy.pac\nEnabled: Yes\n" ;;' \
  '  -getwebproxy|-getsecurewebproxy|-getsocksfirewallproxy)' \
  '    printf "Enabled: No\nServer: \nPort: 0\nAuthenticated Proxy Enabled: 0\n" ;;' \
  '  -set*)' \
  '    printf "networksetup" >>"$WCF_TEST_MUTATION_LOG"' \
  '    printf " %s" "$@" >>"$WCF_TEST_MUTATION_LOG"' \
  '    printf "\n" >>"$WCF_TEST_MUTATION_LOG" ;;' \
  '  *) exit 2 ;;' \
  'esac'

# Prove that a byte change after the clean-checkout gate but before any native
# mutation is rejected by the running-script inode/hash bookend. This fixture
# lives in its own committed repository so the test is independent of the
# caller's working-tree state.
mutation_repo="$work/source-mutation-repo"
mutation_smoke="$mutation_repo/scripts/qa/macos-client-smoke.sh"
mutation_output="$work/source-mutation-output.log"
mkdir -p "$mutation_repo/scripts/qa" \
  "$mutation_repo/internal/detection/rules/builtin/testdata" \
  "$mutation_repo/deployments/macos"
mutation_dependencies=(
  internal/detection/rules/builtin/testdata/managed-rule-corpus.json
  scripts/qa/linux-client-traffic.py
  scripts/qa/linux-client-policy-phases.py
  scripts/qa/linux-client-role-routing-phases.py
  scripts/qa/linux-fake-ai-upstream.py
  scripts/qa/macos-routing-watchdog.py
  scripts/qa/verify-macos-routing-watchdog.py
  scripts/qa/macos-root-source-stage.py
  scripts/qa/macos-dashboard-enrollment.py
  scripts/qa/macos-native-curl-probe.py
  scripts/qa/macos-chrome-profiles.py
  scripts/qa/linux-extension-native-smoke.sh
  scripts/qa/macos-chrome-extension-install.py
  scripts/qa/linux-extension-cdp.py
  scripts/qa/macos-proxy-env-probe.py
  scripts/qa/macos-hosts-owned-block.py
  scripts/qa/test_macos_hosts_owned_block.py
  scripts/qa/macos-safari-webdriver.py
  deployments/macos/uninstall.sh
)
for relative in "${mutation_dependencies[@]}"; do
  : >"$mutation_repo/$relative"
done
cp "$repo_root/scripts/qa/macos-client-smoke.sh" "$mutation_smoke"
/usr/bin/python3 - "$mutation_smoke" "$fake_bin/sudo" <<'PY'
import pathlib
import sys

path = pathlib.Path(sys.argv[1])
source = path.read_text(encoding="utf-8").replace("/usr/bin/sudo", sys.argv[2])
checks = (
    "[[ -x /usr/bin/nscurl ]] || die 'native macOS CFNetwork client /usr/bin/nscurl is required'\n",
    "[[ -x '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome' ]] || \\\n  die 'Google Chrome is required for dashboard and two-profile browser qualification'\n",
)
for check in checks:
    if source.count(check) != 1:
        raise SystemExit("source-mutation fixture prerequisite changed")
    source = source.replace(check, ":\n")
needle = "\nassert_source_checkout_exact\n"
replacement = """
assert_source_checkout_exact
if [[ "${WCF_TEST_MUTATE_RUNNING_SOURCE:-0}" == "1" ]]; then
  printf '\\n# post-pristine test mutation\\n' >>"$script_dir/macos-client-smoke.sh"
fi
"""
if source.count(needle) != 1:
    raise SystemExit("source-mutation fixture clean-check invocation changed")
path.write_text(source.replace(needle, "\n" + replacement, 1), encoding="utf-8")
PY
chmod 0755 "$mutation_smoke"
git -C "$mutation_repo" init -q
git -C "$mutation_repo" config user.name 'WCF macOS smoke test'
git -C "$mutation_repo" config user.email 'wcf-macos-smoke@example.invalid'
git -C "$mutation_repo" add .
git -C "$mutation_repo" commit -q -m 'source mutation fixture'
mutation_commit="$(git -C "$mutation_repo" rev-parse HEAD)"
set +e
PATH="$fake_bin:$PATH" \
HOME="$fake_home" \
TMPDIR="$work" \
RUNNER_TEMP="$work" \
PYTHONPYCACHEPREFIX="$work/pycache" \
WCF_TEST_MUTATION_LOG="$mutation_log" \
WCF_TEST_MUTATE_RUNNING_SOURCE=1 \
WCF_MACOS_SMOKE_DISPOSABLE=1 \
  "$mutation_smoke" \
    --package "$package" \
    --extension-zip "$extension" \
    --extension-sha256 "$extension_sha256" \
    --expected-extension-version 0.2.0 \
    --expected-version 1.0.0 \
    --expected-build "$mutation_commit" \
    --evidence-dir "$work/source-mutation-evidence" >"$mutation_output" 2>&1
mutation_status=$?
set -e
[[ $mutation_status -ne 0 ]] || {
  echo "smoke harness accepted a post-pristine running-source mutation" >&2
  exit 1
}
grep -Fq 'running native harness is not the exact committed source inode' \
  "$mutation_output" || {
  echo "smoke harness did not fail at the running-source identity bookend" >&2
  cat "$mutation_output" >&2
  exit 1
}
git -C "$mutation_repo" diff --quiet -- scripts/qa/macos-client-smoke.sh && {
  echo "source-mutation fixture did not change the running script" >&2
  exit 1
}
[[ ! -s "$mutation_log" ]] || {
  echo "smoke harness mutated host routing before rejecting changed source" >&2
  cat "$mutation_log" >&2
  exit 1
}

# Run an exact temporary copy whose privileged system paths are rewritten only
# to this fixture's private executables. The shipping harness keeps its pinned
# immutable paths; the test does not weaken that production boundary.
# This second scenario needs its own home: the first scenario's harness now
# creates and retains ~/.wcf evidence before the identity bookend rejects it,
# and a shared home would surface as a pre-existing client instead of the
# foreign-PAC refusal under test.
smoke_fixture="$work/macos-client-smoke.sh"
fake_home2="$work/home2"
mkdir -m 0700 "$fake_home2"
cp "$repo_root/scripts/qa/macos-client-smoke.sh" "$smoke_fixture"
sed -i '' \
  -e "s#/usr/bin/sudo#$fake_bin/sudo#g" \
  -e "s#/usr/sbin/networksetup#$fake_bin/networksetup#g" \
  -e "s#/bin/launchctl#$fake_bin/launchctl#g" \
  -e "s#^script_dir=.*#script_dir='$repo_root/scripts/qa'#" \
  -e "s#^repo_root=.*#repo_root='$repo_root'#" \
  -e "s#^running_smoke_source=.*#running_smoke_source='$repo_root/scripts/qa/macos-client-smoke.sh'#" \
  -e 's#^assert_source_checkout_exact$#:#' \
  -e '/^assert_running_smoke_source_exact() {$/a\
  return 0
' \
  "$smoke_fixture"
chmod 0755 "$smoke_fixture"

commit="$(git -C "$repo_root" rev-parse HEAD)"
output="$work/output.log"
set +e
PATH="$fake_bin:$PATH" \
HOME="$fake_home2" \
TMPDIR="$work" \
RUNNER_TEMP="$work" \
PYTHONPYCACHEPREFIX="$work/pycache" \
WCF_TEST_MUTATION_LOG="$mutation_log" \
WCF_MACOS_SMOKE_DISPOSABLE=1 \
  "$smoke_fixture" \
    --package "$package" \
    --extension-zip "$extension" \
    --extension-sha256 "$extension_sha256" \
    --expected-extension-version 0.2.0 \
    --expected-version 1.0.0 \
    --expected-build "$commit" \
    --evidence-dir "$work/evidence" >"$output" 2>&1
status=$?
set -e

[[ $status -ne 0 ]] || {
  echo "smoke harness accepted a host with a foreign PAC" >&2
  exit 1
}
grep -Fq 'pre-existing PAC state' "$output" || {
  echo "smoke harness did not fail at the foreign-PAC preflight" >&2
  cat "$output" >&2
  exit 1
}
[[ ! -s "$mutation_log" ]] || {
  echo "smoke harness mutated foreign routing after refusing the host:" >&2
  cat "$mutation_log" >&2
  exit 1
}

echo "test-smoke-pristine-refusal: PASS"
