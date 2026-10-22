#!/bin/bash
# Exercise authenticated broker recovery and every retry boundary through a
# disposable path-rewritten copy of the production standard-user uninstaller.
set -Eeuo pipefail

repo_root="$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)"
source_uninstaller="$repo_root/deployments/macos/uninstall.sh"
work="$(mktemp -d "/tmp/wu.XXXXXX")"
work="$(CDPATH= cd -- "$work" && pwd -P)"

fixture_user="$(id -un)"
fixture_uid="$(id -u)"
fixture_guid="11111111-1111-1111-1111-111111111111"
fake_bin="$work/bin"
fixture_home="$work/home"
install_parent="$work/Library/Application Support/WebCook"
install_dir="$install_parent/WCF Client"
launch_daemons="$work/Library/LaunchDaemons"
cli_dir="$install_dir/bin"
receipt="$work/package.receipt"
owner_file="$install_dir/installation-owner"
recovery_file="$install_dir/uninstall-recovery"
broker_label="ai.webcook.wcf-client.routing-broker"
broker_plist="$launch_daemons/$broker_label.plist"
broker_mutator="$install_dir/wcf-routing-mutator"
broker_runtime="$install_dir/Run"
broker_lock="$broker_runtime/routing.lock"
broker_socket="$broker_runtime/routing.sock"
broker_state="$install_dir/Routing Broker"
broker_journal="$broker_state/pac-transaction.json"
broker_service="$work/broker.loaded"
broker_pid_file="$work/broker.pid"
transaction_root="$work/install-transaction"
lifecycle_lock_dir="$work/lifecycle-lock"
dead_pid_file="$work/dead.pid"
call_log="$work/client.calls"
cleanup_failure="$work/fail-cleanup-once"
root_failure="$work/fail-root-removal-once"
launcher_failure="$work/fail-launcher-removal-once"
forget_failure="$work/fail-forget-once"
terminal_entry_failure="$work/fail-terminal-entry-removal-once"
print_error_once="$work/print-error-once"
post_bootout_error="$work/post-bootout-error"
applications="$work/Applications"
launcher_app="$applications/WebCook Firewall.app"
launcher_contents="$launcher_app/Contents"
launcher_macos="$launcher_contents/MacOS"
launcher_executable="$launcher_macos/WebCook Firewall"
launcher_info="$launcher_contents/Info.plist"
launcher_signature_dir="$launcher_contents/_CodeSignature"
launcher_resources="$launcher_signature_dir/CodeResources"

cleanup() {
  if [[ -s "$broker_pid_file" ]]; then
    kill "$(cat "$broker_pid_file")" >/dev/null 2>&1 || true
  fi
  rm -rf "$work"
}
trap cleanup EXIT HUP INT TERM

mkdir -m 0700 -p "$fake_bin" "$fixture_home" "$install_dir" "$launch_daemons" "$cli_dir"
mkdir -m 0775 -p "$applications"
chmod 0775 "$applications"
applications_gid="$(stat -f '%g' "$applications")"
mkdir -m 0755 "$broker_runtime"
mkdir -m 0700 "$broker_state"
: >"$receipt"
: >"$call_log"
: >"$cleanup_failure"
: >"$root_failure"
: >"$forget_failure"
: >"$terminal_entry_failure"
: >"$broker_lock"
chmod 0600 "$broker_lock"

make_fake() {
  local name="$1"
  shift
  {
    printf '#!/bin/sh\n'
    printf '%s\n' "$@"
  } >"$fake_bin/$name"
  chmod 0755 "$fake_bin/$name"
}

make_fake uname 'printf "Darwin\\n"'
make_fake id \
  'case "${1:-}" in' \
  '  -un) printf "%s\\n" "$WCF_TEST_USER" ;;' \
  '  -u) printf "%s\\n" "$WCF_TEST_UID" ;;' \
  '  *) exit 64 ;;' \
  'esac'
make_fake dscl \
  'printf "GeneratedUID: %s\\n" "$WCF_TEST_GUID"' \
  'printf "NFSHomeDirectory: %s\\n" "$WCF_TEST_HOME"' \
  'printf "RecordName: %s\\n" "$WCF_TEST_USER"' \
  'printf "UniqueID: %s\\n" "$WCF_TEST_UID"'
make_fake ps \
  'if [ "${1:-}" = -p ]; then' \
  '  if [ -f "$WCF_TEST_DEAD_PID_FILE" ] && [ "${2:-}" = "$(cat "$WCF_TEST_DEAD_PID_FILE")" ]; then exit 1; fi' \
  '  case " $* " in' \
  '    *" -o lstart= "*) printf "Mon Jan  1 00:00:00 2001\\n" ;;' \
  '    *" -o comm= "*) if [ "${2:-}" = 5151 ]; then printf "%s\\n" "$WCF_TEST_BINARY"; else printf "/bin/sh\\n"; fi ;;' \
  '    *) if [ "${2:-}" = 5151 ]; then printf "0\\n"; else printf "%s\\n" "$WCF_TEST_UID"; fi ;;' \
  '  esac' \
  '  exit 0' \
  'fi' \
  'exit 1'
make_fake lsof \
  'case " $* " in *" -iTCP:"*) printf "%s\\n" "$*" >>"$WCF_TEST_LISTENER_LOG" ;; esac' \
  'if [ " $* " = " -a -p 5151 -d txt -Fn " ]; then printf "n%s\\nn/usr/lib/dyld\\n" "$WCF_TEST_BINARY"; exit 0; fi' \
  'case " $* " in *" -a -p "*" -d txt -Fn "*) printf "n/bin/sh\\nn/usr/lib/dyld\\n"; exit 0 ;; esac' \
  'exit 1'
make_fake pkgutil \
  'case "${1:-}" in' \
  '  --pkg-info) [ -f "$WCF_TEST_RECEIPT" ] && printf "package-id: ai.webcook.wcf-client\nversion: 1.0.224\nvolume: /\nlocation: \ninstall-time: 123\n" ;;' \
  '  --pkg-info-plist) [ -f "$WCF_TEST_RECEIPT" ] && printf "<?xml version=\"1.0\" encoding=\"UTF-8\"?><plist version=\"1.0\"><dict><key>pkg-version</key><string>1.0.224</string></dict></plist>\n" ;;' \
  '  --files) [ -f "$WCF_TEST_RECEIPT" ] && printf "%s\n" "Applications" "Applications/WebCook Firewall.app" "Applications/WebCook Firewall.app/Contents" "Applications/WebCook Firewall.app/Contents/Info.plist" "Applications/WebCook Firewall.app/Contents/MacOS" "Applications/WebCook Firewall.app/Contents/MacOS/WebCook Firewall" "Applications/WebCook Firewall.app/Contents/_CodeSignature" "Applications/WebCook Firewall.app/Contents/_CodeSignature/CodeResources" "Library" "Library/Application Support" "Library/Application Support/WebCook" "Library/Application Support/WebCook/WCF Client" "Library/Application Support/WebCook/WCF Client/Routing Broker" "Library/Application Support/WebCook/WCF Client/Run" "Library/Application Support/WebCook/WCF Client/bin" "Library/Application Support/WebCook/WCF Client/bin/wcf-client" "Library/Application Support/WebCook/WCF Client/bin/wcf-client-uninstall" "Library/Application Support/WebCook/WCF Client/uninstall.sh" "Library/Application Support/WebCook/WCF Client/wcf-client" "Library/Application Support/WebCook/WCF Client/wcf-routing-mutator" "Library/LaunchDaemons" "Library/LaunchDaemons/ai.webcook.wcf-client.routing-broker.plist" ;;' \
  '  --lsbom) [ -f "$WCF_TEST_RECEIPT" ] && printf "%s\n" "." "./Applications" "./Applications/WebCook Firewall.app" "./Applications/WebCook Firewall.app/Contents" "./Applications/WebCook Firewall.app/Contents/Info.plist" "./Applications/WebCook Firewall.app/Contents/MacOS" "./Applications/WebCook Firewall.app/Contents/MacOS/WebCook Firewall" "./Applications/WebCook Firewall.app/Contents/_CodeSignature" "./Applications/WebCook Firewall.app/Contents/_CodeSignature/CodeResources" "./Library" "./Library/Application Support" "./Library/Application Support/WebCook" "./Library/Application Support/WebCook/WCF Client" "./Library/Application Support/WebCook/WCF Client/Routing Broker" "./Library/Application Support/WebCook/WCF Client/Run" "./Library/Application Support/WebCook/WCF Client/bin" "./Library/Application Support/WebCook/WCF Client/bin/wcf-client" "./Library/Application Support/WebCook/WCF Client/bin/wcf-client-uninstall" "./Library/Application Support/WebCook/WCF Client/uninstall.sh" "./Library/Application Support/WebCook/WCF Client/wcf-client" "./Library/Application Support/WebCook/WCF Client/wcf-routing-mutator" "./Library/LaunchDaemons" "./Library/LaunchDaemons/ai.webcook.wcf-client.routing-broker.plist" ;;' \
  '  --forget)' \
  '    if [ -f "$WCF_TEST_FORGET_FAILURE" ]; then' \
  '      rm -f "$WCF_TEST_FORGET_FAILURE"' \
  '      printf "deterministic receipt forget failure\\n" >&2' \
  '      exit 75' \
  '    fi' \
  '    rm -f "$WCF_TEST_RECEIPT"' \
  '    ;;' \
  '  *) exit 64 ;;' \
  'esac'
make_fake start-broker \
  'rm -f "$WCF_TEST_BROKER_SOCKET"' \
  '/usr/bin/python3 -c '\''import os,signal,socket,sys; p=sys.argv[1]; s=socket.socket(socket.AF_UNIX); s.bind(p); os.chmod(p,0o600); s.listen(1); signal.pause()'\'' "$WCF_TEST_BROKER_SOCKET" >/dev/null 2>&1 &' \
  'broker_pid=$!' \
  'printf "%s\\n" "$broker_pid" >"$WCF_TEST_BROKER_PID_FILE"' \
  ': >"$WCF_TEST_BROKER_SERVICE"' \
  'broker_wait=0' \
  'while [ ! -S "$WCF_TEST_BROKER_SOCKET" ]; do' \
  '  broker_wait=$((broker_wait + 1)); [ "$broker_wait" -lt 100 ] || exit 1; sleep 0.01' \
  'done'
make_fake stop-broker \
  'if [ -s "$WCF_TEST_BROKER_PID_FILE" ]; then kill "$(cat "$WCF_TEST_BROKER_PID_FILE")" >/dev/null 2>&1 || true; fi' \
  'rm -f "$WCF_TEST_BROKER_PID_FILE" "$WCF_TEST_BROKER_SOCKET" "$WCF_TEST_BROKER_SERVICE"'
make_fake launchctl \
  'if [ "${1:-}" = print ]; then' \
  '  if [ -f "$WCF_TEST_PRINT_ERROR_ONCE" ]; then' \
  '    rm -f "$WCF_TEST_PRINT_ERROR_ONCE"; printf "launchctl print: transient fixture failure\\n" >&2; exit 5' \
  '  fi' \
  '  case "${WCF_TEST_PRINT_ERROR_KIND:-}" in' \
  '    transient) printf "launchctl print: transient fixture failure\\n" >&2; exit 5 ;;' \
  '    domain) printf "launchctl print: could not find domain\\n" >&2; exit 113 ;;' \
  '  esac' \
  '  if [ "${2:-}" = "system/ai.webcook.wcf-client.routing-broker" ] && [ -f "$WCF_TEST_BROKER_SERVICE" ]; then' \
  '    printf "path = %s\\nprogram = %s\\npid = 5151\\n" "$WCF_TEST_BROKER_PLIST" "$WCF_TEST_BINARY"; exit 0' \
  '  fi' \
  '  printf "launchctl print: service could not find service\\n" >&2; exit 113' \
  'fi' \
  'if [ "${1:-}" = bootstrap ] && [ "${2:-}" = system ]; then "$WCF_TEST_FAKE_BIN/start-broker"; exit; fi' \
  'if [ "${1:-}" = kickstart ]; then exit 0; fi' \
  'if [ "${1:-}" = bootout ] && [ "${2:-}" = "system/ai.webcook.wcf-client.routing-broker" ]; then' \
  '  "$WCF_TEST_FAKE_BIN/stop-broker"' \
  '  if [ -f "$WCF_TEST_POST_BOOTOUT_ERROR" ]; then rm -f "$WCF_TEST_POST_BOOTOUT_ERROR"; : >"$WCF_TEST_PRINT_ERROR_ONCE"; fi' \
  '  exit 0' \
  'fi' \
  'exit 64'
make_fake sudo \
  'case "$*" in' \
  '  "-n /usr/bin/true") [ "$(cat "$WCF_TEST_SUDO_MODE")" = command ]; exit ;;' \
  '  "-v") [ "$(cat "$WCF_TEST_SUDO_MODE")" = interactive ]; exit ;;' \
  'esac' \
  'if [ "${1:-}" = -n ]; then shift; fi' \
  'if [ "${1:-}" = /usr/sbin/chown ]; then exit 0; fi' \
  'if [ "${1:-}" = /usr/bin/install ]; then' \
  '  shift; while [ "$#" -gt 2 ]; do shift; done; cp "$1" "$2"; chmod 0600 "$2"; exit 0' \
  'fi' \
  'if [ "${1:-}" = /bin/rm ] && [ "${3:-}" = "$WCF_TEST_BINARY_LINK" ] && [ -f "$WCF_TEST_ROOT_FAILURE" ]; then' \
  '  rm -f "$WCF_TEST_ROOT_FAILURE"' \
  '  printf "deterministic root removal failure\\n" >&2' \
  '  exit 74' \
  'fi' \
  'if [ "${1:-}" = /bin/rm ] && [ "${3:-}" = "$WCF_TEST_LAUNCHER_INFO" ] && [ -f "$WCF_TEST_LAUNCHER_FAILURE" ]; then' \
  '  rm -f "$WCF_TEST_LAUNCHER_FAILURE"' \
  '  printf "deterministic launcher removal failure\n" >&2' \
  '  exit 76' \
  'fi' \
  'if [ "${1:-}" = /bin/rm ] && [ "${3:-}" = "$WCF_TEST_UNINSTALLER" ] && [ -f "$WCF_TEST_TERMINAL_ENTRY_FAILURE" ]; then' \
  '  rm -f "$WCF_TEST_TERMINAL_ENTRY_FAILURE"' \
  '  printf "deterministic terminal retry-entry removal failure\n" >&2' \
  '  exit 77' \
  'fi' \
  '"$@"'
make_fake codesign 'exit 0'
make_fake wcf-client \
  'printf "%s\\n" "${1:-}" >>"$WCF_TEST_CALL_LOG"' \
  'case "${1:-}" in' \
  '  --remove) exit 0 ;;' \
  '  --uninstall-cleanup)' \
  '    if [ -f "$WCF_TEST_CLEANUP_FAILURE" ]; then' \
  '      rm -f "$WCF_TEST_CLEANUP_FAILURE"' \
  '      printf "deterministic cleanup failure\\n" >&2' \
  '      exit 73' \
  '    fi' \
  '    exit 0 ;;' \
  '  --darwin-routing-broker-recover) rm -f "$WCF_TEST_BROKER_JOURNAL"; exit 0 ;;' \
  '  --darwin-routing-broker-probe) [ -f "$WCF_TEST_BROKER_SERVICE" ] && [ -S "$WCF_TEST_BROKER_SOCKET" ] && [ ! -e "$WCF_TEST_BROKER_JOURNAL" ] ;;' \
  '  --version) printf "wcf-client 1.0.224\\n" ;;' \
  '  *) exit 64 ;;' \
  'esac'

cp "$fake_bin/wcf-client" "$install_dir/wcf-client"
cp "$source_uninstaller" "$install_dir/uninstall.sh"
printf '#!/bin/sh\nexit 0\n' >"$broker_mutator"
sed "s|/Library/Application Support/WebCook/WCF Client/wcf-client|$install_dir/wcf-client|" \
  "$repo_root/deployments/macos/ai.webcook.wcf-client.routing-broker.plist" >"$broker_plist"
chmod 0755 "$install_dir/wcf-client" "$install_dir/uninstall.sh"
chmod 0700 "$broker_mutator"
chmod 0644 "$broker_plist"
ln -s "$install_dir/wcf-client" "$cli_dir/wcf-client"
ln -s "$install_dir/uninstall.sh" "$cli_dir/wcf-client-uninstall"
printf 'schema=2\nuser=%s\nuid=%s\nhome=%s\ngenerated_uid=%s\nend=1\n' \
  "$fixture_user" "$fixture_uid" "$fixture_home" "$fixture_guid" >"$owner_file"
chmod 0600 "$owner_file"
mkdir -m 0755 -p "$launcher_macos" "$launcher_signature_dir"
printf '#!/bin/sh\nexit 0\n' >"$launcher_executable"
sed 's|__WCF_PACKAGE_VERSION__|1.0.224|g' \
  "$repo_root/deployments/macos/WebCook Firewall-Info.plist" >"$launcher_info"
printf 'fixture CodeResources\n' >"$launcher_resources"
chmod 0755 "$launcher_app" "$launcher_contents" "$launcher_macos" \
  "$launcher_signature_dir" "$launcher_executable"
chmod 0644 "$launcher_info" "$launcher_resources"

# Rewrite only production paths and root ownership expectations. No test hook
# or environment bypass is present in the shipped uninstaller.
sed \
  -e "s|^PATH=.*|PATH=\"$fake_bin:/usr/bin:/bin\"|" \
  -e "s|^binary=.*|binary=\"$install_dir/wcf-client\"|" \
  -e "s|^uninstaller=.*|uninstaller=\"$install_dir/uninstall.sh\"|" \
  -e "s|^install_dir=.*|install_dir=\"$install_dir\"|" \
  -e "s|^install_parent=.*|install_parent=\"$install_parent\"|" \
  -e "s|^binary_link=.*|binary_link=\"$cli_dir/wcf-client\"|" \
  -e "s|^uninstaller_link=.*|uninstaller_link=\"$cli_dir/wcf-client-uninstall\"|" \
  -e "s|^transaction_root=.*|transaction_root=\"$transaction_root\"|" \
  -e "s|^lifecycle_lock_dir=.*|lifecycle_lock_dir=\"$lifecycle_lock_dir\"|" \
  -e "s|^applications_parent=.*|applications_parent=\"$applications\"|" \
  -e "s|^broker_plist=.*|broker_plist=\"$broker_plist\"|" \
  -e "s|/bin/launchctl|$fake_bin/launchctl|g" \
  -e "s|/usr/sbin/pkgutil|$fake_bin/pkgutil|g" \
  -e "s|/usr/sbin/lsof|$fake_bin/lsof|g" \
  -e "s|/usr/bin/codesign|$fake_bin/codesign|g" \
  -e "s|safe_root_directory /Library$|:|" \
  -e "s|safe_root_directory \"/Library/Application Support\"$|:|" \
  -e "s|safe_root_directory /Library/LaunchDaemons$|:|" \
  -e "s|safe_root_directory /usr$|:|" \
  -e "s|safe_root_directory /usr/local$|:|" \
  -e "s|safe_root_directory /usr/local/bin$|:|" \
  -e "s|safe_root_directory /private$|:|" \
  -e "s|safe_root_directory /private/var$|:|" \
  -e "s|safe_root_directory /private/var/db$|:|" \
  -e "s|0:80:775|__WCF_TEST_APPLICATIONS_METADATA__|g" \
  -e "s|0:\[0-7\]|$fixture_uid:[0-7]|g" \
  -e "s|= \"0:600\"|= \"$fixture_uid:600\"|g" \
  -e "s|= \"0:644\"|= \"$fixture_uid:644\"|g" \
  -e "s|= \"0:700\"|= \"$fixture_uid:700\"|g" \
  -e "s|= \"0:755\"|= \"$fixture_uid:755\"|g" \
  -e "s|0:600:1|$fixture_uid:600:1|g" \
  -e "s|0:644:1|$fixture_uid:644:1|g" \
  -e "s|0:700:1|$fixture_uid:700:1|g" \
  -e "s|0:755:1|$fixture_uid:755:1|g" \
  -e "s|__WCF_TEST_APPLICATIONS_METADATA__|$fixture_uid:$applications_gid:775|g" \
  -e "s@2>/dev/null || true)\" = \"0\" ]@2>/dev/null || true)\" = \"$fixture_uid\" ]@g" \
  "$source_uninstaller" >"$work/instrumented-uninstall.sh"
chmod 0755 "$work/instrumented-uninstall.sh"
sh -n "$work/instrumented-uninstall.sh"

fixture_env=(
  WCF_TEST_SUDO_MODE="$work/sudo-mode"
  WCF_TEST_USER="$fixture_user"
  WCF_TEST_UID="$fixture_uid"
  WCF_TEST_GUID="$fixture_guid"
  WCF_TEST_HOME="$fixture_home"
  WCF_TEST_RECEIPT="$receipt"
  WCF_TEST_CALL_LOG="$call_log"
  WCF_TEST_LISTENER_LOG="$work/listener.calls"
  WCF_TEST_CLEANUP_FAILURE="$cleanup_failure"
  WCF_TEST_ROOT_FAILURE="$root_failure"
  WCF_TEST_LAUNCHER_FAILURE="$launcher_failure"
  WCF_TEST_LAUNCHER_INFO="$launcher_info"
  WCF_TEST_FORGET_FAILURE="$forget_failure"
  WCF_TEST_TERMINAL_ENTRY_FAILURE="$terminal_entry_failure"
  WCF_TEST_UNINSTALLER="$install_dir/uninstall.sh"
  WCF_TEST_BINARY_LINK="$cli_dir/wcf-client"
  WCF_TEST_BINARY="$install_dir/wcf-client"
  WCF_TEST_BROKER_PLIST="$broker_plist"
  WCF_TEST_BROKER_SERVICE="$broker_service"
  WCF_TEST_BROKER_PID_FILE="$broker_pid_file"
  WCF_TEST_BROKER_SOCKET="$broker_socket"
  WCF_TEST_BROKER_JOURNAL="$broker_journal"
  WCF_TEST_FAKE_BIN="$fake_bin"
  WCF_TEST_PRINT_ERROR_ONCE="$print_error_once"
  WCF_TEST_POST_BOOTOUT_ERROR="$post_bootout_error"
  WCF_TEST_DEAD_PID_FILE="$dead_pid_file"
)

start_broker_fixture() {
  env "${fixture_env[@]}" "$fake_bin/start-broker"
}
start_broker_fixture

print_error_kind=""
run_fixture() {
  local output="$1"
  set +e
  env "${fixture_env[@]}" WCF_TEST_PRINT_ERROR_KIND="$print_error_kind" \
    /bin/sh "$work/instrumented-uninstall.sh" >"$output" 2>&1
  RUN_STATUS=$?
  set -e
}

assert_broker_assets() {
  [[ -x "$install_dir/wcf-client" && -x "$install_dir/uninstall.sh" && \
    -f "$broker_mutator" && -f "$broker_plist" && -d "$broker_runtime" && \
    -d "$broker_state" && -f "$broker_lock" ]] || {
    echo "uninstaller did not preserve the broker recovery assets" >&2
    exit 1
  }
}
assert_full_entry() {
  [[ -f "$receipt" && -L "$cli_dir/wcf-client" && -L "$cli_dir/wcf-client-uninstall" && \
    -f "$owner_file" && -x "$launcher_executable" && -f "$launcher_info" && \
    -f "$launcher_resources" ]] || {
    echo "uninstaller did not preserve its complete retry entry" >&2
    exit 1
  }
  assert_broker_assets
}

write_lifecycle_lock() {
  local kind="$1"
  local pid="$2"
  local boot_id="$3"
  local start_hash executable_hash
  start_hash="$(printf '%s' 'Mon Jan  1 00:00:00 2001' | shasum -a 256 | awk '{print $1}')"
  executable_hash="$(printf '%s' '/bin/sh' | shasum -a 256 | awk '{print $1}')"
  rm -rf "$lifecycle_lock_dir"
  mkdir -m 0700 "$lifecycle_lock_dir"
  printf 'schema=1\nkind=%s\npid=%s\nuid=%s\nboot_id=%s\nprocess_start_sha256=%s\nprocess_executable_sha256=%s\nend=1\n' \
    "$kind" "$pid" "$fixture_uid" "$boot_id" "$start_hash" "$executable_hash" \
    >"$lifecycle_lock_dir/active.lock"
  chmod 0600 "$lifecycle_lock_dir/active.lock"
}

printf 'schema=2\nuser=foreign-owner\nuid=999\nhome=%s\ngenerated_uid=%s\nend=1\n' \
  "$fixture_home" "$fixture_guid" >"$owner_file"
chmod 0600 "$owner_file"
# A denied command probe and denied interactive fallback must stop before any
# client or lifecycle operation. A successful interactive fallback must still
# reach the normal owner check. Remaining retries use command-only permission.
printf 'denied\n' >"$work/sudo-mode"
run_fixture "$work/auth-denied.out"
[[ $RUN_STATUS -ne 0 && ! -s "$call_log" && ! -e "$transaction_root" && \
  ! -e "$lifecycle_lock_dir" ]]
assert_full_entry
printf 'interactive\n' >"$work/sudo-mode"
run_fixture "$work/wrong-user.out"
[[ $RUN_STATUS -eq 1 ]] || { echo "wrong-user uninstall did not fail" >&2; exit 1; }
grep -Fq 'only the recorded WCF installation owner' "$work/wrong-user.out" || {
  echo "wrong-user uninstall did not report its ownership boundary" >&2
  cat "$work/wrong-user.out" >&2
  exit 1
}
[[ ! -s "$call_log" ]] || { echo "wrong-user uninstall invoked the client" >&2; exit 1; }
assert_full_entry
printf 'command\n' >"$work/sudo-mode"
printf 'schema=2\nuser=%s\nuid=%s\nhome=%s\ngenerated_uid=%s\nend=1\n' \
  "$fixture_user" "$fixture_uid" "$fixture_home" "$fixture_guid" >"$owner_file"
chmod 0600 "$owner_file"

# Install and uninstall share one atomic active namespace. An incomplete
# install marker is an immediate refusal—not a 45-second wait—and no client,
# broker, receipt, or package path may be mutated by the losing uninstaller.
install_transaction_id="11111111111111111111111111111111"
install_transaction_hash="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
mkdir -m 0700 "$transaction_root"
mkdir -m 0700 "$transaction_root/active"
printf 'schema=3\nphase=prepared\nowner_user=%s\nowner_uid=%s\nowner_home=%s\nowner_generated_uid=%s\nprior_install=fresh\nprior_package_version=\nprior_client_state=absent\nprior_broker_state=absent\nprior_binary_sha256=\nprior_binary_mode=\nprior_binary_version=\nprior_uninstaller_sha256=\nprior_uninstaller_mode=\nprior_mutator_sha256=\nprior_mutator_mode=\nprior_broker_plist_sha256=\nprior_broker_plist_mode=\nprior_launcher_state=absent\nprior_launcher_sha256=\nprior_launcher_mode=\nprior_launcher_info_sha256=\nprior_launcher_info_mode=\nprior_launcher_resources_sha256=\nprior_launcher_resources_mode=\ncandidate_package_version=1.0.224\ncandidate_binary_sha256=%s\ncandidate_uninstaller_sha256=%s\ncandidate_mutator_sha256=%s\ncandidate_broker_plist_sha256=%s\ncandidate_launcher_sha256=%s\ncandidate_launcher_info_sha256=%s\ncandidate_launcher_resources_sha256=%s\nlanded_binary_sha256=\nlanded_binary_version=\nlanded_uninstaller_sha256=\nlanded_mutator_sha256=\nlanded_broker_plist_sha256=\nlanded_launcher_sha256=\nlanded_launcher_info_sha256=\nlanded_launcher_resources_sha256=\ntransaction_id=%s\nend=1\n' \
  "$fixture_user" "$fixture_uid" "$fixture_home" "$fixture_guid" \
  "$install_transaction_hash" "$install_transaction_hash" \
  "$install_transaction_hash" "$install_transaction_hash" "$install_transaction_hash" \
  "$install_transaction_hash" "$install_transaction_hash" "$install_transaction_id" \
  >"$transaction_root/active/$install_transaction_id.marker"
chmod 0600 "$transaction_root/active/$install_transaction_id.marker"

current_boot_id="$(/usr/sbin/sysctl -n kern.boottime | sed -E 's/^.*sec = ([0-9]+),.*$/\1/')"
# A live owner remains exclusive beyond the old 120-second timestamp guess.
write_lifecycle_lock install 999 "$current_boot_id"
touch -t 200001010000 "$lifecycle_lock_dir/active.lock" "$lifecycle_lock_dir"
run_fixture "$work/live-lock.out"
[[ $RUN_STATUS -ne 0 && ! -s "$call_log" ]] || {
  echo "uninstaller crossed a live lifecycle lock" >&2
  exit 1
}
grep -Fq 'another live install or uninstall lifecycle operation holds the exclusive lock' \
  "$work/live-lock.out"
rm -rf "$lifecycle_lock_dir"

# A dead same-boot owner is reclaimed, after which the durable install marker
# remains the authoritative refusal boundary.
write_lifecycle_lock install 999 "$current_boot_id"
printf '999\n' >"$dead_pid_file"
run_fixture "$work/dead-lock-install-race.out"
rm -f "$dead_pid_file"
[[ $RUN_STATUS -ne 0 && ! -s "$call_log" ]] || {
  echo "uninstaller mishandled a dead same-boot lifecycle owner" >&2
  exit 1
}
grep -Fq 'incomplete install transaction requires repair' "$work/dead-lock-install-race.out"
[[ ! -e "$lifecycle_lock_dir" ]] || { echo "dead lifecycle lock was not reclaimed" >&2; exit 1; }

# A prior-boot lock is stale even when its PID now appears live.
write_lifecycle_lock install 999 "$((current_boot_id - 1))"
run_fixture "$work/install-race.out"
[[ $RUN_STATUS -ne 0 && ! -s "$call_log" && -f "$receipt" && \
  -f "$transaction_root/active/$install_transaction_id.marker" ]] || {
  echo "uninstaller did not lose safely to an active install transaction" >&2
  cat "$work/install-race.out" >&2
  exit 1
}
grep -Fq 'incomplete install transaction requires repair' "$work/install-race.out" || {
  echo "uninstaller did not classify the active install phase" >&2
  cat "$work/install-race.out" >&2
  exit 1
}
rm -f "$transaction_root/active/$install_transaction_id.marker"
rmdir "$transaction_root/active" "$transaction_root"

# Generic launchctl failures, including domain-not-found, are not absence.
for print_error_kind in transient domain; do
  run_fixture "$work/launchctl-$print_error_kind.out"
  [[ $RUN_STATUS -ne 0 ]] || {
    echo "uninstaller accepted inconclusive launchctl state: $print_error_kind" >&2
    exit 1
  }
  grep -Fq 'conclusively determine' "$work/launchctl-$print_error_kind.out" || {
    cat "$work/launchctl-$print_error_kind.out" >&2
    exit 1
  }
  [[ ! -s "$call_log" ]]
  assert_full_entry
done
print_error_kind=""

mkdir -m 0700 -p "$fixture_home/.wcf"
for invalid_config in '{' '[]' '{"dashboard_addr":null}' '{"proxy_addr":[]}' \
  '{"proxy_addr":{}}' '{"dashboard_addr":18401}' '{"dashboard_addr":"192.0.2.1:18401"}'; do
  printf '%s\n' "$invalid_config" >"$fixture_home/.wcf/client-config.json"
  chmod 0600 "$fixture_home/.wcf/client-config.json"
  config_hash="$(shasum -a 256 "$fixture_home/.wcf/client-config.json" | awk '{print $1}')"
  run_fixture "$work/invalid-config.out"
  case "$invalid_config" in
    *192.0.2.1*) ;;
    *) grep -Fq 'client configuration is invalid' "$work/invalid-config.out" || { cat "$work/invalid-config.out" >&2; exit 1; } ;;
  esac
  [[ $RUN_STATUS -ne 0 && -z "$(grep -v '^--version$' "$call_log" || true)" && ! -e "$recovery_file" && \
    -f "$broker_service" && -S "$broker_socket" && \
    "$(shasum -a 256 "$fixture_home/.wcf/client-config.json" | awk '{print $1}')" = "$config_hash" ]] || {
    echo "uninstall accepted or mutated invalid client configuration: $invalid_config" >&2
    exit 1
  }
  assert_full_entry
done
# Use native plutil on missing keys through the existing retry boundary.
printf '{}\n' >"$fixture_home/.wcf/client-config.json"
config_hash="$(shasum -a 256 "$fixture_home/.wcf/client-config.json" | awk '{print $1}')"
run_fixture "$work/cleanup-failure.out"
[[ $RUN_STATUS -eq 73 ]] || { cat "$work/cleanup-failure.out" >&2; exit 1; }
[[ "$(shasum -a 256 "$fixture_home/.wcf/client-config.json" | awk '{print $1}')" = "$config_hash" ]]
grep -Fq -- '-iTCP:8401 ' "$work/listener.calls"
grep -Fq -- '-iTCP:8400 ' "$work/listener.calls"
assert_full_entry
[[ -f "$broker_service" && -S "$broker_socket" && ! -e "$recovery_file" ]] || {
  echo "cleanup failure did not preserve the live recovery authority" >&2
  exit 1
}

printf '{"dashboard_addr":"127.0.0.1:18401","proxy_addr":"127.0.0.1:18400"}\n' \
  >"$fixture_home/.wcf/client-config.json"
config_hash="$(shasum -a 256 "$fixture_home/.wcf/client-config.json" | awk '{print $1}')"
: >"$work/listener.calls"
run_fixture "$work/root-failure.out"
[[ $RUN_STATUS -eq 74 ]] || { cat "$work/root-failure.out" >&2; exit 1; }
[[ "$(shasum -a 256 "$fixture_home/.wcf/client-config.json" | awk '{print $1}')" = "$config_hash" ]]
grep -Fq -- '-iTCP:18401 ' "$work/listener.calls"
grep -Fq -- '-iTCP:18400 ' "$work/listener.calls"
if grep -Eq -- '-iTCP:840[01] ' "$work/listener.calls"; then
  echo 'uninstall used default listener ports despite configured addresses' >&2; exit 1
fi
assert_full_entry
[[ -f "$recovery_file" && ! -e "$broker_service" && ! -e "$broker_socket" && \
  ! -e "$broker_journal" ]] || {
  echo "security-clean retry state was not authoritative" >&2
  exit 1
}
[[ "$(sed -n '1p' "$recovery_file")" = schema=2 && \
  "$(sed -n '2p' "$recovery_file")" = phase=security-clean && \
  "$(sed -n '6p' "$recovery_file")" = end=1 && \
  "$(wc -l <"$recovery_file" | tr -d ' ')" = 6 ]] || {
  echo "security-clean marker did not bind the launcher identity" >&2
  exit 1
}

# A marker is not permission to treat a transient restart window as absence.
for print_error_kind in transient domain; do
  run_fixture "$work/marker-$print_error_kind.out"
  [[ $RUN_STATUS -ne 0 ]] || {
    echo "marker retry accepted inconclusive broker absence: $print_error_kind" >&2
    exit 1
  }
  assert_full_entry
done
print_error_kind=""

# If reboot reloads the daemon, retry must recover it. An inconclusive print
# after bootout still blocks all package deletion and preserves retry assets.
start_broker_fixture
: >"$post_bootout_error"
run_fixture "$work/bootout-window.out"
[[ $RUN_STATUS -ne 0 && -f "$recovery_file" && ! -e "$broker_service" ]] || {
  echo "marker retry accepted an inconclusive post-bootout window" >&2
  cat "$work/bootout-window.out" >&2
  exit 1
}
grep -Fq 'conclusively determine' "$work/bootout-window.out"
assert_full_entry

start_broker_fixture
touch "$launcher_failure"
run_fixture "$work/launcher-removal-failure.out"
[[ $RUN_STATUS -eq 76 && -f "$receipt" && -f "$recovery_file" && \
  ! -e "$launcher_resources" && -f "$launcher_info" && -x "$launcher_executable" && \
  -x "$install_dir/uninstall.sh" && -L "$cli_dir/wcf-client-uninstall" ]] || {
  echo "partial launcher removal did not preserve an exact retry boundary" >&2
  cat "$work/launcher-removal-failure.out" >&2
  exit 1
}

run_fixture "$work/forget-failure.out"
[[ $RUN_STATUS -eq 75 ]] || { cat "$work/forget-failure.out" >&2; exit 1; }
[[ -f "$receipt" && ! -e "$install_dir/wcf-client" && ! -L "$cli_dir/wcf-client" && \
  -x "$install_dir/uninstall.sh" && -L "$cli_dir/wcf-client-uninstall" && \
  -f "$owner_file" && -f "$recovery_file" && ! -e "$broker_plist" && \
  ! -e "$broker_mutator" && ! -e "$broker_runtime" && ! -e "$broker_state" && \
  ! -e "$launcher_app" ]] || {
  echo "receipt failure did not preserve only the inert recovery entry" >&2
  exit 1
}

# Every checked lifecycle and transaction release precedes the direct retry
# executable deletion.  Injecting that final failure must leave precisely the
# authenticated retry records needed for the next invocation.
run_fixture "$work/terminal-entry-failure.out"
[[ $RUN_STATUS -eq 77 ]] || { cat "$work/terminal-entry-failure.out" >&2; exit 1; }
[[ ! -e "$receipt" && -x "$install_dir/uninstall.sh" && -f "$owner_file" && \
  -f "$recovery_file" && ! -e "$cli_dir/wcf-client-uninstall" && \
  ! -L "$cli_dir/wcf-client-uninstall" && ! -e "$transaction_root" && \
  ! -L "$transaction_root" && ! -e "$lifecycle_lock_dir" && \
  ! -L "$lifecycle_lock_dir" ]] || {
  echo "terminal retry-entry failure did not preserve its exact retry authority" >&2
  exit 1
}

run_fixture "$work/success.out"
[[ $RUN_STATUS -eq 0 ]] || { cat "$work/success.out" >&2; exit 1; }
grep -Fq 'Bypass Gateway Client was removed.' "$work/success.out"
[[ ! -e "$receipt" ]] || { echo "successful retry retained the receipt" >&2; exit 1; }
for path in "$install_dir/wcf-client" "$install_dir/uninstall.sh" "$owner_file" \
  "$recovery_file" "$cli_dir/wcf-client" "$cli_dir/wcf-client-uninstall" \
  "$broker_plist" "$broker_mutator" "$broker_runtime" "$broker_state" "$launcher_app"; do
  [[ ! -e "$path" && ! -L "$path" ]] || { echo "successful retry retained $path" >&2; exit 1; }
done
[[ ! -e "$transaction_root" && ! -L "$transaction_root" ]] || {
  echo "successful uninstall retained its lifecycle transaction root" >&2
  exit 1
}
[[ ! -e "$lifecycle_lock_dir" && ! -L "$lifecycle_lock_dir" ]] || {
  echo "successful uninstall retained its exclusive lifecycle lock" >&2
  exit 1
}
[[ "$(grep -c '^--remove$' "$call_log")" = 2 && \
  "$(grep -c '^--uninstall-cleanup$' "$call_log")" = 2 && \
  "$(grep -c '^--darwin-routing-broker-recover$' "$call_log")" = 3 && \
  "$(grep -c '^--darwin-routing-broker-probe$' "$call_log")" = 3 ]] || {
  echo "retry phases repeated or omitted security cleanup" >&2
  cat "$call_log" >&2
  exit 1
}

# When passwordless sudo is available, exercise the real kernel permission
# boundary that motivated bounded privileged reads and root-side journal tests.
if /usr/bin/sudo -n /usr/bin/true >/dev/null 2>&1; then
  permission_root="$work/real-root-permissions"
  permission_owner="$work/real-owner"
  permission_marker="$work/real-marker"
  /usr/bin/sudo -n /bin/mkdir -m 0700 "$permission_root"
  printf 'owner\n' | /usr/bin/sudo -n /usr/bin/tee "$permission_owner" >/dev/null
  printf 'marker\n' | /usr/bin/sudo -n /usr/bin/tee "$permission_marker" >/dev/null
  printf 'journal\n' | /usr/bin/sudo -n /usr/bin/tee "$permission_root/journal" >/dev/null
  printf '#!/bin/sh\nexit 0\n' | /usr/bin/sudo -n /usr/bin/tee "$permission_root/mutator" >/dev/null
  /usr/bin/sudo -n /usr/sbin/chown root:wheel "$permission_root" "$permission_owner" "$permission_marker" \
    "$permission_root/journal" "$permission_root/mutator"
  /usr/bin/sudo -n /bin/chmod 0700 "$permission_root" "$permission_root/mutator"
  /usr/bin/sudo -n /bin/chmod 0600 "$permission_owner" "$permission_marker" "$permission_root/journal"
  if /usr/bin/head -c 1 "$permission_owner" >/dev/null 2>&1; then
    echo 'real permission fixture owner record is readable without privilege' >&2; exit 1
  fi
  if /usr/bin/head -c 1 "$permission_marker" >/dev/null 2>&1; then
    echo 'real permission fixture marker is readable without privilege' >&2; exit 1
  fi
  if /bin/test -e "$permission_root/journal"; then
    echo 'real permission fixture journal is visible without privilege' >&2; exit 1
  fi
  if /bin/test -x "$permission_root/mutator"; then
    echo 'real permission fixture mutator is executable without privilege' >&2; exit 1
  fi
  /usr/bin/sudo -n /usr/bin/head -c 1 "$permission_owner" >/dev/null
  /usr/bin/sudo -n /usr/bin/head -c 1 "$permission_marker" >/dev/null
  /usr/bin/sudo -n /bin/test -e "$permission_root/journal"
  /usr/bin/sudo -n /bin/test -x "$permission_root/mutator"
  /usr/bin/sudo -n /bin/rm -rf "$permission_root" "$permission_owner" "$permission_marker"

  # Exercise the actual production guard against a real signed Mach-O with
  # the package's root0700 mode. The ordinary caller cannot read its signature;
  # privileged verification must still reject corruption and unsafe metadata.
  (
    signed_mutator="$work/real-signed-mutator"
    trap '/usr/bin/sudo -n /bin/rm -f "$signed_mutator"' EXIT
    printf 'int main(void) { return 0; }\n' >"$work/mutator.c"
    /usr/bin/xcrun clang "$work/mutator.c" -o "$work/mutator"
    /usr/bin/codesign --force --sign - "$work/mutator" >/dev/null 2>&1
    /usr/bin/sudo -n /usr/bin/install -o root -g wheel -m 0700 \
      "$work/mutator" "$signed_mutator"
    {
      printf '#!/bin/sh\nset -eu\nPATH=/usr/bin:/bin:/usr/sbin:/sbin\nbroker_mutator=$1\ndie() { echo "$*" >&2; exit 1; }\n'
      awk '/^safe_root_file\(\) \{/ { copying=1 } copying { print } copying && /^}$/ { exit }' "$source_uninstaller"
      awk '/^  safe_root_file "\$broker_mutator"$/ { copying=1 } copying { print } copying && /die "routing broker mutator signature is invalid"/ { exit }' "$source_uninstaller"
    } >"$work/check-mutator.sh"
    grep -Fq 'die "routing broker mutator signature is invalid"' "$work/check-mutator.sh"
    if /usr/bin/codesign --verify --strict "$signed_mutator" >/dev/null 2>&1; then
      echo 'protected mutator signature is readable without privilege' >&2; exit 1
    fi
    /bin/sh "$work/check-mutator.sh" "$signed_mutator"
    /usr/bin/python3 - "$work/mutator" "$work/corrupt-mutator" <<'PY'
import pathlib, sys
data = bytearray(pathlib.Path(sys.argv[1]).read_bytes())
data[4096] ^= 1  # A byte in the signed first code page, not trailing padding.
pathlib.Path(sys.argv[2]).write_bytes(data)
PY
    /usr/bin/sudo -n /usr/bin/install -o root -g wheel -m 0700 \
      "$work/corrupt-mutator" "$signed_mutator"
    if /bin/sh "$work/check-mutator.sh" "$signed_mutator" >"$work/corrupt-signature.out" 2>&1; then
      echo 'uninstaller accepted a corrupt protected mutator signature' >&2; exit 1
    fi
    grep -Fq 'routing broker mutator signature is invalid' "$work/corrupt-signature.out"
    /usr/bin/sudo -n /bin/chmod 0644 "$signed_mutator"
    if /bin/sh "$work/check-mutator.sh" "$signed_mutator" >"$work/unsafe-mutator.out" 2>&1; then
      echo 'uninstaller accepted unsafe mutator mode' >&2; exit 1
    fi
    grep -Fq 'routing broker mutator mode is unsafe' "$work/unsafe-mutator.out"
  )
else
  echo "test-uninstall-retry: real root-permission subtest SKIP (sudo -n unavailable)" >&2
fi

echo "test-uninstall-retry: PASS"
