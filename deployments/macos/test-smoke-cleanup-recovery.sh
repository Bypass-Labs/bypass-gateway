#!/bin/bash
# Inject a product cleanup failure into the production smoke trap and prove it
# retains every artifact needed for a human or automated retry.
set -Eeuo pipefail

repo_root="$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)"
smoke="$repo_root/scripts/qa/macos-client-smoke.sh"
work="$(mktemp -d "${TMPDIR:-/tmp}/wcf-smoke-cleanup-recovery.XXXXXX")"
work="$(CDPATH= cd -- "$work" && pwd -P)"
trap 'rm -rf "$work"' EXIT HUP INT TERM

# Load only the production cleanup function; all called boundaries below are
# explicit disposable fakes, not hooks in the shipped smoke harness.
awk '
  /^cleanup\(\) \{/ { copying=1 }
  copying { print }
  copying && /^}$/ { exit }
' "$smoke" >"$work/cleanup-function.sh"
sed -i '' "s#/usr/bin/sudo#$work/fake-sudo#g" "$work/cleanup-function.sh"
cat >"$work/fake-sudo" <<'SH'
#!/bin/sh
set -eu
printf '%s\n' "$*" >>"$WCF_TEST_SUDO_LOG"
[ "${1:-}" != "-n" ] || shift
exec "$@"
SH
chmod 0755 "$work/fake-sudo"
export WCF_TEST_SUDO_LOG="$work/sudo.calls"
source "$work/cleanup-function.sh"
declare -F cleanup >/dev/null || { echo "cleanup function extraction failed" >&2; exit 1; }

install_dir="$work/install"
wcf_dir="$work/home/.wcf"
installed_binary="$install_dir/wcf-client"
installed_uninstaller="$install_dir/uninstall.sh"
installed_link="$work/bin/wcf-client"
installed_uninstall_link="$work/bin/wcf-client-uninstall"
installed_uninstall_recovery="$install_dir/uninstall-recovery"
installed_mutator="$install_dir/wcf-routing-mutator"
broker_plist="$work/LaunchDaemons/ai.webcook.wcf-client.routing-broker.plist"
broker_runtime="$install_dir/Run"
broker_socket="$broker_runtime/routing.sock"
broker_state="$install_dir/Routing Broker"
broker_journal="$broker_state/pac-transaction.json"
mkdir -m 0700 -p "$install_dir" "$wcf_dir" "$work/bin" "$work/transient" \
  "$work/LaunchDaemons" "$broker_runtime" "$broker_state"
printf 'retry-state\n' >"$wcf_dir/client-config.json"
printf '#!/bin/sh\nprintf "%%s\\n" "$1" >>"%s"\n[ "$1" != "${WCF_TEST_FAIL_CLIENT_COMMAND:---uninstall-cleanup}" ]\n' \
  "$work/client.calls" >"$installed_binary"
printf 'status=$?\n[ "$status" -eq 0 ] || exit "$status"\nif [ "$1" = --remove ]; then : >"%s"; fi\n' \
  "$work/service.stopped" >>"$installed_binary"
printf '#!/bin/sh\nprintf "called\\n" >>"%s"\nexit 0\n' \
  "$work/uninstaller.calls" >"$installed_uninstaller"
printf 'mutator-recovery-asset\n' >"$installed_mutator"
printf 'broker-recovery-asset\n' >"$broker_plist"
printf 'socket-recovery-asset\n' >"$broker_socket"
chmod 0755 "$installed_binary" "$installed_uninstaller" "$installed_mutator"
ln -s "$installed_binary" "$installed_link"
ln -s "$installed_uninstaller" "$installed_uninstall_link"

force_pristine_routing() { printf "called\n" >>"$work/pristine.calls"; }
remove_owned_hosts_block() { return 0; }
stop_sudo_keepalive() { return 0; }
managed_removal_ok=1
remove_managed_preferences_fixture() { ((managed_removal_ok == 1)); }
remove_root_stage() { return 0; }
source_identity_ok=1
assert_running_smoke_source_exact() { ((source_identity_ok == 1)); }
retain_upstream_hits() { return 0; }
launchctl() {
  printf '%s\n' "$*" >>"$work/launchctl.calls"
  [[ "$1" == unsetenv && "$2" == WCF_DISABLE_UPDATE_CHECK ]]
}
lifecycle_recovery_present=0
install_lifecycle_recovery_present() { ((lifecycle_recovery_present == 1)); }
remove_empty_install_transaction_root() { return 0; }

watchdog_pid=""
enrollment_pid=""
foreground_upgrade_pid=""
launcher_open_pid=""
gateway_pid=""
upstream_pid=""
upstream_http_pid=""
sudo_keepalive_pid=""
install_transaction_monitor_pid=""
sudo_keepalive_failed="$work/no-sudo-failure"
root_upstream_hits=""
retained_upstream_hits="$work/retained-upstream-hits.jsonl"
dashboard_mutation_inflight=0
hosts_changed=0
hosts_before="$work/no-hosts-snapshot"
package_installed=1
package_id="ai.webcook.wcf-client"
cleanup_failed=0
main_complete=0
work_dir="$work/transient"
evidence_dir="$work/evidence"
managed_preferences_path="$work/Managed Preferences/ai.webcook.wcf-client.plist"
managed_update_env_owned=1

set +e
( false; cleanup ) >"$work/cleanup.out" 2>&1
status=$?
set -e
[[ $status -eq 1 ]] || { cat "$work/cleanup.out" >&2; exit 1; }
grep -Fq 'retained the installed client, broker recovery assets, uninstaller' "$work/cleanup.out" || {
  echo "cleanup failure did not report retained recovery artifacts" >&2
  exit 1
}
[[ -x "$installed_binary" && -x "$installed_uninstaller" && \
  -L "$installed_link" && -L "$installed_uninstall_link" && \
  -x "$installed_mutator" && -f "$broker_plist" && -d "$broker_runtime" && \
  -d "$broker_state" && -f "$broker_socket" && \
  -f "$wcf_dir/client-config.json" ]] || {
  echo "smoke cleanup destroyed product retry evidence after cleanup failure" >&2
  exit 1
}
[[ ! -e "$work/uninstaller.calls" && ! -e "$installed_uninstall_recovery" ]] || {
  echo "smoke cleanup invoked the packaged uninstaller after product cleanup failed" >&2
  exit 1
}
[[ "$(cat "$work/launchctl.calls")" == 'unsetenv WCF_DISABLE_UPDATE_CHECK' ]] || {
  echo "smoke cleanup did not remove its owned launchd update-check override" >&2
  exit 1
}
[[ "$(wc -l <"$work/sudo.calls" | tr -d ' ')" == 2 ]] &&
  grep -Fqx -- "-n /bin/test ! -e $broker_journal" "$work/sudo.calls" &&
  grep -Fqx -- "-n /bin/test ! -L $broker_journal" "$work/sudo.calls" || {
  echo "smoke cleanup crossed an unexpected privileged boundary after product cleanup failed" >&2
  exit 1
}
[[ "$(sed -n '1p' "$work/client.calls")" = "--remove" && \
  "$(sed -n '2p' "$work/client.calls")" = "--uninstall-cleanup" ]] || {
  echo "smoke cleanup did not reach the injected product cleanup boundary" >&2
  exit 1
}

# A still-running client must be the final product boundary: privileged
# routing recovery and the packaged uninstaller cannot race its shutdown.
rm -f "$work/client.calls" "$work/uninstaller.calls" "$work/sudo.calls"
export WCF_TEST_FAIL_CLIENT_COMMAND=--remove
managed_update_env_owned=0
shasum -a 256 "$installed_binary" "$installed_uninstaller" "$installed_mutator" \
  "$broker_plist" "$broker_socket" "$wcf_dir/client-config.json" >"$work/assets.before"
set +e
( false; cleanup ) >"$work/remove-failed-cleanup.out" 2>&1
status=$?
set -e
[[ $status -eq 1 ]] || { cat "$work/remove-failed-cleanup.out" >&2; exit 1; }
[[ "$(cat "$work/client.calls")" == --remove ]] || {
  echo "smoke cleanup invoked a product mutator after --remove failed" >&2
  exit 1
}
[[ ! -e "$work/uninstaller.calls" && ! -e "$work/sudo.calls" && ! -e "$work/pristine.calls" ]] || {
  echo "smoke cleanup crossed a privileged or pristine boundary after --remove failed" >&2
  exit 1
}
[[ -L "$installed_link" && "$(readlink "$installed_link")" == "$installed_binary" && \
   -L "$installed_uninstall_link" && "$(readlink "$installed_uninstall_link")" == "$installed_uninstaller" && \
   -d "$broker_runtime" && -d "$broker_state" ]] || {
  echo "smoke cleanup removed recovery links or directories after --remove failed" >&2
  exit 1
}
shasum -a 256 -c "$work/assets.before" >/dev/null || {
  echo "smoke cleanup changed retry assets after --remove failed" >&2
  exit 1
}
grep -Fq 'retained the installed client, broker recovery assets, uninstaller' "$work/remove-failed-cleanup.out" || {
  echo "smoke cleanup omitted actionable preservation evidence after --remove failed" >&2
  exit 1
}
unset WCF_TEST_FAIL_CLIENT_COMMAND

# A durable package transaction or owner request is a stronger preservation
# boundary: cleanup must not invoke any installed product mutator at all.
rm -f "$work/client.calls" "$work/uninstaller.calls" "$work/sudo.calls"
managed_update_env_owned=0
lifecycle_recovery_present=1
cleanup_failed=0
package_installed=1
set +e
( false; cleanup ) >"$work/lifecycle-cleanup.out" 2>&1
status=$?
set -e
[[ $status -eq 1 ]] || { cat "$work/lifecycle-cleanup.out" >&2; exit 1; }
grep -Fq 'retained the package lifecycle transaction' "$work/lifecycle-cleanup.out" || {
  echo "cleanup did not report the retained package lifecycle" >&2
  exit 1
}
[[ ! -e "$work/client.calls" && ! -e "$work/uninstaller.calls" && ! -e "$work/sudo.calls" ]] || {
  echo "smoke cleanup crossed a product boundary with package lifecycle recovery present" >&2
  exit 1
}
[[ -x "$installed_binary" && -x "$installed_uninstaller" && \
  -L "$installed_link" && -L "$installed_uninstall_link" && \
  -x "$installed_mutator" && -f "$broker_plist" && -d "$broker_runtime" && \
  -d "$broker_state" && -f "$broker_socket" && \
  -f "$wcf_dir/client-config.json" ]] || {
  echo "smoke cleanup destroyed retry assets with package lifecycle recovery present" >&2
  exit 1
}

# Model launchd KeepAlive at the real cleanup boundaries. If the watchdog or
# gateway is torn down before --remove succeeds, the still-loaded service can
# restart and re-enable routing from its cache. No real processes are signaled.
watchdog_pid=910001
gateway_pid=910002
kill() {
  case "$*" in
    "-0 $watchdog_pid") return 0 ;;
    "-TERM $watchdog_pid") printf 'watchdog\n' >>"$work/teardown.calls" ;;
    "$gateway_pid") printf 'gateway\n' >>"$work/teardown.calls" ;;
    *) echo "unexpected cleanup signal: $*" >&2; return 1 ;;
  esac
  if [[ ! -e "$work/service.stopped" ]]; then
    printf 'KeepAlive restarted the client\n' >>"$work/restarted"
  fi
}
wait() {
  [[ "$*" == "$watchdog_pid" || "$*" == "$gateway_pid" ]]
}

for scenario in ordered remove_failed source_changed mutation_inflight managed_failed lifecycle_pending; do
  rm -f "$work/client.calls" "$work/uninstaller.calls" "$work/sudo.calls" \
    "$work/service.stopped" "$work/teardown.calls" "$work/restarted"
  source_identity_ok=1
  dashboard_mutation_inflight=0
  managed_removal_ok=1
  lifecycle_recovery_present=0
  cleanup_failed=0
  unset WCF_TEST_FAIL_CLIENT_COMMAND
  case "$scenario" in
    remove_failed) export WCF_TEST_FAIL_CLIENT_COMMAND=--remove ;;
    source_changed) source_identity_ok=0 ;;
    mutation_inflight) dashboard_mutation_inflight=1 ;;
    managed_failed) managed_removal_ok=0 ;;
    lifecycle_pending) lifecycle_recovery_present=1 ;;
  esac
  set +e
  ( false; cleanup ) >"$work/$scenario.out" 2>&1
  status=$?
  set -e
  [[ $status -eq 1 ]] || { cat "$work/$scenario.out" >&2; exit 1; }
  [[ "$(cat "$work/teardown.calls")" == $'watchdog\ngateway' ]] || {
    echo "cleanup skipped emergency watchdog or fixture teardown: $scenario" >&2
    exit 1
  }
  case "$scenario" in
    ordered)
      [[ -e "$work/service.stopped" && ! -e "$work/restarted" ]] || {
        echo "cleanup allowed KeepAlive to restart during routing teardown" >&2
        exit 1
      }
      [[ "$(sed -n '1p' "$work/client.calls")" == --remove && \
         "$(sed -n '2p' "$work/client.calls")" == --uninstall-cleanup ]] || exit 1
      ;;
    remove_failed)
      [[ "$(cat "$work/client.calls")" == --remove ]] || exit 1
      [[ ! -e "$work/service.stopped" && ! -e "$work/uninstaller.calls" && \
         ! -e "$work/sudo.calls" ]] || exit 1
      ;;
    *)
      [[ ! -e "$work/client.calls" && ! -e "$work/uninstaller.calls" && \
         ! -e "$work/sudo.calls" ]] || {
        echo "cleanup crossed a preservation guard: $scenario" >&2
        exit 1
      }
      ;;
  esac
  shasum -a 256 -c "$work/assets.before" >/dev/null || {
    echo "cleanup changed recovery assets: $scenario" >&2
    exit 1
  }
done

echo "test-smoke-cleanup-recovery: PASS"
