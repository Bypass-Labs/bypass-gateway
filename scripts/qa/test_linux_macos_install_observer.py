#!/usr/bin/env python3
"""Run the real shell observer/install boundary with a deterministic installer."""

import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

SMOKE = Path(__file__).with_name('macos-client-smoke.sh').read_text()


def section(first, following):
    return SMOKE[SMOKE.index(first + '() {'):SMOKE.index(following + '() {')]


OBSERVER = section('capture_install_transaction', 'assert_root_object_acl_free')
RECONCILE = section('wait_for_install_reconciliation', 'install_exact_package_with_lifecycle_evidence')
# Retain the real fatal generic wait behavior: an accidental use of it on the
# reconciliation error path must abort this fixture and fail the test.
GENERIC_WAIT = section('wait_until', 'broker_pid')
INSTALL = section('install_exact_package_with_lifecycle_evidence', 'force_pristine_routing')
INSTALL = INSTALL.replace('/usr/bin/sudo -n ', 'sudo_fixture ')

PRELUDE = r'''
set -eu
work_dir="$FIXTURE_ROOT/work"
evidence_dir="$FIXTURE_ROOT/evidence"
mkdir -m 700 "$work_dir" "$evidence_dir"
root_package="$FIXTURE_ROOT/candidate.pkg"
package="$root_package"
root_package_sha256=expected_hash
printf 'fixture' >"$package"
package_installed=0
install_transaction_monitor_pid=""
install_transaction_monitor_control=""
assert_root_stage_identity() { printf 'stage_verified\n' >>"$FIXTURE_ROOT/order"; }
assert_reconciled_install_transaction() { [[ "$CASE" != reconcile_failure ]]; }
die() { printf 'fatal wait\n' >&2; exit 71; }
sleep() {
  if [[ "$1" == 1 ]]; then
    SECONDS=$((SECONDS + 1))
    printf 'reconciliation_poll\n' >>"$FIXTURE_ROOT/order"
  else
    /bin/sleep "$@"
  fi
}
date() {
  # Simulated installer lifetime exceeds the old 60s observer window without
  # making the test wait for a minute. No clock changes reach the host.
  local value=1000
  [[ ! -f "$FIXTURE_ROOT/clock" ]] || value="$(cat "$FIXTURE_ROOT/clock")"
  printf '%s\n' "$((value + 90))" >"$FIXTURE_ROOT/clock"
  printf '%s\n' "$value"
}
capture_install_transaction_once() {
  [[ -f "$work_dir/marker" ]] || return 1
  (set -C; printf '{"ok":true}\n' >"$1")
}
sudo_fixture() {
  case "$1" in
    /bin/test) return 1;;
    /usr/bin/stat)
      [[ ! -e "$work_dir/install-transaction-initial.control" ]]
      printf 'metadata_verified\n' >>"$FIXTURE_ROOT/order"
      printf '0:0:444:1\n';;
    /usr/bin/shasum)
      [[ ! -e "$work_dir/install-transaction-initial.control" ]]
      [[ "$CASE" != delayed_validation ]] || sleep 0.15
      printf 'hash_verified\n' >>"$FIXTURE_ROOT/order"
      printf 'expected_hash  candidate.pkg\n';;
    /usr/sbin/installer)
      [[ -f "$install_transaction_monitor_control/ready" ]]
      printf '%s\n' "$install_transaction_monitor_pid" >"$FIXTURE_ROOT/monitor.pid"
      printf 'installer_started\n' >>"$FIXTURE_ROOT/order"
      sleep 0.15
      if [[ "$CASE" != no_marker && "$CASE" != installer_failure && "$CASE" != stop_failure ]]; then
        : >"$work_dir/marker"
        sleep 0.10
      fi
      printf 'PRIVATE_SYNTHETIC_INSTALLER_DETAIL\n' >&2
      if [[ "$CASE" == stop_failure ]]; then
        rm "$install_transaction_monitor_control/ready"
        rmdir "$install_transaction_monitor_control"
        return 42
      fi
      if [[ "$CASE" == installer_failure || "$CASE" == failure_with_marker || "$CASE" == evidence_failure ]]; then
        return 42
      fi;;
    *) return 99;;
  esac
}
'''

RUN = r'''
result=0
if install_exact_package_with_lifecycle_evidence "$evidence_dir/installer.log" "$evidence_dir/lifecycle.json" initial; then
  result=0
else
  result=$?
fi
[[ -z "$install_transaction_monitor_pid" && -z "$install_transaction_monitor_control" ]]
if [[ -f "$FIXTURE_ROOT/monitor.pid" ]]; then
  pid="$(cat "$FIXTURE_ROOT/monitor.pid")"
  if kill -0 "$pid" 2>/dev/null; then exit 91; fi
fi
printf '{"exit":%s,"package_installed":%s,"monitor_joined":true}\n' "$result" "$package_installed"
'''


class InstallObserverTests(unittest.TestCase):
    def run_case(self, case, suffix=RUN, override=''):
        with tempfile.TemporaryDirectory(prefix='install-observer-') as directory:
            root = Path(directory)
            result = subprocess.run(
                ['/bin/bash', '-c', PRELUDE + GENERIC_WAIT + OBSERVER + RECONCILE + INSTALL + override + suffix],
                env=dict(os.environ, FIXTURE_ROOT=directory, CASE=case),
                text=True, capture_output=True, timeout=10,
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            observer_path = root / 'evidence/install-observer-initial.json'
            evidence = json.loads(observer_path.read_text()) if observer_path.is_file() else None
            if evidence:
                self.assertEqual(observer_path.stat().st_mode & 0o777, 0o600)
                self.assertNotIn('PRIVATE_SYNTHETIC', json.dumps(evidence))
            return json.loads(result.stdout), evidence, (root / 'order').read_text() if (root / 'order').exists() else ''

    def test_slow_validation_finishes_before_observer_and_installer_start(self):
        result, evidence, order = self.run_case('delayed_validation')
        self.assertEqual(order.splitlines(), ['stage_verified', 'metadata_verified', 'hash_verified', 'installer_started'])
        self.assertEqual(result['exit'], 0)
        self.assertEqual(evidence['phase'], 'complete')
        self.assertTrue(evidence['marker_observed'] and evidence['reconciled'])

    def test_observer_covers_installer_lifetime_beyond_old_sixty_seconds(self):
        result, evidence, _ = self.run_case('long_install')
        self.assertEqual(result['exit'], 0)
        self.assertGreater(evidence['installer_finished_unix'] - evidence['installer_started_unix'], 60)
        self.assertEqual(evidence['observation_lifetime'], 'single_installer_invocation')
        self.assertTrue(result['monitor_joined'])

    def test_successful_installer_without_marker_fails_and_joins_observer(self):
        result, evidence, _ = self.run_case('no_marker')
        self.assertEqual(result['exit'], 1)
        self.assertEqual(result['package_installed'], 1)
        self.assertEqual(evidence['phase'], 'marker_missing')
        self.assertEqual(evidence['installer_exit'], 0)
        self.assertFalse(evidence['marker_observed'] or evidence['reconciled'])

    def test_installer_failure_remains_primary_and_joins_observer(self):
        result, evidence, _ = self.run_case('installer_failure')
        self.assertEqual(result['exit'], 42)
        self.assertEqual(result['package_installed'], 0)
        self.assertEqual(evidence['phase'], 'installer_failed')
        self.assertEqual(evidence['installer_exit'], 42)
        self.assertFalse(evidence['marker_observed'])

    def test_observed_marker_does_not_hide_installer_failure(self):
        result, evidence, _ = self.run_case('failure_with_marker')
        self.assertEqual(result['exit'], 42)
        self.assertEqual(evidence['phase'], 'installer_failed')
        self.assertTrue(evidence['marker_observed'])
        self.assertFalse(evidence['reconciled'])

    def test_diagnostic_write_failure_does_not_mask_installer_failure(self):
        result, evidence, _ = self.run_case('evidence_failure', override='record_install_observer() { return 13; }\n')
        self.assertEqual(result['exit'], 42)
        self.assertIsNone(evidence)

    def test_stop_signal_write_failure_still_joins_observer_and_preserves_installer_error(self):
        result, evidence, _ = self.run_case('stop_failure')
        self.assertEqual(result['exit'], 42)
        self.assertEqual(evidence['phase'], 'installer_failed')
        self.assertNotEqual(evidence['observer_exit'], 0)

    def test_failed_observer_does_not_start_installer(self):
        result, evidence, order = self.run_case('observer_failure', override='capture_install_transaction() { return 7; }\n')
        self.assertEqual(result['exit'], 1)
        self.assertNotIn('installer_started', order)
        self.assertEqual(evidence['phase'], 'observer_failed')
        self.assertEqual(evidence['installer_exit'], -1)
        self.assertEqual(evidence['observer_exit'], 7)

    def test_reconciliation_still_required_after_success_and_marker(self):
        result, evidence, order = self.run_case('reconcile_failure')
        self.assertEqual(result['exit'], 1)
        self.assertEqual(evidence['phase'], 'reconciliation_failed')
        self.assertTrue(evidence['marker_observed'])
        self.assertFalse(evidence['reconciled'])
        self.assertEqual(order.splitlines().count('reconciliation_poll'), 15)

    def test_reconciliation_can_converge_with_original_one_second_polling(self):
        override = r'''
assert_reconciled_install_transaction() {
  local count=0
  [[ ! -f "$FIXTURE_ROOT/reconciliation_reads" ]] || count="$(cat "$FIXTURE_ROOT/reconciliation_reads")"
  printf '%s\n' "$((count + 1))" >"$FIXTURE_ROOT/reconciliation_reads"
  ((count >= 2))
}
'''
        result, evidence, order = self.run_case('long_install', override=override)
        self.assertEqual(result['exit'], 0)
        self.assertEqual(evidence['phase'], 'complete')
        self.assertEqual(order.splitlines().count('reconciliation_poll'), 2)

    def test_real_fatal_wait_would_prevent_failure_evidence(self):
        override = 'wait_for_install_reconciliation() { wait_until "receipt reconciliation" 15 assert_reconciled_install_transaction; }\n'
        with self.assertRaisesRegex(AssertionError, 'fatal wait'):
            self.run_case('reconcile_failure', override=override)

    def test_cleanup_cancels_and_joins_only_owned_observer(self):
        suffix = r'''
install_transaction_monitor_control="$work_dir/observer.control"
mkdir -m 700 "$install_transaction_monitor_control"
capture_install_transaction "$evidence_dir/lifecycle.json" initial "$install_transaction_monitor_control" &
install_transaction_monitor_pid=$!
pid="$install_transaction_monitor_pid"
while [[ ! -f "$install_transaction_monitor_control/ready" ]]; do sleep 0.01; done
stop_install_transaction_monitor cancel || true
[[ -z "$install_transaction_monitor_pid" && -z "$install_transaction_monitor_control" ]]
if kill -0 "$pid" 2>/dev/null; then exit 91; fi
printf '{"monitor_joined":true}\n'
'''
        result, _, _ = self.run_case('cleanup', suffix=suffix)
        self.assertTrue(result['monitor_joined'])

    def test_completion_evidence_failure_cannot_report_success(self):
        result, evidence, _ = self.run_case('long_install', override='record_install_observer() { return 13; }\n')
        self.assertEqual(result['exit'], 13)
        self.assertIsNone(evidence)


if __name__ == '__main__':
    unittest.main()
