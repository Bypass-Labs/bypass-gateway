"""Exercise the actual smoke failure path without changing native routing."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


SMOKE = Path(__file__).with_name("macos-client-smoke.sh").read_text()
START = SMOKE.index("retain_managed_startup_failure() {")
FUNCTIONS = SMOKE[START:SMOKE.index("\nqualify_managed_preferences_explicit_mode_phase()", START)]


class ManagedStartupEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        (self.root / "logs").mkdir()
        self.status = self.root / "status.json"
        self.log = self.root / "logs/wcf-client.err"
        self.output = self.root / "managed-explicit-guest-startup-failure.json"
        self.status.write_text(json.dumps({
            "mode": "guest", "routing_busy": True,
            "routing_operation": "activating_startup_routing",
            "auth_token": "private-sentinel", "routing_detail": "private-sentinel",
        }))
        self.log.write_text("\n".join([
            'time=2026-10-22T20:40:00Z level=INFO msg=dashboard_listening addr=private-sentinel',
            'time=2026-10-22T20:40:01Z level=INFO msg="auto_proxy_skipped" reason=private-sentinel',
            'time=2026-10-22T20:40:02Z level=INFO msg=unrecognized-event err="private-sentinel msg=update_check_disabled"',
        ]))

    def run_wait(self, succeeds=False):
        # Advance Bash's clock instead of waiting fifteen real seconds. The
        # production wait, capture and failure functions execute unchanged.
        script = FUNCTIONS + "\n" + "\n".join([
            'work_dir="$FIXTURE_ROOT"; wcf_dir="$FIXTURE_ROOT"; evidence_dir="$FIXTURE_ROOT"',
            "die() { printf '%s\\n' \"$*\" >&2; exit 1; }",
            "sleep() { SECONDS=$((SECONDS + 16)); }",
            "managed_log_event_count_greater_than() { return " + ("0" if succeeds else "1") + "; }",
            "wait_for_managed_explicit_mode_opt_out guest 0",
        ])
        return subprocess.run(["/bin/bash", "-c", script],
                              env=dict(os.environ, FIXTURE_ROOT=str(self.root)),
                              capture_output=True, text=True, timeout=5)

    def test_timeout_retains_safe_chronology_before_cleanup(self):
        result = self.run_wait()
        self.assertEqual(result.returncode, 1)
        self.assertIn("timed out waiting for managed explicit-mode guest UpdateCheck opt-out", result.stderr)
        value = json.loads(self.output.read_text())
        self.assertFalse(value["ok"])
        self.assertEqual(value["status"], {
            "mode": "guest", "routing_busy": True,
            "routing_operation": "activating_startup_routing",
        })
        self.assertEqual(value["events"], [
            {"event": "dashboard_listening", "time": "2026-10-22T20:40:00Z"},
            {"event": "auto_proxy_skipped", "time": "2026-10-22T20:40:01Z"},
        ])
        self.assertEqual(self.output.stat().st_mode & 0o777, 0o600)
        self.assertNotIn("private-sentinel", self.output.read_text() + result.stdout + result.stderr)

    def test_symlink_and_malformed_inputs_do_not_expose_contents_or_hide_failure(self):
        self.status.write_text("private-sentinel")
        self.log.unlink()
        self.log.symlink_to(self.status)
        result = self.run_wait()
        self.assertEqual(result.returncode, 1)
        value = json.loads(self.output.read_text())
        self.assertFalse(value["status_available"])
        self.assertFalse(value["runtime_log_available"])
        self.assertNotIn("private-sentinel", self.output.read_text() + result.stdout + result.stderr)

    def test_success_does_not_create_failure_evidence(self):
        self.assertEqual(self.run_wait(succeeds=True).returncode, 0)
        self.assertFalse(self.output.exists())

    def test_existing_evidence_is_preserved_and_timeout_still_fails(self):
        self.output.write_text("prior-evidence")
        self.assertEqual(self.run_wait().returncode, 1)
        self.assertEqual(self.output.read_text(), "prior-evidence")


class ManagedBrokerEvidenceTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.output = self.root / "managed-matching-tenant-live-broker-failure.json"
        self.patterns = self.root / "patterns"
        self.patterns.write_text("private-sentinel\n")
        self.probe = self.root / "probe"
        self.probe.write_text("#!/bin/bash\nprintf 'call\\n' >>\"$FIXTURE_ROOT/calls\"\n"
                              "printf '%s' \"$PROBE_STDOUT\"\n"
                              "printf '%s' \"$PROBE_STDERR\" >&2\nexit \"$PROBE_EXIT\"\n")
        self.probe.chmod(0o700)

    def run_guard(self, stage="ready", journal_absent=True, probe_exit=1,
                  stderr="routing broker refused the request: lease_busy\n", stdout=""):
        start = SMOKE.index("assert_managed_broker_clean() {")
        function = SMOKE[start:SMOKE.index("\nassert_managed_preferences_live_isolation()", start)]
        script = "set -e\n" + function + "\n" + "\n".join([
            'work_dir="$FIXTURE_ROOT"; evidence_dir="$FIXTURE_ROOT"',
            'managed_sensitive_patterns="$FIXTURE_ROOT/patterns"; installed_binary="$FIXTURE_ROOT/probe"',
            "die() { printf '%s\\n' \"$*\" >&2; exit 1; }",
            'broker_ready() { broker_readiness_stage="$READY_STAGE"; [[ "$READY_STAGE" == ready ]]; }',
            'broker_journal_absent() { [[ "$JOURNAL_ABSENT" == yes ]]; }',
            'assert_managed_broker_clean matching-tenant live',
        ])
        return subprocess.run(["/bin/bash", "-c", script], capture_output=True, text=True, timeout=5,
                              env=dict(os.environ, FIXTURE_ROOT=str(self.root), READY_STAGE=stage,
                                       JOURNAL_ABSENT="yes" if journal_absent else "no",
                                       PROBE_EXIT=str(probe_exit), PROBE_STDERR=stderr, PROBE_STDOUT=stdout))

    def test_busy_probe_remains_first_failure_and_retains_exact_output(self):
        result = self.run_guard()
        self.assertEqual(result.returncode, 1)
        self.assertIn("broker readiness failed at probe", result.stderr)
        value = json.loads(self.output.read_text())
        self.assertEqual(value["probe_exit"], 1)
        self.assertEqual(value["stderr"]["redacted_text"], "routing broker refused the request: lease_busy\n")
        self.assertEqual(value["stdout"]["redacted_text"], "")
        self.assertEqual((self.root / "calls").read_text(), "call\n")
        self.assertEqual(self.output.stat().st_mode & 0o777, 0o600)

    def test_service_identity_and_journal_failures_never_run_probe(self):
        for stage in ("launchd_service", "launchd_plist", "launchd_program", "launchd_pid",
                      "process_owner", "process_executable", "socket_identity", "journal_absence"):
            with self.subTest(stage=stage):
                result = self.run_guard(stage="ready" if stage == "journal_absence" else stage,
                                        journal_absent=stage != "journal_absence")
                self.assertEqual(result.returncode, 1)
                value = json.loads(self.output.read_text())
                self.assertEqual(value["failed_predicate"], stage)
                self.assertFalse(value["probe_attempted"])
                self.assertIsNone(value["probe_exit"])
                self.assertFalse((self.root / "calls").exists())
                self.output.unlink()

    def test_nonbusy_and_timeout_failures_are_not_retried(self):
        for code, stderr in ((1, "routing broker refused the request: recovery_required\n"),
                             (124, "read unix socket: i/o timeout\n")):
            with self.subTest(code=code):
                self.assertEqual(self.run_guard(probe_exit=code, stderr=stderr).returncode, 1)
                self.assertEqual(json.loads(self.output.read_text())["probe_exit"], code)
                self.assertEqual((self.root / "calls").read_text(), "call\n")
                self.output.unlink()
                (self.root / "calls").unlink()

    def test_probe_success_does_not_create_failure_evidence(self):
        self.assertEqual(self.run_guard(probe_exit=0, stderr="").returncode, 0)
        self.assertFalse(self.output.exists())
        self.assertEqual((self.root / "calls").read_text(), "call\n")

    def test_sensitive_output_is_redacted_before_retention(self):
        result = self.run_guard(stderr="private-sentinel", stdout="prefix private-sentinel")
        self.assertEqual(result.returncode, 1)
        self.assertNotIn("private-sentinel", self.output.read_text() + result.stdout + result.stderr)
        value = json.loads(self.output.read_text())
        self.assertEqual(value["stdout"]["redacted_text"], "prefix [REDACTED]")
        self.assertEqual(value["stderr"]["redacted_text"], "[REDACTED]")

    def test_unsafe_patterns_omit_output_and_existing_evidence_is_preserved(self):
        self.patterns.unlink()
        self.patterns.symlink_to(self.probe)
        self.assertEqual(self.run_guard(stderr="private-sentinel").returncode, 1)
        self.assertFalse(json.loads(self.output.read_text())["probe_output_available"])
        self.assertNotIn("private-sentinel", self.output.read_text())
        original = self.output.read_text()
        result = self.run_guard()
        self.assertEqual(result.returncode, 1)
        self.assertIn("broker readiness failed at probe", result.stderr)
        self.assertEqual(self.output.read_text(), original)


if __name__ == "__main__":
    unittest.main()
