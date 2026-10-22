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


if __name__ == "__main__":
    unittest.main()
