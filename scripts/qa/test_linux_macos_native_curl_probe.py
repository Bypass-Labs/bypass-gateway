#!/usr/bin/env python3
"""Run the private native-curl diagnostic boundary without native trust changes."""

from contextlib import redirect_stdout, redirect_stderr
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock


SCRIPT = Path(__file__).with_name("macos-native-curl-probe.py")
SPEC = importlib.util.spec_from_file_location("native_curl_probe", SCRIPT)
PROBE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(PROBE)


def measurements(**changes):
    values = {key: "0" for key in PROBE.FIELDS}
    values.update(http_code="200", http_connect="200", proxy_used="1",
                  time_connect="0.01", time_appconnect="0.03", time_pretransfer="0.04",
                  time_starttransfer="0.06", time_total="0.07",
                  remote_ip="127.0.0.1", local_ip="127.0.0.1", remote_port="8400",
                  local_port="50000", size_download="12")
    values.update(changes)
    return values


class ProbeTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.evidence = self.root / "evidence"
        self.client = self.root / "client"
        self.evidence.mkdir(mode=0o700)
        self.client.mkdir(mode=0o700)
        (self.client / "logs").mkdir(mode=0o700)
        for parts in PROBE.LOGS.values():
            (self.client.joinpath(*parts)).write_bytes(b"PRIVATE-CLIENT-CANARY\n")
        self.stdout, self.stderr = io.StringIO(), io.StringIO()

    def run_probe(self, exit_code, values=None, *, large=False):
        values = measurements() if values is None else values
        metadata = PROBE.MARKER + json.dumps(values).encode() + b"\n"
        # A real subprocess exercises both pipes and disposal, with no network.
        child = """import os,sys
for _ in range(COUNT):
 os.write(1,b'PRIVATE-BODY-CANARY'+b'x'*8192)
 os.write(2,b'PRIVATE-STDERR-CANARY'+b'y'*8192)
os.write(2,b'\\n'+METADATA)
sys.exit(EXIT)
""".replace("COUNT", "32" if large else "1").replace("METADATA", repr(metadata)).replace("EXIT", str(exit_code))
        popen = subprocess.Popen

        def spawn(command, **kwargs):
            self.command = command
            return popen([sys.executable, "-c", child], **kwargs)

        with mock.patch.object(PROBE.subprocess, "Popen", side_effect=spawn) as create, \
                redirect_stdout(self.stdout), redirect_stderr(self.stderr):
            result = PROBE.probe("http://127.0.0.1:8400", self.evidence, self.client)
        self.assertEqual(create.call_count, 1)
        self.assertEqual(self.command[:2], ["/usr/bin/curl", "-q"])
        self.assertEqual(self.command[self.command.index("--max-time") + 1], "10")
        self.assertEqual(self.command[-1], "https://claude.ai/health")
        for forbidden in ["--retry", "--insecure", "-k", "--cacert", "--capath", "--location", "-L"]:
            self.assertNotIn(forbidden, self.command)
        self.assertNotIn("PRIVATE-", self.stdout.getvalue() + self.stderr.getvalue())
        return result, json.loads((self.evidence / "native-curl-summary.json").read_text())

    def test_timeout_http_and_certificate_errors_remain_distinct(self):
        for index, (code, category, values) in enumerate([
            (28, "timeout", measurements(http_code="000", time_starttransfer="0", size_download="0")),
            (22, "http_error", measurements(http_code="403")),
            (60, "certificate_verification", measurements(http_code="000", ssl_verify_result="20", time_appconnect="0")),
            (35, "tls_handshake", measurements(http_code="000", time_appconnect="0")),
        ]):
            with self.subTest(code=code):
                self.evidence = self.root / f"case-{index}"
                self.evidence.mkdir(mode=0o700)
                result, summary = self.run_probe(code, values)
                self.assertEqual(result, code)
                self.assertEqual(summary["classification"], category)
                self.assertFalse(summary["ok"])
                self.assertEqual(summary["metrics"]["http_connect"], 200)
                self.assertEqual(summary["metrics"]["ssl_verify_result"], int(values["ssl_verify_result"]))

    def test_success_keeps_timing_body_and_no_unneeded_client_snapshot(self):
        result, summary = self.run_probe(0)
        self.assertEqual(result, 0)
        self.assertTrue(summary["ok"])
        self.assertEqual(summary["metrics"]["time_appconnect"], 0.03)
        self.assertEqual(summary["metrics"]["time_starttransfer"], 0.06)
        self.assertNotIn("client_logs", summary)
        self.assertIn(b"PRIVATE-BODY-CANARY", (self.evidence / "native-curl-through-wcf.json").read_bytes())

    def test_large_outputs_are_drained_once_but_retained_with_hard_bounds(self):
        result, summary = self.run_probe(28, large=True)
        self.assertEqual(result, 28)
        self.assertTrue(summary["body_truncated"] and summary["stderr_truncated"])
        for name in ["native-curl-through-wcf.json", "native-curl-stderr.private.log"]:
            self.assertEqual((self.evidence / name).stat().st_size, PROBE.LIMIT)
        self.assertIsNotNone(summary["metrics"])

    def test_private_client_logs_survive_subsequent_cleanup(self):
        log = self.client / "wcf-client.log"
        log.write_bytes(b"discarded" * PROBE.LIMIT + b"PRIVATE-TAIL-CANARY\n")
        result, summary = self.run_probe(28)
        self.assertEqual(result, 28)
        shutil.rmtree(self.client)
        retained = self.evidence / "native-curl-client-main.private.log"
        self.assertEqual(retained.stat().st_size, PROBE.LIMIT)
        self.assertTrue(retained.read_bytes().endswith(b"PRIVATE-TAIL-CANARY\n"))
        self.assertTrue(summary["client_logs"]["client-main"]["truncated"])
        for path in self.evidence.iterdir():
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        self.assertNotIn("PRIVATE-", json.dumps(summary))

    def test_malformed_metrics_cannot_become_success_or_leak_values(self):
        result, summary = self.run_probe(0, measurements(remote_ip="PRIVATE-CREDENTIAL"))
        self.assertEqual(result, 1)
        self.assertEqual(summary["classification"], "diagnostic_error")
        self.assertIsNone(summary["metrics"])
        self.assertNotIn("PRIVATE-", json.dumps(summary))

    def test_existing_evidence_refused_before_request_without_overwrite(self):
        target = self.evidence / "native-curl-through-wcf.json"
        target.write_bytes(b"preserved")
        with mock.patch.object(PROBE, "capture_request") as run:
            with self.assertRaises(FileExistsError):
                PROBE.probe("http://127.0.0.1:8400", self.evidence, self.client)
        run.assert_not_called()
        self.assertEqual(target.read_bytes(), b"preserved")

    def test_evidence_symlink_refused_before_request(self):
        target = self.root / "private-target"
        target.write_bytes(b"PRIVATE-TARGET")
        (self.evidence / "native-curl-through-wcf.json").symlink_to(target)
        with mock.patch.object(PROBE, "capture_request") as run:
            with self.assertRaises(OSError):
                PROBE.probe("http://127.0.0.1:8400", self.evidence, self.client)
        run.assert_not_called()
        self.assertEqual(target.read_bytes(), b"PRIVATE-TARGET")

    def test_unprivate_or_linked_evidence_directory_is_refused(self):
        self.evidence.chmod(0o755)
        with self.assertRaises(ValueError):
            PROBE.probe("http://127.0.0.1:8400", self.evidence, self.client)
        self.evidence.chmod(0o700)
        link = self.root / "linked-evidence"
        link.symlink_to(self.evidence, target_is_directory=True)
        with self.assertRaises(OSError):
            PROBE.probe("http://127.0.0.1:8400", link, self.client)

    def test_client_symlink_hardlink_and_fifo_are_never_copied(self):
        victim = self.root / "private-victim"
        victim.write_bytes(b"PRIVATE-VICTIM")
        for label, parts in PROBE.LOGS.items():
            self.client.joinpath(*parts).unlink()
        (self.client / "wcf-client.log").symlink_to(victim)
        os.link(victim, self.client / "logs/wcf-client.err")
        os.mkfifo(self.client / "logs/wcf-client.log", 0o600)
        _, summary = self.run_probe(28)
        self.assertTrue(all(value["state"] == "unavailable" for value in summary["client_logs"].values()))
        self.assertFalse(list(self.evidence.glob("native-curl-client-*.private.log")))

    def test_linked_client_parent_directory_is_not_followed(self):
        shutil.rmtree(self.client / "logs")
        other = self.root / "other-logs"
        other.mkdir(mode=0o700)
        (other / "wcf-client.err").write_bytes(b"PRIVATE-VICTIM")
        (self.client / "logs").symlink_to(other, target_is_directory=True)
        _, summary = self.run_probe(28)
        self.assertEqual(summary["client_logs"]["client-stderr"]["state"], "unavailable")
        self.assertFalse((self.evidence / "native-curl-client-stderr.private.log").exists())

    def test_foreign_owned_client_log_is_not_read(self):
        target = self.client / "wcf-client.log"
        inode = target.stat().st_ino
        actual_fstat = os.fstat

        def metadata(fd):
            value = actual_fstat(fd)
            if value.st_ino == inode:
                fields = list(value)
                fields[4] = os.getuid() + 1
                return os.stat_result(fields)
            return value

        with mock.patch.object(PROBE.os, "fstat", side_effect=metadata):
            _, summary = self.run_probe(28)
        self.assertEqual(summary["client_logs"]["client-main"]["state"], "unavailable")
        self.assertFalse((self.evidence / "native-curl-client-main.private.log").exists())

    def test_diagnostic_write_failure_preserves_primary_curl_exit(self):
        with mock.patch.object(PROBE, "write_all", side_effect=OSError("PRIVATE-WRITE-FAILURE")), \
                mock.patch.object(PROBE, "capture_request", return_value=(28, b"", b"", {"body": 0, "diagnostic": 0})), \
                redirect_stderr(self.stderr):
            result = PROBE.probe("http://127.0.0.1:8400", self.evidence, self.client)
        self.assertEqual(result, 28)
        self.assertNotIn("PRIVATE-", self.stderr.getvalue())

    def test_invalid_proxy_is_refused_without_network_or_evidence(self):
        for url in ["http://private:secret@127.0.0.1:8400", "https://127.0.0.1:8400",
                    "http://192.0.2.1:8400", "http://127.0.0.1:8400/private"]:
            with self.subTest(url=url), mock.patch.object(PROBE, "capture_request") as run:
                with self.assertRaises(ValueError):
                    PROBE.probe(url, self.evidence, self.client)
                run.assert_not_called()
        self.assertFalse(list(self.evidence.iterdir()))

    def test_summary_parser_rejects_untrusted_types_and_duplicate_records(self):
        good = PROBE.MARKER + json.dumps(measurements()).encode()
        self.assertIsNone(PROBE.metrics(good + b"\n" + good))
        for value in [[], {}, measurements(time_total="NaN"), measurements(http_code=True),
                      dict(measurements(), extra="PRIVATE-CANARY")]:
            self.assertIsNone(PROBE.metrics(PROBE.MARKER + json.dumps(value).encode()))

    def test_real_curl_unknown_port_format_keeps_only_minus_one_sentinel(self):
        # Apple curl8.7.1 emits these unknown ports even for a successful file transfer.
        value = measurements(local_port="-1", remote_port="-1", local_ip="", remote_ip="",
                             http_code="000", http_connect="000", proxy_used="0")
        parsed = PROBE.metrics(PROBE.MARKER + json.dumps(value).encode())
        self.assertEqual(parsed["local_port"], -1)
        self.assertEqual(parsed["remote_port"], -1)
        for field, bad in [("local_port", "-2"), ("remote_port", "65536"),
                           ("remote_port", "PRIVATE-CANARY"), ("size_download", "-1"),
                           ("http_code", "-1"), ("time_total", "-1")]:
            self.assertIsNone(PROBE.metrics(PROBE.MARKER + json.dumps(dict(value, **{field: bad})).encode()))

    @unittest.skipUnless(sys.platform == "darwin", "real Apple curl format")
    def test_system_curl_writeout_parses_without_a_network_request(self):
        result = subprocess.run(["/usr/bin/curl", "-q", "-sS", "--output", "/dev/null",
                                 "--write-out", PROBE.WRITE_OUT, "file:///dev/null"],
                                capture_output=True, timeout=5)
        self.assertEqual(result.returncode, 0)
        self.assertIsNotNone(PROBE.metrics(result.stderr))

    def test_log_growth_cannot_expand_the_initial_snapshot(self):
        path = self.client / "wcf-client.log"
        path.write_bytes(b"original snapshot\n")
        inode = path.stat().st_ino
        original_read = os.read
        changed = False

        def read(fd, size):
            nonlocal changed
            if os.fstat(fd).st_ino == inode and not changed:
                changed = True
                with path.open("ab") as stream:
                    stream.write(b"PRIVATE-APPEND" * PROBE.LIMIT)
            return original_read(fd, size)

        output_fd = PROBE.directory(self.evidence)
        try:
            with mock.patch.object(PROBE.os, "read", side_effect=read):
                result = PROBE.capture_client_logs(self.client, output_fd)
        finally:
            os.close(output_fd)
        self.assertEqual((self.evidence / "native-curl-client-main.private.log").read_bytes(), b"original snapshot\n")
        self.assertTrue(result["client-main"]["truncated"])

    def test_probe_is_bound_to_immutable_source_and_runs_before_cleanup(self):
        smoke = SCRIPT.with_name("macos-client-smoke.sh").read_text()
        self.assertIn('native_curl_helper="$root_source_dir/scripts/qa/macos-native-curl-probe.py"', smoke)
        self.assertEqual(smoke.count('"scripts/qa/macos-native-curl-probe.py"'), 2)
        self.assertIn('"$dashboard_enrollment_helper" "$native_curl_helper"', smoke)
        invocation = 'python3 "$native_curl_helper" --proxy "$proxy_url" --evidence-dir "$evidence_dir"'
        self.assertEqual(smoke.count(invocation), 1)
        self.assertNotIn("native curl did not trust the WCF-inspected connection", smoke)


if __name__ == "__main__":
    unittest.main()
