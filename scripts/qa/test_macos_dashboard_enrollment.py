#!/usr/bin/env python3
"""Bounded startup regressions for the installed dashboard enrollment helper."""

from __future__ import annotations

import http.client
import importlib.util
import json
from pathlib import Path
import shutil
import socket
import subprocess
import tempfile
import threading
import traceback
import unittest
from unittest import mock


SCRIPT = Path(__file__).with_name("macos-dashboard-enrollment.py")
SPEC = importlib.util.spec_from_file_location("macos_dashboard_enrollment", SCRIPT)
assert SPEC is not None and SPEC.loader is not None
ENROLLMENT = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(ENROLLMENT)
PAGE_URL = "ws://127.0.0.1:49123/devtools/page/test-page"


class StartupReached(Exception):
    """Stop before connecting to DevTools or performing any dashboard action."""


class StartupTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.profile = self.root / "profile"
        self.chrome = self.root / "Chrome"
        self.chrome.write_bytes(b"fixture")
        self.chrome.chmod(0o700)
        self.secret = self.root / "secret.json"
        self.secret.write_text(json.dumps({
            "tenant_url": "http://127.0.0.1:49124", "app_id": "private-test-app-id",
        }))
        self.secret.chmod(0o600)
        self.now = 0.0
        self.endpoint_at = 0.0
        self.port_contents = "49123\n/devtools/browser/test-browser\n"
        self.exited_at = None
        self.process = mock.Mock()
        self.process.poll.side_effect = lambda: (
            7 if self.exited_at is not None and self.now >= self.exited_at else None
        )
        self.argv = [str(SCRIPT), "--chrome", str(self.chrome),
                     "--dashboard", "http://127.0.0.1:49125",
                     "--profile-dir", str(self.profile), "--secret-file", str(self.secret),
                     "--evidence", str(self.root / "evidence.json"),
                     "--chrome-stderr", str(self.root / "chrome.stderr")]

    def advance(self, seconds):
        self.now += seconds
        if self.now >= self.endpoint_at and self.profile.exists():
            (self.profile / "DevToolsActivePort").write_text(self.port_contents)

    def run_startup(self, discovery, connection=None, waits=1):
        def spawn(arguments, **_kwargs):
            self.chrome_arguments = arguments
            self.advance(0)
            return self.process

        clock = mock.Mock(monotonic=lambda: self.now, sleep=self.advance)
        with mock.patch.object(ENROLLMENT, "time", clock), \
                mock.patch.object(ENROLLMENT.sys, "argv", self.argv), \
                mock.patch.object(ENROLLMENT.subprocess, "Popen", side_effect=spawn), \
                mock.patch.object(ENROLLMENT, "devtools_page", side_effect=discovery) as discover, \
                mock.patch.object(ENROLLMENT, "DevTools", return_value=connection,
                                  side_effect=StartupReached if connection is None else None) as connect:
            try:
                ENROLLMENT.main()
            finally:
                self.process.terminate.assert_called_once()
                self.assertEqual(self.process.wait.call_args_list, [mock.call(timeout=5)] * waits)
                self.assertFalse(self.secret.exists())
                evidence = json.loads((self.root / "evidence.json").read_text())
                self.assertFalse(evidence["ok"])
                self.assertNotIn("private-test-app-id", json.dumps(evidence))
                self.assertEqual((self.root / "evidence.json").stat().st_mode & 0o777, 0o600)
                self.discover = discover
                self.connect = connect

    def test_immediate_readiness_keeps_single_connection_and_no_actions(self):
        with self.assertRaises(StartupReached):
            self.run_startup(lambda *_args, **_kwargs: PAGE_URL)
        self.assertEqual(self.discover.call_count, 1)
        self.connect.assert_called_once_with(PAGE_URL, startup_deadline=120, startup=mock.ANY)
        self.assertIn("--headless=new", self.chrome_arguments)

    def test_visible_browser_preserves_private_profile_and_single_connection(self):
        self.argv.append("--visible-browser")
        with self.assertRaises(StartupReached):
            self.run_startup(lambda *_args, **_kwargs: PAGE_URL)
        self.assertFalse(any(arg.startswith("--headless") for arg in self.chrome_arguments))
        self.assertIn(f"--user-data-dir={self.profile}", self.chrome_arguments)
        self.assertIn("--remote-debugging-address=127.0.0.1", self.chrome_arguments)
        self.assertIn("--remote-debugging-port=0", self.chrome_arguments)
        self.assertIn("--no-first-run", self.chrome_arguments)
        self.assertNotIn("private-test-app-id", "\x00".join(self.chrome_arguments))
        self.assertEqual(self.discover.call_count, 1)
        self.connect.assert_called_once_with(PAGE_URL, startup_deadline=120, startup=mock.ANY)

    def test_startup_enables_document_load_events_before_navigation_and_dom(self):
        devtools = mock.Mock()
        devtools.evaluate.side_effect = StartupReached
        with self.assertRaises(StartupReached):
            self.run_startup(lambda *_args, **_kwargs: PAGE_URL, connection=devtools)
        self.assertEqual(devtools.call.call_args_list, [
            mock.call("Page.enable", stage="page_enable"),
            mock.call("Runtime.enable", stage="runtime_enable"),
            mock.call("Page.setLifecycleEventsEnabled", {"enabled": True}, stage="page_lifecycle_enable"),
        ])
        devtools.navigate.assert_called_once_with("http://127.0.0.1:49125")
        self.assertEqual([call[0] for call in devtools.method_calls],
                         ["call", "call", "call", "navigate", "evaluate", "close"])
        self.assertEqual(devtools.evaluate.call_count, 1)
        self.assertEqual(devtools.evaluate.call_args.kwargs, {"stage": "dashboard_readiness"})
        devtools.close.assert_called_once()

    def test_endpoint_can_appear_after_old_fifteen_second_limit(self):
        self.endpoint_at = 16.1
        with self.assertRaises(StartupReached):
            self.run_startup(lambda *_args, **_kwargs: PAGE_URL)
        self.assertGreaterEqual(self.now, self.endpoint_at)
        self.assertLess(self.now, 17)

    def test_transport_startup_failures_are_retried_before_one_connection(self):
        failures = iter([socket.timeout(), TimeoutError(), ConnectionRefusedError(),
                         ConnectionResetError(), http.client.RemoteDisconnected()])

        def discover(_port, *, timeout=2):
            self.assertGreater(timeout, 0)
            self.assertLessEqual(timeout, 2)
            failure = next(failures, None)
            if failure is not None:
                self.advance(2)
                raise failure
            return PAGE_URL

        with self.assertRaises(StartupReached):
            self.run_startup(discover)
        self.assertEqual(self.discover.call_count, 6)
        self.connect.assert_called_once_with(PAGE_URL, startup_deadline=120, startup=mock.ANY)

    def test_empty_page_list_is_startup_absence(self):
        with self.assertRaises(StartupReached):
            self.run_startup(mock.Mock(side_effect=[None, PAGE_URL]))
        self.assertEqual(self.discover.call_count, 2)
        self.connect.assert_called_once_with(PAGE_URL, startup_deadline=120, startup=mock.ANY)

    def test_child_exit_stops_wait_before_endpoint_deadline(self):
        self.endpoint_at = 999
        self.exited_at = 0.5
        with self.assertRaisesRegex(ENROLLMENT.EnrollmentUIError, "Chrome exited"):
            self.run_startup(lambda *_args, **_kwargs: PAGE_URL)
        self.assertLess(self.now, 1)
        self.discover.assert_not_called()

    def test_endpoint_and_http_share_one_deadline(self):
        self.endpoint_at = 118.5
        timeouts = []

        def discover(_port, *, timeout=2):
            timeouts.append(timeout)
            self.advance(timeout)
            raise TimeoutError()

        with self.assertRaisesRegex(ENROLLMENT.EnrollmentUIError, "timed out.*Chrome"):
            self.run_startup(discover)
        self.assertAlmostEqual(self.now, 120)
        self.assertEqual(len(timeouts), 1)
        self.assertGreater(timeouts[0], 0)
        self.assertLessEqual(timeouts[0], 1.5)
        self.connect.assert_not_called()

    def test_late_discovery_success_is_not_accepted(self):
        def discover(*_args, **_kwargs):
            self.advance(121)
            return PAGE_URL

        with self.assertRaisesRegex(ENROLLMENT.EnrollmentUIError, "timed out.*Chrome"):
            self.run_startup(discover)
        self.connect.assert_not_called()

    def test_invalid_endpoint_is_not_retried(self):
        self.port_contents = "65536\n/devtools/browser/test-browser\n"
        with self.assertRaisesRegex(ENROLLMENT.EnrollmentUIError, "port.*range"):
            self.run_startup(lambda *_args, **_kwargs: PAGE_URL)
        self.assertEqual(self.now, 0)
        self.discover.assert_not_called()

    def test_invalid_discovery_is_not_retried(self):
        with self.assertRaisesRegex(ENROLLMENT.EnrollmentUIError, "unsafe discovery"):
            self.run_startup(mock.Mock(side_effect=ENROLLMENT.EnrollmentUIError("unsafe discovery")))
        self.assertEqual(self.discover.call_count, 1)
        self.assertEqual(self.now, 0)

    def test_primary_timeout_survives_close_and_both_cleanup_wait_failures(self):
        devtools = mock.Mock(last_stage="enrollment_completion_status")
        primary = ENROLLMENT.EnrollmentUIError(
            "Chrome DevTools command timed out: Runtime.evaluate (enrollment_completion_status)")
        devtools.evaluate.side_effect = primary
        devtools.close.side_effect = OSError("private-close-detail")
        self.process.wait.side_effect = [subprocess.TimeoutExpired(["private-command"], 5)] * 2
        with self.assertRaises(ENROLLMENT.EnrollmentUIError) as raised:
            self.run_startup(lambda *_args, **_kwargs: PAGE_URL, connection=devtools, waits=2)
        self.assertIs(raised.exception, primary)
        self.process.kill.assert_called_once()
        evidence = json.loads((self.root / "evidence.json").read_text())
        self.assertEqual(evidence["primary_error_kind"], "enrollment_ui_error")
        self.assertEqual(evidence["primary_reason"], "devtools_command_timeout")
        self.assertEqual(evidence["cleanup_failures"], ["devtools_close_failed", "chrome_exit_unconfirmed"])
        self.assertNotIn("private-", json.dumps(evidence))

    def test_cleanup_failure_cannot_turn_completed_enrollment_into_success(self):
        devtools = mock.Mock(last_stage="enrollment_completion_status", exceptions=0)
        devtools.evaluate.return_value = True
        devtools.close.side_effect = OSError("private-close-detail")
        with mock.patch.object(ENROLLMENT, "wait_for_enrollment_completion", return_value={}), \
                self.assertRaisesRegex(ENROLLMENT.EnrollmentUIError, "Chrome enrollment cleanup failed"):
            self.run_startup(lambda *_args, **_kwargs: PAGE_URL, connection=devtools)
        evidence = json.loads((self.root / "evidence.json").read_text())
        self.assertEqual(evidence["primary_error_kind"], "cleanup_failed")
        self.assertEqual(evidence["cleanup_failures"], ["devtools_close_failed"])


class StartupConnectionTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.profile = Path(self.temporary.name)
        (self.profile / "DevToolsActivePort").write_text("49123\n/devtools/browser/test\n")
        self.now = 0.0
        self.startup = {}
        self.process = mock.Mock()
        self.process.poll.return_value = None
        patcher = mock.patch.object(ENROLLMENT, "time", mock.Mock(
            monotonic=lambda: self.now, sleep=self.advance))
        patcher.start()
        self.addCleanup(patcher.stop)

    def advance(self, seconds):
        self.now += seconds

    def run_connection(self, construct, discovery=None):
        with mock.patch.object(ENROLLMENT, "devtools_page", side_effect=discovery,
                               return_value=PAGE_URL) as discover, \
                mock.patch.object(ENROLLMENT, "DevTools", side_effect=construct) as connect:
            try:
                return ENROLLMENT.wait_for_chrome_devtools(self.process, self.profile, self.startup)
            finally:
                self.discover = discover
                self.connect = connect

    def test_transient_connection_failures_retry_before_any_command(self):
        ready = mock.Mock()
        failures = iter([TimeoutError("private timeout"), ConnectionResetError(), BrokenPipeError(), ready])

        def connect(_url, *, startup_deadline, startup):
            self.assertEqual(startup_deadline, 120)
            result = next(failures)
            if isinstance(result, Exception):
                self.advance(5)
                raise result
            return result

        self.assertIs(self.run_connection(connect), ready)
        self.assertEqual(self.connect.call_count, 4)
        self.assertEqual(self.discover.call_count, 4)
        self.assertLess(self.now, 16)
        self.assertEqual(ready.method_calls, [])

    def test_discovery_and_connection_share_original_deadline(self):
        def discover(*_args, **_kwargs):
            self.advance(118)
            return PAGE_URL

        def connect(_url, *, startup_deadline, startup):
            self.assertEqual(startup_deadline - self.now, 2)
            startup["stage"] = "websocket_upgrade"
            self.advance(2)
            raise TimeoutError("private handshake detail")

        with self.assertRaisesRegex(ENROLLMENT.EnrollmentUIError, "timed out.*Chrome"):
            self.run_connection(connect, discover)
        self.assertEqual(self.now, 120)
        self.assertEqual(self.connect.call_count, 1)
        self.assertEqual(self.startup, {"stage": "websocket_upgrade", "reason": "startup_deadline"})

    def test_late_connection_is_closed_and_never_accepted(self):
        ready = mock.Mock()

        def connect(*_args, **_kwargs):
            self.advance(120)
            return ready

        with self.assertRaisesRegex(ENROLLMENT.EnrollmentUIError, "timed out.*Chrome"):
            self.run_connection(connect)
        ready.close.assert_called_once()
        self.assertEqual(ready.method_calls, [mock.call.close()])
        self.assertEqual(self.connect.call_count, 1)

    def test_child_exit_during_failed_connection_prevents_retry(self):
        def connect(*_args, **_kwargs):
            self.process.poll.return_value = 7
            raise TimeoutError()

        with self.assertRaisesRegex(ENROLLMENT.EnrollmentUIError, "Chrome exited"):
            self.run_connection(connect)
        self.assertEqual(self.connect.call_count, 1)
        self.assertEqual(self.startup["reason"], "chrome_exited")

    def test_child_exit_after_upgrade_closes_connection(self):
        ready = mock.Mock()

        def connect(*_args, **_kwargs):
            self.process.poll.return_value = 7
            return ready

        with self.assertRaisesRegex(ENROLLMENT.EnrollmentUIError, "Chrome exited"):
            self.run_connection(connect)
        ready.close.assert_called_once()
        self.assertEqual(self.connect.call_count, 1)

    def test_malformed_upgrade_and_nontransient_errors_never_retry(self):
        for error in [ENROLLMENT.EnrollmentUIError("invalid DevTools WebSocket identity"),
                      PermissionError("private permission detail")]:
            with self.subTest(kind=type(error).__name__):
                with self.assertRaises(type(error)):
                    self.run_connection(mock.Mock(side_effect=error))
                self.assertEqual(self.connect.call_count, 1)

    def test_real_websocket_failures_close_each_socket_before_retry(self):
        sockets = [mock.Mock(), mock.Mock(), mock.Mock()]
        sockets[0].recv.side_effect = TimeoutError("private endpoint")
        sockets[1].recv.return_value = b""
        sockets[2].recv.return_value = (
            b"HTTP/1.1 101 Switching Protocols\r\n"
            b"Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n")
        with mock.patch.object(ENROLLMENT, "devtools_page", return_value=PAGE_URL), \
                mock.patch.object(ENROLLMENT.socket, "create_connection", side_effect=sockets), \
                mock.patch.object(ENROLLMENT.secrets, "token_bytes", return_value=b"the sample nonce"):
            ready = ENROLLMENT.wait_for_chrome_devtools(self.process, self.profile, self.startup)
        for sock in sockets[:2]:
            sock.close.assert_called_once()
        sockets[2].close.assert_not_called()
        for sock in sockets:
            self.assertEqual(sock.sendall.call_count, 1)
            self.assertTrue(sock.sendall.call_args.args[0].startswith(b"GET /devtools/page/"))
        ready.close()
        sockets[2].close.assert_called_once()

    def test_upgrade_attempt_has_one_five_second_budget(self):
        sock = mock.Mock()

        def connect(_address, *, timeout):
            self.assertEqual(timeout, 5)
            self.advance(2)
            return sock

        sock.sendall.side_effect = lambda _request: self.advance(1)

        def receive(_size):
            self.advance(2)
            return b"HTTP/1.1 101 Switching Protocols\r\n"

        sock.recv.side_effect = receive
        with mock.patch.object(ENROLLMENT.socket, "create_connection", side_effect=connect):
            with self.assertRaises(TimeoutError):
                ENROLLMENT.WebSocket(PAGE_URL, deadline=120, startup=self.startup)
        self.assertEqual(self.now, 5)
        self.assertEqual(sock.settimeout.call_args_list, [mock.call(3), mock.call(3), mock.call(2)])
        sock.close.assert_called_once()
        self.assertEqual(self.startup["stage"], "websocket_upgrade")

    def test_remaining_startup_budget_clamps_attempt_and_rejects_late_upgrade(self):
        self.now = 119.75
        sock = mock.Mock()

        def receive(_size):
            self.advance(0.25)
            return (b"HTTP/1.1 101 Switching Protocols\r\n"
                    b"Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n")

        sock.recv.side_effect = receive
        with mock.patch.object(ENROLLMENT.socket, "create_connection", return_value=sock) as connect, \
                mock.patch.object(ENROLLMENT.secrets, "token_bytes", return_value=b"the sample nonce"):
            with self.assertRaises(TimeoutError):
                ENROLLMENT.WebSocket(PAGE_URL, deadline=120, startup=self.startup)
        connect.assert_called_once_with(("127.0.0.1", 49123), timeout=0.25)
        self.assertTrue(all(call.args[0] <= 0.25 for call in sock.settimeout.call_args_list))
        sock.close.assert_called_once()

    def test_startup_failure_evidence_is_precise_private_and_allowlisted(self):
        for index, state in enumerate([
            {"stage": "websocket_upgrade", "reason": "startup_deadline"},
            {"stage": "private-url", "reason": "private-token"},
            {"stage": ["private-url"], "reason": ["private-token"]},
        ]):
            path = self.profile / f"failure-{index}.json"
            ENROLLMENT.retain_enrollment_failure(path, TimeoutError("private-secret"), None, [], state)
            value = json.loads(path.read_text())
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            self.assertNotIn("private-", path.read_text())
            self.assertEqual(value["last_cdp_stage"], "websocket_upgrade" if index == 0 else "browser_discovery")
            self.assertEqual(value["primary_reason"], "startup_deadline" if index == 0 else "timeout")


class LoopbackUpgradeTests(unittest.TestCase):
    def test_real_loopback_upgrade_preserves_identity_and_closes_on_invalid_response(self):
        for valid in [True, False]:
            with self.subTest(valid=valid):
                server = socket.socket()
                server.bind(("127.0.0.1", 0))
                server.listen(1)
                server.settimeout(3)
                port = server.getsockname()[1]
                requests, errors = [], []

                def serve():
                    try:
                        connection, _ = server.accept()
                        with connection:
                            connection.settimeout(3)
                            data = b""
                            while b"\r\n\r\n" not in data:
                                chunk = connection.recv(4096)
                                if not chunk:
                                    raise AssertionError("upgrade request closed early")
                                data += chunk
                            requests.append(data)
                            identity = b"s3pPLMBiTxaQ9kYGzzhZRbK+xOo=" if valid else b"invalid"
                            connection.sendall(b"HTTP/1.1 101 Switching Protocols\r\n"
                                               b"Sec-WebSocket-Accept: " + identity + b"\r\n\r\n")
                            connection.recv(4096)  # Client close/frame confirms disposal.
                    except Exception as error:
                        errors.append(error)
                    finally:
                        server.close()

                thread = threading.Thread(target=serve, daemon=True)
                thread.start()
                with mock.patch.object(ENROLLMENT.secrets, "token_bytes", return_value=b"the sample nonce"):
                    url = f"ws://127.0.0.1:{port}/devtools/page/fixture"
                    if valid:
                        websocket = ENROLLMENT.WebSocket(url, deadline=ENROLLMENT.time.monotonic() + 5)
                        websocket.close()
                    else:
                        with self.assertRaisesRegex(ENROLLMENT.EnrollmentUIError, "identity"):
                            ENROLLMENT.WebSocket(url, deadline=ENROLLMENT.time.monotonic() + 5)
                thread.join(4)
                self.assertFalse(thread.is_alive())
                self.assertEqual(errors, [])
                self.assertEqual(len(requests), 1)
                self.assertTrue(requests[0].startswith(b"GET /devtools/page/fixture HTTP/1.1\r\n"))


class EnrollmentCompletionTests(unittest.TestCase):
    def setUp(self):
        self.now = 0.0
        self.calls = []
        self.post_at = 20.0
        self.status_at = 45.0
        self.status = {"enrolled": True, "authenticated": True, "mode": "org", "has_app_id": False}
        self.devtools = mock.Mock()
        self.devtools.evaluate.side_effect = self.evaluate

    def evaluate(self, expression, *, stage, deadline, await_promise=False):
        self.assertFalse(await_promise)
        self.assertEqual(deadline, 360)
        self.calls.append((stage, self.now, expression))
        if stage == "enrollment_post_completion":
            self.assertNotIn("fetch(", expression)
            done = self.now >= self.post_at
            return {"request_settled": done, "enrollment_post_completed": done}
        if stage == "enrollment_status_start":
            self.assertGreaterEqual(self.now, self.post_at)
            return True
        self.assertEqual(stage, "enrollment_completion_status")
        self.assertNotIn("fetch(", expression)
        return {"state": "complete", "value": self.status} if self.now >= self.status_at else {"state": "pending"}

    def advance(self, seconds):
        self.now += seconds

    def run_completion(self):
        clock = mock.Mock(monotonic=lambda: self.now, sleep=self.advance)
        with mock.patch.object(ENROLLMENT, "time", clock):
            return ENROLLMENT.wait_for_enrollment_completion(self.devtools)

    def test_pending_post_never_fetches_status_and_delayed_status_uses_one_request(self):
        self.assertEqual(self.run_completion(), self.status)
        stages = [row[0] for row in self.calls]
        self.assertEqual(stages.count("enrollment_status_start"), 1)
        first_status = stages.index("enrollment_status_start")
        self.assertTrue(all(stage == "enrollment_post_completion" for stage in stages[:first_status]))
        self.assertGreaterEqual(self.now, 45)
        self.assertLess(self.now, 45.2)

    def test_post_and_status_share_original_deadline(self):
        self.post_at = 350
        self.status_at = 370
        with self.assertRaisesRegex(ENROLLMENT.EnrollmentUIError, "timed out.*enrollment status"):
            self.run_completion()
        self.assertEqual(self.now, 360)
        self.assertEqual(sum(row[0] == "enrollment_status_start" for row in self.calls), 1)

    def test_pending_post_never_starts_status_even_at_deadline(self):
        self.post_at = 360
        with self.assertRaisesRegex(ENROLLMENT.EnrollmentUIError, "timed out.*enrollment POST"):
            self.run_completion()
        self.assertEqual(self.now, 360)
        self.assertTrue(all(row[0] == "enrollment_post_completion" for row in self.calls))

    def test_post_error_fails_before_any_status_request(self):
        self.devtools.evaluate.side_effect = lambda *_args, **_kwargs: {"request_settled": True, "enrollment_post_completed": False}
        with self.assertRaisesRegex(ENROLLMENT.EnrollmentUIError, "without UI success"):
            self.run_completion()
        self.assertEqual(self.devtools.evaluate.call_count, 1)

    def test_status_transport_or_invalid_authentication_is_not_retried(self):
        for value in ({"state": "failed"}, {"state": "complete", "value": {}},
                      {"state": "complete", "value": dict(self.status, has_app_id=True)},
                      {"state": "complete", "value": dict(self.status, authenticated=False)}):
            with self.subTest(value=value):
                self.now = self.post_at = 0
                self.calls.clear()
                def evaluate(expression, **kwargs):
                    if kwargs["stage"] == "enrollment_completion_status":
                        return value
                    return self.evaluate(expression, **kwargs)
                self.devtools.evaluate.side_effect = evaluate
                with self.assertRaises(ENROLLMENT.EnrollmentUIError):
                    self.run_completion()
                self.assertEqual(sum(row[0] == "enrollment_status_start" for row in self.calls), 1)

    def test_no_late_success_from_any_enrollment_stage(self):
        for late_stage in ("enrollment_post_completion", "enrollment_status_start", "enrollment_completion_status"):
            with self.subTest(stage=late_stage):
                self.now = self.post_at = self.status_at = 0
                def evaluate(expression, **kwargs):
                    result = self.evaluate(expression, **kwargs)
                    if kwargs["stage"] == late_stage:
                        self.now = 360
                    return result
                self.devtools.evaluate.side_effect = evaluate
                with self.assertRaisesRegex(ENROLLMENT.EnrollmentUIError, "timed out"):
                    self.run_completion()

    def test_failure_evidence_is_sanitized_and_never_overwrites_existing_artifact(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "failure.json"
            devtools = mock.Mock(last_stage="private-stage")
            ENROLLMENT.retain_enrollment_failure(path, OSError("private-error"), devtools, ["chrome_exit_unconfirmed"])
            raw = path.read_text()
            self.assertNotIn("private-", raw)
            self.assertEqual(json.loads(raw)["last_cdp_stage"], "browser_discovery")
            with mock.patch.object(ENROLLMENT.sys, "stderr"):
                ENROLLMENT.retain_enrollment_failure(path, ValueError("private-error"), devtools, [])
            self.assertEqual(path.read_text(), raw)

    @unittest.skipUnless(shutil.which("node"), "JavaScript behavior check requires Node.js")
    def test_real_javascript_keeps_fetch_async_single_and_sanitized(self):
        self.post_at = self.status_at = 0
        self.run_completion()
        expressions = {stage: expression for stage, _at, expression in self.calls}
        script = r"""
const vm = require('node:vm');
const assert = require('node:assert/strict');
const expressions = JSON.parse(require('node:fs').readFileSync(0, 'utf8'));
async function check(kind) {
  let busy = true, hidden = false, hits = 0, complete;
  const context = vm.createContext({window:{}, document:{querySelector(selector) {
    if (selector === '#orgConnectBtn') return {hasAttribute:() => busy};
    if (selector === '#orgConnectSection') return {style:{get display() {return hidden ? 'none' : '';}}};
    return hidden ? {} : null;
  }}, fetch() {hits++; return new Promise(resolve => {complete = resolve;});}});
  const run = stage => vm.runInContext(expressions[stage], context, {timeout:1000});
  assert.equal(run('enrollment_post_completion').enrollment_post_completed, false);
  assert.equal(hits, 0);
  busy = false; hidden = true;
  assert.equal(run('enrollment_post_completion').enrollment_post_completed, true);
  assert.equal(hits, 0);
  assert.equal(run('enrollment_status_start'), true);
  assert.equal(hits, 1);
  assert.equal(run('enrollment_completion_status').state, 'pending');
  assert.equal(run('enrollment_status_start'), false);
  assert.equal(hits, 1);
  complete({ok:kind !== 'http_error', json:async () => {
    if (kind === 'json_error') throw new Error('private-response-detail');
    return {enrolled:true, authenticated:true, mode:'org', auth_token:'private-token',
      ...(kind === 'leaked_id' ? {app_id:'private-app-id'} : {})};
  }});
  await new Promise(resolve => setImmediate(resolve));
  const result = run('enrollment_completion_status');
  assert.equal(hits, 1);
  assert.equal(JSON.stringify(result).includes('private-'), false);
  if (kind === 'http_error' || kind === 'json_error') assert.equal(result.state, 'failed');
  else {
    assert.equal(result.state, 'complete');
    assert.equal(result.value.enrolled, true);
    assert.equal(result.value.authenticated, true);
    assert.equal(result.value.mode, 'org');
    assert.equal(result.value.has_app_id, kind === 'leaked_id');
    assert.deepEqual(Object.keys(result.value).sort(), ['authenticated','enrolled','has_app_id','mode']);
  }
}
(async () => {for (const kind of ['ok','leaked_id','http_error','json_error']) await check(kind);})()
  .catch(error => {console.error(error);process.exitCode = 1;});
"""
        result = subprocess.run([shutil.which("node"), "-e", script], input=json.dumps(expressions),
                                text=True, capture_output=True, timeout=5)
        self.assertEqual(result.returncode, 0, result.stderr)


class DiscoveryTests(unittest.TestCase):
    def discover(self, payload, status=200, failure=None):
        self.connection = mock.Mock()
        response = self.connection.getresponse.return_value
        response.status = status
        response.read.return_value = payload
        if failure is not None:
            self.connection.getresponse.side_effect = failure
        with mock.patch.object(ENROLLMENT.http.client, "HTTPConnection",
                               return_value=self.connection) as constructor:
            try:
                return ENROLLMENT.devtools_page(49123)
            finally:
                constructor.assert_called_once_with("127.0.0.1", 49123, timeout=2)
                self.connection.close.assert_called_once()

    def test_valid_single_page_and_empty_startup_target_list(self):
        self.assertEqual(self.discover(json.dumps([
            {"type": "page", "webSocketDebuggerUrl": PAGE_URL},
        ]).encode()), PAGE_URL)
        self.assertIsNone(self.discover(b"[]"))
        self.assertIsNone(self.discover(b'[{"type":"service_worker"}]'))

    def test_transport_failure_always_closes_connection(self):
        with self.assertRaises(TimeoutError):
            self.discover(b"", failure=TimeoutError())

    def test_refuses_invalid_oversized_or_non_success_responses(self):
        for payload, status in [(b"not JSON", 200), (b"{}", 200), (b"[null]", 200),
                                (b"[{}]", 200), (b'[{"type":42}]', 200),
                                (b'[{"type":""}]', 200),
                                (b"[]", 503), (b" " * (ENROLLMENT.MAX_MESSAGE + 1), 200)]:
            with self.subTest(status=status, size=len(payload)):
                with self.assertRaises(ENROLLMENT.EnrollmentUIError):
                    self.discover(payload, status)

    def test_refuses_multiple_pages_or_unsafe_websocket_without_retry(self):
        page = {"type": "page", "webSocketDebuggerUrl": PAGE_URL}
        for targets in [[page, page], *[
            [{"type": "page", "webSocketDebuggerUrl": url}] for url in [
                "ws://192.0.2.1:49123/devtools/page/foreign",
                "ws://127.0.0.1:49124/devtools/page/foreign",
                "ws://user@127.0.0.1:49123/devtools/page/foreign",
                "http://127.0.0.1:49123/devtools/page/foreign",
                42,
            ]
        ]]:
            with self.subTest(targets=targets):
                with self.assertRaises(ENROLLMENT.EnrollmentUIError):
                    self.discover(json.dumps(targets).encode())


class WebSocketTests(unittest.TestCase):
    def test_failed_construction_closes_connected_socket(self):
        for stage in ("configure", "send", "receive", "identity"):
            with self.subTest(stage=stage):
                sock = mock.Mock()
                expected = OSError
                if stage == "configure":
                    sock.settimeout.side_effect = OSError("configuration failed")
                elif stage == "send":
                    sock.sendall.side_effect = socket.timeout("timed out")
                elif stage == "receive":
                    sock.recv.side_effect = socket.timeout("timed out")
                else:
                    sock.recv.return_value = (
                        b"HTTP/1.1 101 Switching Protocols\r\n"
                        b"Sec-WebSocket-Accept: invalid\r\n\r\n"
                    )
                    expected = ENROLLMENT.EnrollmentUIError
                with mock.patch.object(ENROLLMENT.socket, "create_connection", return_value=sock):
                    with self.assertRaises(expected):
                        ENROLLMENT.WebSocket(PAGE_URL)
                sock.close.assert_called_once_with()

    def test_successful_handshake_retains_socket_and_buffer_until_close(self):
        sock = mock.Mock()
        sock.recv.return_value = (
            b"HTTP/1.1 101 Switching Protocols\r\n"
            b"Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\nremainder"
        )
        with mock.patch.object(ENROLLMENT.socket, "create_connection", return_value=sock) as connect, \
                mock.patch.object(ENROLLMENT.secrets, "token_bytes", return_value=b"the sample nonce"):
            websocket = ENROLLMENT.WebSocket(PAGE_URL)
        connect.assert_called_once_with(("127.0.0.1", 49123), timeout=5)
        sock.settimeout.assert_called_once_with(5)
        sock.close.assert_not_called()
        self.assertEqual(websocket.buffer, b"remainder")
        websocket.close()
        sock.close.assert_called_once_with()


class DocumentLoadTests(unittest.TestCase):
    def setUp(self):
        self.now = 0.0
        self.websocket = mock.Mock()
        patcher = mock.patch.object(ENROLLMENT, "WebSocket", return_value=self.websocket)
        patcher.start()
        self.addCleanup(patcher.stop)
        patcher = mock.patch.object(ENROLLMENT.time, "monotonic", side_effect=lambda: self.now)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.devtools = ENROLLMENT.DevTools(PAGE_URL)

    @staticmethod
    def load(frame="target-frame", loader="target-loader", name="load"):
        return {"method": "Page.lifecycleEvent", "params": {
            "frameId": frame, "loaderId": loader, "name": name,
        }}

    @staticmethod
    def reply(**overrides):
        return {"id": 1, "result": {"frameId": "target-frame", "loaderId": "target-loader", **overrides}}

    def messages(self, sequence):
        pending = iter(sequence)

        def receive():
            item = next(pending, None)
            if item is None:
                self.now += self.websocket.sock.settimeout.call_args.args[0]
                raise socket.timeout("private-transport-detail")
            self.now, message = item
            return message

        self.websocket.receive_json.side_effect = receive

    def assert_single_navigation(self):
        self.websocket.send_json.assert_called_once_with({
            "id": 1, "method": "Page.navigate", "params": {"url": "http://127.0.0.1:49125"},
        })

    def test_load_before_navigation_reply_is_retained(self):
        self.messages([(20, self.load()), (26.7, self.reply())])
        self.devtools.navigate("http://127.0.0.1:49125")
        self.assertEqual(self.now, 26.7)
        self.assertEqual(self.websocket.receive_json.call_count, 2)
        self.assert_single_navigation()
        with self.assertRaisesRegex(ENROLLMENT.EnrollmentUIError, "Runtime.evaluate"):
            self.devtools.evaluate("document.readyState", stage="dashboard_readiness")
        self.assertAlmostEqual(self.now, 36.7)
        self.assertAlmostEqual(self.websocket.sock.settimeout.call_args.args[0], 10)

    def test_only_matching_frame_and_loader_load_satisfies_barrier(self):
        self.messages([
            (15, self.reply()), (20, self.load(loader="old-about-blank")),
            (25, self.load(frame="other-frame")), (30, self.load(name="DOMContentLoaded")),
            (39, self.load()),
        ])
        self.devtools.navigate("http://127.0.0.1:49125")
        self.assertEqual(self.now, 39)
        self.assertEqual(self.websocket.receive_json.call_count, 5)
        self.assert_single_navigation()

    def test_navigation_and_load_exhaust_one_shared_budget_without_resend(self):
        self.messages([(40, self.reply()), (50, self.load(loader="old-about-blank"))])
        with self.assertRaisesRegex(ENROLLMENT.EnrollmentUIError, "document load timed out") as raised:
            self.devtools.navigate("http://127.0.0.1:49125")
        self.assertEqual(self.now, 60)
        self.assertEqual(self.websocket.sock.settimeout.call_args.args[0], 10)
        self.assert_single_navigation()
        self.assertNotIn("private-", "".join(traceback.format_exception(
            type(raised.exception), raised.exception, raised.exception.__traceback__,
        )))

    def test_command_send_consumes_shared_budget(self):
        def send(_message):
            self.now = 12

        self.websocket.send_json.side_effect = send
        self.messages([(45, self.reply()), (59, self.load())])
        self.devtools.navigate("http://127.0.0.1:49125")
        self.assertEqual(self.now, 59)
        self.assertEqual(self.websocket.sock.settimeout.call_args_list,
                         [mock.call(60), mock.call(48), mock.call(15)])
        self.assert_single_navigation()

    def test_late_load_or_navigation_reply_is_not_accepted(self):
        for sequence in ([(10, self.reply()), (60.01, self.load())],
                         [(59, self.load()), (60.01, self.reply())]):
            with self.subTest(sequence=sequence):
                self.now = 0
                self.devtools.next_id = 1
                self.websocket.reset_mock()
                self.messages(sequence)
                expected = ("command timed out: Page.navigate" if sequence[-1][1].get("id") == 1
                            else "document load timed out")
                with self.assertRaisesRegex(ENROLLMENT.EnrollmentUIError, expected):
                    self.devtools.navigate("http://127.0.0.1:49125")
                self.assert_single_navigation()

    def test_failed_or_identityless_navigation_never_starts_load_wait(self):
        for result in ({"frameId": "target-frame"}, {"loaderId": "target-loader"},
                       {"frameId": "", "loaderId": "target-loader"},
                       {"frameId": "target-frame", "loaderId": "x" * 257},
                       {"frameId": "target-frame", "loaderId": "target-loader", "errorText": "private-error"}):
            with self.subTest(result=result):
                self.now = 0
                self.devtools.next_id = 1
                self.websocket.reset_mock()
                self.messages([(1, {"id": 1, "result": result})])
                with self.assertRaises(ENROLLMENT.EnrollmentUIError) as raised:
                    self.devtools.navigate("http://127.0.0.1:49125")
                self.assertNotIn("private-", str(raised.exception))
                self.assertEqual(self.websocket.receive_json.call_count, 1)
                self.assert_single_navigation()

    def test_load_event_retention_is_bounded(self):
        events = [(0, self.load(loader=str(i))) for i in range(100)]
        events.extend([(0, self.load(loader=[])), (0, self.load(loader="x" * 257)),
                       (0, {"id": 1, "result": {}})])
        self.messages(events)
        self.devtools.call("Page.enable")
        self.assertEqual(len(self.devtools.loaded_documents), 32)
        self.assertNotIn(("target-frame", "0"), self.devtools.loaded_documents)
        self.assertIn(("target-frame", "99"), self.devtools.loaded_documents)


class DevToolsTests(unittest.TestCase):
    def test_enrollment_evaluation_clamps_to_shared_deadline_and_rejects_late_reply(self):
        websocket = mock.Mock()
        now = 359.0
        def receive():
            nonlocal now
            now = 360.0
            return {"id": 1, "result": {"result": {"value": True}}}
        websocket.receive_json.side_effect = receive
        with mock.patch.object(ENROLLMENT, "WebSocket", return_value=websocket), \
                mock.patch.object(ENROLLMENT.time, "monotonic", side_effect=lambda: now):
            devtools = ENROLLMENT.DevTools(PAGE_URL)
            with self.assertRaisesRegex(ENROLLMENT.EnrollmentUIError, "command timed out"):
                devtools.evaluate("true", stage="enrollment_completion_status", deadline=360)
        websocket.send_json.assert_called_once()
        self.assertEqual(websocket.sock.settimeout.call_args_list, [mock.call(1), mock.call(1)])

    def test_slow_initial_navigation_completes_once_and_evaluation_keeps_ten_seconds(self):
        websocket = mock.Mock()
        now = 0.0

        def receive():
            nonlocal now
            if now == 0:
                now = 24.7
                return {"method": "Page.frameStartedLoading"}
            if now == 24.7:
                now = 26.7
                return {"id": 1, "result": {"frameId": "fixture-frame"}}
            now += websocket.sock.settimeout.call_args.args[0]
            raise socket.timeout()

        websocket.receive_json.side_effect = receive
        with mock.patch.object(ENROLLMENT, "WebSocket", return_value=websocket), \
                mock.patch.object(ENROLLMENT.time, "monotonic", side_effect=lambda: now):
            devtools = ENROLLMENT.DevTools(PAGE_URL)
            self.assertEqual(devtools.call("Page.navigate", timeout=ENROLLMENT.INITIAL_NAVIGATION_TIMEOUT,
                                          stage="dashboard_navigation"),
                             {"frameId": "fixture-frame"})
            with self.assertRaisesRegex(ENROLLMENT.EnrollmentUIError,
                                        "command timed out: Runtime.evaluate \\(dashboard_readiness\\)$"):
                devtools.evaluate("document.readyState", stage="dashboard_readiness")
        self.assertAlmostEqual(now, 36.7)
        for actual, expected in zip(websocket.sock.settimeout.call_args_list, [60, 35.3, 10]):
            self.assertAlmostEqual(actual.args[0], expected)
        self.assertEqual(websocket.sock.settimeout.call_count, 3)
        self.assertEqual([call.args[0]["method"] for call in websocket.send_json.call_args_list],
                         ["Page.navigate", "Runtime.evaluate"])

    def test_initial_navigation_exhausts_one_budget_without_resending(self):
        websocket = mock.Mock()
        now = 0.0

        def receive():
            nonlocal now
            if now == 0:
                now = 40.0
                return {"method": "Page.frameStartedLoading"}
            now += websocket.sock.settimeout.call_args.args[0]
            raise socket.timeout()

        websocket.receive_json.side_effect = receive
        with mock.patch.object(ENROLLMENT, "WebSocket", return_value=websocket), \
                mock.patch.object(ENROLLMENT.time, "monotonic", side_effect=lambda: now):
            devtools = ENROLLMENT.DevTools(PAGE_URL)
            with self.assertRaisesRegex(ENROLLMENT.EnrollmentUIError,
                                        "command timed out: Page.navigate \\(dashboard_navigation\\)$"):
                devtools.call("Page.navigate", timeout=ENROLLMENT.INITIAL_NAVIGATION_TIMEOUT,
                              stage="dashboard_navigation")
        self.assertEqual(now, 60)
        self.assertEqual(websocket.sock.settimeout.call_args_list, [mock.call(60), mock.call(20)])
        websocket.send_json.assert_called_once()
        self.assertEqual(websocket.receive_json.call_count, 2)

    def test_evaluate_failure_distinguishes_dom_from_status_without_expression(self):
        for stage, await_promise in [("dashboard_readiness", False),
                                      ("enrollment_completion_status", True)]:
            with self.subTest(stage=stage):
                websocket = mock.Mock()
                websocket.receive_json.side_effect = socket.timeout("private-child-output")
                with mock.patch.object(ENROLLMENT, "WebSocket", return_value=websocket), \
                        mock.patch.object(ENROLLMENT.time, "monotonic", return_value=0):
                    devtools = ENROLLMENT.DevTools(PAGE_URL)
                    with self.assertRaises(ENROLLMENT.EnrollmentUIError) as raised:
                        devtools.evaluate("private-test-app-id-expression", stage=stage,
                                          await_promise=await_promise)
                self.assertEqual(str(raised.exception),
                                 f"Chrome DevTools command timed out: Runtime.evaluate ({stage})")
                diagnostic = "".join(traceback.format_exception(
                    type(raised.exception), raised.exception, raised.exception.__traceback__,
                ))
                self.assertNotIn("private-", diagnostic)
                websocket.sock.settimeout.assert_called_once_with(10.0)
                websocket.send_json.assert_called_once_with({
                    "id": 1, "method": "Runtime.evaluate", "params": {
                        "expression": "private-test-app-id-expression", "awaitPromise": await_promise,
                        "returnByValue": True, "userGesture": True,
                    },
                })
                self.assertEqual(websocket.receive_json.call_count, 1)

    def test_untrusted_or_mismatched_stage_is_rejected_before_sending(self):
        for stage in ("private-test-app-id", "dashboard_navigation"):
            with self.subTest(stage=stage):
                websocket = mock.Mock()
                with mock.patch.object(ENROLLMENT, "WebSocket", return_value=websocket):
                    devtools = ENROLLMENT.DevTools(PAGE_URL)
                with self.assertRaisesRegex(ENROLLMENT.EnrollmentUIError,
                                            "^invalid fixed Chrome DevTools stage$"):
                    devtools.evaluate("private-expression", stage=stage)
                websocket.send_json.assert_not_called()

    def test_navigation_keeps_one_ten_second_budget_across_unrelated_events(self):
        websocket = mock.Mock()
        now = 0.0

        def receive():
            nonlocal now
            if now == 0:
                now = 6.0
                return {"method": "Page.frameStartedLoading"}
            now += websocket.sock.settimeout.call_args.args[0]
            raise socket.timeout()

        websocket.receive_json.side_effect = receive
        with mock.patch.object(ENROLLMENT, "WebSocket", return_value=websocket), \
                mock.patch.object(ENROLLMENT.time, "monotonic", side_effect=lambda: now):
            devtools = ENROLLMENT.DevTools(PAGE_URL)
            with self.assertRaisesRegex(ENROLLMENT.EnrollmentUIError,
                                        "command timed out: Page.navigate$"):
                devtools.call("Page.navigate", {"url": "http://127.0.0.1:49125"})
        self.assertEqual(now, 10.0)
        self.assertEqual(websocket.sock.settimeout.call_args_list,
                         [mock.call(10.0), mock.call(4.0)])
        websocket.send_json.assert_called_once_with({
            "id": 1, "method": "Page.navigate", "params": {"url": "http://127.0.0.1:49125"},
        })
        self.assertEqual(websocket.receive_json.call_count, 2)

    def test_transport_timeout_names_method_without_secret_or_command_retry(self):
        secret = "private-test-app-id-must-not-appear"
        for stage in ("send", "receive"):
            for exception_type in (socket.timeout, TimeoutError):
                with self.subTest(stage=stage, exception_type=exception_type):
                    websocket = mock.Mock()
                    operation = websocket.send_json if stage == "send" else websocket.receive_json
                    operation.side_effect = exception_type(secret)
                    with mock.patch.object(ENROLLMENT, "WebSocket", return_value=websocket):
                        devtools = ENROLLMENT.DevTools(PAGE_URL)
                    with self.assertRaises(ENROLLMENT.EnrollmentUIError) as raised:
                        devtools.call("Runtime.evaluate", {"expression": secret})
                    self.assertEqual(str(raised.exception),
                                     "Chrome DevTools command timed out: Runtime.evaluate")
                    diagnostic = "".join(traceback.format_exception(
                        type(raised.exception), raised.exception, raised.exception.__traceback__,
                    ))
                    self.assertNotIn(secret, diagnostic)
                    websocket.send_json.assert_called_once_with({
                        "id": 1, "method": "Runtime.evaluate", "params": {"expression": secret},
                    })
                    self.assertEqual(websocket.receive_json.call_count, 0 if stage == "send" else 1)
                    self.assertEqual(devtools.next_id, 2)

    def test_success_keeps_event_accounting_and_exact_matching_response(self):
        websocket = mock.Mock()
        websocket.receive_json.side_effect = [
            {"method": "Runtime.exceptionThrown"},
            {"id": 42, "result": {"unrelated": True}},
            {"id": 1, "result": {"frameId": "fixture-frame"}},
        ]
        with mock.patch.object(ENROLLMENT, "WebSocket", return_value=websocket):
            devtools = ENROLLMENT.DevTools(PAGE_URL)
        self.assertEqual(devtools.call("Page.enable"), {"frameId": "fixture-frame"})
        self.assertEqual(devtools.exceptions, 1)
        websocket.send_json.assert_called_once_with({"id": 1, "method": "Page.enable", "params": {}})

    def test_command_and_result_refusals_are_not_relabelled_or_retried(self):
        for message, expected in [
            ({"id": 1, "error": {"message": "private-response"}}, "command failed"),
            ({"id": 1, "result": []}, "returned no result"),
        ]:
            with self.subTest(expected=expected):
                websocket = mock.Mock()
                websocket.receive_json.return_value = message
                with mock.patch.object(ENROLLMENT, "WebSocket", return_value=websocket):
                    devtools = ENROLLMENT.DevTools(PAGE_URL)
                with self.assertRaisesRegex(ENROLLMENT.EnrollmentUIError, expected) as raised:
                    devtools.call("Page.enable")
                self.assertNotIn("private-response", str(raised.exception))
                self.assertEqual(websocket.send_json.call_count, 1)
                self.assertEqual(websocket.receive_json.call_count, 1)


if __name__ == "__main__":
    unittest.main()
