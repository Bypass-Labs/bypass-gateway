#!/usr/bin/env python3

from __future__ import annotations

import contextlib
import hashlib
import importlib.util
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import traceback
import unittest
import urllib.error
import urllib.parse
from unittest import mock
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


SCRIPT = Path(__file__).with_name("macos-routing-watchdog.py")
VERIFIER = Path(__file__).with_name("verify-macos-routing-watchdog.py")
PROXY_PROBE = Path(__file__).with_name("macos-proxy-env-probe.py")
EXACT_PAC = "http://127.0.0.1:8401/proxy.pac"
FOREIGN_PAC = "http://127.0.0.1:9401/proxy.pac"
SAFE_PAC = """function FindProxyForURL(url, host) {
  host = host.toLowerCase();
  if (host == "openai.com" || dnsDomainIs(host, ".openai.com") ||
      host == "chatgpt.com" || dnsDomainIs(host, ".chatgpt.com") ||
      host == "oaistatic.com" || dnsDomainIs(host, ".oaistatic.com") ||
      host == "oaiusercontent.com" || dnsDomainIs(host, ".oaiusercontent.com")) return "DIRECT";
  return "PROXY 127.0.0.1:8400";
}
"""
UNSAFE_PAC = """function FindProxyForURL(url, host) {
  return "PROXY 127.0.0.1:8400";
}
"""
EXPECTED_NO_PROXY = (
    "openai.com,.openai.com,chatgpt.com,.chatgpt.com,"
    "oaistatic.com,.oaistatic.com,oaiusercontent.com,.oaiusercontent.com"
)
FIXTURE_INITIAL_NO_PROXY = "excluded-ai.test,.excluded-ai.test," + EXPECTED_NO_PROXY
PRODUCTION_URLS = [
    "https://openai.com/",
    "https://api.openai.com/v1/models",
    "https://chatgpt.com/",
    "https://cdn.chatgpt.com/",
    "https://oaistatic.com/",
    "https://cdn.oaistatic.com/",
    "https://oaiusercontent.com/",
    "https://files.oaiusercontent.com/",
]


class Fixture:
    def __init__(self) -> None:
        self.safe = True
        self.pac_reads = 0
        self.pac_override: str | None = None
        self.pac_snapshots: dict[str, str] = {}
        self.dashboard_available = True
        self.control_paths: list[str] = []
        self.state_path: Path | None = None
        self.production_client_pid = 0
        self.shutdown_refused = False
        self.shutdown_requests = 0
        self.lock = threading.Lock()


class Handler(BaseHTTPRequestHandler):
    fixture: Fixture

    def log_message(self, _format: str, *_args: object) -> None:
        return

    def do_GET(self) -> None:
        if self.path == "/api/requests":
            records = []
            if self.fixture.state_path is not None:
                try:
                    state = json.loads(self.fixture.state_path.read_text(encoding="utf-8"))
                    if state.get("production_probe_leak") and state.get("production_probe_ran"):
                        records.append({
                            "request_id": "00000000-0000-4000-8000-000000000001",
                            "host": "api.openai.com",
                            "path": "/v1/models",
                        })
                except (FileNotFoundError, json.JSONDecodeError):
                    pass
            payload = (json.dumps(records, separators=(",", ":")) + "\n").encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
            return
        if self.path == "/api/health":
            payload = b'{"status":"ok","version":"test"}\n'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Set-Cookie", "wcf_csrf=production-test-csrf-token; Path=/; SameSite=Strict")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
            return
        parsed = urllib.parse.urlsplit(self.path)
        if parsed.path != "/proxy.pac":
            self.send_error(404)
            return
        with self.fixture.lock:
            self.fixture.pac_reads += 1
            available = self.fixture.dashboard_available
            pac = self.fixture.pac_override
            if pac is None:
                pac = SAFE_PAC if self.fixture.safe else UNSAFE_PAC
            if parsed.query:
                pac = self.fixture.pac_snapshots.get(parsed.query)
                if pac is None:
                    available = False
        if not available:
            self.send_error(503)
            return
        payload = pac.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/x-ns-proxy-autoconfig")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def do_POST(self) -> None:
        if self.path == "/api/shutdown":
            self.fixture.shutdown_requests += 1
            if (
                self.fixture.shutdown_refused
                or self.headers.get("X-WCF-CSRF") != "production-test-csrf-token"
                or "wcf_csrf=production-test-csrf-token" not in self.headers.get("Cookie", "")
            ):
                self.send_error(403)
                return
            payload = b'{"ok":true}\n'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
            if self.fixture.production_client_pid > 1:
                try:
                    os.kill(self.fixture.production_client_pid, 15)
                except ProcessLookupError:
                    pass
            if self.fixture.state_path is not None:
                try:
                    state = json.loads(self.fixture.state_path.read_text(encoding="utf-8"))
                    state["listener_pid"] = 0
                    state["proxy_listener_pid"] = 0
                    state["process_state"] = "Z"
                    self.fixture.state_path.write_text(json.dumps(state), encoding="utf-8")
                except (FileNotFoundError, json.JSONDecodeError):
                    pass
            return
        with self.fixture.lock:
            self.fixture.control_paths.append(self.path)
            if self.path == "/control/traffic-mode?platform=macos&mode=all_plus_exclusions":
                self.fixture.safe = True
                self.fixture.pac_override = None
        self.send_response(204)
        self.end_headers()


class ProxyEnvironmentTimeoutTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        spec = importlib.util.spec_from_file_location("macos_watchdog_timeout_tested", SCRIPT)
        assert spec is not None and spec.loader is not None
        cls.module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.module)

    def test_launchctl_timeout_names_only_fixed_operation_and_budget(self) -> None:
        watchdog = object.__new__(self.module.RoutingWatchdog)
        watchdog.args = mock.Mock(launchctl="private-command")
        watchdog.command = mock.Mock(side_effect=subprocess.TimeoutExpired(
            ["private-command", "private-argument"], 3,
            output="private-output", stderr="private-stderr",
        ))
        with self.assertRaises(self.module.WatchdogError) as raised:
            watchdog.launchd_environment("NO_PROXY")
        self.assertEqual(str(raised.exception),
                         "launchd_environment_read timed out after 3 seconds")
        watchdog.command.assert_called_once_with("private-command", "getenv", "NO_PROXY", timeout=3.0)
        self.assertNotIn("private-", "".join(traceback.format_exception(
            type(raised.exception), raised.exception, raised.exception.__traceback__,
        )))

    def test_probe_timeout_keeps_ten_seconds_and_omits_child_data(self) -> None:
        watchdog = object.__new__(self.module.RoutingWatchdog)
        watchdog.args = mock.Mock(mode="fixture", proxy_env_probe="private-command",
                                 proxy_url="http://127.0.0.1:8400", proxy_env_probe_url=[])
        watchdog.exact_proxy_environment_values = mock.Mock(return_value={
            "HTTP_PROXY": "http://127.0.0.1:8400", "HTTPS_PROXY": "http://127.0.0.1:8400",
            "NO_PROXY": FIXTURE_INITIAL_NO_PROXY,
        })
        watchdog.dashboard_requests = mock.Mock(return_value=[])
        failure = subprocess.TimeoutExpired(["private-command", "private-argument"], 10,
                                            output=b"private-output", stderr=b"private-stderr")

        def expire_with_stage(*args, **kwargs):
            descriptor, = kwargs["pass_fds"]
            self.assertEqual(args[0][-2:], ["--diagnostic-fd", str(descriptor)])
            os.write(descriptor, b'{"phase":"dns_start","index":0}\n')
            raise failure

        with mock.patch.object(self.module.subprocess, "run", side_effect=expire_with_stage) as run, \
                self.assertRaises(self.module.WatchdogError) as raised:
            watchdog.verify_proxy_environment()
        self.assertEqual(str(raised.exception),
                         "proxy_environment_probe timed out after 10 seconds")
        self.assertEqual(run.call_count, 1)
        self.assertEqual(run.call_args.kwargs["timeout"], 10)
        self.assertEqual(watchdog.proxy_environment_probe_stage, {
            "probe_phase_available": True, "probe_phase_valid": True,
            "probe_phase_records": 1, "probe_phase": "dns_start", "probe_phase_index": 0,
        })
        self.assertNotIn("private-", "".join(traceback.format_exception(
            type(raised.exception), raised.exception, raised.exception.__traceback__,
        )))

        watchdog.args.mode = "production"
        with mock.patch.object(self.module.subprocess, "run", side_effect=failure) as run, \
                mock.patch.object(self.module.tempfile, "TemporaryFile") as temporary_file, \
                self.assertRaises(self.module.WatchdogError):
            watchdog.verify_proxy_environment()
        temporary_file.assert_not_called()
        self.assertNotIn("pass_fds", run.call_args.kwargs)
        self.assertNotIn("--diagnostic-fd", run.call_args.args[0])
        self.assertEqual(watchdog.proxy_environment_probe_stage, {})

    def test_probe_stage_rejects_incomplete_oversized_or_untrusted_records(self) -> None:
        watchdog = object.__new__(self.module.RoutingWatchdog)
        valid = b'{"phase":"dns_start","index":0}\n'
        invalid = [
            valid.rstrip(b"\n"), b" " * 4097,
            b'{"phase":"private-child-output"}\n',
            b'{"phase":"dns_start","index":true}\n',
            b'{"phase":"dns_start","index":4}\n',
            b'{"phase":"dns_start","url":"private-child-output"}\n',
            b'[]\n', b'\xff\n', valid * 33,
        ]
        for payload in invalid:
            with self.subTest(payload=payload[:80]):
                watchdog.capture_proxy_probe_stage(io.BytesIO(payload))
                self.assertEqual(watchdog.proxy_environment_probe_stage, {
                    "probe_phase_available": False, "probe_phase_valid": False,
                })


class ProxyEnvironmentProbeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        spec = importlib.util.spec_from_file_location("macos_proxy_env_probe_tested", PROXY_PROBE)
        if spec is None or spec.loader is None:
            raise RuntimeError("could not load macOS proxy environment probe")
        cls.probe = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.probe)

    def test_stage_diagnostic_traces_actual_dns_once_and_restores_on_failure(self) -> None:
        for failure in (False, True):
            with self.subTest(failure=failure), tempfile.TemporaryFile(mode="w+b") as stream:
                diagnostic = self.probe.StageDiagnostic(stream.fileno())
                original = mock.Mock(return_value=["private-dns-result"])
                if failure:
                    original.side_effect = OSError("private-dns-error")
                with mock.patch.object(self.probe.socket, "getaddrinfo", original):
                    try:
                        with diagnostic.trace_dns(2):
                            result = self.probe.socket.getaddrinfo("private-host", 80)
                    except OSError:
                        self.assertTrue(failure)
                    else:
                        self.assertEqual(result, ["private-dns-result"])
                    self.assertIs(self.probe.socket.getaddrinfo, original)
                original.assert_called_once_with("private-host", 80)
                stream.seek(0)
                records = [json.loads(line) for line in stream]
                self.assertEqual(records, [
                    {"phase": "dns_start", "index": 2},
                    {"phase": "dns_failed" if failure else "dns_done", "index": 2},
                ])

    def test_stage_diagnostic_requires_anonymous_private_file_and_bounded_records(self) -> None:
        with tempfile.NamedTemporaryFile() as named:
            with self.assertRaisesRegex(SystemExit, "not private and anonymous"):
                self.probe.StageDiagnostic(named.fileno())
        with tempfile.TemporaryFile(mode="w+b") as stream:
            os.fchmod(stream.fileno(), 0o644)
            with self.assertRaisesRegex(SystemExit, "not private and anonymous"):
                self.probe.StageDiagnostic(stream.fileno())
            os.fchmod(stream.fileno(), 0o600)
            diagnostic = self.probe.StageDiagnostic(stream.fileno())
            for _ in range(32):
                diagnostic.emit("started")
            before = os.fstat(stream.fileno()).st_size
            with self.assertRaisesRegex(SystemExit, "count exceeded"):
                diagnostic.emit("started")
            self.assertEqual(os.fstat(stream.fileno()).st_size, before)

    def test_production_rejects_diagnostic_descriptor_before_network(self) -> None:
        with mock.patch.object(sys, "argv", [str(PROXY_PROBE), "--mode", "production",
                                            "--diagnostic-fd", "3"]), \
                mock.patch.object(self.probe.urllib.request, "build_opener") as build, \
                self.assertRaisesRegex(SystemExit, "fixture-only"):
            self.probe.main()
        build.assert_not_called()

    def test_production_probe_uses_eight_logical_and_six_live_endpoints_without_network(self) -> None:
        environment = {
            "HTTP_PROXY": "http://127.0.0.1:8400",
            "HTTPS_PROXY": "http://127.0.0.1:8400",
            "NO_PROXY": EXPECTED_NO_PROXY,
        }
        arguments = [
            str(PROXY_PROBE), "--mode", "production", "--expected-proxy",
            "http://127.0.0.1:8400",
        ]
        for url in PRODUCTION_URLS:
            arguments.extend(("--url", url))
        output = io.StringIO()
        with (
            mock.patch.object(sys, "argv", arguments),
            mock.patch.dict(os.environ, environment, clear=True),
            mock.patch.object(self.probe, "response_status", return_value=403) as response,
            contextlib.redirect_stdout(output),
        ):
            self.probe.main()
        value = json.loads(output.getvalue())
        self.assertEqual(value["logical_direct_probe_count"], 8)
        self.assertEqual(value["live_https_response_count"], 6)
        self.assertEqual(value["boundary_probe_count"], 8)
        self.assertEqual(response.call_count, 6)
        live_hosts = {call.args[1].hostname for call in response.call_args_list}
        self.assertNotIn("cdn.chatgpt.com", live_hosts)
        self.assertNotIn("oaiusercontent.com", live_hosts)

    def test_fixture_probe_accepts_initial_policy_and_probes_only_operator_hosts(self) -> None:
        urls = [f"http://{host}/wcf-operator-no-proxy/test" for host in
                ("openai.com", "chatgpt.com", "oaistatic.com", "oaiusercontent.com")]
        arguments = [str(PROXY_PROBE), "--expected-proxy", "http://127.0.0.1:8400"]
        for url in urls:
            arguments.extend(("--url", url))
        output = io.StringIO()
        response = mock.MagicMock()
        response.__enter__.return_value = response
        response.status = 200
        response.read.return_value = b"WCF Linux browser upstream OK"
        with (
            tempfile.TemporaryFile(mode="w+b") as diagnostic,
            mock.patch.object(sys, "argv", arguments),
            mock.patch.dict(os.environ, {
                "HTTP_PROXY": "http://127.0.0.1:8400",
                "HTTPS_PROXY": "http://127.0.0.1:8400",
                "NO_PROXY": FIXTURE_INITIAL_NO_PROXY,
            }, clear=True),
            mock.patch.object(self.probe.urllib.request, "build_opener") as build,
            contextlib.redirect_stdout(output),
        ):
            arguments.extend(("--diagnostic-fd", str(diagnostic.fileno())))
            build.return_value.open.return_value = response
            self.probe.main()
            diagnostic.seek(0)
            stages = [json.loads(line) for line in diagnostic]
        value = json.loads(output.getvalue())
        self.assertEqual(value["direct_probe_count"], 4)
        self.assertEqual([call.args[0] for call in build.return_value.open.call_args_list], urls)
        self.assertEqual(build.call_args.args[0].proxies["no"], FIXTURE_INITIAL_NO_PROXY)
        self.assertEqual(stages[0], {"phase": "started"})
        self.assertEqual(stages[-1], {"phase": "complete"})
        self.assertEqual([stage["index"] for stage in stages if stage["phase"] == "http_done"],
                         [0, 1, 2, 3])
        self.assertNotIn("phase", value)

    def test_probe_rejects_wrong_phase_and_foreign_no_proxy_before_requests(self) -> None:
        fixture_urls = [f"http://{host}/wcf-operator-no-proxy/test" for host in
                        ("openai.com", "chatgpt.com", "oaistatic.com", "oaiusercontent.com")]
        cases = [
            ("fixture", EXPECTED_NO_PROXY),
            ("fixture", "*"),
            ("fixture", FIXTURE_INITIAL_NO_PROXY + ",foreign.example"),
            ("fixture", FIXTURE_INITIAL_NO_PROXY.replace("excluded-ai.test", "notexcluded-ai.test")),
            ("fixture", EXPECTED_NO_PROXY + ",excluded-ai.test,.excluded-ai.test"),
            ("production", FIXTURE_INITIAL_NO_PROXY),
        ]
        for mode, no_proxy in cases:
            with self.subTest(mode=mode, no_proxy=no_proxy):
                arguments = [str(PROXY_PROBE), "--mode", mode, "--expected-proxy",
                             "http://127.0.0.1:8400"]
                for url in PRODUCTION_URLS if mode == "production" else fixture_urls:
                    arguments.extend(("--url", url))
                with (
                    mock.patch.object(sys, "argv", arguments),
                    mock.patch.dict(os.environ, {
                        "HTTP_PROXY": "http://127.0.0.1:8400",
                        "HTTPS_PROXY": "http://127.0.0.1:8400", "NO_PROXY": no_proxy,
                    }, clear=True),
                    mock.patch.object(self.probe.urllib.request, "build_opener") as build,
                    self.assertRaisesRegex(SystemExit, "NO_PROXY readback is not exact"),
                ):
                    self.probe.main()
                build.assert_not_called()

    def test_production_probe_rejects_substituted_real_endpoint(self) -> None:
        urls = list(PRODUCTION_URLS)
        urls[-1] = "https://attacker.example/"
        with self.assertRaises(SystemExit):
            self.probe.validate_urls(urls, "production")

    def test_live_probe_is_credential_free_head_and_accepts_http_error(self) -> None:
        class RejectingOpener:
            request = None

            def open(self, request, timeout):
                self.request = request
                raise urllib.error.HTTPError(
                    request.full_url, 401, "unauthorized", {}, None
                )

        opener = RejectingOpener()
        parsed = urllib.parse.urlsplit("https://api.openai.com/v1/models")
        self.assertEqual(self.probe.response_status(opener, parsed), 401)
        self.assertEqual(opener.request.get_method(), "HEAD")
        self.assertIsNone(opener.request.data)
        headers = {name.lower(): value for name, value in opener.request.header_items()}
        self.assertNotIn("authorization", headers)
        self.assertNotIn("cookie", headers)


class ProbeTimingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        for name, path in [("watchdog", SCRIPT), ("verifier", VERIFIER)]:
            spec = importlib.util.spec_from_file_location("macos_timing_" + name, path)
            assert spec is not None and spec.loader is not None
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            setattr(cls, name, module)

    def records(self, production: bool):
        verifier = self.verifier
        contract = verifier.PRODUCTION_PROBE_CONTRACT if production else verifier.PROBE_CONTRACT
        common = {"probe_contract": contract, "direct_host_families": verifier.DIRECT_HOST_FAMILIES}
        if production:
            common["mode"] = "production"
        records = []
        def add(event, at, **fields):
            record = dict(event=event, monotonic_seconds=at, **fields)
            if production:
                record["tooling_contract"] = verifier.PRODUCTION_TOOLING_CONTRACT
            records.append(record)
        add("watchdog_started", 0, parent_pid=123, **common)
        probe = dict(common)
        if production:
            probe.update(logical_direct_probe_count=8, live_https_response_count=6,
                         boundary_probe_count=8, no_proxy_sha256=verifier.EXPECTED_NO_PROXY_SHA256,
                         unauthenticated_https_probe_verified=True, activity_absence_verified=True)
        else:
            probe.update(direct_probe_count=4, no_proxy_sha256=verifier.FIXTURE_INITIAL_NO_PROXY_SHA256)
        add("proxy_environment_probe", 1, **probe)
        add("watchdog_ready", 2, **common)
        # Synthetic replay of the observed timing, preserving the complete
        # last-safe interval; this is not a rewrite of retained native evidence.
        add("operator_safety_missing", 60.263934, reason="dashboard_unavailable",
            interval_started_monotonic_seconds=58.260252,
            probe_started_monotonic_seconds=59.260252)
        add("operator_safety_recovered", 61.905835, **common)
        completed = dict(probe_contract=contract, safe_probe_count=55, proxy_environment_probe_count=1)
        if production:
            add("production_cleanup_started", 80, reason="finish_requested")
            add("production_client_quiesced", 81, client_kind="foreground")
            add("production_cleanup_verified", 87, reason="finish_requested", client_quiesced=True,
                pac_disabled=True, environment_cleared=True, dwell_seconds=3, final_safe=True)
            completed.update(reason="production_finish_cleanup", mode="production", production_cleanup_verified=True)
        else:
            completed["reason"] = "exact_pac_no_longer_enabled"
        add("watchdog_completed", 100, **completed)
        return records

    def verify_records(self, records, production):
        text = "".join(json.dumps(record) + "\n" for record in records)
        if production:
            return self.verifier.verify_production_event_log(text, 20)
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "events.jsonl"
            path.write_text(text)
            path.chmod(0o600)
            return self.verifier.verify_event_log(path, 20)

    def test_failed_probe_latency_is_included_in_both_verifier_modes(self):
        for production in [False, True]:
            with self.subTest(production=production):
                summary = self.verify_records(self.records(production), production)
                self.assertEqual(summary["unavailability_interval_count"], 1)
                self.assertEqual(summary["max_unavailability_interval"], 3.645583)
                self.assertEqual(summary["max_unsafe_interval"], 0)

    def test_timing_boundaries_and_unproven_or_unsafe_intervals_are_rejected(self):
        for production in [False, True]:
            for case in ["report_at_20", "recover_at_20", "recover_after_20", "probe_before_anchor",
                         "probe_after_report", "nonfinite", "missing_probe_start", "unrecovered",
                         "unsafe_pac", "unknown_reason"]:
                with self.subTest(production=production, case=case):
                    records = self.records(production)
                    missing, recovered = records[3], records[4]
                    if case == "report_at_20":
                        missing["monotonic_seconds"] = 78.260252
                        recovered["monotonic_seconds"] = 79
                    elif case.startswith("recover_"):
                        recovered["monotonic_seconds"] = 78.260252 + (0.1 if case == "recover_after_20" else 0)
                    elif case == "probe_before_anchor": missing["probe_started_monotonic_seconds"] = 58
                    elif case == "probe_after_report": missing["probe_started_monotonic_seconds"] = 61
                    elif case == "nonfinite": missing["probe_started_monotonic_seconds"] = float("nan")
                    elif case == "missing_probe_start": del missing["probe_started_monotonic_seconds"]
                    elif case == "unrecovered": del records[4]
                    elif case == "unsafe_pac": missing["reason"] = "unsafe_pac"
                    elif case == "unknown_reason": missing["reason"] = "unknown"
                    with self.assertRaises(self.verifier.EvidenceError):
                        self.verify_records(records, production)

    def test_slow_inspection_keeps_original_anchor_and_remaining_deadline(self):
        watchdog = object.__new__(self.watchdog.RoutingWatchdog)
        watchdog.args = mock.Mock(timeout_seconds=20)
        watchdog.safe_probe_count = 1
        watchdog.last_safe_probe = 100
        self.assertEqual(watchdog.safety_probe_window(118, None), (100, 2))
        self.assertEqual(watchdog.safety_probe_window(119, 100), (100, 1))
        self.assertEqual(watchdog.safety_probe_window(120, None), (100, 0))
        self.assertEqual(watchdog.safety_probe_window(125, 100), (100, 0))

    def test_native_probe_cannot_restart_timeout_and_cleanup_keeps_own_budget(self):
        watchdog = object.__new__(self.watchdog.RoutingWatchdog)
        watchdog.safety_probe_deadline = 120
        watchdog.clean_subprocess_environment = lambda: {}
        with mock.patch.object(self.watchdog.time, "monotonic", return_value=119.75), mock.patch.object(self.watchdog.subprocess, "run") as run:
            watchdog.command("fake-native-command", timeout=3)
            self.assertEqual(run.call_args.kwargs["timeout"], 0.25)
        with mock.patch.object(self.watchdog.time, "monotonic", return_value=120), mock.patch.object(self.watchdog.subprocess, "run") as run:
            with self.assertRaises(self.watchdog.WatchdogError): watchdog.command("fake-native-command")
            run.assert_not_called()
        watchdog.args = mock.Mock(mode="fixture")
        watchdog.safe_log = mock.Mock()
        watchdog.evidence_failed = False
        watchdog.disable_exact_pac = lambda: watchdog.bounded_probe_timeout(3) == 3
        watchdog.clear_exact_environment = lambda: True
        watchdog.restore_fixture_safety = lambda: True
        self.assertTrue(watchdog.trip("routing_inspection_unavailable_timeout"))
        self.assertIsNone(watchdog.safety_probe_deadline)

    def test_identity_failures_keep_known_timeout_reason_only_after_deadline(self):
        watchdog = object.__new__(self.watchdog.RoutingWatchdog)
        watchdog.safety_probe_deadline = 120
        with mock.patch.object(self.watchdog.time, "monotonic", return_value=119):
            self.assertEqual(watchdog.production_identity_failure_reason("dashboard_unavailable"),
                             "production_owner_identity_lost")
        with mock.patch.object(self.watchdog.time, "monotonic", return_value=120):
            self.assertEqual(watchdog.production_identity_failure_reason("dashboard_unavailable"),
                             "dashboard_unavailable_timeout")
            self.assertEqual(watchdog.production_identity_failure_reason("routing_inspection_unavailable"),
                             "routing_inspection_unavailable_timeout")

    def run_loop_fixture(self, clock):
        watchdog = object.__new__(self.watchdog.RoutingWatchdog)
        watchdog.args = mock.Mock(mode="fixture", parent_pid=123, timeout_seconds=20, poll_seconds=1)
        watchdog.last_safe_probe = 100
        watchdog.safe_probe_count = 1
        watchdog.proxy_environment_probe_count = 1
        watchdog.observed_enabled = True
        watchdog.stop_reason = ""
        watchdog.probe_contract = self.verifier.PROBE_CONTRACT
        watchdog.active_pac_urls = [EXACT_PAC]
        watchdog.observed_network_services = ("Ethernet", "Wi-Fi", "iPhone USB")
        watchdog.manual_proxies_disabled = mock.Mock(return_value=True)
        watchdog.ensure_event_log_bound = lambda: None
        watchdog.parent_alive = lambda: True
        watchdog.finish_requested = lambda: False
        watchdog.exact_enabled_services = lambda: ["Wi-Fi"]
        watchdog.fetch_pac = mock.Mock(return_value=SAFE_PAC)
        watchdog.pac_operator_safety = mock.Mock(return_value="safe")
        watchdog.trip = mock.Mock(return_value=True)
        watchdog.mark_ready = mock.Mock()
        records = []
        watchdog.log = lambda event, **fields: records.append(dict(event=event, monotonic_seconds=clock[0], **fields))
        return watchdog, records

    def test_run_loop_refuses_slow_inspection_before_starting_a_new_probe(self):
        clock = [119.5]
        watchdog, _ = self.run_loop_fixture(clock)
        def inspect():
            clock[0] += 1
            return ["Wi-Fi"]
        watchdog.exact_enabled_services = inspect
        with mock.patch.object(self.watchdog.time, "monotonic", side_effect=lambda: clock[0]):
            self.assertEqual(watchdog.run(), 70)
        watchdog.fetch_pac.assert_not_called()
        watchdog.trip.assert_called_once_with("routing_inspection_unavailable_timeout")

    def test_fixture_restart_bounds_outage_until_verified_pac_disable(self):
        clock = [101.0]
        watchdog, records = self.run_loop_fixture(clock)
        times = iter([102, 119, 136, 137, 138])
        watchdog.exact_enabled_services = lambda: ["Wi-Fi"] if clock[0] in (101, 137) else []
        def sleep(_seconds):
            clock[0] = next(times)
        watchdog.finish_requested = lambda: clock[0] == 138
        watchdog.fetch_pac.side_effect = [urllib.error.URLError("restart"), SAFE_PAC]
        with mock.patch.object(self.watchdog.time, "monotonic", side_effect=lambda: clock[0]), \
                mock.patch.object(self.watchdog.time, "sleep", side_effect=sleep):
            self.assertEqual(watchdog.run(), 0)
        watchdog.trip.assert_not_called()
        self.assertEqual(watchdog.fetch_pac.call_count, 2)
        self.assertEqual(watchdog.safe_probe_count, 2)
        inactive = [row for row in records if row["event"] == "operator_safety_inactive"]
        self.assertEqual(inactive, [{"event": "operator_safety_inactive", "monotonic_seconds": 102,
                                    "reason": "exact_pac_no_longer_enabled"}])

    def test_fixture_inactive_route_does_not_bypass_reactivation_proof(self):
        clock = [101.0]
        watchdog, _ = self.run_loop_fixture(clock)
        watchdog.exact_enabled_services = mock.Mock(side_effect=[[], ["Wi-Fi"]])
        watchdog.pac_operator_safety.return_value = "unsafe"
        def sleep(_seconds):
            clock[0] = 102
        with mock.patch.object(self.watchdog.time, "monotonic", side_effect=lambda: clock[0]), \
                mock.patch.object(self.watchdog.time, "sleep", side_effect=sleep):
            self.assertEqual(watchdog.run(), 70)
        watchdog.trip.assert_called_once_with("unsafe_pac")

    def test_fixture_failed_inspection_after_disable_still_has_a_deadline(self):
        clock = [101.0]
        watchdog, _ = self.run_loop_fixture(clock)
        watchdog.exact_enabled_services = mock.Mock(side_effect=[[], OSError("inspection failed")])
        def sleep(_seconds):
            clock[0] = 121
        with mock.patch.object(self.watchdog.time, "monotonic", side_effect=lambda: clock[0]), \
                mock.patch.object(self.watchdog.time, "sleep", side_effect=sleep):
            self.assertEqual(watchdog.run(), 70)
        watchdog.trip.assert_called_once_with("routing_inspection_unavailable_timeout")

    def test_fixture_late_pac_disable_cannot_erase_unverified_interval(self):
        for finishing in (False, True):
            with self.subTest(finishing=finishing):
                clock = [119.0]
                watchdog, records = self.run_loop_fixture(clock)
                def inspect():
                    clock[0] = 120
                    return []
                watchdog.exact_enabled_services = inspect
                watchdog.finish_requested = lambda: finishing
                with mock.patch.object(self.watchdog.time, "monotonic", side_effect=lambda: clock[0]):
                    self.assertEqual(watchdog.run(), 70)
                watchdog.trip.assert_called_once_with("routing_inspection_unavailable_timeout")
                self.assertEqual([row["event"] for row in records], ["watchdog_started"])

    def test_fixture_verifier_accepts_only_bounded_observed_pac_disable(self):
        records = self.records(False)
        records[4] = {"event": "operator_safety_inactive", "monotonic_seconds": 61.905835,
                      "reason": "exact_pac_no_longer_enabled"}
        summary = self.verify_records(records, False)
        self.assertEqual(summary["unavailability_interval_count"], 1)
        self.assertEqual(summary["max_unavailability_interval"], 3.645583)
        for case in ("late", "unknown_reason", "no_interval"):
            with self.subTest(case=case):
                changed = [dict(record) for record in records]
                if case == "late": changed[4]["monotonic_seconds"] = 78.260252
                elif case == "unknown_reason": changed[4]["reason"] = "dashboard_unavailable"
                else: del changed[3]
                with self.assertRaises(self.verifier.EvidenceError):
                    self.verify_records(changed, False)

    def test_run_loop_never_counts_a_late_safe_result_as_recovery(self):
        clock = [119.0]
        watchdog, records = self.run_loop_fixture(clock)
        def evaluate(*args):
            clock[0] = 120
            return "safe"
        watchdog.pac_operator_safety.side_effect = evaluate
        with mock.patch.object(self.watchdog.time, "monotonic", side_effect=lambda: clock[0]):
            self.assertEqual(watchdog.run(), 70)
        watchdog.mark_ready.assert_not_called()
        self.assertFalse(any(row["event"] == "operator_safety_recovered" for row in records))
        watchdog.trip.assert_called_once_with("routing_inspection_unavailable_timeout")

    def test_run_loop_reports_failed_read_without_clipping_inspection_time(self):
        clock = [102.0]
        watchdog, records = self.run_loop_fixture(clock)
        def inspect():
            clock[0] += 1
            return ["Wi-Fi"]
        def fetch(*args):
            clock[0] += 1
            raise urllib.error.URLError("simulated timeout")
        watchdog.exact_enabled_services = inspect
        watchdog.fetch_pac.side_effect = fetch
        class StopLoop(Exception): pass
        with mock.patch.object(self.watchdog.time, "monotonic", side_effect=lambda: clock[0]), mock.patch.object(self.watchdog.time, "sleep", side_effect=StopLoop):
            with self.assertRaises(StopLoop): watchdog.run()
        missing = next(row for row in records if row["event"] == "operator_safety_missing")
        self.assertEqual(missing["interval_started_monotonic_seconds"], 100)
        self.assertEqual(missing["probe_started_monotonic_seconds"], 103)
        self.assertEqual(missing["monotonic_seconds"], 104)

    def test_initial_readiness_requires_fresh_pac_after_environment_bootstrap(self):
        for fresh_safety in ["safe", "unsafe", "unavailable"]:
            with self.subTest(fresh_safety=fresh_safety):
                clock = [100.0]
                watchdog, _ = self.run_loop_fixture(clock)
                watchdog.safe_probe_count = 0
                watchdog.proxy_environment_probe_count = 0
                def verify_environment():
                    clock[0] += 3
                    watchdog.proxy_environment_probe_count = 1
                watchdog.verify_proxy_environment = verify_environment
                watchdog.pac_operator_safety.side_effect = ["safe", fresh_safety]
                class Ready(Exception): pass
                watchdog.mark_ready.side_effect = Ready
                with mock.patch.object(self.watchdog.time, "monotonic", side_effect=lambda: clock[0]):
                    if fresh_safety == "safe":
                        with self.assertRaises(Ready): watchdog.run()
                        self.assertEqual(watchdog.last_safe_probe, 103)
                    else:
                        self.assertEqual(watchdog.run(), 70)
                        watchdog.mark_ready.assert_not_called()
                        self.assertEqual(watchdog.last_safe_probe, 100)
                self.assertEqual(watchdog.fetch_pac.call_count, 2)
                self.assertEqual(watchdog.pac_operator_safety.call_count, 2)

    def test_native_pac_probe_timeout_uses_fail_closed_cleanup(self):
        for proved in [False, True]:
            with self.subTest(proved=proved):
                clock = [119.5]
                watchdog, _ = self.run_loop_fixture(clock)
                watchdog.safe_probe_count = int(proved)
                def timeout(_remaining):
                    clock[0] = 120
                    raise subprocess.TimeoutExpired(["native-identity-probe"], 0.5)
                watchdog.active_pac_operator_safety = timeout
                with mock.patch.object(self.watchdog.time, "monotonic", side_effect=lambda: clock[0]):
                    self.assertEqual(watchdog.run(), 70)
                watchdog.trip.assert_called_once_with(
                    "dashboard_unavailable_timeout" if proved else "dashboard_unavailable_unproven")
                watchdog.mark_ready.assert_not_called()

    def test_initial_reproof_diagnostics_keep_exception_branches_and_cleanup_results(self):
        cases = [
            (OSError("PRIVATE-path"), "OSError", "os_error", "dashboard_unavailable_unproven"),
            (urllib.error.URLError("PRIVATE-url"), "URLError", "transport_error", "dashboard_unavailable_unproven"),
            (subprocess.TimeoutExpired(["PRIVATE-command"], 1, output=b"PRIVATE-output"), "TimeoutExpired", "command_timeout", "routing_inspection_unproven"),
            (UnicodeDecodeError("utf8", b"PRIVATE-response", 0, 1, "PRIVATE-reason"), "UnicodeError", "invalid_pac_text", "routing_inspection_unproven"),
            (self.watchdog.WatchdogError("active PAC safety proof deadline elapsed"), "WatchdogError", "pac_proof_deadline", "routing_inspection_unproven"),
            (self.watchdog.WatchdogError("PAC revision does not identify the served body"), "WatchdogError", "pac_revision_mismatch", "routing_inspection_unproven"),
            (self.watchdog.WatchdogError("networksetup could not inspect PRIVATE-service"), "WatchdogError", "native_pac_inspection_failed", "routing_inspection_unproven"),
            (self.watchdog.WatchdogError("PRIVATE-unrecognized"), "WatchdogError", "validation_failed", "routing_inspection_unproven"),
        ]
        for stage in ["native_services", "pac_proof"]:
            for error, error_type, category, trip_reason in cases:
                for cleanup_ok in [True, False]:
                    with self.subTest(stage=stage, error_type=error_type, category=category, cleanup_ok=cleanup_ok):
                        clock = [100.0]
                        watchdog, records = self.run_loop_fixture(clock)
                        watchdog.safe_probe_count = watchdog.proxy_environment_probe_count = 0
                        watchdog.verify_proxy_environment = mock.Mock()
                        watchdog.trip.return_value = cleanup_ok
                        if stage == "native_services":
                            watchdog.exact_enabled_services = mock.Mock(side_effect=[["Wi-Fi"], error])
                        else:
                            watchdog.active_pac_operator_safety = mock.Mock(side_effect=["safe", error])
                        with mock.patch.object(self.watchdog.time, "monotonic", side_effect=lambda: clock[0]):
                            self.assertEqual(watchdog.run(), 70 if cleanup_ok else 71)
                        watchdog.verify_proxy_environment.assert_called_once_with()
                        watchdog.trip.assert_called_once_with(trip_reason)
                        watchdog.mark_ready.assert_not_called()
                        self.assertEqual(watchdog.last_safe_probe, 100)
                        self.assertEqual(watchdog.safe_probe_count, 0)
                        diagnostics = [row for row in records if row["event"] == "initial_routing_proof_failed"]
                        self.assertEqual(diagnostics, [{"event": "initial_routing_proof_failed", "monotonic_seconds": 100.0,
                                                       "stage": stage, "error_type": error_type, "failure_category": category}])
                        self.assertNotIn("PRIVATE-", json.dumps(records))

    def test_initial_reproof_records_native_service_identity_change(self):
        watchdog, records = self.run_loop_fixture([100.0])
        watchdog.safe_probe_count = watchdog.proxy_environment_probe_count = 0
        watchdog.verify_proxy_environment = mock.Mock()
        watchdog.exact_enabled_services = mock.Mock(side_effect=[["Wi-Fi"], ["PRIVATE-other-service"]])
        with mock.patch.object(self.watchdog.time, "monotonic", return_value=100):
            self.assertEqual(watchdog.run(), 70)
        watchdog.trip.assert_called_once_with("routing_inspection_unproven")
        self.assertEqual(watchdog.fetch_pac.call_count, 1)
        self.assertEqual(records[-1]["stage"], "native_services")
        self.assertEqual(records[-1]["failure_category"], "native_services_changed")
        self.assertNotIn("PRIVATE-", json.dumps(records))
        watchdog.mark_ready.assert_not_called()

    def test_initial_reproof_allows_sequential_fixture_activation_with_fresh_proofs(self):
        watchdog, _ = self.run_loop_fixture([100.0])
        watchdog.safe_probe_count = watchdog.proxy_environment_probe_count = 0
        watchdog.verify_proxy_environment = mock.Mock()
        watchdog.exact_enabled_services = mock.Mock(side_effect=[
            ["Ethernet"], ["Ethernet", "Wi-Fi"],
            ["Ethernet", "Wi-Fi", "iPhone USB"],
            ["Ethernet", "Wi-Fi", "iPhone USB"],
        ])
        class Ready(Exception): pass
        watchdog.mark_ready.side_effect = Ready
        with mock.patch.object(self.watchdog.time, "monotonic", return_value=100):
            with self.assertRaises(Ready): watchdog.run()
        self.assertEqual(watchdog.fetch_pac.call_count, 3)
        self.assertEqual(watchdog.safe_probe_count, 1)
        self.assertEqual(watchdog.manual_proxies_disabled.call_count, 2)
        watchdog.trip.assert_not_called()

    def test_initial_activation_rejects_removed_reordered_or_unknown_services(self):
        for current in [["Wi-Fi"], ["Wi-Fi", "Ethernet"], ["Ethernet", "Wi-Fi", "foreign"]]:
            with self.subTest(current=current):
                watchdog, _ = self.run_loop_fixture([100.0])
                with self.assertRaises(self.watchdog.WatchdogError):
                    watchdog.validate_initial_service_transition(
                        ["Ethernet", "Wi-Fi"], current, watchdog.observed_network_services)
        watchdog, _ = self.run_loop_fixture([100.0])
        with self.assertRaises(self.watchdog.WatchdogError):
            watchdog.validate_initial_service_transition(["Wi-Fi"], ["Wi-Fi"], ("Wi-Fi",))
        watchdog.args.mode = "production"
        with self.assertRaises(self.watchdog.WatchdogError):
            watchdog.validate_initial_service_transition(
                ["Ethernet"], ["Ethernet", "Wi-Fi"], watchdog.observed_network_services)
        watchdog.args.mode = "fixture"
        watchdog.manual_proxies_disabled.return_value = False
        with self.assertRaises(self.watchdog.WatchdogError):
            watchdog.validate_initial_service_transition(
                ["Ethernet"], ["Ethernet", "Wi-Fi"], watchdog.observed_network_services)

    def test_initial_activation_never_accepts_a_late_proof(self):
        clock = [100.0]
        watchdog, _ = self.run_loop_fixture(clock)
        watchdog.safe_probe_count = watchdog.proxy_environment_probe_count = 0
        watchdog.verify_proxy_environment = mock.Mock()
        # The environment proof must still run after the first PAC proof.
        calls = [0]
        def timed_proof(remaining):
            calls[0] += 1
            if calls[0] > 1:
                clock[0] += 20
            return "safe"
        watchdog.active_pac_operator_safety = timed_proof
        with mock.patch.object(self.watchdog.time, "monotonic", side_effect=lambda: clock[0]):
            self.assertEqual(watchdog.run(), 70)
        watchdog.mark_ready.assert_not_called()
        watchdog.trip.assert_called_once_with("routing_inspection_unproven")

    def test_initial_activation_rejects_unsafe_new_pac_and_final_service_loss(self):
        for failure in ["unsafe", "service_loss"]:
            with self.subTest(failure=failure):
                watchdog, _ = self.run_loop_fixture([100.0])
                watchdog.safe_probe_count = watchdog.proxy_environment_probe_count = 0
                watchdog.verify_proxy_environment = mock.Mock()
                watchdog.exact_enabled_services = mock.Mock(side_effect=[
                    ["Ethernet"], ["Ethernet", "Wi-Fi"], ["Wi-Fi"],
                ])
                watchdog.pac_operator_safety.side_effect = ["safe", "unsafe" if failure == "unsafe" else "safe"]
                with mock.patch.object(self.watchdog.time, "monotonic", return_value=100):
                    self.assertEqual(watchdog.run(), 70)
                watchdog.mark_ready.assert_not_called()
                watchdog.trip.assert_called_once_with(
                    "unsafe_pac" if failure == "unsafe" else "routing_inspection_unproven")

    def test_initial_reproof_result_diagnostics_do_not_change_readiness(self):
        for fresh_safety in ["safe", "unsafe", "unavailable"]:
            with self.subTest(fresh_safety=fresh_safety):
                watchdog, records = self.run_loop_fixture([100.0])
                watchdog.safe_probe_count = watchdog.proxy_environment_probe_count = 0
                watchdog.verify_proxy_environment = mock.Mock()
                watchdog.pac_operator_safety.side_effect = ["safe", fresh_safety]
                class Ready(Exception): pass
                watchdog.mark_ready.side_effect = Ready
                with mock.patch.object(self.watchdog.time, "monotonic", return_value=100):
                    if fresh_safety == "safe":
                        with self.assertRaises(Ready): watchdog.run()
                        watchdog.trip.assert_not_called()
                    else:
                        self.assertEqual(watchdog.run(), 70)
                        watchdog.trip.assert_called_once_with("unsafe_pac" if fresh_safety == "unsafe" else "dashboard_unavailable_unproven")
                        watchdog.mark_ready.assert_not_called()
                diagnostics = [row for row in records if row["event"] == "initial_routing_proof_failed"]
                if fresh_safety == "safe":
                    self.assertEqual(diagnostics, [])
                else:
                    self.assertEqual(diagnostics[0]["stage"], "pac_proof")
                    self.assertEqual(diagnostics[0]["error_type"], "none")
                    self.assertEqual(diagnostics[0]["failure_category"], "unsafe_pac" if fresh_safety == "unsafe" else "pac_unavailable")

    def test_initial_reproof_diagnostics_cannot_log_unrecognized_text(self):
        watchdog, records = self.run_loop_fixture([100.0])
        class PrivateException(Exception): pass
        watchdog.log_initial_routing_proof_failure("PRIVATE-stage", PrivateException("PRIVATE-value"))
        watchdog.log_initial_routing_proof_failure("pac_proof", safety="PRIVATE-result")
        self.assertEqual(records[0]["stage"], "unknown")
        self.assertEqual(records[0]["error_type"], "other")
        self.assertEqual(records[1]["failure_category"], "unexpected_proof_result")
        self.assertNotIn("PRIVATE-", json.dumps(records))


class PACRevisionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        spec = importlib.util.spec_from_file_location("macos_watchdog_revision_tested", SCRIPT)
        assert spec is not None and spec.loader is not None
        cls.module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.module)

    def watchdog(self, body: str = SAFE_PAC):
        watchdog = object.__new__(self.module.RoutingWatchdog)
        watchdog.args = mock.Mock(mode="fixture", pac_url=EXACT_PAC,
                                 dashboard_url="http://127.0.0.1:18401", networksetup="fake-networksetup", sudo="fake-sudo")
        watchdog.expected_pac = self.module.canonical_pac_identity(EXACT_PAC)
        watchdog.verified_pac_versions = set()
        watchdog.active_pac_urls = []
        watchdog.safe_log = mock.Mock()
        response = mock.MagicMock(status=200)
        response.read.return_value = body.encode()
        response.__enter__.return_value = response
        watchdog.opener = mock.Mock()
        watchdog.opener.open.return_value = response
        return watchdog

    def test_revision_identity_requires_exact_canonical_query(self) -> None:
        canonical = self.module.canonical_pac_identity
        version = EXACT_PAC + "?v=" + hashlib.sha256(SAFE_PAC.encode()).hexdigest()
        self.assertEqual(canonical(version), canonical(EXACT_PAC))
        for value in [EXACT_PAC + "?", EXACT_PAC + "?v=", EXACT_PAC + "?v=" + "A" * 64,
                      version + "&other=1", version + "#", " " + version,
                      EXACT_PAC + "?v=" + "%61" * 64]:
            self.assertIsNone(canonical(value), value)

    def test_revision_body_is_verified_through_bound_dashboard_transport(self) -> None:
        watchdog = self.watchdog()
        version = EXACT_PAC + "?v=" + hashlib.sha256(SAFE_PAC.encode()).hexdigest()
        self.assertTrue(watchdog.owns_pac_url(version))
        request = watchdog.opener.open.call_args.args[0]
        self.assertEqual(request.full_url, version.replace(":8401/", ":18401/"))
        self.assertIn(version, watchdog.verified_pac_versions)
        watchdog.opener.open.side_effect = urllib.error.URLError("dashboard gone")
        self.assertTrue(watchdog.owns_pac_url(version))

    def test_unverified_dead_or_mismatched_revision_is_never_disabled(self) -> None:
        for failure in ["dead", "mismatch"]:
            watchdog = self.watchdog()
            version = EXACT_PAC + "?v=" + "a" * 64
            if failure == "dead":
                watchdog.opener.open.side_effect = urllib.error.URLError("dashboard gone")
            watchdog.services = lambda: ["Wi-Fi"]
            watchdog.pac_state = lambda service: (version, True)
            watchdog.command = mock.Mock()
            self.assertFalse(watchdog.disable_exact_pac())
            watchdog.command.assert_not_called()
            self.assertEqual(watchdog.verified_pac_versions, set())

    def test_verified_revision_cleanup_survives_dashboard_loss_and_preserves_replacement(self) -> None:
        for replace_during_failure in [False, True]:
            watchdog = self.watchdog()
            version = EXACT_PAC + "?v=" + hashlib.sha256(SAFE_PAC.encode()).hexdigest()
            self.assertTrue(watchdog.owns_pac_url(version))
            watchdog.opener.open.side_effect = urllib.error.URLError("dashboard gone")
            state = [version, True]
            watchdog.services = lambda: ["Wi-Fi"]
            watchdog.pac_state = lambda service: tuple(state)
            def mutate(*args):
                self.assertEqual(args, ("fake-networksetup", "-setautoproxystate", "Wi-Fi", "off"))
                if replace_during_failure:
                    state[0] = EXACT_PAC + "?v=" + "b" * 64
                    return mock.Mock(returncode=1)
                state[1] = False
                return mock.Mock(returncode=0)
            watchdog.command = mock.Mock(side_effect=mutate)
            self.assertTrue(watchdog.disable_exact_pac())
            self.assertEqual(watchdog.command.call_count, 1)
            self.assertEqual(state[1], replace_during_failure)


class WatchdogTests(unittest.TestCase):
    def setUp(self) -> None:
        node = shutil.which("node")
        if node is None:
            self.skipTest("Node.js is required")
        self.node = os.path.realpath(node)
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.state_path = self.root / "network-state.json"
        self.networksetup = self.root / "networksetup"
        self.launchctl = self.root / "launchctl"
        self.lsof = self.root / "lsof"
        self.ps = self.root / "ps"
        self.sudo = self.root / "sudo"
        self.proxy_env_probe = self.root / "proxy-env-probe"
        self._write_fake_commands()
        self.fixture = Fixture()
        self.fixture.state_path = self.state_path
        Handler.fixture = self.fixture
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.base_url = f"http://127.0.0.1:{self.server.server_port}"
        self.production_home = Path(os.path.realpath(self.root / "home"))
        self.production_plist = (
            self.production_home / "Library" / "LaunchAgents" /
            "ai.webcook.wcf-client.plist"
        )

    def _write_fake_commands(self) -> None:
        state_literal = repr(str(self.state_path))
        state_prelude = (
            "import fcntl, json, os, tempfile\n"
            f"path = {state_literal}\n"
            "lock_stream = open(path + '.lock', 'a+', encoding='utf-8')\n"
            "fcntl.flock(lock_stream, fcntl.LOCK_EX)\n"
            "with open(path, encoding='utf-8') as stream: state = json.load(stream)\n"
            "def save_state():\n"
            "    descriptor, temporary = tempfile.mkstemp(prefix='.network-state.', dir=os.path.dirname(path))\n"
            "    try:\n"
            "        with os.fdopen(descriptor, 'w', encoding='utf-8') as stream:\n"
            "            json.dump(state, stream)\n"
            "            stream.flush()\n"
            "            os.fsync(stream.fileno())\n"
            "        os.replace(temporary, path)\n"
            "    except BaseException:\n"
            "        try: os.unlink(temporary)\n"
            "        except FileNotFoundError: pass\n"
            "        raise\n"
        )
        self.networksetup.write_text(
            "#!/usr/bin/env python3\n"
            "import sys\n"
            + state_prelude +
            "args = sys.argv[1:]\n"
            "if args == ['-listallnetworkservices']:\n"
            "    print('An asterisk (*) denotes that a network service is disabled.')\n"
            "    for name in state['services']: print(name)\n"
            "elif len(args) == 2 and args[0] == '-getautoproxyurl':\n"
            "    item = state['services'][args[1]]\n"
            "    threshold = state.get('pac_reenable_after_disabled_inspections')\n"
            "    if (args[1] == 'Wi-Fi' and not item['enabled'] and\n"
            "            isinstance(threshold, int) and threshold > 0 and\n"
            "            not state.get('pac_reenable_fired')):\n"
            "        inspections = state.get('pac_disabled_inspections', 0) + 1\n"
            "        state['pac_disabled_inspections'] = inspections\n"
            "        if inspections >= threshold:\n"
            "            item['enabled'] = True\n"
            "            state['pac_reenable_fired'] = True\n"
            "            state.setdefault('mutations', []).append(\n"
            "                ['-setautoproxystate', args[1], 'on'])\n"
            "        save_state()\n"
            "    print('URL: ' + item['url'])\n"
            "    print('Enabled: ' + ('Yes' if item['enabled'] else 'No'))\n"
            "elif len(args) == 2 and args[0] in "
            "('-getwebproxy', '-getsecurewebproxy', '-getsocksfirewallproxy'):\n"
            "    item = state['services'][args[1]]\n"
            "    enabled = item.get('manual_proxies', {}).get(args[0], False)\n"
            "    print('Enabled: ' + ('Yes' if enabled else 'No'))\n"
            "    print('Server: ')\n"
            "    print('Port: 0')\n"
            "elif len(args) == 3 and args[0] == '-setautoproxystate':\n"
            "    item = state['services'][args[1]]\n"
            "    item['enabled'] = args[2] == 'on'\n"
            "    state.setdefault('mutations', []).append(args)\n"
            "    save_state()\n"
            "else:\n"
            "    raise SystemExit(2)\n",
            encoding="utf-8",
        )
        self.networksetup.chmod(0o755)
        self.launchctl.write_text(
            "#!/usr/bin/env python3\n"
            "import sys\n"
            + state_prelude +
            "if len(sys.argv) == 3 and sys.argv[1] == 'getenv':\n"
            "    value = state.get('environment', {}).get(sys.argv[2], '')\n"
            "    if value: print(value)\n"
            "    raise SystemExit(0 if value else 1)\n"
            "if len(sys.argv) == 4 and sys.argv[1] == 'setenv':\n"
            "    state['environment'][sys.argv[2]] = sys.argv[3]\n"
            "    save_state()\n"
            "    raise SystemExit(0)\n"
            "if len(sys.argv) == 3 and sys.argv[1] == 'unsetenv':\n"
            "    state.get('environment', {}).pop(sys.argv[2], None)\n"
            "    save_state()\n"
            "    raise SystemExit(0)\n"
            "if len(sys.argv) == 3 and sys.argv[1] == 'print':\n"
            "    if state.get('launch_agent_loaded'):\n"
            "        print('path = ' + state.get('launch_agent_path', ''))\n"
            "        program = state.get('client_executable', '')\n"
            "        if state.get('launch_agent_foreign'): program += '.foreign'\n"
            "        print('program = ' + program)\n"
            "        print('pid = ' + str(state.get('launch_agent_pid', 99999)))\n"
            "        raise SystemExit(0)\n"
            "    print('Could not find service ai.webcook.wcf-client')\n"
            "    raise SystemExit(113)\n"
            "if len(sys.argv) == 3 and sys.argv[1] == 'bootout':\n"
            "    if state.get('launch_agent_loaded'):\n"
            "        state['launch_agent_loaded'] = False\n"
            "        state.setdefault('launch_agent_mutations', []).append('bootout')\n"
            "        save_state()\n"
            "        raise SystemExit(0)\n"
            "    raise SystemExit(113)\n"
            "raise SystemExit(2)\n",
            encoding="utf-8",
        )
        self.launchctl.chmod(0o755)
        self.lsof.write_text(
            "#!/usr/bin/env python3\n"
            "import sys\n"
            + state_prelude +
            "args = sys.argv[1:]\n"
            "if '-d' in args and 'txt' in args and '-p' in args:\n"
            "    pid = int(args[args.index('-p') + 1])\n"
            "    if pid == state.get('client_pid'):\n"
            "        print('p' + str(pid))\n"
            "        print('n' + state.get('client_executable', ''))\n"
            "        raise SystemExit(0)\n"
            "    raise SystemExit(1)\n"
            "if any(value.startswith('-iTCP:') for value in args):\n"
            "    port = next(value for value in args if value.startswith('-iTCP:'))\n"
            "    pid = (state.get('proxy_listener_pid', 0) if port == '-iTCP:8400' "
            "else state.get('listener_pid', 0))\n"
            "    if pid:\n"
            "        print(pid)\n"
            "        raise SystemExit(0)\n"
            "    raise SystemExit(1)\n"
            "raise SystemExit(2)\n",
            encoding="utf-8",
        )
        self.lsof.chmod(0o755)
        self.ps.write_text(
            "#!/usr/bin/env python3\n"
            "import os, subprocess, sys\n"
            + state_prelude +
            "args = sys.argv[1:]\n"
            "pid = int(args[args.index('-p') + 1]) if '-p' in args else 0\n"
            "if pid != state.get('client_pid') or not state.get('process_present'):\n"
            "    raise SystemExit(1)\n"
            "actual = subprocess.run(['/bin/ps', '-p', str(pid), '-o', 'state='], "
            "text=True, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)\n"
            "if actual.returncode != 0:\n"
            "    raise SystemExit(1)\n"
            "actual_state = actual.stdout.strip()\n"
            "reported_state = actual_state if actual_state.upper().startswith('Z') else state.get('process_state', 'S')\n"
            "print(str(state.get('process_uid', os.geteuid())) + ' ' + reported_state + ' ' + "
            "state.get('process_start', 'Mon Jul 20 12:00:00 2026'))\n",
            encoding="utf-8",
        )
        self.ps.chmod(0o755)
        self.sudo.write_text(
            "#!/bin/sh\n"
            "[ \"${1:-}\" = -n ] && shift\n"
            "exec \"$@\"\n",
            encoding="utf-8",
        )
        self.sudo.chmod(0o755)
        self.proxy_env_probe.write_text(
            "#!/usr/bin/env python3\n"
            "import json, os, sys, urllib.request\n"
            + state_prelude +
            "production = '--mode' in sys.argv and sys.argv[sys.argv.index('--mode') + 1] == 'production'\n"
            f"expected_no_proxy = {EXPECTED_NO_PROXY!r} if production else {FIXTURE_INITIAL_NO_PROXY!r}\n"
            "if os.environ.get('HTTP_PROXY') != 'http://127.0.0.1:8400': raise SystemExit(2)\n"
            "if os.environ.get('HTTPS_PROXY') != 'http://127.0.0.1:8400': raise SystemExit(3)\n"
            "if os.environ.get('NO_PROXY') != expected_no_proxy: raise SystemExit(4)\n"
            "urls = [sys.argv[index + 1] for index, value in enumerate(sys.argv[:-1]) if value == '--url']\n"
            "expected_urls = ['https://openai.com/', 'https://api.openai.com/v1/models', "
            "'https://chatgpt.com/', 'https://cdn.chatgpt.com/', 'https://oaistatic.com/', "
            "'https://cdn.oaistatic.com/', 'https://oaiusercontent.com/', "
            "'https://files.oaiusercontent.com/']\n"
            "if production and urls != expected_urls: raise SystemExit(5)\n"
            "if not production and len(urls) != 4: raise SystemExit(6)\n"
            "proxies = urllib.request.getproxies_environment()\n"
            "hosts = ['openai.com', 'api.openai.com', 'chatgpt.com', 'cdn.chatgpt.com', "
            "'oaistatic.com', 'cdn.oaistatic.com', 'oaiusercontent.com', 'files.oaiusercontent.com']\n"
            "if production and not all(urllib.request.proxy_bypass_environment(host, proxies) for host in hosts): raise SystemExit(7)\n"
            "if production and any(urllib.request.proxy_bypass_environment(host, proxies) for family in "
            "['openai.com','chatgpt.com','oaistatic.com','oaiusercontent.com'] for host in ('not'+family, family+'.invalid')): raise SystemExit(8)\n"
            "state['production_probe_ran'] = production\n"
            "save_state()\n"
            "result = {'ok': True, "
            "'families': ['openai.com', 'chatgpt.com', 'oaistatic.com', 'oaiusercontent.com'], "
            "'proxy_bypass_environment_verified': True}\n"
            "if production: result.update({'mode': 'production', 'boundary_probe_count': 8, "
            "'logical_direct_probe_count': 8, 'live_https_response_count': 6, "
            "'unauthenticated_https_probe_verified': True})\n"
            "else: result['direct_probe_count'] = 4\n"
            "print(json.dumps(result, separators=(',', ':'), sort_keys=True))\n",
            encoding="utf-8",
        )
        self.proxy_env_probe.chmod(0o755)

    def reset_network(self) -> None:
        self.expected_no_proxy = FIXTURE_INITIAL_NO_PROXY
        self.state_path.write_text(
            json.dumps(
                {
                    "services": {
                        "Wi-Fi": {"url": EXACT_PAC, "enabled": True},
                        "Corporate VPN": {"url": FOREIGN_PAC, "enabled": True},
                    },
                    "mutations": [],
                    "launch_agent_loaded": False,
                    "launch_agent_foreign": False,
                    "launch_agent_path": "",
                    "launch_agent_pid": 99999,
                    "launch_agent_mutations": [],
                    "client_pid": 0,
                    "client_executable": "",
                    "listener_pid": 0,
                    "proxy_listener_pid": 0,
                    "process_present": False,
                    "process_uid": os.geteuid(),
                    "process_state": "S",
                    "process_start": "Mon Jul 20 12:00:00 2026",
                    "production_probe_ran": False,
                    "production_probe_leak": False,
                    "environment": {
                        "HTTP_PROXY": "http://127.0.0.1:8400",
                        "HTTPS_PROXY": "http://127.0.0.1:8400",
                        "NO_PROXY": FIXTURE_INITIAL_NO_PROXY,
                        "NODE_EXTRA_CA_CERTS": str(self.root / "ca" / "wfca.crt"),
                    },
                }
            ),
            encoding="utf-8",
        )
        with self.fixture.lock:
            self.fixture.control_paths.clear()
            self.fixture.dashboard_available = True
            self.fixture.safe = True
            self.fixture.pac_override = None
            self.fixture.pac_snapshots.clear()
            self.fixture.shutdown_refused = False
            self.fixture.shutdown_requests = 0

    def command(
        self, name: str, parent_pid: int, timeout: float = 0.5
    ) -> tuple[list[str], Path, Path, Path]:
        event_log = self.root / f"{name}.jsonl"
        ready_file = self.root / f"{name}.ready"
        finish_file = self.root / f"{name}.finish"
        return (
            [
                sys.executable,
                str(SCRIPT),
                "--parent-pid",
                str(parent_pid),
                "--dashboard-url",
                self.base_url,
                "--gateway-url",
                self.base_url,
                "--pac-url",
                EXACT_PAC,
                "--proxy-url",
                "http://127.0.0.1:8400",
                "--node-ca-path",
                str(self.root / "ca" / "wfca.crt"),
                "--event-log",
                str(event_log),
                "--ready-file",
                str(ready_file),
                "--finish-file",
                str(finish_file),
                "--timeout-seconds",
                str(timeout),
                "--poll-seconds",
                "0.05",
                "--networksetup",
                str(self.networksetup),
                "--launchctl",
                str(self.launchctl),
                "--sudo",
                str(self.sudo),
                "--node",
                self.node,
                "--proxy-env-probe",
                str(self.proxy_env_probe),
                "--proxy-env-probe-url",
                "http://wcf-operator-probe.openai.com/wcf-operator-no-proxy/openai",
                "--proxy-env-probe-url",
                "http://wcf-operator-probe.chatgpt.com/wcf-operator-no-proxy/chatgpt",
                "--proxy-env-probe-url",
                "http://wcf-operator-probe.oaistatic.com/wcf-operator-no-proxy/oaistatic",
                "--proxy-env-probe-url",
                "http://wcf-operator-probe.oaiusercontent.com/wcf-operator-no-proxy/oaiusercontent",
            ],
            event_log,
            ready_file,
            finish_file,
        )

    def start_production_client(self) -> subprocess.Popen[bytes]:
        self.expected_no_proxy = EXPECTED_NO_PROXY
        client = subprocess.Popen([
            "/usr/bin/python3",
            "-c",
            "import time; time.sleep(60)",
        ])
        self.addCleanup(self.stop_process, client)
        self.fixture.production_client_pid = client.pid
        self.production_plist.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        self.production_plist.write_text(
            f"""<?xml version="1.0" encoding="UTF-8"?>
<!-- Managed by WebCook Firewall. Do not edit. -->
<plist version="1.0"><dict>
<key>Label</key><string>ai.webcook.wcf-client</string>
<key>ProgramArguments</key><array><string>/usr/bin/python3</string></array>
<key>EnvironmentVariables</key><dict><key>WCF_BACKGROUND_SERVICE</key><string>1</string></dict>
<key>ProcessType</key><string>Background</string>
<key>RunAtLoad</key><true/><key>KeepAlive</key><true/>
<key>ThrottleInterval</key><integer>30</integer>
<key>Umask</key><integer>63</integer>
<key>StandardOutPath</key><string>{self.production_home}/.wcf/logs/wcf-client.log</string>
<key>StandardErrorPath</key><string>{self.production_home}/.wcf/logs/wcf-client.err</string>
</dict></plist>
""",
            encoding="utf-8",
        )
        self.production_plist.chmod(0o600)
        state = self.state()
        state["environment"]["NO_PROXY"] = EXPECTED_NO_PROXY
        state.update({
            "client_pid": client.pid,
            "client_executable": "/usr/bin/python3",
            "listener_pid": client.pid,
            "proxy_listener_pid": client.pid,
            "process_present": True,
            "launch_agent_path": str(self.production_plist),
        })
        self.state_path.write_text(json.dumps(state), encoding="utf-8")
        return client

    def production_command(
        self, name: str, parent_pid: int, client_pid: int, timeout: float = 2.0,
        cleanup_dwell: float = 0.3,
    ) -> tuple[list[str], Path, Path, Path, dict[str, str]]:
        # The production-path subprocess doubles perform real identity reads;
        # their normal observation budget includes that work, unlike cleanup dwell.
        event_log = self.root / f"{name}.jsonl"
        ready_file = self.root / f"{name}.ready"
        finish_file = self.root / f"{name}.finish"
        command = [
            sys.executable,
            str(SCRIPT),
            "--mode", "production",
            "--parent-pid", str(parent_pid),
            "--dashboard-url", self.base_url,
            "--pac-url", EXACT_PAC,
            "--proxy-url", "http://127.0.0.1:8400",
            "--node-ca-path", str(self.root / "ca" / "wfca.crt"),
            "--event-log", str(event_log),
            "--ready-file", str(ready_file),
            "--finish-file", str(finish_file),
            "--timeout-seconds", str(timeout),
            "--poll-seconds", "0.05",
            "--cleanup-dwell-seconds", str(cleanup_dwell),
            "--client-stop-seconds", "2",
            "--client-pid", str(client_pid),
            "--client-executable", "/usr/bin/python3",
            "--expected-client-version", "test",
            "--launch-agent-plist", str(self.production_plist),
            "--networksetup", str(self.networksetup),
            "--launchctl", str(self.launchctl),
            "--sudo", str(self.sudo),
            "--node", self.node,
            "--ps", str(self.ps),
            "--lsof", str(self.lsof),
            "--proxy-env-probe", str(self.proxy_env_probe),
        ]
        for url in PRODUCTION_URLS:
            command.extend(("--proxy-env-probe-url", url))
        environment = os.environ.copy()
        environment["HOME"] = str(self.production_home)
        environment["WCF_WATCHDOG_TEST_TOOLS"] = "1"
        return command, event_log, ready_file, finish_file, environment

    def request_finish(self, path: Path) -> None:
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(b"finish\n")

    def state(self) -> dict[str, object]:
        return json.loads(self.state_path.read_text(encoding="utf-8"))

    def events(self, path: Path) -> list[dict[str, object]]:
        return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]

    def event_seen(self, path: Path, event: str) -> bool:
        try:
            return any(item.get("event") == event for item in self.events(path))
        except (FileNotFoundError, json.JSONDecodeError):
            return False

    def verify(
        self, event_log: Path, summary: Path, maximum: float = 20.0, mode: str = "fixture",
        allow_unqualified_test_tools: bool = True,
    ) -> subprocess.CompletedProcess[bytes]:
        command = [
                sys.executable,
                str(VERIFIER),
                "--event-log", str(event_log),
                "--summary", str(summary),
                "--max-unsafe-seconds", str(maximum),
        ]
        if mode != "fixture":
            command.extend(("--mode", mode))
        if mode == "production" and allow_unqualified_test_tools:
            command.append("--allow-unqualified-test-tools")
        return subprocess.run(
            command,
            check=False,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )

    def wait_for(self, predicate, timeout: float = 3.0) -> None:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if predicate():
                return
            time.sleep(0.02)
        self.fail("timed out waiting for watchdog state")

    def wait_for_watchdog_ready(
        self,
        process: subprocess.Popen[bytes],
        ready_file: Path,
        timeout: float = 20.0,
    ) -> None:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if ready_file.exists():
                return
            returncode = process.poll()
            if returncode is not None:
                self.fail(
                    f"watchdog exited with status {returncode} before becoming ready"
                )
            time.sleep(0.02)
        self.fail(
            f"timed out after {timeout:g}s waiting for a running watchdog "
            f"to create {ready_file.name}"
        )

    def stop_process(self, process: subprocess.Popen[bytes]) -> None:
        if process.poll() is None:
            process.kill()
        process.wait(timeout=2)

    def assert_only_exact_pac_disabled(self) -> None:
        services = self.state()["services"]
        self.assertFalse(services["Wi-Fi"]["enabled"])
        self.assertTrue(services["Corporate VPN"]["enabled"])
        self.assertEqual(services["Corporate VPN"]["url"], FOREIGN_PAC)
        self.assertEqual(self.state()["mutations"], [["-setautoproxystate", "Wi-Fi", "off"]])
        environment = self.state()["environment"]
        self.assertNotEqual(environment.get("HTTP_PROXY"), "http://127.0.0.1:8400")
        self.assertNotEqual(environment.get("HTTPS_PROXY"), "http://127.0.0.1:8400")
        self.assertNotEqual(environment.get("NO_PROXY"), self.expected_no_proxy)
        self.assertNotEqual(
            environment.get("NODE_EXTRA_CA_CERTS"), str(self.root / "ca" / "wfca.crt")
        )

    def assert_fixture_restore_requested(self) -> None:
        with self.fixture.lock:
            paths = list(self.fixture.control_paths)
        self.assertEqual(
            paths[:2],
            [
                "/control/traffic-exclusions?platform=macos&stage=initial",
                "/control/traffic-mode?platform=macos&mode=all_plus_exclusions",
            ],
        )

    def test_unsafe_pac_is_disabled_immediately_and_foreign_pac_is_untouched(self) -> None:
        self.reset_network()
        with self.fixture.lock:
            self.fixture.safe = False
        command, event_log, _, _ = self.command("unsafe", os.getpid(), timeout=10.0)
        started = time.monotonic()
        completed = subprocess.run(command, check=False, timeout=8)
        elapsed = time.monotonic() - started
        self.assertEqual(completed.returncode, 70)
        self.assertLess(elapsed, 5.0)
        self.assert_only_exact_pac_disabled()
        self.assert_fixture_restore_requested()
        events = self.events(event_log)
        self.assertFalse(any(item["event"] == "operator_safety_missing" for item in events))
        trips = [item for item in events if item["event"] == "watchdog_tripped"]
        self.assertEqual([item["reason"] for item in trips], ["unsafe_pac"])

    def test_clean_shutdown_emits_sanitized_four_family_evidence(self) -> None:
        self.reset_network()
        command, event_log, ready_file, finish_file = self.command("clean", os.getpid())
        watchdog = subprocess.Popen(command)
        self.addCleanup(self.stop_process, watchdog)
        self.wait_for_watchdog_ready(watchdog, ready_file)
        subprocess.run(
            [str(self.networksetup), "-setautoproxystate", "Wi-Fi", "off"],
            check=True,
        )
        self.request_finish(finish_file)
        self.assertEqual(watchdog.wait(timeout=3), 0)

        summary_path = self.root / "clean-summary.json"
        verified = self.verify(event_log, summary_path)
        self.assertEqual(verified.returncode, 0, verified.stderr.decode())
        summary = json.loads(summary_path.read_text(encoding="utf-8"))
        self.assertIs(summary["watchdog_verified"], True)
        self.assertEqual(
            summary["event_log_sha256"], hashlib.sha256(event_log.read_bytes()).hexdigest()
        )
        self.assertEqual(summary["max_unsafe_interval"], 0)
        self.assertGreaterEqual(summary["safe_probe_count"], 1)
        self.assertIs(summary["proxy_environment_verified"], True)
        self.assertEqual(summary["proxy_environment_probe_count"], 1)
        self.assertEqual(
            summary["direct_host_families"],
            ["openai.com", "chatgpt.com", "oaistatic.com", "oaiusercontent.com"],
        )
        self.assertNotIn("proxy.pac", summary_path.read_text(encoding="utf-8"))
        self.assertNotIn(EXACT_PAC, event_log.read_text(encoding="utf-8"))

        records = self.events(event_log)
        recovered_at = records[-1]["monotonic_seconds"]
        records[-1:-1] = [
            {
                "event": "operator_safety_missing",
                "monotonic_seconds": recovered_at,
                "reason": "unsafe_pac",
                "interval_started_monotonic_seconds": recovered_at,
                "probe_started_monotonic_seconds": recovered_at,
            },
            {
                "event": "operator_safety_recovered",
                "monotonic_seconds": recovered_at,
                "probe_contract": "openai_chatgpt_direct_v1",
                "direct_host_families": [
                    "openai.com", "chatgpt.com", "oaistatic.com", "oaiusercontent.com"
                ],
            },
        ]
        tampered_log = self.root / "recovered-unsafe-pac.jsonl"
        tampered_log.write_text(
            "".join(json.dumps(record, separators=(",", ":")) + "\n" for record in records),
            encoding="utf-8",
        )
        tampered_log.chmod(0o600)
        rejected_summary = self.root / "recovered-unsafe-pac-summary.json"
        rejected = self.verify(tampered_log, rejected_summary)
        self.assertNotEqual(rejected.returncode, 0)
        self.assertFalse(rejected_summary.exists())

    def test_production_rejects_and_preserves_fixture_initial_no_proxy(self) -> None:
        self.reset_network()
        client = self.start_production_client()
        subprocess.run([str(self.launchctl), "setenv", "NO_PROXY", FIXTURE_INITIAL_NO_PROXY], check=True)
        command, event_log, ready_file, _, environment = self.production_command(
            "production-fixture-env", os.getpid(), client.pid
        )
        completed = subprocess.run(command, env=environment, check=False, timeout=8)
        self.assertEqual(completed.returncode, 70)
        self.assertFalse(ready_file.exists())
        self.assertIsNotNone(client.poll())
        self.assert_only_exact_pac_disabled()
        self.assertEqual(self.state()["environment"]["NO_PROXY"], FIXTURE_INITIAL_NO_PROXY)
        self.assertFalse(any(item["event"] == "proxy_environment_probe" for item in self.events(event_log)))

    def test_fixture_startup_rejects_wrong_stage_and_foreign_no_proxy(self) -> None:
        for index, no_proxy in enumerate((
            EXPECTED_NO_PROXY, "*", FIXTURE_INITIAL_NO_PROXY + ",foreign.example",
            FIXTURE_INITIAL_NO_PROXY.replace("openai.com", "openai.com.invalid"),
        )):
            with self.subTest(no_proxy=no_proxy):
                self.reset_network()
                subprocess.run([str(self.launchctl), "setenv", "NO_PROXY", no_proxy], check=True)
                command, event_log, ready_file, _ = self.command(f"wrong-stage-{index}", os.getpid())
                completed = subprocess.run(command, check=False, timeout=8)
                self.assertEqual(completed.returncode, 70)
                self.assertFalse(ready_file.exists())
                self.assertEqual(self.state()["environment"].get("NO_PROXY"), no_proxy)
                self.assert_only_exact_pac_disabled()
                events = self.events(event_log)
                self.assertFalse(any(item["event"] == "proxy_environment_probe" for item in events))
                self.assertEqual([item["reason"] for item in events if item["event"] == "watchdog_tripped"],
                                 ["unsafe_proxy_environment"])
                failures = [item for item in events if item["event"] == "proxy_environment_failed"]
                self.assertEqual(len(failures), 1)
                self.assertEqual(failures[0]["error_type"], "WatchdogError")
                self.assertEqual(failures[0]["detail"],
                                 "launchd NO_PROXY does not match the exact startup exclusion policy")
                self.assertNotIn(no_proxy, failures[0]["detail"])

    def test_fixture_probe_failure_retains_exit_status_without_child_output(self) -> None:
        self.reset_network()
        self.proxy_env_probe.write_text(
            "#!/usr/bin/env python3\nimport sys\n"
            "print('private-probe-output')\n"
            "print('private-probe-error', file=sys.stderr)\nraise SystemExit(23)\n",
            encoding="utf-8",
        )
        command, event_log, ready_file, _ = self.command("failed-probe", os.getpid())
        completed = subprocess.run(command, check=False, timeout=8, capture_output=True)
        self.assertEqual(completed.returncode, 70)
        self.assertFalse(ready_file.exists())
        self.assert_only_exact_pac_disabled()
        failures = [item for item in self.events(event_log)
                    if item["event"] == "proxy_environment_failed"]
        self.assertEqual(len(failures), 1)
        self.assertEqual(failures[0]["detail"], "proxy-environment probe exited with status 23")
        self.assertNotIn("private-probe-", event_log.read_text(encoding="utf-8"))
        self.assertNotIn(b"private-probe-", completed.stdout + completed.stderr)

    def test_fixture_policy_phases_do_not_revalidate_startup_environment(self) -> None:
        self.reset_network()
        command, event_log, ready_file, finish_file = self.command("policy-phases", os.getpid())
        watchdog = subprocess.Popen(command)
        self.addCleanup(self.stop_process, watchdog)
        self.wait_for_watchdog_ready(watchdog, ready_file)
        # Replacement and removal both retain the four operator host exclusions.
        for stage in ("replacement", "removed", "initial"):
            no_proxy = FIXTURE_INITIAL_NO_PROXY if stage == "initial" else EXPECTED_NO_PROXY
            subprocess.run([str(self.launchctl), "setenv", "NO_PROXY", no_proxy], check=True)
            reads = self.fixture.pac_reads
            self.wait_for(lambda: self.fixture.pac_reads >= reads + 2, timeout=8)
            self.assertIsNone(watchdog.poll(), stage)
        subprocess.run([str(self.networksetup), "-setautoproxystate", "Wi-Fi", "off"], check=True)
        self.request_finish(finish_file)
        self.assertEqual(watchdog.wait(timeout=3), 0)
        self.assertEqual(self.state()["environment"]["NO_PROXY"], FIXTURE_INITIAL_NO_PROXY)
        records = self.events(event_log)
        probes = [item for item in records if item["event"] == "proxy_environment_probe"]
        self.assertEqual(len(probes), 1)
        self.assertEqual(probes[0]["no_proxy_sha256"],
                         hashlib.sha256(FIXTURE_INITIAL_NO_PROXY.encode("ascii")).hexdigest())
        self.assertEqual(probes[0]["direct_probe_count"], 4)
        verified = self.verify(event_log, self.root / "policy-phases-summary.json")
        self.assertEqual(verified.returncode, 0, verified.stderr.decode())
        # Evidence from the later phase, or an arbitrary identity, cannot qualify startup.
        for index, no_proxy in enumerate((EXPECTED_NO_PROXY, "foreign.example")):
            probes[0]["no_proxy_sha256"] = hashlib.sha256(no_proxy.encode("ascii")).hexdigest()
            invalid = self.root / f"wrong-phase-evidence-{index}.jsonl"
            invalid.write_text("".join(json.dumps(row) + "\n" for row in records), encoding="utf-8")
            invalid.chmod(0o600)
            rejected = self.verify(invalid, self.root / f"wrong-phase-summary-{index}.json")
            self.assertNotEqual(rejected.returncode, 0)
            self.assertIn(b"NO_PROXY identity is invalid", rejected.stderr)

    def test_fixture_failure_preserves_later_phase_environment_for_owner_cleanup(self) -> None:
        self.reset_network()
        command, event_log, ready_file, _ = self.command("phase-failure", os.getpid())
        watchdog = subprocess.Popen(command)
        self.addCleanup(self.stop_process, watchdog)
        self.wait_for_watchdog_ready(watchdog, ready_file)
        subprocess.run([str(self.launchctl), "setenv", "NO_PROXY", EXPECTED_NO_PROXY], check=True)
        with self.fixture.lock:
            self.fixture.safe = False
        self.assertEqual(watchdog.wait(timeout=8), 70)
        self.assert_only_exact_pac_disabled()
        self.assertEqual(self.state()["environment"]["NO_PROXY"], EXPECTED_NO_PROXY)
        self.assert_fixture_restore_requested()
        events = self.events(event_log)
        self.assertFalse(any(item["event"] == "exact_environment_cleared" and item["name"] == "NO_PROXY"
                             for item in events))
        self.assertEqual([item["reason"] for item in events if item["event"] == "watchdog_tripped"],
                         ["unsafe_pac"])

    def test_foreign_no_proxy_trips_before_ready_and_disables_exact_pac(self) -> None:
        self.reset_network()
        state = self.state()
        state["environment"]["NO_PROXY"] = "openai.com"
        self.state_path.write_text(json.dumps(state), encoding="utf-8")
        command, event_log, ready_file, _ = self.command("foreign-no-proxy", os.getpid())
        completed = subprocess.run(command, check=False, timeout=8)
        self.assertEqual(completed.returncode, 70)
        self.assertFalse(ready_file.exists())
        self.assert_only_exact_pac_disabled()
        trips = [item for item in self.events(event_log) if item["event"] == "watchdog_tripped"]
        self.assertEqual([item["reason"] for item in trips], ["unsafe_proxy_environment"])

    def test_recovered_interval_is_measured_from_conservative_start(self) -> None:
        self.reset_network()
        command, event_log, ready_file, finish_file = self.command(
            "recovered", os.getpid(), timeout=2.0
        )
        watchdog = subprocess.Popen(command)
        self.addCleanup(self.stop_process, watchdog)
        self.wait_for_watchdog_ready(watchdog, ready_file)
        self.wait_for(lambda: self.event_seen(event_log, "watchdog_ready"))
        with self.fixture.lock:
            self.fixture.dashboard_available = False
        self.wait_for(lambda: self.event_seen(event_log, "operator_safety_missing"))
        with self.fixture.lock:
            self.fixture.dashboard_available = True
        self.wait_for(lambda: self.event_seen(event_log, "operator_safety_recovered"))
        subprocess.run(
            [str(self.networksetup), "-setautoproxystate", "Wi-Fi", "off"],
            check=True,
        )
        self.request_finish(finish_file)
        self.assertEqual(watchdog.wait(timeout=3), 0)

        summary_path = self.root / "recovered-summary.json"
        verified = self.verify(event_log, summary_path, maximum=2.0)
        self.assertEqual(verified.returncode, 0, verified.stderr.decode())
        summary = json.loads(summary_path.read_text(encoding="utf-8"))
        self.assertEqual(summary["unavailability_interval_count"], 1)
        self.assertEqual(summary["max_unsafe_interval"], 0)
        self.assertGreater(summary["max_unavailability_interval"], 0)
        self.assertLess(summary["max_unavailability_interval"], 2.0)

    def test_each_direct_host_family_is_required(self) -> None:
        families = ["openai.com", "chatgpt.com", "oaistatic.com", "oaiusercontent.com"]
        for omitted in families:
            with self.subTest(omitted=omitted):
                self.reset_network()
                included = [family for family in families if family != omitted]
                conditions = " ||\n      ".join(
                    f'host == "{family}" || dnsDomainIs(host, ".{family}")'
                    for family in included
                )
                with self.fixture.lock:
                    self.fixture.pac_override = (
                        "function FindProxyForURL(url, host) {\n"
                        "  host = host.toLowerCase();\n"
                        f"  if ({conditions}) return \"DIRECT\";\n"
                        "  return \"PROXY 127.0.0.1:8400\";\n"
                        "}\n"
                    )
                command, event_log, _, _ = self.command(
                    "missing-" + omitted, os.getpid(), timeout=10.0
                )
                started = time.monotonic()
                completed = subprocess.run(command, check=False, timeout=8)
                self.assertEqual(completed.returncode, 70)
                self.assertLess(time.monotonic() - started, 5.0)
                self.assert_only_exact_pac_disabled()
                self.assertFalse(
                    any(
                        item["event"] == "operator_safety_missing"
                        for item in self.events(event_log)
                    )
                )
                summary_path = self.root / ("missing-" + omitted + "-summary.json")
                verified = self.verify(event_log, summary_path)
                self.assertNotEqual(verified.returncode, 0)
                self.assertFalse(summary_path.exists())

    def test_parent_death_disables_exact_pac_immediately(self) -> None:
        self.reset_network()
        parent = subprocess.Popen(["/bin/sleep", "30"])
        self.addCleanup(self.stop_process, parent)
        command, event_log, ready_file, _ = self.command("parent", parent.pid)
        watchdog = subprocess.Popen(command)
        self.addCleanup(self.stop_process, watchdog)
        self.wait_for_watchdog_ready(watchdog, ready_file)
        parent.terminate()
        parent.wait(timeout=2)
        self.assertEqual(watchdog.wait(timeout=5), 0)
        self.assert_only_exact_pac_disabled()
        self.assert_fixture_restore_requested()
        trips = [item for item in self.events(event_log) if item["event"] == "watchdog_tripped"]
        self.assertEqual([item["reason"] for item in trips], ["parent_exited"])

    def test_dashboard_loss_still_disables_only_exact_pac(self) -> None:
        self.reset_network()
        command, event_log, ready_file, _ = self.command("dashboard", os.getpid())
        watchdog = subprocess.Popen(command)
        self.addCleanup(self.stop_process, watchdog)
        self.wait_for_watchdog_ready(watchdog, ready_file)
        started = time.monotonic()
        with self.fixture.lock:
            self.fixture.dashboard_available = False
        self.wait_for(lambda: not self.state()["services"]["Wi-Fi"]["enabled"], timeout=2)
        self.assertLess(time.monotonic() - started, 1.5)
        self.assertEqual(watchdog.wait(timeout=8), 71)
        self.assert_only_exact_pac_disabled()
        self.assert_fixture_restore_requested()
        trips = [item for item in self.events(event_log) if item["event"] == "watchdog_tripped"]
        self.assertEqual([item["reason"] for item in trips], ["dashboard_unavailable_timeout"])

    def test_versioned_active_pac_is_checked_and_cleaned_after_dashboard_loss(self) -> None:
        self.reset_network()
        query = "v=" + hashlib.sha256(SAFE_PAC.encode()).hexdigest()
        with self.fixture.lock:
            self.fixture.pac_snapshots[query] = SAFE_PAC
        state = self.state()
        state["services"]["Wi-Fi"]["url"] = EXACT_PAC + "?" + query
        self.state_path.write_text(json.dumps(state), encoding="utf-8")
        command, _, ready_file, _ = self.command("versioned-dashboard", os.getpid())
        watchdog = subprocess.Popen(command)
        self.addCleanup(self.stop_process, watchdog)
        self.wait_for_watchdog_ready(watchdog, ready_file)
        with self.fixture.lock:
            self.fixture.dashboard_available = False
        self.wait_for(lambda: not self.state()["services"]["Wi-Fi"]["enabled"], timeout=2)
        self.assertEqual(watchdog.wait(timeout=8), 71)
        self.assert_only_exact_pac_disabled()

    def test_unsafe_version_is_rejected_even_when_base_pac_is_safe(self) -> None:
        self.reset_network()
        query = "v=" + hashlib.sha256(UNSAFE_PAC.encode()).hexdigest()
        with self.fixture.lock:
            self.fixture.pac_snapshots[query] = UNSAFE_PAC
        state = self.state()
        state["services"]["Wi-Fi"]["url"] = EXACT_PAC + "?" + query
        self.state_path.write_text(json.dumps(state), encoding="utf-8")
        command, event_log, _, _ = self.command("unsafe-version", os.getpid(), timeout=10.0)
        self.assertEqual(subprocess.run(command, check=False, timeout=8).returncode, 70)
        self.assert_only_exact_pac_disabled()
        trips = [item for item in self.events(event_log) if item["event"] == "watchdog_tripped"]
        self.assertEqual([item["reason"] for item in trips], ["unsafe_pac"])

    def test_production_finish_quiesces_client_without_fixture_restore(self) -> None:
        self.reset_network()
        client = self.start_production_client()
        command, event_log, ready_file, finish_file, environment = self.production_command(
            "production-clean", os.getpid(), client.pid, cleanup_dwell=3.0
        )
        watchdog = subprocess.Popen(command, env=environment)
        self.addCleanup(self.stop_process, watchdog)
        self.wait_for_watchdog_ready(watchdog, ready_file)
        self.request_finish(finish_file)
        self.assertEqual(watchdog.wait(timeout=12), 0)
        self.assertIsNotNone(client.poll())
        self.assert_only_exact_pac_disabled()
        with self.fixture.lock:
            self.assertEqual(self.fixture.control_paths, [])
        events = self.events(event_log)
        self.assertEqual(events[-1]["event"], "watchdog_completed")
        self.assertEqual(events[-1]["reason"], "production_finish_cleanup")
        probe = next(item for item in events if item["event"] == "proxy_environment_probe")
        self.assertEqual(probe["logical_direct_probe_count"], 8)
        self.assertEqual(probe["live_https_response_count"], 6)
        self.assertIs(probe["activity_absence_verified"], True)
        summary_path = self.root / "production-clean-summary.json"
        rejected_test_tooling = self.verify(
            event_log,
            self.root / "production-test-tools-rejected-summary.json",
            mode="production",
            allow_unqualified_test_tools=False,
        )
        self.assertNotEqual(rejected_test_tooling.returncode, 0)
        verified = self.verify(event_log, summary_path, mode="production")
        self.assertEqual(verified.returncode, 0, verified.stderr.decode())
        summary = json.loads(summary_path.read_text(encoding="utf-8"))
        self.assertEqual(
            summary["qualification_contract"],
            "macos_watchdog_test_tools_unqualified_v1",
        )
        self.assertEqual(
            summary["tooling_contract"],
            "macos_watchdog_test_tools_unqualified_v1",
        )
        self.assertEqual(summary["traffic_mode"], "all_plus_exclusions")
        self.assertIs(summary["production_cleanup_verified"], True)
        self.assertIs(summary["authenticated_finish_verified"], True)
        self.assertEqual(
            summary["event_log_sha256"], hashlib.sha256(event_log.read_bytes()).hexdigest()
        )
        self.assertEqual(summary["logical_direct_hosts"], [
            "openai.com", "api.openai.com", "chatgpt.com", "cdn.chatgpt.com",
            "oaistatic.com", "cdn.oaistatic.com", "oaiusercontent.com",
            "files.oaiusercontent.com",
        ])
        self.assertEqual(summary["live_https_response_hosts"], [
            "openai.com", "api.openai.com", "chatgpt.com", "oaistatic.com",
            "cdn.oaistatic.com", "files.oaiusercontent.com",
        ])
        self.assertEqual(summary["boundary_hosts"], [
            "notopenai.com", "openai.com.invalid", "notchatgpt.com",
            "chatgpt.com.invalid", "notoaistatic.com", "oaistatic.com.invalid",
            "notoaiusercontent.com", "oaiusercontent.com.invalid",
        ])

        wrong_mode = self.verify(
            event_log, self.root / "production-as-fixture-summary.json", mode="fixture"
        )
        self.assertNotEqual(wrong_mode.returncode, 0)
        tampered = self.events(event_log)
        next(item for item in tampered if item["event"] == "proxy_environment_probe")[
            "live_https_response_count"
        ] = 8
        tampered_log = self.root / "production-false-live-count.jsonl"
        tampered_log.write_text(
            "".join(json.dumps(item, separators=(",", ":")) + "\n" for item in tampered),
            encoding="utf-8",
        )
        tampered_log.chmod(0o600)
        rejected = self.verify(
            tampered_log, self.root / "production-false-live-count-summary.json",
            mode="production",
        )
        self.assertNotEqual(rejected.returncode, 0)

        compressed = self.events(event_log)
        cleanup_started = next(
            item for item in compressed if item["event"] == "production_cleanup_started"
        )
        client_quiesced = next(
            item for item in compressed if item["event"] == "production_client_quiesced"
        )
        cleanup_verified = next(
            item for item in compressed if item["event"] == "production_cleanup_verified"
        )
        start_timestamp = float(cleanup_started["monotonic_seconds"])
        client_quiesced["monotonic_seconds"] = start_timestamp + 0.001
        cleanup_verified["monotonic_seconds"] = start_timestamp + 0.002
        compressed_log = self.root / "production-compressed-cleanup.jsonl"
        compressed_log.write_text(
            "".join(json.dumps(item, separators=(",", ":")) + "\n" for item in compressed),
            encoding="utf-8",
        )
        compressed_log.chmod(0o600)
        compressed_result = self.verify(
            compressed_log,
            self.root / "production-compressed-cleanup-summary.json",
            mode="production",
        )
        self.assertNotEqual(compressed_result.returncode, 0)

    def test_production_exact_pac_disable_trips_and_quiesces(self) -> None:
        self.reset_network()
        client = self.start_production_client()
        command, event_log, ready_file, _, environment = self.production_command(
            "production-route-disabled", os.getpid(), client.pid
        )
        watchdog = subprocess.Popen(command, env=environment)
        self.addCleanup(self.stop_process, watchdog)
        self.wait_for_watchdog_ready(watchdog, ready_file)
        state = self.state()
        state["services"]["Wi-Fi"]["enabled"] = False
        self.state_path.write_text(json.dumps(state), encoding="utf-8")
        self.assertEqual(watchdog.wait(timeout=8), 70)
        self.assertIsNotNone(client.poll())
        self.assertFalse(self.state()["services"]["Wi-Fi"]["enabled"])
        trips = [item for item in self.events(event_log) if item["event"] == "watchdog_tripped"]
        self.assertEqual([item["reason"] for item in trips], ["production_route_identity_lost"])
        self.assertFalse(self.event_seen(event_log, "watchdog_completed"))

    def test_production_foreign_pac_replacement_is_untouched_and_unqualified(self) -> None:
        self.reset_network()
        client = self.start_production_client()
        command, event_log, ready_file, _, environment = self.production_command(
            "production-route-foreign", os.getpid(), client.pid
        )
        watchdog = subprocess.Popen(command, env=environment)
        self.addCleanup(self.stop_process, watchdog)
        self.wait_for_watchdog_ready(watchdog, ready_file)
        state = self.state()
        state["services"]["Wi-Fi"] = {"url": FOREIGN_PAC, "enabled": True}
        self.state_path.write_text(json.dumps(state), encoding="utf-8")
        self.assertEqual(watchdog.wait(timeout=8), 71)
        final = self.state()
        self.assertIsNotNone(client.poll())
        self.assertEqual(final["services"]["Wi-Fi"], {"url": FOREIGN_PAC, "enabled": True})
        self.assertEqual(final["mutations"], [])
        trips = [item for item in self.events(event_log) if item["event"] == "watchdog_tripped"]
        self.assertEqual([item["reason"] for item in trips], ["production_route_identity_lost"])
        self.assertFalse(self.event_seen(event_log, "watchdog_completed"))

    def test_production_midrun_listener_takeover_never_receives_shutdown(self) -> None:
        self.reset_network()
        client = self.start_production_client()
        command, event_log, ready_file, _, environment = self.production_command(
            "production-listener-takeover", os.getpid(), client.pid
        )
        watchdog = subprocess.Popen(command, env=environment)
        self.addCleanup(self.stop_process, watchdog)
        self.wait_for_watchdog_ready(watchdog, ready_file)
        state = self.state()
        state["listener_pid"] = client.pid + 1000
        self.state_path.write_text(json.dumps(state), encoding="utf-8")
        self.assertEqual(watchdog.wait(timeout=8), 70)
        self.assertEqual(self.fixture.shutdown_requests, 0)
        self.assertIsNotNone(client.poll())
        self.assertFalse(self.state()["services"]["Wi-Fi"]["enabled"])
        trips = [item for item in self.events(event_log) if item["event"] == "watchdog_tripped"]
        self.assertEqual([item["reason"] for item in trips], ["production_owner_identity_lost"])

    def test_production_midrun_proxy_listener_takeover_fails_closed(self) -> None:
        self.reset_network()
        client = self.start_production_client()
        command, event_log, ready_file, _, environment = self.production_command(
            "production-proxy-listener-takeover", os.getpid(), client.pid
        )
        watchdog = subprocess.Popen(command, env=environment)
        self.addCleanup(self.stop_process, watchdog)
        self.wait_for_watchdog_ready(watchdog, ready_file)
        state = self.state()
        state["proxy_listener_pid"] = client.pid + 1000
        self.state_path.write_text(json.dumps(state), encoding="utf-8")
        self.assertEqual(watchdog.wait(timeout=8), 70)
        self.assertEqual(self.fixture.shutdown_requests, 0)
        self.assertIsNotNone(client.poll())
        self.assertFalse(self.state()["services"]["Wi-Fi"]["enabled"])
        trips = [item for item in self.events(event_log) if item["event"] == "watchdog_tripped"]
        self.assertEqual([item["reason"] for item in trips], ["production_owner_identity_lost"])

    def test_production_event_log_removal_cannot_suppress_cleanup(self) -> None:
        self.reset_network()
        client = self.start_production_client()
        command, event_log, ready_file, _, environment = self.production_command(
            "production-log-removed", os.getpid(), client.pid
        )
        watchdog = subprocess.Popen(command, env=environment)
        self.addCleanup(self.stop_process, watchdog)
        self.wait_for_watchdog_ready(watchdog, ready_file)
        event_log.unlink()
        self.assertEqual(watchdog.wait(timeout=8), 71)
        final = self.state()
        self.assertIsNotNone(client.poll())
        self.assertFalse(final["services"]["Wi-Fi"]["enabled"])
        self.assertNotEqual(final["environment"].get("HTTP_PROXY"), "http://127.0.0.1:8400")
        self.assertFalse(event_log.exists())

    def test_production_manual_proxy_on_bound_service_fails_closed_without_mutation(self) -> None:
        self.reset_network()
        client = self.start_production_client()
        command, event_log, ready_file, _, environment = self.production_command(
            "production-manual-proxy", os.getpid(), client.pid
        )
        watchdog = subprocess.Popen(command, env=environment)
        self.addCleanup(self.stop_process, watchdog)
        self.wait_for_watchdog_ready(watchdog, ready_file)
        state = self.state()
        state["services"]["Wi-Fi"]["manual_proxies"] = {"-getsecurewebproxy": True}
        self.state_path.write_text(json.dumps(state), encoding="utf-8")
        self.assertEqual(watchdog.wait(timeout=8), 71)
        final = self.state()
        self.assertIsNotNone(client.poll())
        self.assertFalse(final["services"]["Wi-Fi"]["enabled"])
        self.assertIs(
            final["services"]["Wi-Fi"]["manual_proxies"]["-getsecurewebproxy"], True
        )
        trips = [item for item in self.events(event_log) if item["event"] == "watchdog_tripped"]
        self.assertEqual([item["reason"] for item in trips], ["production_owner_identity_lost"])

    def test_production_invalid_plist_startup_and_midrun_still_cleanup(self) -> None:
        for phase in ("startup", "midrun"):
            with self.subTest(phase=phase):
                self.reset_network()
                client = self.start_production_client()
                command, event_log, ready_file, _, environment = self.production_command(
                    f"production-invalid-plist-{phase}", os.getpid(), client.pid
                )
                if phase == "startup":
                    self.production_plist.write_bytes(b"not a plist")
                    completed = subprocess.run(
                        command, env=environment, check=False, timeout=8
                    )
                    self.assertEqual(completed.returncode, 70)
                else:
                    watchdog = subprocess.Popen(command, env=environment)
                    self.addCleanup(self.stop_process, watchdog)
                    self.wait_for_watchdog_ready(watchdog, ready_file)
                    self.production_plist.write_bytes(b"not a plist")
                    state = self.state()
                    state["launch_agent_loaded"] = True
                    self.state_path.write_text(json.dumps(state), encoding="utf-8")
                    self.assertEqual(watchdog.wait(timeout=8), 71)
                final = self.state()
                self.assertIsNotNone(client.poll())
                self.assertFalse(final["services"]["Wi-Fi"]["enabled"])
                self.assertFalse(self.event_seen(event_log, "watchdog_completed"))

    def test_production_unsafe_pac_trips_immediately_without_restore(self) -> None:
        self.reset_network()
        with self.fixture.lock:
            self.fixture.safe = False
        client = self.start_production_client()
        command, event_log, _, _, environment = self.production_command(
            "production-unsafe", os.getpid(), client.pid, timeout=10
        )
        started = time.monotonic()
        watchdog = subprocess.Popen(command, env=environment)
        self.addCleanup(self.stop_process, watchdog)
        self.wait_for(
            lambda: not self.state()["services"]["Wi-Fi"]["enabled"],
            timeout=5,
        )
        self.assertLess(time.monotonic() - started, 5)
        self.assertEqual(watchdog.wait(timeout=8), 70)
        self.assertIsNotNone(client.poll())
        self.assert_only_exact_pac_disabled()
        with self.fixture.lock:
            self.assertEqual(self.fixture.control_paths, [])
        trips = [item for item in self.events(event_log) if item["event"] == "watchdog_tripped"]
        self.assertEqual([item["reason"] for item in trips], ["unsafe_pac"])

    def test_production_boundary_near_miss_must_remain_proxied(self) -> None:
        self.reset_network()
        with self.fixture.lock:
            self.fixture.pac_override = "function FindProxyForURL(url, host) { return 'DIRECT'; }\n"
        client = self.start_production_client()
        command, event_log, _, _, environment = self.production_command(
            "production-boundary", os.getpid(), client.pid, timeout=10
        )
        completed = subprocess.run(command, env=environment, check=False, timeout=8)
        self.assertEqual(completed.returncode, 70)
        self.assertIsNotNone(client.poll())
        self.assertFalse(any(item["event"] == "proxy_environment_probe"
                             for item in self.events(event_log)))
        self.assert_only_exact_pac_disabled()

    def test_production_foreign_environment_is_not_erased(self) -> None:
        self.reset_network()
        client = self.start_production_client()
        state = self.state()
        foreign = {
            "HTTP_PROXY": "http://127.0.0.1:9400",
            "HTTPS_PROXY": "http://127.0.0.1:9400",
            "NO_PROXY": "foreign.example",
            "NODE_EXTRA_CA_CERTS": "/foreign/ca.pem",
            "http_proxy": "http://foreign.example:8080",
        }
        state["environment"] = dict(foreign)
        self.state_path.write_text(json.dumps(state), encoding="utf-8")
        command, event_log, _, _, environment = self.production_command(
            "production-foreign-env", os.getpid(), client.pid
        )
        completed = subprocess.run(command, env=environment, check=False, timeout=8)
        self.assertEqual(completed.returncode, 70)
        final = self.state()
        self.assertEqual(final["environment"], foreign)
        self.assertTrue(final["services"]["Corporate VPN"]["enabled"])
        self.assertEqual(final["services"]["Corporate VPN"]["url"], FOREIGN_PAC)
        self.assertFalse(final["services"]["Wi-Fi"]["enabled"])
        trips = [item for item in self.events(event_log) if item["event"] == "watchdog_tripped"]
        self.assertEqual([item["reason"] for item in trips], ["unsafe_proxy_environment"])

    def test_production_activity_leak_rejects_environment_bypass(self) -> None:
        self.reset_network()
        client = self.start_production_client()
        state = self.state()
        state["production_probe_leak"] = True
        self.state_path.write_text(json.dumps(state), encoding="utf-8")
        command, event_log, _, _, environment = self.production_command(
            "production-activity-leak", os.getpid(), client.pid
        )
        completed = subprocess.run(command, env=environment, check=False, timeout=8)
        self.assertEqual(completed.returncode, 70)
        self.assertIsNotNone(client.poll())
        trips = [item for item in self.events(event_log) if item["event"] == "watchdog_tripped"]
        self.assertEqual([item["reason"] for item in trips], ["unsafe_proxy_environment"])

    def test_production_foreign_listener_is_never_sent_shutdown(self) -> None:
        self.reset_network()
        client = self.start_production_client()
        state = self.state()
        state["listener_pid"] = client.pid + 1000
        self.state_path.write_text(json.dumps(state), encoding="utf-8")
        command, event_log, _, _, environment = self.production_command(
            "production-foreign-listener", os.getpid(), client.pid
        )
        completed = subprocess.run(command, env=environment, check=False, timeout=8)
        self.assertEqual(completed.returncode, 70)
        self.assertEqual(self.fixture.shutdown_requests, 0)
        self.assertIsNotNone(client.poll())
        self.assertFalse(self.state()["services"]["Wi-Fi"]["enabled"])
        trips = [item for item in self.events(event_log) if item["event"] == "watchdog_tripped"]
        self.assertEqual([item["reason"] for item in trips], ["client_identity_unproven"])

    def test_production_loaded_exact_launch_agent_is_booted_out_fail_closed(self) -> None:
        self.reset_network()
        client = self.start_production_client()
        state = self.state()
        state["launch_agent_loaded"] = True
        self.state_path.write_text(json.dumps(state), encoding="utf-8")
        command, _, _, _, environment = self.production_command(
            "production-loaded-agent", os.getpid(), client.pid
        )
        completed = subprocess.run(command, env=environment, check=False, timeout=8)
        self.assertEqual(completed.returncode, 70)
        final = self.state()
        self.assertFalse(final["launch_agent_loaded"])
        self.assertEqual(final["launch_agent_mutations"], ["bootout"])
        self.assertIsNotNone(client.poll())
        self.assertFalse(final["services"]["Wi-Fi"]["enabled"])

    def test_production_midrun_exact_launch_agent_is_quiesced(self) -> None:
        self.reset_network()
        client = self.start_production_client()
        command, event_log, ready_file, _, environment = self.production_command(
            "production-midrun-agent", os.getpid(), client.pid
        )
        watchdog = subprocess.Popen(command, env=environment)
        self.addCleanup(self.stop_process, watchdog)
        self.wait_for_watchdog_ready(watchdog, ready_file)
        state = self.state()
        state["launch_agent_loaded"] = True
        self.state_path.write_text(json.dumps(state), encoding="utf-8")
        self.assertEqual(watchdog.wait(timeout=8), 70)
        final = self.state()
        self.assertFalse(final["launch_agent_loaded"])
        self.assertEqual(final["launch_agent_mutations"], ["bootout"])
        self.assertIsNotNone(client.poll())
        self.assertFalse(final["services"]["Wi-Fi"]["enabled"])
        trips = [item for item in self.events(event_log) if item["event"] == "watchdog_tripped"]
        self.assertEqual([item["reason"] for item in trips], ["production_owner_identity_lost"])

    def test_production_midrun_foreign_launch_agent_is_never_touched(self) -> None:
        self.reset_network()
        client = self.start_production_client()
        command, _, ready_file, _, environment = self.production_command(
            "production-midrun-foreign-agent", os.getpid(), client.pid
        )
        watchdog = subprocess.Popen(command, env=environment)
        self.addCleanup(self.stop_process, watchdog)
        self.wait_for_watchdog_ready(watchdog, ready_file)
        state = self.state()
        state["launch_agent_loaded"] = True
        state["launch_agent_foreign"] = True
        self.state_path.write_text(json.dumps(state), encoding="utf-8")
        self.assertEqual(watchdog.wait(timeout=8), 71)
        final = self.state()
        self.assertTrue(final["launch_agent_loaded"])
        self.assertEqual(final["launch_agent_mutations"], [])
        self.assertIsNotNone(client.poll())
        self.assertFalse(final["services"]["Wi-Fi"]["enabled"])

    def test_production_foreign_launch_agent_is_untouched_and_rejected(self) -> None:
        self.reset_network()
        client = self.start_production_client()
        state = self.state()
        state["launch_agent_loaded"] = True
        state["launch_agent_foreign"] = True
        self.state_path.write_text(json.dumps(state), encoding="utf-8")
        command, _, _, _, environment = self.production_command(
            "production-foreign-agent", os.getpid(), client.pid
        )
        completed = subprocess.run(command, env=environment, check=False, timeout=8)
        self.assertEqual(completed.returncode, 71)
        final = self.state()
        self.assertTrue(final["launch_agent_loaded"])
        self.assertEqual(final["launch_agent_mutations"], [])
        self.assertIsNotNone(client.poll())
        self.assertFalse(final["services"]["Wi-Fi"]["enabled"])

    def test_production_shutdown_refusal_uses_exact_signal_but_cannot_qualify(self) -> None:
        self.reset_network()
        client = self.start_production_client()
        self.fixture.shutdown_refused = True
        command, event_log, ready_file, finish_file, environment = self.production_command(
            "production-shutdown-refused", os.getpid(), client.pid
        )
        watchdog = subprocess.Popen(command, env=environment)
        self.addCleanup(self.stop_process, watchdog)
        self.wait_for_watchdog_ready(watchdog, ready_file)
        self.request_finish(finish_file)
        self.assertEqual(watchdog.wait(timeout=8), 71)
        self.assertIsNotNone(client.poll())
        self.assertFalse(self.state()["services"]["Wi-Fi"]["enabled"])
        self.assertTrue(self.event_seen(event_log, "production_client_quiesce_failed"))
        self.assertFalse(self.event_seen(event_log, "watchdog_completed"))

    def test_production_pid_reuse_is_rejected_without_signalling_replacement(self) -> None:
        self.reset_network()
        client = self.start_production_client()
        command, event_log, ready_file, _, environment = self.production_command(
            "production-pid-reuse", os.getpid(), client.pid
        )
        watchdog = subprocess.Popen(command, env=environment)
        self.addCleanup(self.stop_process, watchdog)
        self.wait_for_watchdog_ready(watchdog, ready_file)
        state = self.state()
        state["process_start"] = "Tue Jul 21 12:00:00 2026"
        self.state_path.write_text(json.dumps(state), encoding="utf-8")
        self.assertEqual(watchdog.wait(timeout=8), 71)
        self.assertIsNone(client.poll(), "PID-reused replacement was signalled")
        self.assertFalse(self.state()["services"]["Wi-Fi"]["enabled"])
        trips = [item for item in self.events(event_log) if item["event"] == "watchdog_tripped"]
        self.assertEqual([item["reason"] for item in trips], ["production_owner_identity_lost"])

    def test_production_reapplied_route_is_removed_and_fails_closed(self) -> None:
        self.reset_network()
        client = self.start_production_client()
        state = self.state()
        state["pac_reenable_after_disabled_inspections"] = 2
        self.state_path.write_text(json.dumps(state), encoding="utf-8")
        command, _, ready_file, finish_file, environment = self.production_command(
            "production-reapplied-route", os.getpid(), client.pid
        )
        watchdog = subprocess.Popen(command, env=environment)
        self.addCleanup(self.stop_process, watchdog)
        self.wait_for_watchdog_ready(watchdog, ready_file)
        self.request_finish(finish_file)
        self.assertEqual(watchdog.wait(timeout=8), 71)
        final = self.state()
        self.assertTrue(final["pac_reenable_fired"])
        self.assertFalse(final["services"]["Wi-Fi"]["enabled"])
        self.assertIsNotNone(client.poll())
        self.assertGreaterEqual(final["mutations"].count(
            ["-setautoproxystate", "Wi-Fi", "off"]
        ), 2)

    def test_production_parent_loss_quiesces_and_cleans_without_restore(self) -> None:
        self.reset_network()
        client = self.start_production_client()
        parent = subprocess.Popen(["/bin/sleep", "30"])
        self.addCleanup(self.stop_process, parent)
        command, event_log, ready_file, _, environment = self.production_command(
            "production-parent", parent.pid, client.pid
        )
        watchdog = subprocess.Popen(command, env=environment)
        self.addCleanup(self.stop_process, watchdog)
        self.wait_for_watchdog_ready(watchdog, ready_file)
        parent.terminate()
        parent.wait(timeout=2)
        self.assertEqual(watchdog.wait(timeout=8), 0)
        self.assertIsNotNone(client.poll())
        self.assertFalse(self.state()["services"]["Wi-Fi"]["enabled"])
        with self.fixture.lock:
            self.assertEqual(self.fixture.control_paths, [])
        trips = [item for item in self.events(event_log) if item["event"] == "watchdog_tripped"]
        self.assertEqual([item["reason"] for item in trips], ["parent_exited"])

    def test_production_dashboard_unavailability_is_bounded_and_cleans(self) -> None:
        self.reset_network()
        client = self.start_production_client()
        # Native identity inspection now shares the observation deadline; leave
        # enough fixture time to reach the intended post-ready failed PAC read.
        command, event_log, ready_file, _, environment = self.production_command(
            "production-unavailable", os.getpid(), client.pid, timeout=1.0
        )
        watchdog = subprocess.Popen(command, env=environment)
        self.addCleanup(self.stop_process, watchdog)
        self.wait_for_watchdog_ready(watchdog, ready_file)
        with self.fixture.lock:
            self.fixture.dashboard_available = False
        self.assertEqual(watchdog.wait(timeout=8), 70)
        self.assertIsNotNone(client.poll())
        self.assertFalse(self.state()["services"]["Wi-Fi"]["enabled"])
        with self.fixture.lock:
            self.assertEqual(self.fixture.control_paths, [])
        trips = [item for item in self.events(event_log) if item["event"] == "watchdog_tripped"]
        self.assertEqual([item["reason"] for item in trips], ["dashboard_unavailable_timeout"])


if __name__ == "__main__":
    unittest.main()
