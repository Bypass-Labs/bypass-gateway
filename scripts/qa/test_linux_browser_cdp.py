#!/usr/bin/env python3
"""Deterministic offline tests for bounded native-browser CDP evidence."""

from __future__ import annotations

import argparse
import base64
import hashlib
import importlib.util
import json
import os
import pathlib
import stat
import struct
import sys
import tempfile
import unittest
import zlib
from typing import Any


def load_helper() -> Any:
    path = pathlib.Path(__file__).with_name("linux-browser-cdp.py")
    spec = importlib.util.spec_from_file_location("wcf_linux_browser_cdp_test", path)
    if spec is None or spec.loader is None:
        raise RuntimeError("cannot load browser CDP helper")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


BROWSER_CDP = load_helper()


def png_chunk(chunk_type: bytes, data: bytes) -> bytes:
    checksum = zlib.crc32(chunk_type)
    checksum = zlib.crc32(data, checksum) & 0xFFFFFFFF
    return struct.pack(">I", len(data)) + chunk_type + data + struct.pack(">I", checksum)


def make_png(width: int = 2, height: int = 2) -> bytes:
    ihdr = struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0)
    scanline = b"\x00" + (b"\x22\x44\x66\xff" * width)
    pixels = scanline * height
    return (
        BROWSER_CDP.PNG_SIGNATURE
        + png_chunk(b"IHDR", ihdr)
        + png_chunk(b"IDAT", zlib.compress(pixels))
        + png_chunk(b"IEND", b"")
    )


class FakeSession:
    def __init__(
        self,
        *,
        navigation: dict[str, Any] | None = None,
        states: list[dict[str, Any]] | None = None,
        screenshot: bytes | str | None = None,
        bounds: dict[str, Any] | None = None,
        close_error: Exception | None = None,
    ) -> None:
        self.navigation = navigation or {"frameId": "frame-1", "loaderId": "loader-1"}
        self.states = list(states or [])
        payload = screenshot if screenshot is not None else make_png()
        self.screenshot = base64.b64encode(payload).decode("ascii") if isinstance(payload, bytes) else payload
        self.bounds = bounds or {
            "left": 12,
            "top": 24,
            "width": 1280,
            "height": 900,
            "windowState": "normal",
        }
        self.calls: list[tuple[str, dict[str, Any]]] = []
        self.expressions: list[str] = []
        self.closed = False
        self.close_error = close_error

    def call(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        arguments = params or {}
        self.calls.append((method, arguments))
        if method == "Page.bringToFront":
            return {}
        if method == "Page.navigate":
            return self.navigation
        if method == "Browser.getWindowForTarget":
            return {"windowId": 17, "bounds": self.bounds}
        if method == "Browser.getWindowBounds":
            return {"bounds": self.bounds}
        if method == "Page.captureScreenshot":
            return {"data": self.screenshot}
        raise AssertionError(f"unexpected CDP method: {method}")

    def evaluate(self, expression: str) -> dict[str, Any]:
        self.expressions.append(expression)
        if not self.states:
            raise AssertionError("no document state available")
        if len(self.states) > 1:
            return self.states.pop(0)
        return self.states[0]

    def close(self) -> None:
        self.closed = True
        if self.close_error is not None:
            raise self.close_error


class FakeEndpoint:
    def __init__(self, session: FakeSession, port: int = 9222) -> None:
        self.session = session
        self.host = "127.0.0.1"
        self.port = port
        self.closed_targets: list[str] = []

    @property
    def base(self) -> str:
        return f"http://{self.host}:{self.port}"

    def close_target(self, target_id: str) -> None:
        self.closed_targets.append(target_id)


class FakeSupport:
    def __init__(self, session: FakeSession) -> None:
        self.session = session
        self.target_urls: list[str] = []

    def target_session(self, endpoint: FakeEndpoint, url: str) -> tuple[dict[str, str], FakeSession]:
        if endpoint.session is not self.session:
            raise AssertionError("wrong fake endpoint")
        self.target_urls.append(url)
        return {"id": "target-1"}, self.session

    @staticmethod
    def http_json(url: str, *, timeout: float) -> dict[str, str]:
        if timeout <= 0 or not url.endswith("/json/version"):
            raise AssertionError("invalid version probe")
        return {"webSocketDebuggerUrl": "ws://127.0.0.1:9222/devtools/browser/fake-browser"}

    @staticmethod
    def poll(operation: Any, predicate: Any, message: str, timeout: float) -> Any:
        if timeout <= 0:
            raise AssertionError("invalid timeout")
        last = None
        for _attempt in range(4):
            last = operation()
            if predicate(last):
                return last
        raise BROWSER_CDP.BrowserQualificationFailure(f"{message}; last value: {last!r}")


class ScreenshotTests(unittest.TestCase):
    def test_capture_writes_exclusive_mode_0600_png_with_basename_metadata(self) -> None:
        payload = make_png(3, 2)
        session = FakeSession(screenshot=payload)
        with tempfile.TemporaryDirectory() as raw_root:
            root = pathlib.Path(raw_root)
            screenshot = root / "nested-name.png"
            metadata = BROWSER_CDP.capture_screenshot(session, screenshot)

            self.assertEqual(screenshot.read_bytes(), payload)
            self.assertEqual(stat.S_IMODE(screenshot.stat().st_mode), 0o600)
            self.assertEqual(metadata, {
                "file": "nested-name.png",
                "height": 2,
                "mime_type": "image/png",
                "mode": "0600",
                "sha256": hashlib.sha256(payload).hexdigest(),
                "size": len(payload),
                "width": 3,
            })
            self.assertEqual(session.calls, [(
                "Page.captureScreenshot",
                {"format": "png", "fromSurface": True, "captureBeyondViewport": False},
            )])
            with self.assertRaisesRegex(BROWSER_CDP.BrowserQualificationFailure, "already exists"):
                BROWSER_CDP.capture_screenshot(session, screenshot)
            self.assertEqual(len(session.calls), 1, "existing path must fail before another CDP capture")

    def test_capture_rejects_invalid_base64_without_creating_a_file(self) -> None:
        session = FakeSession(screenshot="not base64!")
        with tempfile.TemporaryDirectory() as raw_root:
            screenshot = pathlib.Path(raw_root) / "invalid.png"
            with self.assertRaisesRegex(BROWSER_CDP.BrowserQualificationFailure, "valid base64"):
                BROWSER_CDP.capture_screenshot(session, screenshot)
            self.assertFalse(screenshot.exists())

    def test_png_validation_rejects_crc_trailing_data_size_and_dimensions(self) -> None:
        valid = make_png()
        corrupt = bytearray(valid)
        corrupt[-5] ^= 0x01
        ihdr = struct.pack(">IIBBBBB", 2, 2, 8, 6, 0, 0, 0)
        invalid_image_data = (
            BROWSER_CDP.PNG_SIGNATURE
            + png_chunk(b"IHDR", ihdr)
            + png_chunk(b"IDAT", b"not-zlib")
            + png_chunk(b"IEND", b"")
        )
        cases = (
            (bytes(corrupt), {}, "CRC"),
            (valid + b"trailing", {}, "trailing data"),
            (valid, {"max_bytes": len(valid) - 1}, "byte limit"),
            (make_png(BROWSER_CDP.MAX_SCREENSHOT_DIMENSION + 1, 1), {}, "dimensions"),
            (invalid_image_data, {}, "image data"),
        )
        for payload, kwargs, error in cases:
            with self.subTest(error=error):
                with self.assertRaisesRegex(BROWSER_CDP.BrowserQualificationFailure, error):
                    BROWSER_CDP.png_metadata(payload, **kwargs)

    def test_existing_symlink_is_not_followed_or_replaced(self) -> None:
        session = FakeSession()
        with tempfile.TemporaryDirectory() as raw_root:
            root = pathlib.Path(raw_root)
            target = root / "target.png"
            target.write_bytes(b"retained")
            screenshot = root / "screen.png"
            screenshot.symlink_to(target.name)
            with self.assertRaisesRegex(BROWSER_CDP.BrowserQualificationFailure, "already exists"):
                BROWSER_CDP.capture_screenshot(session, screenshot)
            self.assertTrue(screenshot.is_symlink())
            self.assertEqual(target.read_bytes(), b"retained")
            self.assertEqual(session.calls, [])

    def test_restrictive_umask_still_produces_exact_mode_0600(self) -> None:
        with tempfile.TemporaryDirectory() as raw_root:
            output = pathlib.Path(raw_root) / "umask.json"
            previous = os.umask(0o777)
            try:
                BROWSER_CDP.write_exclusive_json(output, {"ok": True})
            finally:
                os.umask(previous)
            self.assertEqual(stat.S_IMODE(output.stat().st_mode), 0o600)


class NavigationTests(unittest.TestCase):
    def test_exact_success_records_navigation_window_and_screenshot(self) -> None:
        url = "https://claude.ai/browser-profile-1"
        marker = "WCF Linux browser upstream OK"
        session = FakeSession(states=[
            {"ready": "interactive", "url": url, "marker_present": False},
            {"ready": "complete", "url": url, "marker_present": True},
        ])
        endpoint = FakeEndpoint(session)
        support = FakeSupport(session)
        with tempfile.TemporaryDirectory() as raw_root:
            result = BROWSER_CDP.qualify_browser(
                support,
                endpoint,
                action="success",
                url=url,
                expected_body_marker=marker,
                forbidden_body_marker="",
                screenshot=pathlib.Path(raw_root) / "success.png",
                timeout=1.0,
            )

        self.assertTrue(result["ok"])
        self.assertTrue(result["connected_via_devtools_active_port"])
        self.assertEqual(result["navigation"]["requested_url"], url)
        self.assertEqual(result["navigation"]["final_url"], url)
        self.assertEqual(result["navigation"]["error_text"], "")
        self.assertTrue(result["navigation"]["body_marker"]["present"])
        self.assertNotIn(marker, json.dumps(result), "raw body marker must not be retained")
        self.assertEqual(result["window"], {
            "height": 900,
            "left": 12,
            "state": "normal",
            "top": 24,
            "width": 1280,
            "window_id": 17,
        })
        self.assertEqual(support.target_urls, ["about:blank"])
        self.assertTrue(session.closed)
        self.assertEqual(endpoint.closed_targets, ["target-1"])

    def test_success_rejects_redirect_or_missing_marker_and_closes_target(self) -> None:
        requested = "https://claude.ai/exact"
        session = FakeSession(states=[
            {"ready": "complete", "url": "https://claude.ai/redirected", "marker_present": True},
        ])
        endpoint = FakeEndpoint(session)
        support = FakeSupport(session)
        with tempfile.TemporaryDirectory() as raw_root:
            screenshot = pathlib.Path(raw_root) / "must-not-exist.png"
            with self.assertRaisesRegex(BROWSER_CDP.BrowserQualificationFailure, "exact URL"):
                BROWSER_CDP.qualify_browser(
                    support,
                    endpoint,
                    action="success",
                    url=requested,
                    expected_body_marker="expected",
                    forbidden_body_marker="",
                    screenshot=screenshot,
                    timeout=1.0,
                )
            self.assertFalse(screenshot.exists())
        self.assertTrue(session.closed)
        self.assertEqual(endpoint.closed_targets, ["target-1"])

    def test_success_requires_nonempty_loader_and_frame_ids(self) -> None:
        url = "https://claude.ai/exact"
        for navigation, missing in (
            ({"frameId": "", "loaderId": "loader-1"}, "frame ID"),
            ({"frameId": "frame-1", "loaderId": ""}, "loader ID"),
        ):
            with self.subTest(missing=missing):
                session = FakeSession(
                    navigation=navigation,
                    states=[{"ready": "complete", "url": url, "marker_present": True}],
                )
                endpoint = FakeEndpoint(session)
                support = FakeSupport(session)
                with tempfile.TemporaryDirectory() as raw_root:
                    with self.assertRaisesRegex(BROWSER_CDP.BrowserQualificationFailure, missing):
                        BROWSER_CDP.qualify_browser(
                            support,
                            endpoint,
                            action="success",
                            url=url,
                            expected_body_marker="expected",
                            forbidden_body_marker="",
                            screenshot=pathlib.Path(raw_root) / "missing-id.png",
                            timeout=1.0,
                        )

    def test_exact_certificate_error_and_forbidden_marker_absence_pass(self) -> None:
        url = "https://claude.ai/post-trust-removal"
        forbidden = "WCF Linux browser upstream OK"
        session = FakeSession(
            navigation={"frameId": "frame-1", "errorText": BROWSER_CDP.CERTIFICATE_ERROR},
            states=[{
                "ready": "complete",
                "url": "chrome-error://chromewebdata/",
                "marker_present": False,
            }],
        )
        endpoint = FakeEndpoint(session)
        support = FakeSupport(session)
        with tempfile.TemporaryDirectory() as raw_root:
            result = BROWSER_CDP.qualify_browser(
                support,
                endpoint,
                action="certificate-error",
                url=url,
                expected_body_marker="",
                forbidden_body_marker=forbidden,
                screenshot=pathlib.Path(raw_root) / "cert-error.png",
                timeout=1.0,
            )

        navigation = result["navigation"]
        self.assertEqual(navigation["error_text"], BROWSER_CDP.CERTIFICATE_ERROR)
        self.assertFalse(navigation["forbidden_body_marker"]["present"])
        self.assertNotIn(forbidden, json.dumps(result))
        self.assertFalse(any(method.startswith("Security.") for method, _args in session.calls))
        self.assertTrue(session.closed)
        self.assertEqual(endpoint.closed_targets, ["target-1"])

    def test_any_other_navigation_error_fails_closed(self) -> None:
        session = FakeSession(
            navigation={"frameId": "frame-1", "errorText": "net::ERR_CERT_DATE_INVALID"},
            states=[{"ready": "complete", "url": "chrome-error://chromewebdata/", "marker_present": None}],
        )
        endpoint = FakeEndpoint(session)
        support = FakeSupport(session)
        with tempfile.TemporaryDirectory() as raw_root:
            with self.assertRaisesRegex(BROWSER_CDP.BrowserQualificationFailure, "wrong certificate error"):
                BROWSER_CDP.qualify_browser(
                    support,
                    endpoint,
                    action="certificate-error",
                    url="https://claude.ai/post-trust-removal",
                    expected_body_marker="",
                    forbidden_body_marker="",
                    screenshot=pathlib.Path(raw_root) / "wrong-error.png",
                    timeout=1.0,
                )
        self.assertTrue(session.closed)
        self.assertEqual(endpoint.closed_targets, ["target-1"])

    def test_invalid_window_bounds_fail_before_screenshot(self) -> None:
        url = "https://claude.ai/browser-profile-2"
        session = FakeSession(
            states=[{"ready": "complete", "url": url, "marker_present": True}],
            bounds={"left": 0, "top": 0, "width": 0, "height": 900, "windowState": "normal"},
        )
        endpoint = FakeEndpoint(session)
        support = FakeSupport(session)
        with tempfile.TemporaryDirectory() as raw_root:
            screenshot = pathlib.Path(raw_root) / "invalid-window.png"
            with self.assertRaisesRegex(BROWSER_CDP.BrowserQualificationFailure, "dimensions"):
                BROWSER_CDP.qualify_browser(
                    support,
                    endpoint,
                    action="success",
                    url=url,
                    expected_body_marker="expected",
                    forbidden_body_marker="",
                    screenshot=screenshot,
                    timeout=1.0,
                )
            self.assertFalse(screenshot.exists())

    def test_minimized_window_is_not_accepted_as_visible_evidence(self) -> None:
        session = FakeSession(bounds={
            "left": -1920,
            "top": 0,
            "width": 1280,
            "height": 900,
            "windowState": "minimized",
        })
        with self.assertRaisesRegex(BROWSER_CDP.BrowserQualificationFailure, "minimized"):
            BROWSER_CDP.window_bounds(session, "target-1")

    def test_marker_is_json_escaped_in_browser_expression(self) -> None:
        marker = "line one\n\"quoted\";globalThis.injected=true;//\N{SNOWMAN}"
        session = FakeSession(states=[{
            "ready": "complete",
            "url": "https://claude.ai/exact",
            "marker_present": True,
        }])
        state = BROWSER_CDP._document_state(session, marker)
        self.assertTrue(state["marker_present"])
        expression = session.expressions[0]
        self.assertIn(json.dumps(marker), expression)
        self.assertNotIn("const marker=" + marker, expression)

    def test_target_close_is_attempted_even_if_session_close_fails(self) -> None:
        url = "https://claude.ai/exact"
        session = FakeSession(
            states=[{"ready": "complete", "url": url, "marker_present": True}],
            close_error=RuntimeError("synthetic session close failure"),
        )
        endpoint = FakeEndpoint(session)
        support = FakeSupport(session)
        with tempfile.TemporaryDirectory() as raw_root:
            with self.assertRaisesRegex(BROWSER_CDP.BrowserQualificationFailure, "target cleanup failed"):
                BROWSER_CDP.qualify_browser(
                    support,
                    endpoint,
                    action="success",
                    url=url,
                    expected_body_marker="expected",
                    forbidden_body_marker="",
                    screenshot=pathlib.Path(raw_root) / "captured-before-cleanup-failure.png",
                    timeout=1.0,
                )
        self.assertTrue(session.closed)
        self.assertEqual(endpoint.closed_targets, ["target-1"])


class ConnectionAndArgumentTests(unittest.TestCase):
    def test_devtools_active_port_requires_two_complete_bounded_lines(self) -> None:
        with tempfile.TemporaryDirectory() as raw_root:
            profile = pathlib.Path(raw_root)
            active_port = profile / "DevToolsActivePort"
            for contents in (
                "9222\n/devtools/browser/browser-id",
                "9222\n/devtools/browser/browser-id\n",
            ):
                with self.subTest(contents=repr(contents)):
                    active_port.write_text(contents, encoding="ascii")
                    self.assertEqual(
                        BROWSER_CDP.read_devtools_active_port(profile),
                        (9222, "/devtools/browser/browser-id"),
                    )
            malformed = (
                ("9222", "exactly two lines"),
                ("9222\n/devtools/browser/browser-id\n\n", "exactly two lines"),
                ("0\n/devtools/browser/browser-id\n", "out of range"),
                ("9222\n/devtools/page/not-browser\n", "browser path"),
            )
            for contents, error in malformed:
                with self.subTest(error=error):
                    active_port.write_text(contents, encoding="ascii")
                    with self.assertRaisesRegex(BROWSER_CDP.BrowserQualificationFailure, error):
                        BROWSER_CDP.read_devtools_active_port(profile)

    def test_devtools_active_port_symlink_is_rejected_without_following(self) -> None:
        with tempfile.TemporaryDirectory() as raw_root:
            profile = pathlib.Path(raw_root)
            target = profile / "descriptor"
            target.write_text("9222\n/devtools/browser/browser-id\n", encoding="ascii")
            (profile / "DevToolsActivePort").symlink_to(target.name)
            with self.assertRaisesRegex(BROWSER_CDP.BrowserQualificationFailure, "unavailable"):
                BROWSER_CDP.read_devtools_active_port(profile)
            self.assertEqual(target.read_text(encoding="ascii"),
                             "9222\n/devtools/browser/browser-id\n")

    def test_live_browser_websocket_must_match_both_descriptor_lines(self) -> None:
        session = FakeSession()
        endpoint = FakeEndpoint(session)
        with tempfile.TemporaryDirectory() as raw_root:
            profile = pathlib.Path(raw_root)
            (profile / "DevToolsActivePort").write_text(
                "9222\n/devtools/browser/expected-browser\n",
                encoding="ascii",
            )

            class MismatchedSupport:
                @staticmethod
                def http_json(_url: str, *, timeout: float) -> dict[str, str]:
                    self.assertEqual(timeout, 1.0)
                    return {
                        "webSocketDebuggerUrl": "ws://127.0.0.1:9222/devtools/browser/other-browser",
                    }

            with self.assertRaisesRegex(BROWSER_CDP.BrowserQualificationFailure, "does not match"):
                BROWSER_CDP.verify_devtools_active_port(profile, MismatchedSupport, endpoint)

    def test_run_qualification_connects_only_through_profile_factory(self) -> None:
        url = "https://claude.ai/browser-profile-3"
        session = FakeSession(states=[{"ready": "complete", "url": url, "marker_present": True}])
        endpoint = FakeEndpoint(session)
        support = FakeSupport(session)

        class EndpointFactory:
            observed: pathlib.Path | None = None

            @classmethod
            def from_profile(cls, profile: pathlib.Path) -> FakeEndpoint:
                cls.observed = profile
                return endpoint

        support.BrowserEndpoint = EndpointFactory
        with tempfile.TemporaryDirectory() as raw_root:
            root = pathlib.Path(raw_root)
            profile = root / "profile"
            profile.mkdir()
            (profile / "DevToolsActivePort").write_text(
                "9222\n/devtools/browser/fake-browser\n",
                encoding="ascii",
            )
            args = argparse.Namespace(
                action="success",
                cdp_support=root / "unused.py",
                expected_body_marker="expected",
                forbidden_body_marker="",
                output=root / "result.json",
                profile_dir=profile,
                screenshot=root / "profile.png",
                timeout=1.0,
                url=url,
            )
            result = BROWSER_CDP.run_qualification(args, support)

        self.assertTrue(result["connected_via_devtools_active_port"])
        self.assertEqual(EndpointFactory.observed, profile)

    def test_argument_contract_requires_markers_and_https_certificate_target(self) -> None:
        with tempfile.TemporaryDirectory() as raw_root:
            root = pathlib.Path(raw_root)
            profile = root / "profile"
            profile.mkdir()

            def arguments(**overrides: Any) -> argparse.Namespace:
                value = {
                    "action": "success",
                    "expected_body_marker": "",
                    "forbidden_body_marker": "",
                    "output": root / "result.json",
                    "profile_dir": profile,
                    "screenshot": root / "screen.png",
                    "timeout": 30.0,
                    "url": "https://claude.ai/exact",
                }
                value.update(overrides)
                return argparse.Namespace(**value)

            with self.assertRaisesRegex(BROWSER_CDP.BrowserQualificationFailure, "requires --expected"):
                BROWSER_CDP.validate_arguments(arguments())
            with self.assertRaisesRegex(BROWSER_CDP.BrowserQualificationFailure, "requires HTTPS"):
                BROWSER_CDP.validate_arguments(arguments(
                    action="certificate-error",
                    url="http://127.0.0.1/error",
                ))

    def test_json_evidence_is_exclusive_mode_0600(self) -> None:
        with tempfile.TemporaryDirectory() as raw_root:
            output = pathlib.Path(raw_root) / "result.json"
            BROWSER_CDP.write_exclusive_json(output, {"ok": True})
            self.assertEqual(json.loads(output.read_text(encoding="utf-8")), {"ok": True})
            self.assertEqual(stat.S_IMODE(output.stat().st_mode), 0o600)
            with self.assertRaisesRegex(BROWSER_CDP.BrowserQualificationFailure, "already exists"):
                BROWSER_CDP.write_exclusive_json(output, {"ok": False})


if __name__ == "__main__":
    unittest.main()
