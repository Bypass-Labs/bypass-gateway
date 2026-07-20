#!/usr/bin/env python3
"""Focused regression tests for the native dashboard CDP readiness gate."""

from __future__ import annotations

import importlib.util
import pathlib
import unittest
from typing import Any


def load_helper() -> Any:
    path = pathlib.Path(__file__).with_name("linux-dashboard-cdp.py")
    spec = importlib.util.spec_from_file_location("wcf_linux_dashboard_cdp", path)
    if spec is None or spec.loader is None:
        raise RuntimeError("cannot load dashboard CDP helper")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


DASHBOARD = load_helper()


def ready_state(**overrides: Any) -> dict[str, Any]:
    value = {
        "ready": "complete",
        "hidden": False,
        "http_status": 200,
        "version": "1.0.17",
        "mode": "org",
        "enrolled": True,
        "authenticated": True,
    }
    value.update(overrides)
    return value


class FakeSession:
    def __init__(self, values: list[dict[str, Any]]):
        self.values = list(values)
        self.expressions: list[str] = []

    def evaluate(self, expression: str) -> dict[str, Any]:
        self.expressions.append(expression)
        return self.values.pop(0)


class FakeCDP:
    def __init__(self) -> None:
        self.waited = False
        self.timeout = 0.0

    def wait_document(self, _session: FakeSession) -> None:
        self.waited = True

    def poll(self, operation: Any, predicate: Any, _message: str, timeout: float) -> Any:
        self.timeout = timeout
        for _attempt in range(10):
            value = operation()
            if predicate(value):
                return value
        raise AssertionError("readiness transition did not complete")


class NavigationSession:
    def __init__(self, navigation: dict[str, Any], values: list[Any]) -> None:
        self.navigation = navigation
        self.values = list(values)
        self.calls: list[tuple[str, dict[str, Any]]] = []
        self.expressions: list[str] = []
        self.closed = False

    def call(self, method: str, params: dict[str, Any]) -> dict[str, Any]:
        self.calls.append((method, params))
        return self.navigation

    def evaluate(self, expression: str) -> Any:
        self.expressions.append(expression)
        return self.values.pop(0)

    def close(self) -> None:
        self.closed = True


class NavigationEndpoint:
    def __init__(self) -> None:
        self.closed_targets: list[str] = []

    def close_target(self, target_id: str) -> None:
        self.closed_targets.append(target_id)


class NavigationCDP:
    def __init__(self, session: NavigationSession) -> None:
        self.session = session
        self.created_urls: list[str] = []
        self.waited = False

    def target_session(self, _endpoint: NavigationEndpoint, url: str) -> tuple[dict[str, str], NavigationSession]:
        self.created_urls.append(url)
        return {"id": "target-1"}, self.session

    def wait_document(self, _session: NavigationSession) -> None:
        self.waited = True

    def poll(self, operation: Any, predicate: Any, message: str, timeout: float) -> Any:
        for _attempt in range(10):
            value = operation()
            if predicate(value):
                return value
        raise RuntimeError(message)


class DashboardReadinessTests(unittest.TestCase):
    def test_only_authenticated_visible_org_state_passes(self) -> None:
        self.assertTrue(DASHBOARD.dashboard_is_ready(ready_state()))
        rejected = {
            "ready": "interactive",
            "hidden": True,
            "http_status": 503,
            "version": "",
            "mode": "guest",
            "enrolled": False,
            "authenticated": False,
        }
        for field, bad_value in rejected.items():
            with self.subTest(field=field):
                self.assertFalse(DASHBOARD.dashboard_is_ready(ready_state(**{field: bad_value})))

    def test_readiness_uses_status_api_not_inaccessible_window_lexical(self) -> None:
        session = FakeSession([ready_state()])
        self.assertEqual(DASHBOARD.dashboard_readiness(session), ready_state())
        expression = session.expressions[0]
        self.assertIn("fetch('/api/status'", expression)
        self.assertNotIn("window.currentState", expression)

    def test_wait_dashboard_polls_through_guest_transition(self) -> None:
        session = FakeSession([
            ready_state(mode="guest", enrolled=False, authenticated=False, version=""),
            ready_state(),
        ])
        cdp = FakeCDP()
        self.assertEqual(DASHBOARD.wait_dashboard(cdp, session), ready_state())
        self.assertTrue(cdp.waited)
        self.assertEqual(cdp.timeout, 20.0)
        self.assertEqual(len(session.expressions), 2)


class DashboardNavigationTests(unittest.TestCase):
    def test_opener_explicitly_commits_dashboard_before_relative_fetch(self) -> None:
        session = NavigationSession(
            {"frameId": "frame-1", "loaderId": "loader-1", "isDownload": False},
            ["about:blank", "http://127.0.0.1:8401/", ready_state()],
        )
        endpoint = NavigationEndpoint()
        cdp = NavigationCDP(session)
        target, opened, presentation = DASHBOARD.open_dashboard_session(
            cdp, endpoint, "http://127.0.0.1:8401"
        )
        self.assertEqual(target, {"id": "target-1"})
        self.assertIs(opened, session)
        self.assertEqual(presentation, ready_state())
        self.assertEqual(cdp.created_urls, ["about:blank"])
        self.assertEqual(
            session.calls,
            [("Page.navigate", {"url": "http://127.0.0.1:8401/"})],
        )
        self.assertEqual(session.expressions[:2], ["location.href", "location.href"])
        self.assertIn("fetch('/api/status'", session.expressions[2])
        self.assertTrue(cdp.waited)
        self.assertFalse(session.closed)
        self.assertEqual(endpoint.closed_targets, [])

    def test_navigation_error_closes_the_owned_target(self) -> None:
        cases = (
            ({"frameId": "frame-1", "loaderId": "loader-1", "errorText": "net::ERR_FAILED"},
             "dashboard navigation failed"),
            ({"frameId": "frame-1", "loaderId": "loader-1", "isDownload": True},
             "became a download"),
            ({"loaderId": "loader-1"}, "no frame identity"),
            ({"frameId": "frame-1"}, "no loader identity"),
        )
        for navigation, message in cases:
            with self.subTest(message=message):
                session = NavigationSession(navigation, [])
                endpoint = NavigationEndpoint()
                with self.assertRaisesRegex(RuntimeError, message):
                    DASHBOARD.open_dashboard_session(
                        NavigationCDP(session), endpoint, "http://127.0.0.1:8401/"
                    )
                self.assertTrue(session.closed)
                self.assertEqual(endpoint.closed_targets, ["target-1"])

    def test_dashboard_url_must_be_numeric_loopback_root(self) -> None:
        for url in (
            "http://localhost:8401/",
            "https://127.0.0.1:8401/",
            "http://127.0.0.1:8401/other",
        ):
            with self.subTest(url=url), self.assertRaisesRegex(RuntimeError, "dashboard URL"):
                DASHBOARD.open_dashboard_session(
                    NavigationCDP(NavigationSession({}, [])), NavigationEndpoint(), url
                )


if __name__ == "__main__":
    unittest.main()
