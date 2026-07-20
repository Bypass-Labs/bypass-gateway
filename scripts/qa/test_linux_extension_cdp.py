#!/usr/bin/env python3
"""Focused tests for native extension readiness and usage receipt fences."""

from __future__ import annotations

import importlib.util
import pathlib
import sys
import unittest
from typing import Any


def load_helper() -> Any:
    path = pathlib.Path(__file__).with_name("linux-extension-cdp.py")
    spec = importlib.util.spec_from_file_location("wcf_linux_extension_cdp_test", path)
    if spec is None or spec.loader is None:
        raise RuntimeError("cannot load extension CDP helper")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


EXTENSION_CDP = load_helper()


class FakeSession:
    def __init__(self, values: list[Any]):
        self.values = list(values)
        self.expressions: list[str] = []

    def evaluate(self, expression: str) -> Any:
        self.expressions.append(expression)
        return self.values.pop(0)


class ExtensionTelemetryFenceTests(unittest.TestCase):
    def test_fetch_hook_readiness_checks_the_packaged_main_world_wrapper(self) -> None:
        session = FakeSession([True])
        EXTENSION_CDP.wait_fetch_hook_ready(session, "baseline")
        self.assertIn("Function.prototype.toString.call(window.fetch)", session.expressions[0])
        self.assertIn("_fetch.apply", session.expressions[0])
        self.assertIn("bodyPromise", session.expressions[0])

    def test_unique_gateway_receipt_is_returned_and_bound_to_device_path(self) -> None:
        receipt = {
            "request_id": "d585b44f-e696-4f85-9793-9875e2a265bf",
            "path": "/extension-e2e/profile-1/baseline/v1/chat/completions",
            "host": "claude.ai",
            "status_code": 200,
        }
        session = FakeSession([{"count": 1, "receipts": [receipt]}])
        observed = EXTENSION_CDP.wait_gateway_usage_receipt(
            session,
            "http://127.0.0.1:18431",
            "ext-00000000-0000-4000-8000-000000000001",
            receipt["path"],
            "baseline",
            timeout=0.1,
        )
        self.assertEqual(observed, receipt)
        expression = session.expressions[0]
        self.assertIn("event.source==='extension'", expression)
        self.assertIn("ext-00000000-0000-4000-8000-000000000001", expression)
        self.assertIn(receipt["path"], expression)

    def test_usage_receipt_rejects_a_noncanonical_activity_path(self) -> None:
        with self.assertRaisesRegex(RuntimeError, "expected usage path is invalid"):
            EXTENSION_CDP.wait_gateway_usage_receipt(
                FakeSession([]),
                "http://127.0.0.1:18431",
                "ext-device",
                "/extension-e2e/baseline?credential=forbidden",
                "baseline",
                timeout=0.1,
            )


if __name__ == "__main__":
    unittest.main()
