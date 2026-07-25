#!/usr/bin/env python3
"""Focused tests for native extension readiness and usage receipt fences."""

from __future__ import annotations

import importlib.util
import json
import pathlib
import sys
import tempfile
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


class FullRuleMatrixTests(unittest.TestCase):
    def fixture_report(self, root: pathlib.Path) -> tuple[pathlib.Path, list[str]]:
        corpus_path = (
            pathlib.Path(__file__).parents[2]
            / "internal/detection/rules/builtin/testdata/managed-rule-corpus.json"
        )
        corpus = json.loads(corpus_path.read_text(encoding="utf-8"))
        ids = ["baseline"]
        for item in corpus:
            ids.extend([item["id"], item["id"] + "-near-miss"])
        custom = [
            "release-smoke-block",
            "release-smoke-monitor",
            "release-smoke-application",
            "release-smoke-role",
            "release-smoke-data",
            "release-smoke-exception",
            "release-smoke-priority-override",
        ]
        for rule_id in custom:
            ids.extend([rule_id, rule_id + "-near-miss"])
        ids.extend([
            "release-smoke-application-keyword-control",
            "release-smoke-role-keyword-control",
            "release-smoke-data-type-control",
            "release-smoke-exception-bypass",
        ])
        self.assertEqual(len(ids), 121)
        report = {
            "ok": True,
            "managed_rules_tested": 51,
            "managed_near_misses_tested": 51,
            "custom_positive_rules_tested": 7,
            "custom_near_misses_tested": 7,
            "custom_facet_controls_tested": 3,
            "custom_exception_pair_verified": True,
            "custom_priority_override_verified": True,
            "results": [
                {
                    "id": case_id,
                    "status": 200,
                    "matched_rules": ["application-policy"],
                    "rule_outcomes": [],
                    "application_id": "claude",
                    "application_intent": "inherit",
                    "application_disposition": "monitor",
                    "application_reason": "application_monitor_only",
                }
                for case_id in ids
            ],
        }
        path = root / "desktop-report.json"
        path.write_text(json.dumps(report), encoding="utf-8")
        return path, ids

    def test_builds_exact_121_case_positive_negative_and_custom_matrix(self) -> None:
        corpus = (
            pathlib.Path(__file__).parents[2]
            / "internal/detection/rules/builtin/testdata/managed-rule-corpus.json"
        )
        with tempfile.TemporaryDirectory() as temporary:
            report, expected_ids = self.fixture_report(pathlib.Path(temporary))
            cases = EXTENSION_CDP.expected_cases(corpus, report)
        self.assertEqual([item["id"] for item in cases], expected_ids)
        priority = next(
            item for item in cases if item["id"] == "release-smoke-priority-override"
        )
        self.assertIn("wcf-release-smoke-data", priority["sample"])
        self.assertIn("wcf-release-smoke-monitor", priority["sample"])

    def test_rejects_partial_or_duplicate_desktop_oracle(self) -> None:
        corpus = (
            pathlib.Path(__file__).parents[2]
            / "internal/detection/rules/builtin/testdata/managed-rule-corpus.json"
        )
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary)
            report, _ = self.fixture_report(root)
            value = json.loads(report.read_text(encoding="utf-8"))
            value["results"][-1] = dict(value["results"][0])
            report.write_text(json.dumps(value), encoding="utf-8")
            with self.assertRaisesRegex(RuntimeError, "121 unique"):
                EXTENSION_CDP.expected_cases(corpus, report)


if __name__ == "__main__":
    unittest.main()
