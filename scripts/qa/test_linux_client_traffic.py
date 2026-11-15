#!/usr/bin/env python3

import copy
import importlib.util
import json
import pathlib
import tempfile
import types
import unittest
from unittest import mock


MODULE_PATH = pathlib.Path(__file__).with_name("linux-client-traffic.py")
SPEC = importlib.util.spec_from_file_location("linux_client_traffic", MODULE_PATH)
MODULE = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
SPEC.loader.exec_module(MODULE)


class ActivityCompletionTests(unittest.TestCase):
    def drivers(self):
        yield MODULE, "wait_for_activity", ("fixture prompt", set())
        for name, arguments in (
            ("linux-client-policy-phases.py", (set(), "claude.ai")),
            ("linux-client-role-routing-phases.py", (set(),)),
        ):
            spec = importlib.util.spec_from_file_location(name, MODULE_PATH.with_name(name))
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            yield module, "wait_for_local_entry", arguments

    def entry(self, action="pending", **fields):
        return {"request_id": "request-1", "user_prompt": "fixture prompt",
                "host": "claude.ai", "action": action, **fields}

    def test_waits_for_pending_row_replacement_before_reading_tokens(self):
        for module, method, arguments in self.drivers():
            with self.subTest(module=module.__name__):
                driver = object.__new__(module.Driver)
                completed = self.entry("direct", input_tokens=3, output_tokens=2, total_tokens=5)
                driver.dashboard_json = mock.Mock(side_effect=[[self.entry()], [completed]])
                with mock.patch.object(module.time, "sleep"):
                    self.assertEqual(getattr(driver, method)(*arguments), completed)
                self.assertEqual(driver.dashboard_json.call_count, 2)

    def test_duplicate_pending_row_remains_a_failure(self):
        for module, method, arguments in self.drivers():
            with self.subTest(module=module.__name__):
                driver = object.__new__(module.Driver)
                driver.dashboard_json = mock.Mock(return_value=[self.entry(), self.entry("direct")])
                with self.assertRaisesRegex(module.SmokeFailure, "multiple new"):
                    getattr(driver, method)(*arguments)

    def test_pending_rows_cannot_pass_by_timing_out(self):
        for module, method, arguments in self.drivers():
            with self.subTest(module=module.__name__):
                driver = object.__new__(module.Driver)
                driver.dashboard_json = mock.Mock(return_value=[self.entry()])
                with mock.patch.object(module.time, "monotonic", side_effect=[0, 0, 100]), \
                        mock.patch.object(module.time, "sleep"):
                    with self.assertRaises(module.SmokeFailure):
                        getattr(driver, method)(*arguments)

    def test_completed_bad_usage_is_returned_for_strict_validation(self):
        for module, method, arguments in self.drivers():
            with self.subTest(module=module.__name__):
                driver = object.__new__(module.Driver)
                bad_usage = self.entry("direct", total_tokens=0)
                driver.dashboard_json = mock.Mock(return_value=[bad_usage])
                self.assertEqual(getattr(driver, method)(*arguments), bad_usage)
                self.assertEqual(driver.dashboard_json.call_count, 1)


class CompleteRuleEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.driver = object.__new__(MODULE.Driver)
        self.driver.managed = {
            "managed-block": {
                "id": "managed-block", "version": "pack-v1", "priority": 10,
                "configured_action": "monitor", "effective_action": "block",
            },
        }
        self.driver.custom = {
            "custom-monitor": {
                "id": "custom-monitor", "version": 7, "priority": 20,
                "configured_action": "monitor", "effective_action": "monitor",
            },
        }
        self.entry = {
            "matched_rules": ["application-policy", "managed-block", "custom-monitor"],
            "rule_outcomes": [
                {
                    "rule_id": "managed-block", "rule_version": "pack-v1",
                    "configured_action": "monitor", "effective_action": "block",
                    "outcome": "block", "override_applied": True,
                },
                {
                    "rule_id": "custom-monitor", "rule_version": "7",
                    "configured_action": "monitor", "effective_action": "monitor",
                    "outcome": "monitor", "override_applied": False,
                },
            ],
        }

    def test_accepts_exact_signed_metadata_and_priority_order(self):
        self.driver.validate_complete_rule_evidence("case", self.entry)

    def test_rejects_tampered_metadata(self):
        for field, value in (
            ("rule_version", "wrong"),
            ("configured_action", "block"),
            ("override_applied", False),
        ):
            with self.subTest(field=field):
                entry = copy.deepcopy(self.entry)
                entry["rule_outcomes"][0][field] = value
                with self.assertRaises(MODULE.SmokeFailure):
                    self.driver.validate_complete_rule_evidence("case", entry)

    def test_rejects_wrong_or_incomplete_order(self):
        reversed_entry = copy.deepcopy(self.entry)
        reversed_entry["rule_outcomes"].reverse()
        reversed_entry["matched_rules"] = [
            "application-policy", "custom-monitor", "managed-block",
        ]
        with self.assertRaises(MODULE.SmokeFailure):
            self.driver.validate_complete_rule_evidence("case", reversed_entry)

        missing_identity = copy.deepcopy(self.entry)
        missing_identity["matched_rules"].pop()
        with self.assertRaises(MODULE.SmokeFailure):
            self.driver.validate_complete_rule_evidence("case", missing_identity)

    def test_rejects_invalid_signed_priority(self):
        self.driver.managed["managed-block"]["priority"] = 0
        with self.assertRaises(MODULE.SmokeFailure):
            self.driver.validate_complete_rule_evidence("case", self.entry)


def fixture_rule(rule_id):
    spec = MODULE.CUSTOM_RULE_FIXTURE[rule_id]
    conditions = MODULE.expected_fixture_conditions(spec, "conditions")
    exceptions = MODULE.expected_fixture_conditions(spec, "exceptions")
    version, configured, effective, priority = MODULE.CUSTOM_RULE_CONTROLS[rule_id]
    return {
        "id": rule_id,
        "version": version,
        "status": "active",
        "configured_action": configured,
        "effective_action": effective,
        "priority": priority,
        "conditions": conditions,
        "exceptions": exceptions,
    }


class CustomRuleControlTests(unittest.TestCase):
    def setUp(self):
        self.driver = object.__new__(MODULE.Driver)
        self.driver.args = types.SimpleNamespace(platform="macos")
        self.driver.results = []
        self.driver.policy_version = "policy-v1"
        self.driver.bundle_version = "bundle-v1"
        self.driver.application_policy_version = "apps-v1"
        self.driver.assigned_role = "release-smoke"
        self.driver.managed = {}
        self.driver.custom = {
            rule_id: fixture_rule(rule_id) for rule_id in MODULE.CUSTOM_RULE_FIXTURE
        }
        self.driver.validate_custom_fixture()

    def positive(self, rule_id, request_id="positive-request"):
        return {
            "id": rule_id,
            "request_id": request_id,
            "kind": "custom",
            "status": 403,
            "upstream_hit_delta": 0,
            "matched_rules": ["application-policy", rule_id],
            "rule_outcomes": [self.driver.expected_outcome(rule_id)],
            "application_id": "claude",
            "assigned_role": "release-smoke",
            "gateway_activity_verified": True,
        }

    def empty_entry(self, request_id="control-request"):
        return {
            "request_id": request_id,
            "verdict": "observe",
            "provider": "Claude",
            "model": "claude-wcf-macos-smoke",
            "duration_ms": 1,
            "streaming": False,
            "input_tokens": 3,
            "output_tokens": 2,
            "total_tokens": 5,
            "matched_rules": ["application-policy"],
            "rule_outcomes": [],
            "application_policy_version": "apps-v1",
            "application_id": "claude",
            "application_intent": "inherit",
            "application_disposition": "monitor",
            "application_reason": "application_monitor_only",
        }

    @staticmethod
    def gateway_for(entry, status=200):
        return {
            "status_code": status,
            "matched_rules": list(entry["matched_rules"]),
            "rule_outcomes": copy.deepcopy(entry["rule_outcomes"]),
        }

    def test_fixture_requires_exact_reviewed_condition_semantics(self):
        self.driver.custom["release-smoke-role"]["conditions"]["roles"] = ["other-role"]
        with self.assertRaises(MODULE.SmokeFailure):
            self.driver.validate_custom_fixture()

        self.driver.custom["release-smoke-role"] = fixture_rule("release-smoke-role")
        self.driver.custom["release-smoke-role"]["conditions"]["future_facet"] = []
        with self.assertRaises(MODULE.SmokeFailure):
            self.driver.validate_custom_fixture()

    def test_fixture_rejects_priority_override_metadata_downgrade(self):
        rule = self.driver.custom["release-smoke-priority-override"]
        for field, value in (
            ("version", 1),
            ("configured_action", "block"),
            ("effective_action", "monitor"),
            ("priority", 20),
        ):
            with self.subTest(field=field):
                original = rule[field]
                rule[field] = value
                with self.assertRaises(MODULE.SmokeFailure):
                    self.driver.validate_custom_fixture()
                rule[field] = original

    def test_application_role_and_data_controls_are_explicit_pairs(self):
        cases = (
            (
                "application-keyword-control",
                "ordinary synthetic application control",
                "release-smoke-application",
                "keywords",
                ("applications",),
            ),
            (
                "role-keyword-control",
                "ordinary synthetic role control",
                "release-smoke-role",
                "keywords",
                ("roles",),
            ),
            (
                "data-type-control",
                "wcf-release-smoke-data api_key = synthetic_short",
                "release-smoke-data",
                "data_types",
                ("keywords",),
            ),
        )
        for index, (case_id, sample, rule_id, mismatch, retained) in enumerate(cases):
            with self.subTest(case_id=case_id):
                entry = self.empty_entry(f"control-{index}")
                gateway = self.gateway_for(entry)
                self.driver.send_prompt = lambda _case, _prompt, e=entry, g=gateway: (200, 1, e, g)
                positive = self.positive(rule_id, f"positive-{index}")
                result = self.driver.validate_custom_facet_control(
                    case_id, sample, rule_id, positive, mismatch, retained,
                )
                self.assertTrue(result["paired_facet_control_verified"])
                self.assertEqual(result["paired_positive_request_id"], positive["request_id"])
                self.assertEqual(result["mismatched_facet"], mismatch)
                self.assertEqual(result["retained_facets"], list(retained))
                self.assertEqual(result["status"], 200)
                self.assertEqual(result["upstream_hit_delta"], 1)
                self.assertTrue(result["zero_rule_outcomes_verified"])
                self.assertTrue(positive["paired_facet_controls_verified"])

    def test_paired_control_rejects_any_runtime_rule_outcome(self):
        rule_id = "release-smoke-data"
        entry = self.empty_entry()
        entry["matched_rules"].append(rule_id)
        entry["rule_outcomes"] = [self.driver.expected_outcome(rule_id)]
        gateway = self.gateway_for(entry)
        self.driver.send_prompt = lambda _case, _prompt: (200, 1, entry, gateway)
        with self.assertRaises(MODULE.SmokeFailure):
            self.driver.validate_custom_facet_control(
                "data-type-control",
                "wcf-release-smoke-data api_key = synthetic_short",
                rule_id,
                self.positive(rule_id),
                "data_types",
                ("keywords",),
            )

    def test_exception_pair_proves_block_then_suppressed_allow(self):
        rule_id = "release-smoke-exception"
        positive = self.positive(rule_id)
        entry = self.empty_entry("exception-request")
        gateway = self.gateway_for(entry)
        self.driver.send_prompt = lambda _case, _prompt: (200, 1, entry, gateway)

        pair = self.driver.validate_exception_pair(
            rule_id,
            "wcf-release-smoke-exception",
            "wcf-release-smoke-exception approved-smoke-exception",
            positive,
        )

        self.assertTrue(pair["suppression_verified"])
        self.assertEqual(pair["condition_status"], 403)
        self.assertEqual(pair["condition_upstream_hit_delta"], 0)
        self.assertEqual(pair["exception_status"], 200)
        self.assertEqual(pair["exception_upstream_hit_delta"], 1)
        self.assertTrue(pair["gateway_activity_verified"])
        bypass = self.driver.results[-1]
        self.assertEqual(positive["paired_request_id"], bypass["request_id"])
        self.assertEqual(bypass["paired_request_id"], positive["request_id"])
        self.assertTrue(positive["exception_suppression_pair_verified"])
        self.assertTrue(bypass["exception_suppression_pair_verified"])

    def test_exception_pair_rejects_missing_block_suppression(self):
        positive = self.positive("release-smoke-exception")
        positive["upstream_hit_delta"] = 1
        with self.assertRaises(MODULE.SmokeFailure):
            self.driver.validate_exception_pair(
                "release-smoke-exception",
                "wcf-release-smoke-exception",
                "wcf-release-smoke-exception approved-smoke-exception",
                positive,
            )

    def test_local_priority_override_requires_exact_complete_order(self):
        self.driver.managed["R-EN-PII-003"] = {
            "id": "R-EN-PII-003",
            "version": "pack-v1",
            "status": "active",
            "configured_action": "monitor",
            "effective_action": "monitor",
            "priority": 40,
        }
        ordered = [
            "release-smoke-priority-override",
            "release-smoke-data",
            "release-smoke-monitor",
            "R-EN-PII-003",
        ]
        result = {
            "id": "release-smoke-priority-override",
            "request_id": "priority-request",
            "status": 403,
            "upstream_hit_delta": 0,
            "signed_override_applied": True,
            "matched_rules": ["application-policy"] + ordered,
            "rule_outcomes": [self.driver.expected_outcome(rule_id) for rule_id in ordered],
            "gateway_activity_verified": True,
        }

        summary = self.driver.validate_local_priority_override(result)
        self.assertEqual(summary["scope"], "local_deterministic_5_10_20")
        self.assertEqual(summary["custom_priorities"], [5, 10, 20])
        self.assertEqual(summary["complete_priorities"], [5, 10, 20, 40])
        self.assertEqual(summary["not_a_substitute_for"], "production_v2_descriptor_5_20_50")
        self.assertTrue(summary["override_applied"])
        self.assertTrue(result["priority_override_order_verified"])

        result["rule_outcomes"][1], result["rule_outcomes"][2] = (
            result["rule_outcomes"][2], result["rule_outcomes"][1]
        )
        with self.assertRaises(MODULE.SmokeFailure):
            self.driver.validate_local_priority_override(result)

    def test_negative_control_rejects_gateway_activity_divergence(self):
        entry = self.empty_entry()
        gateway = self.gateway_for(entry)
        gateway["matched_rules"] = []
        self.driver.send_prompt = lambda _case, _prompt: (200, 1, entry, gateway)
        with self.assertRaises(MODULE.SmokeFailure):
            self.driver.validate_absent_rule(
                "negative", "ordinary synthetic", "release-smoke-block",
            )


class PlatformPayloadTests(unittest.TestCase):
    class Response:
        status = 200

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        @staticmethod
        def read():
            return b"{}"

    def test_macos_payload_uses_the_model_identity_required_from_activity(self):
        with tempfile.TemporaryDirectory() as temporary:
            hit_path = pathlib.Path(temporary) / "hits.jsonl"
            driver = object.__new__(MODULE.Driver)
            driver.args = types.SimpleNamespace(
                platform="macos",
                ai_url="https://claude.ai/v1/messages",
                upstream_hits=str(hit_path),
                verify_gateway_activity=False,
            )
            driver.policy_version = "policy-v1"
            driver.bundle_version = "bundle-v1"
            driver.application_policy_version = "apps-v1"
            driver.managed = {}
            driver.custom = {}
            captured = {}

            class Opener:
                @staticmethod
                def open(request, timeout):
                    captured.update(json.loads(request.data))
                    with hit_path.open("a", encoding="utf-8") as stream:
                        stream.write("{}\n")
                    return PlatformPayloadTests.Response()

            driver.proxy_opener = Opener()
            driver.recent_request_ids = lambda: set()
            driver.wait_for_activity = lambda _prompt, _ids: {
                "request_id": "request-1",
                "policy_version": "policy-v1",
                "bundle_version": "bundle-v1",
                "provider": "Claude",
                "model": "claude-wcf-macos-smoke",
                "duration_ms": 1,
                "streaming": False,
                "input_tokens": 3,
                "output_tokens": 2,
                "total_tokens": 5,
                "matched_rules": ["application-policy"],
                "rule_outcomes": [],
                "application_policy_version": "apps-v1",
                "application_id": "claude",
                "application_intent": "inherit",
                "application_disposition": "monitor",
                "application_reason": "application_monitor_only",
            }

            status, hit_delta, _entry, gateway = driver.send_prompt(
                "macos-case", "ordinary synthetic",
            )
            self.assertEqual(status, 200)
            self.assertEqual(hit_delta, 1)
            self.assertIsNone(gateway)
            self.assertEqual(captured["model"], "claude-wcf-macos-smoke")


if __name__ == "__main__":
    unittest.main()
