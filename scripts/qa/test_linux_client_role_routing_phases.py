#!/usr/bin/env python3

import copy
import importlib.util
from pathlib import Path
import unittest
from unittest import mock
from types import SimpleNamespace


SPEC = importlib.util.spec_from_file_location(
    "role_routing_phases", Path(__file__).with_name("linux-client-role-routing-phases.py")
)
PHASES = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(PHASES)


class MacOSRoutingBundleTests(unittest.TestCase):
    def setUp(self):
        self.driver = PHASES.Driver.__new__(PHASES.Driver)

    def bundle(self, mode="all_plus_exclusions", stage="initial"):
        # The enrollment fixture signs Windows defaults alongside macOS policy.
        carveouts = [
            {"type": "host", "value": "excluded-ai.test"},
            {"type": "path", "value": "/internal"},
            {"type": "contains", "value": "direct-token"},
            {"type": "regex", "value": r"^https://secure\.[^/]+/private"},
        ]
        exclusions = {"windows": [dict(item) for item in carveouts]}
        exclusions["windows"][0]["value"] = "example.com"
        if mode == "all_plus_exclusions":
            selected = {
                "initial": carveouts,
                "replacement": [{"type": "path", "value": "/replacement"}],
                "removed": [],
            }[stage]
            exclusions["macos"] = selected + copy.deepcopy(
                PHASES.Driver.MACOS_OPERATOR_SAFETY_EXCLUSIONS
            )
        return {
            "traffic_modes": {"windows": "all_plus_exclusions", "macos": mode},
            "traffic_exclusions": exclusions,
            "evidence_proof": {"version": "1", "key_id": "fixture", "signature": "fixture"},
        }

    def test_macos_policy_accepts_other_platforms_through_exclusion_lifecycle(self):
        for stage in ("initial", "replacement", "removed"):
            with self.subTest(stage=stage):
                self.driver.validate_macos_routing_bundle(
                    "all_plus_exclusions", stage, self.bundle(stage=stage)
                )

    def test_isolated_modes_allow_windows_exclusions_but_no_macos_exclusions(self):
        for mode in ("ai_only", "all"):
            with self.subTest(mode=mode):
                bundle = self.bundle(mode=mode)
                self.driver.validate_macos_routing_bundle(mode, None, bundle)
                bundle["traffic_exclusions"]["macos"] = [{"type": "host", "value": "unexpected.test"}]
                with self.assertRaisesRegex(PHASES.SmokeFailure, "wrong signed traffic_exclusions"):
                    self.driver.validate_macos_routing_bundle(mode, None, bundle)

    def test_windows_mode_cannot_substitute_for_missing_or_wrong_macos_mode(self):
        for actual in (None, "ai_only", "all"):
            with self.subTest(actual=actual):
                bundle = self.bundle()
                if actual is None:
                    del bundle["traffic_modes"]["macos"]
                else:
                    bundle["traffic_modes"]["macos"] = actual
                with self.assertRaisesRegex(PHASES.SmokeFailure, "wrong signed traffic_modes"):
                    self.driver.validate_macos_routing_bundle("all_plus_exclusions", "initial", bundle)

    def test_macos_exclusions_must_match_exactly(self):
        for change in ("missing", "extra", "wrong_value", "missing_operator_host"):
            with self.subTest(change=change):
                bundle = self.bundle()
                exclusions = bundle["traffic_exclusions"]["macos"]
                if change == "missing":
                    del bundle["traffic_exclusions"]["macos"]
                elif change == "extra":
                    exclusions.append({"type": "host", "value": "unexpected.test"})
                elif change == "wrong_value":
                    exclusions[0]["value"] = "example.com"
                else:
                    exclusions.pop()
                with self.assertRaisesRegex(PHASES.SmokeFailure, "wrong signed traffic_exclusions"):
                    self.driver.validate_macos_routing_bundle("all_plus_exclusions", "initial", bundle)

    def test_signed_evidence_proof_is_still_required(self):
        for field in ("version", "key_id", "signature"):
            with self.subTest(field=field):
                bundle = self.bundle()
                del bundle["evidence_proof"][field]
                with self.assertRaisesRegex(PHASES.SmokeFailure, "signed evidence proof is missing"):
                    self.driver.validate_macos_routing_bundle("all_plus_exclusions", "initial", bundle)


class DesktopPhaseBundleTests(unittest.TestCase):
    def setUp(self):
        self.driver = PHASES.Driver.__new__(PHASES.Driver)

    def bundle(self, phase):
        bundle = MacOSRoutingBundleTests().bundle()
        role = {
            "name": "release-smoke", "mode": "monitor", "pii_policy": "log",
            "models_allow": [], "tools_allow": [], "tools_deny": [],
            "scopes_allow": [], "scopes_deny": [], "topics_deny": [],
            "requests_per_minute": 0, "tokens_per_day": 0,
        }
        if phase in ("role-model-block", "role-model-monitor"):
            role["models_allow"] = ["claude-wcf-linux-allowed"]
        if phase in ("role-model-block", "role-pii-block"):
            role["mode"] = "block"
        if phase in ("role-pii-block", "role-pii-monitor"):
            role["pii_policy"] = "block"
        if phase == "role-rpm":
            role["requests_per_minute"] = 1
        if phase == "role-token-budget":
            role["tokens_per_day"] = 16
        bundle.update({
            "assigned_role": "release-smoke", "policies": [role],
            "application_policy": {
                "mode": "monitor_only" if phase == "monitor" else "denylist",
                "services": [{"id": "claude", "domain": "claude.ai", "intent": "inherit"}],
            },
        })
        if phase in PHASES.Driver.ROUTING_PHASES:
            mode = phase.removeprefix("routing-").replace("-", "_")
            bundle["traffic_modes"]["linux"] = mode
            if mode == "all_plus_exclusions":
                bundle["traffic_exclusions"]["linux"] = [{"type": "host", "value": "excluded-ai.test"}]
        return bundle

    def test_roles_and_monitor_preserve_independent_desktop_policy(self):
        for phase in PHASES.Driver.ROLE_PHASES + ["monitor"]:
            with self.subTest(phase=phase):
                self.driver.validate_bundle(phase, self.bundle(phase))

    def test_roles_and_monitor_reject_lingering_linux_routing(self):
        for phase in PHASES.Driver.ROLE_PHASES + ["monitor"]:
            for field, value in (
                ("traffic_modes", "all"),
                ("traffic_exclusions", [{"type": "host", "value": "unexpected.test"}]),
            ):
                with self.subTest(phase=phase, field=field):
                    bundle = self.bundle(phase)
                    bundle[field]["linux"] = value
                    with self.assertRaises(PHASES.SmokeFailure):
                        self.driver.validate_bundle(phase, bundle)

    def test_linux_routing_phases_validate_linux_entry_in_mixed_bundle(self):
        for phase in PHASES.Driver.ROUTING_PHASES:
            with self.subTest(phase=phase):
                bundle = self.bundle(phase)
                self.driver.validate_bundle(phase, bundle)
                del bundle["traffic_modes"]["linux"]
                with self.assertRaisesRegex(PHASES.SmokeFailure, "wrong Linux traffic_modes"):
                    self.driver.validate_bundle(phase, bundle)

    def test_other_platform_exclusions_cannot_substitute_for_linux(self):
        bundle = self.bundle("routing-all-plus-exclusions")
        del bundle["traffic_exclusions"]["linux"]
        with self.assertRaisesRegex(PHASES.SmokeFailure, "wrong signed traffic_exclusions"):
            self.driver.validate_bundle("routing-all-plus-exclusions", bundle)


class RouteActivityTests(unittest.TestCase):
    def setUp(self):
        self.driver = PHASES.Driver.__new__(PHASES.Driver)
        self.driver.args = SimpleNamespace(gateway_url="http://127.0.0.1:18431")
        self.entry = {"request_id": "probe", "host": "unlisted-ai.test", "path": "/probe",
                      "method": "GET", "status_code": 200, "action": "direct"}
        self.entries = [self.entry]
        self.ai_requests = 2
        self.driver.dashboard_json = mock.Mock(side_effect=lambda path:
            self.entries if path == "/api/requests" else {"stats": {"ai_requests": self.ai_requests}})
        self.driver.direct_json = mock.Mock(return_value={"usage_events": []})

    def verify(self, expected=1):
        return self.driver.verify_route_activity(
            "fixture", "https://unlisted-ai.test/probe", {"earlier"}, 2, expected,
        )

    def test_broad_capture_records_exact_non_ai_request(self):
        result = self.verify()
        self.assertEqual(result, {"local_capture_count": 1, "local_capture_scope_verified": True,
                                  "unrelated_ai_usage_suppressed": True})

    def test_direct_exclusion_has_no_local_capture(self):
        self.entries = []
        self.assertEqual(self.verify(0)["local_capture_count"], 0)
        self.entries = [self.entry]
        with self.assertRaisesRegex(PHASES.SmokeFailure, "unexpected local capture count"):
            self.verify(0)

    def test_pending_record_must_complete_before_success(self):
        self.entries = [{**self.entry, "action": "pending"}]
        with mock.patch.object(PHASES.time, "sleep", side_effect=lambda _: setattr(self, "entries", [self.entry])):
            self.assertEqual(self.verify()["local_capture_count"], 1)

    def test_missing_record_exhausts_bounded_wait(self):
        self.entries = []
        with mock.patch.object(PHASES.time, "monotonic", side_effect=[0, 3.1]):
            with self.assertRaisesRegex(PHASES.SmokeFailure, "local capture did not complete"):
                self.verify()

    def test_wrong_request_duplicate_or_ai_classification_is_rejected(self):
        for field, value in (("host", "other.test"), ("path", "/other"), ("method", "POST"),
                             ("status_code", 403), ("action", "blocked"), ("provider", "Shadow AI"),
                             ("shadow_ai", True), ("request_id", "")):
            with self.subTest(field=field):
                self.entries = [{**self.entry, field: value}]
                with self.assertRaises(PHASES.SmokeFailure):
                    self.verify()
        self.entries = [self.entry, {**self.entry, "request_id": "duplicate"}]
        with self.assertRaisesRegex(PHASES.SmokeFailure, "unexpected local capture count"):
            self.verify()

    def test_ai_counter_or_gateway_usage_promotion_is_rejected(self):
        self.ai_requests = 3
        with self.assertRaisesRegex(PHASES.SmokeFailure, "AI request count"):
            self.verify()
        self.ai_requests = 2
        for event in ({"request_id": "probe"}, {"host": "unlisted-ai.test", "path": "/probe"}):
            with self.subTest(event=event):
                self.driver.direct_json.return_value = {"usage_events": [event]}
                with self.assertRaisesRegex(PHASES.SmokeFailure, "gateway AI usage"):
                    self.verify()


if __name__ == "__main__":
    unittest.main()
