#!/usr/bin/env python3

import copy
import importlib.util
from pathlib import Path
import unittest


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


if __name__ == "__main__":
    unittest.main()
