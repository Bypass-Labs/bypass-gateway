#!/usr/bin/env python3

import copy
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock
from types import SimpleNamespace


SPEC = importlib.util.spec_from_file_location(
    "role_routing_phases", Path(__file__).with_name("linux-client-role-routing-phases.py")
)
PHASES = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(PHASES)


class IsolatedMacOSModeTests(unittest.TestCase):
    def driver(self):
        driver = PHASES.Driver.__new__(PHASES.Driver)
        driver.set_phase = mock.Mock()
        driver.set_macos_routing = mock.Mock(return_value=({}, {}))
        driver.exercise_routing = mock.Mock()
        driver.require_operator_safe_pac = mock.Mock()
        return driver

    def test_mode_checks_use_neutral_application_policy_and_explicit_transport(self):
        driver = self.driver()
        driver.exercise_isolated_macos_modes()
        driver.set_phase.assert_called_once_with("routing-ai-only")
        self.assertEqual(driver.set_macos_routing.call_args_list, [
            mock.call("ai_only"), mock.call("all"), mock.call("all_plus_exclusions", "initial")])
        self.assertEqual(driver.exercise_routing.call_args_list, [
            mock.call("macos-routing-ai-only", "ai_only", {}, native_system_routing=False),
            mock.call("macos-routing-all", "all", {}, native_system_routing=False)])
        driver.require_operator_safe_pac.assert_called_once_with()

    def test_failed_mode_check_still_restores_operator_exclusions(self):
        driver = self.driver()
        driver.exercise_routing.side_effect = PHASES.SmokeFailure("probe failed")
        with self.assertRaisesRegex(PHASES.SmokeFailure, "probe failed"):
            driver.exercise_isolated_macos_modes()
        self.assertEqual(driver.set_macos_routing.call_args_list[-1],
                         mock.call("all_plus_exclusions", "initial"))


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
                "replacement": [{"type": "path", "value": "/replacement"},
                                {"type": "host", "value": "unlisted-ai.test"}],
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

    def test_replacement_requires_both_native_host_and_full_url_path_rules(self):
        for missing in (0, 1):
            with self.subTest(missing=missing):
                bundle = self.bundle(stage="replacement")
                bundle["traffic_exclusions"]["macos"].pop(missing)
                with self.assertRaisesRegex(PHASES.SmokeFailure, "wrong signed traffic_exclusions"):
                    self.driver.validate_macos_routing_bundle("all_plus_exclusions", "replacement", bundle)


class DesktopPhaseBundleTests(unittest.TestCase):
    def setUp(self):
        self.driver = PHASES.Driver.__new__(PHASES.Driver)

    def bundle(self, phase):
        bundle = MacOSRoutingBundleTests().bundle()
        role = {
            "name": "release-smoke", "mode": "monitor", "pii_policy": "log",
            "models_allow": list(PHASES.Driver.FIXTURE_MODELS), "tools_allow": [], "tools_deny": [],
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

    def test_missing_extra_and_denied_model_grants_cannot_mask_other_checks(self):
        for phase in PHASES.Driver.ROLE_PHASES + PHASES.Driver.ROUTING_PHASES + ["monitor"]:
            for models in ([], ["*"], ["claude-wcf-linux-denied"]):
                with self.subTest(phase=phase, models=models):
                    bundle = self.bundle(phase)
                    bundle["policies"][0]["models_allow"] = models
                    with self.assertRaises(PHASES.SmokeFailure):
                        self.driver.validate_bundle(phase, bundle)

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


class CurrentRoleEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.driver = PHASES.Driver.__new__(PHASES.Driver)
        self.driver.args = SimpleNamespace(platform="macos", expected_version="1.2.3", upstream_hits="unused")
        self.driver.device_id = "fixture-device"
        self.driver.results = []
        self.bundle = {"policy_version": "pv_fixture", "bundle_version": "pb_fixture",
                       "assigned_role": "release-smoke", "evidence_proof": {"signature": "fixture"}}
        self.entry = {"request_id": "fixture-request", "status_code": 403, "verdict": "block",
                      "matched_rules": [], "rule_outcomes": [], "policy_role": "release-smoke",
                      "policy_version": "pv_fixture", "bundle_version": "pb_fixture",
                      "provider": "Claude", "detection": "Model denied: no applicable policy role allows this model"}
        self.event = dict(self.entry, usage_schema_version=2, source="macos", version="1.2.3",
                          device_id="fixture-device", host="claude.ai", path="/v1/messages",
                          evidence_proof=self.bundle["evidence_proof"])
        self.case = {"id": "model-block", "phase": "role-model-block", "prompt": "synthetic",
                     "model": "claude-wcf-linux-denied", "status": 403, "verdict": "block",
                     "upstream_delta": 0, "local_rules": [], "gateway_rules": [], "outcomes": []}
        self.driver.recent_request_ids = mock.Mock(return_value=set())
        self.driver.send_prompt = mock.Mock(return_value=(403, {}, b'{"rule":"release-smoke"}', 32))
        self.driver.wait_for_local_entry = mock.Mock(return_value=self.entry)
        self.driver.wait_for_gateway_event = mock.Mock(return_value=self.event)

    def exercise(self):
        with mock.patch.object(PHASES, "line_count", return_value=0):
            self.driver.exercise_role(self.case, self.bundle)

    def test_current_role_identity_is_verified_without_pseudo_rules(self):
        self.exercise()
        self.assertTrue(self.driver.results[0]["policy_role_verified"])
        self.assertEqual(self.driver.results[0]["policy_role"], "release-smoke")

    def test_missing_or_forged_local_and_gateway_roles_are_rejected(self):
        for location in (self.entry, self.event):
            for value in (None, "forged-role"):
                with self.subTest(location=location is self.entry, value=value):
                    location["policy_role"] = value
                    with self.assertRaisesRegex(PHASES.SmokeFailure, "role identity"):
                        self.exercise()
            location["policy_role"] = "release-smoke"

    def test_legacy_pseudo_rule_cannot_substitute_for_role_identity(self):
        self.entry["matched_rules"] = ["release-smoke"]
        with self.assertRaisesRegex(PHASES.SmokeFailure, "role/rule markers"):
            self.exercise()


class RouteActivityTests(unittest.TestCase):
    def test_failure_diagnostic_bounds_rows_and_removes_private_fields(self):
        entry = {"host": "private.example", "path": "/private", "request_id": "secret",
                 "method": "private-method", "action": "private-action", "status_code": 502,
                 "detection": "private content", "body": "secret"}
        result = PHASES.sanitized_route_activity([entry] * 11, "https://excluded-ai.test/probe", 0)
        self.assertEqual(result["observed_count"], 11)
        self.assertEqual(len(result["entries"]), 10)
        self.assertNotIn("private", json.dumps(result))
        self.assertNotIn("secret", json.dumps(result))
        transport = dict(entry, host="unlisted-ai.test", path="", method="CONNECT", action="error",
                         detection="TLS interception received an invalid HTTP request")
        row = PHASES.sanitized_route_activity([transport], "https://excluded-ai.test/probe", 0)["entries"][0]
        self.assertEqual(row["host"], "unlisted-ai.test")
        self.assertTrue(row["empty_path"])
        self.assertEqual(row["method"], "CONNECT")
        self.assertIn("detection", row)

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

    def test_unrelated_background_handshake_does_not_change_probe_evidence(self):
        background = {"request_id": "background", "host": "background.test", "path": "",
                      "method": "CONNECT", "status_code": 502, "action": "error"}
        self.entries = [background, self.entry]
        self.assertEqual(self.verify()["local_capture_count"], 1)
        self.assertEqual(self.driver.last_route_activity["unrelated_entry_count"], 1)
        self.entries = [background]
        self.assertEqual(self.verify(0)["local_capture_count"], 0)

    def test_probe_host_handshake_failure_and_wrong_host_probe_path_still_fail(self):
        for host, path in ((self.entry["host"], ""), ("wrong-host.test", self.entry["path"])):
            self.entries = [self.entry, {"request_id": "failure", "host": host, "path": path,
                                        "method": "CONNECT", "status_code": 502, "action": "error"}]
            with self.subTest(host=host, path=path), self.assertRaisesRegex(
                    PHASES.SmokeFailure, "unexpected local capture count"):
                self.verify()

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


class FailureDiagnosticsTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        (self.root / "logs").mkdir()
        self.log = self.root / "logs/wcf-client.err"
        self.driver = PHASES.Driver.__new__(PHASES.Driver)
        self.driver.args = SimpleNamespace(client_config=str(self.root / "client-config.json"))
        self.driver.last_dashboard_status = {"routing_busy": True}
        self.driver.last_dashboard_status_at = 123
        self.driver.dashboard_json = mock.Mock(side_effect=AssertionError("no diagnostic network request"))

    def test_status_drops_credentials_bodies_ids_and_arbitrary_error_text(self):
        result = PHASES.sanitized_failure_status({
            "routing_busy": True, "policy_sync_ready": False, "routing_partial": "SECRET",
            "routing_code": "routing_inspection_busy", "routing_state": "error",
            "routing_operation": "SECRET", "auth_token": "SECRET", "request_body": "SECRET",
            "device_id": "SECRET", "policy_version": "SECRET", "bundle_version": "SECRET",
            "policy_sync_error": "reconcile native routing policy: WCF is already reconciling or inspecting macOS routing. SECRET",
        })
        self.assertNotIn("SECRET", json.dumps(result))
        self.assertEqual(result["policy_sync_error_codes"], ["routing_inspection_busy", "policy_routing_reconcile"])
        self.assertTrue(result["routing_busy"])
        self.assertNotIn("routing_partial", result)
        self.assertIsNone(PHASES.sanitized_failure_status([]))

    def test_text_and_json_events_retain_only_fixed_classifications_and_timestamps(self):
        self.log.write_text(
            'time=2026-10-22T20:35:51.604-07:00 level=WARN msg=policy_sync_failed err="reconcile native routing policy: WCF is already reconciling or inspecting macOS routing. SECRET" token=SECRET\n'
            + json.dumps({"time": "SECRET", "msg": "routing_generation_fail_closed_cleanup_failed",
                          "generation_err": "the privileged routing lease ended SECRET", "cleanup_err": "SECRET"}) + "\n"
            + json.dumps({"msg": "unrelated_event", "err": "SECRET"}) + "\nmalformed SECRET\n")
        result = self.driver.capture_failure_diagnostics()
        self.assertTrue(result["runtime_log_available"])
        self.assertNotIn("SECRET", json.dumps(result))
        self.assertEqual(len(result["events"]), 2)
        self.assertEqual(result["events"][0]["time"], "2026-10-22T20:35:51.604-07:00")
        self.assertIn("routing_lease_ended", result["events"][1]["error_codes"])
        self.assertNotIn("time", result["events"][1])
        self.driver.dashboard_json.assert_not_called()

    def test_log_reads_only_bounded_tail_and_retains_at_most_64_events(self):
        line = 'time=2026-10-22T20:35:51Z level=WARN msg=policy_sync_failed err=SECRET\n'
        self.log.write_text("X" * (1024 * 1024) + "\n" + line * 80)
        with mock.patch.object(PHASES.os, "read", wraps=os.read) as read:
            result = self.driver.capture_failure_diagnostics()
        self.assertEqual(read.call_args.args[1], 64 * 1024)
        self.assertEqual(len(result["events"]), 64)
        self.assertNotIn("SECRET", json.dumps(result))

    def test_unavailable_symlink_and_fifo_logs_do_not_replace_original_failure(self):
        self.assertFalse(self.driver.capture_failure_diagnostics()["runtime_log_available"])
        target = self.root / "private"
        target.write_text("SECRET")
        self.log.symlink_to(target)
        self.assertFalse(self.driver.capture_failure_diagnostics()["runtime_log_available"])
        self.log.unlink()
        os.mkfifo(self.log)
        self.assertFalse(self.driver.capture_failure_diagnostics()["runtime_log_available"])

    def test_primary_capture_precedes_reset_and_survives_reset_failure(self):
        self.log.write_text('time=2026-10-22T20:35:51Z level=WARN msg=policy_sync_failed err=SECRET\n')
        self.driver.phase_changes = []
        self.driver.results = []
        self.driver.routing_results = []
        self.driver.run = mock.Mock(side_effect=PHASES.SmokeFailure("primary failure"))
        def reset(*_):
            self.log.unlink()
            self.driver.last_dashboard_status = {"routing_busy": False}
            raise PHASES.SmokeFailure("reset failure")
        self.driver.set_macos_routing = reset
        ca = self.root / "ca.pem"
        ca.touch()
        output = self.root / "output.json"
        argv = ["phases", "--platform", "macos", "--macos-native-safe-only", "--ca-cert", str(ca)]
        for name in ("expected-version", "client-config", "policy-cache", "quota-state", "upstream-hits"):
            argv.extend(["--" + name, str(self.root / name)])
        argv.extend(["--output", str(output)])
        with mock.patch.object(PHASES.sys, "argv", argv), mock.patch.object(PHASES, "Driver", return_value=self.driver):
            with self.assertRaisesRegex(PHASES.SmokeFailure, "primary failure"):
                PHASES.main()
        result = json.loads(output.read_text())
        self.assertEqual(result["error"], "primary failure")
        self.assertEqual(result["reset_error"], "reset failure")
        self.assertTrue(result["failure_diagnostics"]["status"]["routing_busy"])
        self.assertTrue(result["failure_diagnostics"]["runtime_log_available"])
        self.assertEqual(len(result["failure_diagnostics"]["events"]), 1)
        self.assertNotIn("SECRET", json.dumps(result))
        self.driver.dashboard_json.assert_not_called()


if __name__ == "__main__":
    unittest.main()
