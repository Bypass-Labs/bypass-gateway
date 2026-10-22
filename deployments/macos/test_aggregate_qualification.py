#!/usr/bin/env python3

from __future__ import annotations

import argparse
import copy
import gzip
import hashlib
import importlib.util
import json
import shutil
import subprocess
import tempfile
import unittest
import uuid
import zipfile
from pathlib import Path


SCRIPT = Path(__file__).with_name("aggregate-qualification.py")
REPO_ROOT = SCRIPT.parents[2]
MANAGED_RULE_CORPUS = REPO_ROOT / "internal/detection/rules/builtin/testdata/managed-rule-corpus.json"
SUPPORT_MATRIX = REPO_ROOT / "deployments/macos/macos-support-matrix.json"
PRIOR_RELEASE_BOOTSTRAP = REPO_ROOT / "deployments/macos/prior-release-bootstrap.json"
SPEC = importlib.util.spec_from_file_location("aggregate_macos_qualification", SCRIPT)
assert SPEC is not None and SPEC.loader is not None
AGGREGATOR = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(AGGREGATOR)


COMMIT = "0123456789abcdef0123456789abcdef01234567"
VERSION = "4.5.6"
REQUEST_ID = "de305d54-75b4-431b-adb2-eb6b9e546014"
OPENSSL = shutil.which("openssl")


@unittest.skipUnless(OPENSSL, "OpenSSL is required for detached-signature tests")
class QualificationAggregatorTests(unittest.TestCase):
    @staticmethod
    def request_id(number: int) -> str:
        return str(uuid.UUID(int=number))

    @staticmethod
    def write_json(path: Path, value: object) -> None:
        path.write_text(json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n", encoding="utf-8")

    @staticmethod
    def sign(private_key: Path, evidence: Path, signature: Path) -> None:
        subprocess.run(
            [OPENSSL, "dgst", "-sha256", "-sign", private_key, "-out", signature, evidence],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

    @staticmethod
    def digest(path: Path) -> str:
        return hashlib.sha256(path.read_bytes()).hexdigest()

    @staticmethod
    def production_request_count(payload: dict[str, object]) -> int:
        request_ids: list[str] = []
        request_ids.extend(browser["request_id"] for browser in payload["browsers"])
        for case in payload["rule_cases"]:
            request_ids.extend((case["request_id"], case["control_request_id"]))
        for case in payload["application_policy_cases"]:
            request_ids.extend((case["listed_request_id"], case["unlisted_request_id"]))
        for case in payload["routing_cases"]:
            request_ids.extend((case["primary_request_id"], case["control_request_id"]))
        return len(set(request_ids))

    def fixture(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        package = root / "wcf-client-macos-universal.pkg"
        package.write_bytes(b"exact signed notarized package bytes")
        extension = root / "wcf-sensor-chrome.zip"
        with zipfile.ZipFile(extension, "w") as bundle:
            bundle.writestr(
                "manifest.json",
                json.dumps(
                    {
                        "manifest_version": 3,
                        "name": "Bypass Gateway Sensor",
                        "version": "0.2.0",
                    }
                ),
            )
            bundle.writestr("dist/background.js", "export {};\n")
            bundle.writestr("icons/icon16.png", b"synthetic-icon")
        identity = {
            "package_filename": package.name,
            "package_sha256": self.digest(package),
            "source_commit": COMMIT,
            "version": VERSION,
            "build": COMMIT,
        }
        native = {
            "schema_version": 2,
            "attestation_type": "native",
            "qualification_contract": "macos_desktop_package_native_attestation_v2",
            "qualification_level": "candidate",
            "qualified": True,
            **identity,
            "package_trust": "developer_id_notarized",
            "extension_filename": "wcf-sensor-chrome.zip",
            "extension_zip_sha256": self.digest(extension),
            "extension_version": "0.2.0",
            "custom_rule_classes": 7,
            "chrome_extension_full_rule_parity": True,
            "chrome_extension_install_mode": "macos-ui",
            "chrome_extension_profiles": 2,
            "chrome_extension_policy_cases": 242,
            "chrome_extension_usage_events": 170,
            "chrome_extension_sensor_events": 384,
            "chrome_extension_restart_verified": True,
            "operator_openai_access_protected": True,
            "watchdog_verified": True,
            "native_mock_qualified": True,
            "production_enrollment": False,
            "safari_verified": False,
            "prior_version_upgrade_verified": False,
            "full_parity_qualified": False,
        }
        safari = {
            "schema_version": 1,
            "attestation_type": "safari",
            "qualification_contract": "macos_shipping_safari_activity_v1",
            "qualified": True,
            "safari_verified": True,
            "shipping_safari_verified": True,
            "system_pac_verified": True,
            "login_keychain_trust_verified": True,
            "accept_insecure_certs": False,
            "local_activity_verified": True,
            "gateway_activity_verified": True,
            "upstream_hit_verified": True,
            "webdriver_session_closed": True,
            **identity,
            "safari_version": "26.3.1",
            "safari_build": "21623.2.7.111.2",
            "safaridriver": "shipping",
            "host_macos": "26.3.1",
            "host_architecture": "arm64",
            "pac_service_count": 3,
            "ca_sha256": "a" * 64,
            "request_path": "/safari-browser-smoke/0123456789abcdef01234567",
            "request_id": REQUEST_ID,
            "policy_version": "policy-4",
            "bundle_version": "bundle-9",
            "provider": "Claude",
            "verdict": "observe",
        }

        production_dir = root / "production-evidence"
        production_dir.mkdir()
        request_number = 1

        def next_request() -> str:
            nonlocal request_number
            result = self.request_id(request_number)
            request_number += 1
            return result

        production_tenant_hash = "b" * 64
        production_device_hash = "c" * 64
        initial_policy_version = "prod-policy-8"
        initial_bundle_version = "prod-bundle-13"
        initial_application_policy_version = "prod-application-initial"
        browser_application_id_sha256 = AGGREGATOR.utf8_sha256("claude")

        browsers = []
        for browser, browser_identity in (
            ("chrome", "chrome-profile-1"),
            ("chrome", "chrome-profile-2"),
            ("safari", "shipping-safari"),
        ):
            browsers.append(
                {
                    "browser": browser,
                    "browser_identity": browser_identity,
                    "browser_version": "126.0" if browser == "chrome" else "26.3.1",
                    "request_id": next_request(),
                    "activity_source": "macos",
                    "device_id_sha256": production_device_hash,
                    "policy_version": initial_policy_version,
                    "bundle_version": initial_bundle_version,
                    "application_policy_version": initial_application_policy_version,
                    "application_id_sha256": browser_application_id_sha256,
                    "native_traffic_verified": True,
                    "local_activity_verified": True,
                    "admin_activity_verified": True,
                    "privacy_sanitized": True,
                }
            )
        corpus = json.loads(MANAGED_RULE_CORPUS.read_text(encoding="utf-8"))
        rule_cases = []
        for index, item in enumerate(corpus):
            # The exact release-smoke policy has 17 monitored and 34 blocked
            # managed positives. Together with the custom monitor case and
            # the nine phase receipts this yields 85 usage events/profile.
            action = "monitor" if index < 17 else "block"
            rule_cases.append(
                {
                    "case_id": f"managed-{index + 1}",
                    "rule_id": item["id"],
                    "rule_version": 1,
                    "rule_kind": "managed",
                    "request_id": next_request(),
                    "control_request_id": next_request(),
                    "activity_source": "macos",
                    "device_id_sha256": production_device_hash,
                    "policy_version": initial_policy_version,
                    "bundle_version": initial_bundle_version,
                    "application_policy_version": initial_application_policy_version,
                    "configured_action": action,
                    "effective_action": action,
                    "positive_input_sha256": AGGREGATOR.utf8_sha256(item["sample"]),
                    "near_miss_input_sha256": AGGREGATOR.utf8_sha256(item["near_miss"]),
                    "positive_upstream_hits": 0 if action == "block" else 1,
                    "control_upstream_hits": 1,
                    "local_activity_verified": True,
                    "admin_activity_verified": True,
                    "control_activity_verified": True,
                    "privacy_sanitized": True,
                }
            )
        custom_cases = []
        for index, (taxonomy, behavior) in enumerate(
            AGGREGATOR.EXPECTED_CUSTOM_BEHAVIORS.items(), start=1
        ):
            custom_cases.append(
                {
                    "case_id": "custom-" + taxonomy.replace("_", "-"),
                    "rule_id": f"qa-custom-{index}",
                    "rule_version": 2 if taxonomy == "priority_override_order" else 1,
                    "rule_kind": "custom",
                    "request_id": next_request(),
                    "control_request_id": next_request(),
                    "activity_source": "macos",
                    "device_id_sha256": production_device_hash,
                    "policy_version": initial_policy_version,
                    "bundle_version": initial_bundle_version,
                    "application_policy_version": initial_application_policy_version,
                    "configured_action": behavior["configured_action"],
                    "effective_action": behavior["effective_action"],
                    "positive_upstream_hits": (
                        0 if behavior["effective_action"] == "block" else 1
                    ),
                    "control_upstream_hits": 1,
                    "local_activity_verified": True,
                    "admin_activity_verified": True,
                    "control_activity_verified": True,
                    "privacy_sanitized": True,
                    "behavior_taxonomy": taxonomy,
                    "rule_lineage_sha256": AGGREGATOR.utf8_sha256(
                        f"qa-custom-lineage-{index}"
                    ),
                    "rule_descriptor_sha256": "0" * 64,
                    "priority": behavior["priority"],
                    "override_applied": behavior["override_applied"],
                    "condition_facet": behavior["condition_facet"],
                    "exception_facet": behavior["exception_facet"],
                    "positive_input_sha256": AGGREGATOR.utf8_sha256(
                        f"qa custom positive probe {taxonomy}"
                    ),
                    "control_input_sha256": AGGREGATOR.utf8_sha256(
                        f"qa custom control probe {taxonomy}"
                    ),
                    "positive_match_count": len(behavior["positive_match_taxonomies"]),
                    "positive_matched_rule_order_sha256": "0" * 64,
                    "control_match_count": 0,
                    "control_matched_rule_order_sha256": (
                        AGGREGATOR.EMPTY_CANONICAL_ARRAY_SHA256
                    ),
                }
            )
        custom_by_taxonomy = {case["behavior_taxonomy"]: case for case in custom_cases}
        for taxonomy, case in custom_by_taxonomy.items():
            matched_ids = [
                custom_by_taxonomy[item]["rule_id"]
                for item in AGGREGATOR.EXPECTED_CUSTOM_BEHAVIORS[taxonomy][
                    "positive_match_taxonomies"
                ]
            ]
            case["positive_matched_rule_order_sha256"] = AGGREGATOR.canonical_json_sha256(
                matched_ids
            )
            case["rule_descriptor_sha256"] = AGGREGATOR.custom_rule_descriptor_digest(case)
        rule_cases.extend(custom_cases)
        application_cases = []
        listed_application_sha256 = AGGREGATOR.utf8_sha256("qa-listed-application")
        unlisted_application_sha256 = AGGREGATOR.utf8_sha256("qa-unlisted-application")
        for index, mode in enumerate(("monitor_only", "denylist", "allowlist"), start=1):
            behavior = AGGREGATOR.EXPECTED_APPLICATION_BEHAVIOR[mode]
            application_cases.append(
                {
                    "case_id": behavior["case_id"],
                    "mode": mode,
                    "policy_revision": index,
                    "activity_source": "macos",
                    "device_id_sha256": production_device_hash,
                    "policy_version": f"prod-application-{mode}-policy",
                    "bundle_version": f"prod-application-{mode}-bundle",
                    "application_policy_version": f"prod-application-{mode}",
                    "listed_application_sha256": listed_application_sha256,
                    "unlisted_application_sha256": unlisted_application_sha256,
                    "listed_request_id": next_request(),
                    "unlisted_request_id": next_request(),
                    "listed_observed_result": behavior["listed_result"],
                    "unlisted_observed_result": behavior["unlisted_result"],
                    "listed_upstream_hits": (
                        0 if behavior["listed_result"] == "block" else 1
                    ),
                    "unlisted_upstream_hits": (
                        0 if behavior["unlisted_result"] == "block" else 1
                    ),
                    "listed_local_activity_verified": True,
                    "listed_admin_activity_verified": True,
                    "unlisted_local_activity_verified": True,
                    "unlisted_admin_activity_verified": True,
                    "privacy_sanitized": True,
                }
            )
        routing_cases = []
        ai_destination_sha256 = AGGREGATOR.utf8_sha256("qa-ai-destination")
        non_ai_destination_sha256 = AGGREGATOR.utf8_sha256("qa-non-ai-destination")
        excluded_destination_sha256 = AGGREGATOR.utf8_sha256("excluded.qa.invalid")
        exclusion_near_miss_sha256 = AGGREGATOR.utf8_sha256("qa-exclusion-near-miss")
        active_signed_exclusions = AGGREGATOR.canonical_traffic_exclusions(
            [
                {"type": "host", "value": "excluded.qa.invalid"},
                {"type": "path", "value": "/qa-direct"},
                *(
                    {"type": "host", "value": host}
                    for host in AGGREGATOR.REQUIRED_OPERATOR_DIRECT_HOSTS
                ),
            ],
            "fixture exclusions",
        )
        exclusion_set_sha256 = AGGREGATOR.canonical_json_sha256(
            active_signed_exclusions
        )
        operator_safety_signed_exclusions = AGGREGATOR.canonical_traffic_exclusions(
            [
                {"type": "host", "value": host}
                for host in AGGREGATOR.REQUIRED_OPERATOR_DIRECT_HOSTS
            ],
            "fixture operator safety exclusions",
        )
        for index, mode in enumerate(("ai_only", "all", "all_plus_exclusions"), start=1):
            behavior = AGGREGATOR.EXPECTED_ROUTING_BEHAVIOR[mode]
            exclusion_mode = mode == "all_plus_exclusions"
            primary_hash, control_hash = (
                (excluded_destination_sha256, exclusion_near_miss_sha256)
                if exclusion_mode
                else (ai_destination_sha256, non_ai_destination_sha256)
            )
            routing_cases.append(
                {
                    "case_id": behavior["case_id"],
                    "mode": mode,
                    "policy_revision": index,
                    "activity_source": "macos",
                    "device_id_sha256": production_device_hash,
                    "policy_version": f"prod-routing-{mode}-policy",
                    "bundle_version": f"prod-routing-{mode}-bundle",
                    "application_policy_version": initial_application_policy_version,
                    "execution_scope": behavior["execution_scope"],
                    "native_system_routing_enabled": behavior[
                        "native_system_routing_enabled"
                    ],
                    "primary_probe_kind": behavior["primary_probe_kind"],
                    "control_probe_kind": behavior["control_probe_kind"],
                    "primary_destination_sha256": primary_hash,
                    "control_destination_sha256": control_hash,
                    "primary_request_id": next_request(),
                    "control_request_id": next_request(),
                    "primary_observed_route": behavior["primary_route"],
                    "control_observed_route": behavior["control_route"],
                    "primary_upstream_hits": 1,
                    "control_upstream_hits": 1,
                    "primary_activity_expected": behavior["primary_route"] == "proxy",
                    "control_activity_expected": behavior["control_route"] == "proxy",
                    "primary_local_activity_verified": behavior["primary_route"] == "proxy",
                    "primary_admin_activity_verified": behavior["primary_route"] == "proxy",
                    "control_local_activity_verified": behavior["control_route"] == "proxy",
                    "control_admin_activity_verified": behavior["control_route"] == "proxy",
                    "active_signed_exclusion_set_sha256": (
                        exclusion_set_sha256
                        if exclusion_mode
                        else AGGREGATOR.EMPTY_CANONICAL_ARRAY_SHA256
                    ),
                    "active_signed_exclusion_count": (
                        len(active_signed_exclusions) if exclusion_mode else 0
                    ),
                    "operator_safety_signed_exclusions": (
                        operator_safety_signed_exclusions if exclusion_mode else []
                    ),
                    "operator_safety_signed_exclusions_sha256": (
                        AGGREGATOR.canonical_json_sha256(
                            operator_safety_signed_exclusions
                        )
                        if exclusion_mode
                        else AGGREGATOR.EMPTY_CANONICAL_ARRAY_SHA256
                    ),
                    "signed_bundle_verified": exclusion_mode,
                    "operator_safety_route_oracle": (
                        [
                            {"host": host, "route": "DIRECT"}
                            for host in AGGREGATOR.REQUIRED_OPERATOR_ROUTE_ORACLE
                        ]
                        if exclusion_mode
                        else []
                    ),
                    "operator_safety_boundary_oracle": (
                        [
                            {"host": host, "route": "PROXY"}
                            for host in AGGREGATOR.REQUIRED_OPERATOR_BOUNDARY_ORACLE
                        ]
                        if exclusion_mode
                        else []
                    ),
                    "exclusion_member_verified": exclusion_mode,
                    "exclusion_near_miss_absent_verified": exclusion_mode,
                    "privacy_sanitized": True,
                }
            )
        production_payload = {
            "schema_version": 3,
            "evidence_type": "production_e2e_cases",
            "qualification_contract": "macos_production_e2e_cases_v3",
            **identity,
            "package_trust": "developer_id_notarized",
            "extension_filename": extension.name,
            "extension_zip_sha256": self.digest(extension),
            "extension_version": "0.2.0",
            "extension_manifest_version": 3,
            "extension_name": "Bypass Gateway Sensor",
            "tenant_id_sha256": production_tenant_hash,
            "device_id_sha256": production_device_hash,
            "policy_version": initial_policy_version,
            "bundle_version": initial_bundle_version,
            "application_policy_version": initial_application_policy_version,
            "host_macos": "14.7.6",
            "host_architecture": "arm64",
            "account_type": "administrator",
            "browsers": browsers,
            "rule_cases": rule_cases,
            "application_policy_cases": application_cases,
            "routing_cases": routing_cases,
            "custom_rule_lifecycle": [],
            "extension_profiles": [],
            "extension_browser_result_count": 260,
            "extension_upstream_hit_count": 170,
            "extension_independent_execution_verified": True,
            "extension_execution_corpus_sha256": AGGREGATOR.utf8_sha256(
                "private-extension-execution-corpus"
            ),
            "desktop_activity_corpus_sha256": "0" * 64,
            "custom_input_hash_contract": AGGREGATOR.CUSTOM_INPUT_HASH_CONTRACT,
            "ai_proposal_review_verified": True,
            "edited_rule_replacement_verified": True,
            "cleanup": {
                "qa_device_revoked": True,
                "baseline_policy_restored": True,
                "custom_rules_retired": True,
                "browser_profiles_removed": True,
                "credentials_removed": True,
            },
        }
        lifecycle_case = custom_by_taxonomy["priority_override_order"]
        version_one_descriptor = AGGREGATOR.utf8_sha256(
            "privacy-safe canonical descriptor for qa lifecycle rule version 1"
        )
        for index, (transition, state, rule_version) in enumerate(
            AGGREGATOR.EXPECTED_CUSTOM_RULE_LIFECYCLE
        ):
            production_payload["custom_rule_lifecycle"].append(
                {
                    "action_id": self.request_id(1000 + index),
                    "observation_id": self.request_id(1100 + index),
                    "observation_source": (
                        "signed_client_bundle_after_admin_policy_history"
                    ),
                    "tenant_id_sha256": production_tenant_hash,
                    "admin_actor_subject_sha256": AGGREGATOR.utf8_sha256(
                        "production-qa-admin-actor"
                    ),
                    "transition": transition,
                    "state": state,
                    "rule_lineage_sha256": lifecycle_case["rule_lineage_sha256"],
                    "rule_version": rule_version,
                    "policy_revision": 100 + index,
                    "policy_version": f"prod-lifecycle-{index + 1}-policy",
                    "bundle_version": f"prod-lifecycle-{index + 1}-bundle",
                    "rule_descriptor_sha256": (
                        version_one_descriptor
                        if rule_version == 1
                        else lifecycle_case["rule_descriptor_sha256"]
                    ),
                    "verified": True,
                }
            )
        managed_rules = {
            item["id"]: {
                "positive_input_sha256": AGGREGATOR.utf8_sha256(item["sample"]),
                "near_miss_input_sha256": AGGREGATOR.utf8_sha256(item["near_miss"]),
            }
            for item in corpus
        }
        managed_by_id = {
            case["rule_id"]: case
            for case in rule_cases
            if case["rule_kind"] == "managed"
        }
        extension_cases = AGGREGATOR.extension_case_expectations(
            managed_rules, managed_by_id, custom_by_taxonomy
        )
        extension_phase_cases = AGGREGATOR.extension_phase_expectations(
            managed_rules, managed_by_id, custom_by_taxonomy
        )

        extension_sensor_number = {1: 0, 2: 0}

        def extension_receipt(
            profile_index: int,
            expected: dict[str, object],
            evidence_id: str,
            policy_identities: dict[str, tuple[str, str, str]],
        ) -> dict[str, object]:
            usage_verified = expected["observed_action"] != "block"
            policy_phase = expected.get("policy_phase", "initial")
            policy_version, bundle_version, _ = policy_identities[policy_phase]
            sensor_ids = []
            for _ in range(expected["sensor_count"]):
                extension_sensor_number[profile_index] += 1
                sensor_ids.append(
                    f"ext-p{profile_index}-s{extension_sensor_number[profile_index]:03d}"
                )
            return {
                "profile_index": profile_index,
                "evidence_id": evidence_id,
                "case_id": expected["case_id"],
                "taxonomy": expected["taxonomy"],
                "rule_id": expected["rule_id"],
                "input_sha256": expected["input_sha256"],
                "observed_action": expected["observed_action"],
                "policy_phase": policy_phase,
                "policy_version": policy_version,
                "bundle_version": bundle_version,
                "activity_verified": True,
                "usage_verified": usage_verified,
                "sensor_verified": True,
                "browser_execution_verified": True,
                "upstream_verified": True,
                "usage_request_id": next_request() if usage_verified else None,
                "sensor_event_ids": sensor_ids,
            }

        for profile_index in (1, 2):
            policy_identities = []
            for phase in AGGREGATOR.EXPECTED_EXTENSION_POLICY_PHASES:
                if phase == "initial":
                    policy_version = production_payload["policy_version"]
                    bundle_version = production_payload["bundle_version"]
                    application_policy_version = production_payload[
                        "application_policy_version"
                    ]
                else:
                    policy_version = f"prod-ext-p{profile_index}-{phase}-policy"
                    bundle_version = f"prod-ext-p{profile_index}-{phase}-bundle"
                    application_policy_version = (
                        f"prod-ext-p{profile_index}-{phase}-application"
                    )
                policy_identities.append(
                    {
                        "phase": phase,
                        "policy_version": policy_version,
                        "bundle_version": bundle_version,
                        "application_policy_version": application_policy_version,
                    }
                )
            policy_identity_by_phase = {
                item["phase"]: (
                    item["policy_version"],
                    item["bundle_version"],
                    item["application_policy_version"],
                )
                for item in policy_identities
            }
            receipts = [
                extension_receipt(
                    profile_index,
                    expected,
                    f"ext-p{profile_index}-r{index:03d}",
                    policy_identity_by_phase,
                )
                for index, expected in enumerate(extension_cases, start=1)
            ]
            phase_receipts = [
                extension_receipt(
                    profile_index,
                    expected,
                    f"ext-p{profile_index}-f{index:02d}",
                    policy_identity_by_phase,
                )
                for index, expected in enumerate(extension_phase_cases, start=1)
            ]
            expected_decision_corpus = [
                AGGREGATOR.expected_extension_decision(
                    expected,
                    policy_identity_by_phase[expected.get("policy_phase", "initial")],
                )
                for expected in extension_cases
            ] + [
                AGGREGATOR.expected_extension_decision(
                    expected, policy_identity_by_phase[expected["policy_phase"]]
                )
                for expected in extension_phase_cases
            ]
            production_payload["extension_profiles"].append(
                {
                    "profile_index": profile_index,
                    "profile_identity_sha256": AGGREGATOR.utf8_sha256(
                        f"production-extension-profile-{profile_index}"
                    ),
                    "extension_device_id_sha256": AGGREGATOR.utf8_sha256(
                        f"production-extension-device-{profile_index}"
                    ),
                    "installation_evidence_id": f"ext-p{profile_index}-install",
                    "restart_evidence_id": f"ext-p{profile_index}-restart",
                    "install_mode": "macos-ui",
                    "restart_verified": True,
                    "traffic_surface": "chrome_extension",
                    "admin_activity_source": "extension",
                    "decision_corpus_sha256": AGGREGATOR.canonical_json_sha256(
                        expected_decision_corpus
                    ),
                    "policy_identities": policy_identities,
                    "receipts": receipts,
                    "phase_receipts": phase_receipts,
                }
            )
        desktop_activity_projections = AGGREGATOR.expected_desktop_activity_corpus(
            production_payload, custom_by_taxonomy
        )
        production_payload["desktop_activity_corpus_sha256"] = (
            AGGREGATOR.canonical_json_sha256(desktop_activity_projections)
        )
        production_payload_path = production_dir / "cases.json"
        self.write_json(production_payload_path, production_payload)
        desktop_bundle_identities = (
            AGGREGATOR.expected_desktop_signed_bundle_identities(production_payload)
        )
        desktop_bundle_wire_digests = [
            {
                **bundle_identity,
                "wire_sha256": AGGREGATOR.canonical_json_sha256(
                    {"fixture_bundle_wire": bundle_identity}
                ),
            }
            for bundle_identity in desktop_bundle_identities
        ]
        desktop_upstream_corpus = AGGREGATOR.expected_desktop_upstream_corpus(
            production_payload
        )
        desktop_upstream_hit_count = sum(
            item["expected_hits"] for item in desktop_upstream_corpus
        )
        desktop_import = {
            "schema_version": 1,
            "evidence_type": "desktop_activity_import",
            "qualification_contract": "macos_production_desktop_activity_import_v1",
            "payload_sha256": self.digest(production_payload_path),
            "source_commit": production_payload["source_commit"],
            "importer_sha256": self.digest(
                REPO_ROOT / "scripts/qa/macos-production-desktop-evidence.py"
            ),
            "verifier_sha256": self.digest(
                REPO_ROOT / "cmd/evidence-proof-verifier/main.go"
            ),
            "verifier_dependencies_sha256": AGGREGATOR.canonical_json_sha256(
                [
                    {"path": path, "sha256": self.digest(REPO_ROOT / path)}
                    for path in AGGREGATOR.DESKTOP_VERIFIER_DEPENDENCIES
                ]
            ),
            "go_mod_sha256": self.digest(REPO_ROOT / "go.mod"),
            "go_executable_sha256": AGGREGATOR.utf8_sha256(
                "pinned-go1.26.10-executable"
            ),
            "go_version": "go1.26.10",
            "tenant_id_sha256": production_tenant_hash,
            "device_id_sha256": production_device_hash,
            "local_capture_filename": "local-activity.json",
            "local_capture_sha256": AGGREGATOR.utf8_sha256(
                "private-local-activity-capture"
            ),
            "admin_capture_filename": "admin-activity-pages.json",
            "admin_capture_sha256": AGGREGATOR.utf8_sha256(
                "private-admin-activity-pages-capture"
            ),
            "signed_bundles_capture_filename": "signed-bundles.json",
            "signed_bundles_capture_sha256": AGGREGATOR.utf8_sha256(
                "private-signed-bundles-capture"
            ),
            "upstream_capture_filename": "upstream-hits.json",
            "upstream_capture_sha256": AGGREGATOR.utf8_sha256(
                "private-controlled-upstream-capture"
            ),
            "activity_record_count": len(desktop_activity_projections),
            "activity_corpus_sha256": production_payload[
                "desktop_activity_corpus_sha256"
            ],
            "local_event_count": len(desktop_activity_projections),
            "admin_event_count": len(desktop_activity_projections),
            "exact_match_count": len(desktop_activity_projections),
            "admin_page_count": 3,
            "admin_page_chain_sha256": AGGREGATOR.utf8_sha256(
                "private-admin-page-chain"
            ),
            "jwks_sha256": AGGREGATOR.utf8_sha256("private-production-jwks"),
            "signed_bundle_identity_count": len(desktop_bundle_identities),
            "signed_bundle_identities_sha256": AGGREGATOR.canonical_json_sha256(
                desktop_bundle_identities
            ),
            "signed_bundle_wire_digests": desktop_bundle_wire_digests,
            "signed_bundle_wire_corpus_sha256": AGGREGATOR.canonical_json_sha256(
                desktop_bundle_wire_digests
            ),
            "signed_bundle_rule_inventory_sha256": (
                AGGREGATOR.canonical_json_sha256(
                    AGGREGATOR.expected_desktop_signed_rule_inventory(
                        production_payload
                    )
                )
            ),
            "upstream_query_sha256": AGGREGATOR.utf8_sha256(
                "private-controlled-upstream-query"
            ),
            "upstream_query_id_sha256": AGGREGATOR.utf8_sha256(
                "private-controlled-upstream-query-id"
            ),
            "upstream_window_duration_seconds": 600,
            "upstream_candidate_request_count": len(desktop_upstream_corpus),
            "upstream_expected_hit_count": desktop_upstream_hit_count,
            "upstream_observed_hit_count": desktop_upstream_hit_count,
            "upstream_hit_corpus_sha256": AGGREGATOR.canonical_json_sha256(
                desktop_upstream_corpus
            ),
            "upstream_observed_hit_corpus_sha256": AGGREGATOR.utf8_sha256(
                "private-sanitized-upstream-hit-projections"
            ),
            "local_admin_exact_match_verified": True,
            "admin_pagination_verified": True,
            "direct_activity_absence_verified": True,
            "signed_bundle_binding_verified": True,
            "signed_bundle_content_hash_verified": True,
            "signed_bundle_required_fields_verified": True,
            "signed_bundle_rule_inventory_verified": True,
            "upstream_query_complete_verified": True,
            "upstream_exact_hits_verified": True,
            "upstream_block_absence_verified": True,
            "operator_safety_bundle_verified": True,
            "privacy_sanitized": True,
            "raw_captures_retained_privately": True,
        }
        desktop_import_path = production_dir / "desktop-activity-import.json"
        self.write_json(desktop_import_path, desktop_import)
        extension_raw_capture_digests = {
            filename: AGGREGATOR.utf8_sha256(
                f"private-production-extension-{filename}"
            )
            for filename in AGGREGATOR.EXTENSION_RAW_CAPTURE_FILENAMES
        }
        extension_source_bindings = [
            {"path": path, "sha256": self.digest(REPO_ROOT / path)}
            for path in (
                *AGGREGATOR.EXTENSION_VERIFIER_PROTECTED_PATHS,
                *AGGREGATOR.EXTENSION_VERIFIER_DEPENDENCIES,
            )
        ]
        extension_source_by_path = {
            item["path"]: item["sha256"] for item in extension_source_bindings
        }
        extension_pack_version_sha256 = AGGREGATOR.utf8_sha256(
            "fixture-extension-managed-rule-pack"
        )
        extension_tooling = {
            "source_commit": production_payload["source_commit"],
            "importer_sha256": extension_source_by_path[
                AGGREGATOR.EXTENSION_VERIFIER_PROTECTED_PATHS[0]
            ],
            "verifier_source_sha256": extension_source_by_path[
                AGGREGATOR.EXTENSION_VERIFIER_PROTECTED_PATHS[1]
            ],
            "verifier_dependencies_sha256": AGGREGATOR.canonical_json_sha256(
                [
                    item
                    for item in extension_source_bindings
                    if item["path"]
                    in AGGREGATOR.EXTENSION_VERIFIER_DEPENDENCIES
                ]
            ),
            "protected_source_bindings_sha256": (
                AGGREGATOR.canonical_json_sha256(extension_source_bindings)
            ),
            "verifier_binary_sha256": AGGREGATOR.utf8_sha256(
                "fixture-built-extension-verifier"
            ),
            "verifier_binary_identity_sha256": AGGREGATOR.utf8_sha256(
                "fixture-built-extension-verifier-identity"
            ),
            "go_mod_sha256": extension_source_by_path[
                AGGREGATOR.EXTENSION_VERIFIER_PROTECTED_PATHS[2]
            ],
            "go_sum_sha256": extension_source_by_path[
                AGGREGATOR.EXTENSION_VERIFIER_PROTECTED_PATHS[3]
            ],
            "go_bootstrap_executable_sha256": AGGREGATOR.utf8_sha256(
                "fixture-go-bootstrap"
            ),
            "go_bootstrap_identity_sha256": AGGREGATOR.utf8_sha256(
                "fixture-go-bootstrap-identity"
            ),
            "go_executable_sha256": AGGREGATOR.utf8_sha256(
                "fixture-exact-go"
            ),
            "go_executable_identity_sha256": AGGREGATOR.utf8_sha256(
                "fixture-exact-go-identity"
            ),
            "go_environment_sha256": AGGREGATOR.canonical_json_sha256(
                {
                    "GOTOOLCHAIN": "local",
                    "GOENV": "off",
                    "GOWORK": "off",
                    "GOFLAGS": "-mod=readonly",
                    "CGO_ENABLED": "0",
                    "GOPROXY": "off",
                    "GOSUMDB": "off",
                }
            ),
            "go_version": "go1.26.10",
            "goos": "darwin",
            "goarch": production_payload["host_architecture"],
        }
        extension_import = {
            "schema_version": 1,
            "evidence_type": "macos_production_extension_import_receipt_v1",
            "source_commit": production_payload["source_commit"],
            "tenant_id_sha256": production_payload["tenant_id_sha256"],
            "app_id_sha256": AGGREGATOR.utf8_sha256(
                "private-production-extension-app-id"
            ),
            "extension_version": production_payload["extension_version"],
            "raw_capture_sha256": extension_raw_capture_digests,
            "raw_capture_corpus_sha256": AGGREGATOR.canonical_json_sha256(
                extension_raw_capture_digests
            ),
            "sanitized_fragment_sha256": AGGREGATOR.pretty_json_sha256(
                AGGREGATOR.extension_fragment_projection(production_payload)
            ),
            "private_mapping_sha256": AGGREGATOR.utf8_sha256(
                "private-production-extension-mapping"
            ),
            "jwks_sha256": desktop_import["jwks_sha256"],
            "signed_bundle_identity_count": 10,
            "signed_bundle_identities_sha256": AGGREGATOR.utf8_sha256(
                "private-production-extension-signed-bundle-identities"
            ),
            "managed_rule_count": AGGREGATOR.EXPECTED_MANAGED_RULE_COUNT,
            "custom_rule_count": AGGREGATOR.EXPECTED_CUSTOM_RULE_COUNT,
            "managed_rule_pack_version_sha256": extension_pack_version_sha256,
            "signed_rule_inventory_sha256": AGGREGATOR.canonical_json_sha256(
                AGGREGATOR.expected_extension_signed_rule_inventory(
                    production_payload, extension_pack_version_sha256
                )
            ),
            "usage_upload_count": 170,
            "usage_upload_corpus_sha256": AGGREGATOR.utf8_sha256(
                "private-extension-usage-upload-corpus"
            ),
            "browser_result_count": 260,
            "browser_witness_corpus_sha256": AGGREGATOR.utf8_sha256(
                "private-extension-browser-witness-corpus"
            ),
            "upstream_hit_count": 170,
            "upstream_hit_corpus_sha256": AGGREGATOR.utf8_sha256(
                "private-extension-upstream-hit-corpus"
            ),
            "upstream_query_id_sha256": AGGREGATOR.utf8_sha256(
                "private-extension-upstream-query-id"
            ),
            "upstream_destination_sha256": AGGREGATOR.utf8_sha256(
                "private-extension-upstream-destination"
            ),
            "upstream_candidate_count": 260,
            "upstream_candidate_corpus_sha256": AGGREGATOR.utf8_sha256(
                "private-extension-upstream-candidate-corpus"
            ),
            "upstream_zero_hit_count": 90,
            "upstream_query_corpus_sha256": AGGREGATOR.utf8_sha256(
                "private-extension-upstream-query-corpus"
            ),
            "extension_receipt_corpus_sha256": AGGREGATOR.canonical_json_sha256(
                production_payload["extension_profiles"]
            ),
            "extension_execution_corpus_sha256": production_payload[
                "extension_execution_corpus_sha256"
            ],
            "independent_execution_verified": True,
            **extension_tooling,
            "tooling_corpus_sha256": AGGREGATOR.canonical_json_sha256(
                extension_tooling
            ),
        }
        extension_import_path = production_dir / AGGREGATOR.EXTENSION_IMPORT_FILENAME
        self.write_json(extension_import_path, extension_import)
        watchdog_summary = {
            "qualification_contract": (
                "macos_production_routing_watchdog_evidence_v1"
            ),
            "watchdog_verified": True,
            "mode": "production",
            "traffic_mode": "all_plus_exclusions",
            "probe_contract": AGGREGATOR.PRODUCTION_WATCHDOG_PROBE_CONTRACT,
            "tooling_contract": "macos_production_canonical_tools_v1",
            "direct_host_families": list(
                AGGREGATOR.REQUIRED_OPERATOR_DIRECT_HOSTS
            ),
            "logical_direct_hosts": list(
                AGGREGATOR.REQUIRED_OPERATOR_ROUTE_ORACLE
            ),
            "logical_direct_probe_count": len(
                AGGREGATOR.REQUIRED_OPERATOR_ROUTE_ORACLE
            ),
            "live_https_response_hosts": list(
                AGGREGATOR.PRODUCTION_WATCHDOG_LIVE_HOSTS
            ),
            "live_https_response_count": len(
                AGGREGATOR.PRODUCTION_WATCHDOG_LIVE_HOSTS
            ),
            "boundary_hosts": list(
                AGGREGATOR.REQUIRED_OPERATOR_BOUNDARY_ORACLE
            ),
            "boundary_probe_count": len(
                AGGREGATOR.REQUIRED_OPERATOR_BOUNDARY_ORACLE
            ),
            "proxy_environment_verified": True,
            "proxy_environment_probe_count": 1,
            "activity_absence_verified": True,
            "production_client_quiesced": True,
            "production_cleanup_verified": True,
            "authenticated_finish_verified": True,
            "cleanup_dwell_seconds": 0.25,
            "unsafe_pac_grace_allowed": False,
            "max_unsafe_interval": 0,
            "unavailability_interval_count": 0,
            "max_unavailability_interval": 0.0,
            "safe_probe_count": 1,
            "event_log_sha256": AGGREGATOR.utf8_sha256(
                "private-production-watchdog-event-log"
            ),
        }
        watchdog_summary_path = (
            production_dir / AGGREGATOR.PRODUCTION_WATCHDOG_FILENAME
        )
        self.write_json(watchdog_summary_path, watchdog_summary)
        production_manifest = {
            "schema_version": 3,
            "evidence_type": "production_e2e_manifest",
            "qualification_contract": "macos_production_e2e_manifest_v3",
            **identity,
            "package_trust": "developer_id_notarized",
            "extension_filename": production_payload["extension_filename"],
            "extension_zip_sha256": production_payload["extension_zip_sha256"],
            "extension_version": production_payload["extension_version"],
            "extension_manifest_version": production_payload[
                "extension_manifest_version"
            ],
            "extension_name": production_payload["extension_name"],
            "payload_filename": "cases.json",
            "payload_sha256": self.digest(production_payload_path),
            "managed_rule_corpus_sha256": self.digest(MANAGED_RULE_CORPUS),
            "custom_rule_corpus_sha256": AGGREGATOR.canonical_custom_rule_corpus_digest(rule_cases),
            "tenant_id_sha256": production_payload["tenant_id_sha256"],
            "device_id_sha256": production_payload["device_id_sha256"],
            "policy_version": production_payload["policy_version"],
            "bundle_version": production_payload["bundle_version"],
            "application_policy_version": production_payload[
                "application_policy_version"
            ],
            "managed_rule_count": len(corpus),
            "custom_rule_count": AGGREGATOR.EXPECTED_CUSTOM_RULE_COUNT,
            "managed_positive_count": len(corpus),
            "managed_near_miss_count": len(corpus),
            "custom_positive_count": AGGREGATOR.EXPECTED_CUSTOM_RULE_COUNT,
            "custom_negative_count": AGGREGATOR.EXPECTED_CUSTOM_RULE_COUNT,
            "custom_lifecycle_action_count": len(production_payload["custom_rule_lifecycle"]),
            "application_policy_case_count": len(application_cases),
            "routing_case_count": len(routing_cases),
            "browser_count": len(browsers),
            "activity_request_count": self.production_request_count(production_payload),
            "extension_profile_count": 2,
            "extension_policy_case_count": 242,
            "extension_phase_case_count": 18,
            "extension_usage_event_count": 170,
            "extension_sensor_event_count": 384,
            "extension_browser_result_count": production_payload[
                "extension_browser_result_count"
            ],
            "extension_upstream_hit_count": production_payload[
                "extension_upstream_hit_count"
            ],
            "extension_independent_execution_verified": production_payload[
                "extension_independent_execution_verified"
            ],
            "extension_execution_corpus_sha256": production_payload[
                "extension_execution_corpus_sha256"
            ],
            "extension_receipt_corpus_sha256": AGGREGATOR.canonical_json_sha256(
                production_payload["extension_profiles"]
            ),
            "desktop_activity_record_count": len(
                desktop_activity_projections
            ),
            "desktop_activity_corpus_sha256": production_payload[
                "desktop_activity_corpus_sha256"
            ],
            "desktop_activity_import_filename": "desktop-activity-import.json",
            "desktop_activity_import_sha256": self.digest(desktop_import_path),
            "desktop_local_capture_sha256": desktop_import[
                "local_capture_sha256"
            ],
            "desktop_admin_capture_sha256": desktop_import[
                "admin_capture_sha256"
            ],
            "desktop_signed_bundles_capture_sha256": desktop_import[
                "signed_bundles_capture_sha256"
            ],
            "desktop_jwks_sha256": desktop_import["jwks_sha256"],
            "desktop_upstream_capture_sha256": desktop_import[
                "upstream_capture_sha256"
            ],
            "desktop_upstream_query_sha256": desktop_import[
                "upstream_query_sha256"
            ],
            "desktop_upstream_candidate_count": len(desktop_upstream_corpus),
            "desktop_upstream_hit_count": desktop_upstream_hit_count,
            "desktop_upstream_hit_corpus_sha256": desktop_import[
                "upstream_hit_corpus_sha256"
            ],
            "desktop_upstream_observed_hit_corpus_sha256": desktop_import[
                "upstream_observed_hit_corpus_sha256"
            ],
            "extension_import_filename": AGGREGATOR.EXTENSION_IMPORT_FILENAME,
            "extension_import_sha256": self.digest(extension_import_path),
            "extension_app_id_sha256": extension_import["app_id_sha256"],
            "extension_raw_capture_corpus_sha256": extension_import[
                "raw_capture_corpus_sha256"
            ],
            "extension_private_mapping_sha256": extension_import[
                "private_mapping_sha256"
            ],
            "extension_jwks_sha256": extension_import["jwks_sha256"],
            "extension_signed_bundle_identities_sha256": extension_import[
                "signed_bundle_identities_sha256"
            ],
            "extension_signed_rule_inventory_sha256": extension_import[
                "signed_rule_inventory_sha256"
            ],
            "extension_usage_upload_corpus_sha256": extension_import[
                "usage_upload_corpus_sha256"
            ],
            "extension_browser_witness_corpus_sha256": extension_import[
                "browser_witness_corpus_sha256"
            ],
            "extension_upstream_hit_corpus_sha256": extension_import[
                "upstream_hit_corpus_sha256"
            ],
            "extension_upstream_query_corpus_sha256": extension_import[
                "upstream_query_corpus_sha256"
            ],
            "extension_tooling_corpus_sha256": extension_import[
                "tooling_corpus_sha256"
            ],
            "routing_watchdog_summary_filename": (
                AGGREGATOR.PRODUCTION_WATCHDOG_FILENAME
            ),
            "routing_watchdog_summary_sha256": self.digest(
                watchdog_summary_path
            ),
            "routing_watchdog_event_log_sha256": watchdog_summary[
                "event_log_sha256"
            ],
        }
        production_manifest_path = production_dir / "manifest.json"
        self.write_json(production_manifest_path, production_manifest)
        production = {
            "schema_version": 3,
            "attestation_type": "production",
            "qualification_contract": "macos_production_enrollment_v3",
            "qualified": True,
            "production_enrollment": True,
            "dedicated_qa_tenant": True,
            "candidate_install_verified": True,
            "enrollment_verified": True,
            "managed_rules_verified": True,
            "custom_rules_verified": True,
            "application_policy_verified": True,
            "routing_modes_verified": True,
            "browser_native_traffic_verified": True,
            "chrome_extension_traffic_verified": True,
            "activity_verified": True,
            "privacy_sanitized": True,
            "cleanup_verified": True,
            **identity,
            "package_trust": "developer_id_notarized",
            "extension_filename": production_manifest["extension_filename"],
            "extension_zip_sha256": production_manifest["extension_zip_sha256"],
            "extension_version": production_manifest["extension_version"],
            "extension_manifest_version": production_manifest[
                "extension_manifest_version"
            ],
            "extension_name": production_manifest["extension_name"],
            "tenant_id_sha256": production_manifest["tenant_id_sha256"],
            "device_id_sha256": production_manifest["device_id_sha256"],
            "policy_version": production_manifest["policy_version"],
            "bundle_version": production_manifest["bundle_version"],
            "application_policy_version": production_manifest[
                "application_policy_version"
            ],
            "evidence_manifest_filename": "manifest.json",
            "evidence_manifest_sha256": self.digest(production_manifest_path),
            "evidence_payload_filename": "cases.json",
            "evidence_payload_sha256": production_manifest["payload_sha256"],
            "managed_rule_corpus_sha256": production_manifest["managed_rule_corpus_sha256"],
            "custom_rule_corpus_sha256": production_manifest["custom_rule_corpus_sha256"],
            "managed_rule_count": production_manifest["managed_rule_count"],
            "custom_rule_count": production_manifest["custom_rule_count"],
            "managed_positive_count": production_manifest["managed_positive_count"],
            "managed_near_miss_count": production_manifest["managed_near_miss_count"],
            "custom_positive_count": production_manifest["custom_positive_count"],
            "custom_negative_count": production_manifest["custom_negative_count"],
            "custom_lifecycle_action_count": production_manifest["custom_lifecycle_action_count"],
            "application_policy_case_count": production_manifest["application_policy_case_count"],
            "routing_case_count": production_manifest["routing_case_count"],
            "browser_count": production_manifest["browser_count"],
            "activity_request_count": production_manifest["activity_request_count"],
            "extension_profile_count": production_manifest["extension_profile_count"],
            "extension_policy_case_count": production_manifest[
                "extension_policy_case_count"
            ],
            "extension_phase_case_count": production_manifest[
                "extension_phase_case_count"
            ],
            "extension_usage_event_count": production_manifest[
                "extension_usage_event_count"
            ],
            "extension_sensor_event_count": production_manifest[
                "extension_sensor_event_count"
            ],
            "extension_browser_result_count": production_manifest[
                "extension_browser_result_count"
            ],
            "extension_upstream_hit_count": production_manifest[
                "extension_upstream_hit_count"
            ],
            "extension_independent_execution_verified": production_manifest[
                "extension_independent_execution_verified"
            ],
            "extension_execution_corpus_sha256": production_manifest[
                "extension_execution_corpus_sha256"
            ],
            "extension_receipt_corpus_sha256": production_manifest[
                "extension_receipt_corpus_sha256"
            ],
            "desktop_activity_record_count": production_manifest[
                "desktop_activity_record_count"
            ],
            "desktop_activity_corpus_sha256": production_manifest[
                "desktop_activity_corpus_sha256"
            ],
            "desktop_activity_import_sha256": production_manifest[
                "desktop_activity_import_sha256"
            ],
            "desktop_upstream_capture_sha256": production_manifest[
                "desktop_upstream_capture_sha256"
            ],
            "desktop_upstream_query_sha256": production_manifest[
                "desktop_upstream_query_sha256"
            ],
            "desktop_upstream_candidate_count": production_manifest[
                "desktop_upstream_candidate_count"
            ],
            "desktop_upstream_hit_count": production_manifest[
                "desktop_upstream_hit_count"
            ],
            "desktop_upstream_hit_corpus_sha256": production_manifest[
                "desktop_upstream_hit_corpus_sha256"
            ],
            "desktop_upstream_observed_hit_corpus_sha256": production_manifest[
                "desktop_upstream_observed_hit_corpus_sha256"
            ],
            "extension_import_sha256": production_manifest[
                "extension_import_sha256"
            ],
            "extension_app_id_sha256": production_manifest[
                "extension_app_id_sha256"
            ],
            "extension_raw_capture_corpus_sha256": production_manifest[
                "extension_raw_capture_corpus_sha256"
            ],
            "extension_private_mapping_sha256": production_manifest[
                "extension_private_mapping_sha256"
            ],
            "extension_jwks_sha256": production_manifest[
                "extension_jwks_sha256"
            ],
            "extension_signed_bundle_identities_sha256": production_manifest[
                "extension_signed_bundle_identities_sha256"
            ],
            "extension_signed_rule_inventory_sha256": production_manifest[
                "extension_signed_rule_inventory_sha256"
            ],
            "extension_usage_upload_corpus_sha256": production_manifest[
                "extension_usage_upload_corpus_sha256"
            ],
            "extension_browser_witness_corpus_sha256": production_manifest[
                "extension_browser_witness_corpus_sha256"
            ],
            "extension_upstream_hit_corpus_sha256": production_manifest[
                "extension_upstream_hit_corpus_sha256"
            ],
            "extension_upstream_query_corpus_sha256": production_manifest[
                "extension_upstream_query_corpus_sha256"
            ],
            "extension_tooling_corpus_sha256": production_manifest[
                "extension_tooling_corpus_sha256"
            ],
            "routing_watchdog_summary_sha256": production_manifest[
                "routing_watchdog_summary_sha256"
            ],
            "routing_watchdog_event_log_sha256": production_manifest[
                "routing_watchdog_event_log_sha256"
            ],
            "routing_watchdog_verified": True,
        }

        upgrade_dir = root / "prior-upgrade-evidence"
        upgrade_dir.mkdir()
        previous = {
            "previous_package_filename": "wcf-client-macos-universal-4.5.5.pkg",
            "previous_package_sha256": "e" * 64,
            "previous_package_size": 12345678,
            "previous_version": "4.5.5",
            "previous_package_trust": "developer_id_notarized",
            "prior_release_bootstrap": None,
        }
        preserved_state = {
            "tenant_id_sha256": "1" * 64,
            "device_id_sha256": "2" * 64,
            "configuration_identity_sha256": "3" * 64,
            "ca_identity_sha256": "4" * 64,
            "policy_cache_identity_sha256": "5" * 64,
        }
        upgrade_payload = {
            "schema_version": 1,
            "evidence_type": "prior_upgrade_lifecycle",
            "qualification_contract": "macos_prior_upgrade_lifecycle_v2",
            **identity,
            "package_trust": "developer_id_notarized",
            **previous,
            "host_macos": "14.7.6",
            "host_architecture": "arm64",
            "account_type": "administrator",
            "state_before": dict(preserved_state),
            "state_after": dict(preserved_state),
            "candidate_download_sha256": identity["package_sha256"],
            "update_manifest_schema_version": 4,
            "immutable_package_url_verified": True,
            "lifecycle": [
                {"step": step, "verified": True}
                for step in AGGREGATOR.EXPECTED_UPGRADE_LIFECYCLE
            ],
            "activity": {
                "request_id": next_request(),
                "source": "macos",
                "client_version": VERSION,
                "local_activity_verified": True,
                "admin_activity_verified": True,
                "privacy_sanitized": True,
            },
            "cleanup": {
                "candidate_uninstalled": True,
                "routing_removed": True,
                "trust_removed": True,
                "launchagent_removed": True,
                "credentials_removed": True,
            },
        }
        upgrade_payload_path = upgrade_dir / "lifecycle.json"
        self.write_json(upgrade_payload_path, upgrade_payload)
        upgrade_manifest = {
            "schema_version": 1,
            "evidence_type": "prior_upgrade_manifest",
            "qualification_contract": "macos_prior_upgrade_manifest_v2",
            **identity,
            "package_trust": "developer_id_notarized",
            "payload_filename": "lifecycle.json",
            "payload_sha256": self.digest(upgrade_payload_path),
            **previous,
            "lifecycle_step_count": len(upgrade_payload["lifecycle"]),
            "activity_request_count": 1,
        }
        upgrade_manifest_path = upgrade_dir / "manifest.json"
        self.write_json(upgrade_manifest_path, upgrade_manifest)
        prior = {
            "schema_version": 1,
            "attestation_type": "prior_upgrade",
            "qualification_contract": "macos_true_prior_version_upgrade_v2",
            "qualified": True,
            "prior_version_upgrade_verified": True,
            "candidate_install_verified": True,
            "enrollment_preserved": True,
            "configuration_preserved": True,
            "ca_identity_preserved": True,
            "launchagent_restarted": True,
            "activity_verified": True,
            "cleanup_verified": True,
            **identity,
            "package_trust": "developer_id_notarized",
            **previous,
            "evidence_manifest_filename": "manifest.json",
            "evidence_manifest_sha256": self.digest(upgrade_manifest_path),
            "evidence_payload_filename": "lifecycle.json",
            "evidence_payload_sha256": upgrade_manifest["payload_sha256"],
            "lifecycle_step_count": upgrade_manifest["lifecycle_step_count"],
            "activity_request_count": 1,
        }

        lab_dir = root / "lab-matrix-evidence"
        lab_dir.mkdir()
        support_matrix = json.loads(SUPPORT_MATRIX.read_text(encoding="utf-8"))
        support_matrix_digest = self.digest(SUPPORT_MATRIX)
        full_versions = {12: "12.7.6", 13: "13.7.6", 14: "14.7.6", 15: "15.5", 26: "26.0"}
        build_versions = {12: "21H1320", 13: "22G120", 14: "23H311", 15: "24F74", 26: "25A354"}
        safari_versions = {12: "15.6.1", 13: "16.6", 14: "17.6", 15: "18.5", 26: "26.0"}

        def witness():
            return {"action_id": next_request(), "verified": True}

        lab_cases = []
        for matrix_case in support_matrix["required_cases"]:
            case_id = matrix_case["case_id"]
            account_class = matrix_case["account_class"]
            standard_authorization = None
            if account_class == "standard_user":
                standard_authorization = {
                    "method": "approved_mdm_profile",
                    "approval_reference_sha256": hashlib.sha256(
                        f"approval-{case_id}".encode()
                    ).hexdigest(),
                    "authorization_evidence_sha256": hashlib.sha256(
                        f"authorization-{case_id}".encode()
                    ).hexdigest(),
                    "standard_user_identity_sha256": hashlib.sha256(
                        f"standard-user-{case_id}".encode()
                    ).hexdigest(),
                    "privilege_authority_identity_sha256": hashlib.sha256(
                        f"privilege-authority-{case_id}".encode()
                    ).hexdigest(),
                    "package_install_authorized": True,
                    "login_keychain_trust_authorized": True,
                    "routing_broker_owner_authorized": True,
                    "native_pac_activation_action_id": next_request(),
                    "native_pac_removal_action_id": next_request(),
                    "native_pac_activation_evidence_sha256": hashlib.sha256(
                        f"pac-activation-{case_id}".encode()
                    ).hexdigest(),
                    "native_pac_removal_evidence_sha256": hashlib.sha256(
                        f"pac-removal-{case_id}".encode()
                    ).hexdigest(),
                    "native_pac_activation_observed": True,
                    "native_pac_removal_observed": True,
                }
            major = matrix_case["macos_major"]
            lab_cases.append(
                {
                    "schema_version": 1,
                    "case_id": case_id,
                    **identity,
                    "package_trust": "developer_id_notarized",
                    "support_matrix_sha256": support_matrix_digest,
                    "macos_major": major,
                    "sw_vers_product_version": full_versions[major],
                    "sw_vers_build_version": build_versions[major],
                    "architecture": matrix_case["architecture"],
                    "uname_architecture": matrix_case["architecture"],
                    "process_architecture": matrix_case["architecture"],
                    "sysctl_translated": False,
                    "native_execution_verified": True,
                    "account_class": account_class,
                    "host_identity_sha256": hashlib.sha256(case_id.encode()).hexdigest(),
                    "browser_versions": {
                        "safari": safari_versions[major],
                        "chrome": "126.0.6478.127",
                    },
                    "traffic_request_ids": {
                        "safari": next_request(),
                        "chrome": next_request(),
                        "ai_only": next_request(),
                        "all": next_request(),
                    },
                    "pac_service_count": 2,
                    "disposable_host_verified": True,
                    "isolated_lab_network_verified": True,
                    "corporate_managed_host": False,
                    "package_install_verified": True,
                    "client_launch_verified": True,
                    "login_keychain_trust_verified": True,
                    "system_pac_verified": True,
                    "browser_traffic_verified": True,
                    "local_activity_verified": True,
                    "gateway_activity_verified": True,
                    "launchagent_restart": witness(),
                    "logout_login": witness(),
                    "reboot": witness(),
                    "abnormal_crash_recovery": witness(),
                    "active_uninstaller": witness(),
                    "ai_only_native_activation": witness(),
                    "all_native_activation": witness(),
                    "cleanup": witness(),
                    "standard_user_authorization": standard_authorization,
                    "privacy_sanitized": True,
                }
            )
        lab_payload = {
            "schema_version": 1,
            "evidence_type": "native_lab_matrix_cases",
            "qualification_contract": "macos_native_lab_matrix_cases_v2",
            **identity,
            "package_trust": "developer_id_notarized",
            "support_matrix_sha256": support_matrix_digest,
            "cases": lab_cases,
        }
        lab_payload_path = lab_dir / "cases.json"
        self.write_json(lab_payload_path, lab_payload)
        standard_user_count = sum(
            case["account_class"] == "standard_user" for case in lab_cases
        )
        lab_metrics = {
            "required_case_count": len(lab_cases),
            "administrator_case_count": len(lab_cases) - standard_user_count,
            "standard_user_case_count": standard_user_count,
            "os_major_count": len({case["macos_major"] for case in lab_cases}),
            "native_architecture_count": len({case["architecture"] for case in lab_cases}),
            "unavailable_combination_count": len(support_matrix["unavailable_combinations"]),
            "traffic_request_count": len(lab_cases) * 4,
            "witness_action_count": len(lab_cases) * 8 + standard_user_count * 2,
        }
        lab_manifest = {
            "schema_version": 1,
            "evidence_type": "native_lab_matrix_manifest",
            "qualification_contract": "macos_native_lab_matrix_manifest_v2",
            **identity,
            "package_trust": "developer_id_notarized",
            "support_matrix_filename": "macos-support-matrix.json",
            "support_matrix_sha256": support_matrix_digest,
            "payload_filename": "cases.json",
            "payload_sha256": self.digest(lab_payload_path),
            **lab_metrics,
        }
        lab_manifest_path = lab_dir / "manifest.json"
        self.write_json(lab_manifest_path, lab_manifest)
        lab = {
            "schema_version": 1,
            "attestation_type": "lab_matrix",
            "qualification_contract": "macos_native_lab_matrix_v2",
            "qualified": True,
            "lab_matrix_verified": True,
            "native_execution_verified": True,
            "deployment_classes_verified": True,
            "lifecycle_recovery_verified": True,
            "native_broad_modes_verified": True,
            "standard_user_authorization_verified": True,
            "privacy_sanitized": True,
            **identity,
            "package_trust": "developer_id_notarized",
            "support_matrix_filename": "macos-support-matrix.json",
            "support_matrix_sha256": support_matrix_digest,
            "evidence_manifest_filename": "manifest.json",
            "evidence_manifest_sha256": self.digest(lab_manifest_path),
            "evidence_payload_filename": "cases.json",
            "evidence_payload_sha256": lab_manifest["payload_sha256"],
            **lab_metrics,
        }

        paths = {
            "extension": extension,
            "native": root / "native.json",
            "safari": root / "safari.json",
            "production": root / "production.json",
            "prior": root / "prior.json",
            "production_dir": production_dir,
            "production_manifest": production_manifest_path,
            "production_payload": production_payload_path,
            "desktop_import": desktop_import_path,
            "extension_import": extension_import_path,
            "watchdog_summary": watchdog_summary_path,
            "upgrade_dir": upgrade_dir,
            "upgrade_manifest": upgrade_manifest_path,
            "upgrade_payload": upgrade_payload_path,
            "lab": root / "lab.json",
            "lab_dir": lab_dir,
            "lab_manifest": lab_manifest_path,
            "lab_payload": lab_payload_path,
            "pins": root / "qa-authority-pins.json",
        }
        for name, value in (
            ("native", native),
            ("safari", safari),
            ("production", production),
            ("prior", prior),
            ("lab", lab),
        ):
            self.write_json(paths[name], value)

        keys = {}
        for name in ("production", "prior", "lab"):
            private_key = root / f"{name}-private.pem"
            public_key = root / f"{name}-public.pem"
            signature = root / f"{name}.sig"
            subprocess.run(
                [OPENSSL, "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", private_key],
                check=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            subprocess.run(
                [OPENSSL, "pkey", "-in", private_key, "-pubout", "-out", public_key],
                check=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            evidence = paths[name]
            self.sign(private_key, evidence, signature)
            keys[name] = {
                "private": private_key,
                "public": public_key,
                "signature": signature,
                "sha256": self.digest(public_key),
            }
        pins = {
            "schema_version": 1,
            "qualification_contract": "macos_qa_authority_pins_v2",
            "production_public_key_sha256": keys["production"]["sha256"],
            "prior_upgrade_public_key_sha256": keys["prior"]["sha256"],
            "lab_matrix_public_key_sha256": keys["lab"]["sha256"],
        }
        self.write_json(paths["pins"], pins)
        args = argparse.Namespace(
            package=str(package),
            expected_version=VERSION,
            extension_zip=str(extension),
            expected_extension_version="0.2.0",
            expected_build=COMMIT,
            source_commit=COMMIT,
            native_attestation=str(paths["native"]),
            safari_attestation=str(paths["safari"]),
            production_attestation=str(paths["production"]),
            production_signature=str(keys["production"]["signature"]),
            production_public_key=str(keys["production"]["public"]),
            production_evidence_dir=str(production_dir),
            prior_upgrade_attestation=str(paths["prior"]),
            prior_upgrade_signature=str(keys["prior"]["signature"]),
            prior_upgrade_public_key=str(keys["prior"]["public"]),
            prior_upgrade_evidence_dir=str(upgrade_dir),
            prior_release_bootstrap=None,
            lab_matrix_attestation=str(paths["lab"]),
            lab_matrix_signature=str(keys["lab"]["signature"]),
            lab_matrix_public_key=str(keys["lab"]["public"]),
            lab_matrix_evidence_dir=str(lab_dir),
            authority_pins=str(paths["pins"]),
            support_matrix=str(SUPPORT_MATRIX),
            managed_rule_corpus=str(MANAGED_RULE_CORPUS),
            openssl=OPENSSL,
            write_attestation=None,
        )
        values = {
            "native": native,
            "safari": safari,
            "production": production,
            "prior": prior,
            "production_manifest": production_manifest,
            "production_payload": production_payload,
            "desktop_import": desktop_import,
            "extension_import": extension_import,
            "watchdog_summary": watchdog_summary,
            "upgrade_manifest": upgrade_manifest,
            "upgrade_payload": upgrade_payload,
            "lab": lab,
            "lab_manifest": lab_manifest,
            "lab_payload": lab_payload,
            "pins": pins,
        }
        return root, package, paths, keys, values, args

    def rewrite_external(self, name, paths, keys, value):
        self.write_json(paths[name], value)
        self.sign(keys[name]["private"], paths[name], keys[name]["signature"])

    def refresh_production_bundle(self, paths, keys, values):
        payload = values["production_payload"]
        manifest = values["production_manifest"]
        attestation = values["production"]
        desktop_import = values["desktop_import"]
        extension_import = values["extension_import"]
        watchdog_summary = values["watchdog_summary"]
        self.write_json(paths["production_payload"], payload)
        manifest["payload_sha256"] = self.digest(paths["production_payload"])
        desktop_import["payload_sha256"] = manifest["payload_sha256"]
        desktop_import["activity_corpus_sha256"] = payload[
            "desktop_activity_corpus_sha256"
        ]
        desktop_identities = AGGREGATOR.expected_desktop_signed_bundle_identities(
            payload
        )
        desktop_import["signed_bundle_identity_count"] = len(desktop_identities)
        desktop_import["signed_bundle_identities_sha256"] = (
            AGGREGATOR.canonical_json_sha256(desktop_identities)
        )
        desktop_wire_digests = [
            {
                **bundle_identity,
                "wire_sha256": AGGREGATOR.canonical_json_sha256(
                    {"fixture_bundle_wire": bundle_identity}
                ),
            }
            for bundle_identity in desktop_identities
        ]
        desktop_import["signed_bundle_wire_digests"] = desktop_wire_digests
        desktop_import["signed_bundle_wire_corpus_sha256"] = (
            AGGREGATOR.canonical_json_sha256(desktop_wire_digests)
        )
        desktop_import["signed_bundle_rule_inventory_sha256"] = (
            AGGREGATOR.canonical_json_sha256(
                AGGREGATOR.expected_desktop_signed_rule_inventory(payload)
            )
        )
        upstream_corpus = AGGREGATOR.expected_desktop_upstream_corpus(payload)
        upstream_hit_count = sum(
            item["expected_hits"] for item in upstream_corpus
        )
        desktop_import["upstream_candidate_request_count"] = len(upstream_corpus)
        desktop_import["upstream_expected_hit_count"] = upstream_hit_count
        desktop_import["upstream_observed_hit_count"] = upstream_hit_count
        desktop_import["upstream_hit_corpus_sha256"] = (
            AGGREGATOR.canonical_json_sha256(upstream_corpus)
        )
        self.write_json(paths["desktop_import"], desktop_import)
        manifest["desktop_activity_import_sha256"] = self.digest(
            paths["desktop_import"]
        )
        manifest["desktop_local_capture_sha256"] = desktop_import[
            "local_capture_sha256"
        ]
        manifest["desktop_admin_capture_sha256"] = desktop_import[
            "admin_capture_sha256"
        ]
        manifest["desktop_signed_bundles_capture_sha256"] = desktop_import[
            "signed_bundles_capture_sha256"
        ]
        manifest["desktop_jwks_sha256"] = desktop_import["jwks_sha256"]
        manifest["desktop_upstream_capture_sha256"] = desktop_import[
            "upstream_capture_sha256"
        ]
        manifest["desktop_upstream_query_sha256"] = desktop_import[
            "upstream_query_sha256"
        ]
        manifest["desktop_upstream_candidate_count"] = len(upstream_corpus)
        manifest["desktop_upstream_hit_count"] = upstream_hit_count
        manifest["desktop_upstream_hit_corpus_sha256"] = desktop_import[
            "upstream_hit_corpus_sha256"
        ]
        manifest["desktop_upstream_observed_hit_corpus_sha256"] = desktop_import[
            "upstream_observed_hit_corpus_sha256"
        ]
        self.write_json(paths["watchdog_summary"], watchdog_summary)
        manifest["routing_watchdog_summary_sha256"] = self.digest(
            paths["watchdog_summary"]
        )
        manifest["routing_watchdog_event_log_sha256"] = watchdog_summary[
            "event_log_sha256"
        ]
        manifest["custom_rule_corpus_sha256"] = AGGREGATOR.canonical_custom_rule_corpus_digest(
            payload["rule_cases"]
        )
        manifest["managed_rule_count"] = sum(
            case["rule_kind"] == "managed" for case in payload["rule_cases"]
        )
        manifest["custom_rule_count"] = sum(
            case["rule_kind"] == "custom" for case in payload["rule_cases"]
        )
        manifest["managed_positive_count"] = manifest["managed_rule_count"]
        manifest["managed_near_miss_count"] = manifest["managed_rule_count"]
        manifest["custom_positive_count"] = manifest["custom_rule_count"]
        manifest["custom_negative_count"] = manifest["custom_rule_count"]
        manifest["custom_lifecycle_action_count"] = len(payload["custom_rule_lifecycle"])
        manifest["application_policy_case_count"] = len(payload["application_policy_cases"])
        manifest["routing_case_count"] = len(payload["routing_cases"])
        manifest["browser_count"] = len(payload["browsers"])
        manifest["activity_request_count"] = self.production_request_count(payload)
        extension_profiles = payload["extension_profiles"]
        extension_receipts = [
            receipt
            for profile in extension_profiles
            for field in ("receipts", "phase_receipts")
            for receipt in profile[field]
        ]
        manifest["extension_profile_count"] = len(extension_profiles)
        manifest["extension_policy_case_count"] = sum(
            len(profile["receipts"]) for profile in extension_profiles
        )
        manifest["extension_phase_case_count"] = sum(
            len(profile["phase_receipts"]) for profile in extension_profiles
        )
        manifest["extension_usage_event_count"] = sum(
            receipt["usage_verified"] for receipt in extension_receipts
        )
        manifest["extension_sensor_event_count"] = sum(
            len(receipt["sensor_event_ids"]) for receipt in extension_receipts
        )
        manifest["extension_browser_result_count"] = payload[
            "extension_browser_result_count"
        ]
        manifest["extension_upstream_hit_count"] = payload[
            "extension_upstream_hit_count"
        ]
        manifest["extension_independent_execution_verified"] = payload[
            "extension_independent_execution_verified"
        ]
        manifest["extension_execution_corpus_sha256"] = payload[
            "extension_execution_corpus_sha256"
        ]
        manifest["extension_receipt_corpus_sha256"] = AGGREGATOR.canonical_json_sha256(
            extension_profiles
        )
        extension_import["source_commit"] = payload["source_commit"]
        extension_import["tenant_id_sha256"] = payload["tenant_id_sha256"]
        extension_import["extension_version"] = payload["extension_version"]
        extension_import["sanitized_fragment_sha256"] = (
            AGGREGATOR.pretty_json_sha256(
                AGGREGATOR.extension_fragment_projection(payload)
            )
        )
        extension_import["jwks_sha256"] = desktop_import["jwks_sha256"]
        extension_import["signed_rule_inventory_sha256"] = (
            AGGREGATOR.canonical_json_sha256(
                AGGREGATOR.expected_extension_signed_rule_inventory(
                    payload,
                    extension_import["managed_rule_pack_version_sha256"],
                )
            )
        )
        extension_import["usage_upload_count"] = manifest[
            "extension_usage_event_count"
        ]
        extension_import["browser_result_count"] = payload[
            "extension_browser_result_count"
        ]
        extension_import["upstream_hit_count"] = payload[
            "extension_upstream_hit_count"
        ]
        extension_import["upstream_candidate_count"] = payload[
            "extension_browser_result_count"
        ]
        extension_import["upstream_zero_hit_count"] = (
            payload["extension_browser_result_count"]
            - payload["extension_upstream_hit_count"]
        )
        extension_import["extension_receipt_corpus_sha256"] = manifest[
            "extension_receipt_corpus_sha256"
        ]
        extension_import["extension_execution_corpus_sha256"] = payload[
            "extension_execution_corpus_sha256"
        ]
        extension_import["goarch"] = {
            "arm64": "arm64",
            "x86_64": "amd64",
        }[payload["host_architecture"]]
        tooling_fields = (
            "source_commit",
            "importer_sha256",
            "verifier_source_sha256",
            "verifier_dependencies_sha256",
            "protected_source_bindings_sha256",
            "verifier_binary_sha256",
            "verifier_binary_identity_sha256",
            "go_mod_sha256",
            "go_sum_sha256",
            "go_bootstrap_executable_sha256",
            "go_bootstrap_identity_sha256",
            "go_executable_sha256",
            "go_executable_identity_sha256",
            "go_environment_sha256",
            "go_version",
            "goos",
            "goarch",
        )
        extension_import["tooling_corpus_sha256"] = (
            AGGREGATOR.canonical_json_sha256(
                {field: extension_import[field] for field in tooling_fields}
            )
        )
        self.write_json(paths["extension_import"], extension_import)
        manifest["extension_import_sha256"] = self.digest(
            paths["extension_import"]
        )
        for manifest_field, receipt_field in (
            ("extension_app_id_sha256", "app_id_sha256"),
            (
                "extension_raw_capture_corpus_sha256",
                "raw_capture_corpus_sha256",
            ),
            ("extension_private_mapping_sha256", "private_mapping_sha256"),
            ("extension_jwks_sha256", "jwks_sha256"),
            (
                "extension_signed_bundle_identities_sha256",
                "signed_bundle_identities_sha256",
            ),
            (
                "extension_signed_rule_inventory_sha256",
                "signed_rule_inventory_sha256",
            ),
            (
                "extension_usage_upload_corpus_sha256",
                "usage_upload_corpus_sha256",
            ),
            (
                "extension_browser_witness_corpus_sha256",
                "browser_witness_corpus_sha256",
            ),
            (
                "extension_upstream_hit_corpus_sha256",
                "upstream_hit_corpus_sha256",
            ),
            (
                "extension_upstream_query_corpus_sha256",
                "upstream_query_corpus_sha256",
            ),
            ("extension_tooling_corpus_sha256", "tooling_corpus_sha256"),
        ):
            manifest[manifest_field] = extension_import[receipt_field]
        manifest["desktop_activity_record_count"] = len(
            AGGREGATOR.expected_desktop_activity_corpus(
                payload,
                {
                    case["behavior_taxonomy"]: case
                    for case in payload["rule_cases"]
                    if case["rule_kind"] == "custom"
                },
            )
        )
        manifest["desktop_activity_corpus_sha256"] = payload[
            "desktop_activity_corpus_sha256"
        ]
        self.write_json(paths["production_manifest"], manifest)
        for field in (
            "managed_rule_corpus_sha256",
            "custom_rule_corpus_sha256",
            "managed_rule_count",
            "custom_rule_count",
            "managed_positive_count",
            "managed_near_miss_count",
            "custom_positive_count",
            "custom_negative_count",
            "custom_lifecycle_action_count",
            "application_policy_case_count",
            "routing_case_count",
            "browser_count",
            "activity_request_count",
            "extension_profile_count",
            "extension_policy_case_count",
            "extension_phase_case_count",
            "extension_usage_event_count",
            "extension_sensor_event_count",
            "extension_browser_result_count",
            "extension_upstream_hit_count",
            "extension_independent_execution_verified",
            "extension_execution_corpus_sha256",
            "extension_receipt_corpus_sha256",
            "desktop_activity_record_count",
            "desktop_activity_corpus_sha256",
            "desktop_upstream_candidate_count",
            "desktop_upstream_hit_count",
            "desktop_upstream_hit_corpus_sha256",
        ):
            attestation[field] = manifest[field]
        for field in (
            "extension_import_sha256",
            "extension_app_id_sha256",
            "extension_raw_capture_corpus_sha256",
            "extension_private_mapping_sha256",
            "extension_jwks_sha256",
            "extension_signed_bundle_identities_sha256",
            "extension_signed_rule_inventory_sha256",
            "extension_usage_upload_corpus_sha256",
            "extension_browser_witness_corpus_sha256",
            "extension_upstream_hit_corpus_sha256",
            "extension_upstream_query_corpus_sha256",
            "extension_tooling_corpus_sha256",
        ):
            attestation[field] = manifest[field]
        attestation["evidence_manifest_sha256"] = self.digest(paths["production_manifest"])
        attestation["evidence_payload_sha256"] = manifest["payload_sha256"]
        attestation["desktop_activity_import_sha256"] = manifest[
            "desktop_activity_import_sha256"
        ]
        attestation["desktop_upstream_capture_sha256"] = manifest[
            "desktop_upstream_capture_sha256"
        ]
        attestation["desktop_upstream_query_sha256"] = manifest[
            "desktop_upstream_query_sha256"
        ]
        attestation["desktop_upstream_observed_hit_corpus_sha256"] = manifest[
            "desktop_upstream_observed_hit_corpus_sha256"
        ]
        attestation["routing_watchdog_summary_sha256"] = manifest[
            "routing_watchdog_summary_sha256"
        ]
        attestation["routing_watchdog_event_log_sha256"] = manifest[
            "routing_watchdog_event_log_sha256"
        ]
        attestation["routing_watchdog_verified"] = watchdog_summary[
            "watchdog_verified"
        ]
        self.rewrite_external("production", paths, keys, attestation)

    def refresh_upgrade_bundle(self, paths, keys, values):
        payload = values["upgrade_payload"]
        manifest = values["upgrade_manifest"]
        attestation = values["prior"]
        self.write_json(paths["upgrade_payload"], payload)
        manifest["payload_sha256"] = self.digest(paths["upgrade_payload"])
        manifest["lifecycle_step_count"] = len(payload["lifecycle"])
        self.write_json(paths["upgrade_manifest"], manifest)
        attestation["evidence_payload_sha256"] = manifest["payload_sha256"]
        attestation["evidence_manifest_sha256"] = self.digest(paths["upgrade_manifest"])
        attestation["lifecycle_step_count"] = manifest["lifecycle_step_count"]
        self.rewrite_external("prior", paths, keys, attestation)

    def refresh_lab_bundle(self, paths, keys, values):
        payload = values["lab_payload"]
        manifest = values["lab_manifest"]
        attestation = values["lab"]
        self.write_json(paths["lab_payload"], payload)
        cases = payload["cases"]
        traffic_ids = {
            request_id
            for case in cases
            for request_id in case["traffic_request_ids"].values()
        }
        witness_fields = (
            "launchagent_restart",
            "logout_login",
            "reboot",
            "abnormal_crash_recovery",
            "active_uninstaller",
            "ai_only_native_activation",
            "all_native_activation",
            "cleanup",
        )
        witness_ids = {
            case[field]["action_id"] for case in cases for field in witness_fields
        }
        witness_ids.update(
            action_id
            for case in cases
            if isinstance(case["standard_user_authorization"], dict)
            for action_id in (
                case["standard_user_authorization"]["native_pac_activation_action_id"],
                case["standard_user_authorization"]["native_pac_removal_action_id"],
            )
        )
        standard_count = sum(case["account_class"] == "standard_user" for case in cases)
        metrics = {
            "required_case_count": len(cases),
            "administrator_case_count": len(cases) - standard_count,
            "standard_user_case_count": standard_count,
            "os_major_count": len({case["macos_major"] for case in cases}),
            "native_architecture_count": len({case["architecture"] for case in cases}),
            "unavailable_combination_count": manifest["unavailable_combination_count"],
            "traffic_request_count": len(traffic_ids),
            "witness_action_count": len(witness_ids),
        }
        manifest["payload_sha256"] = self.digest(paths["lab_payload"])
        manifest.update(metrics)
        self.write_json(paths["lab_manifest"], manifest)
        attestation["evidence_payload_sha256"] = manifest["payload_sha256"]
        attestation["evidence_manifest_sha256"] = self.digest(paths["lab_manifest"])
        attestation.update(metrics)
        self.rewrite_external("lab", paths, keys, attestation)

    def rewrite_candidate_version(self, paths, keys, values, args, version):
        args.expected_version = version
        for name in (
            "native",
            "safari",
            "production",
            "production_manifest",
            "production_payload",
            "prior",
            "upgrade_manifest",
            "upgrade_payload",
            "lab",
            "lab_manifest",
            "lab_payload",
        ):
            values[name]["version"] = version
        for case in values["lab_payload"]["cases"]:
            case["version"] = version
        values["upgrade_payload"]["activity"]["client_version"] = version
        self.write_json(paths["native"], values["native"])
        self.write_json(paths["safari"], values["safari"])
        self.refresh_production_bundle(paths, keys, values)
        self.refresh_upgrade_bundle(paths, keys, values)
        self.refresh_lab_bundle(paths, keys, values)

    def configure_prior_release_bootstrap(self, root, paths, keys, values, args):
        reviewed = json.loads(json.dumps(AGGREGATOR.PRIOR_RELEASE_BOOTSTRAP_EXPECTED))
        bootstrap_path = root / "prior-release-bootstrap.json"
        self.write_json(bootstrap_path, reviewed)
        args.prior_release_bootstrap = str(bootstrap_path)

        previous = {
            "previous_package_filename": reviewed["asset_filename"],
            "previous_package_sha256": reviewed["asset_sha256"],
            "previous_package_size": reviewed["asset_size"],
            "previous_version": reviewed["version"],
            "previous_package_trust": reviewed["trust"],
            "prior_release_bootstrap": reviewed,
        }
        for name in ("prior", "upgrade_manifest", "upgrade_payload"):
            values[name].update(json.loads(json.dumps(previous)))
        self.rewrite_candidate_version(
            paths, keys, values, args, reviewed["candidate_version"]
        )
        return bootstrap_path

    def test_exact_candidate_and_artifact_verified_evidence_pass(self):
        _, package, _, _, _, args = self.fixture()
        attestation = AGGREGATOR.validate(args)
        self.assertTrue(attestation["full_parity_qualified"])
        self.assertEqual(attestation["qualification_contract"], "macos_full_parity_release_v3")
        self.assertEqual(attestation["package_sha256"], self.digest(package))
        self.assertRegex(attestation["extension_zip_sha256"], r"^[0-9a-f]{64}$")
        self.assertTrue(attestation["chrome_extension_full_rule_parity"])
        self.assertEqual(
            attestation["component_attestations"]["native"][
                "chrome_extension_policy_cases"
            ],
            242,
        )
        self.assertEqual(
            attestation["component_attestations"]["production"]["managed_rule_count"], 51
        )
        self.assertEqual(
            attestation["component_attestations"]["production"]["managed_near_miss_count"],
            51,
        )
        self.assertEqual(
            attestation["component_attestations"]["production"]["custom_negative_count"],
            7,
        )
        production = attestation["component_attestations"]["production"]
        self.assertEqual(production["extension_profile_count"], 2)
        self.assertEqual(production["extension_policy_case_count"], 242)
        self.assertEqual(production["extension_phase_case_count"], 18)
        self.assertEqual(production["extension_usage_event_count"], 170)
        self.assertEqual(production["extension_sensor_event_count"], 384)
        self.assertEqual(production["extension_browser_result_count"], 260)
        self.assertEqual(production["extension_upstream_hit_count"], 170)
        self.assertIs(production["extension_independent_execution_verified"], True)
        self.assertRegex(production["extension_receipt_corpus_sha256"], r"^[0-9a-f]{64}$")
        for field in (
            "extension_import_sha256",
            "extension_execution_corpus_sha256",
            "extension_raw_capture_corpus_sha256",
            "extension_signed_rule_inventory_sha256",
            "extension_tooling_corpus_sha256",
            "routing_watchdog_summary_sha256",
            "routing_watchdog_event_log_sha256",
        ):
            self.assertRegex(production[field], r"^[0-9a-f]{64}$")
        self.assertIs(production["routing_watchdog_verified"], True)
        self.assertEqual(
            attestation["component_attestations"]["prior_upgrade"]["lifecycle_step_count"], 10
        )
        self.assertEqual(
            attestation["component_attestations"]["lab_matrix"]["required_case_count"], 20
        )
        self.assertEqual(
            attestation["component_attestations"]["lab_matrix"]["standard_user_case_count"],
            10,
        )
        self.assertEqual(
            len(attestation["component_attestations"]["lab_matrix"]["qualified_case_ids"]),
            20,
        )
        self.assertEqual(
            attestation["component_attestations"]["lab_matrix"][
                "unavailable_combination_ids"
            ],
            [],
        )

    def test_production_v3_payload_fits_the_protected_secret_bounds(self):
        _, _, _, _, values, _ = self.fixture()
        payload = json.loads(json.dumps(values["production_payload"]))
        sequence = 0

        def randomize_uuid_strings(value):
            nonlocal sequence
            if isinstance(value, dict):
                for key, item in value.items():
                    value[key] = randomize_uuid_strings(item)
            elif isinstance(value, list):
                for index, item in enumerate(value):
                    value[index] = randomize_uuid_strings(item)
            elif isinstance(value, str):
                try:
                    uuid.UUID(value)
                except ValueError:
                    return value
                sequence += 1
                return str(
                    uuid.UUID(bytes=hashlib.sha256(f"uuid-{sequence}".encode()).digest()[:16])
                )
            return value

        randomize_uuid_strings(payload)
        encoded = (
            json.dumps(payload, sort_keys=True, separators=(",", ":")) + "\n"
        ).encode()
        compressed = gzip.compress(encoded)
        base64_size = ((len(compressed) + 2) // 3) * 4
        self.assertLessEqual(len(encoded), 256 * 1024)
        self.assertLessEqual(len(compressed), 33 * 1024)
        self.assertLessEqual(base64_size, 48 * 1024)

    def test_extension_archive_and_all_signed_layers_bind_the_exact_bytes(self):
        with self.subTest("archive tamper"):
            _, _, paths, _, _, args = self.fixture()
            paths["extension"].write_bytes(paths["extension"].read_bytes() + b"tamper")
            with self.assertRaisesRegex(
                AGGREGATOR.AggregationError, "extension_zip_sha256"
            ):
                AGGREGATOR.validate(args)
        with self.subTest("native digest substitution"):
            _, _, paths, _, values, args = self.fixture()
            values["native"]["extension_zip_sha256"] = "f" * 64
            self.write_json(paths["native"], values["native"])
            with self.assertRaisesRegex(
                AGGREGATOR.AggregationError, "extension_zip_sha256"
            ):
                AGGREGATOR.validate(args)
        with self.subTest("production digest substitution"):
            _, _, paths, keys, values, args = self.fixture()
            values["production"]["extension_zip_sha256"] = "f" * 64
            self.rewrite_external("production", paths, keys, values["production"])
            with self.assertRaisesRegex(
                AGGREGATOR.AggregationError, "extension_zip_sha256"
            ):
                AGGREGATOR.validate(args)
        with self.subTest("manifest version"):
            _, _, _, _, _, args = self.fixture()
            args.expected_extension_version = "0.2.1"
            with self.assertRaisesRegex(
                AGGREGATOR.AggregationError, "manifest version"
            ):
                AGGREGATOR.validate(args)

    def test_extension_profiles_require_ui_install_restart_and_extension_activity(self):
        mutations = (
            ("install mode", "install_mode", "command-line", "install_mode"),
            (
                "traffic surface",
                "traffic_surface",
                "desktop_proxy",
                "traffic_surface",
            ),
            (
                "Activity source",
                "admin_activity_source",
                "macos",
                "admin_activity_source",
            ),
            ("restart", "restart_verified", False, "restart_verified"),
        )
        for name, field, value, message in mutations:
            with self.subTest(name):
                _, _, paths, keys, values, args = self.fixture()
                values["production_payload"]["extension_profiles"][0][field] = value
                self.refresh_production_bundle(paths, keys, values)
                with self.assertRaisesRegex(AGGREGATOR.AggregationError, message):
                    AGGREGATOR.validate(args)
        with self.subTest("duplicate device"):
            _, _, paths, keys, values, args = self.fixture()
            profiles = values["production_payload"]["extension_profiles"]
            profiles[1]["extension_device_id_sha256"] = profiles[0][
                "extension_device_id_sha256"
            ]
            self.refresh_production_bundle(paths, keys, values)
            with self.assertRaisesRegex(
                AGGREGATOR.AggregationError,
                "duplicate extension device identity",
            ):
                AGGREGATOR.validate(args)
        with self.subTest("profile reuses tenant identity"):
            _, _, paths, keys, values, args = self.fixture()
            values["production_payload"]["extension_profiles"][0][
                "profile_identity_sha256"
            ] = values["production_payload"]["tenant_id_sha256"]
            self.refresh_production_bundle(paths, keys, values)
            with self.assertRaisesRegex(
                AGGREGATOR.AggregationError,
                "production tenant/device/profile identity",
            ):
                AGGREGATOR.validate(args)

    def test_extension_receipts_reject_missing_wrong_or_profile_swapped_cases(self):
        with self.subTest("missing managed receipt"):
            _, _, paths, keys, values, args = self.fixture()
            values["production_payload"]["extension_profiles"][0]["receipts"].pop(1)
            self.refresh_production_bundle(paths, keys, values)
            with self.assertRaisesRegex(AGGREGATOR.AggregationError, "exactly 121"):
                AGGREGATOR.validate(args)
        with self.subTest("wrong taxonomy"):
            _, _, paths, keys, values, args = self.fixture()
            receipt = values["production_payload"]["extension_profiles"][0][
                "receipts"
            ][1]
            receipt["taxonomy"] = "custom_positive"
            self.refresh_production_bundle(paths, keys, values)
            with self.assertRaisesRegex(AGGREGATOR.AggregationError, "taxonomy"):
                AGGREGATOR.validate(args)
        with self.subTest("profile swap"):
            _, _, paths, keys, values, args = self.fixture()
            receipt = values["production_payload"]["extension_profiles"][0][
                "receipts"
            ][0]
            receipt["profile_index"] = 2
            self.refresh_production_bundle(paths, keys, values)
            with self.assertRaisesRegex(AGGREGATOR.AggregationError, "profile_index"):
                AGGREGATOR.validate(args)
        with self.subTest("wrong signed policy identity"):
            _, _, paths, keys, values, args = self.fixture()
            profile = values["production_payload"]["extension_profiles"][0]
            profile["policy_identities"][0]["bundle_version"] = "other-bundle"
            self.refresh_production_bundle(paths, keys, values)
            with self.assertRaisesRegex(
                AGGREGATOR.AggregationError, "initial signed policy identity"
            ):
                AGGREGATOR.validate(args)

        with self.subTest("receipt detached from signed policy identity"):
            _, _, paths, keys, values, args = self.fixture()
            receipt = values["production_payload"]["extension_profiles"][0][
                "phase_receipts"
            ][0]
            receipt["bundle_version"] = "initial-bundle-reused-for-monitor"
            self.refresh_production_bundle(paths, keys, values)
            with self.assertRaisesRegex(
                AGGREGATOR.AggregationError, "bundle_version"
            ):
                AGGREGATOR.validate(args)

    def test_extension_decision_corpus_is_independently_reconstructed(self):
        def expected_corpus(payload, profile):
            managed_rules, _ = AGGREGATOR.load_managed_rule_corpus(
                MANAGED_RULE_CORPUS
            )
            managed_by_id = {
                case["rule_id"]: case
                for case in payload["rule_cases"]
                if case["rule_kind"] == "managed"
            }
            custom_by_taxonomy = {
                case["behavior_taxonomy"]: case
                for case in payload["rule_cases"]
                if case["rule_kind"] == "custom"
            }
            cases = AGGREGATOR.extension_case_expectations(
                managed_rules, managed_by_id, custom_by_taxonomy
            )
            cases += AGGREGATOR.extension_phase_expectations(
                managed_rules, managed_by_id, custom_by_taxonomy
            )
            identities = {
                item["phase"]: (
                    item["policy_version"],
                    item["bundle_version"],
                    item["application_policy_version"],
                )
                for item in profile["policy_identities"]
            }
            return [
                AGGREGATOR.expected_extension_decision(
                    case, identities[case.get("policy_phase", "initial")]
                )
                for case in cases
            ]

        def first_outcome(corpus):
            return next(
                outcome
                for decision in corpus
                for outcome in decision["rule_outcomes"]
            )

        def change_action(corpus):
            outcome = first_outcome(corpus)
            outcome["effective_action"] = (
                "monitor" if outcome["effective_action"] == "block" else "block"
            )
            outcome["outcome"] = outcome["effective_action"]

        def change_rule_version(corpus):
            first_outcome(corpus)["rule_version"] = "999"

        def change_order(corpus):
            decision = next(
                decision for decision in corpus if len(decision["rule_outcomes"]) == 2
            )
            decision["rule_outcomes"].reverse()

        def change_application(corpus):
            decision = next(
                decision
                for decision in corpus
                if decision["application"]["disposition"]
            )
            decision["application"]["reason_code"] = "forged_application_reason"

        def change_application_version(corpus):
            decision = next(
                decision
                for decision in corpus
                if decision["application"]["application_policy_version"]
            )
            decision["application"]["application_policy_version"] = "apps-forged"

        for name, mutate in (
            ("effective action", change_action),
            ("rule version", change_rule_version),
            ("ordered outcomes", change_order),
            ("application decision", change_application),
            ("application policy version", change_application_version),
        ):
            with self.subTest(name):
                _, _, paths, keys, values, args = self.fixture()
                profile = values["production_payload"]["extension_profiles"][0]
                corpus = expected_corpus(values["production_payload"], profile)
                mutate(corpus)
                profile["decision_corpus_sha256"] = AGGREGATOR.canonical_json_sha256(
                    corpus
                )
                self.refresh_production_bundle(paths, keys, values)
                with self.assertRaisesRegex(
                    AGGREGATOR.AggregationError, "decision_corpus_sha256"
                ):
                    AGGREGATOR.validate(args)

    def test_extension_evidence_ids_and_telemetry_are_recomputed(self):
        with self.subTest("false Activity flag"):
            _, _, paths, keys, values, args = self.fixture()
            receipt = values["production_payload"]["extension_profiles"][0][
                "receipts"
            ][0]
            receipt["activity_verified"] = False
            self.refresh_production_bundle(paths, keys, values)
            with self.assertRaisesRegex(AGGREGATOR.AggregationError, "activity_verified"):
                AGGREGATOR.validate(args)
        with self.subTest("sensor count inflation"):
            _, _, paths, keys, values, args = self.fixture()
            receipt = values["production_payload"]["extension_profiles"][0][
                "receipts"
            ][0]
            receipt["sensor_event_ids"].append(self.request_id(999999))
            self.refresh_production_bundle(paths, keys, values)
            with self.assertRaisesRegex(AGGREGATOR.AggregationError, "sensor event count"):
                AGGREGATOR.validate(args)
        with self.subTest("desktop request reuse"):
            _, _, paths, keys, values, args = self.fixture()
            desktop_id = values["production_payload"]["browsers"][0]["request_id"]
            allowed = next(
                receipt
                for receipt in values["production_payload"]["extension_profiles"][0][
                    "receipts"
                ]
                if receipt["usage_verified"]
            )
            allowed["usage_request_id"] = desktop_id
            self.refresh_production_bundle(paths, keys, values)
            with self.assertRaisesRegex(
                AGGREGATOR.AggregationError, "production/extension evidence ID"
            ):
                AGGREGATOR.validate(args)
        with self.subTest("duplicate sensor evidence"):
            _, _, paths, keys, values, args = self.fixture()
            receipts = values["production_payload"]["extension_profiles"][0][
                "receipts"
            ]
            receipts[1]["sensor_event_ids"][0] = receipts[0]["sensor_event_ids"][0]
            self.refresh_production_bundle(paths, keys, values)
            with self.assertRaisesRegex(
                AGGREGATOR.AggregationError, "sensor evidence IDs"
            ):
                AGGREGATOR.validate(args)
        with self.subTest("self-declared digest"):
            _, _, paths, keys, values, args = self.fixture()
            values["production_manifest"]["extension_receipt_corpus_sha256"] = "f" * 64
            self.write_json(paths["production_manifest"], values["production_manifest"])
            values["production"]["extension_receipt_corpus_sha256"] = "f" * 64
            values["production"]["evidence_manifest_sha256"] = self.digest(
                paths["production_manifest"]
            )
            self.rewrite_external("production", paths, keys, values["production"])
            with self.assertRaisesRegex(
                AGGREGATOR.AggregationError, "extension_receipt_corpus_sha256"
            ):
                AGGREGATOR.validate(args)

    def test_any_candidate_identity_mismatch_is_rejected(self):
        _, _, paths, _, values, args = self.fixture()
        values["safari"]["build"] = "f" * 40
        self.write_json(paths["safari"], values["safari"])
        with self.assertRaisesRegex(AGGREGATOR.AggregationError, "Safari attestation build"):
            AGGREGATOR.validate(args)

    def test_unsigned_or_tampered_external_attestation_is_rejected(self):
        _, _, paths, _, values, args = self.fixture()
        values["production"]["activity_verified"] = False
        self.write_json(paths["production"], values["production"])
        with self.assertRaisesRegex(AGGREGATOR.AggregationError, "detached signature verification"):
            AGGREGATOR.validate(args)

    def test_signed_arbitrary_evidence_digest_is_rejected(self):
        with self.subTest("production"):
            _, _, paths, keys, values, args = self.fixture()
            values["production"]["evidence_manifest_sha256"] = "d" * 64
            self.rewrite_external("production", paths, keys, values["production"])
            with self.assertRaisesRegex(AGGREGATOR.AggregationError, "evidence_manifest_sha256"):
                AGGREGATOR.validate(args)
        with self.subTest("prior upgrade"):
            _, _, paths, keys, values, args = self.fixture()
            values["prior"]["evidence_payload_sha256"] = "d" * 64
            self.rewrite_external("prior", paths, keys, values["prior"])
            with self.assertRaisesRegex(AGGREGATOR.AggregationError, "evidence_payload_sha256"):
                AGGREGATOR.validate(args)
        with self.subTest("lab matrix"):
            _, _, paths, keys, values, args = self.fixture()
            values["lab"]["evidence_manifest_sha256"] = "d" * 64
            self.rewrite_external("lab", paths, keys, values["lab"])
            with self.assertRaisesRegex(AGGREGATOR.AggregationError, "evidence_manifest_sha256"):
                AGGREGATOR.validate(args)

    def test_missing_tampered_and_extra_evidence_files_are_rejected(self):
        with self.subTest("missing"):
            _, _, paths, _, _, args = self.fixture()
            paths["production_payload"].unlink()
            with self.assertRaisesRegex(AGGREGATOR.AggregationError, "missing=.*cases.json"):
                AGGREGATOR.validate(args)
        with self.subTest("tampered"):
            _, _, paths, _, _, args = self.fixture()
            paths["production_payload"].write_bytes(paths["production_payload"].read_bytes() + b" ")
            with self.assertRaisesRegex(AGGREGATOR.AggregationError, "evidence_payload_sha256"):
                AGGREGATOR.validate(args)
        with self.subTest("extra"):
            _, _, paths, _, _, args = self.fixture()
            (paths["production_dir"] / "unreviewed.json").write_text("{}\n", encoding="utf-8")
            with self.assertRaisesRegex(AGGREGATOR.AggregationError, "extra=.*unreviewed.json"):
                AGGREGATOR.validate(args)
        with self.subTest("missing desktop Activity import receipt"):
            _, _, paths, _, _, args = self.fixture()
            paths["desktop_import"].unlink()
            with self.assertRaisesRegex(
                AGGREGATOR.AggregationError,
                "missing=.*desktop-activity-import.json",
            ):
                AGGREGATOR.validate(args)
        with self.subTest("missing production routing watchdog summary"):
            _, _, paths, _, _, args = self.fixture()
            paths["watchdog_summary"].unlink()
            with self.assertRaisesRegex(
                AGGREGATOR.AggregationError,
                "missing=.*routing-watchdog-summary.json",
            ):
                AGGREGATOR.validate(args)
        with self.subTest("missing production extension import receipt"):
            _, _, paths, _, _, args = self.fixture()
            paths["extension_import"].unlink()
            with self.assertRaisesRegex(
                AGGREGATOR.AggregationError,
                "missing=.*macos-production-extension-import-receipt.json",
            ):
                AGGREGATOR.validate(args)
        with self.subTest("forged extension fragment binding"):
            _, _, paths, keys, values, args = self.fixture()
            values["extension_import"]["sanitized_fragment_sha256"] = "f" * 64
            self.write_json(paths["extension_import"], values["extension_import"])
            values["production_manifest"]["extension_import_sha256"] = self.digest(
                paths["extension_import"]
            )
            self.write_json(
                paths["production_manifest"], values["production_manifest"]
            )
            values["production"]["extension_import_sha256"] = values[
                "production_manifest"
            ]["extension_import_sha256"]
            values["production"]["evidence_manifest_sha256"] = self.digest(
                paths["production_manifest"]
            )
            self.rewrite_external(
                "production", paths, keys, values["production"]
            )
            with self.assertRaisesRegex(
                AGGREGATOR.AggregationError,
                "sanitized_fragment_sha256",
            ):
                AGGREGATOR.validate(args)
        with self.subTest("desktop and extension JWKS differ"):
            _, _, paths, keys, values, args = self.fixture()
            forged = "f" * 64
            values["extension_import"]["jwks_sha256"] = forged
            self.write_json(paths["extension_import"], values["extension_import"])
            values["production_manifest"]["extension_import_sha256"] = self.digest(
                paths["extension_import"]
            )
            values["production_manifest"]["extension_jwks_sha256"] = forged
            self.write_json(
                paths["production_manifest"], values["production_manifest"]
            )
            values["production"]["extension_import_sha256"] = values[
                "production_manifest"
            ]["extension_import_sha256"]
            values["production"]["extension_jwks_sha256"] = forged
            values["production"]["evidence_manifest_sha256"] = self.digest(
                paths["production_manifest"]
            )
            self.rewrite_external(
                "production", paths, keys, values["production"]
            )
            with self.assertRaisesRegex(
                AGGREGATOR.AggregationError,
                "desktop/extension signing trust extension_jwks_sha256",
            ):
                AGGREGATOR.validate(args)
        with self.subTest("extension importer identity differs from reviewed source"):
            _, _, paths, keys, values, args = self.fixture()
            values["extension_import"]["importer_sha256"] = "f" * 64
            self.refresh_production_bundle(paths, keys, values)
            with self.assertRaisesRegex(
                AGGREGATOR.AggregationError,
                "importer_sha256",
            ):
                AGGREGATOR.validate(args)
        with self.subTest("tampered production routing watchdog summary"):
            _, _, paths, _, _, args = self.fixture()
            paths["watchdog_summary"].write_bytes(
                paths["watchdog_summary"].read_bytes() + b" "
            )
            with self.assertRaisesRegex(
                AGGREGATOR.AggregationError,
                "routing_watchdog_summary_sha256",
            ):
                AGGREGATOR.validate(args)
        with self.subTest("fixture watchdog cannot substitute for production"):
            _, _, paths, keys, values, args = self.fixture()
            fixture_summary = {
                "qualification_contract": "macos_routing_watchdog_evidence_v1",
                "watchdog_verified": True,
            }
            self.write_json(paths["watchdog_summary"], fixture_summary)
            values["production_manifest"]["routing_watchdog_summary_sha256"] = (
                self.digest(paths["watchdog_summary"])
            )
            self.write_json(
                paths["production_manifest"], values["production_manifest"]
            )
            values["production"]["routing_watchdog_summary_sha256"] = values[
                "production_manifest"
            ]["routing_watchdog_summary_sha256"]
            values["production"]["evidence_manifest_sha256"] = self.digest(
                paths["production_manifest"]
            )
            self.rewrite_external(
                "production", paths, keys, values["production"]
            )
            with self.assertRaisesRegex(
                AGGREGATOR.AggregationError,
                "routing watchdog summary schema differs",
            ):
                AGGREGATOR.validate(args)
        with self.subTest("unauthenticated watchdog finish"):
            _, _, paths, keys, values, args = self.fixture()
            values["watchdog_summary"]["authenticated_finish_verified"] = False
            self.refresh_production_bundle(paths, keys, values)
            with self.assertRaisesRegex(
                AGGREGATOR.AggregationError,
                "authenticated_finish_verified",
            ):
                AGGREGATOR.validate(args)
        with self.subTest("mock-tool watchdog summary is unqualified"):
            _, _, paths, keys, values, args = self.fixture()
            values["watchdog_summary"]["qualification_contract"] = (
                "macos_watchdog_test_tools_unqualified_v1"
            )
            values["watchdog_summary"]["tooling_contract"] = (
                "macos_watchdog_test_tools_unqualified_v1"
            )
            self.refresh_production_bundle(paths, keys, values)
            with self.assertRaisesRegex(
                AGGREGATOR.AggregationError,
                "qualification_contract",
            ):
                AGGREGATOR.validate(args)
        with self.subTest("forged desktop Activity corpus and matching receipt"):
            _, _, paths, keys, values, args = self.fixture()
            values["production_payload"]["desktop_activity_corpus_sha256"] = "f" * 64
            values["desktop_import"]["activity_corpus_sha256"] = "f" * 64
            self.refresh_production_bundle(paths, keys, values)
            with self.assertRaisesRegex(
                AGGREGATOR.AggregationError,
                "desktop Activity evidence desktop_activity_corpus_sha256",
            ):
                AGGREGATOR.validate(args)
        with self.subTest("receipt tool identity differs from reviewed importer"):
            _, _, paths, keys, values, args = self.fixture()
            values["desktop_import"]["importer_sha256"] = "f" * 64
            self.refresh_production_bundle(paths, keys, values)
            with self.assertRaisesRegex(
                AGGREGATOR.AggregationError,
                "importer_sha256",
            ):
                AGGREGATOR.validate(args)
        with self.subTest("bundle wire content verification cannot be self-declared"):
            _, _, paths, keys, values, args = self.fixture()
            values["desktop_import"]["signed_bundle_content_hash_verified"] = False
            self.refresh_production_bundle(paths, keys, values)
            with self.assertRaisesRegex(
                AGGREGATOR.AggregationError,
                "signed_bundle_content_hash_verified",
            ):
                AGGREGATOR.validate(args)
        with self.subTest("forged upstream corpus across all signed layers"):
            _, _, paths, keys, values, args = self.fixture()
            forged = "f" * 64
            values["desktop_import"]["upstream_hit_corpus_sha256"] = forged
            self.write_json(paths["desktop_import"], values["desktop_import"])
            values["production_manifest"]["desktop_activity_import_sha256"] = (
                self.digest(paths["desktop_import"])
            )
            values["production_manifest"][
                "desktop_upstream_hit_corpus_sha256"
            ] = forged
            self.write_json(
                paths["production_manifest"], values["production_manifest"]
            )
            values["production"]["desktop_activity_import_sha256"] = values[
                "production_manifest"
            ]["desktop_activity_import_sha256"]
            values["production"]["desktop_upstream_hit_corpus_sha256"] = forged
            values["production"]["evidence_manifest_sha256"] = self.digest(
                paths["production_manifest"]
            )
            self.rewrite_external(
                "production", paths, keys, values["production"]
            )
            with self.assertRaisesRegex(
                AGGREGATOR.AggregationError,
                "upstream_hit_corpus_sha256",
            ):
                AGGREGATOR.validate(args)
        with self.subTest("signed manifest raw digest differs from receipt"):
            _, _, paths, keys, values, args = self.fixture()
            values["production_manifest"]["desktop_local_capture_sha256"] = "f" * 64
            self.write_json(
                paths["production_manifest"], values["production_manifest"]
            )
            values["production"]["evidence_manifest_sha256"] = self.digest(
                paths["production_manifest"]
            )
            self.rewrite_external(
                "production", paths, keys, values["production"]
            )
            with self.assertRaisesRegex(
                AGGREGATOR.AggregationError,
                "desktop_local_capture_sha256",
            ):
                AGGREGATOR.validate(args)

    def test_duplicate_request_id_with_valid_hashes_and_signature_is_rejected(self):
        _, _, paths, keys, values, args = self.fixture()
        payload = values["production_payload"]
        payload["browsers"][1]["request_id"] = payload["browsers"][0]["request_id"]
        self.refresh_production_bundle(paths, keys, values)
        with self.assertRaisesRegex(AGGREGATOR.AggregationError, "duplicate request ID"):
            AGGREGATOR.validate(args)

    def test_duplicate_custom_lifecycle_action_id_is_rejected(self):
        _, _, paths, keys, values, args = self.fixture()
        lifecycle = values["production_payload"]["custom_rule_lifecycle"]
        lifecycle[1]["action_id"] = lifecycle[0]["action_id"]
        self.refresh_production_bundle(paths, keys, values)
        with self.assertRaisesRegex(AGGREGATOR.AggregationError, "custom lifecycle action ID"):
            AGGREGATOR.validate(args)

    def test_desktop_and_lifecycle_rows_bind_exact_observed_context(self):
        with self.subTest("browser activity source"):
            _, _, paths, keys, values, args = self.fixture()
            values["production_payload"]["browsers"][0]["activity_source"] = "extension"
            self.refresh_production_bundle(paths, keys, values)
            with self.assertRaisesRegex(AGGREGATOR.AggregationError, "activity_source"):
                AGGREGATOR.validate(args)

        with self.subTest("rule device"):
            _, _, paths, keys, values, args = self.fixture()
            values["production_payload"]["rule_cases"][0]["device_id_sha256"] = "f" * 64
            self.refresh_production_bundle(paths, keys, values)
            with self.assertRaisesRegex(AGGREGATOR.AggregationError, "device_id_sha256"):
                AGGREGATOR.validate(args)

        with self.subTest("rule signed identity"):
            _, _, paths, keys, values, args = self.fixture()
            values["production_payload"]["rule_cases"][0]["policy_version"] = "wrong-policy"
            self.refresh_production_bundle(paths, keys, values)
            with self.assertRaisesRegex(AGGREGATOR.AggregationError, "signed policy identity"):
                AGGREGATOR.validate(args)

        with self.subTest("application signed identity reuse"):
            _, _, paths, keys, values, args = self.fixture()
            cases = values["production_payload"]["application_policy_cases"]
            cases[1]["policy_version"] = cases[0]["policy_version"]
            cases[1]["bundle_version"] = cases[0]["bundle_version"]
            self.refresh_production_bundle(paths, keys, values)
            with self.assertRaisesRegex(
                AGGREGATOR.AggregationError,
                "duplicate application-policy signed identity",
            ):
                AGGREGATOR.validate(args)

        with self.subTest("routing signed identity reuse"):
            _, _, paths, keys, values, args = self.fixture()
            cases = values["production_payload"]["routing_cases"]
            cases[1]["policy_version"] = cases[0]["policy_version"]
            cases[1]["bundle_version"] = cases[0]["bundle_version"]
            self.refresh_production_bundle(paths, keys, values)
            with self.assertRaisesRegex(
                AGGREGATOR.AggregationError,
                "duplicate routing signed identity",
            ):
                AGGREGATOR.validate(args)

        with self.subTest("lifecycle tenant"):
            _, _, paths, keys, values, args = self.fixture()
            lifecycle = values["production_payload"]["custom_rule_lifecycle"]
            lifecycle[0]["tenant_id_sha256"] = "f" * 64
            self.refresh_production_bundle(paths, keys, values)
            with self.assertRaisesRegex(AGGREGATOR.AggregationError, "tenant_id_sha256"):
                AGGREGATOR.validate(args)

        with self.subTest("lifecycle actor"):
            _, _, paths, keys, values, args = self.fixture()
            lifecycle = values["production_payload"]["custom_rule_lifecycle"]
            lifecycle[1]["admin_actor_subject_sha256"] = "f" * 64
            self.refresh_production_bundle(paths, keys, values)
            with self.assertRaisesRegex(AGGREGATOR.AggregationError, "changed admin actor"):
                AGGREGATOR.validate(args)

        with self.subTest("lifecycle signed observation source"):
            _, _, paths, keys, values, args = self.fixture()
            lifecycle = values["production_payload"]["custom_rule_lifecycle"]
            lifecycle[0]["observation_source"] = "admin_activity"
            self.refresh_production_bundle(paths, keys, values)
            with self.assertRaisesRegex(AGGREGATOR.AggregationError, "observation_source"):
                AGGREGATOR.validate(args)

        with self.subTest("lifecycle cross-kind evidence ID reuse"):
            _, _, paths, keys, values, args = self.fixture()
            lifecycle = values["production_payload"]["custom_rule_lifecycle"]
            lifecycle[0]["observation_id"] = lifecycle[1]["action_id"]
            self.refresh_production_bundle(paths, keys, values)
            with self.assertRaisesRegex(
                AGGREGATOR.AggregationError,
                "duplicate custom lifecycle evidence ID",
            ):
                AGGREGATOR.validate(args)

        with self.subTest("lifecycle signed identity reuse"):
            _, _, paths, keys, values, args = self.fixture()
            lifecycle = values["production_payload"]["custom_rule_lifecycle"]
            lifecycle[1]["policy_version"] = lifecycle[0]["policy_version"]
            lifecycle[1]["bundle_version"] = lifecycle[0]["bundle_version"]
            self.refresh_production_bundle(paths, keys, values)
            with self.assertRaisesRegex(
                AGGREGATOR.AggregationError,
                "duplicate custom lifecycle signed identity",
            ):
                AGGREGATOR.validate(args)

    def test_managed_cases_are_bound_to_reviewed_positive_and_near_miss_hashes(self):
        with self.subTest("swapped semantics"):
            _, _, paths, keys, values, args = self.fixture()
            managed = next(
                case
                for case in values["production_payload"]["rule_cases"]
                if case["rule_kind"] == "managed"
            )
            managed["positive_input_sha256"], managed["near_miss_input_sha256"] = (
                managed["near_miss_input_sha256"],
                managed["positive_input_sha256"],
            )
            self.refresh_production_bundle(paths, keys, values)
            with self.assertRaisesRegex(AGGREGATOR.AggregationError, "positive_input_sha256"):
                AGGREGATOR.validate(args)

        with self.subTest("wrong reviewed input hash"):
            _, _, paths, keys, values, args = self.fixture()
            managed = next(
                case
                for case in values["production_payload"]["rule_cases"]
                if case["rule_kind"] == "managed"
            )
            managed["near_miss_input_sha256"] = "f" * 64
            self.refresh_production_bundle(paths, keys, values)
            with self.assertRaisesRegex(AGGREGATOR.AggregationError, "near_miss_input_sha256"):
                AGGREGATOR.validate(args)

    def test_application_matrix_rejects_flipped_or_self_declared_semantics(self):
        _, _, paths, keys, values, args = self.fixture()
        denylist = next(
            case
            for case in values["production_payload"]["application_policy_cases"]
            if case["mode"] == "denylist"
        )
        denylist["listed_observed_result"] = "allow"
        denylist["listed_upstream_hits"] = 1
        self.refresh_production_bundle(paths, keys, values)
        with self.assertRaisesRegex(AGGREGATOR.AggregationError, "listed_observed_result"):
            AGGREGATOR.validate(args)

    def test_routing_matrix_rejects_flipped_semantics_and_unbound_exclusions(self):
        with self.subTest("AI/non-AI route flip"):
            _, _, paths, keys, values, args = self.fixture()
            ai_only = values["production_payload"]["routing_cases"][0]
            ai_only["control_observed_route"] = "proxy"
            ai_only["control_activity_expected"] = True
            ai_only["control_local_activity_verified"] = True
            ai_only["control_admin_activity_verified"] = True
            self.refresh_production_bundle(paths, keys, values)
            with self.assertRaisesRegex(AGGREGATOR.AggregationError, "control_observed_route"):
                AGGREGATOR.validate(args)

        with self.subTest("missing active signed exclusion set"):
            _, _, paths, keys, values, args = self.fixture()
            exclusion = values["production_payload"]["routing_cases"][2]
            exclusion["active_signed_exclusion_set_sha256"] = (
                AGGREGATOR.EMPTY_CANONICAL_ARRAY_SHA256
            )
            exclusion["active_signed_exclusion_count"] = 0
            self.refresh_production_bundle(paths, keys, values)
            with self.assertRaisesRegex(AGGREGATOR.AggregationError, "must be non-empty"):
                AGGREGATOR.validate(args)

        with self.subTest("missing mandatory OpenAI-family host exclusion"):
            _, _, paths, keys, values, args = self.fixture()
            exclusion = values["production_payload"]["routing_cases"][2]
            exclusion["operator_safety_signed_exclusions"] = [
                item
                for item in exclusion["operator_safety_signed_exclusions"]
                if item != {"type": "host", "value": "openai.com"}
            ]
            exclusion["operator_safety_signed_exclusions_sha256"] = (
                AGGREGATOR.canonical_json_sha256(
                    AGGREGATOR.canonical_traffic_exclusions(
                        exclusion["operator_safety_signed_exclusions"],
                        "test safety exclusions",
                    )
                )
            )
            self.refresh_production_bundle(paths, keys, values)
            with self.assertRaisesRegex(
                AGGREGATOR.AggregationError, "operator safety host exclusions differ"
            ):
                AGGREGATOR.validate(args)

        with self.subTest("internal exclusion is not exported"):
            _, _, paths, keys, values, args = self.fixture()
            exclusion = values["production_payload"]["routing_cases"][2]
            exclusion["operator_safety_signed_exclusions"].append(
                {"type": "host", "value": "private.customer.example"}
            )
            exclusion["operator_safety_signed_exclusions"] = (
                AGGREGATOR.canonical_traffic_exclusions(
                    exclusion["operator_safety_signed_exclusions"],
                    "test safety exclusions",
                )
            )
            exclusion["operator_safety_signed_exclusions_sha256"] = (
                AGGREGATOR.canonical_json_sha256(
                    exclusion["operator_safety_signed_exclusions"]
                )
            )
            self.refresh_production_bundle(paths, keys, values)
            with self.assertRaisesRegex(
                AGGREGATOR.AggregationError, "operator safety host exclusions differ"
            ):
                AGGREGATOR.validate(args)

        with self.subTest("subdomain route is not DIRECT"):
            _, _, paths, keys, values, args = self.fixture()
            exclusion = values["production_payload"]["routing_cases"][2]
            exclusion["operator_safety_route_oracle"][1]["route"] = "PROXY"
            self.refresh_production_bundle(paths, keys, values)
            with self.assertRaisesRegex(AGGREGATOR.AggregationError, "route"):
                AGGREGATOR.validate(args)

        with self.subTest("host-boundary near miss is DIRECT"):
            _, _, paths, keys, values, args = self.fixture()
            exclusion = values["production_payload"]["routing_cases"][2]
            exclusion["operator_safety_boundary_oracle"][0]["route"] = "DIRECT"
            self.refresh_production_bundle(paths, keys, values)
            with self.assertRaisesRegex(AGGREGATOR.AggregationError, "route"):
                AGGREGATOR.validate(args)

    def test_custom_taxonomy_rejects_equivalent_rules_wrong_descriptors_and_order(self):
        with self.subTest("equivalent custom rule"):
            _, _, paths, keys, values, args = self.fixture()
            custom = {
                case["behavior_taxonomy"]: case
                for case in values["production_payload"]["rule_cases"]
                if case["rule_kind"] == "custom"
            }
            monitor = custom["monitor_action"]
            block = custom["block_action"]
            for field in (
                "configured_action",
                "effective_action",
                "priority",
                "override_applied",
                "condition_facet",
                "exception_facet",
                "positive_input_sha256",
                "control_input_sha256",
            ):
                block[field] = monitor[field]
            block["positive_upstream_hits"] = monitor["positive_upstream_hits"]
            block["rule_descriptor_sha256"] = AGGREGATOR.custom_rule_descriptor_digest(block)
            self.refresh_production_bundle(paths, keys, values)
            with self.assertRaisesRegex(AGGREGATOR.AggregationError, "configured_action"):
                AGGREGATOR.validate(args)

        with self.subTest("wrong canonical descriptor"):
            _, _, paths, keys, values, args = self.fixture()
            custom = next(
                case
                for case in values["production_payload"]["rule_cases"]
                if case["rule_kind"] == "custom"
            )
            custom["rule_descriptor_sha256"] = "f" * 64
            self.refresh_production_bundle(paths, keys, values)
            with self.assertRaisesRegex(AGGREGATOR.AggregationError, "rule_descriptor_sha256"):
                AGGREGATOR.validate(args)

        with self.subTest("wrong priority order"):
            _, _, paths, keys, values, args = self.fixture()
            custom = next(
                case
                for case in values["production_payload"]["rule_cases"]
                if case.get("behavior_taxonomy") == "priority_override_order"
            )
            custom["positive_matched_rule_order_sha256"] = AGGREGATOR.canonical_json_sha256(
                ["wrong-order"]
            )
            custom["rule_descriptor_sha256"] = AGGREGATOR.custom_rule_descriptor_digest(custom)
            self.refresh_production_bundle(paths, keys, values)
            with self.assertRaisesRegex(
                AGGREGATOR.AggregationError, "positive_matched_rule_order_sha256"
            ):
                AGGREGATOR.validate(args)

        with self.subTest("wrong condition facet"):
            _, _, paths, keys, values, args = self.fixture()
            custom = next(
                case
                for case in values["production_payload"]["rule_cases"]
                if case.get("behavior_taxonomy") == "role_condition"
            )
            custom["condition_facet"] = "application"
            custom["rule_descriptor_sha256"] = AGGREGATOR.custom_rule_descriptor_digest(custom)
            self.refresh_production_bundle(paths, keys, values)
            with self.assertRaisesRegex(AGGREGATOR.AggregationError, "condition_facet"):
                AGGREGATOR.validate(args)

    def test_custom_lifecycle_is_one_versioned_lineage_with_increasing_policy_revisions(self):
        with self.subTest("lineage switch"):
            _, _, paths, keys, values, args = self.fixture()
            lifecycle = values["production_payload"]["custom_rule_lifecycle"]
            lifecycle[3]["rule_lineage_sha256"] = "f" * 64
            self.refresh_production_bundle(paths, keys, values)
            with self.assertRaisesRegex(AGGREGATOR.AggregationError, "rule_lineage_sha256"):
                AGGREGATOR.validate(args)

        with self.subTest("non-increasing policy revision"):
            _, _, paths, keys, values, args = self.fixture()
            lifecycle = values["production_payload"]["custom_rule_lifecycle"]
            lifecycle[3]["policy_revision"] = lifecycle[2]["policy_revision"]
            self.refresh_production_bundle(paths, keys, values)
            with self.assertRaisesRegex(AGGREGATOR.AggregationError, "not strictly increasing"):
                AGGREGATOR.validate(args)

        with self.subTest("edit without replacement"):
            _, _, paths, keys, values, args = self.fixture()
            lifecycle = values["production_payload"]["custom_rule_lifecycle"]
            final_descriptor = lifecycle[3]["rule_descriptor_sha256"]
            for action in lifecycle[:3]:
                action["rule_descriptor_sha256"] = final_descriptor
            self.refresh_production_bundle(paths, keys, values)
            with self.assertRaisesRegex(AGGREGATOR.AggregationError, "did not replace"):
                AGGREGATOR.validate(args)

    def test_lab_matrix_requires_every_reviewed_case(self):
        _, _, paths, keys, values, args = self.fixture()
        values["lab_payload"]["cases"].pop()
        self.refresh_lab_bundle(paths, keys, values)
        with self.assertRaisesRegex(AGGREGATOR.AggregationError, "missing required cases"):
            AGGREGATOR.validate(args)

    def test_lab_matrix_rejects_wrong_candidate_and_translated_execution(self):
        with self.subTest("candidate identity"):
            _, _, paths, keys, values, args = self.fixture()
            values["lab_payload"]["cases"][0]["package_sha256"] = "f" * 64
            self.refresh_lab_bundle(paths, keys, values)
            with self.assertRaisesRegex(AGGREGATOR.AggregationError, "package_sha256"):
                AGGREGATOR.validate(args)
        with self.subTest("Rosetta"):
            _, _, paths, keys, values, args = self.fixture()
            values["lab_payload"]["cases"][0]["sysctl_translated"] = True
            self.refresh_lab_bundle(paths, keys, values)
            with self.assertRaisesRegex(AGGREGATOR.AggregationError, "sysctl_translated"):
                AGGREGATOR.validate(args)
        with self.subTest("sw_vers major"):
            _, _, paths, keys, values, args = self.fixture()
            values["lab_payload"]["cases"][0]["sw_vers_product_version"] = "13.7.6"
            self.refresh_lab_bundle(paths, keys, values)
            with self.assertRaisesRegex(AGGREGATOR.AggregationError, "sw_vers_product_version"):
                AGGREGATOR.validate(args)

    def test_lab_standard_user_requires_explicit_approved_authorization(self):
        with self.subTest("generic boolean"):
            _, _, paths, keys, values, args = self.fixture()
            standard_case = next(
                case
                for case in values["lab_payload"]["cases"]
                if case["account_class"] == "standard_user"
            )
            standard_case["standard_user_authorization"] = True
            self.refresh_lab_bundle(paths, keys, values)
            with self.assertRaisesRegex(
                AGGREGATOR.AggregationError, "explicit approved MDM/admin"
            ):
                AGGREGATOR.validate(args)

        with self.subTest("PAC activation not observed"):
            _, _, paths, keys, values, args = self.fixture()
            standard_case = next(
                case
                for case in values["lab_payload"]["cases"]
                if case["account_class"] == "standard_user"
            )
            standard_case["standard_user_authorization"][
                "native_pac_activation_observed"
            ] = False
            self.refresh_lab_bundle(paths, keys, values)
            with self.assertRaisesRegex(
                AGGREGATOR.AggregationError, "native_pac_activation_observed"
            ):
                AGGREGATOR.validate(args)

        with self.subTest("PAC activation/removal witness reused"):
            _, _, paths, keys, values, args = self.fixture()
            standard_case = next(
                case
                for case in values["lab_payload"]["cases"]
                if case["account_class"] == "standard_user"
            )
            authorization = standard_case["standard_user_authorization"]
            authorization["native_pac_removal_action_id"] = authorization[
                "native_pac_activation_action_id"
            ]
            self.refresh_lab_bundle(paths, keys, values)
            with self.assertRaisesRegex(AGGREGATOR.AggregationError, "lab witness action ID"):
                AGGREGATOR.validate(args)

        with self.subTest("no distinct privilege authority"):
            _, _, paths, keys, values, args = self.fixture()
            standard_case = next(
                case
                for case in values["lab_payload"]["cases"]
                if case["account_class"] == "standard_user"
            )
            authorization = standard_case["standard_user_authorization"]
            authorization["privilege_authority_identity_sha256"] = authorization[
                "standard_user_identity_sha256"
            ]
            self.refresh_lab_bundle(paths, keys, values)
            with self.assertRaisesRegex(AGGREGATOR.AggregationError, "distinct privilege"):
                AGGREGATOR.validate(args)

    def test_lab_broad_modes_and_recovery_require_isolated_witnessed_results(self):
        with self.subTest("isolated disposable host"):
            _, _, paths, keys, values, args = self.fixture()
            values["lab_payload"]["cases"][0]["isolated_lab_network_verified"] = False
            self.refresh_lab_bundle(paths, keys, values)
            with self.assertRaisesRegex(AGGREGATOR.AggregationError, "isolated_lab_network_verified"):
                AGGREGATOR.validate(args)
        with self.subTest("all activation"):
            _, _, paths, keys, values, args = self.fixture()
            values["lab_payload"]["cases"][0]["all_native_activation"]["verified"] = False
            self.refresh_lab_bundle(paths, keys, values)
            with self.assertRaisesRegex(AGGREGATOR.AggregationError, "all_native_activation verified"):
                AGGREGATOR.validate(args)
        with self.subTest("abnormal crash recovery"):
            _, _, paths, keys, values, args = self.fixture()
            values["lab_payload"]["cases"][0]["abnormal_crash_recovery"]["verified"] = False
            self.refresh_lab_bundle(paths, keys, values)
            with self.assertRaisesRegex(AGGREGATOR.AggregationError, "abnormal_crash_recovery verified"):
                AGGREGATOR.validate(args)

    def test_production_evidence_cannot_claim_native_ai_only_or_all_activation(self):
        _, _, paths, keys, values, args = self.fixture()
        ai_only = next(
            case
            for case in values["production_payload"]["routing_cases"]
            if case["mode"] == "ai_only"
        )
        ai_only["execution_scope"] = "operator_native"
        ai_only["native_system_routing_enabled"] = True
        self.refresh_production_bundle(paths, keys, values)
        with self.assertRaisesRegex(AGGREGATOR.AggregationError, "execution_scope"):
            AGGREGATOR.validate(args)

    def test_lab_duplicate_witness_action_id_is_rejected(self):
        _, _, paths, keys, values, args = self.fixture()
        cases = values["lab_payload"]["cases"]
        cases[1]["logout_login"]["action_id"] = cases[0]["logout_login"]["action_id"]
        self.refresh_lab_bundle(paths, keys, values)
        with self.assertRaisesRegex(AGGREGATOR.AggregationError, "duplicate lab witness action ID"):
            AGGREGATOR.validate(args)

    def test_support_matrix_cannot_use_lab_unavailability_to_waive_a_claim(self):
        root, _, _, _, _, _ = self.fixture()
        matrix = json.loads(SUPPORT_MATRIX.read_text(encoding="utf-8"))
        removed = matrix["required_cases"].pop()
        matrix["unavailable_combinations"].append(
            {
                **removed,
                "reason_code": "lab_hardware_unavailable",
                "review_reference_sha256": "a" * 64,
            }
        )
        path = root / "weakened-support-matrix.json"
        self.write_json(path, matrix)
        with self.assertRaisesRegex(AGGREGATOR.AggregationError, "cannot waive"):
            AGGREGATOR.load_support_matrix(path)

    def test_lab_evidence_is_bound_to_exact_reviewed_support_matrix_bytes(self):
        root, _, _, _, _, args = self.fixture()
        path = root / "reencoded-support-matrix.json"
        self.write_json(path, json.loads(SUPPORT_MATRIX.read_text(encoding="utf-8")))
        self.assertNotEqual(self.digest(path), self.digest(SUPPORT_MATRIX))
        args.support_matrix = str(path)
        with self.assertRaisesRegex(AGGREGATOR.AggregationError, "support_matrix_sha256"):
            AGGREGATOR.validate(args)

    def test_support_matrix_can_explicitly_not_claim_vendor_unavailable_combination(self):
        root, _, _, _, _, _ = self.fixture()
        matrix = json.loads(SUPPORT_MATRIX.read_text(encoding="utf-8"))
        removed = matrix["required_cases"].pop()
        matrix["unavailable_combinations"].append(
            {
                **removed,
                "reason_code": "vendor_architecture_unavailable",
                "review_reference_sha256": "a" * 64,
            }
        )
        path = root / "explicit-support-matrix.json"
        self.write_json(path, matrix)
        loaded = AGGREGATOR.load_support_matrix(path)
        self.assertEqual(loaded["required_case_count"], 19)
        self.assertEqual(loaded["unavailable_combination_count"], 1)

    def test_support_matrix_rejects_numeric_type_confusion(self):
        root, _, _, _, _, _ = self.fixture()
        matrix = json.loads(SUPPORT_MATRIX.read_text(encoding="utf-8"))
        matrix["required_cases"][0]["macos_major"] = 12.0
        path = root / "float-major-support-matrix.json"
        self.write_json(path, matrix)
        with self.assertRaisesRegex(AGGREGATOR.AggregationError, "combination types"):
            AGGREGATOR.load_support_matrix(path)

    def test_wrong_case_count_with_valid_signature_is_rejected(self):
        _, _, paths, keys, values, args = self.fixture()
        values["production_manifest"]["routing_case_count"] += 1
        self.write_json(paths["production_manifest"], values["production_manifest"])
        values["production"]["routing_case_count"] = values["production_manifest"]["routing_case_count"]
        values["production"]["evidence_manifest_sha256"] = self.digest(paths["production_manifest"])
        self.rewrite_external("production", paths, keys, values["production"])
        with self.assertRaisesRegex(AGGREGATOR.AggregationError, "routing_case_count"):
            AGGREGATOR.validate(args)

    def test_wrong_payload_candidate_identity_with_valid_signature_is_rejected(self):
        _, _, paths, keys, values, args = self.fixture()
        values["production_payload"]["package_sha256"] = "f" * 64
        self.refresh_production_bundle(paths, keys, values)
        with self.assertRaisesRegex(AGGREGATOR.AggregationError, "payload package_sha256"):
            AGGREGATOR.validate(args)

    def test_managed_rule_corpus_and_custom_count_are_recomputed(self):
        _, _, paths, keys, values, args = self.fixture()
        values["production_payload"]["rule_cases"].pop(0)
        self.refresh_production_bundle(paths, keys, values)
        with self.assertRaisesRegex(AGGREGATOR.AggregationError, "managed-rule corpus differs"):
            AGGREGATOR.validate(args)

        _, _, paths, keys, values, args = self.fixture()
        values["production_payload"]["rule_cases"].pop()
        self.refresh_production_bundle(paths, keys, values)
        with self.assertRaisesRegex(AGGREGATOR.AggregationError, "custom behavior taxonomy"):
            AGGREGATOR.validate(args)

    def test_upgrade_lifecycle_and_preserved_identity_are_recomputed(self):
        _, _, paths, keys, values, args = self.fixture()
        values["upgrade_payload"]["lifecycle"][0], values["upgrade_payload"]["lifecycle"][1] = (
            values["upgrade_payload"]["lifecycle"][1],
            values["upgrade_payload"]["lifecycle"][0],
        )
        self.refresh_upgrade_bundle(paths, keys, values)
        with self.assertRaisesRegex(AGGREGATOR.AggregationError, "lifecycle is incomplete"):
            AGGREGATOR.validate(args)

        _, _, paths, keys, values, args = self.fixture()
        values["upgrade_payload"]["state_after"]["device_id_sha256"] = "9" * 64
        self.refresh_upgrade_bundle(paths, keys, values)
        with self.assertRaisesRegex(AGGREGATOR.AggregationError, "was not preserved"):
            AGGREGATOR.validate(args)

    def test_exact_unsigned_raw_prior_release_bootstrap_is_narrowly_accepted(self):
        reviewed = AGGREGATOR.load_prior_release_bootstrap(PRIOR_RELEASE_BOOTSTRAP)
        self.assertEqual(
            reviewed["value"], AGGREGATOR.PRIOR_RELEASE_BOOTSTRAP_EXPECTED
        )
        root, _, paths, keys, values, args = self.fixture()
        bootstrap_path = self.configure_prior_release_bootstrap(
            root, paths, keys, values, args
        )
        attestation = AGGREGATOR.validate(args)
        prior = attestation["component_attestations"]["prior_upgrade"]
        self.assertEqual(
            prior["prior_release_bootstrap_sha256"], self.digest(bootstrap_path)
        )

    def test_prior_release_bootstrap_cannot_be_omitted_mutated_or_reused(self):
        with self.subTest("config omitted"):
            root, _, paths, keys, values, args = self.fixture()
            self.configure_prior_release_bootstrap(root, paths, keys, values, args)
            args.prior_release_bootstrap = None
            with self.assertRaisesRegex(
                AGGREGATOR.AggregationError, "prior_release_bootstrap"
            ):
                AGGREGATOR.validate(args)

        with self.subTest("reviewed config mutated"):
            root, _, paths, keys, values, args = self.fixture()
            bootstrap_path = self.configure_prior_release_bootstrap(
                root, paths, keys, values, args
            )
            mutated = json.loads(bootstrap_path.read_text(encoding="utf-8"))
            mutated["repository"] = "attacker/fork"
            self.write_json(bootstrap_path, mutated)
            with self.assertRaisesRegex(AGGREGATOR.AggregationError, "repository"):
                AGGREGATOR.validate(args)

        with self.subTest("candidate 1.0.225 reuse"):
            root, _, paths, keys, values, args = self.fixture()
            self.configure_prior_release_bootstrap(root, paths, keys, values, args)
            self.rewrite_candidate_version(paths, keys, values, args, "1.0.225")
            with self.assertRaisesRegex(AGGREGATOR.AggregationError, "version"):
                AGGREGATOR.validate(args)

    def test_prior_release_bootstrap_rejects_wrong_prior_identity_fields(self):
        mutations = {
            "previous_version": "1.0.222",
            "previous_package_filename": "wcf-client-macos-universal.pkg",
            "previous_package_sha256": "f" * 64,
            "previous_package_size": 45652899,
            "previous_package_trust": "developer_id_notarized",
        }
        for field, wrong_value in mutations.items():
            with self.subTest(field=field):
                root, _, paths, keys, values, args = self.fixture()
                self.configure_prior_release_bootstrap(root, paths, keys, values, args)
                values["prior"][field] = wrong_value
                self.rewrite_external("prior", paths, keys, values["prior"])
                with self.assertRaisesRegex(AGGREGATOR.AggregationError, field):
                    AGGREGATOR.validate(args)

    def test_default_prior_upgrade_path_remains_notarized_pkg_only(self):
        _, _, paths, keys, values, args = self.fixture()
        values["prior"]["previous_package_trust"] = "unsigned_raw_binary"
        values["prior"]["previous_package_filename"] = "wcf-client-macos-universal"
        self.rewrite_external("prior", paths, keys, values["prior"])
        with self.assertRaisesRegex(AGGREGATOR.AggregationError, "previous_package_filename"):
            AGGREGATOR.validate(args)

    def test_reviewed_source_pin_placeholder_and_key_mismatch_are_rejected(self):
        _, _, paths, _, values, args = self.fixture()
        values["pins"]["production_public_key_sha256"] = (
            "REPLACE_WITH_REVIEWED_PRODUCTION_QA_PUBLIC_KEY_SHA256"
        )
        self.write_json(paths["pins"], values["pins"])
        with self.assertRaisesRegex(AGGREGATOR.AggregationError, "still a placeholder"):
            AGGREGATOR.validate(args)

        _, _, paths, _, values, args = self.fixture()
        values["pins"]["production_public_key_sha256"] = "f" * 64
        self.write_json(paths["pins"], values["pins"])
        with self.assertRaisesRegex(AGGREGATOR.AggregationError, "pinned SHA-256"):
            AGGREGATOR.validate(args)

        _, _, paths, _, values, args = self.fixture()
        values["pins"]["lab_matrix_public_key_sha256"] = (
            "REPLACE_WITH_REVIEWED_MACOS_LAB_MATRIX_QA_PUBLIC_KEY_SHA256"
        )
        self.write_json(paths["pins"], values["pins"])
        with self.assertRaisesRegex(
            AGGREGATOR.AggregationError, "lab_matrix_public_key_sha256 is still a placeholder"
        ):
            AGGREGATOR.validate(args)

        _, _, paths, _, values, args = self.fixture()
        values["pins"]["lab_matrix_public_key_sha256"] = "f" * 64
        self.write_json(paths["pins"], values["pins"])
        with self.assertRaisesRegex(AGGREGATOR.AggregationError, "lab-matrix.*pinned SHA-256"):
            AGGREGATOR.validate(args)

    def test_production_and_upgrade_authorities_must_be_distinct(self):
        _, _, paths, _, values, args = self.fixture()
        values["pins"]["prior_upgrade_public_key_sha256"] = values["pins"][
            "production_public_key_sha256"
        ]
        self.write_json(paths["pins"], values["pins"])
        with self.assertRaisesRegex(AGGREGATOR.AggregationError, "pins must be distinct"):
            AGGREGATOR.validate(args)

    def test_signed_false_gate_or_unknown_field_is_rejected(self):
        _, _, paths, keys, values, args = self.fixture()
        values["production"]["managed_rules_verified"] = False
        self.rewrite_external("production", paths, keys, values["production"])
        with self.assertRaisesRegex(AGGREGATOR.AggregationError, "managed_rules_verified"):
            AGGREGATOR.validate(args)

        values["production"]["managed_rules_verified"] = True
        values["production"]["unreviewed_claim"] = True
        self.rewrite_external("production", paths, keys, values["production"])
        with self.assertRaisesRegex(AGGREGATOR.AggregationError, "unknown=.*unreviewed_claim"):
            AGGREGATOR.validate(args)

    def test_prior_version_must_be_strictly_lower(self):
        _, _, paths, keys, values, args = self.fixture()
        values["prior"]["previous_version"] = VERSION
        self.rewrite_external("prior", paths, keys, values["prior"])
        with self.assertRaisesRegex(AGGREGATOR.AggregationError, "lower previous version"):
            AGGREGATOR.validate(args)

    def test_duplicate_signed_json_field_is_rejected(self):
        _, _, paths, keys, _, args = self.fixture()
        paths["production"].write_text('{"schema_version":1,"schema_version":1}\n', encoding="utf-8")
        self.sign(keys["production"]["private"], paths["production"], keys["production"]["signature"])
        with self.assertRaisesRegex(AGGREGATOR.AggregationError, "duplicate JSON field"):
            AGGREGATOR.validate(args)

    def test_release_attestation_write_is_exclusive(self):
        root, _, _, _, _, args = self.fixture()
        result = AGGREGATOR.validate(args)
        output = root / "release-qualification.json"
        encoded = json.dumps(result, sort_keys=True) + "\n"
        AGGREGATOR.write_exclusive(output, encoded)
        self.assertEqual(output.stat().st_mode & 0o777, 0o644)
        with self.assertRaisesRegex(AGGREGATOR.AggregationError, "overwrite"):
            AGGREGATOR.write_exclusive(output, encoded)


if __name__ == "__main__":
    unittest.main()
