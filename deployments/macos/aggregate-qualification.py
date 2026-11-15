#!/usr/bin/env python3
"""Aggregate independently produced macOS release qualification attestations.

The notarized package is the primary identity.  Native and Safari evidence are
created while testing that immutable candidate.  Production-enrollment and
true-prior-upgrade and native lab-matrix evidence are external QA results and
therefore require detached signatures under class-specific,
fingerprint-pinned public keys.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import re
import stat
import subprocess
import sys
import uuid
import zipfile
from pathlib import Path
from typing import Any


MAX_ATTESTATION_BYTES = 64 * 1024
MAX_KEY_BYTES = 64 * 1024
MAX_SIGNATURE_BYTES = 16 * 1024
MAX_OPENSSL_OUTPUT_BYTES = 64 * 1024
MAX_AUTHORITY_PINS_BYTES = 16 * 1024
MAX_EVIDENCE_MANIFEST_BYTES = 16 * 1024
MAX_DESKTOP_ACTIVITY_IMPORT_BYTES = 16 * 1024
MAX_EXTENSION_IMPORT_BYTES = 32 * 1024
MAX_PRODUCTION_WATCHDOG_BYTES = 16 * 1024
MAX_PRODUCTION_PAYLOAD_BYTES = 256 * 1024
MAX_UPGRADE_PAYLOAD_BYTES = 16 * 1024
MAX_LAB_MATRIX_PAYLOAD_BYTES = 64 * 1024
MAX_SUPPORT_MATRIX_BYTES = 64 * 1024
MAX_MANAGED_RULE_CORPUS_BYTES = 128 * 1024
MAX_PRIOR_RELEASE_BOOTSTRAP_BYTES = 8 * 1024
SHA256_PATTERN = re.compile(r"^[0-9a-f]{64}$")
COMMIT_PATTERN = re.compile(r"^[0-9a-f]{40}$")
VERSION_PATTERN = re.compile(r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$")
BOUNDED_ID_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
EXPECTED_BROWSER_IDENTITIES = {
    ("chrome", "chrome-profile-1"),
    ("chrome", "chrome-profile-2"),
    ("safari", "shipping-safari"),
}
EXPECTED_MANAGED_RULE_COUNT = 51
EXPECTED_CUSTOM_RULE_COUNT = 7
EXTENSION_FILENAME = "wcf-sensor-chrome.zip"
EXTENSION_NAME = "Bypass Gateway Sensor"
EXTENSION_MANIFEST_VERSION = 3
EXPECTED_EXTENSION_PROFILE_COUNT = 2
EXPECTED_EXTENSION_CASES_PER_PROFILE = 121
EXPECTED_EXTENSION_PHASE_CASES_PER_PROFILE = 9
EXPECTED_EXTENSION_USAGE_PER_PROFILE = 85
EXPECTED_EXTENSION_SENSOR_PER_PROFILE = 192
EXPECTED_EXTENSION_POLICY_PHASES = (
    "initial",
    "monitor",
    "denylist",
    "allowlist",
    "rule-controls",
)
EXTENSION_CUSTOM_CASE_IDS = {
    "monitor_action": "release-smoke-monitor",
    "block_action": "release-smoke-block",
    "application_condition": "release-smoke-application",
    "role_condition": "release-smoke-role",
    "data_classification_condition": "release-smoke-data",
    "exception_bypass": "release-smoke-exception",
    "priority_override_order": "release-smoke-priority-override",
}
EXPECTED_CUSTOM_RULE_LIFECYCLE = [
    ("create", "draft", 1),
    ("submit", "pending_approval", 1),
    ("approve", "active", 1),
    ("edit_replace", "active", 2),
    ("disable", "disabled", 2),
    ("archive", "archived", 2),
]
EXPECTED_APPLICATION_MODES = {"monitor_only", "denylist", "allowlist"}
EXPECTED_ROUTING_MODES = {"ai_only", "all", "all_plus_exclusions"}
REQUIRED_OPERATOR_DIRECT_HOSTS = (
    "openai.com",
    "chatgpt.com",
    "oaistatic.com",
    "oaiusercontent.com",
)
REQUIRED_OPERATOR_ROUTE_ORACLE = (
    "openai.com",
    "api.openai.com",
    "chatgpt.com",
    "cdn.chatgpt.com",
    "oaistatic.com",
    "cdn.oaistatic.com",
    "oaiusercontent.com",
    "files.oaiusercontent.com",
)
REQUIRED_OPERATOR_BOUNDARY_ORACLE = tuple(
    host
    for family in REQUIRED_OPERATOR_DIRECT_HOSTS
    for host in (f"not{family}", f"{family}.invalid")
)
PRODUCTION_WATCHDOG_FILENAME = "routing-watchdog-summary.json"
EXTENSION_IMPORT_FILENAME = "macos-production-extension-import-receipt.json"
EXTENSION_RAW_CAPTURE_FILENAMES = (
    "activity-pages.json",
    "audit-pages.json",
    "browser-results.json",
    "run.json",
    "sensor-uploads.json",
    "signed-bundles.json",
    "upstream-hits.json",
    "usage-uploads.json",
)
EXTENSION_VERIFIER_PROTECTED_PATHS = (
    "scripts/qa/macos-production-extension-evidence.py",
    "cmd/sensor-evidence-verifier/main.go",
    "go.mod",
    "go.sum",
)
EXTENSION_VERIFIER_DEPENDENCIES: tuple[str, ...] = ()
PRODUCTION_WATCHDOG_PROBE_CONTRACT = (
    "openai_chatgpt_production_direct_boundary_v1"
)
PRODUCTION_WATCHDOG_LIVE_HOSTS = (
    "openai.com",
    "api.openai.com",
    "chatgpt.com",
    "oaistatic.com",
    "cdn.oaistatic.com",
    "files.oaiusercontent.com",
)
DEFAULT_UPSTREAM_DESTINATION_SHA256 = (
    "e330cc6d3d0ea7685bdd3f6390f1737f5319ce753bec68b0810f23d5ca2f9b8a"
)
DESKTOP_VERIFIER_DEPENDENCIES = (
    "internal/applicationpolicy/policy.go",
    "internal/trafficrouting/exclusions.go",
)
CUSTOM_INPUT_HASH_CONTRACT = "sha256_utf8_nfc_v1"
EXPECTED_APPLICATION_BEHAVIOR = {
    "monitor_only": {
        "case_id": "application-monitor-only",
        "listed_result": "allow",
        "unlisted_result": "allow",
    },
    "denylist": {
        "case_id": "application-denylist",
        "listed_result": "block",
        "unlisted_result": "allow",
    },
    "allowlist": {
        "case_id": "application-allowlist",
        "listed_result": "allow",
        "unlisted_result": "block",
    },
}
EXPECTED_ROUTING_BEHAVIOR = {
    "ai_only": {
        "case_id": "routing-ai-only",
        "primary_probe_kind": "ai_destination",
        "control_probe_kind": "non_ai_destination",
        "primary_route": "proxy",
        "control_route": "direct",
        "execution_scope": "isolated_pac_evaluation",
        "native_system_routing_enabled": False,
    },
    "all": {
        "case_id": "routing-all",
        "primary_probe_kind": "ai_destination",
        "control_probe_kind": "non_ai_destination",
        "primary_route": "proxy",
        "control_route": "proxy",
        "execution_scope": "isolated_pac_evaluation",
        "native_system_routing_enabled": False,
    },
    "all_plus_exclusions": {
        "case_id": "routing-all-plus-exclusions",
        "primary_probe_kind": "signed_exclusion_member",
        "control_probe_kind": "exclusion_near_miss",
        "primary_route": "direct",
        "control_route": "proxy",
        "execution_scope": "operator_native",
        "native_system_routing_enabled": True,
    },
}
EXPECTED_CUSTOM_BEHAVIORS = {
    "monitor_action": {
        "configured_action": "monitor",
        "effective_action": "monitor",
        "priority": 50,
        "override_applied": False,
        "condition_facet": "none",
        "exception_facet": "none",
        "positive_match_taxonomies": ("monitor_action",),
    },
    "block_action": {
        "configured_action": "block",
        "effective_action": "block",
        "priority": 40,
        "override_applied": False,
        "condition_facet": "none",
        "exception_facet": "none",
        "positive_match_taxonomies": ("block_action",),
    },
    "application_condition": {
        "configured_action": "block",
        "effective_action": "block",
        "priority": 30,
        "override_applied": False,
        "condition_facet": "application",
        "exception_facet": "none",
        "positive_match_taxonomies": ("application_condition",),
    },
    "role_condition": {
        "configured_action": "block",
        "effective_action": "block",
        "priority": 25,
        "override_applied": False,
        "condition_facet": "role",
        "exception_facet": "none",
        "positive_match_taxonomies": ("role_condition",),
    },
    "data_classification_condition": {
        "configured_action": "block",
        "effective_action": "block",
        "priority": 20,
        "override_applied": False,
        "condition_facet": "data_classification",
        "exception_facet": "none",
        "positive_match_taxonomies": ("data_classification_condition",),
    },
    "exception_bypass": {
        "configured_action": "block",
        "effective_action": "block",
        "priority": 15,
        "override_applied": False,
        "condition_facet": "none",
        "exception_facet": "approved_exception",
        "positive_match_taxonomies": ("exception_bypass",),
    },
    "priority_override_order": {
        "configured_action": "monitor",
        "effective_action": "block",
        "priority": 5,
        "override_applied": True,
        "condition_facet": "none",
        "exception_facet": "none",
        "positive_match_taxonomies": (
            "priority_override_order",
            "data_classification_condition",
            "monitor_action",
        ),
    },
}
EMPTY_CANONICAL_ARRAY_SHA256 = hashlib.sha256(b"[]").hexdigest()
EXPECTED_MACOS_MAJORS = [12, 13, 14, 15, 26]
EXPECTED_NATIVE_ARCHITECTURES = {"x86_64", "arm64"}
EXPECTED_ACCOUNT_CLASSES = {"administrator", "standard_user"}
EXPECTED_UPGRADE_LIFECYCLE = [
    "prior_package_verified",
    "prior_installed",
    "prior_enrolled",
    "candidate_update_discovered",
    "candidate_download_verified",
    "candidate_installed",
    "launchagent_restarted",
    "policy_ready",
    "candidate_activity_verified",
    "uninstall_cleanup_verified",
]
PRIOR_RELEASE_BOOTSTRAP_EXPECTED = {
    "schema_version": 1,
    "qualification_contract": "macos_prior_release_bootstrap_v1",
    "repository": "drawrowfly/walter",
    "prior_tag": "v1.0.223",
    "prior_commit": "af067af2cbca1688d6802f4fed17ed61cc593cc8",
    "candidate_version": "1.0.224",
    "asset_filename": "wcf-client-macos-universal",
    "asset_sha256": "a6fbbe9ab226f6c01116a71e42dc591933d16b07673fd010930aa18e3dce637f",
    "asset_size": 45652898,
    "version": "1.0.223",
    "trust": "unsigned_raw_binary",
    "architectures": ["arm64", "x86_64"],
    "codesign_state": "absent",
    "gatekeeper_state": "rejected",
}


NATIVE_FIELDS = {
    "schema_version",
    "attestation_type",
    "qualification_contract",
    "qualification_level",
    "qualified",
    "package_filename",
    "package_sha256",
    "source_commit",
    "version",
    "build",
    "package_trust",
    "extension_filename",
    "extension_zip_sha256",
    "extension_version",
    "custom_rule_classes",
    "chrome_extension_full_rule_parity",
    "chrome_extension_install_mode",
    "chrome_extension_profiles",
    "chrome_extension_policy_cases",
    "chrome_extension_usage_events",
    "chrome_extension_sensor_events",
    "chrome_extension_restart_verified",
    "operator_openai_access_protected",
    "watchdog_verified",
    "native_mock_qualified",
    "production_enrollment",
    "safari_verified",
    "prior_version_upgrade_verified",
    "full_parity_qualified",
}
SAFARI_FIELDS = {
    "schema_version",
    "attestation_type",
    "qualification_contract",
    "qualified",
    "safari_verified",
    "shipping_safari_verified",
    "system_pac_verified",
    "login_keychain_trust_verified",
    "accept_insecure_certs",
    "local_activity_verified",
    "gateway_activity_verified",
    "upstream_hit_verified",
    "webdriver_session_closed",
    "package_filename",
    "package_sha256",
    "source_commit",
    "version",
    "build",
    "safari_version",
    "safari_build",
    "safaridriver",
    "host_macos",
    "host_architecture",
    "pac_service_count",
    "ca_sha256",
    "request_path",
    "request_id",
    "policy_version",
    "bundle_version",
    "provider",
    "verdict",
}
PRODUCTION_FIELDS = {
    "schema_version",
    "attestation_type",
    "qualification_contract",
    "qualified",
    "production_enrollment",
    "dedicated_qa_tenant",
    "candidate_install_verified",
    "enrollment_verified",
    "managed_rules_verified",
    "custom_rules_verified",
    "application_policy_verified",
    "routing_modes_verified",
    "browser_native_traffic_verified",
    "chrome_extension_traffic_verified",
    "activity_verified",
    "privacy_sanitized",
    "cleanup_verified",
    "package_filename",
    "package_sha256",
    "source_commit",
    "version",
    "build",
    "package_trust",
    "extension_filename",
    "extension_zip_sha256",
    "extension_version",
    "extension_manifest_version",
    "extension_name",
    "tenant_id_sha256",
    "device_id_sha256",
    "policy_version",
    "bundle_version",
    "application_policy_version",
    "evidence_manifest_filename",
    "evidence_manifest_sha256",
    "evidence_payload_filename",
    "evidence_payload_sha256",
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
    "desktop_activity_import_sha256",
    "desktop_upstream_capture_sha256",
    "desktop_upstream_query_sha256",
    "desktop_upstream_candidate_count",
    "desktop_upstream_hit_count",
    "desktop_upstream_hit_corpus_sha256",
    "desktop_upstream_observed_hit_corpus_sha256",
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
    "routing_watchdog_summary_sha256",
    "routing_watchdog_event_log_sha256",
    "routing_watchdog_verified",
}
PRIOR_UPGRADE_FIELDS = {
    "schema_version",
    "attestation_type",
    "qualification_contract",
    "qualified",
    "prior_version_upgrade_verified",
    "candidate_install_verified",
    "enrollment_preserved",
    "configuration_preserved",
    "ca_identity_preserved",
    "launchagent_restarted",
    "activity_verified",
    "cleanup_verified",
    "package_filename",
    "package_sha256",
    "source_commit",
    "version",
    "build",
    "package_trust",
    "previous_package_filename",
    "previous_package_sha256",
    "previous_package_size",
    "previous_version",
    "previous_package_trust",
    "prior_release_bootstrap",
    "evidence_manifest_filename",
    "evidence_manifest_sha256",
    "evidence_payload_filename",
    "evidence_payload_sha256",
    "lifecycle_step_count",
    "activity_request_count",
}
LAB_MATRIX_FIELDS = {
    "schema_version",
    "attestation_type",
    "qualification_contract",
    "qualified",
    "lab_matrix_verified",
    "native_execution_verified",
    "deployment_classes_verified",
    "lifecycle_recovery_verified",
    "native_broad_modes_verified",
    "standard_user_authorization_verified",
    "privacy_sanitized",
    "package_filename",
    "package_sha256",
    "source_commit",
    "version",
    "build",
    "package_trust",
    "support_matrix_filename",
    "support_matrix_sha256",
    "evidence_manifest_filename",
    "evidence_manifest_sha256",
    "evidence_payload_filename",
    "evidence_payload_sha256",
    "required_case_count",
    "administrator_case_count",
    "standard_user_case_count",
    "os_major_count",
    "native_architecture_count",
    "unavailable_combination_count",
    "traffic_request_count",
    "witness_action_count",
}

AUTHORITY_PIN_FIELDS = {
    "schema_version",
    "qualification_contract",
    "production_public_key_sha256",
    "prior_upgrade_public_key_sha256",
    "lab_matrix_public_key_sha256",
}
PRODUCTION_MANIFEST_FIELDS = {
    "schema_version",
    "evidence_type",
    "qualification_contract",
    "package_filename",
    "package_sha256",
    "source_commit",
    "version",
    "build",
    "package_trust",
    "extension_filename",
    "extension_zip_sha256",
    "extension_version",
    "extension_manifest_version",
    "extension_name",
    "payload_filename",
    "payload_sha256",
    "managed_rule_corpus_sha256",
    "custom_rule_corpus_sha256",
    "tenant_id_sha256",
    "device_id_sha256",
    "policy_version",
    "bundle_version",
    "application_policy_version",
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
    "desktop_activity_import_filename",
    "desktop_activity_import_sha256",
    "desktop_local_capture_sha256",
    "desktop_admin_capture_sha256",
    "desktop_signed_bundles_capture_sha256",
    "desktop_jwks_sha256",
    "desktop_upstream_capture_sha256",
    "desktop_upstream_query_sha256",
    "desktop_upstream_candidate_count",
    "desktop_upstream_hit_count",
    "desktop_upstream_hit_corpus_sha256",
    "desktop_upstream_observed_hit_corpus_sha256",
    "extension_import_filename",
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
    "routing_watchdog_summary_filename",
    "routing_watchdog_summary_sha256",
    "routing_watchdog_event_log_sha256",
}
PRODUCTION_PAYLOAD_FIELDS = {
    "schema_version",
    "evidence_type",
    "qualification_contract",
    "package_filename",
    "package_sha256",
    "source_commit",
    "version",
    "build",
    "package_trust",
    "extension_filename",
    "extension_zip_sha256",
    "extension_version",
    "extension_manifest_version",
    "extension_name",
    "tenant_id_sha256",
    "device_id_sha256",
    "policy_version",
    "bundle_version",
    "application_policy_version",
    "host_macos",
    "host_architecture",
    "account_type",
    "browsers",
    "rule_cases",
    "application_policy_cases",
    "routing_cases",
    "custom_rule_lifecycle",
    "extension_profiles",
    "extension_browser_result_count",
    "extension_upstream_hit_count",
    "extension_independent_execution_verified",
    "extension_execution_corpus_sha256",
    "desktop_activity_corpus_sha256",
    "custom_input_hash_contract",
    "ai_proposal_review_verified",
    "edited_rule_replacement_verified",
    "cleanup",
}
BROWSER_FIELDS = {
    "browser",
    "browser_identity",
    "browser_version",
    "request_id",
    "activity_source",
    "device_id_sha256",
    "policy_version",
    "bundle_version",
    "application_policy_version",
    "application_id_sha256",
    "native_traffic_verified",
    "local_activity_verified",
    "admin_activity_verified",
    "privacy_sanitized",
}
RULE_CASE_BASE_FIELDS = {
    "case_id",
    "rule_id",
    "rule_version",
    "rule_kind",
    "request_id",
    "control_request_id",
    "activity_source",
    "device_id_sha256",
    "policy_version",
    "bundle_version",
    "application_policy_version",
    "configured_action",
    "effective_action",
    "positive_upstream_hits",
    "control_upstream_hits",
    "local_activity_verified",
    "admin_activity_verified",
    "control_activity_verified",
    "privacy_sanitized",
}
MANAGED_RULE_CASE_FIELDS = RULE_CASE_BASE_FIELDS | {
    "positive_input_sha256",
    "near_miss_input_sha256",
}
CUSTOM_RULE_CASE_FIELDS = RULE_CASE_BASE_FIELDS | {
    "behavior_taxonomy",
    "rule_lineage_sha256",
    "rule_descriptor_sha256",
    "priority",
    "override_applied",
    "condition_facet",
    "exception_facet",
    "positive_input_sha256",
    "control_input_sha256",
    "positive_match_count",
    "positive_matched_rule_order_sha256",
    "control_match_count",
    "control_matched_rule_order_sha256",
}
CUSTOM_LIFECYCLE_FIELDS = {
    "action_id",
    "observation_id",
    "observation_source",
    "tenant_id_sha256",
    "admin_actor_subject_sha256",
    "transition",
    "state",
    "rule_lineage_sha256",
    "rule_version",
    "policy_revision",
    "policy_version",
    "bundle_version",
    "rule_descriptor_sha256",
    "verified",
}
APPLICATION_CASE_FIELDS = {
    "case_id",
    "mode",
    "policy_revision",
    "activity_source",
    "device_id_sha256",
    "policy_version",
    "bundle_version",
    "application_policy_version",
    "listed_application_sha256",
    "unlisted_application_sha256",
    "listed_request_id",
    "unlisted_request_id",
    "listed_observed_result",
    "unlisted_observed_result",
    "listed_upstream_hits",
    "unlisted_upstream_hits",
    "listed_local_activity_verified",
    "listed_admin_activity_verified",
    "unlisted_local_activity_verified",
    "unlisted_admin_activity_verified",
    "privacy_sanitized",
}
ROUTING_CASE_FIELDS = {
    "case_id",
    "mode",
    "policy_revision",
    "activity_source",
    "device_id_sha256",
    "policy_version",
    "bundle_version",
    "application_policy_version",
    "execution_scope",
    "native_system_routing_enabled",
    "primary_probe_kind",
    "control_probe_kind",
    "primary_destination_sha256",
    "control_destination_sha256",
    "primary_request_id",
    "control_request_id",
    "primary_observed_route",
    "control_observed_route",
    "primary_upstream_hits",
    "control_upstream_hits",
    "primary_activity_expected",
    "control_activity_expected",
    "primary_local_activity_verified",
    "primary_admin_activity_verified",
    "control_local_activity_verified",
    "control_admin_activity_verified",
    "active_signed_exclusion_set_sha256",
    "active_signed_exclusion_count",
    "operator_safety_signed_exclusions",
    "operator_safety_signed_exclusions_sha256",
    "signed_bundle_verified",
    "operator_safety_route_oracle",
    "operator_safety_boundary_oracle",
    "exclusion_member_verified",
    "exclusion_near_miss_absent_verified",
    "privacy_sanitized",
}
TRAFFIC_EXCLUSION_FIELDS = {"type", "value"}
ROUTE_ORACLE_FIELDS = {"host", "route"}
DESKTOP_ACTIVITY_APPLICATION_FIELDS = {
    "application_policy_version",
    "service_id_sha256",
    "intent",
    "disposition",
    "reason_code",
}
DESKTOP_ACTIVITY_RULE_OUTCOME_FIELDS = {
    "rule_id",
    "rule_version",
    "configured_action",
    "effective_action",
    "outcome",
    "override_applied",
}
DESKTOP_ACTIVITY_IMPORT_FIELDS = {
    "schema_version",
    "evidence_type",
    "qualification_contract",
    "payload_sha256",
    "source_commit",
    "importer_sha256",
    "verifier_sha256",
    "verifier_dependencies_sha256",
    "go_mod_sha256",
    "go_executable_sha256",
    "go_version",
    "tenant_id_sha256",
    "device_id_sha256",
    "local_capture_filename",
    "local_capture_sha256",
    "admin_capture_filename",
    "admin_capture_sha256",
    "signed_bundles_capture_filename",
    "signed_bundles_capture_sha256",
    "upstream_capture_filename",
    "upstream_capture_sha256",
    "activity_record_count",
    "activity_corpus_sha256",
    "local_event_count",
    "admin_event_count",
    "exact_match_count",
    "admin_page_count",
    "admin_page_chain_sha256",
    "jwks_sha256",
    "signed_bundle_identity_count",
    "signed_bundle_identities_sha256",
    "signed_bundle_wire_digests",
    "signed_bundle_wire_corpus_sha256",
    "signed_bundle_rule_inventory_sha256",
    "upstream_query_sha256",
    "upstream_query_id_sha256",
    "upstream_window_duration_seconds",
    "upstream_candidate_request_count",
    "upstream_expected_hit_count",
    "upstream_observed_hit_count",
    "upstream_hit_corpus_sha256",
    "upstream_observed_hit_corpus_sha256",
    "local_admin_exact_match_verified",
    "admin_pagination_verified",
    "direct_activity_absence_verified",
    "signed_bundle_binding_verified",
    "signed_bundle_content_hash_verified",
    "signed_bundle_required_fields_verified",
    "signed_bundle_rule_inventory_verified",
    "upstream_query_complete_verified",
    "upstream_exact_hits_verified",
    "upstream_block_absence_verified",
    "operator_safety_bundle_verified",
    "privacy_sanitized",
    "raw_captures_retained_privately",
}
SIGNED_BUNDLE_WIRE_DIGEST_FIELDS = {
    "policy_version",
    "bundle_version",
    "application_policy_version",
    "wire_sha256",
}
PRODUCTION_WATCHDOG_FIELDS = {
    "qualification_contract",
    "watchdog_verified",
    "mode",
    "traffic_mode",
    "probe_contract",
    "tooling_contract",
    "direct_host_families",
    "logical_direct_hosts",
    "logical_direct_probe_count",
    "live_https_response_hosts",
    "live_https_response_count",
    "boundary_hosts",
    "boundary_probe_count",
    "proxy_environment_verified",
    "proxy_environment_probe_count",
    "activity_absence_verified",
    "production_client_quiesced",
    "production_cleanup_verified",
    "authenticated_finish_verified",
    "cleanup_dwell_seconds",
    "unsafe_pac_grace_allowed",
    "max_unsafe_interval",
    "unavailability_interval_count",
    "max_unavailability_interval",
    "safe_probe_count",
    "event_log_sha256",
}
EXTENSION_IMPORT_FIELDS = {
    "schema_version",
    "evidence_type",
    "source_commit",
    "tenant_id_sha256",
    "app_id_sha256",
    "extension_version",
    "raw_capture_sha256",
    "raw_capture_corpus_sha256",
    "sanitized_fragment_sha256",
    "private_mapping_sha256",
    "jwks_sha256",
    "signed_bundle_identity_count",
    "signed_bundle_identities_sha256",
    "managed_rule_count",
    "custom_rule_count",
    "managed_rule_pack_version_sha256",
    "signed_rule_inventory_sha256",
    "usage_upload_count",
    "usage_upload_corpus_sha256",
    "browser_result_count",
    "browser_witness_corpus_sha256",
    "upstream_hit_count",
    "upstream_hit_corpus_sha256",
    "upstream_query_id_sha256",
    "upstream_destination_sha256",
    "upstream_candidate_count",
    "upstream_candidate_corpus_sha256",
    "upstream_zero_hit_count",
    "upstream_query_corpus_sha256",
    "extension_receipt_corpus_sha256",
    "extension_execution_corpus_sha256",
    "independent_execution_verified",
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
    "tooling_corpus_sha256",
}
PRODUCTION_CLEANUP_FIELDS = {
    "qa_device_revoked",
    "baseline_policy_restored",
    "custom_rules_retired",
    "browser_profiles_removed",
    "credentials_removed",
}
EXTENSION_PROFILE_FIELDS = {
    "profile_index",
    "profile_identity_sha256",
    "extension_device_id_sha256",
    "installation_evidence_id",
    "restart_evidence_id",
    "install_mode",
    "restart_verified",
    "traffic_surface",
    "admin_activity_source",
    "decision_corpus_sha256",
    "policy_identities",
    "receipts",
    "phase_receipts",
}
EXTENSION_POLICY_IDENTITY_FIELDS = {
    "phase",
    "policy_version",
    "bundle_version",
    "application_policy_version",
}
EXTENSION_RECEIPT_FIELDS = {
    "profile_index",
    "evidence_id",
    "case_id",
    "taxonomy",
    "rule_id",
    "input_sha256",
    "observed_action",
    "policy_phase",
    "policy_version",
    "bundle_version",
    "activity_verified",
    "usage_verified",
    "sensor_verified",
    "browser_execution_verified",
    "upstream_verified",
    "usage_request_id",
    "sensor_event_ids",
}
UPGRADE_MANIFEST_FIELDS = {
    "schema_version",
    "evidence_type",
    "qualification_contract",
    "package_filename",
    "package_sha256",
    "source_commit",
    "version",
    "build",
    "package_trust",
    "payload_filename",
    "payload_sha256",
    "previous_package_filename",
    "previous_package_sha256",
    "previous_package_size",
    "previous_version",
    "previous_package_trust",
    "prior_release_bootstrap",
    "lifecycle_step_count",
    "activity_request_count",
}
UPGRADE_PAYLOAD_FIELDS = {
    "schema_version",
    "evidence_type",
    "qualification_contract",
    "package_filename",
    "package_sha256",
    "source_commit",
    "version",
    "build",
    "package_trust",
    "previous_package_filename",
    "previous_package_sha256",
    "previous_package_size",
    "previous_version",
    "previous_package_trust",
    "prior_release_bootstrap",
    "host_macos",
    "host_architecture",
    "account_type",
    "state_before",
    "state_after",
    "candidate_download_sha256",
    "update_manifest_schema_version",
    "immutable_package_url_verified",
    "lifecycle",
    "activity",
    "cleanup",
}
UPGRADE_STATE_FIELDS = {
    "tenant_id_sha256",
    "device_id_sha256",
    "configuration_identity_sha256",
    "ca_identity_sha256",
    "policy_cache_identity_sha256",
}
UPGRADE_LIFECYCLE_FIELDS = {"step", "verified"}
UPGRADE_ACTIVITY_FIELDS = {
    "request_id",
    "source",
    "client_version",
    "local_activity_verified",
    "admin_activity_verified",
    "privacy_sanitized",
}
UPGRADE_CLEANUP_FIELDS = {
    "candidate_uninstalled",
    "routing_removed",
    "trust_removed",
    "launchagent_removed",
    "credentials_removed",
}
SUPPORT_MATRIX_FIELDS = {
    "schema_version",
    "qualification_contract",
    "support_claim",
    "required_os_majors",
    "required_cases",
    "unavailable_combinations",
}
SUPPORT_MATRIX_CASE_FIELDS = {"case_id", "macos_major", "architecture", "account_class"}
SUPPORT_MATRIX_UNAVAILABLE_FIELDS = {
    "case_id",
    "macos_major",
    "architecture",
    "account_class",
    "reason_code",
    "review_reference_sha256",
}
LAB_MATRIX_MANIFEST_FIELDS = {
    "schema_version",
    "evidence_type",
    "qualification_contract",
    "package_filename",
    "package_sha256",
    "source_commit",
    "version",
    "build",
    "package_trust",
    "support_matrix_filename",
    "support_matrix_sha256",
    "payload_filename",
    "payload_sha256",
    "required_case_count",
    "administrator_case_count",
    "standard_user_case_count",
    "os_major_count",
    "native_architecture_count",
    "unavailable_combination_count",
    "traffic_request_count",
    "witness_action_count",
}
LAB_MATRIX_PAYLOAD_FIELDS = {
    "schema_version",
    "evidence_type",
    "qualification_contract",
    "package_filename",
    "package_sha256",
    "source_commit",
    "version",
    "build",
    "package_trust",
    "support_matrix_sha256",
    "cases",
}
LAB_MATRIX_CASE_FIELDS = {
    "schema_version",
    "case_id",
    "package_filename",
    "package_sha256",
    "source_commit",
    "version",
    "build",
    "package_trust",
    "support_matrix_sha256",
    "macos_major",
    "sw_vers_product_version",
    "sw_vers_build_version",
    "architecture",
    "uname_architecture",
    "process_architecture",
    "sysctl_translated",
    "native_execution_verified",
    "account_class",
    "host_identity_sha256",
    "browser_versions",
    "traffic_request_ids",
    "pac_service_count",
    "disposable_host_verified",
    "isolated_lab_network_verified",
    "corporate_managed_host",
    "package_install_verified",
    "client_launch_verified",
    "login_keychain_trust_verified",
    "system_pac_verified",
    "browser_traffic_verified",
    "local_activity_verified",
    "gateway_activity_verified",
    "launchagent_restart",
    "logout_login",
    "reboot",
    "abnormal_crash_recovery",
    "active_uninstaller",
    "ai_only_native_activation",
    "all_native_activation",
    "cleanup",
    "standard_user_authorization",
    "privacy_sanitized",
}
LAB_BROWSER_VERSION_FIELDS = {"safari", "chrome"}
LAB_TRAFFIC_REQUEST_FIELDS = {"safari", "chrome", "ai_only", "all"}
LAB_WITNESSED_RESULT_FIELDS = {"action_id", "verified"}
LAB_STANDARD_AUTHORIZATION_FIELDS = {
    "method",
    "approval_reference_sha256",
    "authorization_evidence_sha256",
    "standard_user_identity_sha256",
    "privilege_authority_identity_sha256",
    "package_install_authorized",
    "login_keychain_trust_authorized",
    "routing_broker_owner_authorized",
    "native_pac_activation_action_id",
    "native_pac_removal_action_id",
    "native_pac_activation_evidence_sha256",
    "native_pac_removal_evidence_sha256",
    "native_pac_activation_observed",
    "native_pac_removal_observed",
}


class AggregationError(ValueError):
    """Raised when component evidence cannot authorize a public release."""


def reject_duplicate_fields(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise AggregationError(f"duplicate JSON field: {key}")
        result[key] = value
    return result


def reject_json_constant(value: str) -> Any:
    raise AggregationError(f"invalid JSON constant: {value}")


def regular_file(path: Path, label: str, maximum: int | None = None) -> os.stat_result:
    try:
        metadata = path.lstat()
    except OSError as error:
        raise AggregationError(f"{label} is unavailable: {path}: {error}") from error
    if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISREG(metadata.st_mode):
        raise AggregationError(f"{label} must be a regular non-symlink file: {path}")
    if maximum is not None and metadata.st_size > maximum:
        raise AggregationError(f"{label} exceeds {maximum} bytes")
    return metadata


def exact_directory(path: Path, expected_names: set[str], label: str) -> None:
    try:
        metadata = path.lstat()
    except OSError as error:
        raise AggregationError(f"{label} is unavailable: {path}: {error}") from error
    if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISDIR(metadata.st_mode):
        raise AggregationError(f"{label} must be a real non-symlink directory: {path}")
    try:
        names = {entry.name for entry in path.iterdir()}
    except OSError as error:
        raise AggregationError(f"{label} cannot be enumerated: {error}") from error
    missing = sorted(expected_names - names)
    extra = sorted(names - expected_names)
    if missing or extra:
        raise AggregationError(
            f"{label} file set differs: missing={missing or 'none'}, extra={extra or 'none'}"
        )


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        while chunk := stream.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def validate_extension_archive(path: Path, expected_version: str) -> dict[str, Any]:
    """Validate and identify the exact release-shaped Chrome extension archive."""
    metadata = regular_file(path, "Chrome extension ZIP", 64 << 20)
    if path.name != EXTENSION_FILENAME:
        raise AggregationError(
            f"Chrome extension filename is {path.name!r}, expected {EXTENSION_FILENAME!r}"
        )
    if metadata.st_size < 1:
        raise AggregationError("Chrome extension ZIP is empty")
    version_tuple(expected_version, "expected extension version")
    extension = path.resolve(strict=True)
    expanded_size = 0
    try:
        with zipfile.ZipFile(extension) as bundle:
            infos = bundle.infolist()
            if not infos or len(infos) > 4096:
                raise AggregationError("Chrome extension ZIP entry count is invalid")
            seen: set[str] = set()
            manifest_info: zipfile.ZipInfo | None = None
            for info in infos:
                name = info.filename.rstrip("/")
                parts = name.split("/") if name else []
                mode = (info.external_attr >> 16) & 0o170000
                if (
                    not name
                    or info.filename.startswith("/")
                    or "\\" in info.filename
                    or any(part in {"", ".", ".."} for part in parts)
                    or mode not in {0, stat.S_IFREG, stat.S_IFDIR}
                ):
                    raise AggregationError(
                        f"Chrome extension ZIP contains unsafe entry {info.filename!r}"
                    )
                if name in seen:
                    raise AggregationError(
                        f"Chrome extension ZIP contains duplicate entry {name!r}"
                    )
                seen.add(name)
                if info.flag_bits & 0x1:
                    raise AggregationError(
                        f"Chrome extension ZIP contains encrypted entry {name!r}"
                    )
                if info.file_size > 16 << 20:
                    raise AggregationError(
                        f"Chrome extension ZIP entry is oversized: {name!r}"
                    )
                expanded_size += info.file_size
                if expanded_size > 64 << 20:
                    raise AggregationError("Chrome extension ZIP expands beyond 64 MiB")
                if name == "manifest.json":
                    manifest_info = info
            if (
                manifest_info is None
                or manifest_info.is_dir()
                or not any(name.startswith("dist/") for name in seen)
                or not any(name.startswith("icons/") for name in seen)
            ):
                raise AggregationError("Chrome extension ZIP is not release-shaped")
            if manifest_info.file_size > 64 * 1024:
                raise AggregationError("Chrome extension manifest exceeds 64 KiB")
            manifest = json.loads(
                bundle.read(manifest_info).decode("utf-8"),
                object_pairs_hook=reject_duplicate_fields,
                parse_constant=reject_json_constant,
            )
    except AggregationError:
        raise
    except (OSError, RuntimeError, UnicodeError, json.JSONDecodeError, zipfile.BadZipFile) as error:
        raise AggregationError(f"Chrome extension ZIP is invalid: {error}") from error
    if not isinstance(manifest, dict):
        raise AggregationError("Chrome extension manifest must be a JSON object")
    expected_manifest = {
        "manifest_version": EXTENSION_MANIFEST_VERSION,
        "name": EXTENSION_NAME,
        "version": expected_version,
    }
    for field, expected in expected_manifest.items():
        actual = manifest.get(field)
        if type(actual) is not type(expected) or actual != expected:
            raise AggregationError(
                f"Chrome extension manifest {field}={actual!r}, expected {expected!r}"
            )
    return {
        "extension_filename": extension.name,
        "extension_zip_sha256": sha256_file(extension),
        "extension_version": expected_version,
        "extension_manifest_version": EXTENSION_MANIFEST_VERSION,
        "extension_name": EXTENSION_NAME,
    }


def read_json_value(path: Path, label: str, maximum: int) -> tuple[Any, str]:
    regular_file(path, label, maximum)
    try:
        payload = path.read_bytes()
        value = json.loads(
            payload.decode("utf-8"),
            object_pairs_hook=reject_duplicate_fields,
            parse_constant=reject_json_constant,
        )
    except AggregationError:
        raise
    except (OSError, UnicodeError, json.JSONDecodeError) as error:
        raise AggregationError(f"{label} is invalid JSON: {error}") from error
    return value, hashlib.sha256(payload).hexdigest()


def read_json_object(
    path: Path, label: str, maximum: int
) -> tuple[dict[str, Any], str]:
    value, digest = read_json_value(path, label, maximum)
    if not isinstance(value, dict):
        raise AggregationError(f"{label} must be a JSON object")
    return value, digest


def read_attestation(path: Path, label: str) -> tuple[dict[str, Any], str]:
    return read_json_object(path, label, MAX_ATTESTATION_BYTES)


def require_exact_fields(value: dict[str, Any], expected: set[str], label: str) -> None:
    missing = sorted(expected - set(value))
    unknown = sorted(set(value) - expected)
    if missing or unknown:
        raise AggregationError(
            f"{label} schema differs: missing={missing or 'none'}, unknown={unknown or 'none'}"
        )


def require_exact(value: dict[str, Any], field: str, expected: Any, label: str) -> None:
    actual = value.get(field)
    if type(actual) is not type(expected) or actual != expected:  # bool is an int subclass.
        raise AggregationError(f"{label} {field}={actual!r}, expected {expected!r}")


def require_true_fields(value: dict[str, Any], fields: tuple[str, ...], label: str) -> None:
    for field in fields:
        require_exact(value, field, True, label)


def require_bounded_id(value: dict[str, Any], field: str, label: str) -> None:
    candidate = value.get(field)
    if not isinstance(candidate, str) or not BOUNDED_ID_PATTERN.fullmatch(candidate):
        raise AggregationError(f"{label} {field} is invalid")


def require_sha256(value: dict[str, Any], field: str, label: str) -> str:
    candidate = value.get(field)
    if not isinstance(candidate, str) or not SHA256_PATTERN.fullmatch(candidate):
        raise AggregationError(f"{label} {field} is invalid")
    return candidate


def require_positive_count(value: dict[str, Any], field: str, label: str) -> int:
    candidate = value.get(field)
    if type(candidate) is not int or candidate < 1:
        raise AggregationError(f"{label} {field} must be a positive integer")
    return candidate


def require_nonnegative_count(value: dict[str, Any], field: str, label: str) -> int:
    candidate = value.get(field)
    if type(candidate) is not int or candidate < 0:
        raise AggregationError(f"{label} {field} must be a non-negative integer")
    return candidate


def require_uuid(value: dict[str, Any], field: str, label: str) -> str:
    candidate = value.get(field)
    if not isinstance(candidate, str):
        raise AggregationError(f"{label} {field} is invalid")
    try:
        parsed = uuid.UUID(candidate)
    except ValueError as error:
        raise AggregationError(f"{label} {field} is invalid") from error
    if str(parsed) != candidate.lower():
        raise AggregationError(f"{label} {field} must be a canonical UUID")
    return candidate.lower()


def require_object_list(value: dict[str, Any], field: str, label: str) -> list[dict[str, Any]]:
    candidate = value.get(field)
    if not isinstance(candidate, list) or not candidate:
        raise AggregationError(f"{label} {field} must be a non-empty array")
    if any(not isinstance(item, dict) for item in candidate):
        raise AggregationError(f"{label} {field} entries must be objects")
    return candidate


def add_unique(seen: set[str], candidate: str, label: str) -> None:
    if candidate in seen:
        raise AggregationError(f"duplicate {label}: {candidate}")
    seen.add(candidate)


def add_unique_pair(
    seen: set[tuple[str, str]], candidate: tuple[str, str], label: str
) -> None:
    if candidate in seen:
        raise AggregationError(f"duplicate {label}: {candidate[0]}/{candidate[1]}")
    seen.add(candidate)


def validate_identity(
    value: dict[str, Any],
    *,
    label: str,
    package_filename: str,
    package_sha256: str,
    source_commit: str,
    version: str,
    build: str,
    schema_version: int = 1,
) -> None:
    require_exact(value, "schema_version", schema_version, label)
    require_exact(value, "package_filename", package_filename, label)
    require_exact(value, "package_sha256", package_sha256, label)
    require_exact(value, "source_commit", source_commit, label)
    require_exact(value, "version", version, label)
    require_exact(value, "build", build, label)


def validate_native(
    value: dict[str, Any],
    identity: dict[str, str],
    extension_identity: dict[str, Any],
) -> None:
    label = "native attestation"
    require_exact_fields(value, NATIVE_FIELDS, label)
    validate_identity(value, label=label, schema_version=2, **identity)
    require_exact(value, "attestation_type", "native", label)
    require_exact(value, "qualification_contract", "macos_desktop_package_native_attestation_v2", label)
    require_exact(value, "qualification_level", "candidate", label)
    require_exact(value, "qualified", True, label)
    require_exact(value, "package_trust", "developer_id_notarized", label)
    for field in ("extension_filename", "extension_zip_sha256", "extension_version"):
        require_exact(value, field, extension_identity[field], label)
    for field, expected in (
        ("custom_rule_classes", 7),
        ("chrome_extension_full_rule_parity", True),
        ("chrome_extension_install_mode", "macos-ui"),
        ("chrome_extension_profiles", 2),
        ("chrome_extension_policy_cases", 242),
        ("chrome_extension_usage_events", 170),
        ("chrome_extension_sensor_events", 384),
        ("chrome_extension_restart_verified", True),
        ("operator_openai_access_protected", True),
        ("watchdog_verified", True),
    ):
        require_exact(value, field, expected, label)
    require_exact(value, "native_mock_qualified", True, label)
    for field in (
        "production_enrollment",
        "safari_verified",
        "prior_version_upgrade_verified",
        "full_parity_qualified",
    ):
        require_exact(value, field, False, label)


def validate_safari(value: dict[str, Any], identity: dict[str, str]) -> None:
    label = "Safari attestation"
    require_exact_fields(value, SAFARI_FIELDS, label)
    validate_identity(value, label=label, **identity)
    require_exact(value, "attestation_type", "safari", label)
    require_exact(value, "qualification_contract", "macos_shipping_safari_activity_v1", label)
    require_true_fields(
        value,
        (
            "qualified",
            "safari_verified",
            "shipping_safari_verified",
            "system_pac_verified",
            "login_keychain_trust_verified",
            "local_activity_verified",
            "gateway_activity_verified",
            "upstream_hit_verified",
            "webdriver_session_closed",
        ),
        label,
    )
    require_exact(value, "accept_insecure_certs", False, label)
    require_exact(value, "safaridriver", "shipping", label)
    if type(value.get("pac_service_count")) is not int or value["pac_service_count"] < 1:
        raise AggregationError("Safari attestation pac_service_count must be positive")
    for field in ("ca_sha256",):
        if not isinstance(value.get(field), str) or not SHA256_PATTERN.fullmatch(value[field]):
            raise AggregationError(f"Safari attestation {field} is invalid")
    request_path = value.get("request_path")
    if not isinstance(request_path, str) or not re.fullmatch(
        r"/safari-browser-smoke/[0-9a-f]{24}", request_path
    ):
        raise AggregationError("Safari attestation request_path is invalid")
    require_uuid(value, "request_id", label)
    for field in ("safari_version", "safari_build", "host_macos", "host_architecture", "policy_version", "bundle_version"):
        require_bounded_id(value, field, label)
    require_exact(value, "provider", "Claude", label)
    require_exact(value, "verdict", "observe", label)


def validate_production(
    value: dict[str, Any],
    identity: dict[str, str],
    extension_identity: dict[str, Any],
) -> None:
    label = "production attestation"
    require_exact_fields(value, PRODUCTION_FIELDS, label)
    validate_identity(value, label=label, schema_version=3, **identity)
    require_exact(value, "attestation_type", "production", label)
    require_exact(value, "qualification_contract", "macos_production_enrollment_v3", label)
    require_exact(value, "package_trust", "developer_id_notarized", label)
    for field, expected in extension_identity.items():
        require_exact(value, field, expected, label)
    require_true_fields(
        value,
        (
            "qualified",
            "production_enrollment",
            "dedicated_qa_tenant",
            "candidate_install_verified",
            "enrollment_verified",
            "managed_rules_verified",
            "custom_rules_verified",
            "application_policy_verified",
            "routing_modes_verified",
            "browser_native_traffic_verified",
            "chrome_extension_traffic_verified",
            "activity_verified",
            "privacy_sanitized",
            "cleanup_verified",
        ),
        label,
    )
    for field in (
        "tenant_id_sha256",
        "device_id_sha256",
        "evidence_manifest_sha256",
        "evidence_payload_sha256",
        "managed_rule_corpus_sha256",
        "custom_rule_corpus_sha256",
        "extension_receipt_corpus_sha256",
    ):
        require_sha256(value, field, label)
    require_exact(value, "evidence_manifest_filename", "manifest.json", label)
    require_exact(value, "evidence_payload_filename", "cases.json", label)
    for field in ("policy_version", "bundle_version"):
        require_bounded_id(value, field, label)
    for field in (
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
    ):
        require_positive_count(value, field, label)


def version_tuple(value: str, label: str) -> tuple[int, int, int]:
    if not VERSION_PATTERN.fullmatch(value):
        raise AggregationError(f"{label} must be strict X.Y.Z")
    return tuple(int(part) for part in value.split("."))  # type: ignore[return-value]


def load_prior_release_bootstrap(path: Path) -> dict[str, Any]:
    label = "reviewed prior-release bootstrap"
    value, digest = read_json_object(path, label, MAX_PRIOR_RELEASE_BOOTSTRAP_BYTES)
    require_exact_fields(value, set(PRIOR_RELEASE_BOOTSTRAP_EXPECTED), label)
    for field, expected in PRIOR_RELEASE_BOOTSTRAP_EXPECTED.items():
        require_exact(value, field, expected, label)
    return {"value": value, "sha256": digest}


def validate_previous_package_identity(
    value: dict[str, Any],
    identity: dict[str, str],
    bootstrap: dict[str, Any] | None,
    label: str,
) -> None:
    previous = value.get("previous_version")
    if not isinstance(previous, str) or version_tuple(previous, "previous version") >= version_tuple(
        identity["version"], "candidate version"
    ):
        raise AggregationError(f"{label} does not name a lower previous version")
    require_sha256(value, "previous_package_sha256", label)
    require_positive_count(value, "previous_package_size", label)

    if bootstrap is not None:
        reviewed = bootstrap["value"]
        require_exact(value, "prior_release_bootstrap", reviewed, label)
        require_exact(identity, "version", reviewed["candidate_version"], label)
        require_exact(value, "previous_package_filename", reviewed["asset_filename"], label)
        require_exact(value, "previous_package_sha256", reviewed["asset_sha256"], label)
        require_exact(value, "previous_package_size", reviewed["asset_size"], label)
        require_exact(value, "previous_version", reviewed["version"], label)
        require_exact(value, "previous_package_trust", reviewed["trust"], label)
        return

    require_exact(value, "prior_release_bootstrap", None, label)
    previous_filename = value.get("previous_package_filename")
    if (
        not isinstance(previous_filename, str)
        or not BOUNDED_ID_PATTERN.fullmatch(previous_filename)
        or not previous_filename.endswith(".pkg")
        or previous_filename == identity["package_filename"]
    ):
        raise AggregationError(f"{label} previous_package_filename is invalid")
    require_exact(value, "previous_package_trust", "developer_id_notarized", label)


def validate_prior_upgrade(
    value: dict[str, Any],
    identity: dict[str, str],
    bootstrap: dict[str, Any] | None = None,
) -> None:
    label = "prior-upgrade attestation"
    require_exact_fields(value, PRIOR_UPGRADE_FIELDS, label)
    validate_identity(value, label=label, **identity)
    require_exact(value, "attestation_type", "prior_upgrade", label)
    require_exact(value, "qualification_contract", "macos_true_prior_version_upgrade_v2", label)
    require_exact(value, "package_trust", "developer_id_notarized", label)
    require_true_fields(
        value,
        (
            "qualified",
            "prior_version_upgrade_verified",
            "candidate_install_verified",
            "enrollment_preserved",
            "configuration_preserved",
            "ca_identity_preserved",
            "launchagent_restarted",
            "activity_verified",
            "cleanup_verified",
        ),
        label,
    )
    validate_previous_package_identity(value, identity, bootstrap, label)
    require_exact(value, "evidence_manifest_filename", "manifest.json", label)
    require_exact(value, "evidence_payload_filename", "lifecycle.json", label)
    require_sha256(value, "evidence_manifest_sha256", label)
    require_sha256(value, "evidence_payload_sha256", label)
    require_positive_count(value, "lifecycle_step_count", label)
    require_positive_count(value, "activity_request_count", label)


def validate_lab_matrix(value: dict[str, Any], identity: dict[str, str]) -> None:
    label = "lab-matrix attestation"
    require_exact_fields(value, LAB_MATRIX_FIELDS, label)
    validate_identity(value, label=label, **identity)
    require_exact(value, "attestation_type", "lab_matrix", label)
    require_exact(value, "qualification_contract", "macos_native_lab_matrix_v2", label)
    require_exact(value, "package_trust", "developer_id_notarized", label)
    require_true_fields(
        value,
        (
            "qualified",
            "lab_matrix_verified",
            "native_execution_verified",
            "deployment_classes_verified",
            "lifecycle_recovery_verified",
            "native_broad_modes_verified",
            "standard_user_authorization_verified",
            "privacy_sanitized",
        ),
        label,
    )
    require_exact(value, "support_matrix_filename", "macos-support-matrix.json", label)
    require_exact(value, "evidence_manifest_filename", "manifest.json", label)
    require_exact(value, "evidence_payload_filename", "cases.json", label)
    for field in (
        "support_matrix_sha256",
        "evidence_manifest_sha256",
        "evidence_payload_sha256",
    ):
        require_sha256(value, field, label)
    for field in (
        "required_case_count",
        "administrator_case_count",
        "standard_user_case_count",
        "os_major_count",
        "native_architecture_count",
        "traffic_request_count",
        "witness_action_count",
    ):
        require_positive_count(value, field, label)
    require_nonnegative_count(value, "unavailable_combination_count", label)


def load_authority_pins(path: Path) -> tuple[dict[str, str], str]:
    label = "reviewed QA authority pin config"
    value, digest = read_json_object(path, label, MAX_AUTHORITY_PINS_BYTES)
    require_exact_fields(value, AUTHORITY_PIN_FIELDS, label)
    require_exact(value, "schema_version", 1, label)
    require_exact(value, "qualification_contract", "macos_qa_authority_pins_v2", label)
    pins: dict[str, str] = {}
    for field, authority in (
        ("production_public_key_sha256", "production"),
        ("prior_upgrade_public_key_sha256", "prior_upgrade"),
        ("lab_matrix_public_key_sha256", "lab_matrix"),
    ):
        candidate = value.get(field)
        if isinstance(candidate, str) and "REPLACE_WITH" in candidate:
            raise AggregationError(f"{label} {field} is still a placeholder")
        if not isinstance(candidate, str) or not SHA256_PATTERN.fullmatch(candidate):
            raise AggregationError(f"{label} {field} is invalid")
        pins[authority] = candidate
    if len(set(pins.values())) != len(pins):
        raise AggregationError("reviewed QA authority pins must be distinct")
    return pins, digest


def canonical_json_sha256(value: Any) -> str:
    encoded = json.dumps(value, separators=(",", ":"), sort_keys=True).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def pretty_json_sha256(value: Any) -> str:
    encoded = (json.dumps(value, sort_keys=True, indent=2) + "\n").encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def canonical_traffic_exclusions(value: Any, label: str) -> list[dict[str, str]]:
    if not isinstance(value, list):
        raise AggregationError(f"{label} must be an array")
    normalized: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for index, raw in enumerate(value):
        item_label = f"{label} entry {index}"
        if not isinstance(raw, dict):
            raise AggregationError(f"{item_label} must be an object")
        require_exact_fields(raw, TRAFFIC_EXCLUSION_FIELDS, item_label)
        exclusion_type = raw.get("type")
        exclusion_value = raw.get("value")
        if exclusion_type not in {"host", "path", "contains", "regex"}:
            raise AggregationError(f"{item_label} type is invalid")
        if (
            not isinstance(exclusion_value, str)
            or not exclusion_value
            or len(exclusion_value) > 1024
            or any(ord(char) < 0x20 or ord(char) == 0x7F for char in exclusion_value)
        ):
            raise AggregationError(f"{item_label} value is invalid")
        if exclusion_type == "host" and (
            exclusion_value != exclusion_value.lower()
            or exclusion_value.startswith(".")
            or exclusion_value.endswith(".")
            or "." not in exclusion_value
        ):
            raise AggregationError(f"{item_label} host is not canonical")
        pair = (exclusion_type, exclusion_value)
        if pair in seen:
            raise AggregationError(f"duplicate {label}: {exclusion_type}/{exclusion_value}")
        seen.add(pair)
        normalized.append({"type": exclusion_type, "value": exclusion_value})
    return sorted(normalized, key=lambda item: (item["type"], item["value"]))


def utf8_sha256(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def load_managed_rule_corpus(path: Path) -> tuple[dict[str, dict[str, str]], str]:
    label = "reviewed managed-rule corpus"
    value, digest = read_json_value(path, label, MAX_MANAGED_RULE_CORPUS_BYTES)
    if not isinstance(value, list) or not value:
        raise AggregationError(f"{label} must be a non-empty JSON array")
    rules: dict[str, dict[str, str]] = {}
    input_hashes: set[str] = set()
    for index, item in enumerate(value):
        item_label = f"{label} entry {index}"
        if not isinstance(item, dict):
            raise AggregationError(f"{item_label} must be an object")
        require_exact_fields(item, {"id", "sample", "near_miss"}, item_label)
        require_bounded_id(item, "id", item_label)
        for field in ("sample", "near_miss"):
            sample = item.get(field)
            if not isinstance(sample, str) or not sample or len(sample.encode("utf-8")) > 4096:
                raise AggregationError(f"{item_label} {field} is invalid")
        if item["id"] in rules:
            raise AggregationError(f"duplicate managed-rule corpus ID: {item['id']}")
        positive_input_sha256 = utf8_sha256(item["sample"])
        near_miss_input_sha256 = utf8_sha256(item["near_miss"])
        add_unique(input_hashes, positive_input_sha256, "managed-rule corpus input SHA-256")
        add_unique(input_hashes, near_miss_input_sha256, "managed-rule corpus input SHA-256")
        rules[item["id"]] = {
            "positive_input_sha256": positive_input_sha256,
            "near_miss_input_sha256": near_miss_input_sha256,
        }
    if len(rules) != EXPECTED_MANAGED_RULE_COUNT:
        raise AggregationError(
            f"{label} count={len(rules)}, expected {EXPECTED_MANAGED_RULE_COUNT}"
        )
    return rules, digest


def custom_rule_descriptor(case: dict[str, Any]) -> dict[str, Any]:
    """Return the privacy-safe canonical descriptor bound by production QA."""
    return {
        "rule_id": case["rule_id"],
        "rule_version": case["rule_version"],
        "behavior_taxonomy": case["behavior_taxonomy"],
        "rule_lineage_sha256": case["rule_lineage_sha256"],
        "configured_action": case["configured_action"],
        "effective_action": case["effective_action"],
        "priority": case["priority"],
        "override_applied": case["override_applied"],
        "condition_facet": case["condition_facet"],
        "exception_facet": case["exception_facet"],
        "positive_input_sha256": case["positive_input_sha256"],
        "control_input_sha256": case["control_input_sha256"],
        "positive_match_count": case["positive_match_count"],
        "positive_matched_rule_order_sha256": case[
            "positive_matched_rule_order_sha256"
        ],
        "control_match_count": case["control_match_count"],
        "control_matched_rule_order_sha256": case[
            "control_matched_rule_order_sha256"
        ],
    }


def custom_rule_descriptor_digest(case: dict[str, Any]) -> str:
    return canonical_json_sha256(custom_rule_descriptor(case))


def canonical_custom_rule_corpus_digest(cases: list[dict[str, Any]]) -> str:
    corpus = sorted(
        (custom_rule_descriptor(case) for case in cases if case["rule_kind"] == "custom"),
        key=lambda item: item["rule_id"],
    )
    return canonical_json_sha256(corpus)


def extension_rule_outcome(
    case: dict[str, Any],
    *,
    configured_action: str | None = None,
    effective_action: str | None = None,
) -> dict[str, Any]:
    """Build the exact extension outcome independently from a desktop rule case."""
    configured = configured_action or case["configured_action"]
    effective = effective_action or case["effective_action"]
    return {
        "rule_id": case["rule_id"],
        "rule_version": str(case["rule_version"]),
        "configured_action": configured,
        "effective_action": effective,
        "outcome": effective,
        "override_applied": configured != effective,
    }


def extension_application(
    application_policy_version: str,
    *,
    service_id: str,
    intent: str,
    disposition: str,
    reason_code: str,
) -> dict[str, str]:
    return {
        "application_policy_version": application_policy_version,
        "service_id": service_id,
        "intent": intent,
        "disposition": disposition,
        "reason_code": reason_code,
    }


def empty_extension_application() -> dict[str, str]:
    return extension_application(
        "", service_id="", intent="", disposition="", reason_code=""
    )


def monitor_extension_application(application_policy_version: str) -> dict[str, str]:
    return extension_application(
        application_policy_version,
        service_id="claude",
        intent="inherit",
        disposition="monitor",
        reason_code="application_monitor_only",
    )


def expected_extension_application(kind: str, application_policy_version: str) -> dict[str, str]:
    if kind == "none":
        return empty_extension_application()
    if kind == "monitor_claude":
        return monitor_extension_application(application_policy_version)
    specifications = {
        "monitor_unlisted": ("", "inherit", "monitor", "application_monitor_only"),
        "denylist_claude": ("claude", "block", "block", "application_denylisted"),
        "allowlist_unlisted": ("", "inherit", "block", "application_not_allowlisted"),
        "allowlist_claude": ("claude", "allow", "allow", "application_allowlisted"),
    }
    try:
        service_id, intent, disposition, reason_code = specifications[kind]
    except KeyError as error:
        raise AggregationError(f"internal extension application oracle is invalid: {kind}") from error
    return extension_application(
        application_policy_version,
        service_id=service_id,
        intent=intent,
        disposition=disposition,
        reason_code=reason_code,
    )


def expected_extension_decision(
    expected: dict[str, Any], expected_policy_identity: tuple[str, str, str]
) -> dict[str, Any]:
    """Reconstruct the exact decision that a production capture must have observed."""
    application = expected_extension_application(
        expected["application_kind"], expected_policy_identity[2]
    )
    outcomes = expected["expected_rule_outcomes"]
    return {
        "matched_rule_ids": (
            ["application-policy"]
            if application["disposition"] in {"monitor", "block"}
            else []
        )
        + [outcome["rule_id"] for outcome in outcomes],
        "rule_outcomes": outcomes,
        "application": application,
    }


def desktop_application(
    application_policy_version: str,
    *,
    service_id_sha256: str,
    intent: str,
    disposition: str,
    reason_code: str,
) -> dict[str, str]:
    return {
        "application_policy_version": application_policy_version,
        "service_id_sha256": service_id_sha256,
        "intent": intent,
        "disposition": disposition,
        "reason_code": reason_code,
    }


def monitor_desktop_application(
    application_policy_version: str, service_id_sha256: str = ""
) -> dict[str, str]:
    return desktop_application(
        application_policy_version,
        service_id_sha256=service_id_sha256,
        intent="inherit",
        disposition="monitor",
        reason_code="application_monitor_only",
    )


def desktop_activity_projection(value: dict[str, Any]) -> dict[str, Any]:
    return {
        field: value[field]
        for field in (
            "case_id",
            "probe",
            "request_id",
            "activity_source",
            "device_id_sha256",
            "policy_version",
            "bundle_version",
            "verdict",
            "status_code",
            "matched_rule_ids",
            "rule_outcomes",
            "application",
        )
    }


def desktop_activity_expectation(
    case: dict[str, Any],
    *,
    case_id: str,
    probe: str,
    request_id: str,
    verdict: str,
    status_code: int,
    rule_outcomes: list[dict[str, Any]],
    application: dict[str, str],
) -> dict[str, Any]:
    return {
        "case_id": case_id,
        "probe": probe,
        "request_id": request_id,
        "activity_source": "macos",
        "device_id_sha256": case["device_id_sha256"],
        "policy_version": case["policy_version"],
        "bundle_version": case["bundle_version"],
        "verdict": verdict,
        "status_code": status_code,
        "matched_rule_ids": ["application-policy"]
        + [outcome["rule_id"] for outcome in rule_outcomes],
        "rule_outcomes": rule_outcomes,
        "application": application,
    }


def expected_desktop_activity_corpus(
    payload: dict[str, Any],
    custom_by_taxonomy: dict[str, dict[str, Any]],
) -> list[dict[str, Any]]:
    """Build the exact local/admin Activity oracle from reviewed production cases."""
    expected: list[dict[str, Any]] = []
    for browser in payload["browsers"]:
        expected.append(
            desktop_activity_expectation(
                browser,
                case_id=f"browser-{browser['browser_identity']}",
                probe="native",
                request_id=browser["request_id"],
                verdict="observe",
                status_code=200,
                rule_outcomes=[],
                application=monitor_desktop_application(
                    browser["application_policy_version"],
                    browser["application_id_sha256"],
                ),
            )
        )
    for case in payload["rule_cases"]:
        if case["rule_kind"] == "managed":
            positive_outcomes = [extension_rule_outcome(case)]
        else:
            positive_outcomes = [
                extension_rule_outcome(custom_by_taxonomy[taxonomy])
                for taxonomy in EXPECTED_CUSTOM_BEHAVIORS[
                    case["behavior_taxonomy"]
                ]["positive_match_taxonomies"]
            ]
        application = monitor_desktop_application(
            case["application_policy_version"]
        )
        expected.append(
            desktop_activity_expectation(
                case,
                case_id=case["case_id"],
                probe="positive",
                request_id=case["request_id"],
                verdict=(
                    "block" if case["effective_action"] == "block" else "would_block"
                ),
                status_code=403 if case["effective_action"] == "block" else 200,
                rule_outcomes=positive_outcomes,
                application=application,
            )
        )
        expected.append(
            desktop_activity_expectation(
                case,
                case_id=case["case_id"],
                probe="control",
                request_id=case["control_request_id"],
                verdict="observe",
                status_code=200,
                rule_outcomes=[],
                application=application,
            )
        )
    application_specs = {
        "monitor_only": {
            "listed": ("inherit", "monitor", "application_monitor_only"),
            "unlisted": ("inherit", "monitor", "application_monitor_only"),
        },
        "denylist": {
            "listed": ("block", "block", "application_denylisted"),
            "unlisted": ("inherit", "allow", "application_not_denylisted"),
        },
        "allowlist": {
            "listed": ("allow", "allow", "application_allowlisted"),
            "unlisted": ("inherit", "block", "application_not_allowlisted"),
        },
    }
    for case in payload["application_policy_cases"]:
        for probe in ("listed", "unlisted"):
            intent, disposition, reason = application_specs[case["mode"]][probe]
            application = desktop_application(
                case["application_policy_version"],
                service_id_sha256=(
                    case["listed_application_sha256"] if probe == "listed" else ""
                ),
                intent=intent,
                disposition=disposition,
                reason_code=reason,
            )
            expected.append(
                desktop_activity_expectation(
                    case,
                    case_id=case["case_id"],
                    probe=probe,
                    request_id=case[f"{probe}_request_id"],
                    verdict="block" if disposition == "block" else "observe",
                    status_code=403 if disposition == "block" else 200,
                    rule_outcomes=[],
                    application=application,
                )
            )
    for case in payload["routing_cases"]:
        for probe in ("primary", "control"):
            if not case[f"{probe}_activity_expected"]:
                continue
            expected.append(
                desktop_activity_expectation(
                    case,
                    case_id=case["case_id"],
                    probe=probe,
                    request_id=case[f"{probe}_request_id"],
                    verdict="observe",
                    status_code=200,
                    rule_outcomes=[],
                    application=monitor_desktop_application(
                        case["application_policy_version"]
                    ),
                )
            )
    return expected


def expected_desktop_upstream_corpus(payload: dict[str, Any]) -> list[dict[str, Any]]:
    """Build the exact deterministic-upstream oracle from reviewed semantics."""
    expected: list[dict[str, Any]] = []

    def append(request_id: str, hits: int, destination_sha256: str) -> None:
        expected.append(
            {
                "request_id": request_id,
                "expected_hits": hits,
                "destination_sha256": destination_sha256,
            }
        )

    for browser in payload["browsers"]:
        append(browser["request_id"], 1, DEFAULT_UPSTREAM_DESTINATION_SHA256)
    for case in payload["rule_cases"]:
        append(
            case["request_id"],
            0 if case["effective_action"] == "block" else 1,
            DEFAULT_UPSTREAM_DESTINATION_SHA256,
        )
        append(case["control_request_id"], 1, DEFAULT_UPSTREAM_DESTINATION_SHA256)
    application_hits = {
        "monitor_only": {"listed": 1, "unlisted": 1},
        "denylist": {"listed": 0, "unlisted": 1},
        "allowlist": {"listed": 1, "unlisted": 0},
    }
    for case in payload["application_policy_cases"]:
        for probe in ("listed", "unlisted"):
            append(
                case[f"{probe}_request_id"],
                application_hits[case["mode"]][probe],
                DEFAULT_UPSTREAM_DESTINATION_SHA256,
            )
    for case in payload["routing_cases"]:
        append(case["primary_request_id"], 1, case["primary_destination_sha256"])
        append(case["control_request_id"], 1, case["control_destination_sha256"])
    return expected


def validate_desktop_activity_corpus(
    payload: dict[str, Any],
    custom_by_taxonomy: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    label = "production desktop Activity evidence"
    expected = expected_desktop_activity_corpus(payload, custom_by_taxonomy)
    corpus_digest = canonical_json_sha256(expected)
    require_exact(
        payload, "desktop_activity_corpus_sha256", corpus_digest, label
    )
    return {
        "desktop_activity_record_count": len(expected),
        "desktop_activity_corpus_sha256": corpus_digest,
    }


def expected_desktop_signed_bundle_identities(
    payload: dict[str, Any],
) -> list[dict[str, str]]:
    identities = {
        (
            case["policy_version"],
            case["bundle_version"],
            case["application_policy_version"],
        )
        for collection in (
            payload["browsers"],
            payload["rule_cases"],
            payload["application_policy_cases"],
            payload["routing_cases"],
        )
        for case in collection
    }
    return [
        {
            "policy_version": policy_version,
            "bundle_version": bundle_version,
            "application_policy_version": application_policy_version,
        }
        for policy_version, bundle_version, application_policy_version in sorted(
            identities
        )
    ]


def expected_desktop_signed_rule_inventory(
    payload: dict[str, Any],
) -> list[dict[str, str]]:
    return sorted(
        (
            {
                "rule_kind": case["rule_kind"],
                "rule_id": case["rule_id"],
                "rule_version": str(case["rule_version"]),
                "configured_action": case["configured_action"],
                "effective_action": case["effective_action"],
            }
            for case in payload["rule_cases"]
        ),
        key=lambda item: (item["rule_kind"], item["rule_id"]),
    )


def validate_desktop_activity_import(
    receipt: dict[str, Any],
    payload: dict[str, Any],
    payload_digest: str,
    metrics: dict[str, Any],
) -> dict[str, str]:
    label = "production desktop Activity import receipt"
    require_exact_fields(receipt, DESKTOP_ACTIVITY_IMPORT_FIELDS, label)
    require_exact(receipt, "schema_version", 1, label)
    require_exact(receipt, "evidence_type", "desktop_activity_import", label)
    require_exact(
        receipt,
        "qualification_contract",
        "macos_production_desktop_activity_import_v1",
        label,
    )
    require_exact(receipt, "payload_sha256", payload_digest, label)
    require_exact(receipt, "source_commit", payload["source_commit"], label)
    repository = Path(__file__).resolve().parents[2]
    for field, path in (
        (
            "importer_sha256",
            repository / "scripts/qa/macos-production-desktop-evidence.py",
        ),
        (
            "verifier_sha256",
            repository / "cmd/evidence-proof-verifier/main.go",
        ),
        ("go_mod_sha256", repository / "go.mod"),
    ):
        require_exact(receipt, field, sha256_file(path), label)
    require_exact(
        receipt,
        "verifier_dependencies_sha256",
        canonical_json_sha256(
            [
                {"path": path, "sha256": sha256_file(repository / path)}
                for path in DESKTOP_VERIFIER_DEPENDENCIES
            ]
        ),
        label,
    )
    require_sha256(receipt, "go_executable_sha256", label)
    require_exact(receipt, "go_version", "go1.26.11", label)
    for field in ("tenant_id_sha256", "device_id_sha256"):
        require_exact(receipt, field, payload[field], label)
    for field, expected in (
        ("local_capture_filename", "local-activity.json"),
        ("admin_capture_filename", "admin-activity-pages.json"),
        ("signed_bundles_capture_filename", "signed-bundles.json"),
        ("upstream_capture_filename", "upstream-hits.json"),
    ):
        require_exact(receipt, field, expected, label)
    raw_digests: dict[str, str] = {}
    for field in (
        "local_capture_sha256",
        "admin_capture_sha256",
        "signed_bundles_capture_sha256",
        "upstream_capture_sha256",
    ):
        raw_digests[field] = require_sha256(receipt, field, label)
    if len(set(raw_digests.values())) != len(raw_digests):
        raise AggregationError(f"{label} raw capture digests must be distinct")
    require_exact(
        receipt,
        "activity_record_count",
        metrics["desktop_activity_record_count"],
        label,
    )
    require_exact(
        receipt,
        "activity_corpus_sha256",
        metrics["desktop_activity_corpus_sha256"],
        label,
    )
    for field in ("local_event_count", "admin_event_count", "exact_match_count"):
        require_exact(
            receipt,
            field,
            metrics["desktop_activity_record_count"],
            label,
        )
    require_positive_count(receipt, "admin_page_count", label)
    require_sha256(receipt, "admin_page_chain_sha256", label)
    raw_digests["jwks_sha256"] = require_sha256(receipt, "jwks_sha256", label)
    identities = expected_desktop_signed_bundle_identities(payload)
    require_exact(
        receipt, "signed_bundle_identity_count", len(identities), label
    )
    require_exact(
        receipt,
        "signed_bundle_identities_sha256",
        canonical_json_sha256(identities),
        label,
    )
    wire_digests = receipt.get("signed_bundle_wire_digests")
    if not isinstance(wire_digests, list) or len(wire_digests) != len(identities):
        raise AggregationError(f"{label} signed bundle wire digests differ")
    seen_wire_digests: set[str] = set()
    for index, (binding, identity) in enumerate(zip(wire_digests, identities)):
        item_label = f"{label} signed bundle wire digest {index}"
        require_exact_fields(binding, SIGNED_BUNDLE_WIRE_DIGEST_FIELDS, item_label)
        for field in (
            "policy_version",
            "bundle_version",
            "application_policy_version",
        ):
            require_exact(binding, field, identity[field], item_label)
        wire_sha256 = require_sha256(binding, "wire_sha256", item_label)
        if wire_sha256 in seen_wire_digests:
            raise AggregationError(f"{label} repeats a bundle wire digest")
        seen_wire_digests.add(wire_sha256)
    require_exact(
        receipt,
        "signed_bundle_wire_corpus_sha256",
        canonical_json_sha256(wire_digests),
        label,
    )
    require_exact(
        receipt,
        "signed_bundle_rule_inventory_sha256",
        canonical_json_sha256(expected_desktop_signed_rule_inventory(payload)),
        label,
    )
    require_sha256(receipt, "upstream_query_sha256", label)
    require_sha256(receipt, "upstream_query_id_sha256", label)
    require_positive_count(receipt, "upstream_window_duration_seconds", label)
    require_exact(
        receipt,
        "upstream_candidate_request_count",
        metrics["desktop_upstream_candidate_count"],
        label,
    )
    for field in ("upstream_expected_hit_count", "upstream_observed_hit_count"):
        require_exact(
            receipt,
            field,
            metrics["desktop_upstream_hit_count"],
            label,
        )
    require_exact(
        receipt,
        "upstream_hit_corpus_sha256",
        metrics["desktop_upstream_hit_corpus_sha256"],
        label,
    )
    require_sha256(receipt, "upstream_observed_hit_corpus_sha256", label)
    require_true_fields(
        receipt,
        (
            "local_admin_exact_match_verified",
            "admin_pagination_verified",
            "direct_activity_absence_verified",
            "signed_bundle_binding_verified",
            "signed_bundle_content_hash_verified",
            "signed_bundle_required_fields_verified",
            "signed_bundle_rule_inventory_verified",
            "upstream_query_complete_verified",
            "upstream_exact_hits_verified",
            "upstream_block_absence_verified",
            "operator_safety_bundle_verified",
            "privacy_sanitized",
            "raw_captures_retained_privately",
        ),
        label,
    )
    return raw_digests


def validate_production_watchdog_summary(
    summary: dict[str, Any],
) -> dict[str, Any]:
    """Validate the sanitized proof that qualification preserved operator access."""

    label = "production routing watchdog summary"
    require_exact_fields(summary, PRODUCTION_WATCHDOG_FIELDS, label)
    require_exact(
        summary,
        "qualification_contract",
        "macos_production_routing_watchdog_evidence_v1",
        label,
    )
    require_exact(summary, "mode", "production", label)
    require_exact(summary, "traffic_mode", "all_plus_exclusions", label)
    require_exact(
        summary,
        "probe_contract",
        PRODUCTION_WATCHDOG_PROBE_CONTRACT,
        label,
    )
    require_exact(
        summary,
        "tooling_contract",
        "macos_production_canonical_tools_v1",
        label,
    )
    require_exact(
        summary, "direct_host_families", list(REQUIRED_OPERATOR_DIRECT_HOSTS), label
    )
    require_exact(
        summary, "logical_direct_hosts", list(REQUIRED_OPERATOR_ROUTE_ORACLE), label
    )
    require_exact(
        summary, "logical_direct_probe_count", len(REQUIRED_OPERATOR_ROUTE_ORACLE), label
    )
    require_exact(
        summary, "live_https_response_hosts", list(PRODUCTION_WATCHDOG_LIVE_HOSTS), label
    )
    require_exact(
        summary, "live_https_response_count", len(PRODUCTION_WATCHDOG_LIVE_HOSTS), label
    )
    require_exact(
        summary, "boundary_hosts", list(REQUIRED_OPERATOR_BOUNDARY_ORACLE), label
    )
    require_exact(
        summary, "boundary_probe_count", len(REQUIRED_OPERATOR_BOUNDARY_ORACLE), label
    )
    require_exact(summary, "proxy_environment_probe_count", 1, label)
    require_true_fields(
        summary,
        (
            "watchdog_verified",
            "proxy_environment_verified",
            "activity_absence_verified",
            "production_client_quiesced",
            "production_cleanup_verified",
            "authenticated_finish_verified",
        ),
        label,
    )
    require_exact(summary, "unsafe_pac_grace_allowed", False, label)
    require_exact(summary, "max_unsafe_interval", 0, label)
    require_nonnegative_count(summary, "unavailability_interval_count", label)
    require_positive_count(summary, "safe_probe_count", label)
    for field, minimum, maximum in (
        ("cleanup_dwell_seconds", 0.1, 10.0),
        ("max_unavailability_interval", 0.0, 20.0),
    ):
        candidate = summary.get(field)
        if (
            type(candidate) not in (int, float)
            or not math.isfinite(candidate)
            or candidate < minimum
            or candidate >= maximum
        ):
            raise AggregationError(f"{label} {field} is outside its safe bound")
    return {
        "routing_watchdog_event_log_sha256": require_sha256(
            summary, "event_log_sha256", label
        ),
        "routing_watchdog_verified": True,
    }


def extension_fragment_projection(payload: dict[str, Any]) -> dict[str, Any]:
    return {
        "schema_version": 1,
        "evidence_type": "macos_production_extension_profiles_fragment_v1",
        "tenant_id_sha256": payload["tenant_id_sha256"],
        "extension_version": payload["extension_version"],
        "extension_profile_count": EXPECTED_EXTENSION_PROFILE_COUNT,
        "extension_policy_case_count": (
            EXPECTED_EXTENSION_PROFILE_COUNT * EXPECTED_EXTENSION_CASES_PER_PROFILE
        ),
        "extension_phase_case_count": (
            EXPECTED_EXTENSION_PROFILE_COUNT
            * EXPECTED_EXTENSION_PHASE_CASES_PER_PROFILE
        ),
        "extension_usage_event_count": (
            EXPECTED_EXTENSION_PROFILE_COUNT * EXPECTED_EXTENSION_USAGE_PER_PROFILE
        ),
        "extension_sensor_event_count": (
            EXPECTED_EXTENSION_PROFILE_COUNT * EXPECTED_EXTENSION_SENSOR_PER_PROFILE
        ),
        "extension_browser_result_count": payload[
            "extension_browser_result_count"
        ],
        "extension_upstream_hit_count": payload["extension_upstream_hit_count"],
        "extension_independent_execution_verified": payload[
            "extension_independent_execution_verified"
        ],
        "extension_profiles": payload["extension_profiles"],
        "extension_receipt_corpus_sha256": canonical_json_sha256(
            payload["extension_profiles"]
        ),
        "extension_execution_corpus_sha256": payload[
            "extension_execution_corpus_sha256"
        ],
    }


def expected_extension_signed_rule_inventory(
    payload: dict[str, Any], managed_rule_pack_version_sha256: str
) -> dict[str, Any]:
    by_kind: dict[str, list[dict[str, str]]] = {"managed": [], "custom": []}
    for case in payload["rule_cases"]:
        kind = case["rule_kind"]
        if kind not in by_kind:
            raise AggregationError("production extension rule inventory kind is invalid")
        by_kind[kind].append(
            {
                "rule_id": case["rule_id"],
                "rule_version": str(case["rule_version"]),
            }
        )
    return {
        "managed_rule_pack_version_sha256": managed_rule_pack_version_sha256,
        "managed": sorted(by_kind["managed"], key=lambda item: item["rule_id"]),
        "custom": sorted(by_kind["custom"], key=lambda item: item["rule_id"]),
    }


def validate_extension_import(
    receipt: dict[str, Any],
    payload: dict[str, Any],
    metrics: dict[str, Any],
) -> dict[str, Any]:
    label = "production extension import receipt"
    require_exact_fields(receipt, EXTENSION_IMPORT_FIELDS, label)
    require_exact(receipt, "schema_version", 1, label)
    require_exact(
        receipt,
        "evidence_type",
        "macos_production_extension_import_receipt_v1",
        label,
    )
    require_exact(receipt, "source_commit", payload["source_commit"], label)
    require_exact(receipt, "tenant_id_sha256", payload["tenant_id_sha256"], label)
    require_exact(receipt, "extension_version", payload["extension_version"], label)
    app_id_sha256 = require_sha256(receipt, "app_id_sha256", label)
    if app_id_sha256 in {payload["tenant_id_sha256"], payload["device_id_sha256"]}:
        raise AggregationError(f"{label} App ID reuses a tenant/device identity")

    raw_digests = receipt.get("raw_capture_sha256")
    if not isinstance(raw_digests, dict):
        raise AggregationError(f"{label} raw_capture_sha256 must be an object")
    require_exact_fields(
        raw_digests, set(EXTENSION_RAW_CAPTURE_FILENAMES), f"{label} raw captures"
    )
    for filename in EXTENSION_RAW_CAPTURE_FILENAMES:
        require_sha256(raw_digests, filename, f"{label} raw captures")
    if len(set(raw_digests.values())) != len(raw_digests):
        raise AggregationError(f"{label} raw capture digests must be distinct")
    raw_capture_corpus_sha256 = canonical_json_sha256(raw_digests)
    require_exact(
        receipt,
        "raw_capture_corpus_sha256",
        raw_capture_corpus_sha256,
        label,
    )
    fragment = extension_fragment_projection(payload)
    require_exact(
        receipt,
        "sanitized_fragment_sha256",
        pretty_json_sha256(fragment),
        label,
    )
    private_mapping_sha256 = require_sha256(
        receipt, "private_mapping_sha256", label
    )
    jwks_sha256 = require_sha256(receipt, "jwks_sha256", label)
    require_exact(receipt, "signed_bundle_identity_count", 10, label)
    signed_bundle_identities_sha256 = require_sha256(
        receipt, "signed_bundle_identities_sha256", label
    )
    require_exact(receipt, "managed_rule_count", EXPECTED_MANAGED_RULE_COUNT, label)
    require_exact(receipt, "custom_rule_count", EXPECTED_CUSTOM_RULE_COUNT, label)
    pack_version_sha256 = require_sha256(
        receipt, "managed_rule_pack_version_sha256", label
    )
    signed_rule_inventory_sha256 = canonical_json_sha256(
        expected_extension_signed_rule_inventory(payload, pack_version_sha256)
    )
    require_exact(
        receipt,
        "signed_rule_inventory_sha256",
        signed_rule_inventory_sha256,
        label,
    )
    for field, expected in (
        ("usage_upload_count", metrics["extension_usage_event_count"]),
        ("browser_result_count", metrics["extension_browser_result_count"]),
        ("upstream_hit_count", metrics["extension_upstream_hit_count"]),
        ("upstream_candidate_count", metrics["extension_browser_result_count"]),
        (
            "upstream_zero_hit_count",
            metrics["extension_browser_result_count"]
            - metrics["extension_upstream_hit_count"],
        ),
    ):
        require_exact(receipt, field, expected, label)
    corpus_fields = (
        "usage_upload_corpus_sha256",
        "browser_witness_corpus_sha256",
        "upstream_hit_corpus_sha256",
        "upstream_query_id_sha256",
        "upstream_destination_sha256",
        "upstream_candidate_corpus_sha256",
        "upstream_query_corpus_sha256",
    )
    for field in corpus_fields:
        require_sha256(receipt, field, label)
    require_exact(
        receipt,
        "extension_receipt_corpus_sha256",
        metrics["extension_receipt_corpus_sha256"],
        label,
    )
    require_exact(
        receipt,
        "extension_execution_corpus_sha256",
        metrics["extension_execution_corpus_sha256"],
        label,
    )
    require_exact(receipt, "independent_execution_verified", True, label)

    repository = Path(__file__).resolve().parents[2]
    source_bindings = [
        {"path": path, "sha256": sha256_file(repository / path)}
        for path in (
            *EXTENSION_VERIFIER_PROTECTED_PATHS,
            *EXTENSION_VERIFIER_DEPENDENCIES,
        )
    ]
    source_digests = {item["path"]: item["sha256"] for item in source_bindings}
    for field, path in (
        ("importer_sha256", EXTENSION_VERIFIER_PROTECTED_PATHS[0]),
        ("verifier_source_sha256", EXTENSION_VERIFIER_PROTECTED_PATHS[1]),
        ("go_mod_sha256", EXTENSION_VERIFIER_PROTECTED_PATHS[2]),
        ("go_sum_sha256", EXTENSION_VERIFIER_PROTECTED_PATHS[3]),
    ):
        require_exact(receipt, field, source_digests[path], label)
    dependencies = [
        item
        for item in source_bindings
        if item["path"] in EXTENSION_VERIFIER_DEPENDENCIES
    ]
    require_exact(
        receipt,
        "verifier_dependencies_sha256",
        canonical_json_sha256(dependencies),
        label,
    )
    require_exact(
        receipt,
        "protected_source_bindings_sha256",
        canonical_json_sha256(source_bindings),
        label,
    )
    go_environment_sha256 = canonical_json_sha256(
        {
            "GOTOOLCHAIN": "local",
            "GOENV": "off",
            "GOWORK": "off",
            "GOFLAGS": "-mod=readonly",
            "CGO_ENABLED": "0",
            "GOPROXY": "off",
            "GOSUMDB": "off",
        }
    )
    require_exact(receipt, "go_environment_sha256", go_environment_sha256, label)
    require_exact(receipt, "go_version", "go1.26.11", label)
    require_exact(receipt, "goos", "darwin", label)
    expected_goarch = {"arm64": "arm64", "x86_64": "amd64"}.get(
        payload["host_architecture"]
    )
    if expected_goarch is None:
        raise AggregationError(f"{label} host architecture is unsupported")
    require_exact(receipt, "goarch", expected_goarch, label)
    for field in (
        "verifier_binary_sha256",
        "verifier_binary_identity_sha256",
        "go_bootstrap_executable_sha256",
        "go_bootstrap_identity_sha256",
        "go_executable_sha256",
        "go_executable_identity_sha256",
    ):
        require_sha256(receipt, field, label)
    tooling = {
        field: receipt[field]
        for field in (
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
    }
    tooling_corpus_sha256 = canonical_json_sha256(tooling)
    require_exact(
        receipt, "tooling_corpus_sha256", tooling_corpus_sha256, label
    )
    return {
        "extension_app_id_sha256": app_id_sha256,
        "extension_raw_capture_corpus_sha256": raw_capture_corpus_sha256,
        "extension_private_mapping_sha256": private_mapping_sha256,
        "extension_jwks_sha256": jwks_sha256,
        "extension_signed_bundle_identities_sha256": (
            signed_bundle_identities_sha256
        ),
        "extension_signed_rule_inventory_sha256": (
            signed_rule_inventory_sha256
        ),
        "extension_usage_upload_corpus_sha256": receipt[
            "usage_upload_corpus_sha256"
        ],
        "extension_browser_witness_corpus_sha256": receipt[
            "browser_witness_corpus_sha256"
        ],
        "extension_upstream_hit_corpus_sha256": receipt[
            "upstream_hit_corpus_sha256"
        ],
        "extension_upstream_query_corpus_sha256": receipt[
            "upstream_query_corpus_sha256"
        ],
        "extension_tooling_corpus_sha256": tooling_corpus_sha256,
    }


def require_matching_fields(
    value: dict[str, Any],
    expected: dict[str, Any],
    fields: tuple[str, ...],
    label: str,
) -> None:
    for field in fields:
        require_exact(value, field, expected[field], label)


def extension_case_expectations(
    managed_rules: dict[str, dict[str, str]],
    managed_by_id: dict[str, dict[str, Any]],
    custom_by_taxonomy: dict[str, dict[str, Any]],
) -> list[dict[str, Any]]:
    """Build the exact privacy-safe 121-case extension oracle."""
    expected: list[dict[str, Any]] = [
        {
            "case_id": "baseline",
            "taxonomy": "baseline",
            "rule_id": "",
            "input_sha256": utf8_sha256("ordinary synthetic hello"),
            "observed_action": "allow",
            "sensor_count": 1,
            "expected_rule_outcomes": [],
            "application_kind": "none",
        }
    ]
    for rule_id, input_hashes in managed_rules.items():
        desktop = managed_by_id[rule_id]
        expected.append(
            {
                "case_id": rule_id,
                "taxonomy": "managed_positive",
                "rule_id": rule_id,
                "input_sha256": input_hashes["positive_input_sha256"],
                "observed_action": (
                    "block" if desktop["effective_action"] == "block" else "allow"
                ),
                "sensor_count": 2,
                "expected_rule_outcomes": [extension_rule_outcome(desktop)],
                "application_kind": "monitor_claude",
            }
        )
        expected.append(
            {
                "case_id": rule_id + "-near-miss",
                "taxonomy": "managed_near_miss",
                "rule_id": rule_id,
                "input_sha256": input_hashes["near_miss_input_sha256"],
                "observed_action": "allow",
                "sensor_count": 1,
                "expected_rule_outcomes": [],
                "application_kind": "none",
            }
        )
    for taxonomy in EXPECTED_CUSTOM_BEHAVIORS:
        desktop = custom_by_taxonomy[taxonomy]
        case_id = EXTENSION_CUSTOM_CASE_IDS[taxonomy]
        positive_outcomes = [
            extension_rule_outcome(custom_by_taxonomy[matched_taxonomy])
            for matched_taxonomy in EXPECTED_CUSTOM_BEHAVIORS[taxonomy][
                "positive_match_taxonomies"
            ]
        ]
        expected.append(
            {
                "case_id": case_id,
                "taxonomy": "custom_positive",
                "rule_id": desktop["rule_id"],
                "input_sha256": desktop["positive_input_sha256"],
                "observed_action": (
                    "block" if desktop["effective_action"] == "block" else "allow"
                ),
                "sensor_count": 2,
                "expected_rule_outcomes": positive_outcomes,
                "application_kind": "monitor_claude",
            }
        )
        expected.append(
            {
                "case_id": case_id + "-near-miss",
                "taxonomy": "custom_near_miss",
                "rule_id": desktop["rule_id"],
                "input_sha256": desktop["control_input_sha256"],
                "observed_action": "allow",
                "sensor_count": 1,
                "expected_rule_outcomes": [],
                "application_kind": "none",
            }
        )
    control_specs = (
        (
            "release-smoke-application-keyword-control",
            "application_facet_control",
            "application_condition",
            "ordinary synthetic application facet control",
        ),
        (
            "release-smoke-role-keyword-control",
            "role_facet_control",
            "role_condition",
            "ordinary synthetic role facet control",
        ),
        (
            "release-smoke-data-type-control",
            "data_classification_facet_control",
            "data_classification_condition",
            "wcf-release-smoke-data api_key = synthetic_short",
        ),
        (
            "release-smoke-exception-bypass",
            "exception_bypass",
            "exception_bypass",
            "wcf-release-smoke-exception approved-smoke-exception",
        ),
    )
    for case_id, taxonomy, custom_taxonomy, sample in control_specs:
        expected.append(
            {
                "case_id": case_id,
                "taxonomy": taxonomy,
                "rule_id": custom_by_taxonomy[custom_taxonomy]["rule_id"],
                "input_sha256": utf8_sha256(sample),
                "observed_action": "allow",
                "sensor_count": 1,
                "expected_rule_outcomes": [],
                "application_kind": "none",
            }
        )
    if len(expected) != EXPECTED_EXTENSION_CASES_PER_PROFILE:
        raise AggregationError("internal extension case oracle has the wrong size")
    return expected


def extension_phase_expectations(
    managed_rules: dict[str, dict[str, str]],
    managed_by_id: dict[str, dict[str, Any]],
    custom_by_taxonomy: dict[str, dict[str, Any]],
) -> list[dict[str, Any]]:
    """Build the nine application/rule-control receipts after the main corpus."""
    composite = canonical_json_sha256
    return [
        {
            "case_id": "phase-monitor-unlisted",
            "taxonomy": "application_policy",
            "rule_id": "application-policy",
            "input_sha256": utf8_sha256("ordinary synthetic application monitor prompt"),
            "observed_action": "allow",
            "policy_phase": "monitor",
            "sensor_count": 1,
            "expected_rule_outcomes": [],
            "application_kind": "monitor_unlisted",
        },
        {
            "case_id": "phase-denylist-navigation",
            "taxonomy": "application_policy",
            "rule_id": "application-policy",
            "input_sha256": utf8_sha256("phase-denylist-navigation"),
            "observed_action": "block",
            "policy_phase": "denylist",
            "sensor_count": 1,
            "expected_rule_outcomes": [],
            "application_kind": "denylist_claude",
        },
        {
            "case_id": "phase-allowlist-navigation",
            "taxonomy": "application_policy",
            "rule_id": "application-policy",
            "input_sha256": utf8_sha256("phase-allowlist-navigation"),
            "observed_action": "block",
            "policy_phase": "allowlist",
            "sensor_count": 1,
            "expected_rule_outcomes": [],
            "application_kind": "allowlist_unlisted",
        },
        {
            "case_id": "phase-allowlist-claude",
            "taxonomy": "application_policy",
            "rule_id": "application-policy",
            "input_sha256": utf8_sha256(
                "ordinary synthetic allowlisted application prompt"
            ),
            "observed_action": "allow",
            "policy_phase": "allowlist",
            "sensor_count": 1,
            "expected_rule_outcomes": [],
            "application_kind": "allowlist_claude",
        },
        {
            "case_id": "phase-control-disabled-managed",
            "taxonomy": "rule_control",
            "rule_id": "R-EN-PI-001",
            "input_sha256": managed_rules["R-EN-PI-001"]["positive_input_sha256"],
            "observed_action": "allow",
            "policy_phase": "rule-controls",
            "sensor_count": 1,
            "expected_rule_outcomes": [],
            "application_kind": "monitor_claude",
        },
        {
            "case_id": "phase-control-monitor-to-block",
            "taxonomy": "rule_control",
            "rule_id": "R-EN-PI-002",
            "input_sha256": managed_rules["R-EN-PI-002"]["positive_input_sha256"],
            "observed_action": "block",
            "policy_phase": "rule-controls",
            "sensor_count": 2,
            "expected_rule_outcomes": [
                extension_rule_outcome(
                    managed_by_id["R-EN-PI-002"],
                    configured_action="monitor",
                    effective_action="block",
                )
            ],
            "application_kind": "monitor_claude",
        },
        {
            "case_id": "phase-control-cross-source-priority",
            "taxonomy": "rule_control",
            "rule_id": "R-EN-PI-002",
            "input_sha256": composite(
                [
                    custom_by_taxonomy["monitor_action"]["positive_input_sha256"],
                    managed_rules["R-EN-PI-002"]["positive_input_sha256"],
                ]
            ),
            "observed_action": "allow",
            "policy_phase": "rule-controls",
            "sensor_count": 2,
            "expected_rule_outcomes": [
                extension_rule_outcome(custom_by_taxonomy["monitor_action"]),
                extension_rule_outcome(
                    managed_by_id["R-EN-PI-002"],
                    configured_action="monitor",
                    effective_action="block",
                ),
            ],
            "application_kind": "monitor_claude",
        },
        {
            "case_id": "phase-control-block-before-monitor",
            "taxonomy": "rule_control",
            "rule_id": "R-EN-PI-003",
            "input_sha256": composite(
                [
                    custom_by_taxonomy["block_action"]["positive_input_sha256"],
                    managed_rules["R-EN-PI-003"]["positive_input_sha256"],
                ]
            ),
            "observed_action": "block",
            "policy_phase": "rule-controls",
            "sensor_count": 2,
            "expected_rule_outcomes": [
                extension_rule_outcome(custom_by_taxonomy["block_action"]),
                extension_rule_outcome(
                    managed_by_id["R-EN-PI-003"],
                    configured_action="monitor",
                    effective_action="monitor",
                ),
            ],
            "application_kind": "monitor_claude",
        },
        {
            "case_id": "phase-control-lexical-id-tie",
            "taxonomy": "rule_control",
            "rule_id": custom_by_taxonomy["application_condition"]["rule_id"],
            "input_sha256": composite(
                [
                    custom_by_taxonomy["application_condition"][
                        "positive_input_sha256"
                    ],
                    custom_by_taxonomy["block_action"]["positive_input_sha256"],
                ]
            ),
            "observed_action": "block",
            "policy_phase": "rule-controls",
            "sensor_count": 2,
            "expected_rule_outcomes": [
                extension_rule_outcome(custom_by_taxonomy["application_condition"]),
                extension_rule_outcome(custom_by_taxonomy["block_action"]),
            ],
            "application_kind": "monitor_claude",
        },
    ]


def validate_extension_receipt(
    receipt: dict[str, Any],
    expected: dict[str, Any],
    profile_index: int,
    expected_policy_identity: tuple[str, str, str],
    expected_evidence_id: str,
    expected_sensor_ids: list[str],
    all_evidence_ids: set[str],
    label: str,
) -> tuple[int, int]:
    require_exact_fields(receipt, EXTENSION_RECEIPT_FIELDS, label)
    require_exact(receipt, "profile_index", profile_index, label)
    for field in ("case_id", "taxonomy", "rule_id", "input_sha256", "observed_action"):
        require_exact(receipt, field, expected[field], label)
    require_exact(receipt, "policy_phase", expected.get("policy_phase", "initial"), label)
    require_exact(receipt, "policy_version", expected_policy_identity[0], label)
    require_exact(receipt, "bundle_version", expected_policy_identity[1], label)
    require_exact(receipt, "evidence_id", expected_evidence_id, label)
    evidence_id = expected_evidence_id
    add_unique(all_evidence_ids, evidence_id, "production/extension evidence ID")
    expected_usage = expected["observed_action"] != "block"
    require_exact(receipt, "activity_verified", True, label)
    require_exact(receipt, "sensor_verified", True, label)
    require_exact(receipt, "browser_execution_verified", True, label)
    require_exact(receipt, "upstream_verified", True, label)
    require_exact(receipt, "usage_verified", expected_usage, label)
    usage_request_id = receipt.get("usage_request_id")
    if expected_usage:
        request_id = require_uuid(receipt, "usage_request_id", label)
        add_unique(all_evidence_ids, request_id, "production/extension evidence ID")
        usage_count = 1
    else:
        if usage_request_id is not None:
            raise AggregationError(f"{label} blocked case has a usage request ID")
        usage_count = 0
    sensor_ids = receipt.get("sensor_event_ids")
    if not isinstance(sensor_ids, list) or len(sensor_ids) != expected["sensor_count"]:
        raise AggregationError(
            f"{label} sensor event count differs from {expected['sensor_count']}"
        )
    if sensor_ids != expected_sensor_ids:
        raise AggregationError(f"{label} sensor evidence IDs are not the exact sequence")
    for sensor_id in sensor_ids:
        add_unique(all_evidence_ids, sensor_id, "production/extension evidence ID")
    return usage_count, len(sensor_ids)


def validate_extension_profiles(
    payload: dict[str, Any],
    managed_rules: dict[str, dict[str, str]],
    managed_by_id: dict[str, dict[str, Any]],
    custom_by_taxonomy: dict[str, dict[str, Any]],
    desktop_request_ids: set[str],
    lifecycle_action_ids: set[str],
    lifecycle_actor_subject: str,
) -> dict[str, Any]:
    label = "production extension evidence"
    profiles = require_object_list(payload, "extension_profiles", label)
    if len(profiles) != EXPECTED_EXTENSION_PROFILE_COUNT:
        raise AggregationError(f"{label} requires exactly two profiles")
    expected_cases = extension_case_expectations(
        managed_rules, managed_by_id, custom_by_taxonomy
    )
    expected_phases = extension_phase_expectations(
        managed_rules, managed_by_id, custom_by_taxonomy
    )
    if len(expected_phases) != EXPECTED_EXTENSION_PHASE_CASES_PER_PROFILE:
        raise AggregationError("internal extension phase oracle has the wrong size")
    all_evidence_ids = set(desktop_request_ids) | set(lifecycle_action_ids)
    profile_hashes: set[str] = set()
    device_hashes: set[str] = set()
    all_identity_hashes: set[str] = set()
    for field in ("tenant_id_sha256", "device_id_sha256"):
        add_unique(
            all_identity_hashes,
            payload[field],
            "production tenant/device/profile identity SHA-256",
        )
    add_unique(
        all_identity_hashes,
        lifecycle_actor_subject,
        "production tenant/device/profile identity SHA-256",
    )
    total_usage = 0
    total_sensor = 0
    for expected_index, profile in enumerate(profiles, start=1):
        profile_label = f"{label} profile {expected_index}"
        require_exact_fields(profile, EXTENSION_PROFILE_FIELDS, profile_label)
        require_exact(profile, "profile_index", expected_index, profile_label)
        profile_hash = require_sha256(profile, "profile_identity_sha256", profile_label)
        device_hash = require_sha256(profile, "extension_device_id_sha256", profile_label)
        add_unique(profile_hashes, profile_hash, "extension profile identity SHA-256")
        add_unique(device_hashes, device_hash, "extension device identity SHA-256")
        add_unique(
            all_identity_hashes,
            profile_hash,
            "production tenant/device/profile identity SHA-256",
        )
        add_unique(
            all_identity_hashes,
            device_hash,
            "production tenant/device/profile identity SHA-256",
        )
        for field, expected_id in (
            ("installation_evidence_id", f"ext-p{expected_index}-install"),
            ("restart_evidence_id", f"ext-p{expected_index}-restart"),
        ):
            require_exact(profile, field, expected_id, profile_label)
            event_id = expected_id
            add_unique(all_evidence_ids, event_id, "production/extension evidence ID")
        for field, expected in (
            ("install_mode", "macos-ui"),
            ("restart_verified", True),
            ("traffic_surface", "chrome_extension"),
            ("admin_activity_source", "extension"),
        ):
            require_exact(profile, field, expected, profile_label)
        identities = require_object_list(profile, "policy_identities", profile_label)
        if len(identities) != len(EXPECTED_EXTENSION_POLICY_PHASES):
            raise AggregationError(f"{profile_label} policy identity matrix is incomplete")
        signed_identities: set[tuple[str, str]] = set()
        identities_by_phase: dict[str, tuple[str, str, str]] = {}
        for phase, policy_identity in zip(EXPECTED_EXTENSION_POLICY_PHASES, identities):
            identity_label = f"{profile_label} policy phase {phase}"
            require_exact_fields(
                policy_identity, EXTENSION_POLICY_IDENTITY_FIELDS, identity_label
            )
            require_exact(policy_identity, "phase", phase, identity_label)
            for field in ("policy_version", "bundle_version"):
                require_bounded_id(policy_identity, field, identity_label)
            require_bounded_id(
                policy_identity, "application_policy_version", identity_label
            )
            signed_pair = (
                policy_identity["policy_version"],
                policy_identity["bundle_version"],
            )
            if signed_pair in signed_identities:
                raise AggregationError(f"{profile_label} reused a signed policy identity")
            signed_identities.add(signed_pair)
            identities_by_phase[phase] = (
                signed_pair[0],
                signed_pair[1],
                policy_identity["application_policy_version"],
            )
            if phase == "initial" and signed_pair != (
                payload["policy_version"],
                payload["bundle_version"],
            ):
                raise AggregationError(
                    f"{profile_label} initial signed policy identity differs from production"
                )
            if (
                phase == "initial"
                and policy_identity["application_policy_version"]
                != payload["application_policy_version"]
            ):
                raise AggregationError(
                    f"{profile_label} initial application policy identity differs from production"
                )
        receipts = require_object_list(profile, "receipts", profile_label)
        if len(receipts) != EXPECTED_EXTENSION_CASES_PER_PROFILE:
            raise AggregationError(f"{profile_label} must contain exactly 121 receipts")
        profile_usage = 0
        profile_sensor = 0
        sensor_sequence = 0
        expected_decision_corpus: list[dict[str, Any]] = []
        for index, (receipt, expected) in enumerate(zip(receipts, expected_cases)):
            expected_sensor_ids = [
                f"ext-p{expected_index}-s{number:03d}"
                for number in range(
                    sensor_sequence + 1,
                    sensor_sequence + expected["sensor_count"] + 1,
                )
            ]
            usage, sensor = validate_extension_receipt(
                receipt,
                expected,
                expected_index,
                identities_by_phase[expected.get("policy_phase", "initial")],
                f"ext-p{expected_index}-r{index + 1:03d}",
                expected_sensor_ids,
                all_evidence_ids,
                f"{profile_label} receipt {index}",
            )
            profile_usage += usage
            profile_sensor += sensor
            sensor_sequence += sensor
            expected_decision_corpus.append(
                expected_extension_decision(
                    expected,
                    identities_by_phase[expected.get("policy_phase", "initial")],
                )
            )
        phase_receipts = require_object_list(profile, "phase_receipts", profile_label)
        if len(phase_receipts) != EXPECTED_EXTENSION_PHASE_CASES_PER_PROFILE:
            raise AggregationError(f"{profile_label} phase receipt matrix is incomplete")
        for index, (receipt, expected) in enumerate(
            zip(phase_receipts, expected_phases)
        ):
            expected_sensor_ids = [
                f"ext-p{expected_index}-s{number:03d}"
                for number in range(
                    sensor_sequence + 1,
                    sensor_sequence + expected["sensor_count"] + 1,
                )
            ]
            usage, sensor = validate_extension_receipt(
                receipt,
                expected,
                expected_index,
                identities_by_phase[expected["policy_phase"]],
                f"ext-p{expected_index}-f{index + 1:02d}",
                expected_sensor_ids,
                all_evidence_ids,
                f"{profile_label} phase receipt {index}",
            )
            profile_usage += usage
            profile_sensor += sensor
            sensor_sequence += sensor
            expected_decision_corpus.append(
                expected_extension_decision(
                    expected, identities_by_phase[expected["policy_phase"]]
                )
            )
        require_exact(
            profile,
            "decision_corpus_sha256",
            canonical_json_sha256(expected_decision_corpus),
            profile_label,
        )
        if profile_usage != EXPECTED_EXTENSION_USAGE_PER_PROFILE:
            raise AggregationError(
                f"{profile_label} usage events={profile_usage}, expected 85"
            )
        if profile_sensor != EXPECTED_EXTENSION_SENSOR_PER_PROFILE:
            raise AggregationError(
                f"{profile_label} sensor events={profile_sensor}, expected 192"
            )
        total_usage += profile_usage
        total_sensor += profile_sensor
    browser_result_count = EXPECTED_EXTENSION_PROFILE_COUNT * (
        EXPECTED_EXTENSION_CASES_PER_PROFILE
        + EXPECTED_EXTENSION_PHASE_CASES_PER_PROFILE
    )
    require_exact(
        payload,
        "extension_browser_result_count",
        browser_result_count,
        label,
    )
    require_exact(payload, "extension_upstream_hit_count", total_usage, label)
    require_exact(
        payload, "extension_independent_execution_verified", True, label
    )
    execution_corpus_sha256 = require_sha256(
        payload, "extension_execution_corpus_sha256", label
    )
    return {
        "extension_profile_count": len(profiles),
        "extension_policy_case_count": sum(len(profile["receipts"]) for profile in profiles),
        "extension_phase_case_count": sum(
            len(profile["phase_receipts"]) for profile in profiles
        ),
        "extension_usage_event_count": total_usage,
        "extension_sensor_event_count": total_sensor,
        "extension_browser_result_count": browser_result_count,
        "extension_upstream_hit_count": total_usage,
        "extension_independent_execution_verified": True,
        "extension_execution_corpus_sha256": execution_corpus_sha256,
        "extension_receipt_corpus_sha256": canonical_json_sha256(profiles),
    }


def validate_desktop_activity_binding(
    value: dict[str, Any],
    payload: dict[str, Any],
    label: str,
    expected_identity: tuple[str, str] | None = None,
) -> tuple[str, str]:
    """Bind a desktop observation to one macOS device and signed bundle."""
    require_exact(value, "activity_source", "macos", label)
    require_exact(value, "device_id_sha256", payload["device_id_sha256"], label)
    for field in ("policy_version", "bundle_version"):
        require_bounded_id(value, field, label)
    identity = (value["policy_version"], value["bundle_version"])
    if expected_identity is not None and identity != expected_identity:
        raise AggregationError(f"{label} signed policy identity differs from production")
    return identity


def validate_production_payload(
    payload: dict[str, Any],
    identity: dict[str, str],
    extension_identity: dict[str, Any],
    managed_rules: dict[str, dict[str, str]],
) -> dict[str, Any]:
    label = "production evidence payload"
    require_exact_fields(payload, PRODUCTION_PAYLOAD_FIELDS, label)
    validate_identity(payload, label=label, schema_version=3, **identity)
    require_exact(payload, "evidence_type", "production_e2e_cases", label)
    require_exact(payload, "qualification_contract", "macos_production_e2e_cases_v3", label)
    require_exact(payload, "package_trust", "developer_id_notarized", label)
    for field, expected in extension_identity.items():
        require_exact(payload, field, expected, label)
    require_exact(
        payload,
        "custom_input_hash_contract",
        CUSTOM_INPUT_HASH_CONTRACT,
        label,
    )
    for field in ("tenant_id_sha256", "device_id_sha256"):
        require_sha256(payload, field, label)
    for field in (
        "policy_version",
        "bundle_version",
        "application_policy_version",
        "host_macos",
        "host_architecture",
    ):
        require_bounded_id(payload, field, label)
    account_type = payload.get("account_type")
    if account_type not in {"administrator", "standard"}:
        raise AggregationError(f"{label} account_type is invalid")

    request_ids: set[str] = set()
    case_ids: set[str] = set()
    initial_policy_identity = (payload["policy_version"], payload["bundle_version"])
    browsers = require_object_list(payload, "browsers", label)
    browser_identities: set[tuple[str, str]] = set()
    for index, browser in enumerate(browsers):
        item_label = f"{label} browser {index}"
        require_exact_fields(browser, BROWSER_FIELDS, item_label)
        browser_name = browser.get("browser")
        browser_identity = browser.get("browser_identity")
        if not isinstance(browser_name, str) or not isinstance(browser_identity, str):
            raise AggregationError(f"{item_label} identity is invalid")
        identity_pair = (browser_name, browser_identity)
        if identity_pair in browser_identities:
            raise AggregationError(f"duplicate browser identity: {browser_name}/{browser_identity}")
        browser_identities.add(identity_pair)
        require_bounded_id(browser, "browser_version", item_label)
        add_unique(request_ids, require_uuid(browser, "request_id", item_label), "request ID")
        validate_desktop_activity_binding(
            browser, payload, item_label, initial_policy_identity
        )
        require_exact(
            browser,
            "application_policy_version",
            payload["application_policy_version"],
            item_label,
        )
        require_sha256(browser, "application_id_sha256", item_label)
        require_true_fields(
            browser,
            (
                "native_traffic_verified",
                "local_activity_verified",
                "admin_activity_verified",
                "privacy_sanitized",
            ),
            item_label,
        )
    if browser_identities != EXPECTED_BROWSER_IDENTITIES:
        raise AggregationError(
            f"production evidence browser identities differ: {sorted(browser_identities)}"
        )

    rule_cases = require_object_list(payload, "rule_cases", label)
    rule_ids_by_kind: dict[str, set[str]] = {"managed": set(), "custom": set()}
    managed_by_id: dict[str, dict[str, Any]] = {}
    custom_by_taxonomy: dict[str, dict[str, Any]] = {}
    custom_lineages: set[str] = set()
    custom_input_hashes: set[str] = set()
    custom_behavior_signatures: set[str] = set()
    for index, case in enumerate(rule_cases):
        item_label = f"{label} rule case {index}"
        kind = case.get("rule_kind")
        if kind == "managed":
            require_exact_fields(case, MANAGED_RULE_CASE_FIELDS, item_label)
        elif kind == "custom":
            require_exact_fields(case, CUSTOM_RULE_CASE_FIELDS, item_label)
        else:
            raise AggregationError(f"{item_label} rule_kind is invalid")
        for field in ("case_id", "rule_id"):
            require_bounded_id(case, field, item_label)
        require_positive_count(case, "rule_version", item_label)
        add_unique(case_ids, case["case_id"], "case ID")
        add_unique(rule_ids_by_kind[kind], case["rule_id"], f"{kind} rule ID")
        for field in ("configured_action", "effective_action"):
            if case.get(field) not in {"monitor", "block"}:
                raise AggregationError(f"{item_label} {field} is invalid")
        expected_hits = 0 if case["effective_action"] == "block" else 1
        require_exact(case, "positive_upstream_hits", expected_hits, item_label)
        require_exact(case, "control_upstream_hits", 1, item_label)
        require_true_fields(
            case,
            (
                "local_activity_verified",
                "admin_activity_verified",
                "control_activity_verified",
                "privacy_sanitized",
            ),
            item_label,
        )
        add_unique(request_ids, require_uuid(case, "request_id", item_label), "request ID")
        add_unique(
            request_ids,
            require_uuid(case, "control_request_id", item_label),
            "request ID",
        )
        validate_desktop_activity_binding(
            case, payload, item_label, initial_policy_identity
        )
        require_exact(
            case,
            "application_policy_version",
            payload["application_policy_version"],
            item_label,
        )

        if kind == "managed":
            expected_hashes = managed_rules.get(case["rule_id"])
            if expected_hashes is None:
                continue
            managed_by_id[case["rule_id"]] = case
            require_exact(
                case,
                "positive_input_sha256",
                expected_hashes["positive_input_sha256"],
                item_label,
            )
            require_exact(
                case,
                "near_miss_input_sha256",
                expected_hashes["near_miss_input_sha256"],
                item_label,
            )
            continue

        taxonomy = case.get("behavior_taxonomy")
        if taxonomy not in EXPECTED_CUSTOM_BEHAVIORS:
            raise AggregationError(f"{item_label} behavior_taxonomy is invalid")
        if taxonomy in custom_by_taxonomy:
            raise AggregationError(f"duplicate custom behavior taxonomy: {taxonomy}")
        custom_by_taxonomy[taxonomy] = case
        expected_behavior = EXPECTED_CUSTOM_BEHAVIORS[taxonomy]
        require_exact(
            case,
            "case_id",
            "custom-" + taxonomy.replace("_", "-"),
            item_label,
        )
        for field in (
            "configured_action",
            "effective_action",
            "priority",
            "override_applied",
            "condition_facet",
            "exception_facet",
        ):
            require_exact(case, field, expected_behavior[field], item_label)
        require_exact(
            case,
            "rule_version",
            2 if taxonomy == "priority_override_order" else 1,
            item_label,
        )
        lineage = require_sha256(case, "rule_lineage_sha256", item_label)
        add_unique(custom_lineages, lineage, "custom rule lineage SHA-256")
        for field in (
            "rule_descriptor_sha256",
            "positive_input_sha256",
            "control_input_sha256",
            "positive_matched_rule_order_sha256",
            "control_matched_rule_order_sha256",
        ):
            require_sha256(case, field, item_label)
        add_unique(
            custom_input_hashes,
            case["positive_input_sha256"],
            "custom input SHA-256",
        )
        add_unique(
            custom_input_hashes,
            case["control_input_sha256"],
            "custom input SHA-256",
        )
        if case["positive_input_sha256"] == case["control_input_sha256"]:
            raise AggregationError(f"{item_label} positive and control inputs are identical")
        require_exact(
            case,
            "positive_match_count",
            len(expected_behavior["positive_match_taxonomies"]),
            item_label,
        )
        require_exact(case, "control_match_count", 0, item_label)
        require_exact(
            case,
            "control_matched_rule_order_sha256",
            EMPTY_CANONICAL_ARRAY_SHA256,
            item_label,
        )
        require_exact(
            case,
            "rule_descriptor_sha256",
            custom_rule_descriptor_digest(case),
            item_label,
        )
        behavior_signature = canonical_json_sha256(
            {
                "configured_action": case["configured_action"],
                "effective_action": case["effective_action"],
                "priority": case["priority"],
                "override_applied": case["override_applied"],
                "condition_facet": case["condition_facet"],
                "exception_facet": case["exception_facet"],
                "positive_input_sha256": case["positive_input_sha256"],
                "control_input_sha256": case["control_input_sha256"],
            }
        )
        add_unique(
            custom_behavior_signatures,
            behavior_signature,
            "custom behavioral descriptor",
        )

    managed_rule_ids = set(managed_rules)
    if rule_ids_by_kind["managed"] != managed_rule_ids:
        missing = sorted(managed_rule_ids - rule_ids_by_kind["managed"])
        extra = sorted(rule_ids_by_kind["managed"] - managed_rule_ids)
        raise AggregationError(
            f"production managed-rule corpus differs: missing={missing or 'none'}, extra={extra or 'none'}"
        )
    if set(custom_by_taxonomy) != set(EXPECTED_CUSTOM_BEHAVIORS):
        missing = sorted(set(EXPECTED_CUSTOM_BEHAVIORS) - set(custom_by_taxonomy))
        extra = sorted(set(custom_by_taxonomy) - set(EXPECTED_CUSTOM_BEHAVIORS))
        raise AggregationError(
            "production custom behavior taxonomy differs: "
            f"missing={missing or 'none'}, extra={extra or 'none'}"
        )
    if len(rule_ids_by_kind["custom"]) != EXPECTED_CUSTOM_RULE_COUNT:
        raise AggregationError(
            f"production custom-rule count={len(rule_ids_by_kind['custom'])}, "
            f"expected {EXPECTED_CUSTOM_RULE_COUNT}"
        )
    for taxonomy, case in custom_by_taxonomy.items():
        ordered_rule_ids = [
            custom_by_taxonomy[matched_taxonomy]["rule_id"]
            for matched_taxonomy in EXPECTED_CUSTOM_BEHAVIORS[taxonomy][
                "positive_match_taxonomies"
            ]
        ]
        require_exact(
            case,
            "positive_matched_rule_order_sha256",
            canonical_json_sha256(ordered_rule_ids),
            f"{label} custom behavior {taxonomy}",
        )

    application_cases = require_object_list(payload, "application_policy_cases", label)
    application_order = ("monitor_only", "denylist", "allowlist")
    if len(application_cases) != len(application_order):
        raise AggregationError("production evidence application-policy matrix size is invalid")
    application_hash_pair: tuple[str, str] | None = None
    application_policy_identities: set[tuple[str, str]] = set()
    previous_application_revision = 0
    for index, case in enumerate(application_cases):
        item_label = f"{label} application-policy case {index}"
        require_exact_fields(case, APPLICATION_CASE_FIELDS, item_label)
        mode = application_order[index]
        expected_behavior = EXPECTED_APPLICATION_BEHAVIOR[mode]
        require_exact(case, "mode", mode, item_label)
        require_exact(case, "case_id", expected_behavior["case_id"], item_label)
        add_unique(case_ids, case["case_id"], "case ID")
        revision = require_positive_count(case, "policy_revision", item_label)
        if revision <= previous_application_revision:
            raise AggregationError(
                "production application-policy revisions are not strictly increasing"
            )
        previous_application_revision = revision
        add_unique_pair(
            application_policy_identities,
            validate_desktop_activity_binding(case, payload, item_label),
            "application-policy signed identity",
        )
        require_bounded_id(case, "application_policy_version", item_label)
        listed_hash = require_sha256(case, "listed_application_sha256", item_label)
        unlisted_hash = require_sha256(case, "unlisted_application_sha256", item_label)
        if listed_hash == unlisted_hash:
            raise AggregationError(f"{item_label} listed and unlisted applications are identical")
        pair = (listed_hash, unlisted_hash)
        if application_hash_pair is None:
            application_hash_pair = pair
        elif pair != application_hash_pair:
            raise AggregationError(
                "production application-policy cases do not use one exact probe pair"
            )
        for probe in ("listed", "unlisted"):
            result = expected_behavior[f"{probe}_result"]
            require_exact(case, f"{probe}_observed_result", result, item_label)
            require_exact(
                case,
                f"{probe}_upstream_hits",
                0 if result == "block" else 1,
                item_label,
            )
        require_true_fields(
            case,
            (
                "listed_local_activity_verified",
                "listed_admin_activity_verified",
                "unlisted_local_activity_verified",
                "unlisted_admin_activity_verified",
                "privacy_sanitized",
            ),
            item_label,
        )
        for field in ("listed_request_id", "unlisted_request_id"):
            add_unique(request_ids, require_uuid(case, field, item_label), "request ID")

    routing_cases = require_object_list(payload, "routing_cases", label)
    routing_order = ("ai_only", "all", "all_plus_exclusions")
    if len(routing_cases) != len(routing_order):
        raise AggregationError("production evidence routing matrix size is invalid")
    previous_routing_revision = 0
    routing_policy_identities: set[tuple[str, str]] = set()
    routing_destination_pairs: dict[str, tuple[str, str]] = {}
    for index, case in enumerate(routing_cases):
        item_label = f"{label} routing case {index}"
        require_exact_fields(case, ROUTING_CASE_FIELDS, item_label)
        mode = routing_order[index]
        expected_behavior = EXPECTED_ROUTING_BEHAVIOR[mode]
        require_exact(case, "mode", mode, item_label)
        require_exact(case, "case_id", expected_behavior["case_id"], item_label)
        add_unique(case_ids, case["case_id"], "case ID")
        revision = require_positive_count(case, "policy_revision", item_label)
        if revision <= previous_routing_revision:
            raise AggregationError("production routing policy revisions are not strictly increasing")
        previous_routing_revision = revision
        add_unique_pair(
            routing_policy_identities,
            validate_desktop_activity_binding(case, payload, item_label),
            "routing signed identity",
        )
        require_exact(
            case,
            "application_policy_version",
            payload["application_policy_version"],
            item_label,
        )
        for field in (
            "primary_probe_kind",
            "control_probe_kind",
            "execution_scope",
            "native_system_routing_enabled",
        ):
            require_exact(case, field, expected_behavior[field], item_label)
        primary_hash = require_sha256(case, "primary_destination_sha256", item_label)
        control_hash = require_sha256(case, "control_destination_sha256", item_label)
        if primary_hash == control_hash:
            raise AggregationError(f"{item_label} primary and control destinations are identical")
        routing_destination_pairs[mode] = (primary_hash, control_hash)
        for probe in ("primary", "control"):
            route = expected_behavior[f"{probe}_route"]
            require_exact(case, f"{probe}_observed_route", route, item_label)
            require_exact(case, f"{probe}_upstream_hits", 1, item_label)
            require_exact(case, f"{probe}_activity_expected", route == "proxy", item_label)
            require_exact(
                case,
                f"{probe}_local_activity_verified",
                route == "proxy",
                item_label,
            )
            require_exact(
                case,
                f"{probe}_admin_activity_verified",
                route == "proxy",
                item_label,
            )
        require_exact(case, "privacy_sanitized", True, item_label)
        exclusion_digest = require_sha256(
            case, "active_signed_exclusion_set_sha256", item_label
        )
        exclusion_count = require_nonnegative_count(
            case, "active_signed_exclusion_count", item_label
        )
        safety_exclusions = canonical_traffic_exclusions(
            case.get("operator_safety_signed_exclusions"),
            f"{item_label} operator safety signed exclusions",
        )
        safety_digest = require_sha256(
            case, "operator_safety_signed_exclusions_sha256", item_label
        )
        require_exact(
            case,
            "operator_safety_signed_exclusions_sha256",
            canonical_json_sha256(safety_exclusions),
            item_label,
        )
        route_oracle = case.get("operator_safety_route_oracle")
        if not isinstance(route_oracle, list):
            raise AggregationError(
                f"{item_label} operator_safety_route_oracle must be an array"
            )
        boundary_oracle = case.get("operator_safety_boundary_oracle")
        if not isinstance(boundary_oracle, list):
            raise AggregationError(
                f"{item_label} operator_safety_boundary_oracle must be an array"
            )
        if mode == "all_plus_exclusions":
            if exclusion_count < 1 or exclusion_digest == EMPTY_CANONICAL_ARRAY_SHA256:
                raise AggregationError(
                    f"{item_label} active signed exclusion set must be non-empty"
                )
            require_exact(case, "signed_bundle_verified", True, item_label)
            expected_safety_exclusions = sorted(
                (
                    {"type": "host", "value": host}
                    for host in REQUIRED_OPERATOR_DIRECT_HOSTS
                ),
                key=lambda item: (item["type"], item["value"]),
            )
            if safety_exclusions != expected_safety_exclusions or case.get(
                "operator_safety_signed_exclusions"
            ) != expected_safety_exclusions:
                raise AggregationError(
                    f"{item_label} signed operator safety host exclusions differ"
                )
            if safety_digest == EMPTY_CANONICAL_ARRAY_SHA256:
                raise AggregationError(
                    f"{item_label} signed operator safety host exclusions are empty"
                )
            if len(route_oracle) != len(REQUIRED_OPERATOR_ROUTE_ORACLE):
                raise AggregationError(
                    f"{item_label} operator safety route oracle is incomplete"
                )
            for oracle_index, (observation, expected_host) in enumerate(
                zip(route_oracle, REQUIRED_OPERATOR_ROUTE_ORACLE)
            ):
                oracle_label = f"{item_label} route oracle {oracle_index}"
                if not isinstance(observation, dict):
                    raise AggregationError(f"{oracle_label} must be an object")
                require_exact_fields(observation, ROUTE_ORACLE_FIELDS, oracle_label)
                require_exact(observation, "host", expected_host, oracle_label)
                require_exact(observation, "route", "DIRECT", oracle_label)
            if len(boundary_oracle) != len(REQUIRED_OPERATOR_BOUNDARY_ORACLE):
                raise AggregationError(
                    f"{item_label} operator safety boundary oracle is incomplete"
                )
            for oracle_index, (observation, expected_host) in enumerate(
                zip(boundary_oracle, REQUIRED_OPERATOR_BOUNDARY_ORACLE)
            ):
                oracle_label = f"{item_label} boundary oracle {oracle_index}"
                if not isinstance(observation, dict):
                    raise AggregationError(f"{oracle_label} must be an object")
                require_exact_fields(observation, ROUTE_ORACLE_FIELDS, oracle_label)
                require_exact(observation, "host", expected_host, oracle_label)
                require_exact(observation, "route", "PROXY", oracle_label)
            require_exact(case, "exclusion_member_verified", True, item_label)
            require_exact(case, "exclusion_near_miss_absent_verified", True, item_label)
        else:
            require_exact(case, "active_signed_exclusion_count", 0, item_label)
            require_exact(
                case,
                "active_signed_exclusion_set_sha256",
                EMPTY_CANONICAL_ARRAY_SHA256,
                item_label,
            )
            require_exact(case, "operator_safety_signed_exclusions", [], item_label)
            require_exact(
                case,
                "operator_safety_signed_exclusions_sha256",
                EMPTY_CANONICAL_ARRAY_SHA256,
                item_label,
            )
            require_exact(case, "signed_bundle_verified", False, item_label)
            require_exact(case, "operator_safety_route_oracle", [], item_label)
            require_exact(case, "operator_safety_boundary_oracle", [], item_label)
            require_exact(case, "exclusion_member_verified", False, item_label)
            require_exact(case, "exclusion_near_miss_absent_verified", False, item_label)
        for field in ("primary_request_id", "control_request_id"):
            add_unique(request_ids, require_uuid(case, field, item_label), "request ID")
    if routing_destination_pairs["ai_only"] != routing_destination_pairs["all"]:
        raise AggregationError("production AI/non-AI routing cases do not use one exact probe pair")
    exclusion_pair = routing_destination_pairs["all_plus_exclusions"]
    if set(exclusion_pair) & set(routing_destination_pairs["ai_only"]):
        raise AggregationError("production routing destination roles are not distinct")

    lifecycle = require_object_list(payload, "custom_rule_lifecycle", label)
    if len(lifecycle) != len(EXPECTED_CUSTOM_RULE_LIFECYCLE):
        raise AggregationError("production evidence custom_rule_lifecycle has the wrong size")
    lifecycle_action_ids: set[str] = set()
    lifecycle_observation_ids: set[str] = set()
    lifecycle_evidence_ids: set[str] = set()
    lifecycle_policy_identities: set[tuple[str, str]] = set()
    lifecycle_actor_subject: str | None = None
    lifecycle_case = custom_by_taxonomy["priority_override_order"]
    lifecycle_lineage = lifecycle_case["rule_lineage_sha256"]
    final_descriptor = lifecycle_case["rule_descriptor_sha256"]
    previous_policy_revision = 0
    version_one_descriptor: str | None = None
    for index, (action, expected_transition) in enumerate(
        zip(lifecycle, EXPECTED_CUSTOM_RULE_LIFECYCLE)
    ):
        item_label = f"{label} custom lifecycle action {index}"
        require_exact_fields(action, CUSTOM_LIFECYCLE_FIELDS, item_label)
        action_id = require_uuid(action, "action_id", item_label)
        add_unique(
            lifecycle_action_ids,
            action_id,
            "custom lifecycle action ID",
        )
        add_unique(
            lifecycle_evidence_ids,
            action_id,
            "custom lifecycle evidence ID",
        )
        if action_id in request_ids:
            raise AggregationError(f"custom lifecycle action ID reuses request ID: {action_id}")
        observation_id = require_uuid(action, "observation_id", item_label)
        add_unique(
            lifecycle_observation_ids,
            observation_id,
            "custom lifecycle signed-bundle observation ID",
        )
        add_unique(
            lifecycle_evidence_ids,
            observation_id,
            "custom lifecycle evidence ID",
        )
        if observation_id in request_ids:
            raise AggregationError(
                f"custom lifecycle observation ID reuses another evidence ID: {observation_id}"
            )
        require_exact(
            action,
            "observation_source",
            "signed_client_bundle_after_admin_policy_history",
            item_label,
        )
        require_exact(
            action, "tenant_id_sha256", payload["tenant_id_sha256"], item_label
        )
        actor_subject = require_sha256(
            action, "admin_actor_subject_sha256", item_label
        )
        if actor_subject in {payload["tenant_id_sha256"], payload["device_id_sha256"]}:
            raise AggregationError(
                "production custom lifecycle admin actor subject reuses tenant/device identity"
            )
        if lifecycle_actor_subject is None:
            lifecycle_actor_subject = actor_subject
        elif actor_subject != lifecycle_actor_subject:
            raise AggregationError(
                "production custom lifecycle changed admin actor subject"
            )
        for field in ("policy_version", "bundle_version"):
            require_bounded_id(action, field, item_label)
        add_unique_pair(
            lifecycle_policy_identities,
            (action["policy_version"], action["bundle_version"]),
            "custom lifecycle signed identity",
        )
        transition, state, rule_version = expected_transition
        require_exact(action, "transition", transition, item_label)
        require_exact(action, "state", state, item_label)
        require_exact(action, "rule_version", rule_version, item_label)
        require_exact(action, "rule_lineage_sha256", lifecycle_lineage, item_label)
        descriptor = require_sha256(action, "rule_descriptor_sha256", item_label)
        revision = require_positive_count(action, "policy_revision", item_label)
        if revision <= previous_policy_revision:
            raise AggregationError(
                "production custom lifecycle policy revisions are not strictly increasing"
            )
        previous_policy_revision = revision
        if rule_version == 1:
            if version_one_descriptor is None:
                version_one_descriptor = descriptor
            elif descriptor != version_one_descriptor:
                raise AggregationError(
                    "production custom lifecycle version 1 descriptor changed before edit"
                )
            if descriptor == final_descriptor:
                raise AggregationError(
                    "production custom lifecycle edit did not replace the rule descriptor"
                )
        elif descriptor != final_descriptor:
            raise AggregationError(
                "production custom lifecycle replacement does not match the qualified rule"
            )
        require_exact(action, "verified", True, item_label)
    if lifecycle_actor_subject is None:
        raise AggregationError("production custom lifecycle has no admin actor subject")
    require_true_fields(
        payload,
        ("ai_proposal_review_verified", "edited_rule_replacement_verified"),
        label,
    )
    desktop_activity_metrics = validate_desktop_activity_corpus(
        payload, custom_by_taxonomy
    )
    upstream_corpus = expected_desktop_upstream_corpus(payload)
    upstream_metrics = {
        "desktop_upstream_candidate_count": len(upstream_corpus),
        "desktop_upstream_hit_count": sum(
            item["expected_hits"] for item in upstream_corpus
        ),
        "desktop_upstream_hit_corpus_sha256": canonical_json_sha256(
            upstream_corpus
        ),
    }
    extension_metrics = validate_extension_profiles(
        payload,
        managed_rules,
        managed_by_id,
        custom_by_taxonomy,
        request_ids,
        lifecycle_action_ids | lifecycle_observation_ids,
        lifecycle_actor_subject,
    )
    cleanup = payload.get("cleanup")
    if not isinstance(cleanup, dict):
        raise AggregationError(f"{label} cleanup must be an object")
    require_exact_fields(cleanup, PRODUCTION_CLEANUP_FIELDS, f"{label} cleanup")
    require_true_fields(cleanup, tuple(sorted(PRODUCTION_CLEANUP_FIELDS)), f"{label} cleanup")

    return {
        "managed_rule_count": len(rule_ids_by_kind["managed"]),
        "custom_rule_count": len(rule_ids_by_kind["custom"]),
        "managed_positive_count": len(rule_ids_by_kind["managed"]),
        "managed_near_miss_count": len(rule_ids_by_kind["managed"]),
        "custom_positive_count": len(rule_ids_by_kind["custom"]),
        "custom_negative_count": len(rule_ids_by_kind["custom"]),
        "custom_lifecycle_action_count": len(lifecycle_action_ids),
        "application_policy_case_count": len(application_cases),
        "routing_case_count": len(routing_cases),
        "browser_count": len(browsers),
        "activity_request_count": len(request_ids),
        "custom_rule_corpus_sha256": canonical_custom_rule_corpus_digest(rule_cases),
        **desktop_activity_metrics,
        **upstream_metrics,
        **extension_metrics,
    }


def validate_production_evidence(
    directory: Path,
    attestation: dict[str, Any],
    identity: dict[str, str],
    extension_identity: dict[str, Any],
    managed_rule_corpus: Path,
) -> dict[str, Any]:
    label = "production evidence bundle"
    exact_directory(
        directory,
        {
            "manifest.json",
            "cases.json",
            "desktop-activity-import.json",
            EXTENSION_IMPORT_FILENAME,
            PRODUCTION_WATCHDOG_FILENAME,
        },
        label,
    )
    manifest, manifest_digest = read_json_object(
        directory / "manifest.json", "production evidence manifest", MAX_EVIDENCE_MANIFEST_BYTES
    )
    payload, payload_digest = read_json_object(
        directory / "cases.json", "production evidence payload", MAX_PRODUCTION_PAYLOAD_BYTES
    )
    desktop_import, desktop_import_digest = read_json_object(
        directory / "desktop-activity-import.json",
        "production desktop Activity import receipt",
        MAX_DESKTOP_ACTIVITY_IMPORT_BYTES,
    )
    extension_import, extension_import_digest = read_json_object(
        directory / EXTENSION_IMPORT_FILENAME,
        "production extension import receipt",
        MAX_EXTENSION_IMPORT_BYTES,
    )
    watchdog_summary, watchdog_summary_digest = read_json_object(
        directory / PRODUCTION_WATCHDOG_FILENAME,
        "production routing watchdog summary",
        MAX_PRODUCTION_WATCHDOG_BYTES,
    )
    watchdog_metrics = validate_production_watchdog_summary(watchdog_summary)
    require_exact(attestation, "evidence_manifest_sha256", manifest_digest, "production attestation")
    require_exact(attestation, "evidence_payload_sha256", payload_digest, "production attestation")
    require_exact_fields(manifest, PRODUCTION_MANIFEST_FIELDS, "production evidence manifest")
    validate_identity(
        manifest, label="production evidence manifest", schema_version=3, **identity
    )
    require_exact(manifest, "evidence_type", "production_e2e_manifest", "production evidence manifest")
    require_exact(
        manifest,
        "qualification_contract",
        "macos_production_e2e_manifest_v3",
        "production evidence manifest",
    )
    require_exact(manifest, "package_trust", "developer_id_notarized", "production evidence manifest")
    for field, expected in extension_identity.items():
        require_exact(manifest, field, expected, "production evidence manifest")
    require_exact(manifest, "payload_filename", "cases.json", "production evidence manifest")
    require_exact(manifest, "payload_sha256", payload_digest, "production evidence manifest")

    managed_rules, managed_corpus_digest = load_managed_rule_corpus(managed_rule_corpus)
    require_exact(
        manifest,
        "managed_rule_corpus_sha256",
        managed_corpus_digest,
        "production evidence manifest",
    )
    metrics = validate_production_payload(
        payload, identity, extension_identity, managed_rules
    )
    raw_capture_digests = validate_desktop_activity_import(
        desktop_import, payload, payload_digest, metrics
    )
    extension_import_metrics = validate_extension_import(
        extension_import, payload, metrics
    )
    require_exact(
        extension_import_metrics,
        "extension_jwks_sha256",
        raw_capture_digests["jwks_sha256"],
        "production desktop/extension signing trust",
    )
    require_exact(
        manifest,
        "desktop_activity_import_filename",
        "desktop-activity-import.json",
        "production evidence manifest",
    )
    require_exact(
        manifest,
        "desktop_activity_import_sha256",
        desktop_import_digest,
        "production evidence manifest",
    )
    for manifest_field, receipt_field in (
        ("desktop_local_capture_sha256", "local_capture_sha256"),
        ("desktop_admin_capture_sha256", "admin_capture_sha256"),
        (
            "desktop_signed_bundles_capture_sha256",
            "signed_bundles_capture_sha256",
        ),
        ("desktop_upstream_capture_sha256", "upstream_capture_sha256"),
        ("desktop_jwks_sha256", "jwks_sha256"),
    ):
        require_exact(
            manifest,
            manifest_field,
            raw_capture_digests[receipt_field],
            "production evidence manifest",
        )
    require_exact(
        attestation,
        "desktop_activity_import_sha256",
        desktop_import_digest,
        "production attestation",
    )
    require_exact(
        manifest,
        "extension_import_filename",
        EXTENSION_IMPORT_FILENAME,
        "production evidence manifest",
    )
    require_exact(
        manifest,
        "extension_import_sha256",
        extension_import_digest,
        "production evidence manifest",
    )
    require_exact(
        attestation,
        "extension_import_sha256",
        extension_import_digest,
        "production attestation",
    )
    for field, expected in extension_import_metrics.items():
        require_exact(
            manifest, field, expected, "production evidence manifest"
        )
        require_exact(attestation, field, expected, "production attestation")
    require_exact(
        manifest,
        "routing_watchdog_summary_filename",
        PRODUCTION_WATCHDOG_FILENAME,
        "production evidence manifest",
    )
    require_exact(
        manifest,
        "routing_watchdog_summary_sha256",
        watchdog_summary_digest,
        "production evidence manifest",
    )
    require_exact(
        manifest,
        "routing_watchdog_event_log_sha256",
        watchdog_metrics["routing_watchdog_event_log_sha256"],
        "production evidence manifest",
    )
    require_exact(
        attestation,
        "routing_watchdog_summary_sha256",
        watchdog_summary_digest,
        "production attestation",
    )
    require_exact(
        attestation,
        "routing_watchdog_event_log_sha256",
        watchdog_metrics["routing_watchdog_event_log_sha256"],
        "production attestation",
    )
    require_exact(
        attestation,
        "routing_watchdog_verified",
        watchdog_metrics["routing_watchdog_verified"],
        "production attestation",
    )
    for field, receipt_field in (
        ("desktop_upstream_query_sha256", "upstream_query_sha256"),
        (
            "desktop_upstream_hit_corpus_sha256",
            "upstream_hit_corpus_sha256",
        ),
        (
            "desktop_upstream_observed_hit_corpus_sha256",
            "upstream_observed_hit_corpus_sha256",
        ),
    ):
        require_exact(
            manifest,
            field,
            desktop_import[receipt_field],
            "production evidence manifest",
        )
    require_exact(
        manifest,
        "custom_rule_corpus_sha256",
        metrics["custom_rule_corpus_sha256"],
        "production evidence manifest",
    )
    cross_fields = (
        "tenant_id_sha256",
        "device_id_sha256",
        "policy_version",
        "bundle_version",
        "application_policy_version",
        "extension_filename",
        "extension_zip_sha256",
        "extension_version",
        "extension_manifest_version",
        "extension_name",
    )
    require_matching_fields(manifest, payload, cross_fields, "production evidence manifest")
    require_matching_fields(attestation, manifest, cross_fields, "production attestation")
    require_matching_fields(
        attestation,
        manifest,
        (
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
            "desktop_upstream_capture_sha256",
            "desktop_upstream_query_sha256",
            "desktop_upstream_candidate_count",
            "desktop_upstream_hit_count",
            "desktop_upstream_hit_corpus_sha256",
            "desktop_upstream_observed_hit_corpus_sha256",
        ),
        "production attestation",
    )
    for field in (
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
        require_exact(manifest, field, metrics[field], "production evidence manifest")
    return {
        "manifest_sha256": manifest_digest,
        "payload_sha256": payload_digest,
        "extension_import_sha256": extension_import_digest,
        **extension_import_metrics,
        "routing_watchdog_summary_sha256": watchdog_summary_digest,
        **watchdog_metrics,
        **metrics,
    }


def validate_upgrade_payload(
    payload: dict[str, Any],
    identity: dict[str, str],
    bootstrap: dict[str, Any] | None = None,
) -> dict[str, Any]:
    label = "prior-upgrade evidence payload"
    require_exact_fields(payload, UPGRADE_PAYLOAD_FIELDS, label)
    validate_identity(payload, label=label, **identity)
    require_exact(payload, "evidence_type", "prior_upgrade_lifecycle", label)
    require_exact(payload, "qualification_contract", "macos_prior_upgrade_lifecycle_v2", label)
    require_exact(payload, "package_trust", "developer_id_notarized", label)
    validate_previous_package_identity(payload, identity, bootstrap, label)
    for field in ("host_macos", "host_architecture"):
        require_bounded_id(payload, field, label)
    if payload.get("account_type") not in {"administrator", "standard"}:
        raise AggregationError(f"{label} account_type is invalid")
    require_exact(payload, "candidate_download_sha256", identity["package_sha256"], label)
    require_exact(payload, "update_manifest_schema_version", 4, label)
    require_exact(payload, "immutable_package_url_verified", True, label)

    states: dict[str, dict[str, Any]] = {}
    for field in ("state_before", "state_after"):
        state = payload.get(field)
        state_label = f"{label} {field}"
        if not isinstance(state, dict):
            raise AggregationError(f"{state_label} must be an object")
        require_exact_fields(state, UPGRADE_STATE_FIELDS, state_label)
        for hash_field in sorted(UPGRADE_STATE_FIELDS):
            require_sha256(state, hash_field, state_label)
        states[field] = state
    if states["state_before"] != states["state_after"]:
        raise AggregationError("prior-upgrade enrollment/configuration/CA/policy identity was not preserved")

    lifecycle = require_object_list(payload, "lifecycle", label)
    steps: list[str] = []
    for index, item in enumerate(lifecycle):
        item_label = f"{label} lifecycle step {index}"
        require_exact_fields(item, UPGRADE_LIFECYCLE_FIELDS, item_label)
        require_bounded_id(item, "step", item_label)
        require_exact(item, "verified", True, item_label)
        steps.append(item["step"])
    if steps != EXPECTED_UPGRADE_LIFECYCLE:
        raise AggregationError("prior-upgrade lifecycle is incomplete, duplicated, or unordered")

    activity = payload.get("activity")
    if not isinstance(activity, dict):
        raise AggregationError(f"{label} activity must be an object")
    require_exact_fields(activity, UPGRADE_ACTIVITY_FIELDS, f"{label} activity")
    request_id = require_uuid(activity, "request_id", f"{label} activity")
    require_exact(activity, "source", "macos", f"{label} activity")
    require_exact(activity, "client_version", identity["version"], f"{label} activity")
    require_true_fields(
        activity,
        ("local_activity_verified", "admin_activity_verified", "privacy_sanitized"),
        f"{label} activity",
    )
    cleanup = payload.get("cleanup")
    if not isinstance(cleanup, dict):
        raise AggregationError(f"{label} cleanup must be an object")
    require_exact_fields(cleanup, UPGRADE_CLEANUP_FIELDS, f"{label} cleanup")
    require_true_fields(cleanup, tuple(sorted(UPGRADE_CLEANUP_FIELDS)), f"{label} cleanup")
    return {
        "lifecycle_step_count": len(lifecycle),
        "activity_request_count": 1,
        "activity_request_id": request_id,
    }


def validate_prior_upgrade_evidence(
    directory: Path,
    attestation: dict[str, Any],
    identity: dict[str, str],
    bootstrap: dict[str, Any] | None = None,
) -> dict[str, Any]:
    label = "prior-upgrade evidence bundle"
    exact_directory(directory, {"manifest.json", "lifecycle.json"}, label)
    manifest, manifest_digest = read_json_object(
        directory / "manifest.json", "prior-upgrade evidence manifest", MAX_EVIDENCE_MANIFEST_BYTES
    )
    payload, payload_digest = read_json_object(
        directory / "lifecycle.json", "prior-upgrade evidence payload", MAX_UPGRADE_PAYLOAD_BYTES
    )
    require_exact(
        attestation,
        "evidence_manifest_sha256",
        manifest_digest,
        "prior-upgrade attestation",
    )
    require_exact(
        attestation,
        "evidence_payload_sha256",
        payload_digest,
        "prior-upgrade attestation",
    )
    require_exact_fields(manifest, UPGRADE_MANIFEST_FIELDS, "prior-upgrade evidence manifest")
    validate_identity(manifest, label="prior-upgrade evidence manifest", **identity)
    require_exact(manifest, "evidence_type", "prior_upgrade_manifest", "prior-upgrade evidence manifest")
    require_exact(
        manifest,
        "qualification_contract",
        "macos_prior_upgrade_manifest_v2",
        "prior-upgrade evidence manifest",
    )
    require_exact(manifest, "package_trust", "developer_id_notarized", "prior-upgrade evidence manifest")
    require_exact(manifest, "payload_filename", "lifecycle.json", "prior-upgrade evidence manifest")
    require_exact(manifest, "payload_sha256", payload_digest, "prior-upgrade evidence manifest")
    metrics = validate_upgrade_payload(payload, identity, bootstrap)
    cross_fields = (
        "previous_package_filename",
        "previous_package_sha256",
        "previous_package_size",
        "previous_version",
        "previous_package_trust",
        "prior_release_bootstrap",
    )
    require_matching_fields(manifest, payload, cross_fields, "prior-upgrade evidence manifest")
    require_matching_fields(attestation, manifest, cross_fields, "prior-upgrade attestation")
    for field in ("lifecycle_step_count", "activity_request_count"):
        require_exact(manifest, field, metrics[field], "prior-upgrade evidence manifest")
        require_exact(attestation, field, metrics[field], "prior-upgrade attestation")
    return {
        "manifest_sha256": manifest_digest,
        "payload_sha256": payload_digest,
        "prior_release_bootstrap_sha256": (
            bootstrap["sha256"] if bootstrap is not None else None
        ),
        **metrics,
    }


def support_matrix_case_id(macos_major: int, architecture: str, account_class: str) -> str:
    account_label = "standard-user" if account_class == "standard_user" else account_class
    return f"macos-{macos_major}-{architecture}-{account_label}"


def load_support_matrix(path: Path) -> dict[str, Any]:
    label = "reviewed macOS support matrix"
    value, digest = read_json_object(path, label, MAX_SUPPORT_MATRIX_BYTES)
    require_exact_fields(value, SUPPORT_MATRIX_FIELDS, label)
    require_exact(value, "schema_version", 1, label)
    require_exact(value, "qualification_contract", "macos_native_support_matrix_v1", label)
    require_exact(value, "support_claim", "explicit_required_cases_only", label)
    majors = value.get("required_os_majors")
    if (
        not isinstance(majors, list)
        or any(type(major) is not int for major in majors)
        or majors != EXPECTED_MACOS_MAJORS
    ):
        raise AggregationError(
            f"{label} required_os_majors={majors!r}, expected {EXPECTED_MACOS_MAJORS!r}"
        )
    required = value.get("required_cases")
    unavailable = value.get("unavailable_combinations")
    if not isinstance(required, list) or not required:
        raise AggregationError(f"{label} required_cases must be a non-empty array")
    if not isinstance(unavailable, list):
        raise AggregationError(f"{label} unavailable_combinations must be an array")

    expected_combinations = {
        (major, architecture, account_class)
        for major in EXPECTED_MACOS_MAJORS
        for architecture in EXPECTED_NATIVE_ARCHITECTURES
        for account_class in EXPECTED_ACCOUNT_CLASSES
    }
    seen_ids: set[str] = set()
    seen_combinations: set[tuple[int, str, str]] = set()
    required_by_id: dict[str, dict[str, Any]] = {}

    def validate_combination(item: dict[str, Any], item_label: str) -> tuple[int, str, str]:
        require_bounded_id(item, "case_id", item_label)
        major = item.get("macos_major")
        architecture = item.get("architecture")
        account_class = item.get("account_class")
        if (
            type(major) is not int
            or not isinstance(architecture, str)
            or not isinstance(account_class, str)
        ):
            raise AggregationError(f"{item_label} combination types are invalid")
        combination = (major, architecture, account_class)
        if combination not in expected_combinations:
            raise AggregationError(f"{item_label} names an unsupported combination")
        expected_id = support_matrix_case_id(major, architecture, account_class)
        require_exact(item, "case_id", expected_id, item_label)
        add_unique(seen_ids, item["case_id"], "support-matrix case ID")
        if combination in seen_combinations:
            raise AggregationError(f"duplicate support-matrix combination: {combination}")
        seen_combinations.add(combination)
        return combination

    for index, item in enumerate(required):
        item_label = f"{label} required case {index}"
        if not isinstance(item, dict):
            raise AggregationError(f"{item_label} must be an object")
        require_exact_fields(item, SUPPORT_MATRIX_CASE_FIELDS, item_label)
        validate_combination(item, item_label)
        required_by_id[item["case_id"]] = item

    allowed_unavailable_reasons = {
        "vendor_architecture_unavailable",
        "product_contract_not_claimed",
    }
    for index, item in enumerate(unavailable):
        item_label = f"{label} unavailable combination {index}"
        if not isinstance(item, dict):
            raise AggregationError(f"{item_label} must be an object")
        require_exact_fields(item, SUPPORT_MATRIX_UNAVAILABLE_FIELDS, item_label)
        validate_combination(item, item_label)
        if item.get("reason_code") not in allowed_unavailable_reasons:
            raise AggregationError(
                f"{item_label} reason_code cannot waive a documented support case"
            )
        require_sha256(item, "review_reference_sha256", item_label)

    if seen_combinations != expected_combinations:
        missing = sorted(expected_combinations - seen_combinations)
        raise AggregationError(f"{label} does not classify every claimed combination: {missing}")
    return {
        "sha256": digest,
        "required_by_id": required_by_id,
        "required_case_ids": sorted(required_by_id),
        "unavailable_combination_ids": sorted(
            item["case_id"] for item in unavailable
        ),
        "required_case_count": len(required_by_id),
        "unavailable_combination_count": len(unavailable),
    }


def validate_witnessed_result(
    value: Any, label: str, witness_action_ids: set[str]
) -> None:
    if not isinstance(value, dict):
        raise AggregationError(f"{label} must be an object")
    require_exact_fields(value, LAB_WITNESSED_RESULT_FIELDS, label)
    add_unique(
        witness_action_ids,
        require_uuid(value, "action_id", label),
        "lab witness action ID",
    )
    require_exact(value, "verified", True, label)


def validate_lab_matrix_payload(
    payload: dict[str, Any],
    identity: dict[str, str],
    support_matrix: dict[str, Any],
) -> dict[str, int]:
    label = "lab-matrix evidence payload"
    require_exact_fields(payload, LAB_MATRIX_PAYLOAD_FIELDS, label)
    validate_identity(payload, label=label, **identity)
    require_exact(payload, "evidence_type", "native_lab_matrix_cases", label)
    require_exact(payload, "qualification_contract", "macos_native_lab_matrix_cases_v2", label)
    require_exact(payload, "package_trust", "developer_id_notarized", label)
    require_exact(payload, "support_matrix_sha256", support_matrix["sha256"], label)
    cases = require_object_list(payload, "cases", label)
    required_by_id: dict[str, dict[str, Any]] = support_matrix["required_by_id"]
    seen_case_ids: set[str] = set()
    traffic_request_ids: set[str] = set()
    witness_action_ids: set[str] = set()
    administrator_count = 0
    standard_user_count = 0
    seen_majors: set[int] = set()
    seen_architectures: set[str] = set()

    for index, case in enumerate(cases):
        item_label = f"{label} case {index}"
        require_exact_fields(case, LAB_MATRIX_CASE_FIELDS, item_label)
        validate_identity(case, label=item_label, **identity)
        require_exact(case, "package_trust", "developer_id_notarized", item_label)
        require_exact(case, "support_matrix_sha256", support_matrix["sha256"], item_label)
        require_bounded_id(case, "case_id", item_label)
        case_id = case["case_id"]
        add_unique(seen_case_ids, case_id, "lab-matrix case ID")
        matrix_case = required_by_id.get(case_id)
        if matrix_case is None:
            raise AggregationError(f"{item_label} is not required by the reviewed support matrix")
        for field in ("macos_major", "architecture", "account_class"):
            require_exact(case, field, matrix_case[field], item_label)
        major = case["macos_major"]
        architecture = case["architecture"]
        account_class = case["account_class"]
        version = case.get("sw_vers_product_version")
        if not isinstance(version, str) or not re.fullmatch(
            rf"{major}\.(0|[1-9][0-9]*)(?:\.(0|[1-9][0-9]*))?", version
        ):
            raise AggregationError(f"{item_label} sw_vers_product_version is invalid")
        require_bounded_id(case, "sw_vers_build_version", item_label)
        require_exact(case, "uname_architecture", architecture, item_label)
        require_exact(case, "process_architecture", architecture, item_label)
        require_exact(case, "sysctl_translated", False, item_label)
        require_exact(case, "native_execution_verified", True, item_label)
        require_sha256(case, "host_identity_sha256", item_label)

        browser_versions = case.get("browser_versions")
        if not isinstance(browser_versions, dict):
            raise AggregationError(f"{item_label} browser_versions must be an object")
        require_exact_fields(browser_versions, LAB_BROWSER_VERSION_FIELDS, f"{item_label} browser_versions")
        for browser in sorted(LAB_BROWSER_VERSION_FIELDS):
            require_bounded_id(browser_versions, browser, f"{item_label} browser_versions")
        request_ids = case.get("traffic_request_ids")
        if not isinstance(request_ids, dict):
            raise AggregationError(f"{item_label} traffic_request_ids must be an object")
        require_exact_fields(request_ids, LAB_TRAFFIC_REQUEST_FIELDS, f"{item_label} traffic_request_ids")
        for traffic_class in sorted(LAB_TRAFFIC_REQUEST_FIELDS):
            add_unique(
                traffic_request_ids,
                require_uuid(request_ids, traffic_class, f"{item_label} traffic_request_ids"),
                "lab traffic request ID",
            )
        require_positive_count(case, "pac_service_count", item_label)
        require_true_fields(
            case,
            (
                "disposable_host_verified",
                "isolated_lab_network_verified",
                "package_install_verified",
                "client_launch_verified",
                "login_keychain_trust_verified",
                "system_pac_verified",
                "browser_traffic_verified",
                "local_activity_verified",
                "gateway_activity_verified",
                "privacy_sanitized",
            ),
            item_label,
        )
        require_exact(case, "corporate_managed_host", False, item_label)
        for field in (
            "launchagent_restart",
            "logout_login",
            "reboot",
            "abnormal_crash_recovery",
            "active_uninstaller",
            "ai_only_native_activation",
            "all_native_activation",
            "cleanup",
        ):
            validate_witnessed_result(
                case.get(field), f"{item_label} {field}", witness_action_ids
            )

        authorization = case.get("standard_user_authorization")
        if account_class == "administrator":
            require_exact(case, "standard_user_authorization", None, item_label)
            administrator_count += 1
        else:
            if not isinstance(authorization, dict):
                raise AggregationError(
                    f"{item_label} requires explicit approved MDM/admin authorization evidence"
                )
            authorization_label = f"{item_label} standard_user_authorization"
            require_exact_fields(
                authorization, LAB_STANDARD_AUTHORIZATION_FIELDS, authorization_label
            )
            if authorization.get("method") not in {
                "approved_mdm_profile",
                "interactive_user_and_admin_authorization",
                "approved_privileged_management",
            }:
                raise AggregationError(f"{authorization_label} method is not approved")
            for field in (
                "approval_reference_sha256",
                "authorization_evidence_sha256",
                "standard_user_identity_sha256",
                "privilege_authority_identity_sha256",
                "native_pac_activation_evidence_sha256",
                "native_pac_removal_evidence_sha256",
            ):
                require_sha256(authorization, field, authorization_label)
            if (
                authorization["standard_user_identity_sha256"]
                == authorization["privilege_authority_identity_sha256"]
            ):
                raise AggregationError(
                    f"{authorization_label} does not identify a distinct privilege authority"
                )
            require_true_fields(
                authorization,
                (
                    "package_install_authorized",
                    "login_keychain_trust_authorized",
                    "routing_broker_owner_authorized",
                    "native_pac_activation_observed",
                    "native_pac_removal_observed",
                ),
                authorization_label,
            )
            for field in (
                "native_pac_activation_action_id",
                "native_pac_removal_action_id",
            ):
                add_unique(
                    witness_action_ids,
                    require_uuid(authorization, field, authorization_label),
                    "lab witness action ID",
                )
            standard_user_count += 1
        seen_majors.add(major)
        seen_architectures.add(architecture)

    missing_cases = sorted(set(required_by_id) - seen_case_ids)
    if missing_cases:
        raise AggregationError(f"lab-matrix evidence is missing required cases: {missing_cases}")
    if len(cases) != len(required_by_id):
        raise AggregationError("lab-matrix evidence case count differs from reviewed support matrix")
    overlap = sorted(traffic_request_ids & witness_action_ids)
    if overlap:
        raise AggregationError(f"lab traffic and witness IDs overlap: {overlap}")
    return {
        "required_case_count": len(cases),
        "administrator_case_count": administrator_count,
        "standard_user_case_count": standard_user_count,
        "os_major_count": len(seen_majors),
        "native_architecture_count": len(seen_architectures),
        "unavailable_combination_count": support_matrix["unavailable_combination_count"],
        "traffic_request_count": len(traffic_request_ids),
        "witness_action_count": len(witness_action_ids),
    }


def validate_lab_matrix_evidence(
    directory: Path,
    attestation: dict[str, Any],
    identity: dict[str, str],
    support_matrix_path: Path,
) -> dict[str, Any]:
    label = "lab-matrix evidence bundle"
    exact_directory(directory, {"manifest.json", "cases.json"}, label)
    manifest, manifest_digest = read_json_object(
        directory / "manifest.json", "lab-matrix evidence manifest", MAX_EVIDENCE_MANIFEST_BYTES
    )
    payload, payload_digest = read_json_object(
        directory / "cases.json", "lab-matrix evidence payload", MAX_LAB_MATRIX_PAYLOAD_BYTES
    )
    support_matrix = load_support_matrix(support_matrix_path)
    require_exact(attestation, "evidence_manifest_sha256", manifest_digest, "lab-matrix attestation")
    require_exact(attestation, "evidence_payload_sha256", payload_digest, "lab-matrix attestation")
    require_exact_fields(manifest, LAB_MATRIX_MANIFEST_FIELDS, "lab-matrix evidence manifest")
    validate_identity(manifest, label="lab-matrix evidence manifest", **identity)
    require_exact(manifest, "evidence_type", "native_lab_matrix_manifest", "lab-matrix evidence manifest")
    require_exact(
        manifest,
        "qualification_contract",
        "macos_native_lab_matrix_manifest_v2",
        "lab-matrix evidence manifest",
    )
    require_exact(manifest, "package_trust", "developer_id_notarized", "lab-matrix evidence manifest")
    require_exact(manifest, "support_matrix_filename", "macos-support-matrix.json", "lab-matrix evidence manifest")
    require_exact(manifest, "support_matrix_sha256", support_matrix["sha256"], "lab-matrix evidence manifest")
    require_exact(manifest, "payload_filename", "cases.json", "lab-matrix evidence manifest")
    require_exact(manifest, "payload_sha256", payload_digest, "lab-matrix evidence manifest")
    require_exact(payload, "support_matrix_sha256", support_matrix["sha256"], "lab-matrix evidence payload")
    metrics = validate_lab_matrix_payload(payload, identity, support_matrix)
    require_matching_fields(
        attestation,
        manifest,
        (
            "support_matrix_filename",
            "support_matrix_sha256",
            "required_case_count",
            "administrator_case_count",
            "standard_user_case_count",
            "os_major_count",
            "native_architecture_count",
            "unavailable_combination_count",
            "traffic_request_count",
            "witness_action_count",
        ),
        "lab-matrix attestation",
    )
    for field, expected in metrics.items():
        require_exact(manifest, field, expected, "lab-matrix evidence manifest")
    return {
        "manifest_sha256": manifest_digest,
        "payload_sha256": payload_digest,
        "support_matrix_sha256": support_matrix["sha256"],
        "qualified_case_ids": support_matrix["required_case_ids"],
        "unavailable_combination_ids": support_matrix["unavailable_combination_ids"],
        **metrics,
    }


def verify_detached_signature(
    *,
    openssl: Path,
    attestation: Path,
    signature: Path,
    public_key: Path,
    expected_key_sha256: str,
    label: str,
) -> str:
    regular_file(openssl, "OpenSSL executable")
    regular_file(attestation, f"{label} JSON", MAX_ATTESTATION_BYTES)
    regular_file(signature, f"{label} detached signature", MAX_SIGNATURE_BYTES)
    regular_file(public_key, f"{label} public key", MAX_KEY_BYTES)
    expected = expected_key_sha256.lower()
    if not SHA256_PATTERN.fullmatch(expected):
        raise AggregationError(f"{label} pinned public-key fingerprint is invalid")
    actual = sha256_file(public_key)
    if actual != expected:
        raise AggregationError(f"{label} public key differs from its pinned SHA-256 fingerprint")
    commands = (
        [str(openssl), "pkey", "-pubin", "-in", str(public_key), "-noout"],
        [
            str(openssl),
            "dgst",
            "-sha256",
            "-verify",
            str(public_key),
            "-signature",
            str(signature),
            str(attestation),
        ],
    )
    for index, command in enumerate(commands):
        try:
            completed = subprocess.run(
                command,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                timeout=15,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as error:
            raise AggregationError(f"{label} signature verification could not run: {error}") from error
        if len(completed.stdout) > MAX_OPENSSL_OUTPUT_BYTES:
            raise AggregationError(f"{label} signature verification output exceeded the limit")
        if completed.returncode != 0:
            operation = "public-key validation" if index == 0 else "detached signature verification"
            raise AggregationError(f"{label} {operation} failed")
    return actual


def validate(args: argparse.Namespace) -> dict[str, Any]:
    package_input = Path(args.package)
    regular_file(package_input, "macOS candidate package")
    package = package_input.resolve(strict=True)
    package_sha256 = sha256_file(package)
    source_commit = args.source_commit.lower()
    build = args.expected_build.lower()
    version = args.expected_version
    if not COMMIT_PATTERN.fullmatch(source_commit) or not COMMIT_PATTERN.fullmatch(build):
        raise AggregationError("source and build must be full lowercase Git commits")
    if source_commit != build:
        raise AggregationError("source commit and expected build differ")
    version_tuple(version, "candidate version")
    extension_identity = validate_extension_archive(
        Path(args.extension_zip), args.expected_extension_version
    )
    identity = {
        "package_filename": package.name,
        "package_sha256": package_sha256,
        "source_commit": source_commit,
        "version": version,
        "build": build,
    }
    bootstrap_path = getattr(args, "prior_release_bootstrap", None)
    prior_release_bootstrap = (
        load_prior_release_bootstrap(Path(bootstrap_path)) if bootstrap_path else None
    )

    paths = {
        "native": Path(args.native_attestation),
        "safari": Path(args.safari_attestation),
        "production": Path(args.production_attestation),
        "prior_upgrade": Path(args.prior_upgrade_attestation),
        "lab_matrix": Path(args.lab_matrix_attestation),
    }
    openssl = Path(args.openssl)
    authority_pins, authority_pins_sha256 = load_authority_pins(Path(args.authority_pins))
    production_key_sha256 = verify_detached_signature(
        openssl=openssl,
        attestation=paths["production"],
        signature=Path(args.production_signature),
        public_key=Path(args.production_public_key),
        expected_key_sha256=authority_pins["production"],
        label="production attestation",
    )
    upgrade_key_sha256 = verify_detached_signature(
        openssl=openssl,
        attestation=paths["prior_upgrade"],
        signature=Path(args.prior_upgrade_signature),
        public_key=Path(args.prior_upgrade_public_key),
        expected_key_sha256=authority_pins["prior_upgrade"],
        label="prior-upgrade attestation",
    )
    lab_matrix_key_sha256 = verify_detached_signature(
        openssl=openssl,
        attestation=paths["lab_matrix"],
        signature=Path(args.lab_matrix_signature),
        public_key=Path(args.lab_matrix_public_key),
        expected_key_sha256=authority_pins["lab_matrix"],
        label="lab-matrix attestation",
    )
    if len({production_key_sha256, upgrade_key_sha256, lab_matrix_key_sha256}) != 3:
        raise AggregationError(
            "production, prior-upgrade, and lab-matrix attestations require distinct authority keys"
        )

    values: dict[str, dict[str, Any]] = {}
    digests: dict[str, str] = {}
    for name, path in paths.items():
        values[name], digests[name] = read_attestation(
            path, name.replace("_", " ") + " attestation"
        )

    validate_native(values["native"], identity, extension_identity)
    validate_safari(values["safari"], identity)
    validate_production(values["production"], identity, extension_identity)
    validate_prior_upgrade(values["prior_upgrade"], identity, prior_release_bootstrap)
    validate_lab_matrix(values["lab_matrix"], identity)
    production_evidence = validate_production_evidence(
        Path(args.production_evidence_dir),
        values["production"],
        identity,
        extension_identity,
        Path(args.managed_rule_corpus),
    )
    prior_upgrade_evidence = validate_prior_upgrade_evidence(
        Path(args.prior_upgrade_evidence_dir),
        values["prior_upgrade"],
        identity,
        prior_release_bootstrap,
    )
    lab_matrix_evidence = validate_lab_matrix_evidence(
        Path(args.lab_matrix_evidence_dir),
        values["lab_matrix"],
        identity,
        Path(args.support_matrix),
    )

    return {
        "schema_version": 2,
        "attestation_type": "release",
        "qualification_contract": "macos_full_parity_release_v3",
        "qualification_level": "release",
        "qualified": True,
        "package_filename": package.name,
        "package_sha256": package_sha256,
        "source_commit": source_commit,
        "version": version,
        "build": build,
        "package_trust": "developer_id_notarized",
        **extension_identity,
        "chrome_extension_full_rule_parity": True,
        "native_mock_qualified": True,
        "safari_verified": True,
        "production_enrollment": True,
        "prior_version_upgrade_verified": True,
        "lab_matrix_verified": True,
        "full_parity_qualified": True,
        "authority_pins_sha256": authority_pins_sha256,
        "component_attestations": {
            "native": {
                "sha256": digests["native"],
                "qualification_contract": values["native"]["qualification_contract"],
                "provenance": "candidate_workflow",
                "extension_filename": values["native"]["extension_filename"],
                "extension_zip_sha256": values["native"]["extension_zip_sha256"],
                "extension_version": values["native"]["extension_version"],
                "chrome_extension_policy_cases": values["native"][
                    "chrome_extension_policy_cases"
                ],
                "chrome_extension_usage_events": values["native"][
                    "chrome_extension_usage_events"
                ],
                "chrome_extension_sensor_events": values["native"][
                    "chrome_extension_sensor_events"
                ],
            },
            "safari": {
                "sha256": digests["safari"],
                "qualification_contract": values["safari"]["qualification_contract"],
                "provenance": "candidate_workflow",
            },
            "production": {
                "sha256": digests["production"],
                "qualification_contract": values["production"]["qualification_contract"],
                "provenance": "detached_signature",
                "public_key_sha256": production_key_sha256,
                "evidence_manifest_sha256": production_evidence["manifest_sha256"],
                "evidence_payload_sha256": production_evidence["payload_sha256"],
                "managed_rule_count": production_evidence["managed_rule_count"],
                "custom_rule_count": production_evidence["custom_rule_count"],
                "managed_positive_count": production_evidence["managed_positive_count"],
                "managed_near_miss_count": production_evidence["managed_near_miss_count"],
                "custom_positive_count": production_evidence["custom_positive_count"],
                "custom_negative_count": production_evidence["custom_negative_count"],
                "custom_lifecycle_action_count": production_evidence[
                    "custom_lifecycle_action_count"
                ],
                "application_policy_case_count": production_evidence[
                    "application_policy_case_count"
                ],
                "routing_case_count": production_evidence["routing_case_count"],
                "browser_count": production_evidence["browser_count"],
                "activity_request_count": production_evidence["activity_request_count"],
                "extension_filename": extension_identity["extension_filename"],
                "extension_zip_sha256": extension_identity["extension_zip_sha256"],
                "extension_version": extension_identity["extension_version"],
                "extension_manifest_version": extension_identity[
                    "extension_manifest_version"
                ],
                "extension_name": extension_identity["extension_name"],
                "extension_profile_count": production_evidence[
                    "extension_profile_count"
                ],
                "extension_policy_case_count": production_evidence[
                    "extension_policy_case_count"
                ],
                "extension_phase_case_count": production_evidence[
                    "extension_phase_case_count"
                ],
                "extension_usage_event_count": production_evidence[
                    "extension_usage_event_count"
                ],
                "extension_sensor_event_count": production_evidence[
                    "extension_sensor_event_count"
                ],
                "extension_browser_result_count": production_evidence[
                    "extension_browser_result_count"
                ],
                "extension_upstream_hit_count": production_evidence[
                    "extension_upstream_hit_count"
                ],
                "extension_independent_execution_verified": production_evidence[
                    "extension_independent_execution_verified"
                ],
                "extension_execution_corpus_sha256": production_evidence[
                    "extension_execution_corpus_sha256"
                ],
                "extension_receipt_corpus_sha256": production_evidence[
                    "extension_receipt_corpus_sha256"
                ],
                "extension_import_sha256": production_evidence[
                    "extension_import_sha256"
                ],
                "extension_app_id_sha256": production_evidence[
                    "extension_app_id_sha256"
                ],
                "extension_raw_capture_corpus_sha256": production_evidence[
                    "extension_raw_capture_corpus_sha256"
                ],
                "extension_private_mapping_sha256": production_evidence[
                    "extension_private_mapping_sha256"
                ],
                "extension_jwks_sha256": production_evidence[
                    "extension_jwks_sha256"
                ],
                "extension_signed_bundle_identities_sha256": production_evidence[
                    "extension_signed_bundle_identities_sha256"
                ],
                "extension_signed_rule_inventory_sha256": production_evidence[
                    "extension_signed_rule_inventory_sha256"
                ],
                "extension_usage_upload_corpus_sha256": production_evidence[
                    "extension_usage_upload_corpus_sha256"
                ],
                "extension_browser_witness_corpus_sha256": production_evidence[
                    "extension_browser_witness_corpus_sha256"
                ],
                "extension_upstream_hit_corpus_sha256": production_evidence[
                    "extension_upstream_hit_corpus_sha256"
                ],
                "extension_upstream_query_corpus_sha256": production_evidence[
                    "extension_upstream_query_corpus_sha256"
                ],
                "extension_tooling_corpus_sha256": production_evidence[
                    "extension_tooling_corpus_sha256"
                ],
                "routing_watchdog_summary_sha256": production_evidence[
                    "routing_watchdog_summary_sha256"
                ],
                "routing_watchdog_event_log_sha256": production_evidence[
                    "routing_watchdog_event_log_sha256"
                ],
                "routing_watchdog_verified": production_evidence[
                    "routing_watchdog_verified"
                ],
            },
            "prior_upgrade": {
                "sha256": digests["prior_upgrade"],
                "qualification_contract": values["prior_upgrade"]["qualification_contract"],
                "provenance": "detached_signature",
                "public_key_sha256": upgrade_key_sha256,
                "evidence_manifest_sha256": prior_upgrade_evidence["manifest_sha256"],
                "evidence_payload_sha256": prior_upgrade_evidence["payload_sha256"],
                "lifecycle_step_count": prior_upgrade_evidence["lifecycle_step_count"],
                "activity_request_count": prior_upgrade_evidence["activity_request_count"],
                "prior_release_bootstrap_sha256": prior_upgrade_evidence[
                    "prior_release_bootstrap_sha256"
                ],
            },
            "lab_matrix": {
                "sha256": digests["lab_matrix"],
                "qualification_contract": values["lab_matrix"]["qualification_contract"],
                "provenance": "detached_signature",
                "public_key_sha256": lab_matrix_key_sha256,
                "support_matrix_sha256": lab_matrix_evidence["support_matrix_sha256"],
                "qualified_case_ids": lab_matrix_evidence["qualified_case_ids"],
                "unavailable_combination_ids": lab_matrix_evidence[
                    "unavailable_combination_ids"
                ],
                "evidence_manifest_sha256": lab_matrix_evidence["manifest_sha256"],
                "evidence_payload_sha256": lab_matrix_evidence["payload_sha256"],
                "required_case_count": lab_matrix_evidence["required_case_count"],
                "administrator_case_count": lab_matrix_evidence[
                    "administrator_case_count"
                ],
                "standard_user_case_count": lab_matrix_evidence[
                    "standard_user_case_count"
                ],
                "os_major_count": lab_matrix_evidence["os_major_count"],
                "native_architecture_count": lab_matrix_evidence[
                    "native_architecture_count"
                ],
                "unavailable_combination_count": lab_matrix_evidence[
                    "unavailable_combination_count"
                ],
                "traffic_request_count": lab_matrix_evidence["traffic_request_count"],
                "witness_action_count": lab_matrix_evidence["witness_action_count"],
            },
        },
    }


def write_exclusive(path: Path, payload: str) -> None:
    if path.exists() or path.is_symlink():
        raise AggregationError(f"refuse to overwrite release attestation: {path}")
    try:
        parent_metadata = path.parent.lstat()
    except OSError as error:
        raise AggregationError(f"release attestation parent is unavailable: {error}") from error
    if stat.S_ISLNK(parent_metadata.st_mode) or not stat.S_ISDIR(parent_metadata.st_mode):
        raise AggregationError("release attestation parent must be a real directory")
    descriptor = os.open(
        path,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
        0o644,
    )
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
    except BaseException:
        try:
            path.unlink()
        except OSError:
            pass
        raise


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--package", required=True)
    parser.add_argument("--expected-version", required=True)
    parser.add_argument("--extension-zip", required=True)
    parser.add_argument("--expected-extension-version", required=True)
    parser.add_argument("--expected-build", required=True)
    parser.add_argument("--source-commit", required=True)
    parser.add_argument("--native-attestation", required=True)
    parser.add_argument("--safari-attestation", required=True)
    parser.add_argument("--production-attestation", required=True)
    parser.add_argument("--production-signature", required=True)
    parser.add_argument("--production-public-key", required=True)
    parser.add_argument("--production-evidence-dir", required=True)
    parser.add_argument("--prior-upgrade-attestation", required=True)
    parser.add_argument("--prior-upgrade-signature", required=True)
    parser.add_argument("--prior-upgrade-public-key", required=True)
    parser.add_argument("--prior-upgrade-evidence-dir", required=True)
    parser.add_argument("--prior-release-bootstrap")
    parser.add_argument("--lab-matrix-attestation", required=True)
    parser.add_argument("--lab-matrix-signature", required=True)
    parser.add_argument("--lab-matrix-public-key", required=True)
    parser.add_argument("--lab-matrix-evidence-dir", required=True)
    parser.add_argument("--authority-pins", required=True)
    parser.add_argument(
        "--support-matrix",
        default="deployments/macos/macos-support-matrix.json",
    )
    parser.add_argument(
        "--managed-rule-corpus",
        default="internal/detection/rules/builtin/testdata/managed-rule-corpus.json",
    )
    parser.add_argument("--openssl", default="/usr/bin/openssl")
    parser.add_argument("--write-attestation")
    return parser.parse_args(argv)


def main(argv: list[str]) -> int:
    args = parse_args(argv)
    try:
        attestation = validate(args)
        encoded = json.dumps(attestation, indent=2, sort_keys=True) + "\n"
        if args.write_attestation:
            write_exclusive(Path(args.write_attestation), encoded)
        sys.stdout.write(encoded)
        return 0
    except (AggregationError, OSError) as error:
        print(f"macOS release qualification rejected: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
