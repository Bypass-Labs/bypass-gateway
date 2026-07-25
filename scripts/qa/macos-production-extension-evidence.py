#!/usr/bin/env python3
"""Build a sanitized macOS production-v3 extension fragment from raw captures.

This program is deliberately offline.  It accepts no URL or credential and
does not make network requests.  A separate, approved QA runner must capture
the exact browser uploads and the complete production API pages described in
``docs/macos-production-extension-evidence.md``.
"""

from __future__ import annotations

import argparse
import atexit
import base64
import datetime as dt
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import tempfile
import uuid
from pathlib import Path
from typing import Any, Iterable


EXPECTED_FILES = {
    "run.json",
    "sensor-uploads.json",
    "usage-uploads.json",
    "signed-bundles.json",
    "browser-results.json",
    "upstream-hits.json",
    "audit-pages.json",
    "activity-pages.json",
}
EXPECTED_PHASES = ("initial", "monitor", "denylist", "allowlist", "rule-controls")
MAX_CAPTURE_BYTES = 16 * 1024 * 1024
MAX_TOOL_BYTES = 128 * 1024 * 1024
EXPECTED_PROFILE_COUNT = 2
EXPECTED_RECEIPTS_PER_PROFILE = 121
EXPECTED_PHASE_RECEIPTS_PER_PROFILE = 9
EXPECTED_USAGE_PER_PROFILE = 85
EXPECTED_SENSOR_PER_PROFILE = 192
EXPECTED_BROWSER_PER_PROFILE = EXPECTED_RECEIPTS_PER_PROFILE + EXPECTED_PHASE_RECEIPTS_PER_PROFILE
EXPECTED_BROWSER_RESULTS = EXPECTED_PROFILE_COUNT * EXPECTED_BROWSER_PER_PROFILE
EXPECTED_USAGE_UPLOADS = EXPECTED_PROFILE_COUNT * EXPECTED_USAGE_PER_PROFILE
EXPECTED_BLOCKED_RESULTS = EXPECTED_BROWSER_RESULTS - EXPECTED_USAGE_UPLOADS
EXPECTED_SIGNED_BUNDLES = EXPECTED_PROFILE_COUNT * len(EXPECTED_PHASES)
BOUNDED_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,255}$")
CHROME_EXTENSION_ID = re.compile(r"^[a-p]{32}$")
SHA256 = re.compile(r"^[0-9a-f]{64}$")
SOURCE_COMMIT = re.compile(r"^[0-9a-f]{40}$")
POLICY_VERSION = re.compile(r"^pv_[1-9][0-9]*_[0-9a-f]{16}$")
SENSOR_BUNDLE_VERSION = re.compile(r"^sb_[0-9a-f]{32}$")
APPLICATION_POLICY_VERSION = re.compile(
    r"^(pv_[1-9][0-9]*_[0-9a-f]{16})\.apps_[0-9a-f]{12}$"
)
CONTROLLED_PATH_PREFIX = "/wcf-extension-qa/"
REPO_ROOT = Path(__file__).resolve().parents[2]
VERIFIER_SOURCE = REPO_ROOT / "cmd/sensor-evidence-verifier/main.go"
GO_MOD = REPO_ROOT / "go.mod"
GO_SUM = REPO_ROOT / "go.sum"
IMPORTER_SOURCE = Path(__file__).resolve()
EXACT_GO_VERSION = "go1.25.12"
PROTECTED_TOOL_PATHS = (
    "scripts/qa/macos-production-extension-evidence.py",
    "cmd/sensor-evidence-verifier/main.go",
    "go.mod",
    "go.sum",
)
# The verifier intentionally imports only the Go standard library. Its exact
# compiler/standard-library implementation is bound by the trusted Go binary
# identity below, while go.mod/go.sum are protected build inputs.
VERIFIER_REPOSITORY_DEPENDENCIES: tuple[str, ...] = ()
_VERIFIER_CACHE: dict[str, Any] = {}
_VERIFIER_TEMP_ROOT: str | None = None
EMPTY_APPLICATION = {
    "application_policy_version": "",
    "service_id": "",
    "intent": "",
    "disposition": "",
    "reason_code": "",
}
APPLICATION_CASES = {
    "phase-monitor-unlisted": ("", "inherit", "monitor", "application_monitor_only"),
    "phase-denylist-navigation": (
        "claude",
        "block",
        "block",
        "application_denylisted",
    ),
    "phase-allowlist-navigation": (
        "",
        "inherit",
        "block",
        "application_not_allowlisted",
    ),
    "phase-allowlist-claude": (
        "claude",
        "allow",
        "allow",
        "application_allowlisted",
    ),
}
NO_RULE_MAIN_TAXONOMIES = {
    "baseline",
    "managed_near_miss",
    "custom_near_miss",
    "application_facet_control",
    "role_facet_control",
    "data_classification_facet_control",
    "exception_bypass",
}
EXPECTED_MAIN_TAXONOMY_COUNTS = {
    "baseline": 1,
    "managed_positive": 51,
    "managed_near_miss": 51,
    "custom_positive": 7,
    "custom_near_miss": 7,
    "application_facet_control": 1,
    "role_facet_control": 1,
    "data_classification_facet_control": 1,
    "exception_bypass": 1,
}
CUSTOM_TARGET_TAXONOMIES = {
    "custom_positive",
    "custom_near_miss",
    "application_facet_control",
    "role_facet_control",
    "data_classification_facet_control",
    "exception_bypass",
}

RUN_FIELDS = {
    "schema_version",
    "capture_type",
    "extension_version",
    "tenant_id",
    "profiles",
}
PROFILE_FIELDS = {
    "profile_index",
    "profile_identity",
    "device_id",
    "installation",
    "restart",
    "policy_identities",
    "receipts",
    "phase_receipts",
}
INSTALL_FIELDS = {
    "observation_id",
    "profile_identity",
    "extension_id",
    "extension_version",
    "method",
    "developer_mode",
    "loaded_from_unpacked",
}
RESTART_FIELDS = {
    "observation_id",
    "profile_identity",
    "extension_id",
    "extension_version",
    "browser_restarted",
    "extension_loaded",
}
POLICY_FIELDS = {
    "phase",
    "policy_version",
    "bundle_version",
    "application_policy_version",
}
RECEIPT_FIELDS = {
    "observation_id",
    "case_id",
    "taxonomy",
    "rule_id",
    "input_sha256",
    "policy_phase",
    "sensor_event_ids",
    "usage_request_id",
    "expected_matched_rule_ids",
    "expected_rule_outcomes",
    "expected_application",
}
RULE_OUTCOME_FIELDS = {
    "rule_id",
    "rule_version",
    "configured_action",
    "effective_action",
    "outcome",
    "override_applied",
}
EXPECTED_APPLICATION_FIELDS = {
    "application_policy_version",
    "service_id",
    "intent",
    "disposition",
    "reason_code",
}
SENSOR_ROOT_FIELDS = {"schema_version", "capture_type", "uploads"}
SENSOR_UPLOAD_FIELDS = {
    "capture_id",
    "profile_index",
    "request_path",
    "method",
    "request_body",
    "response_status",
    "response_body",
}
SENSOR_REQUEST_FIELDS = {"schema_version", "events"}
SENSOR_RESPONSE_FIELDS = {"schema_version", "accepted", "rejected"}
SENSOR_EVENT_FIELDS = {
    "id",
    "type",
    "domain",
    "timestamp",
    "tenant",
    "device_id",
    "user_email",
    "role",
    "rule_ids",
    "verdict",
    "model",
    "host",
    "path",
    "status_code",
    "version",
    "policy_version",
    "bundle_version",
    "application_policy_version",
    "application_id",
    "application_intent",
    "application_disposition",
    "application_reason",
    "rule_outcomes",
    "evidence_proof",
}
SIGNED_ROOT_FIELDS = {
    "schema_version",
    "capture_type",
    "source_commit",
    "app_id",
    "jwks_captures",
    "bundle_captures",
}
JWKS_CAPTURE_FIELDS = {
    "capture_id",
    "request_path",
    "method",
    "response_status",
    "response_body",
}
BUNDLE_CAPTURE_FIELDS = {
    "capture_id",
    "profile_index",
    "phase",
    "jwks_capture_id",
    "request_path",
    "method",
    "query",
    "response_status",
    "response_body",
}
BUNDLE_QUERY_FIELDS = {"app_id"}
SIGNED_ENVELOPE_FIELDS = {
    "app_id",
    "version",
    "key_id",
    "signed_payload",
    "signature",
    "rules",
}
EVIDENCE_PROOF_FIELDS = {"version", "key_id", "signature"}
SENSOR_PAYLOAD_FIELDS = {
    "app_id",
    "version",
    "bundle_version",
    "policy_version",
    "assigned_role",
    "rules",
    "compiled_rules",
    "roles",
    "adapters",
    "normalizer",
    "application_policy",
    "managed_rule_pack_version",
    "managed_rules",
    "custom_rules",
    "evidence_proof",
}
USAGE_ROOT_FIELDS = {"schema_version", "capture_type", "uploads"}
USAGE_UPLOAD_FIELDS = {
    "capture_id",
    "profile_index",
    "request_path",
    "method",
    "request_body",
    "response_status",
    "response_body",
}
USAGE_BASE_FIELDS = {
    "usage_schema_version",
    "request_id",
    "device_id",
    "hostname",
    "username",
    "app_id",
    "source",
    "version",
    "provider",
    "model",
    "host",
    "path",
    "status_code",
    "duration_ms",
    "input_tokens",
    "output_tokens",
    "total_tokens",
    "streaming",
    "verdict",
    "detection",
    "matched_rules",
    "policy_version",
    "bundle_version",
    "rule_outcomes",
    "evidence_proof",
}
USAGE_APPLICATION_FIELDS = {
    "application_policy_version",
    "application_id",
    "application_intent",
    "application_disposition",
    "application_reason",
}
USAGE_RESPONSE_FIELDS = {"ok", "request_id", "audit_persisted"}
BROWSER_ROOT_FIELDS = {"schema_version", "capture_type", "results"}
BROWSER_RESULT_FIELDS = {
    "observation_id",
    "profile_index",
    "case_observation_id",
    "case_id",
    "case_token",
    "input_sha256",
    "browser_name",
    "browser_profile_identity",
    "extension_id",
    "extension_version",
    "controlled_host",
    "controlled_path",
    "started_at",
    "completed_at",
    "observed_action",
    "result",
    "block_surface",
    "response_status",
    "chrome_outcome_observed",
}
UPSTREAM_ROOT_FIELDS = {
    "schema_version",
    "capture_type",
    "query_id",
    "query_complete",
    "window_start",
    "window_end",
    "destination",
    "candidates",
    "hits",
}
UPSTREAM_DESTINATION_FIELDS = {
    "destination_id",
    "scheme",
    "host",
    "port",
    "path_prefix",
    "identity_sha256",
}
UPSTREAM_CANDIDATE_FIELDS = {
    "profile_index",
    "case_observation_id",
    "browser_observation_id",
    "case_token",
    "expected_hits",
}
UPSTREAM_HIT_FIELDS = {
    "hit_id",
    "profile_index",
    "case_observation_id",
    "browser_observation_id",
    "case_token",
    "method",
    "host",
    "path",
    "timestamp",
    "destination_sha256",
    "request_input_sha256",
    "response_status",
}
PAGES_ROOT_FIELDS = {"schema_version", "capture_type", "pages"}
AUDIT_PAGE_FIELDS = {"request_path", "query", "response"}
AUDIT_QUERY_FIELDS = {"tenant", "from", "to", "page", "size"}
AUDIT_RESPONSE_FIELDS = {"records", "total", "page", "size"}
ACTIVITY_PAGE_FIELDS = {"request_path", "query", "response"}
ACTIVITY_QUERY_FIELDS = {"tenant_id", "source", "offset", "limit"}
ACTIVITY_RESPONSE_REQUIRED = {
    "events",
    "total",
    "matched_total",
    "all_total",
    "history_scope",
    "buffer_limit",
    "filters",
}


class EvidenceError(RuntimeError):
    """The private capture cannot support the claimed sanitized evidence."""


def reject_duplicate_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise EvidenceError(f"duplicate JSON field: {key}")
        result[key] = value
    return result


def exact_fields(value: Any, expected: set[str], label: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise EvidenceError(f"{label} must be an object")
    actual = set(value)
    if actual != expected:
        missing = sorted(expected - actual)
        extra = sorted(actual - expected)
        raise EvidenceError(f"{label} fields differ: missing={missing}, extra={extra}")
    return value


def required_fields(value: Any, expected: set[str], label: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise EvidenceError(f"{label} must be an object")
    missing = sorted(expected - set(value))
    if missing:
        raise EvidenceError(f"{label} is missing fields: {missing}")
    return value


def string(value: Any, label: str, maximum: int = 256, allow_empty: bool = False) -> str:
    if not isinstance(value, str) or len(value) > maximum or (not value and not allow_empty):
        raise EvidenceError(f"{label} must be a bounded string")
    if any(ord(char) < 0x20 or ord(char) == 0x7F for char in value):
        raise EvidenceError(f"{label} contains a control character")
    return value


def bounded_id(value: Any, label: str) -> str:
    result = string(value, label)
    if not BOUNDED_ID.fullmatch(result):
        raise EvidenceError(f"{label} is not a bounded identifier")
    return result


def positive_int(value: Any, label: str, maximum: int | None = None) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise EvidenceError(f"{label} must be a positive integer")
    if maximum is not None and value > maximum:
        raise EvidenceError(f"{label} exceeds {maximum}")
    return value


def nonnegative_int(value: Any, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise EvidenceError(f"{label} must be a non-negative integer")
    return value


def exact_int(value: Any, expected: int, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value != expected:
        raise EvidenceError(f"{label} must be integer {expected}")
    return value


def canonical_uuid(value: Any, label: str) -> str:
    result = string(value, label, 36)
    try:
        parsed = uuid.UUID(result)
    except ValueError as error:
        raise EvidenceError(f"{label} must be a UUID") from error
    if parsed.int == 0 or str(parsed) != result:
        raise EvidenceError(f"{label} must be a canonical non-zero UUID")
    return result


def sha256_value(value: Any, label: str) -> str:
    result = string(value, label, 64)
    if not SHA256.fullmatch(result):
        raise EvidenceError(f"{label} must be a lowercase SHA-256")
    return result


def sha256_text(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def sha256_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def canonical_json_sha256(value: Any) -> str:
    encoded = json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def encoded_output(value: Any) -> bytes:
    return (json.dumps(value, sort_keys=True, indent=2) + "\n").encode("utf-8")


def strict_policy_identity(
    policy_version: Any,
    bundle_version: Any,
    application_policy_version: Any,
    label: str,
) -> tuple[str, str, str]:
    policy = string(policy_version, f"{label} policy version", 128)
    bundle = string(bundle_version, f"{label} bundle version", 35)
    application = string(
        application_policy_version, f"{label} application policy version", 256
    )
    match = APPLICATION_POLICY_VERSION.fullmatch(application)
    if (
        not POLICY_VERSION.fullmatch(policy)
        or not SENSOR_BUNDLE_VERSION.fullmatch(bundle)
        or match is None
        or match.group(1) != policy
    ):
        raise EvidenceError(f"{label} is not a strict signed sensor policy identity")
    return policy, bundle, application


def canonical_host(value: Any, label: str) -> str:
    host = string(value, label, 253).lower().rstrip(".")
    if (
        not host
        or host.startswith(".")
        or ".." in host
        or any(
            not component
            or len(component) > 63
            or component.startswith("-")
            or component.endswith("-")
            or not re.fullmatch(r"[a-z0-9-]+", component)
            for component in host.split(".")
        )
    ):
        raise EvidenceError(f"{label} is not a canonical DNS hostname")
    return host


def controlled_path(value: Any, token: str, label: str) -> str:
    path = string(value, label, 256)
    if path != CONTROLLED_PATH_PREFIX + token:
        raise EvidenceError(f"{label} is not bound to the exact case token")
    return path


def exact_application(
    version: str,
    values: tuple[str, str, str, str],
) -> dict[str, str]:
    service_id, intent, disposition, reason_code = values
    return {
        "application_policy_version": version,
        "service_id": service_id,
        "intent": intent,
        "disposition": disposition,
        "reason_code": reason_code,
    }


def timestamp(value: Any, label: str) -> dt.datetime:
    raw = string(value, label, 64)
    if not raw.endswith("Z"):
        raise EvidenceError(f"{label} must be an RFC3339 UTC timestamp")
    try:
        parsed = dt.datetime.fromisoformat(raw[:-1] + "+00:00")
    except ValueError as error:
        raise EvidenceError(f"{label} must be an RFC3339 UTC timestamp") from error
    if parsed.tzinfo != dt.timezone.utc:
        raise EvidenceError(f"{label} must be UTC")
    return parsed


def add_unique(values: set[str], value: str, label: str) -> None:
    if value in values:
        raise EvidenceError(f"duplicate {label}: {value}")
    values.add(value)


def same_file_identity(left: os.stat_result, right: os.stat_result) -> bool:
    return (
        left.st_dev,
        left.st_ino,
        stat.S_IFMT(left.st_mode),
        left.st_size,
        left.st_mtime_ns,
        left.st_ctime_ns,
    ) == (
        right.st_dev,
        right.st_ino,
        stat.S_IFMT(right.st_mode),
        right.st_size,
        right.st_mtime_ns,
        right.st_ctime_ns,
    )


def load_capture_file(directory_fd: int, name: str) -> tuple[Any, str]:
    try:
        before = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
    except OSError as error:
        raise EvidenceError(f"cannot inspect required capture file {name}: {error}") from error
    if stat.S_ISLNK(before.st_mode) or not stat.S_ISREG(before.st_mode):
        raise EvidenceError(f"capture file {name} must be a regular non-symlink")
    if before.st_uid != os.geteuid() or before.st_nlink != 1:
        raise EvidenceError(
            f"capture file {name} must be current-user-owned with one hard link"
        )
    if before.st_mode & 0o077:
        raise EvidenceError(f"capture file {name} must not be group/world accessible")
    if before.st_size < 2 or before.st_size > MAX_CAPTURE_BYTES:
        raise EvidenceError(f"capture file {name} has an invalid size")
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        descriptor = os.open(name, flags, dir_fd=directory_fd)
    except OSError as error:
        raise EvidenceError(f"cannot safely open capture file {name}: {error}") from error
    try:
        opened = os.fstat(descriptor)
        if not same_file_identity(before, opened):
            raise EvidenceError(f"capture file {name} changed while it was opened")
        chunks: list[bytes] = []
        remaining = MAX_CAPTURE_BYTES + 1
        while remaining:
            chunk = os.read(descriptor, min(65536, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        raw = b"".join(chunks)
        after = os.fstat(descriptor)
        if not same_file_identity(opened, after) or len(raw) != opened.st_size:
            raise EvidenceError(f"capture file {name} changed while it was read")
        if len(raw) > MAX_CAPTURE_BYTES:
            raise EvidenceError(f"capture file {name} has an invalid size")
        return (
            json.loads(raw, object_pairs_hook=reject_duplicate_pairs),
            sha256_bytes(raw),
        )
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
        raise EvidenceError(f"cannot read strict JSON from {name}: {error}") from error
    finally:
        os.close(descriptor)


def load_capture_directory(
    capture_dir: Path,
) -> tuple[dict[str, Any], tuple[int, int], dict[str, str]]:
    flags = os.O_RDONLY
    if hasattr(os, "O_DIRECTORY"):
        flags |= os.O_DIRECTORY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        before = capture_dir.lstat()
        directory_fd = os.open(capture_dir, flags)
    except OSError as error:
        raise EvidenceError(f"cannot inspect capture directory: {error}") from error
    try:
        opened = os.fstat(directory_fd)
        if stat.S_ISLNK(before.st_mode) or not stat.S_ISDIR(opened.st_mode):
            raise EvidenceError("capture directory must be a real directory, not a symlink")
        if (before.st_dev, before.st_ino) != (opened.st_dev, opened.st_ino):
            raise EvidenceError("capture directory changed while it was opened")
        if opened.st_mode & 0o077:
            raise EvidenceError("capture directory must have mode 0700 or stricter")
        if opened.st_uid != os.geteuid():
            raise EvidenceError("capture directory must be owned by the current operator")
        actual = set(os.listdir(directory_fd))
        if actual != EXPECTED_FILES:
            raise EvidenceError(
                f"capture directory files differ: missing={sorted(EXPECTED_FILES - actual)}, "
                f"extra={sorted(actual - EXPECTED_FILES)}"
            )
        loaded = {
            name: load_capture_file(directory_fd, name) for name in sorted(EXPECTED_FILES)
        }
        captures = {name: item[0] for name, item in loaded.items()}
        digests = {name: item[1] for name, item in loaded.items()}
        return captures, (opened.st_dev, opened.st_ino), digests
    finally:
        os.close(directory_fd)


def validate_receipt_semantics(
    *,
    case_id: str,
    taxonomy: str,
    rule_id: str,
    rule_outcomes: list[dict[str, Any]],
    application: dict[str, str],
    application_policy_version: str,
    label: str,
) -> None:
    outcome_ids = [outcome["rule_id"] for outcome in rule_outcomes]
    if taxonomy in {"managed_positive", "custom_positive"}:
        if not rule_id or outcome_ids.count(rule_id) != 1:
            raise EvidenceError(f"{label} claimed positive rule has no exact rule outcome")
        if application != exact_application(
            application_policy_version,
            ("claude", "inherit", "monitor", "application_monitor_only"),
        ):
            raise EvidenceError(f"{label} positive rule application decision is invalid")
        return
    if taxonomy in NO_RULE_MAIN_TAXONOMIES:
        if rule_outcomes or application != EMPTY_APPLICATION:
            raise EvidenceError(f"{label} no-match/control case claims rule/application evidence")
        return
    if taxonomy == "application_policy":
        expected_values = APPLICATION_CASES.get(case_id)
        if (
            expected_values is None
            or rule_id != "application-policy"
            or rule_outcomes
            or application != exact_application(application_policy_version, expected_values)
        ):
            raise EvidenceError(f"{label} application-policy case lacks its exact decision")
        return
    if taxonomy != "rule_control":
        return
    expected_application = exact_application(
        application_policy_version,
        ("claude", "inherit", "monitor", "application_monitor_only"),
    )
    if application != expected_application:
        raise EvidenceError(f"{label} rule-control application decision is invalid")
    actions = [
        (
            outcome["configured_action"],
            outcome["effective_action"],
            outcome["override_applied"],
        )
        for outcome in rule_outcomes
    ]
    if case_id == "phase-control-disabled-managed":
        valid = rule_id == "R-EN-PI-001" and not rule_outcomes
    elif case_id == "phase-control-monitor-to-block":
        valid = (
            rule_id == "R-EN-PI-002"
            and outcome_ids == [rule_id]
            and actions == [("monitor", "block", True)]
        )
    elif case_id == "phase-control-cross-source-priority":
        valid = (
            rule_id == "R-EN-PI-002"
            and len(outcome_ids) == 2
            and outcome_ids[1] == rule_id
            and actions
            == [("monitor", "monitor", False), ("monitor", "block", True)]
        )
    elif case_id == "phase-control-block-before-monitor":
        valid = (
            rule_id == "R-EN-PI-003"
            and len(outcome_ids) == 2
            and outcome_ids[1] == rule_id
            and actions
            == [("block", "block", False), ("monitor", "monitor", False)]
        )
    elif case_id == "phase-control-lexical-id-tie":
        valid = (
            len(outcome_ids) == 2
            and outcome_ids[0] == rule_id
            and actions == [("block", "block", False), ("block", "block", False)]
        )
    else:
        valid = False
    if not valid:
        raise EvidenceError(f"{label} rule-control outcome/action/order is invalid")


def validate_run(value: Any) -> dict[str, Any]:
    run = exact_fields(value, RUN_FIELDS, "run capture")
    exact_int(run["schema_version"], 1, "run capture schema version")
    if run["capture_type"] != "macos_production_extension_run_v1":
        raise EvidenceError("run capture contract is invalid")
    extension_version = bounded_id(run["extension_version"], "extension version")
    tenant_id = bounded_id(run["tenant_id"], "tenant ID")
    profiles = run["profiles"]
    if not isinstance(profiles, list) or len(profiles) != EXPECTED_PROFILE_COUNT:
        raise EvidenceError("run capture must contain exactly two profiles")

    observed_ids: set[str] = set()
    raw_identity_values = {tenant_id}
    planned_sensor_ids: set[str] = set()
    planned_usage_ids: set[str] = set()
    receipts_by_observation: dict[str, dict[str, Any]] = {}
    normalized_profiles: list[dict[str, Any]] = []
    observed_extension_id: str | None = None
    for expected_index, raw_profile in enumerate(profiles, start=1):
        label = f"run profile {expected_index}"
        profile = exact_fields(raw_profile, PROFILE_FIELDS, label)
        if positive_int(profile["profile_index"], f"{label} index", 2) != expected_index:
            raise EvidenceError(f"{label} index is not ordered")
        profile_identity = string(profile["profile_identity"], f"{label} identity", 1024)
        device_id = bounded_id(profile["device_id"], f"{label} device ID")
        add_unique(raw_identity_values, profile_identity, "raw tenant/profile/device identity")
        add_unique(raw_identity_values, device_id, "raw tenant/profile/device identity")

        installation = exact_fields(profile["installation"], INSTALL_FIELDS, f"{label} installation")
        install_observation = canonical_uuid(
            installation["observation_id"], f"{label} installation observation ID"
        )
        add_unique(observed_ids, install_observation, "capture observation ID")
        if installation["profile_identity"] != profile_identity:
            raise EvidenceError(f"{label} installation profile identity differs")
        extension_id = string(installation["extension_id"], f"{label} extension ID", 32)
        if not CHROME_EXTENSION_ID.fullmatch(extension_id):
            raise EvidenceError(f"{label} extension ID is invalid")
        if observed_extension_id is None:
            observed_extension_id = extension_id
        elif extension_id != observed_extension_id:
            raise EvidenceError("the two profiles did not load one exact extension ID")
        if installation["extension_version"] != extension_version:
            raise EvidenceError(f"{label} installation extension version differs")
        if (
            installation["method"] != "macos-ui"
            or installation["developer_mode"] is not True
            or installation["loaded_from_unpacked"] is not True
        ):
            raise EvidenceError(f"{label} was not observed through the required macOS UI install")

        restart = exact_fields(profile["restart"], RESTART_FIELDS, f"{label} restart")
        restart_observation = canonical_uuid(
            restart["observation_id"], f"{label} restart observation ID"
        )
        add_unique(observed_ids, restart_observation, "capture observation ID")
        if (
            restart["profile_identity"] != profile_identity
            or restart["extension_id"] != extension_id
            or restart["extension_version"] != extension_version
            or restart["browser_restarted"] is not True
            or restart["extension_loaded"] is not True
        ):
            raise EvidenceError(f"{label} restart observation differs from installation")

        identities = profile["policy_identities"]
        if not isinstance(identities, list) or len(identities) != len(EXPECTED_PHASES):
            raise EvidenceError(f"{label} must contain five signed policy identities")
        identity_by_phase: dict[str, tuple[str, str]] = {}
        application_version_by_phase: dict[str, str] = {}
        identity_pairs: set[tuple[str, str]] = set()
        normalized_identities: list[dict[str, str]] = []
        for expected_phase, raw_identity in zip(EXPECTED_PHASES, identities):
            identity = exact_fields(raw_identity, POLICY_FIELDS, f"{label} {expected_phase} identity")
            if identity["phase"] != expected_phase:
                raise EvidenceError(f"{label} signed policy phases are not ordered")
            policy_version, bundle_version, application_policy_version = (
                strict_policy_identity(
                    identity["policy_version"],
                    identity["bundle_version"],
                    identity["application_policy_version"],
                    f"{label} {expected_phase}",
                )
            )
            pair = (policy_version, bundle_version)
            if pair in identity_pairs:
                raise EvidenceError(f"{label} reuses a signed policy identity")
            identity_pairs.add(pair)
            identity_by_phase[expected_phase] = pair
            application_version_by_phase[expected_phase] = application_policy_version
            normalized_identities.append(
                {
                    "phase": expected_phase,
                    "policy_version": policy_version,
                    "bundle_version": bundle_version,
                    "application_policy_version": application_policy_version,
                }
            )

        normalized_receipt_sets: dict[str, list[dict[str, Any]]] = {}
        for field, expected_count in (
            ("receipts", EXPECTED_RECEIPTS_PER_PROFILE),
            ("phase_receipts", EXPECTED_PHASE_RECEIPTS_PER_PROFILE),
        ):
            raw_receipts = profile[field]
            if not isinstance(raw_receipts, list) or len(raw_receipts) != expected_count:
                raise EvidenceError(f"{label} {field} count differs from {expected_count}")
            normalized_receipts: list[dict[str, Any]] = []
            for receipt_index, raw_receipt in enumerate(raw_receipts, start=1):
                receipt_label = f"{label} {field} {receipt_index}"
                receipt = exact_fields(raw_receipt, RECEIPT_FIELDS, receipt_label)
                observation_id = canonical_uuid(receipt["observation_id"], f"{receipt_label} observation ID")
                add_unique(observed_ids, observation_id, "capture observation ID")
                case_id = bounded_id(receipt["case_id"], f"{receipt_label} case ID")
                taxonomy = bounded_id(receipt["taxonomy"], f"{receipt_label} taxonomy")
                rule_id = string(receipt["rule_id"], f"{receipt_label} rule ID", 256, allow_empty=True)
                if rule_id and not BOUNDED_ID.fullmatch(rule_id):
                    raise EvidenceError(f"{receipt_label} rule ID is invalid")
                input_hash = sha256_value(receipt["input_sha256"], f"{receipt_label} input hash")
                phase = receipt["policy_phase"]
                if phase not in identity_by_phase:
                    raise EvidenceError(f"{receipt_label} has an unknown policy phase")
                raw_sensor_ids = receipt["sensor_event_ids"]
                if not isinstance(raw_sensor_ids, list) or len(raw_sensor_ids) not in (1, 2):
                    raise EvidenceError(f"{receipt_label} must name one or two sensor events")
                sensor_ids: list[str] = []
                for raw_sensor_id in raw_sensor_ids:
                    sensor_id = canonical_uuid(
                        raw_sensor_id, f"{receipt_label} sensor event ID"
                    )
                    add_unique(planned_sensor_ids, sensor_id, "planned sensor event ID")
                    if sensor_id in observed_ids or sensor_id in planned_usage_ids:
                        raise EvidenceError(f"{receipt_label} reuses another raw evidence ID")
                    sensor_ids.append(sensor_id)
                raw_usage_id = receipt["usage_request_id"]
                usage_id = None
                if raw_usage_id is not None:
                    usage_id = canonical_uuid(raw_usage_id, f"{receipt_label} usage request ID")
                    add_unique(planned_usage_ids, usage_id, "planned usage request ID")
                    if usage_id in observed_ids or usage_id in planned_sensor_ids:
                        raise EvidenceError(f"{receipt_label} reuses another raw evidence ID")

                raw_matched = receipt["expected_matched_rule_ids"]
                if not isinstance(raw_matched, list) or len(raw_matched) > 64:
                    raise EvidenceError(f"{receipt_label} expected matched-rule IDs are invalid")
                matched_rule_ids: list[str] = []
                matched_seen: set[str] = set()
                for raw_rule_id in raw_matched:
                    matched_rule_id = bounded_id(
                        raw_rule_id, f"{receipt_label} expected matched-rule ID"
                    )
                    add_unique(matched_seen, matched_rule_id, "expected matched-rule ID")
                    matched_rule_ids.append(matched_rule_id)

                raw_outcomes = receipt["expected_rule_outcomes"]
                if not isinstance(raw_outcomes, list) or len(raw_outcomes) > 64:
                    raise EvidenceError(f"{receipt_label} expected rule outcomes are invalid")
                rule_outcomes: list[dict[str, Any]] = []
                outcome_rule_ids: list[str] = []
                for outcome_index, raw_outcome in enumerate(raw_outcomes, start=1):
                    outcome_label = f"{receipt_label} expected rule outcome {outcome_index}"
                    outcome = exact_fields(raw_outcome, RULE_OUTCOME_FIELDS, outcome_label)
                    outcome_rule_id = bounded_id(outcome["rule_id"], f"{outcome_label} rule ID")
                    rule_version = bounded_id(
                        outcome["rule_version"], f"{outcome_label} rule version"
                    )
                    for action_field in ("configured_action", "effective_action", "outcome"):
                        if outcome[action_field] not in {"monitor", "block"}:
                            raise EvidenceError(f"{outcome_label} {action_field} is invalid")
                    if outcome["outcome"] != outcome["effective_action"]:
                        raise EvidenceError(f"{outcome_label} outcome differs from effective action")
                    if not isinstance(outcome["override_applied"], bool):
                        raise EvidenceError(f"{outcome_label} override flag is invalid")
                    outcome_rule_ids.append(outcome_rule_id)
                    rule_outcomes.append(
                        {
                            "rule_id": outcome_rule_id,
                            "rule_version": rule_version,
                            "configured_action": outcome["configured_action"],
                            "effective_action": outcome["effective_action"],
                            "outcome": outcome["outcome"],
                            "override_applied": outcome["override_applied"],
                        }
                    )
                if len(set(outcome_rule_ids)) != len(outcome_rule_ids):
                    raise EvidenceError(f"{receipt_label} repeats an expected rule outcome")

                expected_application = exact_fields(
                    receipt["expected_application"],
                    EXPECTED_APPLICATION_FIELDS,
                    f"{receipt_label} expected application",
                )
                normalized_application = {
                    "application_policy_version": string(
                        expected_application["application_policy_version"],
                        f"{receipt_label} application policy version",
                        256,
                        allow_empty=True,
                    ),
                    "service_id": string(
                        expected_application["service_id"],
                        f"{receipt_label} application service ID",
                        256,
                        allow_empty=True,
                    ),
                    "intent": string(
                        expected_application["intent"],
                        f"{receipt_label} application intent",
                        32,
                        allow_empty=True,
                    ),
                    "disposition": string(
                        expected_application["disposition"],
                        f"{receipt_label} application disposition",
                        32,
                        allow_empty=True,
                    ),
                    "reason_code": string(
                        expected_application["reason_code"],
                        f"{receipt_label} application reason",
                        128,
                        allow_empty=True,
                    ),
                }
                if normalized_application["intent"] not in {"", "inherit", "allow", "block"}:
                    raise EvidenceError(f"{receipt_label} application intent is invalid")
                if normalized_application["disposition"] not in {
                    "",
                    "allow",
                    "monitor",
                    "block",
                }:
                    raise EvidenceError(f"{receipt_label} application disposition is invalid")
                if normalized_application["disposition"] == "":
                    if any(normalized_application.values()):
                        raise EvidenceError(f"{receipt_label} has partial application evidence")
                elif (
                    normalized_application["application_policy_version"]
                    != application_version_by_phase[phase]
                ):
                    raise EvidenceError(
                        f"{receipt_label} application decision differs from its signed phase"
                    )
                derived_matched_rule_ids = (
                    ["application-policy"]
                    if normalized_application["disposition"] in {"monitor", "block"}
                    else []
                ) + outcome_rule_ids
                if matched_rule_ids != derived_matched_rule_ids:
                    raise EvidenceError(
                        f"{receipt_label} matched-rule order differs from rule/application evidence"
                    )
                validate_receipt_semantics(
                    case_id=case_id,
                    taxonomy=taxonomy,
                    rule_id=rule_id,
                    rule_outcomes=rule_outcomes,
                    application=normalized_application,
                    application_policy_version=application_version_by_phase[phase],
                    label=receipt_label,
                )
                normalized_receipts.append(
                    {
                        "observation_id": observation_id,
                        "case_id": case_id,
                        "taxonomy": taxonomy,
                        "rule_id": rule_id,
                        "input_sha256": input_hash,
                        "policy_phase": phase,
                        "sensor_event_ids": sensor_ids,
                        "usage_request_id": usage_id,
                        "expected_matched_rule_ids": matched_rule_ids,
                        "expected_rule_outcomes": rule_outcomes,
                        "expected_application": normalized_application,
                    }
                )
                receipts_by_observation[observation_id] = {
                    "profile_index": expected_index,
                    "field": field,
                    "ordinal": receipt_index,
                    **normalized_receipts[-1],
                }
            normalized_receipt_sets[field] = normalized_receipts

        normalized_profiles.append(
            {
                "profile_index": expected_index,
                "profile_identity": profile_identity,
                "device_id": device_id,
                "extension_id": extension_id,
                "installation_observation_id": install_observation,
                "restart_observation_id": restart_observation,
                "policy_identities": normalized_identities,
                "identity_by_phase": identity_by_phase,
                **normalized_receipt_sets,
            }
        )
    return {
        "extension_version": extension_version,
        "tenant_id": tenant_id,
        "profiles": normalized_profiles,
        "planned_sensor_ids": planned_sensor_ids,
        "planned_usage_ids": planned_usage_ids,
        "observation_ids": observed_ids,
        "receipts_by_observation": receipts_by_observation,
    }


def descriptor_bound_file(
    path: Path,
    label: str,
    *,
    maximum: int = MAX_TOOL_BYTES,
) -> tuple[bytes, os.stat_result]:
    """Read an absolute regular file through one O_NOFOLLOW descriptor.

    Every ancestor is traversed by descriptor as well.  The fstat bookends
    make a same-path replacement or in-place mutation fail closed, and the
    byte bound prevents a malicious tool path from exhausting memory.
    """

    if not path.is_absolute() or path.name in {"", ".", ".."}:
        raise EvidenceError(f"{label} path must be an absolute file path")
    components = path.parts
    if not components or components[0] != os.sep:
        raise EvidenceError(f"{label} path is invalid")
    flags = os.O_RDONLY
    if hasattr(os, "O_DIRECTORY"):
        flags |= os.O_DIRECTORY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        parent_fd = os.open(os.sep, flags)
    except OSError as error:
        raise EvidenceError(f"cannot open filesystem root for {label}: {error}") from error
    descriptor: int | None = None
    try:
        for component in components[1:-1]:
            if component in {"", ".", ".."}:
                raise EvidenceError(f"{label} path has an unsafe component")
            child = os.open(component, flags, dir_fd=parent_fd)
            os.close(parent_fd)
            parent_fd = child
            if not stat.S_ISDIR(os.fstat(parent_fd).st_mode):
                raise EvidenceError(f"{label} ancestor is not a directory")
        name = components[-1]
        before = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
        if stat.S_ISLNK(before.st_mode) or not stat.S_ISREG(before.st_mode):
            raise EvidenceError(f"{label} must be a regular non-symlink")
        if before.st_size < 1 or before.st_size > maximum:
            raise EvidenceError(f"{label} has an invalid size")
        file_flags = os.O_RDONLY
        if hasattr(os, "O_NOFOLLOW"):
            file_flags |= os.O_NOFOLLOW
        descriptor = os.open(name, file_flags, dir_fd=parent_fd)
        opened = os.fstat(descriptor)
        if not same_file_identity(before, opened):
            raise EvidenceError(f"{label} changed while it was opened")
        chunks: list[bytes] = []
        remaining = maximum + 1
        while remaining:
            chunk = os.read(descriptor, min(1024 * 1024, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        raw = b"".join(chunks)
        after = os.fstat(descriptor)
        if (
            not same_file_identity(opened, after)
            or len(raw) != opened.st_size
            or len(raw) > maximum
        ):
            raise EvidenceError(f"{label} changed while it was read")
        return raw, after
    except OSError as error:
        raise EvidenceError(f"cannot safely read {label}: {error}") from error
    finally:
        if descriptor is not None:
            os.close(descriptor)
        os.close(parent_fd)


def exact_source_file(path: Path, label: str) -> tuple[str, bytes]:
    raw, _ = descriptor_bound_file(path, label)
    return sha256_bytes(raw), raw


def source_identity_from_bindings(bindings: list[dict[str, str]]) -> dict[str, str]:
    by_path = {binding["path"]: binding["sha256"] for binding in bindings}
    dependencies = [
        binding for binding in bindings if binding["path"] in VERIFIER_REPOSITORY_DEPENDENCIES
    ]
    return {
        "importer_sha256": by_path[PROTECTED_TOOL_PATHS[0]],
        "verifier_source_sha256": by_path[PROTECTED_TOOL_PATHS[1]],
        "go_mod_sha256": by_path[PROTECTED_TOOL_PATHS[2]],
        "go_sum_sha256": by_path[PROTECTED_TOOL_PATHS[3]],
        "verifier_dependencies_sha256": canonical_json_sha256(dependencies),
        "protected_source_bindings_sha256": canonical_json_sha256(bindings),
    }


def validate_clean_checkout(
    source_commit: str,
    repo_root: Path = REPO_ROOT,
) -> dict[str, str]:
    """Bind every repository build input to a clean candidate commit."""

    if not SOURCE_COMMIT.fullmatch(source_commit):
        raise EvidenceError("candidate source commit must be a lowercase 40-character commit")
    git = shutil.which("git")
    if git is None:
        raise EvidenceError("Git is required to bind extension evidence tooling")
    try:
        root = repo_root.resolve(strict=True)
    except OSError as error:
        raise EvidenceError(f"cannot resolve evidence tooling checkout: {error}") from error
    protected = (*PROTECTED_TOOL_PATHS, *VERIFIER_REPOSITORY_DEPENDENCIES)
    commands = (
        [git, "rev-parse", "--verify", "HEAD"],
        [git, "ls-files", "--error-unmatch", *protected],
        [
            git,
            "status",
            "--porcelain=v1",
            "--untracked-files=all",
            "--",
            *protected,
        ],
    )
    try:
        results = [
            subprocess.run(
                command,
                cwd=root,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                check=False,
                timeout=30,
            )
            for command in commands
        ]
    except (OSError, subprocess.SubprocessError) as error:
        raise EvidenceError(f"cannot inspect evidence tooling checkout: {error}") from error
    if results[0].returncode != 0 or results[0].stdout.strip() != source_commit:
        raise EvidenceError("evidence tooling checkout differs from the candidate source commit")
    if results[1].returncode != 0:
        raise EvidenceError("importer/verifier build inputs are not exact tracked files")
    if results[2].returncode != 0 or results[2].stdout:
        raise EvidenceError("importer/verifier build inputs are dirty or untracked")

    bindings: list[dict[str, str]] = []
    for relative in protected:
        try:
            committed = subprocess.run(
                [git, "show", f"{source_commit}:{relative}"],
                cwd=root,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                check=False,
                timeout=30,
            )
        except (OSError, subprocess.SubprocessError) as error:
            raise EvidenceError(f"cannot read committed evidence tool {relative}: {error}") from error
        if committed.returncode != 0:
            raise EvidenceError(f"cannot read committed evidence tool {relative}")
        current, _ = descriptor_bound_file(
            root / relative,
            f"evidence tool source {relative}",
        )
        if current != committed.stdout:
            raise EvidenceError(
                f"evidence tool source {relative} is not byte-equal to the candidate commit"
            )
        bindings.append({"path": relative, "sha256": sha256_bytes(committed.stdout)})
    return source_identity_from_bindings(bindings)


def executable_identity(path: Path, label: str) -> tuple[dict[str, str], os.stat_result]:
    raw, metadata = descriptor_bound_file(path, label)
    if metadata.st_uid not in {0, os.geteuid()} or metadata.st_mode & 0o022:
        raise EvidenceError(f"{label} is not a trusted non-writable executable")
    if not metadata.st_mode & 0o111:
        raise EvidenceError(f"{label} is not executable")
    details = {
        "canonical_path_sha256": sha256_text(os.fspath(path)),
        "content_sha256": sha256_bytes(raw),
        "owner_class": "root" if metadata.st_uid == 0 else "operator",
        "mode": f"{stat.S_IMODE(metadata.st_mode):04o}",
        "size": str(metadata.st_size),
    }
    details["identity_sha256"] = canonical_json_sha256(details)
    return details, metadata


def trusted_go_toolchain() -> tuple[str, dict[str, str], dict[str, str]]:
    discovered = shutil.which("go")
    if discovered is None:
        raise EvidenceError("Go is required for signed sensor evidence verification")
    try:
        bootstrap_path = Path(discovered).resolve(strict=True)
    except OSError as error:
        raise EvidenceError(f"cannot resolve the Go bootstrap executable: {error}") from error
    bootstrap, bootstrap_before = executable_identity(
        bootstrap_path, "Go bootstrap executable"
    )
    discovery_environment = dict(os.environ)
    discovery_environment.update(
        {
            "GOTOOLCHAIN": EXACT_GO_VERSION,
            "GOENV": "off",
            "GOWORK": "off",
            "GOFLAGS": "-mod=readonly",
            "CGO_ENABLED": "0",
            "GOPROXY": "https://proxy.golang.org,direct",
            "GOSUMDB": "sum.golang.org",
        }
    )
    try:
        discovery = subprocess.run(
            [os.fspath(bootstrap_path), "env", "GOROOT", "GOVERSION"],
            cwd=REPO_ROOT,
            env=discovery_environment,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=False,
            timeout=30,
        )
    except (OSError, subprocess.SubprocessError) as error:
        raise EvidenceError(f"cannot discover exact {EXACT_GO_VERSION}: {error}") from error
    bootstrap_after, bootstrap_metadata_after = executable_identity(
        bootstrap_path, "Go bootstrap executable"
    )
    if (
        discovery.returncode != 0
        or not same_file_identity(bootstrap_before, bootstrap_metadata_after)
        or bootstrap != bootstrap_after
    ):
        raise EvidenceError(f"cannot trust the bootstrap for exact {EXACT_GO_VERSION}")
    lines = discovery.stdout.splitlines()
    if len(lines) != 2 or lines[1] != EXACT_GO_VERSION or not os.path.isabs(lines[0]):
        raise EvidenceError(f"pinned Go toolchain {EXACT_GO_VERSION} is unavailable")
    try:
        go_path = (Path(lines[0]) / "bin/go").resolve(strict=True)
    except OSError as error:
        raise EvidenceError(f"cannot resolve exact Go executable: {error}") from error
    exact_go, go_before = executable_identity(go_path, "exact Go executable")
    environment = dict(os.environ)
    environment.update(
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
    try:
        exact = subprocess.run(
            [os.fspath(go_path), "env", "GOVERSION", "GOOS", "GOARCH"],
            cwd=REPO_ROOT,
            env=environment,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=False,
            timeout=30,
        )
    except (OSError, subprocess.SubprocessError) as error:
        raise EvidenceError(f"cannot execute exact Go toolchain: {error}") from error
    exact_after, go_metadata_after = executable_identity(go_path, "exact Go executable")
    fields = exact.stdout.splitlines()
    if (
        exact.returncode != 0
        or len(fields) != 3
        or fields[0] != EXACT_GO_VERSION
        or not same_file_identity(go_before, go_metadata_after)
        or exact_go != exact_after
    ):
        raise EvidenceError(f"exact Go executable is not stable {EXACT_GO_VERSION}")
    tooling = {
        "go_bootstrap_executable_sha256": bootstrap["content_sha256"],
        "go_bootstrap_identity_sha256": bootstrap["identity_sha256"],
        "go_executable_sha256": exact_go["content_sha256"],
        "go_executable_identity_sha256": exact_go["identity_sha256"],
        "go_environment_sha256": canonical_json_sha256(
            {
                key: environment[key]
                for key in (
                    "GOTOOLCHAIN",
                    "GOENV",
                    "GOWORK",
                    "GOFLAGS",
                    "CGO_ENABLED",
                    "GOPROXY",
                    "GOSUMDB",
                )
            }
        ),
        "go_version": fields[0],
        "goos": bounded_id(fields[1], "exact Go GOOS"),
        "goarch": bounded_id(fields[2], "exact Go GOARCH"),
    }
    return os.fspath(go_path), environment, tooling


def cleanup_verifier_temp() -> None:
    global _VERIFIER_TEMP_ROOT
    if _VERIFIER_TEMP_ROOT:
        shutil.rmtree(_VERIFIER_TEMP_ROOT, ignore_errors=True)
        _VERIFIER_TEMP_ROOT = None


atexit.register(cleanup_verifier_temp)


def verifier_tooling(source_commit: str) -> dict[str, str]:
    global _VERIFIER_TEMP_ROOT
    source_identity = validate_clean_checkout(source_commit)
    go_path, environment, go_identity = trusted_go_toolchain()
    source_key = canonical_json_sha256(
        {
            "source_commit": source_commit,
            **source_identity,
            **go_identity,
        }
    )
    if _VERIFIER_CACHE.get("source_key") == source_key:
        binary_path = Path(_VERIFIER_CACHE["binary_path"])
        binary_sha, _ = exact_source_file(binary_path, "cached sensor evidence verifier")
        if binary_sha == _VERIFIER_CACHE.get("verifier_binary_sha256"):
            return dict(_VERIFIER_CACHE)

    cleanup_verifier_temp()
    _VERIFIER_TEMP_ROOT = os.path.realpath(
        tempfile.mkdtemp(prefix="wcf-sensor-evidence-verifier-")
    )
    os.chmod(_VERIFIER_TEMP_ROOT, 0o700)
    staged_root = Path(_VERIFIER_TEMP_ROOT) / "source"
    staged_root.mkdir(mode=0o700)
    for relative, expected_field in (
        ("cmd/sensor-evidence-verifier/main.go", "verifier_source_sha256"),
        ("go.mod", "go_mod_sha256"),
        ("go.sum", "go_sum_sha256"),
    ):
        source_sha, source_raw = exact_source_file(
            REPO_ROOT / relative, f"verified build input {relative}"
        )
        if source_sha != source_identity[expected_field]:
            raise EvidenceError(f"verified build input {relative} changed after checkout validation")
        destination = staged_root / relative
        destination.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        descriptor = os.open(
            destination,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL,
            0o600,
        )
        try:
            with os.fdopen(descriptor, "wb", closefd=False) as stream:
                stream.write(source_raw)
                stream.flush()
                os.fsync(stream.fileno())
        finally:
            os.close(descriptor)
    binary = Path(_VERIFIER_TEMP_ROOT) / "sensor-evidence-verifier"
    try:
        subprocess.run(
            [
                go_path,
                "build",
                "-trimpath",
                "-buildvcs=false",
                "-mod=readonly",
                "-o",
                os.fspath(binary),
                "./cmd/sensor-evidence-verifier",
            ],
            cwd=staged_root,
            env=environment,
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=120,
        )
    except EvidenceError:
        raise
    except (OSError, subprocess.SubprocessError) as error:
        detail = ""
        if isinstance(error, subprocess.CalledProcessError) and error.stderr:
            detail = f": {error.stderr.decode(errors='replace') if isinstance(error.stderr, bytes) else error.stderr}"
        raise EvidenceError(f"cannot build exact sensor evidence verifier{detail}") from error
    os.chmod(binary, 0o500)
    binary_identity, _ = executable_identity(binary, "built sensor evidence verifier")
    tooling = {
        "source_key": source_key,
        "binary_path": os.fspath(binary),
        "source_commit": source_commit,
        **source_identity,
        **go_identity,
        "verifier_binary_sha256": binary_identity["content_sha256"],
        "verifier_binary_identity_sha256": binary_identity["identity_sha256"],
    }
    tooling["tooling_corpus_sha256"] = canonical_json_sha256(
        {key: value for key, value in tooling.items() if key not in {"binary_path", "source_key"}}
    )
    _VERIFIER_CACHE.clear()
    _VERIFIER_CACHE.update(tooling)
    return dict(tooling)


def run_sensor_verifier(
    request: dict[str, Any], source_commit: str
) -> tuple[dict[str, Any], dict[str, str]]:
    tooling = verifier_tooling(source_commit)
    before_sha, _ = exact_source_file(
        Path(tooling["binary_path"]), "built sensor evidence verifier"
    )
    if before_sha != tooling["verifier_binary_sha256"]:
        raise EvidenceError("built sensor evidence verifier identity changed before execution")
    try:
        result = subprocess.run(
            [tooling["binary_path"]],
            input=json.dumps(request, sort_keys=True, separators=(",", ":")).encode("utf-8"),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
            timeout=30,
        )
    except (OSError, subprocess.SubprocessError) as error:
        raise EvidenceError(f"cannot execute sensor evidence verifier: {error}") from error
    after_sha, _ = exact_source_file(
        Path(tooling["binary_path"]), "built sensor evidence verifier"
    )
    if after_sha != before_sha:
        raise EvidenceError("built sensor evidence verifier changed during execution")
    if result.returncode != 0:
        message = result.stderr.decode("utf-8", errors="replace").strip()
        raise EvidenceError(f"signed sensor bundle verification failed: {message}")
    try:
        response = json.loads(result.stdout, object_pairs_hook=reject_duplicate_pairs)
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise EvidenceError(f"sensor evidence verifier returned invalid JSON: {error}") from error
    root = exact_fields(
        response,
        {"verified", "go_version", "goos", "goarch", "bundles"},
        "sensor verifier response",
    )
    if (
        root["verified"] is not True
        or root["go_version"] != EXACT_GO_VERSION
        or root["goos"] != tooling["goos"]
        or root["goarch"] != tooling["goarch"]
    ):
        raise EvidenceError("sensor evidence verifier did not use the exact approved Go version")
    return root, tooling


def decode_signed_sensor_payload(envelope: dict[str, Any], label: str) -> dict[str, Any]:
    encoded = string(envelope["signed_payload"], f"{label} signed payload", MAX_CAPTURE_BYTES)
    try:
        raw = base64.b64decode(encoded, validate=True)
    except (ValueError, base64.binascii.Error) as error:
        raise EvidenceError(f"{label} signed payload is invalid base64") from error
    if base64.b64encode(raw).decode("ascii") != encoded:
        raise EvidenceError(f"{label} signed payload is not canonical base64")
    try:
        payload = json.loads(raw, object_pairs_hook=reject_duplicate_pairs)
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise EvidenceError(f"{label} signed payload is invalid JSON: {error}") from error
    return exact_fields(payload, SENSOR_PAYLOAD_FIELDS, f"{label} signed payload")


def normalize_proof(value: Any, label: str) -> dict[str, str]:
    proof = exact_fields(value, EVIDENCE_PROOF_FIELDS, label)
    if proof["version"] != "1":
        raise EvidenceError(f"{label} version is unsupported")
    key_id = bounded_id(proof["key_id"], f"{label} key ID")
    signature = string(proof["signature"], f"{label} signature", 86)
    if not re.fullmatch(r"[A-Za-z0-9_-]{86}", signature):
        raise EvidenceError(f"{label} signature encoding is invalid")
    return {"version": "1", "key_id": key_id, "signature": signature}


def validate_signed_bundles(value: Any, run: dict[str, Any]) -> dict[str, Any]:
    root = exact_fields(value, SIGNED_ROOT_FIELDS, "signed sensor bundle capture")
    exact_int(root["schema_version"], 1, "signed sensor bundle capture schema version")
    if root["capture_type"] != "macos_sensor_signed_bundles_v1":
        raise EvidenceError("signed sensor bundle capture contract is invalid")
    source_commit = string(root["source_commit"], "signed bundle source commit", 40)
    if not SOURCE_COMMIT.fullmatch(source_commit):
        raise EvidenceError("signed bundle source commit is invalid")
    app_id = bounded_id(root["app_id"], "private production App ID")

    raw_jwks = root["jwks_captures"]
    if not isinstance(raw_jwks, list) or not 1 <= len(raw_jwks) <= EXPECTED_SIGNED_BUNDLES:
        raise EvidenceError("signed sensor bundle capture has an invalid JWKS capture count")
    jwks_by_capture: dict[str, dict[str, Any]] = {}
    jwks_digests: set[str] = set()
    for index, raw_capture in enumerate(raw_jwks, start=1):
        label = f"sensor JWKS capture {index}"
        capture = exact_fields(raw_capture, JWKS_CAPTURE_FIELDS, label)
        capture_id = canonical_uuid(capture["capture_id"], f"{label} ID")
        add_unique(set(jwks_by_capture), capture_id, "JWKS capture ID")
        if (
            capture["request_path"] != "/api/org/jwks"
            or capture["method"] != "GET"
            or exact_int(capture["response_status"], 200, f"{label} status") != 200
        ):
            raise EvidenceError(f"{label} is not an exact successful production JWKS GET")
        response = exact_fields(capture["response_body"], {"keys"}, f"{label} response")
        if not isinstance(response["keys"], list) or not response["keys"]:
            raise EvidenceError(f"{label} response has no signing keys")
        jwks_by_capture[capture_id] = response
        jwks_digests.add(canonical_json_sha256(response))
    if len(jwks_digests) != 1:
        raise EvidenceError("sensor JWKS changed during the bounded qualification run")
    jwks = next(iter(jwks_by_capture.values()))

    raw_bundles = root["bundle_captures"]
    if not isinstance(raw_bundles, list) or len(raw_bundles) != EXPECTED_SIGNED_BUNDLES:
        raise EvidenceError("signed sensor bundle matrix must contain exactly ten captures")
    request_bundles: list[dict[str, Any]] = []
    payloads_by_key: dict[tuple[int, str], dict[str, Any]] = {}
    expected_matrix = [
        (profile_index, phase)
        for profile_index in range(1, EXPECTED_PROFILE_COUNT + 1)
        for phase in EXPECTED_PHASES
    ]
    capture_ids = set(jwks_by_capture)
    profiles = {profile["profile_index"]: profile for profile in run["profiles"]}
    for index, (raw_capture, expected_key) in enumerate(
        zip(raw_bundles, expected_matrix), start=1
    ):
        label = f"signed sensor bundle capture {index}"
        capture = exact_fields(raw_capture, BUNDLE_CAPTURE_FIELDS, label)
        capture_id = canonical_uuid(capture["capture_id"], f"{label} ID")
        add_unique(capture_ids, capture_id, "signed bundle/JWKS capture ID")
        profile_index = positive_int(capture["profile_index"], f"{label} profile", 2)
        phase = string(capture["phase"], f"{label} phase", 32)
        if (profile_index, phase) != expected_key:
            raise EvidenceError("signed sensor bundle matrix is incomplete or unordered")
        jwks_capture_id = canonical_uuid(
            capture["jwks_capture_id"], f"{label} JWKS capture ID"
        )
        if jwks_capture_id not in jwks_by_capture:
            raise EvidenceError(f"{label} references an unknown JWKS capture")
        query = exact_fields(capture["query"], BUNDLE_QUERY_FIELDS, f"{label} query")
        if (
            capture["request_path"] != "/v1/sensor/bundle"
            or capture["method"] != "GET"
            or query["app_id"] != app_id
            or exact_int(capture["response_status"], 200, f"{label} status") != 200
        ):
            raise EvidenceError(f"{label} is not an exact successful sensor bundle GET")
        envelope = exact_fields(
            capture["response_body"], SIGNED_ENVELOPE_FIELDS, f"{label} response"
        )
        for field in SIGNED_ENVELOPE_FIELDS:
            string(envelope[field], f"{label} response {field}", MAX_CAPTURE_BYTES)
        if envelope["app_id"] != app_id:
            raise EvidenceError(f"{label} belongs to another App ID")
        payload = decode_signed_sensor_payload(envelope, label)
        payloads_by_key[expected_key] = payload
        request_bundles.append(
            {
                "profile_index": profile_index,
                "phase": phase,
                "device_id": profiles[profile_index]["device_id"],
                "envelope": envelope,
            }
        )

    verifier_response, tooling = run_sensor_verifier(
        {
            "jwks": jwks,
            "app_id": app_id,
            "tenant_id": run["tenant_id"],
            "bundles": request_bundles,
        },
        source_commit,
    )
    if tooling["source_commit"] != source_commit:
        raise EvidenceError(
            "signed bundle source commit differs from the exact importer/verifier checkout"
        )
    verified_rows = verifier_response["bundles"]
    if not isinstance(verified_rows, list) or len(verified_rows) != EXPECTED_SIGNED_BUNDLES:
        raise EvidenceError("sensor verifier returned an incomplete bundle matrix")

    verified_by_key: dict[tuple[int, str], dict[str, Any]] = {}
    sanitized_identities: list[dict[str, Any]] = []
    for index, (raw_verified, expected_key) in enumerate(
        zip(verified_rows, expected_matrix), start=1
    ):
        label = f"verified signed sensor bundle {index}"
        verified = exact_fields(
            raw_verified,
            {
                "profile_index",
                "phase",
                "device_id_sha256",
                "version",
                "policy_version",
                "bundle_version",
                "application_policy_version",
                "payload_sha256",
                "envelope_sha256",
                "managed_rules_sha256",
                "custom_rules_sha256",
                "application_policy_sha256",
                "evidence_proof",
                "evidence_proof_sha256",
            },
            label,
        )
        if (verified["profile_index"], verified["phase"]) != expected_key:
            raise EvidenceError("sensor verifier reordered or relabeled the bundle matrix")
        profile = profiles[expected_key[0]]
        if verified["device_id_sha256"] != sha256_text(profile["device_id"]):
            raise EvidenceError(f"{label} device identity differs")
        policy, bundle, application = strict_policy_identity(
            verified["policy_version"],
            verified["bundle_version"],
            verified["application_policy_version"],
            label,
        )
        run_identity = next(
            identity
            for identity in profile["policy_identities"]
            if identity["phase"] == expected_key[1]
        )
        if (policy, bundle, application) != (
            run_identity["policy_version"],
            run_identity["bundle_version"],
            run_identity["application_policy_version"],
        ):
            raise EvidenceError(f"{label} differs from the observed run identity")
        proof = normalize_proof(verified["evidence_proof"], f"{label} evidence proof")
        payload = payloads_by_key[expected_key]
        if normalize_proof(payload["evidence_proof"], f"{label} payload proof") != proof:
            raise EvidenceError(f"{label} verifier proof differs from the signed payload")
        for digest_field in (
            "payload_sha256",
            "envelope_sha256",
            "managed_rules_sha256",
            "custom_rules_sha256",
            "application_policy_sha256",
            "evidence_proof_sha256",
        ):
            sha256_value(verified[digest_field], f"{label} {digest_field}")
        if not isinstance(payload["managed_rules"], list) or not isinstance(
            payload["custom_rules"], list
        ):
            raise EvidenceError(f"{label} signed rule controls are invalid")
        managed_rule_pack_version = bounded_id(
            payload["managed_rule_pack_version"],
            f"{label} managed rule pack version",
        )
        row = {
            **verified,
            "evidence_proof": proof,
            "managed_rules": payload["managed_rules"],
            "custom_rules": payload["custom_rules"],
            "managed_rule_pack_version": managed_rule_pack_version,
            "application_policy": payload["application_policy"],
        }
        verified_by_key[expected_key] = row
        sanitized_identities.append(
            {
                key: verified[key]
                for key in (
                    "profile_index",
                    "phase",
                    "device_id_sha256",
                    "version",
                    "policy_version",
                    "bundle_version",
                    "application_policy_version",
                    "payload_sha256",
                    "envelope_sha256",
                    "managed_rules_sha256",
                    "custom_rules_sha256",
                    "application_policy_sha256",
                    "evidence_proof_sha256",
                )
            }
            | {
                "managed_rule_pack_version_sha256": sha256_text(
                    managed_rule_pack_version
                ),
                "managed_rule_count": len(payload["managed_rules"]),
                "custom_rule_count": len(payload["custom_rules"]),
            }
        )
    return {
        "source_commit": source_commit,
        "app_id": app_id,
        "app_id_sha256": sha256_text(app_id),
        "jwks_sha256": next(iter(jwks_digests)),
        "by_key": verified_by_key,
        "sanitized_identities": sanitized_identities,
        "signed_bundle_identities_sha256": canonical_json_sha256(sanitized_identities),
        "tooling": tooling,
    }


def validate_sensor_uploads(
    value: Any,
    run: dict[str, Any],
    signed_bundles: dict[str, Any],
) -> dict[str, dict[str, Any]]:
    root = exact_fields(value, SENSOR_ROOT_FIELDS, "sensor upload capture")
    exact_int(root["schema_version"], 1, "sensor upload capture schema version")
    if root["capture_type"] != "macos_sensor_uploads_v1":
        raise EvidenceError("sensor upload capture contract is invalid")
    uploads = root["uploads"]
    if not isinstance(uploads, list) or not uploads:
        raise EvidenceError("sensor upload capture must contain uploads")
    profiles = {item["profile_index"]: item for item in run["profiles"]}
    capture_ids = set(run["observation_ids"])
    events_by_id: dict[str, dict[str, Any]] = {}
    signed_phase_by_profile_identity = {
        (
            profile_index,
            row["policy_version"],
            row["bundle_version"],
        ): phase
        for (profile_index, phase), row in signed_bundles["by_key"].items()
    }
    for upload_index, raw_upload in enumerate(uploads, start=1):
        label = f"sensor upload {upload_index}"
        upload = exact_fields(raw_upload, SENSOR_UPLOAD_FIELDS, label)
        capture_id = canonical_uuid(upload["capture_id"], f"{label} capture ID")
        add_unique(capture_ids, capture_id, "capture observation ID")
        profile_index = positive_int(upload["profile_index"], f"{label} profile index", 2)
        profile = profiles.get(profile_index)
        if profile is None:
            raise EvidenceError(f"{label} names an unknown profile")
        if upload["request_path"] != "/v1/sensor/events" or upload["method"] != "POST":
            raise EvidenceError(f"{label} is not an observed sensor POST")
        request = exact_fields(upload["request_body"], SENSOR_REQUEST_FIELDS, f"{label} request")
        response = exact_fields(upload["response_body"], SENSOR_RESPONSE_FIELDS, f"{label} response")
        exact_int(request["schema_version"], 2, f"{label} request schema version")
        exact_int(response["schema_version"], 2, f"{label} response schema version")
        raw_events = request["events"]
        if not isinstance(raw_events, list) or not 1 <= len(raw_events) <= 100:
            raise EvidenceError(f"{label} event batch size is invalid")
        response_status = exact_int(upload["response_status"], 200, f"{label} response status")
        accepted = nonnegative_int(response["accepted"], f"{label} accepted count")
        rejected = nonnegative_int(response["rejected"], f"{label} rejected count")
        if response_status != 200 or accepted != len(raw_events) or rejected != 0:
            raise EvidenceError(f"{label} was not atomically accepted")
        for event_index, raw_event in enumerate(raw_events, start=1):
            event_label = f"{label} event {event_index}"
            if not isinstance(raw_event, dict):
                raise EvidenceError(f"{event_label} must be an object")
            extra = sorted(set(raw_event) - SENSOR_EVENT_FIELDS)
            if extra:
                raise EvidenceError(f"{event_label} contains unknown fields: {extra}")
            for required in ("id", "type", "domain", "timestamp", "tenant", "device_id", "verdict"):
                if required not in raw_event:
                    raise EvidenceError(f"{event_label} is missing {required}")
            event_id = canonical_uuid(raw_event["id"], f"{event_label} ID")
            if event_id in events_by_id:
                raise EvidenceError(f"duplicate uploaded sensor event ID: {event_id}")
            event_type = raw_event["type"]
            if event_type not in {"discovery", "allow", "block"}:
                raise EvidenceError(f"{event_label} type is invalid")
            expected_verdict = "block" if event_type == "block" else "allow"
            if raw_event["verdict"] != expected_verdict:
                raise EvidenceError(f"{event_label} verdict differs from type")
            string(raw_event["domain"], f"{event_label} domain", 253)
            timestamp(raw_event["timestamp"], f"{event_label} timestamp")
            if raw_event["tenant"] != run["tenant_id"] or raw_event["device_id"] != profile["device_id"]:
                raise EvidenceError(f"{event_label} tenant/device differs from the observed profile")
            policy_version = raw_event.get("policy_version", "")
            bundle_version = raw_event.get("bundle_version", "")
            if event_type == "discovery":
                if (
                    policy_version
                    or bundle_version
                    or raw_event.get("evidence_proof") is not None
                    or raw_event.get("rule_outcomes")
                    or raw_event.get("application_policy_version")
                ):
                    raise EvidenceError(f"{event_label} discovery unexpectedly claims signed policy")
                phase = None
            else:
                application_policy_version = raw_event.get(
                    "application_policy_version", ""
                )
                policy_version, bundle_version, application_policy_version = (
                    strict_policy_identity(
                        policy_version,
                        bundle_version,
                        application_policy_version,
                        event_label,
                    )
                )
                phase = signed_phase_by_profile_identity.get(
                    (profile_index, policy_version, bundle_version)
                )
                if phase is None:
                    raise EvidenceError(f"{event_label} lacks signed policy evidence")
                signed = signed_bundles["by_key"][(profile_index, phase)]
                proof = normalize_proof(
                    raw_event.get("evidence_proof"), f"{event_label} evidence proof"
                )
                if proof != signed["evidence_proof"]:
                    raise EvidenceError(
                        f"{event_label} evidence proof differs from the exact signed bundle"
                    )
                if application_policy_version != signed["application_policy_version"]:
                    raise EvidenceError(
                        f"{event_label} application identity differs from its signed bundle"
                    )
            rule_ids = raw_event.get("rule_ids", [])
            if not isinstance(rule_ids, list) or any(not isinstance(item, str) for item in rule_ids):
                raise EvidenceError(f"{event_label} rule IDs are invalid")
            event = dict(raw_event)
            event["profile_index"] = profile_index
            event["capture_id"] = capture_id
            event["policy_phase"] = phase
            events_by_id[event_id] = event
    if set(events_by_id) != run["planned_sensor_ids"]:
        missing = sorted(run["planned_sensor_ids"] - set(events_by_id))
        extra = sorted(set(events_by_id) - run["planned_sensor_ids"])
        raise EvidenceError(f"uploaded/planned sensor IDs differ: missing={missing}, extra={extra}")
    return events_by_id


def receipt_expected_action(receipt: dict[str, Any]) -> str:
    application = receipt["expected_application"]
    outcomes = receipt["expected_rule_outcomes"]
    # Rule outcomes are already required to be in the signed runtime
    # precedence order. The first matched rule determines the extension
    # action; a lower-priority block cannot rewrite a preceding monitor.
    blocked = application["disposition"] == "block" or (
        bool(outcomes) and outcomes[0]["outcome"] == "block"
    )
    return "block" if blocked else "allow"


def normalized_signed_controls(
    signed: dict[str, Any], label: str
) -> dict[str, dict[str, Any]]:
    controls: dict[str, dict[str, Any]] = {}
    for kind, raw_controls in (
        ("managed", signed["managed_rules"]),
        ("custom", signed["custom_rules"]),
    ):
        if not isinstance(raw_controls, list):
            raise EvidenceError(f"{label} signed {kind} inventory is invalid")
        for index, raw_control in enumerate(raw_controls, start=1):
            control_label = f"{label} signed {kind} control {index}"
            if not isinstance(raw_control, dict):
                raise EvidenceError(f"{control_label} is invalid")
            control_id = bounded_id(raw_control.get("id"), f"{control_label} ID")
            if control_id in controls:
                raise EvidenceError(f"{label} signed bundle repeats rule {control_id}")
            raw_version = raw_control.get("version")
            if isinstance(raw_version, bool) or not isinstance(raw_version, (str, int)):
                raise EvidenceError(f"{control_label} version is invalid")
            version = bounded_id(str(raw_version), f"{control_label} version")
            status = raw_control.get("status")
            configured = raw_control.get("configured_action")
            effective = raw_control.get("effective_action")
            if status not in {"active", "disabled"}:
                raise EvidenceError(f"{control_label} status is invalid")
            if configured not in {"monitor", "block"} or effective not in {
                "monitor",
                "block",
            }:
                raise EvidenceError(f"{control_label} action is invalid")
            raw_priority = raw_control.get("priority", 0)
            priority = nonnegative_int(raw_priority, f"{control_label} priority")
            if priority > 1_000_000_000:
                raise EvidenceError(f"{control_label} priority is unbounded")
            controls[control_id] = {
                "kind": kind,
                "version": version,
                "status": status,
                "configured_action": configured,
                "effective_action": effective,
                "priority": priority,
            }
    return controls


def validate_signed_rule_inventory(
    run: dict[str, Any], signed_bundles: dict[str, Any]
) -> dict[str, Any]:
    expected_inventory: dict[str, tuple[str, str]] | None = None
    for profile in run["profiles"]:
        counts: dict[str, int] = {}
        for receipt in profile["receipts"]:
            counts[receipt["taxonomy"]] = counts.get(receipt["taxonomy"], 0) + 1
        if counts != EXPECTED_MAIN_TAXONOMY_COUNTS:
            raise EvidenceError(
                f"profile {profile['profile_index']} main rule taxonomy inventory differs: "
                f"expected={EXPECTED_MAIN_TAXONOMY_COUNTS}, actual={counts}"
            )
        managed_positive = {
            receipt["rule_id"]
            for receipt in profile["receipts"]
            if receipt["taxonomy"] == "managed_positive"
        }
        managed_near = {
            receipt["rule_id"]
            for receipt in profile["receipts"]
            if receipt["taxonomy"] == "managed_near_miss"
        }
        custom_positive = {
            receipt["rule_id"]
            for receipt in profile["receipts"]
            if receipt["taxonomy"] == "custom_positive"
        }
        custom_near = {
            receipt["rule_id"]
            for receipt in profile["receipts"]
            if receipt["taxonomy"] == "custom_near_miss"
        }
        if (
            len(managed_positive) != 51
            or managed_positive != managed_near
            or len(custom_positive) != 7
            or custom_positive != custom_near
        ):
            raise EvidenceError(
                f"profile {profile['profile_index']} does not prove exact 51 managed and 7 custom target identities"
            )
        versions: dict[str, str] = {}
        for receipt in profile["receipts"] + profile["phase_receipts"]:
            for outcome in receipt["expected_rule_outcomes"]:
                previous = versions.setdefault(
                    outcome["rule_id"], outcome["rule_version"]
                )
                if previous != outcome["rule_version"]:
                    raise EvidenceError(
                        f"profile {profile['profile_index']} changes expected version for rule {outcome['rule_id']}"
                    )
        target_ids = managed_positive | custom_positive
        if not target_ids <= set(versions):
            raise EvidenceError(
                f"profile {profile['profile_index']} target rule versions are incomplete"
            )
        for receipt in profile["receipts"]:
            if (
                receipt["taxonomy"] in CUSTOM_TARGET_TAXONOMIES
                and receipt["rule_id"] not in custom_positive
            ):
                raise EvidenceError(
                    f"profile {profile['profile_index']} custom control target is outside the seven-rule inventory"
                )
        inventory = {
            rule_id: (
                "managed" if rule_id in managed_positive else "custom",
                versions[rule_id],
            )
            for rule_id in sorted(target_ids)
        }
        if expected_inventory is None:
            expected_inventory = inventory
        elif inventory != expected_inventory:
            raise EvidenceError("the two Chrome profiles use different signed rule inventories")
    if expected_inventory is None:
        raise EvidenceError("signed rule inventory is missing")

    managed_ids = {
        rule_id for rule_id, (kind, _) in expected_inventory.items() if kind == "managed"
    }
    custom_ids = {
        rule_id for rule_id, (kind, _) in expected_inventory.items() if kind == "custom"
    }
    pack_versions: set[str] = set()
    normalized_by_key: dict[tuple[int, str], dict[str, dict[str, Any]]] = {}
    for key, signed in signed_bundles["by_key"].items():
        label = f"profile {key[0]} {key[1]} signed bundle"
        controls = normalized_signed_controls(signed, label)
        actual_managed = {
            rule_id for rule_id, control in controls.items() if control["kind"] == "managed"
        }
        actual_custom = {
            rule_id for rule_id, control in controls.items() if control["kind"] == "custom"
        }
        if actual_managed != managed_ids or actual_custom != custom_ids:
            raise EvidenceError(
                f"{label} does not contain the exact 51 managed and 7 custom identities"
            )
        for rule_id, (kind, version) in expected_inventory.items():
            control = controls[rule_id]
            if control["kind"] != kind or control["version"] != version:
                raise EvidenceError(f"{label} identity/version differs for rule {rule_id}")
        pack_versions.add(signed["managed_rule_pack_version"])
        normalized_by_key[key] = controls
    if len(pack_versions) != 1:
        raise EvidenceError("managed rule pack changed during extension qualification")
    pack_version = next(iter(pack_versions))
    inventory_binding = {
        "managed_rule_pack_version_sha256": sha256_text(pack_version),
        "managed": [
            {"rule_id": rule_id, "rule_version": expected_inventory[rule_id][1]}
            for rule_id in sorted(managed_ids)
        ],
        "custom": [
            {"rule_id": rule_id, "rule_version": expected_inventory[rule_id][1]}
            for rule_id in sorted(custom_ids)
        ],
    }
    signed_bundles["managed_rule_pack_version_sha256"] = inventory_binding[
        "managed_rule_pack_version_sha256"
    ]
    signed_bundles["signed_rule_inventory_sha256"] = canonical_json_sha256(
        inventory_binding
    )
    return {
        "expected": expected_inventory,
        "controls_by_key": normalized_by_key,
    }


def validate_signed_rule_controls(
    receipt: dict[str, Any],
    controls: dict[str, dict[str, Any]],
    expected_inventory: dict[str, tuple[str, str]],
    label: str,
) -> None:
    target_kind: str | None = None
    if receipt["taxonomy"] in {"managed_positive", "managed_near_miss"}:
        target_kind = "managed"
    elif receipt["taxonomy"] in CUSTOM_TARGET_TAXONOMIES:
        target_kind = "custom"
    elif receipt["taxonomy"] == "rule_control":
        target = expected_inventory.get(receipt["rule_id"])
        target_kind = target[0] if target is not None else None
    if target_kind is not None:
        target = expected_inventory.get(receipt["rule_id"])
        control = controls.get(receipt["rule_id"])
        expected_status = (
            "disabled"
            if receipt["case_id"] == "phase-control-disabled-managed"
            else "active"
        )
        if (
            target is None
            or target[0] != target_kind
            or control is None
            or control["kind"] != target_kind
            or control["version"] != target[1]
            or control["status"] != expected_status
        ):
            raise EvidenceError(
                f"{label} target {receipt['rule_id']} lacks its exact signed {target_kind} control state/version"
            )
    precedence: list[tuple[int, int, str]] = []
    for outcome in receipt["expected_rule_outcomes"]:
        rule_id = outcome["rule_id"]
        control = controls.get(rule_id)
        if control is None:
            raise EvidenceError(f"{label} outcome {rule_id} is absent from its signed bundle")
        if control["status"] != "active":
            raise EvidenceError(f"{label} outcome {rule_id} is not active in its signed bundle")
        override_applied = control["configured_action"] != control["effective_action"]
        if (
            control["version"] != outcome["rule_version"]
            or control["configured_action"] != outcome["configured_action"]
            or control["effective_action"] != outcome["effective_action"]
            or override_applied != outcome["override_applied"]
        ):
            raise EvidenceError(
                f"{label} {control['kind']} outcome {rule_id} differs from its signed control"
            )
        precedence.append(
            (
                control["priority"],
                0 if outcome["effective_action"] == "block" else 1,
                rule_id,
            )
        )
    if precedence != sorted(precedence):
        raise EvidenceError(f"{label} rule outcomes are not in signed precedence order")
    if receipt["case_id"] == "phase-control-disabled-managed" and controls[
        receipt["rule_id"]
    ]["status"] != "disabled":
        raise EvidenceError(f"{label} disabled control is not disabled in its signed bundle")


def validate_browser_results(
    value: Any,
    run: dict[str, Any],
    sensor_events: dict[str, dict[str, Any]],
    signed_bundles: dict[str, Any],
) -> dict[str, Any]:
    root = exact_fields(value, BROWSER_ROOT_FIELDS, "Chrome execution witness capture")
    exact_int(root["schema_version"], 1, "Chrome execution witness schema version")
    if root["capture_type"] != "macos_extension_browser_results_v1":
        raise EvidenceError("Chrome execution witness contract is invalid")
    results = root["results"]
    if not isinstance(results, list) or len(results) != EXPECTED_BROWSER_RESULTS:
        raise EvidenceError(
            f"Chrome execution witness must contain exactly {EXPECTED_BROWSER_RESULTS} results"
        )
    expected_receipts = [
        run["receipts_by_observation"][receipt["observation_id"]]
        for profile in run["profiles"]
        for field in ("receipts", "phase_receipts")
        for receipt in profile[field]
    ]
    profiles = {profile["profile_index"]: profile for profile in run["profiles"]}
    rule_inventory = validate_signed_rule_inventory(run, signed_bundles)
    observation_ids = set(run["observation_ids"]) | set(run["planned_sensor_ids"]) | set(
        run["planned_usage_ids"]
    )
    case_tokens: set[str] = set()
    results_by_case_observation: dict[str, dict[str, Any]] = {}
    sanitized_witnesses: list[dict[str, Any]] = []
    for index, (raw_result, receipt) in enumerate(
        zip(results, expected_receipts), start=1
    ):
        label = f"Chrome execution witness {index}"
        result = exact_fields(raw_result, BROWSER_RESULT_FIELDS, label)
        observation_id = canonical_uuid(result["observation_id"], f"{label} observation ID")
        add_unique(observation_ids, observation_id, "production observation ID")
        profile_index = positive_int(result["profile_index"], f"{label} profile", 2)
        profile = profiles[profile_index]
        case_observation_id = canonical_uuid(
            result["case_observation_id"], f"{label} case observation ID"
        )
        if run["receipts_by_observation"].get(case_observation_id) != receipt:
            raise EvidenceError(f"{label} is not bound to the exact ordered run case")
        if (
            profile_index != receipt["profile_index"]
            or result["case_id"] != receipt["case_id"]
            or result["input_sha256"] != receipt["input_sha256"]
        ):
            raise EvidenceError(f"{label} case/profile/input differs from the run")
        case_token = canonical_uuid(result["case_token"], f"{label} case token")
        add_unique(case_tokens, case_token, "Chrome case token")
        if result["browser_name"] != "Google Chrome":
            raise EvidenceError(f"{label} was not observed in Google Chrome")
        if (
            result["browser_profile_identity"] != profile["profile_identity"]
            or result["extension_id"] != profile["extension_id"]
            or result["extension_version"] != run["extension_version"]
        ):
            raise EvidenceError(f"{label} browser profile/extension identity differs")
        host = canonical_host(result["controlled_host"], f"{label} controlled host")
        path = controlled_path(result["controlled_path"], case_token, f"{label} path")
        started = timestamp(result["started_at"], f"{label} start")
        completed = timestamp(result["completed_at"], f"{label} completion")
        if completed < started or completed - started > dt.timedelta(minutes=2):
            raise EvidenceError(f"{label} execution window is invalid")
        expected_action = receipt_expected_action(receipt)
        if result["observed_action"] != expected_action:
            raise EvidenceError(f"{label} Chrome action differs from the case oracle")
        if result["chrome_outcome_observed"] is not True:
            raise EvidenceError(f"{label} lacks an independent Chrome outcome")
        if expected_action == "block":
            if (
                result["result"] != "extension_intercepted"
                or result["block_surface"]
                not in {"submission_intercepted", "navigation_block_overlay"}
                or exact_int(result["response_status"], 0, f"{label} response status") != 0
            ):
                raise EvidenceError(f"{label} lacks the exact extension block witness")
        elif (
            result["result"] != "controlled_response_completed"
            or result["block_surface"] != "none"
            or exact_int(result["response_status"], 200, f"{label} response status") != 200
        ):
            raise EvidenceError(f"{label} lacks the exact controlled allow witness")
        raw_events = [sensor_events[event_id] for event_id in receipt["sensor_event_ids"]]
        if any(event["profile_index"] != profile_index for event in raw_events):
            raise EvidenceError(f"{label} sensor evidence belongs to another profile")
        if {canonical_host(event["domain"], f"{label} sensor domain") for event in raw_events} != {
            host
        }:
            raise EvidenceError(f"{label} sensor evidence belongs to another controlled host")
        for event in raw_events:
            event_time = timestamp(event["timestamp"], f"{label} sensor timestamp")
            if not started - dt.timedelta(seconds=5) <= event_time <= completed + dt.timedelta(
                seconds=30
            ):
                raise EvidenceError(f"{label} sensor event is outside the execution window")
        if expected_action == "block":
            policy_events = [event for event in raw_events if event["type"] == "block"]
            if len(policy_events) != 1 or (
                policy_events[0].get("host") != host
                or policy_events[0].get("path") != path
            ):
                raise EvidenceError(f"{label} block sensor context differs from Chrome")
        phase_key = (profile_index, receipt["policy_phase"])
        validate_signed_rule_controls(
            receipt,
            rule_inventory["controls_by_key"][phase_key],
            rule_inventory["expected"],
            label,
        )
        normalized = {
            **result,
            "observation_id": observation_id,
            "case_observation_id": case_observation_id,
            "case_token": case_token,
            "controlled_host": host,
            "controlled_path": path,
            "started": started,
            "completed": completed,
        }
        results_by_case_observation[case_observation_id] = normalized
        sanitized_witnesses.append(
            {
                "profile_index": profile_index,
                "case_id": receipt["case_id"],
                "case_observation_id_sha256": sha256_text(case_observation_id),
                "browser_observation_id_sha256": sha256_text(observation_id),
                "case_token_sha256": sha256_text(case_token),
                "input_sha256": receipt["input_sha256"],
                "controlled_host_sha256": sha256_text(host),
                "controlled_path_sha256": sha256_text(path),
                "observed_action": expected_action,
                "result": result["result"],
                "block_surface": result["block_surface"],
                "response_status": result["response_status"],
            }
        )
    return {
        "by_case_observation": results_by_case_observation,
        "sanitized_witnesses": sanitized_witnesses,
        "browser_witness_corpus_sha256": canonical_json_sha256(sanitized_witnesses),
    }


def validate_usage_uploads(
    value: Any,
    run: dict[str, Any],
    signed_bundles: dict[str, Any],
    browser_results: dict[str, Any],
) -> dict[str, Any]:
    root = exact_fields(value, USAGE_ROOT_FIELDS, "extension usage upload capture")
    exact_int(root["schema_version"], 1, "extension usage upload schema version")
    if root["capture_type"] != "macos_extension_usage_uploads_v1":
        raise EvidenceError("extension usage upload capture contract is invalid")
    uploads = root["uploads"]
    if not isinstance(uploads, list) or len(uploads) != EXPECTED_USAGE_UPLOADS:
        raise EvidenceError(
            f"extension usage capture must contain exactly {EXPECTED_USAGE_UPLOADS} uploads"
        )
    receipts_by_usage = {
        receipt["usage_request_id"]: receipt
        for receipt in run["receipts_by_observation"].values()
        if receipt["usage_request_id"] is not None
    }
    profiles = {profile["profile_index"]: profile for profile in run["profiles"]}
    capture_ids = set(run["observation_ids"]) | set(run["planned_sensor_ids"])
    uploads_by_request: dict[str, dict[str, Any]] = {}
    sanitized_uploads: list[dict[str, Any]] = []
    for index, raw_upload in enumerate(uploads, start=1):
        label = f"extension usage upload {index}"
        upload = exact_fields(raw_upload, USAGE_UPLOAD_FIELDS, label)
        capture_id = canonical_uuid(upload["capture_id"], f"{label} capture ID")
        add_unique(capture_ids, capture_id, "production capture ID")
        profile_index = positive_int(upload["profile_index"], f"{label} profile", 2)
        profile = profiles[profile_index]
        if upload["request_path"] != "/api/client/usage" or upload["method"] != "POST":
            raise EvidenceError(f"{label} is not an exact client usage POST")
        request = upload["request_body"]
        if not isinstance(request, dict):
            raise EvidenceError(f"{label} request must be an object")
        expected_fields = USAGE_BASE_FIELDS
        if set(request) == USAGE_BASE_FIELDS | USAGE_APPLICATION_FIELDS:
            expected_fields = USAGE_BASE_FIELDS | USAGE_APPLICATION_FIELDS
        exact_fields(request, expected_fields, f"{label} request")
        exact_int(request["usage_schema_version"], 2, f"{label} usage schema")
        request_id = canonical_uuid(request["request_id"], f"{label} request ID")
        if request_id in uploads_by_request:
            raise EvidenceError(f"duplicate extension usage request ID: {request_id}")
        receipt = receipts_by_usage.get(request_id)
        if receipt is None or receipt["profile_index"] != profile_index:
            raise EvidenceError(f"{label} is not planned for the exact profile")
        browser = browser_results["by_case_observation"][receipt["observation_id"]]
        if (
            request["device_id"] != profile["device_id"]
            or request["app_id"] != signed_bundles["app_id"]
            or request["source"] != "extension"
            or request["version"] != run["extension_version"]
        ):
            raise EvidenceError(f"{label} enrollment/source/version identity differs")
        for field in ("hostname", "username", "model", "detection"):
            string(request[field], f"{label} {field}", 512, allow_empty=True)
        host = canonical_host(request["host"], f"{label} host")
        provider = canonical_host(request["provider"], f"{label} provider")
        if host != browser["controlled_host"] or provider != host:
            raise EvidenceError(f"{label} host/provider differs from the Chrome witness")
        if request["path"] != browser["controlled_path"]:
            raise EvidenceError(f"{label} path differs from the Chrome case token")
        for field in (
            "status_code",
            "duration_ms",
            "input_tokens",
            "output_tokens",
            "total_tokens",
        ):
            nonnegative_int(request[field], f"{label} {field}")
        if request["status_code"] != 200 or request["streaming"] not in {True, False}:
            raise EvidenceError(f"{label} usage result is not a successful controlled response")
        if request["total_tokens"] != request["input_tokens"] + request["output_tokens"]:
            raise EvidenceError(f"{label} token totals differ")
        signed = signed_bundles["by_key"][(profile_index, receipt["policy_phase"])]
        if (
            request["policy_version"] != signed["policy_version"]
            or request["bundle_version"] != signed["bundle_version"]
            or normalize_proof(request["evidence_proof"], f"{label} evidence proof")
            != signed["evidence_proof"]
            or request["matched_rules"] != receipt["expected_matched_rule_ids"]
            or request["rule_outcomes"] != receipt["expected_rule_outcomes"]
        ):
            raise EvidenceError(f"{label} signed rule evidence differs from the exact case")
        expected_application = receipt["expected_application"]
        usage_application_reported = expected_application["disposition"] in {
            "monitor",
            "block",
        }
        if usage_application_reported:
            observed = {
                "application_policy_version": request["application_policy_version"],
                "service_id": request["application_id"],
                "intent": request["application_intent"],
                "disposition": request["application_disposition"],
                "reason_code": request["application_reason"],
            }
            if observed != expected_application:
                raise EvidenceError(f"{label} application evidence differs from the case")
        elif set(request) != USAGE_BASE_FIELDS:
            raise EvidenceError(f"{label} unexpectedly carries application evidence")
        expected_verdict = (
            "monitor"
            if expected_application["disposition"] == "monitor"
            or any(
                outcome["outcome"] == "monitor"
                for outcome in receipt["expected_rule_outcomes"]
            )
            else "allow"
        )
        if request["verdict"] != expected_verdict:
            raise EvidenceError(f"{label} verdict differs from the exact case")
        response = exact_fields(upload["response_body"], USAGE_RESPONSE_FIELDS, f"{label} response")
        if (
            exact_int(upload["response_status"], 200, f"{label} response status") != 200
            or response["ok"] is not True
            or response["audit_persisted"] is not True
            or response["request_id"] != request_id
        ):
            raise EvidenceError(f"{label} was not exactly accepted and durably audited")
        uploads_by_request[request_id] = {
            "capture_id": capture_id,
            "profile_index": profile_index,
            "request": request,
        }
        sanitized_uploads.append(
            {
                "profile_index": profile_index,
                "request_id_sha256": sha256_text(request_id),
                "capture_id_sha256": sha256_text(capture_id),
                "case_observation_id_sha256": sha256_text(receipt["observation_id"]),
                "host_sha256": sha256_text(host),
                "path_sha256": sha256_text(request["path"]),
                "policy_version": signed["policy_version"],
                "bundle_version": signed["bundle_version"],
                "verdict": expected_verdict,
            }
        )
    if set(uploads_by_request) != run["planned_usage_ids"]:
        raise EvidenceError("captured/planned extension usage request IDs differ")
    return {
        "by_request": uploads_by_request,
        "sanitized_uploads": sanitized_uploads,
        "usage_upload_corpus_sha256": canonical_json_sha256(sanitized_uploads),
    }


def validate_upstream_hits(
    value: Any,
    run: dict[str, Any],
    browser_results: dict[str, Any],
    expected_destination_sha256: str,
) -> dict[str, Any]:
    root = exact_fields(value, UPSTREAM_ROOT_FIELDS, "controlled upstream capture")
    exact_int(root["schema_version"], 1, "controlled upstream schema version")
    if root["capture_type"] != "macos_extension_upstream_hits_v1":
        raise EvidenceError("controlled upstream capture contract is invalid")
    query_id = canonical_uuid(root["query_id"], "controlled upstream query ID")
    if root["query_complete"] is not True:
        raise EvidenceError("controlled upstream query is not complete")
    window_start = timestamp(root["window_start"], "controlled upstream window start")
    window_end = timestamp(root["window_end"], "controlled upstream window end")
    if (
        window_start >= window_end
        or window_end - window_start > dt.timedelta(hours=2)
    ):
        raise EvidenceError("controlled upstream capture window must be bounded to two hours")
    approved_destination = sha256_value(
        expected_destination_sha256, "approved controlled upstream destination"
    )
    destination = exact_fields(
        root["destination"],
        UPSTREAM_DESTINATION_FIELDS,
        "controlled upstream destination",
    )
    destination_descriptor = {
        "destination_id": bounded_id(
            destination["destination_id"], "controlled upstream destination ID"
        ),
        "scheme": destination["scheme"],
        "host": canonical_host(destination["host"], "controlled upstream destination host"),
        "port": exact_int(destination["port"], 443, "controlled upstream destination port"),
        "path_prefix": string(
            destination["path_prefix"], "controlled upstream destination path prefix", 128
        ),
    }
    if (
        destination_descriptor["scheme"] != "https"
        or destination_descriptor["path_prefix"] != CONTROLLED_PATH_PREFIX
    ):
        raise EvidenceError("controlled upstream destination is not the approved HTTPS fixture shape")
    derived_destination_sha256 = canonical_json_sha256(destination_descriptor)
    if (
        sha256_value(
            destination["identity_sha256"], "controlled upstream destination identity"
        )
        != derived_destination_sha256
        or derived_destination_sha256 != approved_destination
    ):
        raise EvidenceError("controlled upstream destination is not the externally approved identity")

    ordered_browsers = list(browser_results["by_case_observation"].values())
    if any(
        browser["controlled_host"] != destination_descriptor["host"]
        or not browser["controlled_path"].startswith(destination_descriptor["path_prefix"])
        for browser in ordered_browsers
    ):
        raise EvidenceError("Chrome witnesses target a foreign controlled-upstream destination")
    if any(
        not window_start <= browser["started"] <= browser["completed"] <= window_end
        for browser in ordered_browsers
    ):
        raise EvidenceError("a Chrome execution falls outside the complete upstream query window")

    candidates = root["candidates"]
    if not isinstance(candidates, list) or len(candidates) != EXPECTED_BROWSER_RESULTS:
        raise EvidenceError(
            f"controlled upstream query must name exactly {EXPECTED_BROWSER_RESULTS} candidates"
        )
    candidate_browser_ids: set[str] = set()
    sanitized_candidates: list[dict[str, Any]] = []
    for index, (raw_candidate, browser) in enumerate(
        zip(candidates, ordered_browsers), start=1
    ):
        label = f"controlled upstream candidate {index}"
        candidate = exact_fields(raw_candidate, UPSTREAM_CANDIDATE_FIELDS, label)
        profile_index = positive_int(candidate["profile_index"], f"{label} profile", 2)
        case_observation_id = canonical_uuid(
            candidate["case_observation_id"], f"{label} case observation ID"
        )
        browser_observation_id = canonical_uuid(
            candidate["browser_observation_id"], f"{label} browser observation ID"
        )
        case_token = canonical_uuid(candidate["case_token"], f"{label} case token")
        expected_hits = 1 if browser["observed_action"] == "allow" else 0
        if (
            profile_index != browser["profile_index"]
            or case_observation_id != browser["case_observation_id"]
            or browser_observation_id != browser["observation_id"]
            or case_token != browser["case_token"]
            or exact_int(candidate["expected_hits"], expected_hits, f"{label} hit oracle")
            != expected_hits
        ):
            raise EvidenceError(f"{label} differs from the exact ordered Chrome candidate")
        add_unique(
            candidate_browser_ids,
            browser_observation_id,
            "controlled upstream candidate browser observation ID",
        )
        sanitized_candidates.append(
            {
                "profile_index": profile_index,
                "case_observation_id_sha256": sha256_text(case_observation_id),
                "browser_observation_id_sha256": sha256_text(browser_observation_id),
                "case_token_sha256": sha256_text(case_token),
                "expected_hits": expected_hits,
            }
        )
    hits = root["hits"]
    if not isinstance(hits, list) or len(hits) != EXPECTED_USAGE_UPLOADS:
        raise EvidenceError(
            f"controlled upstream capture must contain exactly {EXPECTED_USAGE_UPLOADS} hits"
        )
    browser_by_token = {
        result["case_token"]: result
        for result in browser_results["by_case_observation"].values()
    }
    hit_ids: set[str] = set()
    hit_by_browser_observation: dict[str, dict[str, Any]] = {}
    sanitized_hits: list[dict[str, Any]] = []
    for index, raw_hit in enumerate(hits, start=1):
        label = f"controlled upstream hit {index}"
        hit = exact_fields(raw_hit, UPSTREAM_HIT_FIELDS, label)
        hit_id = canonical_uuid(hit["hit_id"], f"{label} ID")
        add_unique(hit_ids, hit_id, "controlled upstream hit ID")
        case_token = canonical_uuid(hit["case_token"], f"{label} case token")
        browser = browser_by_token.get(case_token)
        if browser is None:
            raise EvidenceError(f"{label} does not belong to a Chrome case")
        if browser["observed_action"] != "allow":
            raise EvidenceError(f"{label} exists for an extension-blocked case")
        profile_index = positive_int(hit["profile_index"], f"{label} profile", 2)
        case_observation_id = canonical_uuid(
            hit["case_observation_id"], f"{label} case observation ID"
        )
        browser_observation_id = canonical_uuid(
            hit["browser_observation_id"], f"{label} browser observation ID"
        )
        if (
            profile_index != browser["profile_index"]
            or case_observation_id != browser["case_observation_id"]
            or browser_observation_id != browser["observation_id"]
            or hit["method"] != "POST"
            or canonical_host(hit["host"], f"{label} host")
            != browser["controlled_host"]
            or hit["path"] != browser["controlled_path"]
            or sha256_value(hit["destination_sha256"], f"{label} destination")
            != approved_destination
            or hit["request_input_sha256"] != browser["input_sha256"]
            or exact_int(hit["response_status"], 200, f"{label} response status") != 200
        ):
            raise EvidenceError(f"{label} differs from its exact Chrome case")
        observed_at = timestamp(hit["timestamp"], f"{label} timestamp")
        if (
            not window_start <= observed_at <= window_end
            or not browser["started"] <= observed_at <= browser["completed"]
        ):
            raise EvidenceError(f"{label} is outside its complete capture/execution window")
        if browser_observation_id in hit_by_browser_observation:
            raise EvidenceError(f"duplicate upstream hit for Chrome observation {browser_observation_id}")
        hit_by_browser_observation[browser_observation_id] = hit
        sanitized_hits.append(
            {
                "profile_index": profile_index,
                "hit_id_sha256": sha256_text(hit_id),
                "case_observation_id_sha256": sha256_text(case_observation_id),
                "browser_observation_id_sha256": sha256_text(browser_observation_id),
                "case_token_sha256": sha256_text(case_token),
                "destination_sha256": approved_destination,
                "host_sha256": sha256_text(browser["controlled_host"]),
                "path_sha256": sha256_text(browser["controlled_path"]),
                "input_sha256": browser["input_sha256"],
            }
        )
    allowed_browser_ids = {
        result["observation_id"]
        for result in browser_results["by_case_observation"].values()
        if result["observed_action"] == "allow"
    }
    if set(hit_by_browser_observation) != allowed_browser_ids:
        raise EvidenceError(
            "controlled upstream hits are missing, duplicated, extra, or truncated"
        )
    candidate_corpus_sha256 = canonical_json_sha256(sanitized_candidates)
    query_corpus = {
        "query_id_sha256": sha256_text(query_id),
        "query_complete": True,
        "window_start": root["window_start"],
        "window_end": root["window_end"],
        "destination_sha256": approved_destination,
        "candidate_count": EXPECTED_BROWSER_RESULTS,
        "candidate_corpus_sha256": candidate_corpus_sha256,
        "one_hit_count": EXPECTED_USAGE_UPLOADS,
        "zero_hit_count": EXPECTED_BLOCKED_RESULTS,
    }
    return {
        "by_browser_observation": hit_by_browser_observation,
        "sanitized_hits": sanitized_hits,
        "upstream_hit_corpus_sha256": canonical_json_sha256(sanitized_hits),
        "upstream_query_id_sha256": sha256_text(query_id),
        "upstream_destination_sha256": approved_destination,
        "upstream_candidate_count": EXPECTED_BROWSER_RESULTS,
        "upstream_candidate_corpus_sha256": candidate_corpus_sha256,
        "upstream_zero_hit_count": EXPECTED_BLOCKED_RESULTS,
        "upstream_query_corpus_sha256": canonical_json_sha256(query_corpus),
    }


def validate_audit_pages(
    value: Any,
    run: dict[str, Any],
    sensor_events: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    root = exact_fields(value, PAGES_ROOT_FIELDS, "audit page capture")
    exact_int(root["schema_version"], 1, "audit page capture schema version")
    if root["capture_type"] != "macos_sensor_audit_pages_v1":
        raise EvidenceError("audit page capture contract is invalid")
    pages = root["pages"]
    if not isinstance(pages, list) or not pages:
        raise EvidenceError("audit page capture must contain pages")
    records_by_id: dict[str, dict[str, Any]] = {}
    expected_total: int | None = None
    page_size: int | None = None
    query_start: dt.datetime | None = None
    query_end: dt.datetime | None = None
    for expected_page, raw_page in enumerate(pages, start=1):
        label = f"audit page {expected_page}"
        page = exact_fields(raw_page, AUDIT_PAGE_FIELDS, label)
        if page["request_path"] != "/api/dashboard/decisions":
            raise EvidenceError(f"{label} request path is invalid")
        query = exact_fields(page["query"], AUDIT_QUERY_FIELDS, f"{label} query")
        response = exact_fields(page["response"], AUDIT_RESPONSE_FIELDS, f"{label} response")
        query_page = positive_int(query["page"], f"{label} query page")
        if query["tenant"] != run["tenant_id"] or query_page != expected_page:
            raise EvidenceError(f"{label} query tenant/page is invalid")
        current_size = positive_int(query["size"], f"{label} query size", 100)
        start = timestamp(query["from"], f"{label} query from")
        end = timestamp(query["to"], f"{label} query to")
        if start >= end:
            raise EvidenceError(f"{label} query window is invalid")
        if page_size is None:
            page_size, query_start, query_end = current_size, start, end
        elif (current_size, start, end) != (page_size, query_start, query_end):
            raise EvidenceError("audit pagination changed query snapshot parameters")
        response_page = positive_int(response["page"], f"{label} response page")
        response_size = positive_int(response["size"], f"{label} response size", 100)
        if response_page != expected_page or response_size != page_size:
            raise EvidenceError(f"{label} response pagination differs")
        total = nonnegative_int(response["total"], f"{label} total")
        if expected_total is None:
            expected_total = total
        elif total != expected_total:
            raise EvidenceError("audit pagination total changed")
        records = response["records"]
        if not isinstance(records, list):
            raise EvidenceError(f"{label} records must be a list")
        expected_count = min(page_size, max(0, expected_total - (expected_page - 1) * page_size))
        if len(records) != expected_count:
            raise EvidenceError(f"{label} is not a complete audit page")
        for record_index, raw_record in enumerate(records, start=1):
            record = required_fields(
                raw_record,
                {
                    "id",
                    "ts",
                    "tenant",
                    "auth_method",
                    "policy_version",
                    "catalog_version",
                    "detection_verdict",
                    "detection_rules_matched",
                    "verdict",
                    "verdict_source",
                },
                f"{label} record {record_index}",
            )
            record_id = string(record["id"], f"{label} record ID", 64)
            if record_id in records_by_id:
                raise EvidenceError(f"duplicate audit record ID: {record_id}")
            record_time = timestamp(record["ts"], f"{label} record timestamp")
            if not start <= record_time <= end:
                raise EvidenceError(f"{label} record is outside the exact audit query window")
            records_by_id[record_id] = record
    assert expected_total is not None and page_size is not None
    expected_pages = max(1, (expected_total + page_size - 1) // page_size)
    if len(pages) != expected_pages or len(records_by_id) != expected_total:
        raise EvidenceError("audit page capture is not the complete query result")
    assert query_start is not None and query_end is not None
    for event_id, event in sensor_events.items():
        event_time = timestamp(event["timestamp"], f"sensor event {event_id} timestamp")
        if not query_start <= event_time <= query_end:
            raise EvidenceError(f"sensor event {event_id} is outside the complete audit query window")
        record = records_by_id.get(event_id)
        if record is None:
            raise EvidenceError(f"sensor event {event_id} has no durable audit record")
        expected_policy = event.get("policy_version") or "sensor-v1"
        expected_bundle = event.get("bundle_version") or "sensor-v1"
        expected_rules = event.get("rule_ids", [])
        if (
            record["tenant"] != run["tenant_id"]
            or record["auth_method"] != "sensor-jwt"
            or record["policy_version"] != expected_policy
            or record["catalog_version"] != expected_bundle
            or record["detection_verdict"] != "unverified"
            or record["detection_rules_matched"] != expected_rules
            or record["verdict"] != "observe"
            or record["verdict_source"] != "sensor_unverified"
        ):
            raise EvidenceError(f"sensor event {event_id} durable audit record differs")
    return {
        "records": records_by_id,
        "window_start": query_start,
        "window_end": query_end,
    }


def validate_activity_pages(
    value: Any,
    run: dict[str, Any],
    audit_window: dict[str, Any],
) -> dict[str, dict[str, Any]]:
    root = exact_fields(value, PAGES_ROOT_FIELDS, "Activity page capture")
    exact_int(root["schema_version"], 1, "Activity page capture schema version")
    if root["capture_type"] != "macos_extension_activity_pages_v1":
        raise EvidenceError("Activity page capture contract is invalid")
    pages = root["pages"]
    if not isinstance(pages, list) or not pages:
        raise EvidenceError("Activity page capture must contain pages")
    events_by_id: dict[str, dict[str, Any]] = {}
    expected_offset = 0
    expected_matched: int | None = None
    page_limit: int | None = None
    snapshot_semantics: tuple[int, int, str] | None = None
    for page_index, raw_page in enumerate(pages, start=1):
        label = f"Activity page {page_index}"
        page = exact_fields(raw_page, ACTIVITY_PAGE_FIELDS, label)
        if page["request_path"] != "/api/admin/activity":
            raise EvidenceError(f"{label} request path is invalid")
        query = exact_fields(page["query"], ACTIVITY_QUERY_FIELDS, f"{label} query")
        response = required_fields(page["response"], ACTIVITY_RESPONSE_REQUIRED, f"{label} response")
        if query["tenant_id"] != run["tenant_id"] or query["source"] != "extension":
            raise EvidenceError(f"{label} query is not tenant-bound extension Activity")
        current_limit = positive_int(query["limit"], f"{label} limit", 500)
        if page_limit is None:
            page_limit = current_limit
        elif current_limit != page_limit:
            raise EvidenceError("Activity pagination changed its limit")
        current_offset = nonnegative_int(query["offset"], f"{label} offset")
        if current_offset != expected_offset:
            raise EvidenceError(f"{label} offset is not contiguous")
        matched = nonnegative_int(response["matched_total"], f"{label} matched total")
        if expected_matched is None:
            expected_matched = matched
        elif matched != expected_matched:
            raise EvidenceError("Activity pagination matched total changed")
        events = response["events"]
        response_total = nonnegative_int(response["total"], f"{label} response total")
        if not isinstance(events, list) or response_total != len(events):
            raise EvidenceError(f"{label} response total differs from events")
        expected_count = min(page_limit, max(0, expected_matched - expected_offset))
        if len(events) != expected_count:
            raise EvidenceError(f"{label} is not a complete Activity page")
        if response["history_scope"] != "current_gateway_process":
            raise EvidenceError(f"{label} is not production Activity")
        all_total = nonnegative_int(response["all_total"], f"{label} all total")
        buffer_limit = positive_int(response["buffer_limit"], f"{label} buffer limit", 1000)
        if all_total < expected_matched or all_total > buffer_limit:
            raise EvidenceError(f"{label} Activity totals exceed the bounded process buffer")
        filters = response["filters"]
        if not isinstance(filters, dict):
            raise EvidenceError(f"{label} Activity filters must be an object")
        sources = filters.get("sources")
        if (
            not isinstance(sources, list)
            or "extension" not in sources
            or any(not isinstance(source, str) for source in sources)
            or len(sources) != len(set(sources))
        ):
            raise EvidenceError(f"{label} Activity filters do not identify extension source")
        current_semantics = (all_total, buffer_limit, canonical_json_sha256(filters))
        if snapshot_semantics is None:
            snapshot_semantics = current_semantics
        elif current_semantics != snapshot_semantics:
            raise EvidenceError("Activity pagination response semantics changed")
        for event_index, raw_event in enumerate(events, start=1):
            event = required_fields(
                raw_event,
                {
                    "request_id",
                    "device_id",
                    "tenant_id",
                    "source",
                    "version",
                    "policy_version",
                    "bundle_version",
                    "verdict",
                    "timestamp",
                },
                f"{label} event {event_index}",
            )
            request_id = canonical_uuid(event["request_id"], f"{label} Activity request ID")
            if request_id in events_by_id:
                raise EvidenceError(f"duplicate Activity request ID: {request_id}")
            timestamp(event["timestamp"], f"{label} Activity timestamp")
            events_by_id[request_id] = event
        expected_offset += len(events)
    assert expected_matched is not None
    if expected_offset != expected_matched:
        raise EvidenceError("Activity page capture is not the complete filtered result")
    return events_by_id


def validate_activity_event(
    event: dict[str, Any],
    run: dict[str, Any],
    profile: dict[str, Any],
    identity: tuple[str, str],
    audit_window: dict[str, Any],
    label: str,
) -> None:
    if (
        event["tenant_id"] != run["tenant_id"]
        or event["source"] != "extension"
        or event["device_id"] != profile["device_id"]
        or event["version"] != run["extension_version"]
        or (event["policy_version"], event["bundle_version"]) != identity
        or event.get("evidence_trust") != "client_reported_policy_verified"
    ):
        raise EvidenceError(f"{label} Activity source/device/signed identity differs")
    activity_time = timestamp(event["timestamp"], f"{label} Activity timestamp")
    if not audit_window["window_start"] <= activity_time <= audit_window["window_end"]:
        raise EvidenceError(f"{label} Activity is outside the sensor audit capture window")
    if event.get("user_prompt", "") or event.get("ai_response", ""):
        raise EvidenceError(f"{label} Activity contains protected content")


def observed_application(value: dict[str, Any]) -> dict[str, Any]:
    return {
        "application_policy_version": value.get("application_policy_version", ""),
        "service_id": value.get("application_id", ""),
        "intent": value.get("application_intent", ""),
        "disposition": value.get("application_disposition", ""),
        "reason_code": value.get("application_reason", ""),
    }


def build_fragment(
    run: dict[str, Any],
    sensor_events: dict[str, dict[str, Any]],
    usage_uploads: dict[str, Any],
    activity_events: dict[str, dict[str, Any]],
    audit_window: dict[str, Any],
    browser_results: dict[str, Any],
    upstream_hits: dict[str, Any],
) -> tuple[dict[str, Any], dict[str, Any]]:
    output_profiles: list[dict[str, Any]] = []
    mapping_profiles: list[dict[str, Any]] = []
    used_activity_ids: set[str] = set()
    total_usage = 0
    total_sensor = 0
    total_upstream = 0
    execution_corpus: list[dict[str, Any]] = []
    exported_identity_hashes = {sha256_text(run["tenant_id"])}
    for profile in run["profiles"]:
        profile_index = profile["profile_index"]
        sensor_sequence = 0
        profile_usage = 0
        mapping_receipts: list[dict[str, Any]] = []
        decision_corpus: list[dict[str, Any]] = []
        output_sets: dict[str, list[dict[str, Any]]] = {}
        for field, prefix in (("receipts", "r"), ("phase_receipts", "f")):
            output_receipts: list[dict[str, Any]] = []
            for receipt_index, receipt in enumerate(profile[field], start=1):
                label = f"profile {profile_index} {field} {receipt_index}"
                browser = browser_results["by_case_observation"][
                    receipt["observation_id"]
                ]
                raw_events = [sensor_events[event_id] for event_id in receipt["sensor_event_ids"]]
                if any(event["profile_index"] != profile_index for event in raw_events):
                    raise EvidenceError(f"{label} mixes sensor events across profiles")
                domains = {event["domain"] for event in raw_events}
                if len(domains) != 1:
                    raise EvidenceError(f"{label} sensor events do not describe one probe")
                discovery_events = [event for event in raw_events if event["type"] == "discovery"]
                policy_events = [event for event in raw_events if event["type"] in {"allow", "block"}]
                if len(discovery_events) > 1 or len(policy_events) > 1:
                    raise EvidenceError(f"{label} has ambiguous sensor event types")
                if len(raw_events) == 2 and (len(discovery_events), len(policy_events)) != (1, 1):
                    raise EvidenceError(f"{label} two-event probe is not discovery plus policy")
                observed_action = "block" if policy_events and policy_events[0]["type"] == "block" else "allow"
                identity = profile["identity_by_phase"][receipt["policy_phase"]]
                if policy_events and (
                    policy_events[0].get("policy_version"),
                    policy_events[0].get("bundle_version"),
                ) != identity:
                    raise EvidenceError(f"{label} policy event belongs to another signed phase")

                expected_outcomes = receipt["expected_rule_outcomes"]
                expected_matched = receipt["expected_matched_rule_ids"]
                expected_sensor_rules = [
                    rule_id for rule_id in expected_matched if rule_id != "application-policy"
                ]
                expected_application = receipt["expected_application"]
                policy_event_required = bool(expected_outcomes) or any(
                    expected_application.values()
                )
                if policy_event_required and len(policy_events) != 1:
                    raise EvidenceError(
                        f"{label} rule/application evidence has no exact signed policy event"
                    )
                expected_block = receipt_expected_action(receipt) == "block"
                if observed_action != ("block" if expected_block else "allow"):
                    raise EvidenceError(f"{label} sensor action differs from rule/application evidence")
                if browser["observed_action"] != observed_action:
                    raise EvidenceError(f"{label} Chrome and sensor actions differ")
                if policy_events:
                    policy_event = policy_events[0]
                    if (
                        policy_event.get("rule_ids", []) != expected_sensor_rules
                        or policy_event.get("rule_outcomes", []) != expected_outcomes
                        or observed_application(policy_event) != expected_application
                    ):
                        raise EvidenceError(
                            f"{label} sensor rule/application evidence differs from the case"
                        )

                usage_id = receipt["usage_request_id"]
                usage_capture_id = None
                upstream_hit = None
                if observed_action == "block":
                    if usage_id is not None or not policy_events:
                        raise EvidenceError(f"{label} blocked probe has invalid usage correlation")
                    activity_id = policy_events[0]["id"]
                    activity = activity_events.get(activity_id)
                    if activity is None:
                        raise EvidenceError(f"{label} block has no exact extension Activity event")
                    validate_activity_event(
                        activity, run, profile, identity, audit_window, label
                    )
                    if activity["verdict"] != "block" or activity.get("status_code") != 403:
                        raise EvidenceError(f"{label} block Activity result differs")
                    if browser["observation_id"] in upstream_hits["by_browser_observation"]:
                        raise EvidenceError(f"{label} blocked Chrome case reached the upstream")
                else:
                    if usage_id is None:
                        raise EvidenceError(f"{label} allowed probe has no usage request UUID")
                    activity_id = usage_id
                    activity = activity_events.get(activity_id)
                    if activity is None:
                        raise EvidenceError(f"{label} usage request has no exact extension Activity event")
                    validate_activity_event(
                        activity, run, profile, identity, audit_window, label
                    )
                    expected_verdict = (
                        "monitor"
                        if expected_application["disposition"] == "monitor"
                        or any(outcome["outcome"] == "monitor" for outcome in expected_outcomes)
                        else "allow"
                    )
                    if activity["verdict"] != expected_verdict or activity.get("status_code") != 200:
                        raise EvidenceError(f"{label} allowed Activity verdict differs")
                    usage_capture = usage_uploads["by_request"].get(usage_id)
                    if usage_capture is None:
                        raise EvidenceError(f"{label} has no exact outbound usage capture")
                    usage_capture_id = usage_capture["capture_id"]
                    upstream_hit = upstream_hits["by_browser_observation"].get(
                        browser["observation_id"]
                    )
                    if upstream_hit is None:
                        raise EvidenceError(f"{label} allowed Chrome case has no upstream hit")
                    profile_usage += 1
                    total_upstream += 1
                activity_host = canonical_host(
                    activity.get("host", ""), f"{label} Activity host"
                )
                activity_provider = canonical_host(
                    activity.get("provider", ""), f"{label} Activity provider"
                )
                if (
                    activity_host != browser["controlled_host"]
                    or activity_provider != browser["controlled_host"]
                    or activity.get("path") != browser["controlled_path"]
                ):
                    raise EvidenceError(f"{label} Activity belongs to another controlled probe")
                activity_time = timestamp(
                    activity["timestamp"], f"{label} Activity correlation timestamp"
                )
                if not browser["started"] - dt.timedelta(
                    seconds=5
                ) <= activity_time <= browser["completed"] + dt.timedelta(seconds=30):
                    raise EvidenceError(f"{label} Activity is outside the Chrome execution window")
                expected_activity_application = (
                    EMPTY_APPLICATION
                    if expected_application["disposition"] == "allow"
                    else expected_application
                )
                if (
                    activity.get("matched_rules", []) != expected_matched
                    or activity.get("rule_outcomes", []) != expected_outcomes
                    or observed_application(activity) != expected_activity_application
                ):
                    raise EvidenceError(
                        f"{label} Activity rule/application evidence differs from the case"
                    )
                add_unique(used_activity_ids, activity_id, "receipt Activity request ID")
                decision_corpus.append(
                    {
                        "matched_rule_ids": expected_matched,
                        "rule_outcomes": expected_outcomes,
                        "application": expected_application,
                    }
                )
                execution_witness = {
                    "profile_index": profile_index,
                    "case_id": receipt["case_id"],
                    "case_observation_id_sha256": sha256_text(
                        receipt["observation_id"]
                    ),
                    "browser_observation_id_sha256": sha256_text(
                        browser["observation_id"]
                    ),
                    "case_token_sha256": sha256_text(browser["case_token"]),
                    "controlled_host_sha256": sha256_text(
                        browser["controlled_host"]
                    ),
                    "controlled_path_sha256": sha256_text(
                        browser["controlled_path"]
                    ),
                    "input_sha256": receipt["input_sha256"],
                    "observed_action": observed_action,
                    "browser_result": browser["result"],
                    "upstream_hits": 0 if upstream_hit is None else 1,
                    "usage_upload_verified": usage_capture_id is not None,
                    "activity_request_id_sha256": sha256_text(activity_id),
                }
                execution_corpus.append(execution_witness)

                sensor_aliases: list[str] = []
                sensor_mapping: list[dict[str, str]] = []
                for raw_sensor_id in receipt["sensor_event_ids"]:
                    sensor_sequence += 1
                    alias = f"ext-p{profile_index}-s{sensor_sequence:03d}"
                    sensor_aliases.append(alias)
                    sensor_mapping.append(
                        {
                            "evidence_id": alias,
                            "observed_sensor_event_id": raw_sensor_id,
                            "upload_capture_id": sensor_events[raw_sensor_id][
                                "capture_id"
                            ],
                        }
                    )
                evidence_id = (
                    f"ext-p{profile_index}-{prefix}{receipt_index:03d}"
                    if field == "receipts"
                    else f"ext-p{profile_index}-{prefix}{receipt_index:02d}"
                )
                output_receipts.append(
                    {
                        "profile_index": profile_index,
                        "evidence_id": evidence_id,
                        "case_id": receipt["case_id"],
                        "taxonomy": receipt["taxonomy"],
                        "rule_id": receipt["rule_id"],
                        "input_sha256": receipt["input_sha256"],
                        "observed_action": observed_action,
                        "policy_phase": receipt["policy_phase"],
                        "policy_version": identity[0],
                        "bundle_version": identity[1],
                        "activity_verified": True,
                        "usage_verified": observed_action != "block",
                        "sensor_verified": True,
                        "browser_execution_verified": True,
                        "upstream_verified": True,
                        "usage_request_id": usage_id,
                        "sensor_event_ids": sensor_aliases,
                    }
                )
                mapping_receipts.append(
                    {
                        "evidence_id": evidence_id,
                        "case_observation_id": receipt["observation_id"],
                        "activity_request_id": activity_id,
                        "browser_observation_id": browser["observation_id"],
                        "case_token": browser["case_token"],
                        "controlled_host": browser["controlled_host"],
                        "controlled_path": browser["controlled_path"],
                        "usage_upload_capture_id": usage_capture_id,
                        "upstream_hit_id": None
                        if upstream_hit is None
                        else upstream_hit["hit_id"],
                        "sensor_events": sensor_mapping,
                    }
                )
            output_sets[field] = output_receipts
        if sensor_sequence != EXPECTED_SENSOR_PER_PROFILE:
            raise EvidenceError(
                f"profile {profile_index} observed {sensor_sequence} sensor events, expected 192"
            )
        if profile_usage != EXPECTED_USAGE_PER_PROFILE:
            raise EvidenceError(
                f"profile {profile_index} observed {profile_usage} usage events, expected 85"
            )
        total_sensor += sensor_sequence
        total_usage += profile_usage
        profile_identity_hash = sha256_text(profile["profile_identity"])
        device_hash = sha256_text(profile["device_id"])
        add_unique(
            exported_identity_hashes,
            profile_identity_hash,
            "tenant/profile/device identity SHA-256",
        )
        add_unique(
            exported_identity_hashes,
            device_hash,
            "tenant/profile/device identity SHA-256",
        )
        output_profiles.append(
            {
                "profile_index": profile_index,
                "profile_identity_sha256": profile_identity_hash,
                "extension_device_id_sha256": device_hash,
                "installation_evidence_id": f"ext-p{profile_index}-install",
                "restart_evidence_id": f"ext-p{profile_index}-restart",
                "install_mode": "macos-ui",
                "restart_verified": True,
                "traffic_surface": "chrome_extension",
                "admin_activity_source": "extension",
                "decision_corpus_sha256": canonical_json_sha256(decision_corpus),
                "policy_identities": profile["policy_identities"],
                **output_sets,
            }
        )
        mapping_profiles.append(
            {
                "profile_index": profile_index,
                "profile_identity_sha256": profile_identity_hash,
                "extension_device_id_sha256": device_hash,
                "installation": {
                    "evidence_id": f"ext-p{profile_index}-install",
                    "observation_id": profile["installation_observation_id"],
                },
                "restart": {
                    "evidence_id": f"ext-p{profile_index}-restart",
                    "observation_id": profile["restart_observation_id"],
                },
                "receipts": mapping_receipts,
            }
        )
    if len(used_activity_ids) != total_usage + (EXPECTED_PROFILE_COUNT * 45):
        raise EvidenceError("receipt Activity correlations are not globally unique")
    if total_upstream != EXPECTED_USAGE_UPLOADS:
        raise EvidenceError(
            f"controlled upstream hits={total_upstream}, expected {EXPECTED_USAGE_UPLOADS}"
        )
    fragment = {
        "schema_version": 1,
        "evidence_type": "macos_production_extension_profiles_fragment_v1",
        "tenant_id_sha256": sha256_text(run["tenant_id"]),
        "extension_version": run["extension_version"],
        "extension_profile_count": EXPECTED_PROFILE_COUNT,
        "extension_policy_case_count": EXPECTED_PROFILE_COUNT
        * EXPECTED_RECEIPTS_PER_PROFILE,
        "extension_phase_case_count": EXPECTED_PROFILE_COUNT
        * EXPECTED_PHASE_RECEIPTS_PER_PROFILE,
        "extension_usage_event_count": total_usage,
        "extension_sensor_event_count": total_sensor,
        "extension_browser_result_count": EXPECTED_BROWSER_RESULTS,
        "extension_upstream_hit_count": total_upstream,
        "extension_independent_execution_verified": True,
        "extension_profiles": output_profiles,
    }
    fragment["extension_receipt_corpus_sha256"] = canonical_json_sha256(output_profiles)
    fragment["extension_execution_corpus_sha256"] = canonical_json_sha256(
        execution_corpus
    )
    private_mapping = {
        "schema_version": 1,
        "evidence_type": "macos_production_extension_private_mapping_v1",
        "tenant_id_sha256": fragment["tenant_id_sha256"],
        "extension_version": run["extension_version"],
        "profiles": mapping_profiles,
    }
    return fragment, private_mapping


def build_import_receipt(
    *,
    fragment: dict[str, Any],
    mapping: dict[str, Any],
    capture_digests: dict[str, str],
    signed_bundles: dict[str, Any],
    usage_uploads: dict[str, Any],
    browser_results: dict[str, Any],
    upstream_hits: dict[str, Any],
) -> dict[str, Any]:
    tooling = {
        key: value
        for key, value in signed_bundles["tooling"].items()
        if key not in {"binary_path", "source_key", "tooling_corpus_sha256"}
    }
    tooling_corpus_sha256 = canonical_json_sha256(tooling)
    ordered_capture_digests = {
        name: sha256_value(capture_digests[name], f"raw {name} digest")
        for name in sorted(EXPECTED_FILES)
    }
    receipt = {
        "schema_version": 1,
        "evidence_type": "macos_production_extension_import_receipt_v1",
        "source_commit": signed_bundles["source_commit"],
        "tenant_id_sha256": fragment["tenant_id_sha256"],
        "app_id_sha256": signed_bundles["app_id_sha256"],
        "extension_version": fragment["extension_version"],
        "raw_capture_sha256": ordered_capture_digests,
        "raw_capture_corpus_sha256": canonical_json_sha256(
            ordered_capture_digests
        ),
        "sanitized_fragment_sha256": sha256_bytes(encoded_output(fragment)),
        "private_mapping_sha256": sha256_bytes(encoded_output(mapping)),
        "jwks_sha256": signed_bundles["jwks_sha256"],
        "signed_bundle_identity_count": EXPECTED_SIGNED_BUNDLES,
        "signed_bundle_identities_sha256": signed_bundles[
            "signed_bundle_identities_sha256"
        ],
        "managed_rule_count": 51,
        "custom_rule_count": 7,
        "managed_rule_pack_version_sha256": signed_bundles[
            "managed_rule_pack_version_sha256"
        ],
        "signed_rule_inventory_sha256": signed_bundles[
            "signed_rule_inventory_sha256"
        ],
        "usage_upload_count": EXPECTED_USAGE_UPLOADS,
        "usage_upload_corpus_sha256": usage_uploads[
            "usage_upload_corpus_sha256"
        ],
        "browser_result_count": EXPECTED_BROWSER_RESULTS,
        "browser_witness_corpus_sha256": browser_results[
            "browser_witness_corpus_sha256"
        ],
        "upstream_hit_count": EXPECTED_USAGE_UPLOADS,
        "upstream_hit_corpus_sha256": upstream_hits[
            "upstream_hit_corpus_sha256"
        ],
        "upstream_query_id_sha256": upstream_hits["upstream_query_id_sha256"],
        "upstream_destination_sha256": upstream_hits[
            "upstream_destination_sha256"
        ],
        "upstream_candidate_count": upstream_hits["upstream_candidate_count"],
        "upstream_candidate_corpus_sha256": upstream_hits[
            "upstream_candidate_corpus_sha256"
        ],
        "upstream_zero_hit_count": upstream_hits["upstream_zero_hit_count"],
        "upstream_query_corpus_sha256": upstream_hits[
            "upstream_query_corpus_sha256"
        ],
        "extension_receipt_corpus_sha256": fragment[
            "extension_receipt_corpus_sha256"
        ],
        "extension_execution_corpus_sha256": fragment[
            "extension_execution_corpus_sha256"
        ],
        "independent_execution_verified": True,
        "importer_sha256": tooling["importer_sha256"],
        "verifier_source_sha256": tooling["verifier_source_sha256"],
        "verifier_dependencies_sha256": tooling[
            "verifier_dependencies_sha256"
        ],
        "protected_source_bindings_sha256": tooling[
            "protected_source_bindings_sha256"
        ],
        "verifier_binary_sha256": tooling["verifier_binary_sha256"],
        "verifier_binary_identity_sha256": tooling[
            "verifier_binary_identity_sha256"
        ],
        "go_mod_sha256": tooling["go_mod_sha256"],
        "go_sum_sha256": tooling["go_sum_sha256"],
        "go_bootstrap_executable_sha256": tooling[
            "go_bootstrap_executable_sha256"
        ],
        "go_bootstrap_identity_sha256": tooling[
            "go_bootstrap_identity_sha256"
        ],
        "go_executable_sha256": tooling["go_executable_sha256"],
        "go_executable_identity_sha256": tooling[
            "go_executable_identity_sha256"
        ],
        "go_environment_sha256": tooling["go_environment_sha256"],
        "go_version": tooling["go_version"],
        "goos": tooling["goos"],
        "goarch": tooling["goarch"],
        "tooling_corpus_sha256": tooling_corpus_sha256,
    }
    return receipt


def generate_with_capture_identity(
    capture_dir: Path,
    expected_upstream_destination_sha256: str,
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any], tuple[int, int]]:
    captures, capture_identity, capture_digests = load_capture_directory(capture_dir)
    run = validate_run(captures["run.json"])
    signed_bundles = validate_signed_bundles(captures["signed-bundles.json"], run)
    sensor_events = validate_sensor_uploads(
        captures["sensor-uploads.json"], run, signed_bundles
    )
    browser_results = validate_browser_results(
        captures["browser-results.json"], run, sensor_events, signed_bundles
    )
    usage_uploads = validate_usage_uploads(
        captures["usage-uploads.json"], run, signed_bundles, browser_results
    )
    upstream_hits = validate_upstream_hits(
        captures["upstream-hits.json"],
        run,
        browser_results,
        expected_upstream_destination_sha256,
    )
    audit_window = validate_audit_pages(captures["audit-pages.json"], run, sensor_events)
    activity_events = validate_activity_pages(
        captures["activity-pages.json"], run, audit_window
    )
    fragment, mapping = build_fragment(
        run,
        sensor_events,
        usage_uploads,
        activity_events,
        audit_window,
        browser_results,
        upstream_hits,
    )
    receipt = build_import_receipt(
        fragment=fragment,
        mapping=mapping,
        capture_digests=capture_digests,
        signed_bundles=signed_bundles,
        usage_uploads=usage_uploads,
        browser_results=browser_results,
        upstream_hits=upstream_hits,
    )
    return fragment, mapping, receipt, capture_identity


def generate(
    capture_dir: Path,
    expected_upstream_destination_sha256: str,
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    fragment, mapping, receipt, _ = generate_with_capture_identity(
        capture_dir, expected_upstream_destination_sha256
    )
    return fragment, mapping, receipt


def directory_open_flags() -> int:
    flags = os.O_RDONLY
    if hasattr(os, "O_DIRECTORY"):
        flags |= os.O_DIRECTORY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    return flags


def open_secure_output_parent(
    path: Path,
    label: str,
) -> tuple[int, tuple[int, int], set[tuple[int, int]]]:
    if not path.is_absolute() or path.name in {"", ".", ".."}:
        raise EvidenceError(f"{label} must be an absolute file path")
    parent_parts = path.parent.parts
    if not parent_parts or parent_parts[0] != os.sep:
        raise EvidenceError(f"{label} parent path is invalid")
    flags = directory_open_flags()
    try:
        descriptor = os.open(os.sep, flags)
    except OSError as error:
        raise EvidenceError(f"cannot open filesystem root for {label}: {error}") from error
    ancestors: set[tuple[int, int]] = set()
    try:
        root_metadata = os.fstat(descriptor)
        ancestors.add((root_metadata.st_dev, root_metadata.st_ino))
        for component in parent_parts[1:]:
            if component in {"", ".", ".."}:
                raise EvidenceError(f"{label} parent path has an unsafe component")
            try:
                child = os.open(component, flags, dir_fd=descriptor)
            except OSError as error:
                raise EvidenceError(
                    f"cannot safely traverse {label} parent component {component}: {error}"
                ) from error
            os.close(descriptor)
            descriptor = child
            metadata = os.fstat(descriptor)
            if not stat.S_ISDIR(metadata.st_mode):
                raise EvidenceError(f"{label} parent component is not a directory")
            ancestors.add((metadata.st_dev, metadata.st_ino))
        metadata = os.fstat(descriptor)
        mode = stat.S_IMODE(metadata.st_mode)
        if metadata.st_uid != os.geteuid():
            raise EvidenceError(f"{label} parent must be owned by the current operator")
        if mode & 0o077 or mode & 0o700 != 0o700:
            raise EvidenceError(f"{label} parent must have mode 0700")
        return descriptor, (metadata.st_dev, metadata.st_ino), ancestors
    except Exception:
        os.close(descriptor)
        raise


def write_exclusive_at(
    directory_fd: int,
    filename: str,
    value: dict[str, Any],
) -> tuple[int, int]:
    encoded = encoded_output(value)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        descriptor = os.open(filename, flags, 0o600, dir_fd=directory_fd)
    except OSError as error:
        raise EvidenceError(f"cannot create exclusive output {filename}: {error}") from error
    metadata = os.fstat(descriptor)
    identity = (metadata.st_dev, metadata.st_ino)
    try:
        try:
            with os.fdopen(descriptor, "wb", closefd=False) as stream:
                stream.write(encoded)
                stream.flush()
                os.fsync(stream.fileno())
        finally:
            os.close(descriptor)
    except Exception:
        remove_created_output_at(directory_fd, filename, identity)
        raise
    return identity


def remove_created_output_at(
    directory_fd: int,
    filename: str,
    identity: tuple[int, int],
) -> None:
    try:
        metadata = os.stat(filename, dir_fd=directory_fd, follow_symlinks=False)
        if (metadata.st_dev, metadata.st_ino) != identity or not stat.S_ISREG(metadata.st_mode):
            raise EvidenceError(
                f"refusing to clean replaced partial output {filename}; inspect it manually"
            )
        os.unlink(filename, dir_fd=directory_fd)
    except FileNotFoundError:
        return
    except OSError as error:
        raise EvidenceError(f"cannot clean partial output {filename}: {error}") from error


def parse_args(argv: Iterable[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--capture-dir", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--private-map", required=True, type=Path)
    parser.add_argument("--import-receipt", required=True, type=Path)
    parser.add_argument("--expected-source-commit", required=True)
    parser.add_argument("--expected-upstream-destination-sha256", required=True)
    return parser.parse_args(argv)


def main(argv: Iterable[str] | None = None) -> int:
    args = parse_args(argv)
    # abspath intentionally does not resolve symlinks. The secure directory
    # opener must see and reject a symlink at the operator-supplied path.
    capture_dir = Path(os.path.abspath(os.fspath(args.capture_dir)))
    output = Path(os.path.abspath(os.fspath(args.output)))
    private_map = Path(os.path.abspath(os.fspath(args.private_map)))
    import_receipt = Path(os.path.abspath(os.fspath(args.import_receipt)))
    if not SOURCE_COMMIT.fullmatch(args.expected_source_commit):
        raise EvidenceError("expected source commit must be a lowercase 40-character commit")
    if not SHA256.fullmatch(args.expected_upstream_destination_sha256):
        raise EvidenceError("expected upstream destination must be a lowercase SHA-256")
    output_parent_fd, output_parent_identity, output_ancestors = open_secure_output_parent(
        output, "sanitized output"
    )
    try:
        private_parent_fd, private_parent_identity, private_ancestors = (
            open_secure_output_parent(private_map, "private mapping")
        )
        try:
            receipt_parent_fd, receipt_parent_identity, receipt_ancestors = (
                open_secure_output_parent(import_receipt, "extension import receipt")
            )
            try:
                targets = (
                    (output_parent_identity, output.name),
                    (private_parent_identity, private_map.name),
                    (receipt_parent_identity, import_receipt.name),
                )
                if len(set(targets)) != len(targets):
                    raise EvidenceError("outputs must be distinct")
                fragment, mapping, receipt, capture_identity = (
                    generate_with_capture_identity(
                        capture_dir, args.expected_upstream_destination_sha256
                    )
                )
                if receipt["source_commit"] != args.expected_source_commit:
                    raise EvidenceError(
                        "captured/importer source commit differs from the expected candidate"
                    )
                if any(
                    capture_identity in ancestors
                    for ancestors in (
                        output_ancestors,
                        private_ancestors,
                        receipt_ancestors,
                    )
                ):
                    raise EvidenceError(
                        "outputs must be outside the immutable capture directory"
                    )
                created: list[tuple[int, str, tuple[int, int]]] = []
                try:
                    created.append(
                        (
                            private_parent_fd,
                            private_map.name,
                            write_exclusive_at(
                                private_parent_fd, private_map.name, mapping
                            ),
                        )
                    )
                    created.append(
                        (
                            output_parent_fd,
                            output.name,
                            write_exclusive_at(output_parent_fd, output.name, fragment),
                        )
                    )
                    created.append(
                        (
                            receipt_parent_fd,
                            import_receipt.name,
                            write_exclusive_at(
                                receipt_parent_fd, import_receipt.name, receipt
                            ),
                        )
                    )
                except Exception:
                    for descriptor, filename, identity in reversed(created):
                        remove_created_output_at(descriptor, filename, identity)
                    raise
            finally:
                os.close(receipt_parent_fd)
        finally:
            os.close(private_parent_fd)
    finally:
        os.close(output_parent_fd)
    print(f"wrote sanitized extension evidence to {output}")
    print(f"wrote private observation mapping to {private_map}")
    print(f"wrote extension import receipt to {import_receipt}")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except EvidenceError as error:
        raise SystemExit(f"macOS production extension evidence failed: {error}") from error
