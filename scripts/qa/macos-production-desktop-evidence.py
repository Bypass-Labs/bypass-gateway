#!/usr/bin/env python3
"""Import private macOS production desktop Activity into sanitized release evidence.

The capture directory remains private.  This importer proves exact local/admin
correlation and emits only a sanitized payload plus a receipt containing hashes
of the immutable raw captures.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


EXPECTED_FILES = {
    "draft-cases.json",
    "local-activity.json",
    "admin-activity-pages.json",
    "signed-bundles.json",
    "upstream-hits.json",
}
MAX_CAPTURE_BYTES = 4 * 1024 * 1024
REPO_ROOT = Path(__file__).resolve().parents[2]
VERIFIER_DEPENDENCIES = (
    "internal/applicationpolicy/policy.go",
    "internal/trafficrouting/exclusions.go",
)
SHA256 = set("0123456789abcdef")
DIRECT_HOSTS = ("openai.com", "chatgpt.com", "oaistatic.com", "oaiusercontent.com")
DIRECT_PROBES = (
    "openai.com",
    "api.openai.com",
    "chatgpt.com",
    "cdn.chatgpt.com",
    "oaistatic.com",
    "cdn.oaistatic.com",
    "oaiusercontent.com",
    "files.oaiusercontent.com",
)
BOUNDARY_PROBES = tuple(
    host for family in DIRECT_HOSTS for host in (f"not{family}", f"{family}.invalid")
)
DEFAULT_UPSTREAM_DESTINATION_SHA256 = (
    "e330cc6d3d0ea7685bdd3f6390f1737f5319ce753bec68b0810f23d5ca2f9b8a"
)
OUTCOME_FIELDS = {
    "rule_id",
    "rule_version",
    "configured_action",
    "effective_action",
    "outcome",
    "override_applied",
}
PROTECTED_CONTENT_FIELDS = (
    "user_prompt",
    "ai_response",
    "request_body",
    "response_body",
)


class ImportFailure(RuntimeError):
    """The private capture does not prove the requested production evidence."""


def reject_duplicate_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ImportFailure(f"duplicate JSON field: {key}")
        result[key] = value
    return result


def exact_fields(value: Any, expected: set[str], label: str) -> dict[str, Any]:
    if not isinstance(value, dict) or set(value) != expected:
        actual = set(value) if isinstance(value, dict) else set()
        raise ImportFailure(
            f"{label} fields differ: missing={sorted(expected - actual)}, "
            f"extra={sorted(actual - expected)}"
        )
    return value


def bounded_string(value: Any, label: str, maximum: int = 256) -> str:
    if (
        not isinstance(value, str)
        or not value
        or len(value) > maximum
        or any(ord(char) < 0x20 or ord(char) == 0x7F for char in value)
    ):
        raise ImportFailure(f"{label} must be a bounded string")
    return value


def canonical_uuid(value: Any, label: str) -> str:
    raw = bounded_string(value, label, 36)
    try:
        parsed = uuid.UUID(raw)
    except ValueError as error:
        raise ImportFailure(f"{label} must be a UUID") from error
    if parsed.int == 0 or str(parsed) != raw:
        raise ImportFailure(f"{label} must be a canonical non-zero UUID")
    return raw


def sha256_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def sha256_text(value: str) -> str:
    return sha256_bytes(value.encode("utf-8"))


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        while chunk := stream.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def canonical_json(value: Any) -> bytes:
    return (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode(
        "utf-8"
    )


def canonical_json_sha256(value: Any) -> str:
    return hashlib.sha256(
        json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()


def verifier_dependency_digest_from_files() -> str:
    return canonical_json_sha256(
        [
            {"path": path, "sha256": sha256_file(REPO_ROOT / path)}
            for path in VERIFIER_DEPENDENCIES
        ]
    )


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


def directory_open_flags() -> int:
    return os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)


def open_absolute_directory(
    directory: Path, label: str
) -> tuple[int, os.stat_result, set[tuple[int, int]]]:
    """Open every absolute path component without following a symlink."""
    if not directory.is_absolute():
        raise ImportFailure(f"{label} must be an absolute path")
    parts = directory.parts
    if not parts or parts[0] != os.sep:
        raise ImportFailure(f"{label} path is invalid")
    descriptor = os.open(os.sep, directory_open_flags())
    ancestors: set[tuple[int, int]] = set()
    try:
        root = os.fstat(descriptor)
        ancestors.add((root.st_dev, root.st_ino))
        opened = root
        for component in parts[1:]:
            if component in {"", ".", ".."}:
                raise ImportFailure(f"{label} path has an unsafe component")
            before = os.stat(component, dir_fd=descriptor, follow_symlinks=False)
            if stat.S_ISLNK(before.st_mode) or not stat.S_ISDIR(before.st_mode):
                raise ImportFailure(
                    f"{label} path component {component} is not a real directory"
                )
            child = os.open(component, directory_open_flags(), dir_fd=descriptor)
            opened = os.fstat(child)
            if not same_file_identity(before, opened):
                os.close(child)
                raise ImportFailure(
                    f"{label} path component {component} changed while it was opened"
                )
            os.close(descriptor)
            descriptor = child
            ancestors.add((opened.st_dev, opened.st_ino))
        return descriptor, opened, ancestors
    except BaseException:
        os.close(descriptor)
        raise


def load_capture_file(directory_fd: int, name: str) -> tuple[Any, str]:
    before = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
    if stat.S_ISLNK(before.st_mode) or not stat.S_ISREG(before.st_mode):
        raise ImportFailure(f"capture file {name} must be a regular non-symlink")
    if before.st_uid != os.geteuid():
        raise ImportFailure(f"capture file {name} must be owned by the current operator")
    if before.st_mode & 0o077:
        raise ImportFailure(f"capture file {name} must have mode 0600 or stricter")
    if before.st_size < 2 or before.st_size > MAX_CAPTURE_BYTES:
        raise ImportFailure(f"capture file {name} has an invalid size")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(name, flags, dir_fd=directory_fd)
    try:
        opened = os.fstat(descriptor)
        if not same_file_identity(before, opened):
            raise ImportFailure(f"capture file {name} changed while it was opened")
        chunks: list[bytes] = []
        remaining = MAX_CAPTURE_BYTES + 1
        while remaining:
            chunk = os.read(descriptor, min(65536, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        raw = b"".join(chunks)
    finally:
        os.close(descriptor)
    after = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
    if not same_file_identity(opened, after):
        raise ImportFailure(f"capture file {name} changed while it was read")
    if len(raw) != before.st_size:
        raise ImportFailure(f"capture file {name} changed size while it was read")
    try:
        value = json.loads(raw, object_pairs_hook=reject_duplicate_pairs)
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise ImportFailure(f"capture file {name} is not strict UTF-8 JSON") from error
    return value, sha256_bytes(raw)


def load_capture_directory(
    directory: Path,
) -> tuple[dict[str, Any], dict[str, str], tuple[int, int]]:
    descriptor, opened, _ = open_absolute_directory(directory, "capture directory")
    try:
        if opened.st_uid != os.geteuid():
            raise ImportFailure("capture directory must be owned by the current operator")
        if stat.S_IMODE(opened.st_mode) != 0o700:
            raise ImportFailure("capture directory must have mode 0700")
        actual = set(os.listdir(descriptor))
        if actual != EXPECTED_FILES:
            raise ImportFailure(
                f"capture directory files differ: missing={sorted(EXPECTED_FILES - actual)}, "
                f"extra={sorted(actual - EXPECTED_FILES)}"
            )
        values: dict[str, Any] = {}
        digests: dict[str, str] = {}
        for name in sorted(EXPECTED_FILES):
            values[name], digests[name] = load_capture_file(descriptor, name)
        after = os.fstat(descriptor)
        if not same_file_identity(opened, after):
            raise ImportFailure("capture directory changed while it was read")
        return values, digests, (opened.st_dev, opened.st_ino)
    finally:
        os.close(descriptor)


def canonical_exclusions(value: Any, label: str) -> list[dict[str, str]]:
    if not isinstance(value, list):
        raise ImportFailure(f"{label} must be an array")
    result: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for index, raw in enumerate(value):
        item = exact_fields(raw, {"type", "value"}, f"{label} entry {index}")
        kind = item["type"]
        text = item["value"]
        if kind not in {"host", "path", "contains", "regex"}:
            raise ImportFailure(f"{label} entry {index} type is invalid")
        bounded_string(text, f"{label} entry {index} value", 1024)
        if kind == "host" and (
            text != text.lower() or text.startswith(".") or text.endswith(".") or "." not in text
        ):
            raise ImportFailure(f"{label} entry {index} host is not canonical")
        pair = (kind, text)
        if pair in seen:
            raise ImportFailure(f"{label} repeats {kind}/{text}")
        seen.add(pair)
        result.append({"type": kind, "value": text})
    return sorted(result, key=lambda item: (item["type"], item["value"]))


def expected_slots(payload: dict[str, Any]) -> tuple[list[dict[str, str]], set[str]]:
    slots: list[dict[str, str]] = []
    direct_ids: set[str] = set()

    def append(case: dict[str, Any], case_id: str, probe: str, request_field: str) -> None:
        slots.append(
            {
                "case_id": case_id,
                "probe": probe,
                "request_id": canonical_uuid(case[request_field], f"{case_id} request ID"),
                "policy_version": bounded_string(case["policy_version"], f"{case_id} policy"),
                "bundle_version": bounded_string(case["bundle_version"], f"{case_id} bundle"),
                "application_policy_version": bounded_string(
                    case["application_policy_version"], f"{case_id} application policy"
                ),
            }
        )

    for browser in payload.get("browsers", []):
        append(browser, f"browser-{browser['browser_identity']}", "native", "request_id")
    for case in payload.get("rule_cases", []):
        append(case, case["case_id"], "positive", "request_id")
        append(case, case["case_id"], "control", "control_request_id")
    for case in payload.get("application_policy_cases", []):
        append(case, case["case_id"], "listed", "listed_request_id")
        append(case, case["case_id"], "unlisted", "unlisted_request_id")
    for case in payload.get("routing_cases", []):
        for probe in ("primary", "control"):
            request_id = canonical_uuid(
                case[f"{probe}_request_id"], f"{case['case_id']} {probe} request ID"
            )
            if case.get(f"{probe}_activity_expected") is True:
                append(case, case["case_id"], probe, f"{probe}_request_id")
            else:
                direct_ids.add(request_id)
    request_ids = [slot["request_id"] for slot in slots]
    if len(request_ids) != len(set(request_ids)) or set(request_ids) & direct_ids:
        raise ImportFailure("draft payload reuses desktop request IDs")
    return slots, direct_ids


def expected_upstream_oracle(payload: dict[str, Any]) -> list[dict[str, Any]]:
    """Derive the exact controlled-upstream hit oracle without trusting hit counts."""
    result: list[dict[str, Any]] = []

    def append(
        request_id: Any, expected_hits: int, destination_sha256: Any, label: str
    ) -> None:
        if (
            not isinstance(destination_sha256, str)
            or len(destination_sha256) != 64
            or set(destination_sha256) - SHA256
        ):
            raise ImportFailure(f"{label} destination digest is invalid")
        result.append(
            {
                "request_id": canonical_uuid(request_id, f"{label} request ID"),
                "expected_hits": expected_hits,
                "destination_sha256": destination_sha256,
            }
        )

    for browser in payload.get("browsers", []):
        append(
            browser.get("request_id"),
            1,
            DEFAULT_UPSTREAM_DESTINATION_SHA256,
            "browser upstream probe",
        )
    for case in payload.get("rule_cases", []):
        append(
            case.get("request_id"),
            0 if case.get("effective_action") == "block" else 1,
            DEFAULT_UPSTREAM_DESTINATION_SHA256,
            f"{case.get('case_id', 'rule')} positive upstream probe",
        )
        append(
            case.get("control_request_id"),
            1,
            DEFAULT_UPSTREAM_DESTINATION_SHA256,
            f"{case.get('case_id', 'rule')} control upstream probe",
        )
    application_hits = {
        "monitor_only": {"listed": 1, "unlisted": 1},
        "denylist": {"listed": 0, "unlisted": 1},
        "allowlist": {"listed": 1, "unlisted": 0},
    }
    for case in payload.get("application_policy_cases", []):
        mode = case.get("mode")
        if mode not in application_hits:
            raise ImportFailure("draft payload has an invalid application mode")
        for probe in ("listed", "unlisted"):
            append(
                case.get(f"{probe}_request_id"),
                application_hits[mode][probe],
                DEFAULT_UPSTREAM_DESTINATION_SHA256,
                f"{case.get('case_id', 'application')} {probe} upstream probe",
            )
    for case in payload.get("routing_cases", []):
        # Both proxied and DIRECT routing probes target the same deterministic
        # org-controlled upstream and therefore must arrive exactly once.
        append(
            case.get("primary_request_id"),
            1,
            case.get("primary_destination_sha256"),
            f"{case.get('case_id', 'routing')} primary upstream probe",
        )
        append(
            case.get("control_request_id"),
            1,
            case.get("control_destination_sha256"),
            f"{case.get('case_id', 'routing')} control upstream probe",
        )
    request_ids = [item["request_id"] for item in result]
    if len(request_ids) != len(set(request_ids)) or len(request_ids) > 256:
        raise ImportFailure("draft payload reuses or exceeds upstream request IDs")
    return result


def parse_utc_second(value: Any, label: str) -> datetime:
    raw = bounded_string(value, label, 20)
    try:
        parsed = datetime.strptime(raw, "%Y-%m-%dT%H:%M:%SZ").replace(
            tzinfo=timezone.utc
        )
    except ValueError as error:
        raise ImportFailure(f"{label} must be canonical UTC seconds") from error
    return parsed


def validate_upstream_hits(
    value: Any,
    payload: dict[str, Any],
    tenant_id: str,
    device_id: str,
) -> dict[str, Any]:
    root = exact_fields(
        value,
        {
            "schema_version",
            "capture_type",
            "tenant_id",
            "device_id",
            "query_id",
            "window_start",
            "window_end",
            "candidate_request_ids",
            "hits",
            "query_complete",
        },
        "controlled upstream hit capture",
    )
    if (
        root["schema_version"] != 1
        or root["capture_type"] != "macos_production_upstream_hits_v1"
    ):
        raise ImportFailure("controlled upstream hit capture contract is invalid")
    if root["tenant_id"] != tenant_id or root["device_id"] != device_id:
        raise ImportFailure("controlled upstream hit capture tenant/device differs")
    query_id = canonical_uuid(root["query_id"], "controlled upstream query ID")
    window_start = parse_utc_second(
        root["window_start"], "controlled upstream window start"
    )
    window_end = parse_utc_second(
        root["window_end"], "controlled upstream window end"
    )
    duration = int((window_end - window_start).total_seconds())
    if duration <= 0 or duration > 2 * 60 * 60:
        raise ImportFailure("controlled upstream query window must be within two hours")
    if root["query_complete"] is not True:
        raise ImportFailure("controlled upstream query is not complete")

    oracle = expected_upstream_oracle(payload)
    candidate_ids = [item["request_id"] for item in oracle]
    if root["candidate_request_ids"] != candidate_ids:
        raise ImportFailure("controlled upstream query does not cover exact candidate IDs")
    hits = root["hits"]
    if not isinstance(hits, list) or len(hits) > len(candidate_ids):
        raise ImportFailure("controlled upstream hits are invalid or unbounded")
    observed: list[dict[str, str]] = []
    for index, raw_hit in enumerate(hits):
        hit = exact_fields(
            raw_hit,
            {"request_id", "timestamp", "destination_sha256"},
            f"controlled upstream hit {index}",
        )
        request_id = canonical_uuid(
            hit["request_id"], f"controlled upstream hit {index} request ID"
        )
        timestamp = parse_utc_second(
            hit["timestamp"], f"controlled upstream hit {index} timestamp"
        )
        destination = hit["destination_sha256"]
        if (
            not isinstance(destination, str)
            or len(destination) != 64
            or set(destination) - SHA256
        ):
            raise ImportFailure(
                f"controlled upstream hit {index} destination digest is invalid"
            )
        if not window_start <= timestamp < window_end:
            raise ImportFailure(
                f"controlled upstream hit {index} falls outside the query window"
            )
        observed.append(
            {
                "request_id": request_id,
                "timestamp": hit["timestamp"],
                "destination_sha256": destination,
            }
        )
    observed_ids = [item["request_id"] for item in observed]
    if len(observed_ids) != len(set(observed_ids)):
        raise ImportFailure("controlled upstream capture repeats a request ID")
    expected_hits = [
        item["request_id"] for item in oracle if item["expected_hits"] == 1
    ]
    if set(observed_ids) != set(expected_hits):
        raise ImportFailure(
            "controlled upstream exact hit set differs: "
            f"missing={sorted(set(expected_hits) - set(observed_ids))}, "
            f"extra={sorted(set(observed_ids) - set(expected_hits))}"
        )
    expected_destinations = {
        item["request_id"]: item["destination_sha256"]
        for item in oracle
        if item["expected_hits"] == 1
    }
    for hit in observed:
        if hit["destination_sha256"] != expected_destinations[hit["request_id"]]:
            raise ImportFailure(
                "controlled upstream hit reached an unreviewed destination"
            )
    query_projection = {
        "query_id": query_id,
        "window_start": root["window_start"],
        "window_end": root["window_end"],
        "candidate_request_ids": candidate_ids,
        "query_complete": True,
    }
    return {
        "upstream_query_sha256": canonical_json_sha256(query_projection),
        "upstream_query_id_sha256": sha256_text(query_id),
        "upstream_window_duration_seconds": duration,
        "upstream_candidate_request_count": len(candidate_ids),
        "upstream_expected_hit_count": len(expected_hits),
        "upstream_observed_hit_count": len(observed_ids),
        "upstream_hit_corpus_sha256": canonical_json_sha256(oracle),
        "upstream_observed_hit_corpus_sha256": canonical_json_sha256(
            sorted(observed, key=lambda item: item["request_id"])
        ),
    }


def normalize_outcomes(value: Any, label: str) -> list[dict[str, Any]]:
    if value is None:
        return []
    if not isinstance(value, list) or len(value) > 64:
        raise ImportFailure(f"{label} rule outcomes are invalid")
    result: list[dict[str, Any]] = []
    seen: set[str] = set()
    for index, raw in enumerate(value):
        item = exact_fields(raw, OUTCOME_FIELDS, f"{label} outcome {index}")
        rule_id = bounded_string(item["rule_id"], f"{label} outcome rule ID")
        rule_version = bounded_string(item["rule_version"], f"{label} outcome version")
        if rule_id in seen:
            raise ImportFailure(f"{label} repeats rule outcome {rule_id}")
        seen.add(rule_id)
        for field in ("configured_action", "effective_action", "outcome"):
            if item[field] not in {"monitor", "block"}:
                raise ImportFailure(f"{label} outcome {field} is invalid")
        if item["outcome"] != item["effective_action"] or not isinstance(
            item["override_applied"], bool
        ):
            raise ImportFailure(f"{label} outcome action evidence is inconsistent")
        result.append(
            {
                "rule_id": rule_id,
                "rule_version": rule_version,
                "configured_action": item["configured_action"],
                "effective_action": item["effective_action"],
                "outcome": item["outcome"],
                "override_applied": item["override_applied"],
            }
        )
    return result


def normalize_event(
    event: Any,
    slot: dict[str, str],
    *,
    device_id: str,
    device_hash: str,
    source: str,
    label: str,
) -> dict[str, Any]:
    if not isinstance(event, dict):
        raise ImportFailure(f"{label} must be an object")
    for field in PROTECTED_CONTENT_FIELDS:
        if event.get(field) not in (None, ""):
            raise ImportFailure(f"{label} contains protected content in {field}")
    request_id = canonical_uuid(event.get("request_id"), f"{label} request ID")
    if request_id != slot["request_id"]:
        raise ImportFailure(f"{label} request ID differs from its case")
    for field in ("policy_version", "bundle_version", "application_policy_version"):
        if event.get(field, "") != slot[field]:
            raise ImportFailure(f"{label} {field} differs from its signed case")
    if source != "macos":
        raise ImportFailure(f"{label} source is not macos")
    if sha256_text(device_id) != device_hash:
        raise ImportFailure(f"{label} device identity differs from the payload")
    verdict = event.get("verdict")
    if verdict not in {"observe", "would_block", "block", "allow", "monitor"}:
        raise ImportFailure(f"{label} verdict is invalid")
    status_code = event.get("status_code")
    if isinstance(status_code, bool) or not isinstance(status_code, int) or not 100 <= status_code <= 599:
        raise ImportFailure(f"{label} status code is invalid")
    matched = event.get("matched_rules", [])
    if not isinstance(matched, list) or any(not isinstance(item, str) or not item for item in matched):
        raise ImportFailure(f"{label} matched rules are invalid")
    if len(matched) != len(set(matched)) or len(matched) > 65:
        raise ImportFailure(f"{label} matched rules are duplicated or unbounded")
    outcomes = normalize_outcomes(event.get("rule_outcomes", []), label)
    application_id = event.get("application_id", "")
    if not isinstance(application_id, str) or len(application_id) > 256:
        raise ImportFailure(f"{label} application ID is invalid")
    application = {
        "application_policy_version": slot["application_policy_version"],
        "service_id_sha256": sha256_text(application_id) if application_id else "",
        "intent": event.get("application_intent", ""),
        "disposition": event.get("application_disposition", ""),
        "reason_code": event.get("application_reason", ""),
    }
    if any(not isinstance(value, str) or len(value) > 256 for value in application.values()):
        raise ImportFailure(f"{label} application evidence is invalid")
    if application["intent"] not in {"inherit", "allow", "block"}:
        raise ImportFailure(f"{label} application intent is invalid")
    if application["disposition"] not in {"allow", "monitor", "block"}:
        raise ImportFailure(f"{label} application disposition is invalid")
    expected_matched = ["application-policy"] + [item["rule_id"] for item in outcomes]
    if matched != expected_matched:
        raise ImportFailure(f"{label} matched-rule order differs from exact outcomes")
    return {
        "case_id": slot["case_id"],
        "probe": slot["probe"],
        "request_id": request_id,
        "activity_source": source,
        "device_id_sha256": device_hash,
        "policy_version": slot["policy_version"],
        "bundle_version": slot["bundle_version"],
        "verdict": verdict,
        "status_code": status_code,
        "matched_rule_ids": matched,
        "rule_outcomes": outcomes,
        "application": application,
    }


def event_map(events: Any, label: str) -> dict[str, dict[str, Any]]:
    if not isinstance(events, list):
        raise ImportFailure(f"{label} events must be an array")
    result: dict[str, dict[str, Any]] = {}
    for index, event in enumerate(events):
        if not isinstance(event, dict):
            raise ImportFailure(f"{label} event {index} must be an object")
        request_id = canonical_uuid(event.get("request_id"), f"{label} event {index} request ID")
        if request_id in result:
            raise ImportFailure(f"{label} repeats request ID {request_id}")
        result[request_id] = event
    return result


def validate_admin_pages(
    value: Any,
) -> tuple[str, str, str, dict[str, dict[str, Any]], int, str]:
    root = exact_fields(
        value,
        {"schema_version", "capture_type", "tenant_id", "device_id", "source", "pages"},
        "admin Activity capture",
    )
    if root["schema_version"] != 1 or root["capture_type"] != "macos_production_admin_activity_v1":
        raise ImportFailure("admin Activity capture contract is invalid")
    device_id = bounded_string(root["device_id"], "admin Activity device ID")
    source = bounded_string(root["source"], "admin Activity source")
    pages = root["pages"]
    if not isinstance(pages, list) or not pages:
        raise ImportFailure("admin Activity pages are missing")
    combined: list[dict[str, Any]] = []
    expected_offset = 0
    expected_total: int | None = None
    for index, raw_page in enumerate(pages):
        page = exact_fields(raw_page, {"offset", "limit", "total", "events"}, f"admin page {index}")
        offset, limit, total = page["offset"], page["limit"], page["total"]
        if any(isinstance(item, bool) or not isinstance(item, int) for item in (offset, limit, total)):
            raise ImportFailure(f"admin page {index} pagination is invalid")
        if offset != expected_offset or not 1 <= limit <= 1000 or total < 0:
            raise ImportFailure(f"admin page {index} pagination is not contiguous")
        if expected_total is None:
            expected_total = total
        elif total != expected_total:
            raise ImportFailure("admin Activity total changed between pages")
        events = page["events"]
        expected_count = min(limit, max(0, total - offset))
        if not isinstance(events, list) or len(events) != expected_count:
            raise ImportFailure(f"admin page {index} is truncated or overfull")
        combined.extend(events)
        expected_offset += len(events)
    if expected_total is None or expected_offset != expected_total:
        raise ImportFailure("admin Activity pagination is incomplete")
    tenant_id = bounded_string(root["tenant_id"], "admin Activity tenant ID")
    mapped = event_map(combined, "admin Activity")
    page_chain = [
        {
            "offset": page["offset"],
            "limit": page["limit"],
            "total": page["total"],
            "request_ids": [
                canonical_uuid(
                    event.get("request_id") if isinstance(event, dict) else None,
                    "admin Activity page-chain request ID",
                )
                for event in page["events"]
            ],
        }
        for page in pages
    ]
    return (
        tenant_id,
        device_id,
        source,
        mapped,
        len(pages),
        canonical_json_sha256(page_chain),
    )


def validate_proof(value: Any, label: str) -> dict[str, str]:
    proof = exact_fields(value, {"version", "key_id", "signature"}, label)
    if proof["version"] != "1":
        raise ImportFailure(f"{label} version is invalid")
    bounded_string(proof["key_id"], f"{label} key ID", 128)
    signature = bounded_string(proof["signature"], f"{label} signature", 256)
    try:
        decoded = base64.urlsafe_b64decode(signature + "=" * (-len(signature) % 4))
    except ValueError as error:
        raise ImportFailure(f"{label} signature is invalid") from error
    if len(decoded) != 64:
        raise ImportFailure(f"{label} signature is invalid")
    return proof


def verifier_tooling() -> tuple[dict[str, str], str, dict[str, str]]:
    discovered = shutil.which("go")
    if discovered is None:
        raise ImportFailure("Go is required for Ed25519 evidence-proof verification")
    go_path = Path(discovered).resolve(strict=True)
    metadata = go_path.stat()
    if (
        not stat.S_ISREG(metadata.st_mode)
        or metadata.st_uid not in {0, os.geteuid()}
        or metadata.st_mode & 0o022
    ):
        raise ImportFailure("Go executable is not a trusted canonical binary")
    environment = dict(os.environ)
    environment.update(
        {
            "GOENV": "off",
            "GOWORK": "off",
            "GOTOOLCHAIN": "go1.26.10",
            "GOFLAGS": "-mod=readonly",
        }
    )
    completed = subprocess.run(
        [str(go_path), "env", "GOVERSION"],
        cwd=REPO_ROOT,
        env=environment,
        text=True,
        capture_output=True,
        timeout=30,
        check=False,
    )
    if completed.returncode != 0 or completed.stdout.strip() != "go1.26.10":
        raise ImportFailure("pinned Go toolchain go1.26.10 is unavailable")
    if not same_file_identity(metadata, go_path.stat()):
        raise ImportFailure("Go executable changed during toolchain verification")
    identity = {
        "importer_sha256": sha256_file(Path(__file__).resolve(strict=True)),
        "verifier_sha256": sha256_file(
            REPO_ROOT / "cmd/evidence-proof-verifier/main.go"
        ),
        "verifier_dependencies_sha256": verifier_dependency_digest_from_files(),
        "go_mod_sha256": sha256_file(REPO_ROOT / "go.mod"),
        "go_executable_sha256": sha256_file(go_path),
        "go_version": "go1.26.10",
    }
    return identity, str(go_path), environment


def validate_clean_checkout(source_commit: str) -> dict[str, str]:
    git = shutil.which("git")
    if git is None:
        raise ImportFailure("Git is required to bind the evidence importer source")
    protected = (
        "scripts/qa/macos-production-desktop-evidence.py",
        "cmd/evidence-proof-verifier/main.go",
        "go.mod",
        *VERIFIER_DEPENDENCIES,
    )
    if len(source_commit) != 40 or set(source_commit) - SHA256:
        raise ImportFailure("candidate source commit must be a lowercase SHA-1")
    commands = (
        [git, "rev-parse", "HEAD"],
        [git, "ls-files", "--error-unmatch", *protected],
        [git, "status", "--porcelain", "--untracked-files=all", "--", *protected],
    )
    results = [
        subprocess.run(
            command,
            cwd=REPO_ROOT,
            text=True,
            capture_output=True,
            timeout=30,
            check=False,
        )
        for command in commands
    ]
    if results[0].returncode != 0 or results[0].stdout.strip() != source_commit:
        raise ImportFailure("importer checkout does not match the candidate source commit")
    if results[1].returncode != 0:
        raise ImportFailure("importer/verifier sources are not exact tracked files")
    if results[2].returncode != 0 or results[2].stdout:
        raise ImportFailure("importer/verifier sources are dirty or untracked")
    identities: dict[str, str] = {}
    for field, path in (
        ("importer_sha256", protected[0]),
        ("verifier_sha256", protected[1]),
        ("go_mod_sha256", protected[2]),
    ):
        committed = subprocess.run(
            [git, "show", f"{source_commit}:{path}"],
            cwd=REPO_ROOT,
            capture_output=True,
            timeout=30,
            check=False,
        )
        if committed.returncode != 0:
            raise ImportFailure(f"cannot read exact candidate source {path}")
        identities[field] = sha256_bytes(committed.stdout)
    dependency_bindings = []
    for path in VERIFIER_DEPENDENCIES:
        committed = subprocess.run(
            [git, "show", f"{source_commit}:{path}"],
            cwd=REPO_ROOT,
            capture_output=True,
            timeout=30,
            check=False,
        )
        if committed.returncode != 0:
            raise ImportFailure(f"cannot read exact verifier dependency {path}")
        dependency_bindings.append(
            {"path": path, "sha256": sha256_bytes(committed.stdout)}
        )
    identities["verifier_dependencies_sha256"] = canonical_json_sha256(
        dependency_bindings
    )
    return identities


def verify_evidence_proofs(
    jwks: Any,
    tenant_id: str,
    device_id: str,
    bundle_wires: list[str],
) -> tuple[dict[str, str], list[dict[str, Any]]]:
    tooling, go, environment = verifier_tooling()
    verification = {
        "jwks": jwks,
        "tenant_id": tenant_id,
        "device_id": device_id,
        "surface": "pb",
        "bundle_wires": bundle_wires,
    }
    try:
        go_before = os.stat(go, follow_symlinks=False)
        completed = subprocess.run(
            [go, "run", "./cmd/evidence-proof-verifier"],
            cwd=REPO_ROOT,
            env=environment,
            input=json.dumps(verification, sort_keys=True, separators=(",", ":")),
            text=True,
            capture_output=True,
            timeout=60,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as error:
        raise ImportFailure(f"cannot execute Ed25519 evidence-proof verifier: {error}") from error
    if not same_file_identity(go_before, os.stat(go, follow_symlinks=False)):
        raise ImportFailure("Go executable changed during evidence verification")
    current_source_tooling = {
        "importer_sha256": sha256_file(Path(__file__).resolve(strict=True)),
        "verifier_sha256": sha256_file(
            REPO_ROOT / "cmd/evidence-proof-verifier/main.go"
        ),
        "verifier_dependencies_sha256": verifier_dependency_digest_from_files(),
        "go_mod_sha256": sha256_file(REPO_ROOT / "go.mod"),
    }
    for field, expected in current_source_tooling.items():
        if tooling[field] != expected:
            raise ImportFailure(f"evidence tool {field} changed during verification")
    if completed.returncode != 0:
        detail = completed.stderr.strip()[:512]
        raise ImportFailure(f"Ed25519 evidence-proof verification failed: {detail}")
    try:
        result = json.loads(
            completed.stdout, object_pairs_hook=reject_duplicate_pairs
        )
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise ImportFailure("Ed25519 verifier returned invalid JSON") from error
    root = exact_fields(result, {"verified", "bundles"}, "Ed25519 verifier result")
    if root["verified"] is not True or not isinstance(root["bundles"], list):
        raise ImportFailure("Ed25519 verifier did not verify exact bundle wires")
    if len(root["bundles"]) != len(bundle_wires):
        raise ImportFailure("Ed25519 verifier bundle count differs")
    return tooling, root["bundles"]


def expected_signed_rule_inventory(payload: dict[str, Any]) -> list[dict[str, str]]:
    inventory = [
        {
            "rule_kind": case["rule_kind"],
            "rule_id": bounded_string(case["rule_id"], "signed rule ID"),
            "rule_version": str(case["rule_version"]),
            "configured_action": case["configured_action"],
            "effective_action": case["effective_action"],
        }
        for case in payload.get("rule_cases", [])
    ]
    return sorted(inventory, key=lambda item: (item["rule_kind"], item["rule_id"]))


def validate_bundles(
    value: Any,
    payload: dict[str, Any],
    identities: set[tuple[str, str, str]],
    tenant_id: str,
    device_id: str,
) -> tuple[
    dict[tuple[str, str], dict[str, Any]],
    int,
    str,
    dict[str, str],
    list[dict[str, str]],
    str,
]:
    root = exact_fields(
        value,
        {
            "schema_version",
            "capture_type",
            "tenant_id",
            "device_id",
            "jwks",
            "bundle_wires",
            "route_oracle",
        },
        "signed bundle capture",
    )
    if root["schema_version"] != 1 or root["capture_type"] != "macos_production_signed_bundles_v1":
        raise ImportFailure("signed bundle capture contract is invalid")
    bundle_wires = root["bundle_wires"]
    if not isinstance(bundle_wires, list) or not bundle_wires:
        raise ImportFailure("signed bundle wire capture is empty")
    if len(bundle_wires) > 64:
        raise ImportFailure("signed bundle wire capture is unbounded")
    for index, wire in enumerate(bundle_wires):
        bounded_string(wire, f"signed bundle wire {index}", 2 * 1024 * 1024)
    if root["tenant_id"] != tenant_id or root["device_id"] != device_id:
        raise ImportFailure("signed bundle capture tenant/device differs")
    tooling, bundles = verify_evidence_proofs(
        root["jwks"], tenant_id, device_id, bundle_wires
    )
    by_pair: dict[tuple[str, str], dict[str, Any]] = {}
    observed_identities: set[tuple[str, str, str]] = set()
    wire_bindings: list[dict[str, str]] = []
    for index, bundle in enumerate(bundles):
        bundle = exact_fields(
            bundle,
            {
                "policy_version",
                "bundle_version",
                "application_policy_version",
                "traffic_mode_macos",
                "traffic_exclusions_macos",
                "evidence_proof",
                "rules",
                "wire_sha256",
            },
            f"verified signed bundle {index}",
        )
        policy = bounded_string(bundle["policy_version"], f"bundle {index} policy")
        version = bounded_string(bundle["bundle_version"], f"bundle {index} version")
        app_version = bounded_string(
            bundle["application_policy_version"],
            f"bundle {index} application policy",
        )
        wire_sha256 = bundle["wire_sha256"]
        if (
            not isinstance(wire_sha256, str)
            or len(wire_sha256) != 64
            or set(wire_sha256) - SHA256
        ):
            raise ImportFailure(f"signed bundle {index} wire digest is invalid")
        identity = (policy, version, app_version)
        if identity in observed_identities or (policy, version) in by_pair:
            raise ImportFailure(f"signed bundle {index} repeats a signed identity")
        observed_identities.add(identity)
        proof = validate_proof(
            bundle["evidence_proof"], f"signed bundle {index} proof"
        )
        rules = bundle["rules"]
        if not isinstance(rules, list):
            raise ImportFailure(f"signed bundle {index} rule inventory is invalid")
        for rule_index, rule in enumerate(rules):
            rule = exact_fields(
                rule,
                {
                    "rule_kind",
                    "rule_id",
                    "rule_version",
                    "configured_action",
                    "effective_action",
                },
                f"signed bundle {index} rule {rule_index}",
            )
            for field in rule:
                bounded_string(
                    rule[field], f"signed bundle {index} rule {rule_index} {field}"
                )
        normalized = {
            "policy_version": policy,
            "bundle_version": version,
            "application_policy": {"version": app_version},
            "evidence_proof": proof,
            "traffic_modes": {"macos": bundle["traffic_mode_macos"]},
            "traffic_exclusions": {
                "macos": bundle["traffic_exclusions_macos"]
            },
            "wire_sha256": wire_sha256,
            "rules": rules,
        }
        by_pair[(policy, version)] = normalized
        wire_bindings.append(
            {
                "policy_version": policy,
                "bundle_version": version,
                "application_policy_version": app_version,
                "wire_sha256": wire_sha256,
            }
        )
    if observed_identities != identities:
        raise ImportFailure("signed bundle capture does not cover the exact desktop identities")
    expected_rules = expected_signed_rule_inventory(payload)
    for bundle in by_pair.values():
        if bundle["rules"] != expected_rules:
            raise ImportFailure(
                "signed bundle rule inventory differs from the qualified rule cases"
            )

    routing = next(case for case in payload["routing_cases"] if case["mode"] == "all_plus_exclusions")
    bundle = by_pair[(routing["policy_version"], routing["bundle_version"])]
    if (bundle.get("traffic_modes") or {}).get("macos") != "all_plus_exclusions":
        raise ImportFailure("operator safety bundle is not signed all_plus_exclusions")
    exclusions = canonical_exclusions(
        (bundle.get("traffic_exclusions") or {}).get("macos"),
        "operator safety signed exclusions",
    )
    host_values = {item["value"] for item in exclusions if item["type"] == "host"}
    missing = sorted(set(DIRECT_HOSTS) - host_values)
    if missing:
        raise ImportFailure(f"operator safety bundle is missing host exclusions: {missing}")
    routing["active_signed_exclusion_count"] = len(exclusions)
    routing["active_signed_exclusion_set_sha256"] = canonical_json_sha256(exclusions)
    public = sorted(
        ({"type": "host", "value": host} for host in DIRECT_HOSTS),
        key=lambda item: (item["type"], item["value"]),
    )
    routing["operator_safety_signed_exclusions"] = public
    routing["operator_safety_signed_exclusions_sha256"] = canonical_json_sha256(public)
    routing["signed_bundle_verified"] = True

    oracle = root["route_oracle"]
    if not isinstance(oracle, list):
        raise ImportFailure("operator safety route oracle must be an array")
    expected_oracle = [
        {"host": host, "route": "DIRECT"} for host in DIRECT_PROBES
    ] + [{"host": host, "route": "PROXY"} for host in BOUNDARY_PROBES]
    if oracle != expected_oracle:
        raise ImportFailure("operator safety route oracle differs from exact positive/negative probes")
    routing["operator_safety_route_oracle"] = expected_oracle[: len(DIRECT_PROBES)]
    routing["operator_safety_boundary_oracle"] = expected_oracle[len(DIRECT_PROBES) :]
    wire_bindings.sort(
        key=lambda item: (
            item["policy_version"],
            item["bundle_version"],
            item["application_policy_version"],
        )
    )
    return (
        by_pair,
        len(bundles),
        canonical_json_sha256(root["jwks"]),
        tooling,
        wire_bindings,
        canonical_json_sha256(expected_rules),
    )


def correlate(values: dict[str, Any], digests: dict[str, str]) -> tuple[dict[str, Any], dict[str, Any]]:
    payload = values["draft-cases.json"]
    if not isinstance(payload, dict):
        raise ImportFailure("draft production payload must be an object")
    device_hash = payload.get("device_id_sha256")
    if not isinstance(device_hash, str) or len(device_hash) != 64 or set(device_hash) - SHA256:
        raise ImportFailure("draft production payload device hash is invalid")
    tenant_hash = payload.get("tenant_id_sha256")
    if not isinstance(tenant_hash, str) or len(tenant_hash) != 64 or set(tenant_hash) - SHA256:
        raise ImportFailure("draft production payload tenant hash is invalid")
    source_commit = bounded_string(
        payload.get("source_commit"), "draft production payload source commit", 64
    )
    committed_tooling = validate_clean_checkout(source_commit)
    slots, direct_ids = expected_slots(payload)
    expected_ids = {slot["request_id"] for slot in slots}

    local = exact_fields(
        values["local-activity.json"],
        {"schema_version", "capture_type", "tenant_id", "device_id", "source", "events"},
        "local Activity capture",
    )
    if local["schema_version"] != 1 or local["capture_type"] != "macos_production_local_activity_v1":
        raise ImportFailure("local Activity capture contract is invalid")
    local_device = bounded_string(local["device_id"], "local Activity device ID")
    local_tenant = bounded_string(local["tenant_id"], "local Activity tenant ID")
    local_source = bounded_string(local["source"], "local Activity source")
    local_events = event_map(local["events"], "local Activity")
    (
        admin_tenant,
        admin_device,
        admin_source,
        admin_events,
        admin_page_count,
        admin_page_chain_sha256,
    ) = validate_admin_pages(values["admin-activity-pages.json"])
    if (
        local_tenant != admin_tenant
        or local_device != admin_device
        or local_source != admin_source
        or sha256_text(local_tenant) != tenant_hash
    ):
        raise ImportFailure("local/admin Activity tenant/device/source differs")
    if set(local_events) != expected_ids or set(admin_events) != expected_ids:
        missing_local = sorted(expected_ids - set(local_events))
        missing_admin = sorted(expected_ids - set(admin_events))
        extra_local = sorted(set(local_events) - expected_ids)
        extra_admin = sorted(set(admin_events) - expected_ids)
        raise ImportFailure(
            "local/admin Activity request set differs: "
            f"missing_local={missing_local}, missing_admin={missing_admin}, "
            f"extra_local={extra_local}, extra_admin={extra_admin}"
        )
    if direct_ids & (set(local_events) | set(admin_events)):
        raise ImportFailure("DIRECT routing probe appeared in Activity")
    upstream_metrics = validate_upstream_hits(
        values["upstream-hits.json"], payload, local_tenant, local_device
    )

    identities = {
        (slot["policy_version"], slot["bundle_version"], slot["application_policy_version"])
        for slot in slots
    }
    (
        bundles,
        bundle_count,
        jwks_sha256,
        tooling,
        wire_bindings,
        rule_inventory_sha256,
    ) = validate_bundles(
        values["signed-bundles.json"],
        payload,
        identities,
        local_tenant,
        local_device,
    )
    for field, expected in committed_tooling.items():
        if tooling[field] != expected:
            raise ImportFailure(
                f"evidence tool {field} differs from the candidate source commit"
            )
    projections: list[dict[str, Any]] = []
    for index, slot in enumerate(slots, start=1):
        local_projection = normalize_event(
            local_events[slot["request_id"]],
            slot,
            device_id=local_device,
            device_hash=device_hash,
            source=local_source,
            label=f"local Activity record {index}",
        )
        admin_event = admin_events[slot["request_id"]]
        if admin_event.get("device_id") != admin_device or admin_event.get("source") != "macos":
            raise ImportFailure(f"admin Activity record {index} device/source differs")
        bundle = bundles[(slot["policy_version"], slot["bundle_version"])]
        if admin_event.get("evidence_proof") != bundle.get("evidence_proof"):
            raise ImportFailure(f"admin Activity record {index} signed proof differs")
        admin_projection = normalize_event(
            admin_event,
            slot,
            device_id=admin_device,
            device_hash=device_hash,
            source=admin_source,
            label=f"admin Activity record {index}",
        )
        if local_projection != admin_projection:
            raise ImportFailure(f"local/admin Activity record {index} differs")
        projections.append(local_projection)

    payload["desktop_activity_corpus_sha256"] = canonical_json_sha256(projections)
    identities_value = [
        {
            "policy_version": policy,
            "bundle_version": bundle,
            "application_policy_version": application,
        }
        for policy, bundle, application in sorted(identities)
    ]
    receipt = {
        "schema_version": 1,
        "evidence_type": "desktop_activity_import",
        "qualification_contract": "macos_production_desktop_activity_import_v1",
        "payload_sha256": "",
        "source_commit": source_commit,
        **tooling,
        "tenant_id_sha256": tenant_hash,
        "device_id_sha256": device_hash,
        "local_capture_filename": "local-activity.json",
        "local_capture_sha256": digests["local-activity.json"],
        "admin_capture_filename": "admin-activity-pages.json",
        "admin_capture_sha256": digests["admin-activity-pages.json"],
        "signed_bundles_capture_filename": "signed-bundles.json",
        "signed_bundles_capture_sha256": digests["signed-bundles.json"],
        "upstream_capture_filename": "upstream-hits.json",
        "upstream_capture_sha256": digests["upstream-hits.json"],
        "activity_record_count": len(projections),
        "activity_corpus_sha256": payload["desktop_activity_corpus_sha256"],
        "local_event_count": len(local_events),
        "admin_event_count": len(admin_events),
        "exact_match_count": len(projections),
        "admin_page_count": admin_page_count,
        "admin_page_chain_sha256": admin_page_chain_sha256,
        "jwks_sha256": jwks_sha256,
        "signed_bundle_identity_count": bundle_count,
        "signed_bundle_identities_sha256": canonical_json_sha256(identities_value),
        "signed_bundle_wire_digests": wire_bindings,
        "signed_bundle_wire_corpus_sha256": canonical_json_sha256(wire_bindings),
        "signed_bundle_rule_inventory_sha256": rule_inventory_sha256,
        **upstream_metrics,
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
    return payload, receipt


def open_secure_output_parent(
    path: Path, label: str
) -> tuple[int, tuple[int, int], set[tuple[int, int]]]:
    if not path.is_absolute() or path.name in {"", ".", ".."}:
        raise ImportFailure(f"{label} must be an absolute file path")
    descriptor, metadata, ancestors = open_absolute_directory(path.parent, f"{label} parent")
    try:
        if metadata.st_uid != os.geteuid():
            raise ImportFailure(f"{label} parent must be owned by the current operator")
        if stat.S_IMODE(metadata.st_mode) != 0o700:
            raise ImportFailure(f"{label} parent must have mode 0700")
        return descriptor, (metadata.st_dev, metadata.st_ino), ancestors
    except BaseException:
        os.close(descriptor)
        raise


def require_output_parent_identity(
    path: Path, expected: tuple[int, int], label: str
) -> None:
    descriptor, metadata, _ = open_absolute_directory(path.parent, f"{label} parent")
    try:
        if (metadata.st_dev, metadata.st_ino) != expected:
            raise ImportFailure(f"{label} parent path changed during import")
    finally:
        os.close(descriptor)


def remove_created_output_at(
    directory_fd: int, filename: str, identity: tuple[int, int]
) -> None:
    try:
        metadata = os.stat(filename, dir_fd=directory_fd, follow_symlinks=False)
        if (metadata.st_dev, metadata.st_ino) != identity or not stat.S_ISREG(metadata.st_mode):
            raise ImportFailure(
                f"refusing to clean replaced partial output {filename}; inspect it manually"
            )
        os.unlink(filename, dir_fd=directory_fd)
    except FileNotFoundError:
        return


def write_exclusive_at(
    directory_fd: int, filename: str, value: dict[str, Any]
) -> tuple[int, int]:
    data = canonical_json(value)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(filename, flags, 0o600, dir_fd=directory_fd)
    metadata = os.fstat(descriptor)
    identity = (metadata.st_dev, metadata.st_ino)
    try:
        try:
            with os.fdopen(descriptor, "wb", closefd=False) as stream:
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
        finally:
            os.close(descriptor)
    except BaseException:
        try:
            remove_created_output_at(directory_fd, filename, identity)
        except BaseException:
            raise
        raise
    return identity


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--capture-dir", required=True, type=Path)
    parser.add_argument("--payload-output", required=True, type=Path)
    parser.add_argument("--receipt-output", required=True, type=Path)
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    try:
        # abspath deliberately preserves symlinks for the O_NOFOLLOW traversal.
        capture = Path(os.path.abspath(os.fspath(args.capture_dir)))
        payload_output = Path(os.path.abspath(os.fspath(args.payload_output)))
        receipt_output = Path(os.path.abspath(os.fspath(args.receipt_output)))
        payload_parent_fd, payload_parent_identity, payload_ancestors = (
            open_secure_output_parent(payload_output, "sanitized payload output")
        )
        try:
            receipt_parent_fd, receipt_parent_identity, receipt_ancestors = (
                open_secure_output_parent(receipt_output, "import receipt output")
            )
            try:
                if (
                    payload_parent_identity == receipt_parent_identity
                    and payload_output.name == receipt_output.name
                ):
                    raise ImportFailure("outputs must be distinct")
                values, digests, capture_identity = load_capture_directory(capture)
                if capture_identity in payload_ancestors or capture_identity in receipt_ancestors:
                    raise ImportFailure("outputs must be outside the private capture directory")
                payload, receipt = correlate(values, digests)
                receipt["payload_sha256"] = sha256_bytes(canonical_json(payload))
                receipt_identity = write_exclusive_at(
                    receipt_parent_fd, receipt_output.name, receipt
                )
                payload_identity: tuple[int, int] | None = None
                try:
                    payload_identity = write_exclusive_at(
                        payload_parent_fd, payload_output.name, payload
                    )
                    require_output_parent_identity(
                        payload_output,
                        payload_parent_identity,
                        "sanitized payload output",
                    )
                    require_output_parent_identity(
                        receipt_output,
                        receipt_parent_identity,
                        "import receipt output",
                    )
                except BaseException:
                    if payload_identity is not None:
                        remove_created_output_at(
                            payload_parent_fd,
                            payload_output.name,
                            payload_identity,
                        )
                    remove_created_output_at(
                        receipt_parent_fd, receipt_output.name, receipt_identity
                    )
                    raise
            finally:
                os.close(receipt_parent_fd)
        finally:
            os.close(payload_parent_fd)
    except (ImportFailure, OSError) as error:
        print(f"desktop evidence import failed: {error}", file=sys.stderr)
        return 1
    print(f"wrote sanitized production payload to {payload_output}")
    print(f"wrote desktop Activity import receipt to {receipt_output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
