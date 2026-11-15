#!/usr/bin/env python3
"""Produce sanitized release evidence from a clean macOS routing watchdog log."""

from __future__ import annotations

import argparse
from decimal import Decimal
import hashlib
import json
import math
import os
import stat
import sys
from pathlib import Path


PROBE_CONTRACT = "openai_chatgpt_direct_v1"
PRODUCTION_PROBE_CONTRACT = "openai_chatgpt_production_direct_boundary_v1"
PRODUCTION_TOOLING_CONTRACT = "macos_production_canonical_tools_v1"
TEST_TOOLING_CONTRACT = "macos_watchdog_test_tools_unqualified_v1"
DIRECT_HOST_FAMILIES = [
    "openai.com",
    "chatgpt.com",
    "oaistatic.com",
    "oaiusercontent.com",
]
PRODUCTION_LOGICAL_DIRECT_HOSTS = [
    "openai.com",
    "api.openai.com",
    "chatgpt.com",
    "cdn.chatgpt.com",
    "oaistatic.com",
    "cdn.oaistatic.com",
    "oaiusercontent.com",
    "files.oaiusercontent.com",
]
PRODUCTION_LIVE_HTTPS_HOSTS = [
    "openai.com",
    "api.openai.com",
    "chatgpt.com",
    "oaistatic.com",
    "cdn.oaistatic.com",
    "files.oaiusercontent.com",
]
PRODUCTION_BOUNDARY_HOSTS = [
    host
    for family in DIRECT_HOST_FAMILIES
    for host in ("not" + family, family + ".invalid")
]
EXPECTED_NO_PROXY = ",".join(
    value for family in DIRECT_HOST_FAMILIES for value in (family, "." + family)
)
EXPECTED_NO_PROXY_SHA256 = hashlib.sha256(EXPECTED_NO_PROXY.encode("ascii")).hexdigest()
FIXTURE_INITIAL_NO_PROXY_SHA256 = hashlib.sha256(
    ("excluded-ai.test,.excluded-ai.test," + EXPECTED_NO_PROXY).encode("ascii")
).hexdigest()
MAX_EVENT_LOG_BYTES = 128 * 1024
MAX_EVENT_COUNT = 2048
PRODUCTION_CLEANUP_DWELL_SECONDS = 3.0


class EvidenceError(RuntimeError):
    pass


def require(condition: bool, message: str) -> None:
    if not condition:
        raise EvidenceError(message)


def is_number(value: object) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value)


def read_private_regular_file(path: Path) -> bytes:
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(path, flags)
    try:
        info = os.fstat(descriptor)
        require(stat.S_ISREG(info.st_mode), "watchdog event log is not a regular file")
        require(info.st_uid == os.geteuid(), "watchdog event log has the wrong owner")
        require(stat.S_IMODE(info.st_mode) == 0o600, "watchdog event log mode is not 0600")
        require(0 < info.st_size <= MAX_EVENT_LOG_BYTES, "watchdog event log size is invalid")
        payload = bytearray()
        while len(payload) <= MAX_EVENT_LOG_BYTES:
            chunk = os.read(descriptor, min(65536, MAX_EVENT_LOG_BYTES + 1 - len(payload)))
            if not chunk:
                break
            payload.extend(chunk)
        require(len(payload) == info.st_size, "watchdog event log changed while being read")
        after = os.fstat(descriptor)
        require(
            (
                after.st_dev,
                after.st_ino,
                after.st_uid,
                stat.S_IMODE(after.st_mode),
                after.st_size,
                after.st_mtime_ns,
                after.st_ctime_ns,
            )
            == (
                info.st_dev,
                info.st_ino,
                info.st_uid,
                stat.S_IMODE(info.st_mode),
                info.st_size,
                info.st_mtime_ns,
                info.st_ctime_ns,
            ),
            "watchdog event log changed while being read",
        )
        return bytes(payload)
    finally:
        os.close(descriptor)


def validate_contract(record: dict[str, object]) -> None:
    require(record["probe_contract"] == PROBE_CONTRACT, "watchdog probe contract is wrong")
    require(
        record.get("direct_host_families") == DIRECT_HOST_FAMILIES,
        "watchdog did not prove all four direct-host families",
    )


def validate_production_contract(
    record: dict[str, object], allow_test_tools: bool
) -> None:
    require(record["mode"] == "production", "watchdog mode is wrong")
    require(record["probe_contract"] == PRODUCTION_PROBE_CONTRACT,
            "production watchdog probe contract is wrong")
    require(record.get("direct_host_families") == DIRECT_HOST_FAMILIES,
            "production watchdog did not prove all direct-host families")
    expected_tooling = (
        TEST_TOOLING_CONTRACT if allow_test_tools else PRODUCTION_TOOLING_CONTRACT
    )
    require(
        record.get("tooling_contract") == expected_tooling,
        "production watchdog tooling contract is unqualified",
    )


def parse_clean_records(text: str, schemas: dict[str, set[str]]) -> list[dict[str, object]]:
    require(text.endswith("\n"), "watchdog event log is not newline terminated")
    lines = text.splitlines()
    require(0 < len(lines) <= MAX_EVENT_COUNT, "watchdog event count is invalid")
    records: list[dict[str, object]] = []
    prior_timestamp = -1.0
    for index, line in enumerate(lines, start=1):
        require(len(line.encode("utf-8")) <= 4096, f"watchdog event {index} is oversized")
        try:
            record = json.loads(line)
        except json.JSONDecodeError as error:
            raise EvidenceError(f"watchdog event {index} is invalid JSON") from error
        require(isinstance(record, dict), f"watchdog event {index} is not an object")
        event = record.get("event")
        require(isinstance(event, str) and event in schemas, f"watchdog event {index} is not clean")
        require(set(record) == schemas[event], f"watchdog event {index} has an unsafe schema")
        timestamp = record["monotonic_seconds"]
        require(is_number(timestamp) and timestamp >= 0, f"watchdog event {index} has an invalid timestamp")
        require(timestamp >= prior_timestamp, "watchdog event timestamps are out of order")
        prior_timestamp = float(timestamp)
        records.append(record)
    return records


def elapsed_interval(start: float, finish: float) -> float:
    # Event timestamps are serialized decimals. Avoid binary subtraction making
    # an exact 20-second interval appear infinitesimally shorter than its bound.
    return float(Decimal(str(finish)) - Decimal(str(start)))


def unavailable_interval_start(record: dict[str, object], maximum: float) -> float:
    started = record["interval_started_monotonic_seconds"]
    probe_started = record["probe_started_monotonic_seconds"]
    reported = record["monotonic_seconds"]
    require(is_number(started) and is_number(probe_started) and is_number(reported),
            "watchdog unavailable probe timing is invalid")
    require(0 <= started <= probe_started <= reported,
            "watchdog unavailable probe timing is out of order")
    # Reporting happens after a bounded failed read/inspection. The complete
    # last-safe-to-recovery interval, not merely the polling delay, is bounded.
    require(elapsed_interval(started, reported) < maximum,
            "watchdog unavailable interval exceeded the bound before reporting")
    return float(started)


def verify_production_event_log(
    text: str, max_unsafe_seconds: float, allow_test_tools: bool = False
) -> dict[str, object]:
    schemas = {
        "watchdog_started": {
            "event", "monotonic_seconds", "parent_pid", "mode", "probe_contract",
            "direct_host_families",
        },
        "watchdog_ready": {
            "event", "monotonic_seconds", "mode", "probe_contract", "direct_host_families",
        },
        "proxy_environment_probe": {
            "event", "monotonic_seconds", "mode", "probe_contract", "direct_host_families",
            "logical_direct_probe_count", "live_https_response_count", "boundary_probe_count",
            "no_proxy_sha256", "unauthenticated_https_probe_verified",
            "activity_absence_verified",
        },
        "operator_safety_missing": {
            "event", "monotonic_seconds", "reason", "interval_started_monotonic_seconds",
            "probe_started_monotonic_seconds",
        },
        "operator_safety_recovered": {
            "event", "monotonic_seconds", "mode", "probe_contract", "direct_host_families",
        },
        "production_cleanup_started": {
            "event", "monotonic_seconds", "reason",
        },
        "production_client_quiesced": {
            "event", "monotonic_seconds", "client_kind",
        },
        "production_cleanup_verified": {
            "event", "monotonic_seconds", "reason", "client_quiesced", "pac_disabled",
            "environment_cleared", "dwell_seconds", "final_safe",
        },
        "watchdog_completed": {
            "event", "monotonic_seconds", "reason", "mode", "probe_contract",
            "safe_probe_count", "proxy_environment_probe_count",
            "production_cleanup_verified",
        },
    }
    for fields in schemas.values():
        fields.add("tooling_contract")
    records = parse_clean_records(text, schemas)
    require(records[0]["event"] == "watchdog_started", "production watchdog did not start cleanly")
    require(records[-1]["event"] == "watchdog_completed", "production watchdog did not complete cleanly")
    for event in (
        "watchdog_started", "watchdog_ready", "proxy_environment_probe",
        "production_cleanup_started", "production_client_quiesced",
        "production_cleanup_verified", "watchdog_completed",
    ):
        require(sum(record["event"] == event for record in records) == 1,
                f"production watchdog {event} count is not exactly one")

    started = records[0]
    require(isinstance(started["parent_pid"], int) and not isinstance(started["parent_pid"], bool)
            and started["parent_pid"] > 1, "production watchdog parent PID is invalid")
    validate_production_contract(started, allow_test_tools)
    ready = next(record for record in records if record["event"] == "watchdog_ready")
    validate_production_contract(ready, allow_test_tools)
    probe = next(record for record in records if record["event"] == "proxy_environment_probe")
    validate_production_contract(probe, allow_test_tools)
    require(
        probe["logical_direct_probe_count"] == len(PRODUCTION_LOGICAL_DIRECT_HOSTS)
        and probe["live_https_response_count"] == len(PRODUCTION_LIVE_HTTPS_HOSTS)
        and probe["boundary_probe_count"] == len(PRODUCTION_BOUNDARY_HOSTS),
        "production proxy-environment probe counts are invalid",
    )
    require(probe["no_proxy_sha256"] == EXPECTED_NO_PROXY_SHA256,
            "production watchdog NO_PROXY identity is invalid")
    require(probe["unauthenticated_https_probe_verified"] is True
            and probe["activity_absence_verified"] is True,
            "production proxy-environment evidence is incomplete")

    active_interval: float | None = None
    interval_count = 0
    max_interval = 0.0
    for record in records:
        if record["event"] == "operator_safety_missing":
            require(active_interval is None, "production watchdog reported nested unavailable intervals")
            require(record["reason"] in {"dashboard_unavailable", "routing_inspection_unavailable"},
                    "production watchdog unavailable reason is invalid")
            active_interval = unavailable_interval_start(record, max_unsafe_seconds)
        elif record["event"] == "operator_safety_recovered":
            require(active_interval is not None, "production watchdog recovered without an interval")
            validate_production_contract(record, allow_test_tools)
            duration = elapsed_interval(active_interval, float(record["monotonic_seconds"]))
            require(0 <= duration < max_unsafe_seconds,
                    "production unavailable interval exceeded the bound")
            max_interval = max(max_interval, duration)
            interval_count += 1
            active_interval = None
    require(active_interval is None, "production watchdog completed with an unavailable interval")

    cleanup_started = next(record for record in records if record["event"] == "production_cleanup_started")
    client = next(record for record in records if record["event"] == "production_client_quiesced")
    cleanup = next(record for record in records if record["event"] == "production_cleanup_verified")
    completed = records[-1]
    ordered = [
        records.index(item)
        for item in (probe, ready, cleanup_started, client, cleanup, completed)
    ]
    require(ordered == sorted(ordered) and len(set(ordered)) == len(ordered),
            "production cleanup events are out of order")
    require(cleanup_started["reason"] == "finish_requested"
            and cleanup["reason"] == "finish_requested",
            "production cleanup reason is invalid")
    require(client["client_kind"] == "foreground", "production client kind is invalid")
    require(cleanup["client_quiesced"] is True and cleanup["pac_disabled"] is True
            and cleanup["environment_cleared"] is True and cleanup["final_safe"] is True,
            "production cleanup was not fully verified")
    dwell = cleanup["dwell_seconds"]
    require(
        is_number(dwell) and float(dwell) == PRODUCTION_CLEANUP_DWELL_SECONDS,
        "production cleanup dwell is not the required three seconds",
    )
    cleanup_elapsed = (
        float(cleanup["monotonic_seconds"])
        - float(cleanup_started["monotonic_seconds"])
    )
    require(
        cleanup_elapsed + 0.000002 >= 2 * float(dwell),
        "production cleanup did not span two dwell windows",
    )
    require(
        completed["reason"] == "production_finish_cleanup"
        and completed["mode"] == "production"
        and completed["probe_contract"] == PRODUCTION_PROBE_CONTRACT
        and completed["production_cleanup_verified"] is True,
        "production watchdog completion is invalid",
    )
    require(isinstance(completed["safe_probe_count"], int)
            and not isinstance(completed["safe_probe_count"], bool)
            and completed["safe_probe_count"] > 0,
            "production watchdog did not complete a safe probe")
    require(completed["proxy_environment_probe_count"] == 1,
            "production watchdog proxy-environment count is invalid")
    return {
        "qualification_contract": (
            TEST_TOOLING_CONTRACT
            if allow_test_tools
            else "macos_production_routing_watchdog_evidence_v1"
        ),
        "tooling_contract": (
            TEST_TOOLING_CONTRACT
            if allow_test_tools
            else PRODUCTION_TOOLING_CONTRACT
        ),
        "watchdog_verified": True,
        "mode": "production",
        "traffic_mode": "all_plus_exclusions",
        "probe_contract": PRODUCTION_PROBE_CONTRACT,
        "direct_host_families": DIRECT_HOST_FAMILIES,
        "logical_direct_hosts": PRODUCTION_LOGICAL_DIRECT_HOSTS,
        "logical_direct_probe_count": len(PRODUCTION_LOGICAL_DIRECT_HOSTS),
        "live_https_response_hosts": PRODUCTION_LIVE_HTTPS_HOSTS,
        "live_https_response_count": len(PRODUCTION_LIVE_HTTPS_HOSTS),
        "boundary_hosts": PRODUCTION_BOUNDARY_HOSTS,
        "boundary_probe_count": len(PRODUCTION_BOUNDARY_HOSTS),
        "proxy_environment_verified": True,
        "proxy_environment_probe_count": 1,
        "activity_absence_verified": True,
        "production_client_quiesced": True,
        "production_cleanup_verified": True,
        "authenticated_finish_verified": True,
        "cleanup_dwell_seconds": dwell,
        "unsafe_pac_grace_allowed": False,
        "max_unsafe_interval": 0,
        "unavailability_interval_count": interval_count,
        "max_unavailability_interval": round(max_interval, 6),
        "safe_probe_count": completed["safe_probe_count"],
    }


def verify_event_log(
    path: Path,
    max_unsafe_seconds: float,
    mode: str = "fixture",
    allow_test_tools: bool = False,
) -> dict[str, object]:
    try:
        payload = read_private_regular_file(path)
        text = payload.decode("utf-8", errors="strict")
    except UnicodeError as error:
        raise EvidenceError("watchdog event log is not UTF-8") from error
    if mode == "production":
        summary = verify_production_event_log(
            text, max_unsafe_seconds, allow_test_tools
        )
        summary["event_log_sha256"] = hashlib.sha256(payload).hexdigest()
        return summary
    require(text.endswith("\n"), "watchdog event log is not newline terminated")
    lines = text.splitlines()
    require(0 < len(lines) <= MAX_EVENT_COUNT, "watchdog event count is invalid")

    schemas = {
        "watchdog_started": {
            "event", "monotonic_seconds", "parent_pid", "probe_contract",
            "direct_host_families",
        },
        "watchdog_ready": {
            "event", "monotonic_seconds", "probe_contract", "direct_host_families",
        },
        "proxy_environment_probe": {
            "event", "monotonic_seconds", "probe_contract", "direct_host_families",
            "direct_probe_count", "no_proxy_sha256",
        },
        "operator_safety_missing": {
            "event", "monotonic_seconds", "reason", "interval_started_monotonic_seconds",
            "probe_started_monotonic_seconds",
        },
        "operator_safety_recovered": {
            "event", "monotonic_seconds", "probe_contract", "direct_host_families",
        },
        "operator_safety_inactive": {
            "event", "monotonic_seconds", "reason",
        },
        "watchdog_completed": {
            "event", "monotonic_seconds", "reason", "probe_contract", "safe_probe_count",
            "proxy_environment_probe_count",
        },
    }
    records: list[dict[str, object]] = []
    prior_timestamp = -1.0
    for index, line in enumerate(lines, start=1):
        require(len(line.encode("utf-8")) <= 4096, f"watchdog event {index} is oversized")
        try:
            record = json.loads(line)
        except json.JSONDecodeError as error:
            raise EvidenceError(f"watchdog event {index} is invalid JSON") from error
        require(isinstance(record, dict), f"watchdog event {index} is not an object")
        event = record.get("event")
        require(isinstance(event, str) and event in schemas, f"watchdog event {index} is not clean")
        require(set(record) == schemas[event], f"watchdog event {index} has an unsafe schema")
        timestamp = record["monotonic_seconds"]
        require(is_number(timestamp) and timestamp >= 0, f"watchdog event {index} has an invalid timestamp")
        require(timestamp >= prior_timestamp, "watchdog event timestamps are out of order")
        prior_timestamp = float(timestamp)
        records.append(record)

    require(records[0]["event"] == "watchdog_started", "watchdog did not start cleanly")
    require(records[-1]["event"] == "watchdog_completed", "watchdog did not complete cleanly")
    require(
        sum(record["event"] == "watchdog_started" for record in records) == 1,
        "watchdog start count is not exactly one",
    )
    require(
        sum(record["event"] == "watchdog_ready" for record in records) == 1,
        "watchdog ready count is not exactly one",
    )
    require(
        sum(record["event"] == "watchdog_completed" for record in records) == 1,
        "watchdog completion count is not exactly one",
    )
    require(
        sum(record["event"] == "proxy_environment_probe" for record in records) == 1,
        "watchdog proxy-environment probe count is not exactly one",
    )

    started = records[0]
    require(
        isinstance(started["parent_pid"], int)
        and not isinstance(started["parent_pid"], bool)
        and started["parent_pid"] > 1,
        "watchdog parent PID is invalid",
    )
    validate_contract(started)

    active_interval: float | None = None
    interval_count = 0
    max_interval = 0.0
    ready_seen = False
    for record in records[1:]:
        event = record["event"]
        timestamp = float(record["monotonic_seconds"])
        if event == "watchdog_ready":
            require(not ready_seen, "watchdog became ready more than once")
            validate_contract(record)
            ready_seen = True
        elif event == "proxy_environment_probe":
            validate_contract(record)
            require(record["direct_probe_count"] == 4,
                    "watchdog proxy environment did not probe four families")
            digest = record["no_proxy_sha256"]
            require(digest == FIXTURE_INITIAL_NO_PROXY_SHA256,
                    "watchdog NO_PROXY identity is invalid")
        elif event == "operator_safety_missing":
            require(active_interval is None, "watchdog reported nested unsafe intervals")
            require(
                record["reason"] in {"dashboard_unavailable", "routing_inspection_unavailable"},
                "watchdog unsafe interval has an invalid reason",
            )
            active_interval = unavailable_interval_start(record, max_unsafe_seconds)
        elif event in {"operator_safety_recovered", "operator_safety_inactive"}:
            require(active_interval is not None, "watchdog recovered without an unsafe interval")
            if event == "operator_safety_recovered":
                validate_contract(record)
            else:
                require(record["reason"] == "exact_pac_no_longer_enabled",
                        "watchdog inactive routing reason is wrong")
            duration = elapsed_interval(active_interval, timestamp)
            require(0 <= duration < max_unsafe_seconds, "watchdog unsafe interval exceeded the bound")
            max_interval = max(max_interval, duration)
            interval_count += 1
            active_interval = None
        elif event == "watchdog_completed":
            require(active_interval is None, "watchdog completed with an unrecovered unsafe interval")
            require(record["reason"] == "exact_pac_no_longer_enabled", "watchdog completion reason is wrong")
            require(record["probe_contract"] == PROBE_CONTRACT, "watchdog completion contract is wrong")
            count = record["safe_probe_count"]
            require(
                isinstance(count, int) and not isinstance(count, bool) and count > 0,
                "watchdog did not complete any safe probes",
            )
            proxy_count = record["proxy_environment_probe_count"]
            require(proxy_count == 1, "watchdog completion has the wrong proxy-environment count")

    require(ready_seen, "watchdog never proved the direct-host probe contract")
    completed = records[-1]
    return {
        "qualification_contract": "macos_routing_watchdog_evidence_v1",
        "watchdog_verified": True,
        "probe_contract": PROBE_CONTRACT,
        "direct_host_families": DIRECT_HOST_FAMILIES,
        "safe_probe_count": completed["safe_probe_count"],
        "proxy_environment_verified": True,
        "proxy_environment_probe_count": completed["proxy_environment_probe_count"],
        "unsafe_pac_grace_allowed": False,
        "max_unsafe_interval": 0,
        "unavailability_interval_count": interval_count,
        "max_unavailability_interval": round(max_interval, 6),
        "event_log_sha256": hashlib.sha256(payload).hexdigest(),
    }


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument("--mode", choices=("fixture", "production"), default="fixture")
    parser.add_argument("--event-log", required=True)
    parser.add_argument("--summary", required=True)
    parser.add_argument("--max-unsafe-seconds", type=float, default=20.0)
    parser.add_argument("--allow-unqualified-test-tools", action="store_true")
    args = parser.parse_args()
    require(
        math.isfinite(args.max_unsafe_seconds) and 0 < args.max_unsafe_seconds <= 20,
        "maximum unsafe interval must be in (0, 20] seconds",
    )
    require(
        not args.allow_unqualified_test_tools or args.mode == "production",
        "unqualified test tools are valid only for production-path unit fixtures",
    )
    require(not Path(args.summary).exists(), "watchdog summary already exists")
    return args


def write_new_private_json(path: Path, value: object) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(path, flags, 0o600)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            descriptor = -1
            json.dump(value, stream, indent=2, sort_keys=True)
            stream.write("\n")
    finally:
        if descriptor >= 0:
            os.close(descriptor)


def main() -> int:
    try:
        args = parse_args()
        summary = verify_event_log(
            Path(args.event_log),
            args.max_unsafe_seconds,
            args.mode,
            args.allow_unqualified_test_tools,
        )
        write_new_private_json(Path(args.summary), summary)
        return 0
    except (EvidenceError, OSError) as error:
        print(f"verify-macos-routing-watchdog: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
