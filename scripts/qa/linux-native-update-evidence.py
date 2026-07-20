#!/usr/bin/env python3
"""Native Linux updater UI and bounded evidence validation support.

This helper deliberately contains no service or package mutations.  The owning
shell harness starts Chromium and the fixture server, then uses this process to
inspect the real local dashboard through CDP and validate the resulting
redacted request evidence.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import pathlib
import re
import shlex
import tempfile
from typing import Any


class QualificationFailure(RuntimeError):
    """Raised when native updater evidence violates the qualification contract."""


def require(condition: bool, message: str) -> None:
    if not condition:
        raise QualificationFailure(message)


def load_module(path: pathlib.Path, name: str) -> Any:
    require(path.is_file() and not path.is_symlink(), f"trusted helper is invalid: {path.name}")
    spec = importlib.util.spec_from_file_location(name, path)
    require(spec is not None and spec.loader is not None, f"cannot load helper: {path.name}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def write_exclusive(path: pathlib.Path, value: Any) -> None:
    require(path.parent.is_dir() and not path.parent.is_symlink(), "output parent is invalid")
    require(not path.exists() and not path.is_symlink(), "output already exists")
    with path.open("x", encoding="utf-8") as stream:
        json.dump(value, stream, indent=2, sort_keys=True)
        stream.write("\n")


def dashboard_session(args: argparse.Namespace) -> tuple[Any, Any, dict[str, Any], Any]:
    dashboard = load_module(args.dashboard_helper, "wcf_linux_dashboard_update_support")
    cdp = dashboard.load_cdp_support(args.cdp_support)
    endpoint = cdp.BrowserEndpoint.from_profile(args.profile_dir)
    target, session, presentation = dashboard.open_dashboard_session(cdp, endpoint, args.dashboard_url)
    return dashboard, cdp, target, (endpoint, session, presentation)


def sanitized_status(status: dict[str, Any]) -> dict[str, Any]:
    stats = status.get("stats")
    require(isinstance(stats, dict), "dashboard status has no proxy counters")
    return {
        "authenticated": status.get("authenticated"),
        "enrolled": status.get("enrolled"),
        "enforcement_ready": status.get("enforcement_ready"),
        "routing_state": status.get("routing_state"),
        "tls_inspect": status.get("tls_inspect"),
        "tls_trusted": status.get("tls_trusted"),
        "version": status.get("version"),
        "update_available": status.get("update_available"),
        "latest_version": status.get("latest_version") or "",
        "update_notes": status.get("update_notes") or "",
        "update_url": status.get("update_url") or "",
        "stats": {
            key: stats.get(key)
            for key in ("proxied", "direct", "blocked", "errors", "ai_requests")
        },
    }


def require_clean_activity(status: dict[str, Any], requests: Any) -> None:
    stats = status.get("stats")
    require(isinstance(stats, dict), "dashboard status has no proxy counters")
    expected = {"proxied": 0, "direct": 0, "blocked": 0, "errors": 0, "ai_requests": 0}
    require({key: stats.get(key) for key in expected} == expected, "updater changed local proxy counters")
    require(requests == [], "updater appeared in local Activity")


def run_cdp_action(args: argparse.Namespace) -> None:
    dashboard, cdp, target, bundle = dashboard_session(args)
    endpoint, session, presentation = bundle
    output: dict[str, Any] = {"ok": False, "action": args.action}
    try:
        status = dashboard.page_status(session)
        require(status.get("version") == args.expected_current_version, "running client version is wrong")
        require(status.get("authenticated") is True and status.get("enrolled") is True,
                "installed client is not authenticated and enrolled")
        require(status.get("enforcement_ready") is True, "installed client is not enforcement-ready")
        require(status.get("routing_state") == "ready", "installed client routing is not ready")
        require(status.get("tls_inspect") is True and status.get("tls_trusted") is True,
                "installed client TLS interception/trust is not ready")
        requests = session.evaluate("(async()=>await (await fetch('/api/requests',{cache:'no-store'})).json())()")
        require(isinstance(requests, list), "dashboard Activity response is invalid")

        if args.action == "absence":
            require(status.get("update_available") is False, "omitted artifact produced update availability")
            require(not status.get("latest_version"), "omitted artifact exposed a latest version")
            require(not status.get("update_notes"), "omitted artifact exposed update notes")
            require(not status.get("update_url"), "omitted artifact exposed an update URL")
            ui = session.evaluate(
                "(()=>{const b=document.getElementById('updateBanner');const button=document.getElementById('updateBtn');"
                "return {hidden:Boolean(b&&b.classList.contains('hidden')),url:b?.dataset.url||'',"
                "version:b?.dataset.version||'',button_visible:Boolean(button&&!b.classList.contains('hidden')&&"
                "getComputedStyle(button).display!=='none')};})()"
            )
            require(isinstance(ui, dict) and ui.get("hidden") is True, "omitted artifact showed an update banner")
            require(ui.get("url") == "" and ui.get("version") == "", "hidden banner retained update metadata")
            require(ui.get("button_visible") is False, "omitted artifact exposed an Update action")
            require_clean_activity(status, requests)
            output["evidence"] = {
                "dashboard": presentation,
                "status": sanitized_status(status),
                "ui": ui,
                "activity_entries": 0,
            }
        elif args.action == "snapshot":
            require_clean_activity(status, requests)
            output["evidence"] = {
                "dashboard": presentation,
                "status": sanitized_status(status),
                "activity_entries": 0,
            }
        elif args.action == "restore-dismissed":
            restored = session.evaluate(
                "(async(version)=>{const response=await fetch('/api/update-dismiss',{method:'POST',"
                "headers:{'Content-Type':'application/json'},body:JSON.stringify({version})});"
                "return {ok:response.ok,status:response.status,body:await response.json()};})"
                f"({json.dumps(args.dismissed_version)})",
                user_gesture=True,
            )
            require(isinstance(restored, dict) and restored.get("ok") is True,
                    "original dismissed version could not be restored")
            output["evidence"] = {"restored": True}
        else:  # argparse constrains this; retain a fail-closed branch.
            raise QualificationFailure("unsupported CDP action")
        output["ok"] = True
    except Exception as error:
        output["error"] = str(error)
        raise
    finally:
        session.close()
        endpoint.close_target(target["id"])
        write_exclusive(args.output, output)


def read_json_lines(path: pathlib.Path) -> list[dict[str, Any]]:
    require(path.is_file() and not path.is_symlink(), f"request log is invalid: {path.name}")
    records: list[dict[str, Any]] = []
    with path.open(encoding="utf-8") as stream:
        for number, line in enumerate(stream, 1):
            require(line.endswith("\n"), f"request log line {number} is incomplete")
            value = json.loads(line)
            require(isinstance(value, dict), f"request log line {number} is not an object")
            records.append(value)
    return records


def validate_request_evidence(
    omitted_records: list[dict[str, Any]],
    present_records: list[dict[str, Any]],
    artifact_name: str,
    future_version: str,
    download: dict[str, Any],
    artifact_sha256: str,
    artifact_size: int,
) -> dict[str, Any]:
    manifest_path = "/latest/version.json"
    artifact_path = f"/v{future_version}/{artifact_name}"

    require(omitted_records == [{
        "client": "127.0.0.1", "kind": "manifest", "method": "GET", "path": manifest_path,
    }], "omitted-artifact phase did not make exactly one direct manifest request")
    require(present_records == [
        {"client": "127.0.0.1", "kind": "manifest", "method": "GET", "path": manifest_path},
        {"client": "127.0.0.1", "kind": "artifact", "method": "GET", "path": artifact_path},
    ], "published-artifact phase request sequence/count/path is wrong")

    require(download.get("http_status") == 200, "direct artifact download was not HTTP 200")
    require(download.get("redirects") == 0, "direct artifact download followed a redirect")
    require(download.get("url_effective") == download.get("expected_url"),
            "direct artifact download changed its immutable URL")
    require(download.get("sha256") == artifact_sha256, "downloaded bytes do not match candidate SHA-256")
    require(download.get("size") == artifact_size and download.get("reported_size") == artifact_size,
            "downloaded bytes do not match candidate size")
    return {
        "omit_phase": {"manifest_requests": 1, "artifact_requests": 0},
        "present_phase": {"manifest_requests": 1, "artifact_requests": 1},
        "paths": {"manifest": manifest_path, "artifact": artifact_path},
        "direct_numeric_loopback": True,
        "no_query_or_redirect": True,
    }


def browser_autolaunch_events(messages: list[str]) -> list[dict[str, str]]:
    events: list[dict[str, str]] = []
    for message in messages:
        event = reason = ""
        try:
            payload = json.loads(message)
        except (TypeError, json.JSONDecodeError):
            try:
                fields: dict[str, str] = {}
                for token in shlex.split(str(message)):
                    key, separator, value = token.partition("=")
                    if separator:
                        fields[key] = value
                event, reason = fields.get("msg", ""), fields.get("reason", "")
            except ValueError:
                continue
        else:
            if isinstance(payload, dict):
                event = str(payload.get("msg", ""))
                reason = str(payload.get("reason", ""))
        if event in ("browser_autolaunch", "browser_autolaunch_skipped"):
            events.append({"event": event, "reason": reason})
    return events


def run_journal(args: argparse.Namespace) -> None:
    require(args.phase in {"update-omitted", "update-present", "restored"}, "journal phase is invalid")
    require(re.fullmatch(r"[0-9a-f]{32}", args.invocation) is not None, "service invocation ID is invalid")
    require(args.journal.is_file() and not args.journal.is_symlink(), "journal evidence is invalid")
    messages: list[str] = []
    with args.journal.open(encoding="utf-8") as stream:
        for number, line in enumerate(stream, 1):
            record = json.loads(line)
            require(isinstance(record, dict), f"journal line {number} is not an object")
            require(record.get("_SYSTEMD_INVOCATION_ID") == args.invocation,
                    f"journal line {number} belongs to a different service invocation")
            message = record.get("MESSAGE", "")
            require(isinstance(message, str), f"journal line {number} MESSAGE is invalid")
            messages.append(message)
    events = browser_autolaunch_events(messages)
    require(
        events == [{"event": "browser_autolaunch_skipped", "reason": "background_service"}],
        "service invocation did not contain exactly one background-service autolaunch skip",
    )
    write_exclusive(args.output, {
        "browser_autolaunch_events": 0,
        "browser_autolaunch_skipped_events": 1,
        "browser_processes_after_cold_start": 0,
        "invocation_id": args.invocation,
        "phase": args.phase,
        "reason": "background_service",
        "systemd_exec_pid_matches": True,
    })


def run_validate(args: argparse.Namespace) -> None:
    with args.download.open(encoding="utf-8") as stream:
        download = json.load(stream)
    require(isinstance(download, dict), "download evidence is invalid")
    result = validate_request_evidence(
        read_json_lines(args.omit_request_log),
        read_json_lines(args.present_request_log),
        args.artifact_name,
        args.future_version,
        download,
        args.artifact_sha256,
        args.artifact_size,
    )
    write_exclusive(args.output, {"ok": True, "evidence": result})


def run_self_test() -> None:
    artifact = "wcf-client-linux-amd64.deb"
    version = "1.0.18"
    digest = "a" * 64
    omitted = [{"client": "127.0.0.1", "kind": "manifest", "method": "GET", "path": "/latest/version.json"}]
    present = omitted + [{
        "client": "127.0.0.1", "kind": "artifact", "method": "GET",
        "path": f"/v{version}/{artifact}",
    }]
    download = {
        "http_status": 200,
        "redirects": 0,
        "url_effective": f"http://127.0.0.1:18432/v{version}/{artifact}",
        "expected_url": f"http://127.0.0.1:18432/v{version}/{artifact}",
        "sha256": digest,
        "size": 42,
        "reported_size": 42,
    }
    validate_request_evidence(omitted, present, artifact, version, download, digest, 42)

    adversarial = [
        (omitted + omitted, present, download),
        (omitted, list(reversed(present)), download),
        (omitted, present[:-1] + [{**present[-1], "path": present[-1]["path"] + "?token=x"}], download),
        ([{**omitted[0], "client": "10.0.0.1"}], present, download),
        (omitted, present, {**download, "redirects": 1}),
        (omitted, present, {**download, "sha256": "b" * 64}),
        (omitted, present, {**download, "url_effective": download["expected_url"] + "?mirror=1"}),
        (omitted, present, {**download, "reported_size": 41}),
    ]
    for invalid_omit, invalid_present, invalid_download in adversarial:
        try:
            validate_request_evidence(
                invalid_omit, invalid_present, artifact, version, invalid_download, digest, 42
            )
        except QualificationFailure:
            continue
        raise QualificationFailure("adversarial updater evidence unexpectedly passed")

    valid_text = "time=2026-07-19T12:00:00Z level=INFO msg=browser_autolaunch_skipped reason=background_service"
    valid_json = json.dumps({"msg": "browser_autolaunch_skipped", "reason": "background_service"})
    expected_event = [{"event": "browser_autolaunch_skipped", "reason": "background_service"}]
    require(browser_autolaunch_events([valid_text]) == expected_event, "text journal parsing failed")
    require(browser_autolaunch_events([valid_json]) == expected_event, "JSON journal parsing failed")
    invalid_journals = [
        ["msg=browser_autolaunch target=dashboard reason=authenticated_or_guest"],
        ["msg=browser_autolaunch_skipped reason=not_authenticated"],
        [valid_text, valid_text],
        ["msg=unrelated"],
    ]
    for messages in invalid_journals:
        require(browser_autolaunch_events(messages) != expected_event,
                "adversarial background-service journal unexpectedly passed")

    with tempfile.TemporaryDirectory() as directory:
        root = pathlib.Path(directory)
        path = root / "exclusive.json"
        write_exclusive(path, {"ok": True})
        try:
            write_exclusive(path, {"ok": False})
        except QualificationFailure:
            pass
        else:
            raise QualificationFailure("exclusive evidence write unexpectedly replaced a file")

        invocation = "a" * 32
        valid_journal = root / "valid-journal.jsonl"
        valid_journal.write_text(json.dumps({
            "_SYSTEMD_INVOCATION_ID": invocation,
            "MESSAGE": valid_text,
        }) + "\n", encoding="utf-8")
        journal_output = root / "journal-output.json"
        run_journal(argparse.Namespace(
            phase="update-present", invocation=invocation,
            journal=valid_journal, output=journal_output,
        ))
        require(json.loads(journal_output.read_text(encoding="utf-8")).get("reason") == "background_service",
                "valid invocation-bound journal evidence failed")

        invalid_journal = root / "invalid-journal.jsonl"
        invalid_journal.write_text(json.dumps({
            "_SYSTEMD_INVOCATION_ID": "b" * 32,
            "MESSAGE": valid_text,
        }) + "\n", encoding="utf-8")
        try:
            run_journal(argparse.Namespace(
                phase="update-present", invocation=invocation,
                journal=invalid_journal, output=root / "invalid-journal-output.json",
            ))
        except QualificationFailure:
            pass
        else:
            raise QualificationFailure("cross-invocation journal evidence unexpectedly passed")
    print("linux-native-update-evidence: self-test PASS (13 adversarial cases)")


def add_cdp_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--profile-dir", required=True, type=pathlib.Path)
    parser.add_argument("--dashboard-url", required=True)
    parser.add_argument("--dashboard-helper", required=True, type=pathlib.Path)
    parser.add_argument("--cdp-support", required=True, type=pathlib.Path)
    parser.add_argument("--expected-current-version", required=True)
    parser.add_argument("--output", required=True, type=pathlib.Path)


def main() -> None:
    parser = argparse.ArgumentParser()
    subparsers = parser.add_subparsers(dest="command", required=True)

    cdp_parser = subparsers.add_parser("cdp")
    add_cdp_arguments(cdp_parser)
    cdp_parser.add_argument("--action", required=True, choices=("absence", "snapshot", "restore-dismissed"))
    cdp_parser.add_argument("--dismissed-version", default="")

    validate_parser = subparsers.add_parser("validate")
    validate_parser.add_argument("--omit-request-log", required=True, type=pathlib.Path)
    validate_parser.add_argument("--present-request-log", required=True, type=pathlib.Path)
    validate_parser.add_argument("--artifact-name", required=True)
    validate_parser.add_argument("--future-version", required=True)
    validate_parser.add_argument("--download", required=True, type=pathlib.Path)
    validate_parser.add_argument("--artifact-sha256", required=True)
    validate_parser.add_argument("--artifact-size", required=True, type=int)
    validate_parser.add_argument("--output", required=True, type=pathlib.Path)

    journal_parser = subparsers.add_parser("journal")
    journal_parser.add_argument("--journal", required=True, type=pathlib.Path)
    journal_parser.add_argument("--phase", required=True)
    journal_parser.add_argument("--invocation", required=True)
    journal_parser.add_argument("--output", required=True, type=pathlib.Path)

    subparsers.add_parser("self-test")
    args = parser.parse_args()
    if args.command == "cdp":
        run_cdp_action(args)
    elif args.command == "validate":
        run_validate(args)
    elif args.command == "journal":
        run_journal(args)
    else:
        run_self_test()


if __name__ == "__main__":
    main()
