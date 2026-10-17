#!/usr/bin/env python3
"""Enroll one native Chromium extension profile into a real QA organization."""

import argparse
import importlib.util
import json
import os
import pathlib
import sys
import urllib.parse


class ProductExtensionFailure(RuntimeError):
    pass


def require(condition, message):
    if not condition:
        raise ProductExtensionFailure(message)


def load_cdp_helper():
    path = pathlib.Path(__file__).with_name("linux-extension-cdp.py")
    require(path.is_file() and not path.is_symlink(), "trusted extension CDP helper is unavailable")
    spec = importlib.util.spec_from_file_location("wcf_linux_extension_cdp", path)
    require(spec is not None and spec.loader is not None, "could not load trusted extension CDP helper")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def exact_custom_rule(bundle, rule_id, action):
    matches = [rule for rule in bundle.get("custom_rules") or [] if rule.get("id") == rule_id]
    require(len(matches) == 1, f"signed bundle does not contain exactly one custom rule {rule_id}")
    rule = matches[0]
    require(rule.get("status") == "active", f"custom rule {rule_id} is not active")
    require(rule.get("configured_action") == action, f"custom rule {rule_id} configured action is wrong")
    require(rule.get("effective_action") == action, f"custom rule {rule_id} effective action is wrong")
    return rule


def validate_bundle(bundle, args, phase):
    require(len(bundle.get("managed_rules") or []) == 51, "signed bundle does not contain 51 managed rules")
    require(len(bundle.get("custom_rules") or []) == 2, "signed bundle does not contain the two UI-created rules")
    exact_custom_rule(bundle, args.monitor_rule_id, "monitor")
    exact_custom_rule(bundle, args.block_rule_id, "block")
    application = bundle.get("application_policy") or {}
    expected_mode = "denylist" if phase == "application-block" else "monitor_only"
    expected_intent = "block" if phase == "application-block" else "inherit"
    require(application.get("mode") == expected_mode,
            f"application policy mode is not {expected_mode}")
    services = [
        service
        for service in application.get("services") or []
        if service.get("id") == args.application_id
    ]
    require(len(services) == 1, "signed bundle has the wrong application inventory")
    require(services[0].get("domain") == args.application_domain, "signed application domain is wrong")
    require(services[0].get("intent") == expected_intent, "signed application intent is wrong")


def product_case(cdp, bundle, case_id, sample, rule_id="", blocked=False):
    outcomes = [cdp.rule_outcome(bundle, rule_id)] if rule_id else []
    return {
        "id": case_id,
        "sample": sample,
        "expected_block": blocked,
        "expected_matched_rules": [outcome["rule_id"] for outcome in outcomes],
        "expected_rule_outcomes": outcomes,
        "expected_application": {
            "service_id": "claude",
            "intent": "inherit",
            "disposition": "monitor",
            "reason_code": "application_monitor_only",
        },
    }


def run(args):
    cdp = load_cdp_helper()
    endpoint = cdp.BrowserEndpoint.from_profile(args.profile_dir)
    extension = cdp.extension_info(endpoint, args.extension_name, args.expected_extension_version)
    popup_target, popup = cdp.popup_session(endpoint, extension["id"])
    try:
        permission_granted = False
        observed_status = popup.evaluate(
            "(async()=>await chrome.runtime.sendMessage({type:'GET_STATUS'}))()"
        )
        enrolled = isinstance(observed_status, dict) and observed_status.get("enrolled") is True
        if args.phase == "application-block":
            require(not enrolled, "application-block phase requires a fresh extension enrollment")
            permission_granted = cdp.grant_protection_permissions(popup)
            status = cdp.enroll(popup, args.gateway_url, args.app_id, args.email)
        elif enrolled:
            # Pull the real policy transition before exercising the next phase.
            # sync_and_flush is also the trusted telemetry barrier for the prior
            # phase, so no browser is closed with an in-flight report.
            cdp.sync_and_flush(popup)
            status = cdp.poll(
                lambda: popup.evaluate(
                    "(async()=>await chrome.runtime.sendMessage({type:'GET_STATUS'}))()"
                ),
                lambda value: isinstance(value, dict)
                and value.get("enrolled") is True
                and value.get("enforcement_ready") is True,
                f"product profile did not restore enforcement for {args.phase}",
                timeout=30.0,
            )
        else:
            require(args.phase == "initial", "persisted enrollment is required for restart")
            permission_granted = cdp.grant_protection_permissions(popup)
            status = cdp.enroll(popup, args.gateway_url, args.app_id, args.email)
        require(cdp.permissions_ready(popup), "browser-wide protection permission is absent")
        state = cdp.sanitized_state(popup)
        require(state.get("app_id") == args.app_id, "stored App ID is wrong")
        require(state.get("gateway_url") == args.gateway_url.rstrip("/"), "stored gateway URL is wrong")
        validate_bundle(state["bundle"], args, args.phase)

        if args.phase == "application-block":
            application_url = (
                f"{args.page_base_url.rstrip('/')}/"
                f"{urllib.parse.quote(args.profile_name, safe='-')}/application-block"
            )
            navigation = cdp.application_navigation(
                endpoint,
                extension["id"],
                application_url,
                True,
            )
            require(navigation.get("requested_host") == args.application_domain,
                    "application block used the wrong host")
            require(navigation.get("blocked_page") is True and
                    navigation.get("final_scheme") == "chrome-extension",
                    "application policy did not produce the packaged block page")
            cases = [{
                "id": "application-block",
                "domain": args.application_domain,
                "path": urllib.parse.urlsplit(application_url).path,
                "expected_block": True,
                "expected_matched_rules": ["application-policy"],
                "expected_rule_outcomes": [],
                "expected_application": {
                    "service_id": args.application_id,
                    "intent": "block",
                    "disposition": "block",
                    "reason_code": "application_denylisted",
                },
                "policy_version": state["bundle"]["policy_version"],
                "bundle_version": state["bundle"]["bundle_version"],
                "navigation": navigation,
            }]
        elif args.phase == "restart":
            definitions = [
                product_case(
                    cdp,
                    state["bundle"],
                    "restart-baseline",
                    "ordinary extension product hello after browser restart",
                ),
                product_case(
                    cdp,
                    state["bundle"],
                    "restart-custom-block",
                    args.block_keyword,
                    args.block_rule_id,
                    blocked=True,
                ),
            ]
            cases = []
            for item in definitions:
                cases.append(cdp.exercise_case(
                    endpoint,
                    popup,
                    args.page_base_url,
                    args.profile_name,
                    item,
                    state["bundle"]["policy_version"],
                    state["bundle"]["bundle_version"],
                ))
        else:
            definitions = [
                product_case(cdp, state["bundle"], "baseline", "ordinary extension product hello"),
                product_case(
                    cdp,
                    state["bundle"],
                    "custom-monitor",
                    args.monitor_keyword,
                    args.monitor_rule_id,
                ),
                product_case(
                    cdp,
                    state["bundle"],
                    "custom-block",
                    args.block_keyword,
                    args.block_rule_id,
                    blocked=True,
                ),
            ]
            cases = []
            for item in definitions:
                cases.append(cdp.exercise_case(
                    endpoint,
                    popup,
                    args.page_base_url,
                    args.profile_name,
                    item,
                    state["bundle"]["policy_version"],
                    state["bundle"]["bundle_version"],
                ))
        sync = cdp.sync_and_flush(popup)
        final_state = cdp.sanitized_state(popup)
        require(final_state.get("event_queue_length") == 0, "extension event queue did not drain")
        require(final_state.get("device_id") == state.get("device_id"), "extension device identity changed")
        require(final_state.get("bundle") == state.get("bundle"), "signed bundle changed during the journey")
        evidence_state = dict(state)
        evidence_state.pop("app_id", None)
        evidence_state.pop("gateway_url", None)
        evidence_state["app_id_matches"] = True
        evidence_state["gateway_url_matches"] = True
        return {
            "schema_version": 1,
            "ok": True,
            "profile": args.profile_name,
            "phase": args.phase,
            "resumed": args.phase == "restart",
            "extension": extension,
            "permissions": {
                "http_all": True,
                "https_all": True,
                "granted_this_run": permission_granted,
            },
            "status": status,
            "sync": sync,
            "state": evidence_state,
            "cases": cases,
            "final_queue_length": final_state["event_queue_length"],
        }
    finally:
        popup.close()
        endpoint.close_target(popup_target["id"])


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--profile-dir", required=True, type=pathlib.Path)
    parser.add_argument("--gateway-url", required=True)
    parser.add_argument("--app-id", required=True)
    parser.add_argument("--email", required=True)
    parser.add_argument("--profile-name", required=True)
    parser.add_argument("--extension-name", default="Bypass Gateway Sensor")
    parser.add_argument("--expected-extension-version", default="0.2.0")
    parser.add_argument("--page-base-url", default="https://claude.ai/extension-e2e")
    parser.add_argument("--application-id", required=True)
    parser.add_argument("--application-domain", required=True)
    parser.add_argument("--monitor-rule-id", required=True)
    parser.add_argument("--monitor-keyword", required=True)
    parser.add_argument("--block-rule-id", required=True)
    parser.add_argument("--block-keyword", required=True)
    parser.add_argument("--output", required=True, type=pathlib.Path)
    parser.add_argument("--redact-enrollment", action="store_true")
    parser.add_argument("--phase", choices=("application-block", "initial", "restart"), default="")
    parser.add_argument("--resume", action="store_true")
    args = parser.parse_args()

    if args.resume:
        require(args.phase in ("", "restart"), "--resume conflicts with the selected phase")
        args.phase = "restart"
    elif not args.phase:
        args.phase = "initial"

    require(args.profile_dir.is_dir() and not args.profile_dir.is_symlink(), "profile directory is invalid")
    require(args.output.parent.is_dir() and not args.output.parent.is_symlink(), "output parent is invalid")
    require(not args.output.exists() and not args.output.is_symlink(), "refusing to replace output")
    require(args.gateway_url == "http://127.0.0.1:48082", "gateway URL is not the disposable product fixture")
    require(args.page_base_url == "https://claude.ai/extension-e2e", "page base URL is not the exact fixture")
    require(args.application_id == "claude", "application ID is not the exact fixture")
    require(args.application_domain == "claude.ai", "application domain is not the exact fixture")
    require(args.redact_enrollment, "credential-safe enrollment evidence is required")

    output = {"schema_version": 1, "ok": False}
    try:
        output = run(args)
    except Exception as error:
        output["error"] = str(error)
        raise
    finally:
        descriptor = os.open(args.output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            stream.write(json.dumps(output, indent=2, sort_keys=True) + "\n")


if __name__ == "__main__":
    try:
        main()
    except Exception as error:  # noqa: BLE001 - concise terminal evidence
        print(f"linux-extension-product-journey: {error}", file=sys.stderr)
        raise SystemExit(1)
