#!/usr/bin/env python3
"""Drive real Chromium traffic through an installed, routing-enabled Linux client."""

import argparse
import http.cookiejar
import importlib.util
import json
import os
import pathlib
import sys
import time
import urllib.error
import urllib.request


class ProductTrafficFailure(RuntimeError):
    pass


def require(condition, message):
    if not condition:
        raise ProductTrafficFailure(message)


def load_cdp_helper():
    path = pathlib.Path(__file__).with_name("linux-extension-cdp.py")
    require(path.is_file() and not path.is_symlink(), "trusted CDP helper is unavailable")
    spec = importlib.util.spec_from_file_location("wcf_linux_extension_cdp", path)
    require(spec is not None and spec.loader is not None, "could not load trusted CDP helper")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


class DashboardSession:
    def __init__(self, origin):
        self.origin = origin.rstrip("/")
        self.cookies = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            urllib.request.HTTPCookieProcessor(self.cookies),
        )
        self.csrf = ""

    def refresh(self):
        request = urllib.request.Request(
            self.origin + "/api/health",
            headers={"Accept": "application/json"},
        )
        with self.opener.open(request, timeout=5) as response:
            require(response.status == 200, "dashboard health did not seed a CSRF session")
            response.read()
        tokens = [cookie.value for cookie in self.cookies if cookie.name == "wcf_csrf"]
        require(len(tokens) == 1 and tokens[0], "dashboard CSRF cookie is missing or ambiguous")
        self.csrf = tokens[0]

    def json(self, path):
        require(path.startswith("/api/"), "dashboard path is outside the API")
        for attempt in range(2):
            if not self.csrf:
                self.refresh()
            request = urllib.request.Request(
                self.origin + path,
                headers={"Accept": "application/json", "X-WCF-CSRF": self.csrf},
            )
            try:
                with self.opener.open(request, timeout=5) as response:
                    require(response.status == 200, f"dashboard returned HTTP {response.status} for {path}")
                    return json.load(response)
            except urllib.error.HTTPError as error:
                if error.code != 403 or attempt != 0:
                    raise
                self.cookies.clear()
                self.csrf = ""
        raise ProductTrafficFailure(f"dashboard CSRF session could not read {path}")


def upstream_count(path):
    try:
        with open(path, encoding="utf-8") as stream:
            return sum(1 for line in stream if line.strip())
    except FileNotFoundError:
        return 0


def matching_outcome(entry, rule_id):
    return [
        item
        for item in entry.get("rule_outcomes") or []
        if item.get("rule_id") == rule_id
    ]


def require_application_evidence(entry, args):
    require(
        (entry.get("matched_rules") or []).count("application-policy") == 1,
        "application-policy marker is missing or duplicated",
    )
    expected = {
        "application_id": args.application_id,
        "application_intent": "inherit",
        "application_disposition": "monitor",
        "application_reason": "application_monitor_only",
    }
    for field, value in expected.items():
        require(entry.get(field) == value, f"{field} disagrees with the signed application policy")
    for field in ("policy_version", "bundle_version", "application_policy_version"):
        require(isinstance(entry.get(field), str) and entry[field], f"{field} is absent")


def wait_for_entry(dashboard, predicate, message, timeout=10.0):
    deadline = time.monotonic() + timeout
    last_entries = []
    while time.monotonic() < deadline:
        last_entries = dashboard.json("/api/requests")
        matches = [entry for entry in last_entries if predicate(entry)]
        if len(matches) == 1:
            return matches[0]
        if len(matches) > 1:
            raise ProductTrafficFailure(message + ": multiple matching entries")
        time.sleep(0.05)
    raise ProductTrafficFailure(f"{message}; observed {len(last_entries)} recent entries")


def exercise_prompt(cdp, session, dashboard, args, case_id, sample, expected_status, expected_hits, rule_id=""):
    prompt = f"{sample} [wcf-linux-product:{case_id}]"
    before_hits = upstream_count(args.upstream_hits)
    session.evaluate(
        "(()=>{window.__wcfLastResponse=null;"
        "const output=document.getElementById('wcf-extension-e2e-result');"
        "output.textContent='';delete output.dataset.status;"
        "const prompt=document.getElementById('wcf-extension-e2e-prompt');"
        f"prompt.value={json.dumps(prompt)};"
        "prompt.dispatchEvent(new Event('input',{bubbles:true}));"
        "document.getElementById('wcf-extension-e2e-submit').click();return true;})()",
        user_gesture=True,
    )
    observed = cdp.poll(
        lambda: session.evaluate("window.__wcfLastResponse"),
        lambda value: isinstance(value, dict) and isinstance(value.get("status"), int),
        f"Chromium did not complete {case_id}",
        timeout=20.0,
    )
    require(observed.get("status") == expected_status, f"{case_id} returned HTTP {observed.get('status')}")
    entry = wait_for_entry(
        dashboard,
        lambda item: item.get("user_prompt") == prompt,
        f"{case_id} did not appear in local Activity",
    )
    after_hits = upstream_count(args.upstream_hits)
    require(after_hits - before_hits == expected_hits, f"{case_id} reached upstream the wrong number of times")
    require(entry.get("request_id"), f"{case_id} has no request ID")
    require(entry.get("host") == args.application_domain, f"{case_id} used the wrong host")
    require(entry.get("path") == "/extension-e2e/linux-product/v1/chat/completions", f"{case_id} used the wrong path")
    require(entry.get("status_code") == expected_status, f"{case_id} local status is wrong")
    require_application_evidence(entry, args)

    outcomes = entry.get("rule_outcomes") or []
    if not rule_id:
        require(outcomes == [], "baseline unexpectedly produced a managed/custom outcome")
        require(entry.get("matched_rules") == ["application-policy"], "baseline matched unexpected policy")
        require(entry.get("verdict") == "observe", "desktop application Monitor evidence is wrong")
    else:
        selected = matching_outcome(entry, rule_id)
        require(len(selected) == 1, f"{case_id} did not produce one exact custom-rule outcome")
        expected_action = "block" if expected_status == 403 else "monitor"
        require(
            selected[0].get("configured_action") == expected_action
            and selected[0].get("effective_action") == expected_action
            and selected[0].get("outcome") == expected_action
            and selected[0].get("override_applied") is False,
            f"{case_id} custom-rule evidence is wrong",
        )
        require(rule_id in (entry.get("matched_rules") or []), f"{case_id} omitted its custom rule")
        expected_verdict = "block" if expected_status == 403 else "would_block"
        require(entry.get("verdict") == expected_verdict, f"{case_id} verdict is wrong")

    return {
        "id": case_id,
        "request_id": entry["request_id"],
        "status": expected_status,
        "upstream_hit_delta": after_hits - before_hits,
        "verdict": entry.get("verdict") or "",
        "matched_rules": entry.get("matched_rules") or [],
        "rule_outcomes": outcomes,
        "policy_version": entry.get("policy_version"),
        "bundle_version": entry.get("bundle_version"),
        "application_policy_version": entry.get("application_policy_version"),
        "application_id": entry.get("application_id"),
        "application_intent": entry.get("application_intent"),
        "application_disposition": entry.get("application_disposition"),
        "application_reason": entry.get("application_reason"),
    }


def run(args):
    cdp = load_cdp_helper()
    with args.client_config.open(encoding="utf-8") as stream:
        client_config = json.load(stream)
    device_id = client_config.get("device_id")
    require(isinstance(device_id, str) and device_id, "client config has no device identity")
    dashboard = DashboardSession(args.dashboard)
    status = dashboard.json("/api/status")
    require(status.get("enforcement_ready") is True, "installed client is not enforcement-ready")
    require(status.get("routing_state") == "ready", "installed client routing is not ready")
    require(status.get("tls_trusted") is True, "installed client CA is not trusted")
    require(status.get("tls_inspect") is True, "installed client inspection is not ready")
    require(status.get("version") == args.candidate_version, "the running client version is wrong")

    before_ids = {
        item.get("request_id")
        for item in dashboard.json("/api/requests")
        if item.get("request_id")
    }
    endpoint = cdp.BrowserEndpoint.from_profile(args.profile_dir)
    target, session = cdp.target_session(endpoint, args.page_url)
    try:
        cdp.wait_document(session)
        cdp.poll(
            lambda: session.evaluate("Boolean(document.getElementById('wcf-extension-e2e-prompt'))"),
            bool,
            "native Chromium product composer did not load",
        )
        navigation = wait_for_entry(
            dashboard,
            lambda item: item.get("request_id") not in before_ids
            and item.get("host") == args.application_domain
            and item.get("path") == "/extension-e2e/linux-product",
            "native Chromium navigation did not traverse the installed client",
        )
        require(navigation.get("status_code") == 200, "native Chromium product page did not load successfully")
        require_application_evidence(navigation, args)
        require(navigation.get("rule_outcomes") in (None, []), "navigation matched an unexpected rule")

        cases = [
            exercise_prompt(cdp, session, dashboard, args, "baseline", "ordinary product journey hello", 200, 1),
            exercise_prompt(
                cdp,
                session,
                dashboard,
                args,
                "custom_monitor",
                args.monitor_keyword,
                200,
                1,
                args.monitor_rule_id,
            ),
            exercise_prompt(
                cdp,
                session,
                dashboard,
                args,
                "custom_block",
                args.block_keyword,
                403,
                0,
                args.block_rule_id,
            ),
        ]
    finally:
        session.close()
        endpoint.close_target(target["id"])

    final_status = dashboard.json("/api/status")
    require(final_status.get("enforcement_ready") is True, "client lost enforcement readiness")
    return {
        "schema_version": 1,
        "ok": True,
        "candidate_version": args.candidate_version,
        "device_id": device_id,
        "navigation_request_id": navigation.get("request_id"),
        "cases": cases,
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--profile-dir", required=True, type=pathlib.Path)
    parser.add_argument("--dashboard", default="http://127.0.0.1:8401")
    parser.add_argument(
        "--client-config",
        default=pathlib.Path.home() / ".wcf" / "client-config.json",
        type=pathlib.Path,
    )
    parser.add_argument("--candidate-version", required=True)
    parser.add_argument(
        "--page-url",
        default="https://claude.ai/extension-e2e/linux-product",
    )
    parser.add_argument("--upstream-hits", required=True)
    parser.add_argument("--application-id", required=True)
    parser.add_argument("--application-domain", required=True)
    parser.add_argument("--monitor-rule-id", required=True)
    parser.add_argument("--monitor-keyword", required=True)
    parser.add_argument("--block-rule-id", required=True)
    parser.add_argument("--block-keyword", required=True)
    parser.add_argument("--output", required=True, type=pathlib.Path)
    args = parser.parse_args()

    require(args.profile_dir.is_dir() and not args.profile_dir.is_symlink(), "profile directory is invalid")
    require(args.client_config.is_file() and not args.client_config.is_symlink(), "client config is invalid")
    require(args.page_url == "https://claude.ai/extension-e2e/linux-product", "page URL is not the exact fixture")
    require(args.dashboard.rstrip("/") == "http://127.0.0.1:8401", "dashboard is not the exact loopback fixture")
    require(args.application_domain == "claude.ai", "application domain is not the exact fixture")
    require(args.output.parent.is_dir() and not args.output.parent.is_symlink(), "output parent is invalid")
    require(not args.output.exists() and not args.output.is_symlink(), "refusing to replace output")
    require(pathlib.Path(args.upstream_hits).is_file(), "upstream hit log is unavailable")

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
        print(f"linux-browser-product-traffic: {error}", file=sys.stderr)
        raise SystemExit(1)
