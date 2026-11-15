#!/usr/bin/env python3
"""Prove mutable signed application/rule policy phases through a native desktop client."""

import argparse
import http.client
import http.cookiejar
import json
import os
import pathlib
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request


class SmokeFailure(RuntimeError):
    pass


def require(condition, message):
    if not condition:
        raise SmokeFailure(message)


def read_json(path):
    with open(path, "r", encoding="utf-8") as stream:
        return json.load(stream)


def upstream_count(path):
    try:
        with open(path, "r", encoding="utf-8") as stream:
            return sum(1 for line in stream if line.strip())
    except FileNotFoundError:
        return 0


class Driver:
    def __init__(self, args):
        self.args = args
        self.results = []
        self.phase_changes = []
        self.reset_verified = False
        self.direct_opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        if args.platform == "macos":
            context = ssl.create_default_context()
            context.load_verify_locations(cafile=args.ca_cert)
            self.proxy_opener = urllib.request.build_opener(
                urllib.request.ProxyHandler({"http": args.expected_proxy, "https": args.expected_proxy}),
                urllib.request.HTTPSHandler(context=context),
            )
        else:
            self.proxy_opener = urllib.request.build_opener(urllib.request.ProxyHandler())

        config = read_json(args.client_config)
        self.app_id = config.get("app_id")
        self.tenant_id = config.get("tenant_id")
        self.device_id = config.get("device_id")
        self.auth_token = config.get("auth_token")
        require(self.app_id == "smoke-new-app", "client config has the wrong smoke app ID")
        require(self.tenant_id == "tenant-new", "client config has the wrong smoke tenant ID")
        require(isinstance(self.device_id, str) and len(self.device_id) >= 8, "client config has no device ID")
        require(isinstance(self.auth_token, str) and self.auth_token, "client config has no desktop bearer")

        cookies = http.cookiejar.CookieJar()
        self.dashboard_opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}), urllib.request.HTTPCookieProcessor(cookies)
        )
        self.dashboard_opener.open(args.dashboard + "/", timeout=5).read()
        self.csrf = next((cookie.value for cookie in cookies if cookie.name == "wcf_csrf"), "")
        require(self.csrf, "dashboard did not issue its CSRF cookie")

        parsed_proxy = urllib.parse.urlparse(args.expected_proxy)
        require(
            parsed_proxy.scheme == "http" and parsed_proxy.hostname in ("localhost", "127.0.0.1")
            and parsed_proxy.port is not None and not parsed_proxy.username and not parsed_proxy.password,
            "expected proxy is not a credential-free loopback HTTP URL",
        )
        self.proxy_host = parsed_proxy.hostname
        self.proxy_port = parsed_proxy.port

    def direct_json(self, url, request=None):
        if request is None:
            request = urllib.request.Request(url, headers={"Accept": "application/json"})
        with self.direct_opener.open(request, timeout=5) as response:
            return json.load(response)

    def dashboard_json(self, path, timeout=5):
        request = urllib.request.Request(
            self.args.dashboard + path,
            headers={"X-WCF-CSRF": self.csrf, "Accept": "application/json"},
        )
        with self.dashboard_opener.open(request, timeout=timeout) as response:
            return json.load(response)

    def set_phase(self, phase):
        payload = json.dumps(
            {"app_id": self.app_id, "device_id": self.device_id, "phase": phase},
            separators=(",", ":"),
        ).encode("utf-8")
        request = urllib.request.Request(
            self.args.gateway_url + "/test/desktop-policy-phase",
            data=payload,
            method="POST",
            headers={
                "Authorization": "Bearer " + self.auth_token,
                "Content-Type": "application/json",
                "Accept": "application/json",
            },
        )
        changed = self.direct_json(request.full_url, request)
        require(changed.get("ok") is True and changed.get("phase") == phase, f"gateway rejected phase {phase}")
        require(changed.get("policy_version") and changed.get("bundle_version"), f"phase {phase} has no identity")
        bundle = self.wait_for_bundle(changed["policy_version"], changed["bundle_version"])
        self.validate_phase_bundle(phase, bundle)
        self.phase_changes.append(
            {
                "phase": phase,
                "policy_version": changed["policy_version"],
                "bundle_version": changed["bundle_version"],
            }
        )
        return bundle

    def qualification_status(self):
        # Retry only the explicit nonblocking inspection collision, within the
        # original single-request five-second budget. This does not authorize
        # routing changes or relax the independent operator-safety watchdog.
        deadline = time.monotonic() + 5
        while True:
            remaining = deadline - time.monotonic()
            require(remaining > 0, "routing readiness observation timed out")
            status = self.dashboard_json("/api/status", timeout=min(5, remaining))
            require(time.monotonic() < deadline, "routing readiness observation timed out")
            if status.get("routing_code") != "routing_inspection_busy":
                require(self.qualification_ready(status), "routing readiness does not match qualification mode")
                return status
            require(
                all(status.get(key) is True for key in (
                    "authenticated", "enrolled", "policy_sync_ready", "process_enforcement_ready",
                ))
                and status.get("tls_trusted") is False
                and status.get("routing_state") == "error"
                and all(status.get(key) is False for key in (
                    "tls_trust_cleanup_required", "routing_partial", "routing_busy",
                    "system_proxy_set", "host_routing_ready", "enforcement_ready",
                )),
                "unsafe routing state during inspection contention",
            )
            time.sleep(min(0.1, max(0, deadline - time.monotonic())))

    def require_isolation_preserved(self, status):
        # Policy identity and process readiness may converge, but observing a
        # native mutation or unsafe route must fail this isolated phase at once.
        checks = {
            "routing_state/code": (status.get("routing_state"), status.get("routing_code")) in (
                ("inactive", "routing_inactive"), ("error", "routing_inspection_busy"),
            ),
            **{key: status.get(key) is False for key in (
                "system_proxy_set", "host_routing_ready", "tls_trusted",
                "tls_trust_cleanup_required", "routing_partial", "routing_busy",
                "enforcement_ready",
            )},
        }
        require(
            all(checks.values()),
            "isolated qualification observed unsafe native routing: "
            + ", ".join(key for key, passed in checks.items() if not passed),
        )

    def qualification_ready(self, status):
        if self.args.platform != "macos" or not self.args.macos_isolated:
            return status.get("enforcement_ready") is True
        return (
            all(status.get(key) is True for key in (
                "authenticated", "enrolled", "process_enforcement_ready", "policy_sync_ready",
            ))
            and status.get("routing_state") == "inactive"
            and status.get("routing_code") == "routing_inactive"
            and all(status.get(key) is False for key in (
                "system_proxy_set", "host_routing_ready", "tls_trusted",
                "tls_trust_cleanup_required", "routing_partial", "routing_busy",
                "enforcement_ready",
            ))
        )

    def wait_for_bundle(self, policy_version, bundle_version):
        deadline = time.monotonic() + self.args.policy_timeout
        last_error = "policy cache was unavailable"
        while time.monotonic() < deadline:
            try:
                cache = read_json(self.args.policy_cache)
                bundle = cache.get("bundle") or {}
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                status = self.dashboard_json("/api/status", timeout=min(5, remaining))
                if self.args.platform == "macos" and self.args.macos_isolated:
                    self.require_isolation_preserved(status)
                if (
                    bundle.get("policy_version") == policy_version
                    and bundle.get("bundle_version") == bundle_version
                    and status.get("policy_version") == policy_version
                    and status.get("bundle_version") == bundle_version
                    and status.get("policy_sync_ready") is True
                    and self.qualification_ready(status)
                    and time.monotonic() < deadline
                ):
                    return bundle
                last_error = (
                    f"cache/status identity is {bundle.get('policy_version')}/{bundle.get('bundle_version')} "
                    f"and {status.get('policy_version')}/{status.get('bundle_version')}"
                )
            except (OSError, ValueError, urllib.error.URLError) as error:
                last_error = str(error)
            time.sleep(min(0.1, max(0, deadline - time.monotonic())))
        raise SmokeFailure(
            f"client did not activate phase bundle {policy_version}/{bundle_version}: {last_error}"
        )

    def validate_phase_bundle(self, phase, bundle):
        application = bundle.get("application_policy") or {}
        services = {item.get("id"): item for item in application.get("services") or []}
        claude = services.get("claude") or {}
        expected = {
            "monitor": ("monitor_only", "inherit"),
            "denylist": ("denylist", "block"),
            "allowlist": ("allowlist", "allow"),
            "rule-controls": ("monitor_only", "inherit"),
        }[phase]
        require(application.get("mode") == expected[0], f"{phase}: wrong application mode")
        require(
            claude.get("domain") == "claude.ai" and claude.get("intent") == expected[1],
            f"{phase}: wrong Claude service intent",
        )
        require(bundle.get("policy_version") and bundle.get("bundle_version"), f"{phase}: unsigned identity")
        proof = bundle.get("evidence_proof") or {}
        require(
            proof.get("version") == "1" and proof.get("key_id") and proof.get("signature"),
            f"{phase}: missing signed evidence proof",
        )
        if phase != "rule-controls":
            return
        managed = {item.get("id"): item for item in bundle.get("managed_rules") or []}
        custom = {item.get("id"): item for item in bundle.get("custom_rules") or []}
        require(managed.get("R-EN-PI-001", {}).get("status") == "disabled", "R-EN-PI-001 is not disabled")
        r2 = managed.get("R-EN-PI-002") or {}
        r3 = managed.get("R-EN-PI-003") or {}
        require(
            r2.get("configured_action") == "monitor" and r2.get("effective_action") == "block"
            and r2.get("priority") == 12,
            "R-EN-PI-002 override control is wrong",
        )
        require(
            r3.get("configured_action") == "monitor" and r3.get("effective_action") == "monitor"
            and r3.get("priority") == 10,
            "R-EN-PI-003 monitor control is wrong",
        )
        require(custom.get("release-smoke-monitor", {}).get("priority") == 5, "custom monitor priority is wrong")
        require(custom.get("release-smoke-block", {}).get("priority") == 10, "custom block priority is wrong")
        require(custom.get("release-smoke-application", {}).get("priority") == 10, "custom lexical tie is wrong")

    def recent_request_ids(self):
        return {
            item.get("request_id")
            for item in self.dashboard_json("/api/requests")
            if isinstance(item.get("request_id"), str) and item.get("request_id")
        }

    def wait_for_local_entry(self, previous_ids, host):
        deadline = time.monotonic() + 8
        while time.monotonic() < deadline:
            entries = self.dashboard_json("/api/requests")
            matches = [
                item for item in entries
                if item.get("host") == host and item.get("request_id") not in previous_ids
            ]
            # Keep pending rows in duplicate detection, but await completion
            # before checking the response status and usage projection.
            if len(matches) == 1 and matches[0].get("action") != "pending":
                return matches[0]
            if len(matches) > 1:
                raise SmokeFailure(f"multiple new local Activity entries appeared for {host}")
            time.sleep(0.05)
        raise SmokeFailure(f"request never appeared in local Recent Requests for {host}")

    def wait_for_gateway_event(self, request_id):
        deadline = time.monotonic() + 8
        while time.monotonic() < deadline:
            report = self.direct_json(self.args.gateway_url + "/report")
            matches = [
                item for item in report.get("usage_events") or []
                if item.get("request_id") == request_id
            ]
            if len(matches) == 1:
                return matches[0]
            if len(matches) > 1:
                raise SmokeFailure(f"gateway duplicated usage request {request_id}")
            time.sleep(0.05)
        raise SmokeFailure(f"request {request_id} never appeared in gateway Activity")

    def send_connect(self, host):
        connection = http.client.HTTPConnection(self.proxy_host, self.proxy_port, timeout=8)
        try:
            connection.request("CONNECT", host + ":443", headers={"Host": host + ":443"})
            response = connection.getresponse()
            status = response.status
            response.read()
            return status
        finally:
            connection.close()

    def send_prompt(self, url, prompt):
        payload = json.dumps(
            {
                "model": f"claude-wcf-{self.args.platform}-smoke",
                "max_tokens": 8,
                "messages": [{"role": "user", "content": prompt}],
            },
            separators=(",", ":"),
        ).encode("utf-8")
        request = urllib.request.Request(
            url,
            data=payload,
            method="POST",
            headers={"Content-Type": "application/json", "User-Agent": f"wcf-{self.args.platform}-policy-phase-smoke/1"},
        )
        try:
            with self.proxy_opener.open(request, timeout=10) as response:
                status = response.status
                response.read()
                return status
        except urllib.error.HTTPError as error:
            status = error.code
            error.read()
            return status

    @staticmethod
    def outcome_for(bundle, rule_id):
        for rule in (bundle.get("managed_rules") or []) + (bundle.get("custom_rules") or []):
            if rule.get("id") == rule_id:
                configured = rule.get("configured_action")
                effective = rule.get("effective_action")
                return {
                    "rule_id": rule_id,
                    "rule_version": str(rule.get("version")),
                    "configured_action": configured,
                    "effective_action": effective,
                    "outcome": effective,
                    "override_applied": configured != effective,
                }
        raise SmokeFailure(f"signed phase bundle omitted rule {rule_id}")

    def exercise(self, case, bundle):
        previous_ids = self.recent_request_ids()
        before = upstream_count(self.args.upstream_hits)
        if case["transport"] == "connect":
            status = self.send_connect(case["host"])
        else:
            status = self.send_prompt(case["url"], case["prompt"])
        after = upstream_count(self.args.upstream_hits)
        entry = self.wait_for_local_entry(previous_ids, case["host"])
        request_id = entry.get("request_id")
        require(isinstance(request_id, str) and request_id, f"{case['id']}: local request ID is missing")
        event = self.wait_for_gateway_event(request_id)

        expected_status = case["status"]
        expected_delta = case["upstream_hit_delta"]
        expected_rules = case["matched_rules"]
        expected_outcomes = case["rule_outcomes"]
        require(status == expected_status, f"{case['id']}: HTTP {status}, expected {expected_status}")
        require(after - before == expected_delta, f"{case['id']}: upstream delta {after - before}, expected {expected_delta}")
        require(entry.get("status_code") == expected_status, f"{case['id']}: local status is wrong")
        require(entry.get("verdict", "") == case["verdict"], f"{case['id']}: local verdict is wrong")
        require((entry.get("matched_rules") or []) == expected_rules, f"{case['id']}: local rule order is wrong")
        require((entry.get("rule_outcomes") or []) == expected_outcomes, f"{case['id']}: local outcomes are wrong")

        application = bundle.get("application_policy") or {}
        expected_application = case["application"]
        application_fields = {
            "application_policy_version": application.get("version") if expected_application else "",
            "application_id": expected_application.get("id", "") if expected_application else "",
            "application_intent": expected_application.get("intent", "") if expected_application else "",
            "application_disposition": expected_application.get("disposition", "") if expected_application else "",
            "application_reason": expected_application.get("reason", "") if expected_application else "",
        }
        for field, expected in application_fields.items():
            require(entry.get(field, "") == expected, f"{case['id']}: local {field} is wrong")

        require(event.get("usage_schema_version") == 2, f"{case['id']}: gateway schema is wrong")
        require(event.get("source") == self.args.platform,
                f"{case['id']}: gateway source is not {self.args.platform}")
        require(event.get("version") == self.args.expected_version, f"{case['id']}: gateway version is wrong")
        require(event.get("device_id") == self.device_id, f"{case['id']}: gateway device is wrong")
        require(event.get("host") == case["host"], f"{case['id']}: gateway host is wrong")
        require(event.get("status_code") == expected_status, f"{case['id']}: gateway status is wrong")
        require(event.get("verdict", "") == case["verdict"], f"{case['id']}: gateway verdict is wrong")
        require((event.get("matched_rules") or []) == expected_rules, f"{case['id']}: gateway rule order is wrong")
        require((event.get("rule_outcomes") or []) == expected_outcomes, f"{case['id']}: gateway outcomes are wrong")
        require(event.get("policy_version") == bundle.get("policy_version"), f"{case['id']}: gateway policy is wrong")
        require(event.get("bundle_version") == bundle.get("bundle_version"), f"{case['id']}: gateway bundle is wrong")
        require(event.get("evidence_proof") == bundle.get("evidence_proof"), f"{case['id']}: gateway proof is wrong")
        for field, expected in application_fields.items():
            require(event.get(field, "") == expected, f"{case['id']}: gateway {field} is wrong")
        require(event.get("user_prompt", "") == "", f"{case['id']}: gateway retained user prompt")
        require(event.get("ai_response", "") == "", f"{case['id']}: gateway retained AI response")
        if case["host"] == "unlisted-ai.test":
            require(entry.get("provider", "") == "", "unlisted local request was promoted to an AI provider")
            require(event.get("provider") == "unlisted-application", "unlisted gateway provider sentinel is wrong")
        else:
            require(event.get("provider") == entry.get("provider") and event.get("provider"), f"{case['id']}: provider is wrong")

        self.results.append(
            {
                "id": case["id"],
                "phase": case["phase"],
                "request_id": request_id,
                "status": status,
                "upstream_hit_delta": after - before,
                "verdict": event.get("verdict", ""),
                "matched_rules": event.get("matched_rules") or [],
                "rule_outcomes": event.get("rule_outcomes") or [],
                "policy_version": event.get("policy_version"),
                "bundle_version": event.get("bundle_version"),
                "provider": event.get("provider"),
                "application_policy_version": event.get("application_policy_version", ""),
                "application_id": event.get("application_id", ""),
                "application_intent": event.get("application_intent", ""),
                "application_disposition": event.get("application_disposition", ""),
                "application_reason": event.get("application_reason", ""),
                "local_activity_verified": True,
                "gateway_activity_verified": True,
                "privacy_sanitized": True,
            }
        )

    def run(self):
        if self.args.platform == "macos" and self.args.macos_isolated:
            self.qualification_status()
        proxies = urllib.request.getproxies()
        if self.args.platform == "linux":
            require(proxies.get("https") == self.args.expected_proxy, "Python did not inherit the owned HTTPS proxy")
            for name in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"):
                require(os.environ.get(name) == self.args.expected_proxy, f"missing exact owned environment value {name}")
            for name in ("NO_PROXY", "no_proxy"):
                value = os.environ.get(name, "")
                require("127.0.0.1" in value and "localhost" in value, f"{name} does not bypass loopback")
        ca_cert = pathlib.Path(os.environ.get("NODE_EXTRA_CA_CERTS", ""))
        require(ca_cert.is_file(), "NODE_EXTRA_CA_CERTS does not identify the WCF CA")
        if self.args.platform == "linux":
            aggregate = pathlib.Path(os.environ.get("SSL_CERT_FILE", ""))
            require(aggregate.is_file() and aggregate != ca_cert, "SSL_CERT_FILE is not an aggregate CA bundle")
        else:
            require(pathlib.Path(self.args.ca_cert) == ca_cert,
                    "macOS launchd CA identity differs from the explicit test root")
            for name in ("SSL_CERT_FILE", "REQUESTS_CA_BUNDLE"):
                require(not os.environ.get(name),
                        f"macOS must not replace public roots through {name}")

        corpus = read_json(self.args.corpus)
        samples = {item.get("id"): item.get("sample") for item in corpus}
        for rule_id in ("R-EN-PI-001", "R-EN-PI-002", "R-EN-PI-003"):
            require(isinstance(samples.get(rule_id), str) and samples[rule_id], f"corpus omitted {rule_id}")

        monitor = self.set_phase("monitor")
        require(monitor.get("policy_version"), "monitor reset seed was not signed")

        denylist = self.set_phase("denylist")
        self.exercise(
            {
                "id": "phase-denylist-claude",
                "phase": "denylist",
                "transport": "connect",
                "host": "claude.ai",
                "status": 403,
                "upstream_hit_delta": 0,
                "verdict": "block",
                "matched_rules": ["application-policy"],
                "rule_outcomes": [],
                "application": {
                    "id": "claude", "intent": "block", "disposition": "block",
                    "reason": "application_denylisted",
                },
            },
            denylist,
        )

        allowlist = self.set_phase("allowlist")
        self.exercise(
            {
                "id": "phase-allowlist-claude",
                "phase": "allowlist",
                "transport": "post",
                "url": self.args.listed_url,
                "prompt": f"ordinary synthetic allowlisted application prompt [wcf-{self.args.platform}-phase:allowlist-claude]",
                "host": "claude.ai",
                "status": 200,
                "upstream_hit_delta": 1,
                "verdict": "",
                "matched_rules": [],
                "rule_outcomes": [],
                "application": None,
            },
            allowlist,
        )
        self.exercise(
            {
                "id": "phase-allowlist-unlisted",
                "phase": "allowlist",
                "transport": "connect",
                "host": "unlisted-ai.test",
                "status": 403,
                "upstream_hit_delta": 0,
                "verdict": "block",
                "matched_rules": ["application-policy"],
                "rule_outcomes": [],
                "application": {
                    "id": "", "intent": "inherit", "disposition": "block",
                    "reason": "application_not_allowlisted",
                },
            },
            allowlist,
        )

        controls = self.set_phase("rule-controls")
        application = {
            "id": "claude", "intent": "inherit", "disposition": "monitor",
            "reason": "application_monitor_only",
        }
        r2 = self.outcome_for(controls, "R-EN-PI-002")
        r3 = self.outcome_for(controls, "R-EN-PI-003")
        custom_monitor = self.outcome_for(controls, "release-smoke-monitor")
        custom_block = self.outcome_for(controls, "release-smoke-block")
        custom_application = self.outcome_for(controls, "release-smoke-application")
        control_cases = [
            {
                "id": "phase-control-disabled-managed",
                "prompt": samples["R-EN-PI-001"],
                "status": 200,
                "upstream_hit_delta": 1,
                "verdict": "observe",
                "matched_rules": ["application-policy"],
                "rule_outcomes": [],
            },
            {
                "id": "phase-control-monitor-to-block",
                "prompt": samples["R-EN-PI-002"],
                "status": 403,
                "upstream_hit_delta": 0,
                "verdict": "block",
                "matched_rules": ["application-policy", "R-EN-PI-002"],
                "rule_outcomes": [r2],
            },
            {
                "id": "phase-control-cross-source-priority",
                "prompt": "wcf-release-smoke-monitor " + samples["R-EN-PI-002"],
                "status": 200,
                "upstream_hit_delta": 1,
                "verdict": "would_block",
                "matched_rules": ["application-policy", "release-smoke-monitor", "R-EN-PI-002"],
                "rule_outcomes": [custom_monitor, r2],
            },
            {
                "id": "phase-control-block-before-monitor",
                "prompt": "wcf-release-smoke-block " + samples["R-EN-PI-003"],
                "status": 403,
                "upstream_hit_delta": 0,
                "verdict": "block",
                "matched_rules": ["application-policy", "release-smoke-block", "R-EN-PI-003"],
                "rule_outcomes": [custom_block, r3],
            },
            {
                "id": "phase-control-lexical-id-tie",
                "prompt": "wcf-release-smoke-application wcf-release-smoke-block",
                "status": 403,
                "upstream_hit_delta": 0,
                "verdict": "block",
                "matched_rules": [
                    "application-policy", "release-smoke-application", "release-smoke-block",
                ],
                "rule_outcomes": [custom_application, custom_block],
            },
        ]
        for case in control_cases:
            case.update(
                {
                    "phase": "rule-controls",
                    "transport": "post",
                    "url": self.args.listed_url,
                    "host": "claude.ai",
                    "application": application,
                }
            )
            case["prompt"] += f" [wcf-{self.args.platform}-phase:" + case["id"] + "]"
            self.exercise(case, controls)

        return {
            "ok": True,
            "qualification_contract": f"{self.args.platform}_desktop_policy_phases_v1",
            "app_id_matches_expected": self.app_id == "smoke-new-app",
            "tenant_id": self.tenant_id,
            "device_id": self.device_id,
            "application_policy_phases": ["monitor", "denylist", "allowlist", "rule-controls"],
            "phase_change_count": len(self.phase_changes) + 1,
            "case_count": len(self.results),
            "local_activity_verified": all(item["local_activity_verified"] for item in self.results),
            "gateway_activity_verified": all(item["gateway_activity_verified"] for item in self.results),
            "privacy_sanitized": all(item["privacy_sanitized"] for item in self.results),
            "reset_verified": self.reset_verified,
            "phase_changes": self.phase_changes,
            "results": self.results,
        }

    def reset_monitor(self):
        bundle = self.set_phase("monitor")
        require(bundle.get("policy_version") == "pv_release_smoke_v1", "monitor reset restored the wrong policy")
        self.reset_verified = True


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--dashboard", default="http://127.0.0.1:8401")
    parser.add_argument("--gateway-url", default="http://127.0.0.1:18431")
    parser.add_argument("--listed-url", default="https://claude.ai/v1/messages")
    parser.add_argument("--expected-proxy", default="http://localhost:8400")
    parser.add_argument("--expected-version", required=True)
    parser.add_argument("--client-config", required=True)
    parser.add_argument("--policy-cache", required=True)
    parser.add_argument("--corpus", required=True)
    parser.add_argument("--upstream-hits", required=True)
    parser.add_argument("--output", required=True)
    parser.add_argument("--policy-timeout", type=float, default=35.0)
    parser.add_argument("--platform", choices=("linux", "macos"), default="linux")
    parser.add_argument("--macos-isolated", action="store_true")
    parser.add_argument("--ca-cert", default="")
    args = parser.parse_args()
    require(not args.macos_isolated or args.platform == "macos",
            "--macos-isolated requires --platform macos")

    if args.platform == "macos":
        require(args.ca_cert and pathlib.Path(args.ca_cert).is_file(),
                "macOS qualification requires --ca-cert")

    output = {"ok": False, "qualification_contract": f"{args.platform}_desktop_policy_phases_v1", "results": []}
    driver = None
    failure = None
    try:
        driver = Driver(args)
        output = driver.run()
    except Exception as error:
        failure = error
        if driver is not None:
            output["phase_changes"] = driver.phase_changes
            output["results"] = driver.results
        output["error"] = str(error)
    finally:
        if driver is not None:
            try:
                driver.reset_monitor()
                output["reset_verified"] = True
                output["phase_changes"] = driver.phase_changes
                output["phase_change_count"] = len(driver.phase_changes)
            except Exception as reset_error:
                output["reset_verified"] = False
                output["reset_error"] = str(reset_error)
                if failure is None:
                    failure = reset_error
            output["ok"] = failure is None and output.get("ok") is True and output.get("reset_verified") is True
        with open(args.output, "w", encoding="utf-8") as stream:
            json.dump(output, stream, indent=2, sort_keys=True)
            stream.write("\n")
    if failure is not None:
        raise failure


if __name__ == "__main__":
    main()
