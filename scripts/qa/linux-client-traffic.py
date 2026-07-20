#!/usr/bin/env python3
"""Exercise every signed managed/custom rule through an installed Linux client."""

import argparse
import http.cookiejar
import json
import os
import pathlib
import time
import urllib.error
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
        self.proxy_opener = urllib.request.build_opener(urllib.request.ProxyHandler())
        cookies = http.cookiejar.CookieJar()
        self.direct_opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}), urllib.request.HTTPCookieProcessor(cookies)
        )
        self.direct_opener.open(args.dashboard + "/", timeout=5).read()
        self.csrf = next((cookie.value for cookie in cookies if cookie.name == "wcf_csrf"), "")
        require(self.csrf, "dashboard did not issue its CSRF cookie")

        cache = read_json(args.policy_cache)
        bundle = cache.get("bundle")
        require(isinstance(bundle, dict), "policy cache does not contain a decoded signed bundle")
        self.policy_version = bundle.get("policy_version")
        self.bundle_version = bundle.get("bundle_version")
        application_policy = bundle.get("application_policy") or {}
        self.application_policy_version = application_policy.get("version")
        services = {
            service.get("id"): service
            for service in application_policy.get("services", [])
            if isinstance(service, dict)
        }
        claude = services.get("claude") or {}
        require(
            application_policy.get("mode") == "monitor_only"
            and self.application_policy_version
            and claude.get("domain") == "claude.ai"
            and claude.get("intent") == "inherit",
            "signed application-policy fixture is not the expected monitored Claude policy",
        )
        self.managed = {rule["id"]: rule for rule in bundle.get("managed_rules", [])}
        self.custom = {rule["id"]: rule for rule in bundle.get("custom_rules", [])}

    def dashboard_json(self, path):
        request = urllib.request.Request(
            self.args.dashboard + path,
            headers={"X-WCF-CSRF": self.csrf, "Accept": "application/json"},
        )
        with self.direct_opener.open(request, timeout=5) as response:
            return json.load(response)

    def recent_request_ids(self):
        return {
            entry.get("request_id")
            for entry in self.dashboard_json("/api/requests")
            if isinstance(entry.get("request_id"), str) and entry.get("request_id")
        }

    def wait_for_activity(self, prompt, previous_ids):
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            entries = self.dashboard_json("/api/requests")
            matches = [
                entry
                for entry in entries
                if entry.get("user_prompt") == prompt and entry.get("request_id") not in previous_ids
            ]
            if len(matches) == 1:
                return matches[0]
            if len(matches) > 1:
                raise SmokeFailure("multiple new Recent Requests entries appeared for: " + prompt)
            time.sleep(0.05)
        raise SmokeFailure("request never appeared in Recent Requests: " + prompt)

    def send_prompt(self, case_id, prompt):
        previous_ids = self.recent_request_ids()
        payload = json.dumps(
            {
                "model": "claude-wcf-linux-smoke",
                "max_tokens": 8,
                "messages": [{"role": "user", "content": prompt}],
            },
            separators=(",", ":"),
        ).encode("utf-8")
        request = urllib.request.Request(
            self.args.ai_url,
            data=payload,
            method="POST",
            headers={
                "Content-Type": "application/json",
                "User-Agent": "wcf-linux-native-smoke/1",
                "X-WCF-Smoke-Case": case_id,
            },
        )
        before = upstream_count(self.args.upstream_hits)
        try:
            with self.proxy_opener.open(request, timeout=10) as response:
                status = response.status
                response.read()
        except urllib.error.HTTPError as error:
            status = error.code
            error.read()
        except Exception as error:
            raise SmokeFailure(f"{case_id}: proxied HTTPS request failed: {error}") from error
        after = upstream_count(self.args.upstream_hits)
        entry = self.wait_for_activity(prompt, previous_ids)
        require(entry.get("request_id"), f"{case_id}: Recent Requests entry has no request_id")
        require(entry.get("policy_version") == self.policy_version, f"{case_id}: wrong policy evidence")
        require(entry.get("bundle_version") == self.bundle_version, f"{case_id}: wrong bundle evidence")
        require(
            (entry.get("matched_rules") or []).count("application-policy") == 1,
            f"{case_id}: application-policy marker is missing or duplicated",
        )
        expected_application = {
            "application_policy_version": self.application_policy_version,
            "application_id": "claude",
            "application_intent": "inherit",
            "application_disposition": "monitor",
            "application_reason": "application_monitor_only",
        }
        for field, expected in expected_application.items():
            require(entry.get(field) == expected, f"{case_id}: {field} does not match signed policy")
        return status, after - before, entry

    def validate_rule(self, case_id, sample, rule, kind):
        prompt = sample + " [wcf-linux-case:" + case_id + "]"
        status, hit_delta, entry = self.send_prompt(case_id, prompt)
        matched = entry.get("matched_rules") or []
        require(case_id in matched, f"{case_id}: absent from Recent Requests matched_rules")
        outcomes = [item for item in (entry.get("rule_outcomes") or []) if item.get("rule_id") == case_id]
        require(len(outcomes) == 1, f"{case_id}: expected one rule outcome, got {len(outcomes)}")
        outcome = outcomes[0]
        for field in ("configured_action", "effective_action"):
            require(outcome.get(field) == rule.get(field), f"{case_id}: {field} does not match signed policy")
        require(outcome.get("outcome") == rule.get("effective_action"), f"{case_id}: runtime outcome is wrong")
        effective = rule.get("effective_action")
        if effective == "block":
            require(status == 403, f"{case_id}: block returned HTTP {status}")
            require(hit_delta == 0, f"{case_id}: blocked request reached upstream")
        elif effective == "monitor":
            require(status == 200, f"{case_id}: monitor was not allowed upstream (HTTP {status})")
            require(hit_delta == 1, f"{case_id}: monitor request did not reach upstream exactly once")
            blockers = [
                item.get("rule_id")
                for item in (entry.get("rule_outcomes") or [])
                if item.get("effective_action") == "block" or item.get("outcome") == "block"
            ]
            require(not blockers, f"{case_id}: monitor case also matched effective blockers {blockers}")
        else:
            raise SmokeFailure(f"{case_id}: unsupported signed effective action {effective!r}")
        self.results.append(
            {
                "id": case_id,
                "request_id": entry.get("request_id"),
                "kind": kind,
                "configured_action": rule.get("configured_action"),
                "effective_action": effective,
                "status": status,
                "upstream_hit_delta": hit_delta,
                "verdict": entry.get("verdict"),
                "matched_rules": matched,
                "rule_outcomes": entry.get("rule_outcomes") or [],
                "application_policy_version": entry.get("application_policy_version"),
                "application_id": entry.get("application_id"),
                "application_intent": entry.get("application_intent"),
                "application_disposition": entry.get("application_disposition"),
                "application_reason": entry.get("application_reason"),
            }
        )

    def validate_absent_rule(self, case_id, prompt, rule_id):
        status, hit_delta, entry = self.send_prompt(case_id, prompt)
        require(status == 200, f"{case_id}: exception request returned HTTP {status}")
        require(hit_delta == 1, f"{case_id}: exception request did not reach upstream exactly once")
        require(rule_id not in (entry.get("matched_rules") or []), f"{case_id}: excepted rule still matched")
        require(
            all(item.get("rule_id") != rule_id for item in (entry.get("rule_outcomes") or [])),
            f"{case_id}: excepted rule still produced an outcome",
        )
        self.results.append(
            {
                "id": case_id,
                "request_id": entry.get("request_id"),
                "kind": "custom_exception",
                "status": status,
                "upstream_hit_delta": hit_delta,
                "matched_rules": entry.get("matched_rules") or [],
                "rule_outcomes": entry.get("rule_outcomes") or [],
                "application_policy_version": entry.get("application_policy_version"),
                "application_id": entry.get("application_id"),
                "application_intent": entry.get("application_intent"),
                "application_disposition": entry.get("application_disposition"),
                "application_reason": entry.get("application_reason"),
            }
        )

    def run(self):
        proxies = urllib.request.getproxies()
        require(proxies.get("https") == self.args.expected_proxy, "Python did not inherit the owned HTTPS proxy")
        for name in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"):
            require(os.environ.get(name) == self.args.expected_proxy, f"missing exact owned environment value {name}")
        for name in ("NO_PROXY", "no_proxy"):
            value = os.environ.get(name, "")
            require("127.0.0.1" in value and "localhost" in value, f"{name} does not bypass loopback")
        ca_cert = pathlib.Path(os.environ.get("NODE_EXTRA_CA_CERTS", ""))
        aggregate = pathlib.Path(os.environ.get("SSL_CERT_FILE", ""))
        require(ca_cert.is_file(), "NODE_EXTRA_CA_CERTS does not identify the WCF CA")
        require(aggregate.is_file() and aggregate != ca_cert, "SSL_CERT_FILE is not an aggregate CA bundle")
        require(os.environ.get("REQUESTS_CA_BUNDLE") == str(aggregate), "Requests does not use the aggregate CA bundle")

        corpus = read_json(self.args.corpus)
        require(isinstance(corpus, list) and corpus, "managed-rule corpus is empty")
        corpus_ids = [case.get("id") for case in corpus]
        require(len(corpus_ids) == len(set(corpus_ids)), "managed-rule corpus contains duplicate IDs")
        require(set(corpus_ids) == set(self.managed), "managed-rule corpus does not exactly cover the signed rule pack")
        require(
            set(self.custom)
            == {
                "release-smoke-block",
                "release-smoke-monitor",
                "release-smoke-application",
                "release-smoke-role",
                "release-smoke-data",
                "release-smoke-exception",
            },
            "signed custom-rule fixture does not contain the six expected rule classes",
        )

        baseline = "ordinary synthetic hello [wcf-linux-case:baseline]"
        status, hit_delta, entry = self.send_prompt("baseline", baseline)
        require(status == 200 and hit_delta == 1, "baseline request was not allowed upstream")
        require(not (entry.get("rule_outcomes") or []), "baseline unexpectedly produced managed/custom outcomes")
        self.results.append(
            {
                "id": "baseline",
                "request_id": entry.get("request_id"),
                "kind": "baseline",
                "status": status,
                "upstream_hit_delta": hit_delta,
                "matched_rules": entry.get("matched_rules") or [],
                "rule_outcomes": entry.get("rule_outcomes") or [],
                "application_policy_version": entry.get("application_policy_version"),
                "application_id": entry.get("application_id"),
                "application_intent": entry.get("application_intent"),
                "application_disposition": entry.get("application_disposition"),
                "application_reason": entry.get("application_reason"),
            }
        )

        for case in corpus:
            case_id = case["id"]
            self.validate_rule(case_id, case["sample"], self.managed[case_id], "managed")

        custom_samples = {
            "release-smoke-block": "wcf-release-smoke-block",
            "release-smoke-monitor": "wcf-release-smoke-monitor",
            "release-smoke-application": "wcf-release-smoke-application",
            "release-smoke-role": "wcf-release-smoke-role",
            "release-smoke-data": "wcf-release-smoke-data api_key = synthetic_value_000000000000",
            "release-smoke-exception": "wcf-release-smoke-exception",
        }
        for case_id, sample in custom_samples.items():
            self.validate_rule(case_id, sample, self.custom[case_id], "custom")
        self.validate_absent_rule(
            "release-smoke-exception-bypass",
            "wcf-release-smoke-exception approved-smoke-exception [wcf-linux-case:exception-bypass]",
            "release-smoke-exception",
        )

        status = self.dashboard_json("/api/status")
        require(status.get("enforcement_ready") is True, "client lost enforcement readiness during traffic")
        return {
            "ok": True,
            "managed_rules_tested": len(corpus),
            "custom_positive_rules_tested": len(custom_samples),
            "custom_exception_tests": 1,
            "policy_version": self.policy_version,
            "bundle_version": self.bundle_version,
            "application_policy_version": self.application_policy_version,
            "results": self.results,
        }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--dashboard", default="http://127.0.0.1:8401")
    parser.add_argument("--ai-url", default="https://claude.ai/v1/messages")
    parser.add_argument("--expected-proxy", default="http://localhost:8400")
    parser.add_argument("--corpus", required=True)
    parser.add_argument("--policy-cache", required=True)
    parser.add_argument("--upstream-hits", required=True)
    parser.add_argument("--output", required=True)
    args = parser.parse_args()

    output = {"ok": False, "results": []}
    try:
        driver = Driver(args)
        output = driver.run()
    except Exception as error:
        if "driver" in locals():
            output["results"] = driver.results
        output["error"] = str(error)
        raise
    finally:
        with open(args.output, "w", encoding="utf-8") as stream:
            json.dump(output, stream, indent=2, sort_keys=True)
            stream.write("\n")


if __name__ == "__main__":
    main()
