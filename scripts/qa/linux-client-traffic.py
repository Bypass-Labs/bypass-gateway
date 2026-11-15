#!/usr/bin/env python3
"""Exercise every signed managed/custom rule through an installed desktop client.

Linux remains the default contract.  The macOS package qualification reuses
the exact corpus driver with an explicit proxy and CA because launchd
environment changes are inherited only by newly launched applications.
"""

import argparse
import http.cookiejar
import json
import os
import pathlib
import ssl
import time
import urllib.error
import urllib.request


class SmokeFailure(RuntimeError):
    pass


CONDITION_FIELDS = ("applications", "roles", "data_types", "keywords")
CUSTOM_RULE_FIXTURE = {
    "release-smoke-block": {
        "conditions": {"keywords": ["wcf-release-smoke-block"]},
    },
    "release-smoke-monitor": {
        "conditions": {"keywords": ["wcf-release-smoke-monitor"]},
    },
    "release-smoke-application": {
        "conditions": {
            "applications": ["claude"],
            "keywords": ["wcf-release-smoke-application"],
        },
    },
    "release-smoke-role": {
        "conditions": {
            "roles": ["release-smoke"],
            "keywords": ["wcf-release-smoke-role"],
        },
    },
    "release-smoke-data": {
        "conditions": {
            "data_types": ["api_key"],
            "keywords": ["wcf-release-smoke-data"],
        },
    },
    "release-smoke-exception": {
        "conditions": {"keywords": ["wcf-release-smoke-exception"]},
        "exceptions": {"keywords": ["approved-smoke-exception"]},
    },
    "release-smoke-priority-override": {
        "conditions": {"keywords": ["wcf-release-smoke-priority-override"]},
    },
}
CUSTOM_RULE_CONTROLS = {
    "release-smoke-block": (1, "block", "block", 10),
    "release-smoke-monitor": (1, "monitor", "monitor", 20),
    "release-smoke-application": (1, "block", "block", 10),
    "release-smoke-role": (1, "block", "block", 10),
    "release-smoke-data": (1, "block", "block", 10),
    "release-smoke-exception": (1, "block", "block", 10),
    "release-smoke-priority-override": (2, "monitor", "block", 5),
}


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


def normalized_conditions(rule_id, purpose, raw):
    require(isinstance(raw, dict), f"{rule_id}: signed {purpose} is not an object")
    require(not (set(raw) - set(CONDITION_FIELDS)),
            f"{rule_id}: signed {purpose} contains an unknown condition facet")
    normalized = {}
    for field in CONDITION_FIELDS:
        values = raw.get(field) or []
        require(isinstance(values, list),
                f"{rule_id}: signed {purpose}.{field} is not an array")
        require(
            all(isinstance(value, str) and value and value == value.strip().lower()
                for value in values),
            f"{rule_id}: signed {purpose}.{field} is not normalized",
        )
        require(len(values) == len(set(values)),
                f"{rule_id}: signed {purpose}.{field} contains duplicates")
        normalized[field] = values
    return normalized


def expected_fixture_conditions(spec, purpose):
    values = spec.get(purpose) or {}
    return {field: list(values.get(field) or []) for field in CONDITION_FIELDS}


class Driver:
    def __init__(self, args):
        self.args = args
        self.results = []
        proxy_handlers = [
            urllib.request.ProxyHandler(
                {"http": args.expected_proxy, "https": args.expected_proxy}
                if args.platform == "macos" else None
            )
        ]
        if args.platform == "macos":
            context = ssl.create_default_context()
            context.load_verify_locations(cafile=args.ca_cert)
            proxy_handlers.append(urllib.request.HTTPSHandler(context=context))
        self.proxy_opener = urllib.request.build_opener(*proxy_handlers)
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
        self.assigned_role = bundle.get("assigned_role")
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
        require(self.assigned_role == "release-smoke",
                "signed custom-rule fixture is not assigned the release-smoke role")
        self.validate_custom_fixture()
        self.device_id = ""
        if args.verify_gateway_activity:
            config = read_json(args.client_config)
            self.device_id = config.get("device_id")
            require(isinstance(self.device_id, str) and self.device_id,
                    "client config has no device identity")

    def signed_rule(self, rule_id):
        rule = self.managed.get(rule_id) or self.custom.get(rule_id)
        require(rule is not None, f"Activity referenced unknown signed rule {rule_id}")
        return rule

    def expected_outcome(self, rule_id):
        rule = self.signed_rule(rule_id)
        version = rule.get("version")
        priority = rule.get("priority")
        configured = rule.get("configured_action")
        effective = rule.get("effective_action")
        require(isinstance(version, (str, int)) and str(version),
                f"{rule_id}: signed rule version is missing")
        require(isinstance(priority, int) and not isinstance(priority, bool) and priority > 0,
                f"{rule_id}: signed priority is invalid")
        require(configured in ("monitor", "block") and effective in ("monitor", "block"),
                f"{rule_id}: signed actions are invalid")
        return {
            "rule_id": rule_id,
            "rule_version": str(version),
            "configured_action": configured,
            "effective_action": effective,
            "outcome": effective,
            "override_applied": configured != effective,
        }

    def validate_custom_fixture(self):
        require(set(self.custom) == set(CUSTOM_RULE_FIXTURE),
                "signed custom-rule fixture does not contain the seven expected rule semantics")
        self.custom_condition_snapshots = {}
        for rule_id, spec in CUSTOM_RULE_FIXTURE.items():
            rule = self.custom[rule_id]
            require(rule.get("status") == "active", f"{rule_id}: signed rule is not active")
            actual_control = (
                rule.get("version"), rule.get("configured_action"),
                rule.get("effective_action"), rule.get("priority"),
            )
            require(actual_control == CUSTOM_RULE_CONTROLS[rule_id],
                    f"{rule_id}: signed version/action/priority differs from the reviewed fixture")
            conditions = normalized_conditions(rule_id, "conditions", rule.get("conditions"))
            exceptions = normalized_conditions(rule_id, "exceptions", rule.get("exceptions"))
            require(conditions == expected_fixture_conditions(spec, "conditions"),
                    f"{rule_id}: signed conditions differ from the reviewed fixture")
            require(exceptions == expected_fixture_conditions(spec, "exceptions"),
                    f"{rule_id}: signed exceptions differ from the reviewed fixture")
            self.custom_condition_snapshots[rule_id] = {
                "conditions": conditions,
                "exceptions": exceptions,
            }

    def validate_complete_rule_evidence(self, case_id, entry):
        outcomes = entry.get("rule_outcomes") or []
        require(isinstance(outcomes, list), f"{case_id}: rule_outcomes is not an array")
        outcome_ids = [item.get("rule_id") for item in outcomes if isinstance(item, dict)]
        require(len(outcome_ids) == len(outcomes), f"{case_id}: malformed rule outcome")
        require(len(outcome_ids) == len(set(outcome_ids)), f"{case_id}: duplicate rule outcomes")
        expected_outcomes = [self.expected_outcome(rule_id) for rule_id in outcome_ids]
        require(outcomes == expected_outcomes,
                f"{case_id}: outcome metadata differs from the signed policy")
        expected_order = sorted(
            outcome_ids,
            key=lambda rule_id: (
                self.signed_rule(rule_id)["priority"],
                0 if self.signed_rule(rule_id)["effective_action"] == "block" else 1,
                rule_id,
            ),
        )
        require(outcome_ids == expected_order,
                f"{case_id}: outcomes do not follow exact signed priority/action/ID order")
        expected_matched = ["application-policy"] + outcome_ids
        require((entry.get("matched_rules") or []) == expected_matched,
                f"{case_id}: matched_rules is not the complete ordered outcome identity")

    def dashboard_json(self, path, timeout=5):
        request = urllib.request.Request(
            self.args.dashboard + path,
            headers={"X-WCF-CSRF": self.csrf, "Accept": "application/json"},
        )
        with self.direct_opener.open(request, timeout=timeout) as response:
            return json.load(response)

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
            # The client publishes a pending row before relaying the response.
            # Reading the response body can finish before that row is replaced.
            if len(matches) == 1 and matches[0].get("action") != "pending":
                return matches[0]
            if len(matches) > 1:
                raise SmokeFailure("multiple new Recent Requests entries appeared for: " + prompt)
            time.sleep(0.05)
        raise SmokeFailure("request never appeared in Recent Requests: " + prompt)

    def wait_for_gateway_event(self, request_id):
        deadline = time.monotonic() + 8
        while time.monotonic() < deadline:
            with self.direct_opener.open(self.args.gateway_url + "/report", timeout=5) as response:
                report = json.load(response)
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

    def send_prompt(self, case_id, prompt):
        previous_ids = self.recent_request_ids()
        payload = json.dumps(
            {
                "model": f"claude-wcf-{self.args.platform}-smoke",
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
                "User-Agent": f"wcf-{self.args.platform}-native-smoke/1",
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
        expected_model = f"claude-wcf-{self.args.platform}-smoke"
        require(entry.get("provider") == "Claude", f"{case_id}: local provider is wrong")
        require(entry.get("model") == expected_model, f"{case_id}: local model is wrong")
        require(isinstance(entry.get("duration_ms", 0), int) and entry.get("duration_ms", 0) >= 0,
                f"{case_id}: local duration is invalid")
        require(entry.get("streaming", False) is False, f"{case_id}: local streaming state is wrong")
        expected_tokens = (3, 2, 5) if status == 200 else (0, 0, 0)
        local_tokens = (
            entry.get("input_tokens", 0), entry.get("output_tokens", 0), entry.get("total_tokens", 0),
        )
        require(local_tokens == expected_tokens,
                f"{case_id}: local token projection {local_tokens} is wrong")
        require(
            (entry.get("matched_rules") or []).count("application-policy") == 1,
            f"{case_id}: application-policy marker is missing or duplicated",
        )
        self.validate_complete_rule_evidence(case_id, entry)
        expected_application = {
            "application_policy_version": self.application_policy_version,
            "application_id": "claude",
            "application_intent": "inherit",
            "application_disposition": "monitor",
            "application_reason": "application_monitor_only",
        }
        for field, expected in expected_application.items():
            require(entry.get(field) == expected, f"{case_id}: {field} does not match signed policy")
        gateway_event = None
        if self.args.verify_gateway_activity:
            gateway_event = self.wait_for_gateway_event(entry["request_id"])
            require(gateway_event.get("usage_schema_version") == 2,
                    f"{case_id}: gateway usage schema is wrong")
            require(gateway_event.get("source") == self.args.platform,
                    f"{case_id}: gateway source is not {self.args.platform}")
            require(gateway_event.get("version") == self.args.expected_version,
                    f"{case_id}: gateway version is wrong")
            require(gateway_event.get("device_id") == self.device_id,
                    f"{case_id}: gateway device is wrong")
            require(gateway_event.get("host") == "claude.ai"
                    and gateway_event.get("path") == "/v1/messages",
                    f"{case_id}: gateway destination is wrong")
            require(gateway_event.get("provider") == "Claude", f"{case_id}: gateway provider is wrong")
            require(gateway_event.get("model") == expected_model, f"{case_id}: gateway model is wrong")
            require(gateway_event.get("status_code") == status,
                    f"{case_id}: gateway status differs from the client response")
            require(gateway_event.get("duration_ms") == entry.get("duration_ms", 0),
                    f"{case_id}: gateway duration differs from local Activity")
            require(gateway_event.get("streaming", False) is False,
                    f"{case_id}: gateway streaming state is wrong")
            gateway_tokens = (
                gateway_event.get("input_tokens", 0), gateway_event.get("output_tokens", 0),
                gateway_event.get("total_tokens", 0),
            )
            require(gateway_tokens == expected_tokens,
                    f"{case_id}: gateway token projection {gateway_tokens} is wrong")
            require(gateway_event.get("verdict", "") == entry.get("verdict", ""),
                    f"{case_id}: gateway verdict differs from local Activity")
            require((gateway_event.get("matched_rules") or []) == (entry.get("matched_rules") or []),
                    f"{case_id}: gateway matched rules differ from local Activity")
            require((gateway_event.get("rule_outcomes") or []) == (entry.get("rule_outcomes") or []),
                    f"{case_id}: gateway outcomes differ from local Activity")
            require(gateway_event.get("policy_version") == self.policy_version
                    and gateway_event.get("bundle_version") == self.bundle_version,
                    f"{case_id}: gateway signed policy identity is wrong")
            require(gateway_event.get("evidence_proof") == (read_json(self.args.policy_cache).get("bundle") or {}).get("evidence_proof"),
                    f"{case_id}: gateway evidence proof is wrong")
            require(gateway_event.get("user_prompt", "") == ""
                    and gateway_event.get("ai_response", "") == "",
                    f"{case_id}: gateway Activity retained protected content")
        return status, after - before, entry, gateway_event

    def validate_rule(self, case_id, sample, rule, kind):
        prompt = sample + f" [wcf-{self.args.platform}-case:" + case_id + "]"
        status, hit_delta, entry, gateway_event = self.send_prompt(case_id, prompt)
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
        if gateway_event is not None:
            require(gateway_event.get("status_code") == status,
                    f"{case_id}: gateway status is wrong")
            require(gateway_event.get("verdict", "") == entry.get("verdict", ""),
                    f"{case_id}: gateway verdict differs from local Activity")
            require((gateway_event.get("matched_rules") or []) == matched,
                    f"{case_id}: gateway matched-rule order differs from local Activity")
            require((gateway_event.get("rule_outcomes") or []) == (entry.get("rule_outcomes") or []),
                    f"{case_id}: gateway rule outcomes differ from local Activity")
        result = {
                "id": case_id,
                "request_id": entry.get("request_id"),
                "kind": kind,
                "configured_action": rule.get("configured_action"),
                "effective_action": effective,
                "status": status,
                "upstream_hit_delta": hit_delta,
                "verdict": entry.get("verdict"),
                "provider": entry.get("provider"),
                "model": entry.get("model"),
                "duration_ms": entry.get("duration_ms", 0),
                "streaming": entry.get("streaming", False),
                "input_tokens": entry.get("input_tokens", 0),
                "output_tokens": entry.get("output_tokens", 0),
                "total_tokens": entry.get("total_tokens", 0),
                "matched_rules": matched,
                "rule_outcomes": entry.get("rule_outcomes") or [],
                "signed_rule_version": str(rule.get("version")),
                "signed_priority": rule.get("priority"),
                "signed_override_applied": rule.get("configured_action") != rule.get("effective_action"),
                "complete_ordered_outcomes_verified": True,
                "policy_version": self.policy_version,
                "bundle_version": self.bundle_version,
                "assigned_role": self.assigned_role,
                "application_policy_version": entry.get("application_policy_version"),
                "application_id": entry.get("application_id"),
                "application_intent": entry.get("application_intent"),
                "application_disposition": entry.get("application_disposition"),
                "application_reason": entry.get("application_reason"),
                "gateway_activity_verified": gateway_event is not None,
                "privacy_sanitized": gateway_event is not None,
        }
        self.results.append(result)
        return result

    def validate_absent_rule(self, case_id, prompt, rule_id, kind="custom_exception"):
        status, hit_delta, entry, gateway_event = self.send_prompt(case_id, prompt)
        require(status == 200, f"{case_id}: negative control returned HTTP {status}")
        require(hit_delta == 1, f"{case_id}: negative control did not reach upstream exactly once")
        require(rule_id not in (entry.get("matched_rules") or []), f"{case_id}: target rule still matched")
        require(
            not (entry.get("rule_outcomes") or []),
            f"{case_id}: reviewed negative produced a managed/custom outcome",
        )
        if gateway_event is not None:
            require(rule_id not in (gateway_event.get("matched_rules") or []),
                    f"{case_id}: excepted rule reached gateway Activity")
            require(gateway_event.get("status_code") == status,
                    f"{case_id}: gateway negative-control status is wrong")
            require((gateway_event.get("matched_rules") or []) == (entry.get("matched_rules") or []),
                    f"{case_id}: gateway negative-control matches differ from local Activity")
            require((gateway_event.get("rule_outcomes") or []) == (entry.get("rule_outcomes") or []),
                    f"{case_id}: gateway negative-control outcomes differ from local Activity")
        target_rule = self.signed_rule(rule_id)
        result = {
                "id": case_id,
                "request_id": entry.get("request_id"),
                "kind": kind,
                "target_rule_id": rule_id,
                "status": status,
                "upstream_hit_delta": hit_delta,
                "provider": entry.get("provider"),
                "model": entry.get("model"),
                "duration_ms": entry.get("duration_ms", 0),
                "streaming": entry.get("streaming", False),
                "input_tokens": entry.get("input_tokens", 0),
                "output_tokens": entry.get("output_tokens", 0),
                "total_tokens": entry.get("total_tokens", 0),
                "matched_rules": entry.get("matched_rules") or [],
                "rule_outcomes": entry.get("rule_outcomes") or [],
                "zero_rule_outcomes_verified": True,
                "complete_ordered_outcomes_verified": True,
                "signed_rule_version": str(target_rule.get("version")),
                "signed_priority": target_rule.get("priority"),
                "policy_version": self.policy_version,
                "bundle_version": self.bundle_version,
                "assigned_role": self.assigned_role,
                "application_policy_version": entry.get("application_policy_version"),
                "application_id": entry.get("application_id"),
                "application_intent": entry.get("application_intent"),
                "application_disposition": entry.get("application_disposition"),
                "application_reason": entry.get("application_reason"),
                "gateway_activity_verified": gateway_event is not None,
                "privacy_sanitized": gateway_event is not None,
        }
        self.results.append(result)
        return result

    def validate_custom_facet_control(
        self, case_id, sample, rule_id, positive_result, mismatched_facet, retained_facets,
    ):
        require(rule_id in self.custom_condition_snapshots,
                f"{case_id}: paired control does not target a reviewed custom rule")
        snapshot = self.custom_condition_snapshots[rule_id]
        conditions = snapshot["conditions"]
        require(mismatched_facet in CONDITION_FIELDS and conditions[mismatched_facet],
                f"{case_id}: mismatched facet is absent from the signed condition")
        require(set(retained_facets) <= set(CONDITION_FIELDS),
                f"{case_id}: retained facet name is invalid")
        require(all(conditions[facet] for facet in retained_facets),
                f"{case_id}: retained facet is absent from the signed condition")
        require(positive_result.get("id") == rule_id and positive_result.get("kind") == "custom",
                f"{case_id}: paired positive identity is wrong")
        require(positive_result.get("status") == 403
                and positive_result.get("upstream_hit_delta") == 0,
                f"{case_id}: paired positive did not prove an upstream-suppressed block")
        require(rule_id in (positive_result.get("matched_rules") or []),
                f"{case_id}: paired positive lacks the target rule")

        prompt = sample + f" [wcf-{self.args.platform}-case:{case_id}]"
        lower_prompt = prompt.lower()
        if mismatched_facet == "keywords":
            require(not any(keyword in lower_prompt for keyword in conditions["keywords"]),
                    f"{case_id}: keyword control still contains the signed keyword")
        elif mismatched_facet == "data_types":
            require(conditions["data_types"] == ["api_key"]
                    and "api_key = synthetic_short" in lower_prompt,
                    f"{case_id}: data control is not the reviewed below-threshold API-key boundary")
        else:
            raise SmokeFailure(f"{case_id}: no deterministic control exists for {mismatched_facet}")
        if "keywords" in retained_facets:
            require(any(keyword in lower_prompt for keyword in conditions["keywords"]),
                    f"{case_id}: retained signed keyword is absent")

        result = self.validate_absent_rule(case_id, prompt, rule_id, "custom_facet_control")
        if "applications" in retained_facets:
            require(positive_result.get("application_id") in conditions["applications"]
                    and result.get("application_id") in conditions["applications"],
                    f"{case_id}: application facet was not held constant")
        if "roles" in retained_facets:
            require(self.assigned_role in conditions["roles"]
                    and positive_result.get("assigned_role") == self.assigned_role
                    and result.get("assigned_role") == self.assigned_role,
                    f"{case_id}: role facet was not held constant")
        result.update(
            {
                "paired_positive_id": positive_result["id"],
                "paired_positive_request_id": positive_result["request_id"],
                "mismatched_facet": mismatched_facet,
                "retained_facets": list(retained_facets),
                "paired_facet_control_verified": True,
            }
        )
        positive_result.setdefault("paired_facet_control_request_ids", []).append(
            result["request_id"]
        )
        positive_result["paired_facet_controls_verified"] = True
        return result

    def validate_exception_pair(self, rule_id, condition_sample, bypass_sample, positive_result):
        snapshot = self.custom_condition_snapshots.get(rule_id) or {}
        conditions = (snapshot.get("conditions") or {}).get("keywords") or []
        exceptions = (snapshot.get("exceptions") or {}).get("keywords") or []
        require(conditions and exceptions,
                f"{rule_id}: signed exception pair has no condition/exception keyword")
        require(all(keyword in condition_sample.lower() for keyword in conditions)
                and not any(keyword in condition_sample.lower() for keyword in exceptions),
                f"{rule_id}: condition-only probe is not an exact exception control")
        require(all(keyword in bypass_sample.lower() for keyword in conditions + exceptions),
                f"{rule_id}: bypass probe does not contain both signed sides of the pair")
        require(positive_result.get("id") == rule_id
                and positive_result.get("status") == 403
                and positive_result.get("upstream_hit_delta") == 0,
                f"{rule_id}: condition-only request did not prove suppression")
        target_outcomes = [
            item for item in positive_result.get("rule_outcomes") or []
            if item.get("rule_id") == rule_id
        ]
        require(target_outcomes == [self.expected_outcome(rule_id)],
                f"{rule_id}: condition-only Activity lacks exact signed outcome evidence")

        bypass_id = rule_id + "-bypass"
        bypass_prompt = bypass_sample + f" [wcf-{self.args.platform}-case:{bypass_id}]"
        bypass_result = self.validate_absent_rule(
            bypass_id, bypass_prompt, rule_id, "custom_exception_suppression",
        )
        require(bypass_result.get("status") == 200
                and bypass_result.get("upstream_hit_delta") == 1
                and bypass_result.get("zero_rule_outcomes_verified") is True,
                f"{rule_id}: exception did not prove exact upstream allowance and suppression")
        positive_result.update(
            {
                "exception_pair_role": "condition_without_exception",
                "paired_request_id": bypass_result["request_id"],
                "exception_suppression_pair_verified": True,
            }
        )
        bypass_result.update(
            {
                "exception_pair_role": "condition_with_exception",
                "paired_request_id": positive_result["request_id"],
                "exception_suppression_pair_verified": True,
            }
        )
        return {
            "rule_id": rule_id,
            "signed_rule_version": str(self.custom[rule_id].get("version")),
            "condition_request_id": positive_result["request_id"],
            "exception_request_id": bypass_result["request_id"],
            "condition_status": positive_result["status"],
            "condition_upstream_hit_delta": positive_result["upstream_hit_delta"],
            "exception_status": bypass_result["status"],
            "exception_upstream_hit_delta": bypass_result["upstream_hit_delta"],
            "local_activity_verified": True,
            "gateway_activity_verified": (
                positive_result.get("gateway_activity_verified") is True
                and bypass_result.get("gateway_activity_verified") is True
            ),
            "suppression_verified": True,
        }

    def validate_local_priority_override(self, result):
        override_id = "release-smoke-priority-override"
        custom_order = [override_id, "release-smoke-data", "release-smoke-monitor"]
        full_order = custom_order + ["R-EN-PII-003"]
        override = self.custom[override_id]
        data = self.custom["release-smoke-data"]
        monitor = self.custom["release-smoke-monitor"]
        managed_api_key = self.managed.get("R-EN-PII-003") or {}
        require(
            override.get("version") == 2
            and override.get("configured_action") == "monitor"
            and override.get("effective_action") == "block"
            and override.get("priority") == 5,
            "local priority fixture does not contain the exact signed v2 override",
        )
        require(data.get("priority") == 10 and data.get("effective_action") == "block",
                "local priority fixture data control is not the signed priority-10 Block")
        require(monitor.get("priority") == 20 and monitor.get("effective_action") == "monitor",
                "local priority fixture monitor control is not the signed priority-20 Monitor")
        require(managed_api_key.get("priority") == 40
                and managed_api_key.get("effective_action") == "monitor",
                "local priority fixture managed API-key control is not the expected priority-40 Monitor")
        require(result.get("id") == override_id
                and result.get("status") == 403
                and result.get("upstream_hit_delta") == 0
                and result.get("signed_override_applied") is True,
                "local priority fixture did not prove the overridden Block suppressed upstream")
        outcome_ids = [item.get("rule_id") for item in result.get("rule_outcomes") or []]
        require(outcome_ids == full_order,
                "local priority fixture did not emit the exact complete 5/10/20/40 outcome order")
        require((result.get("matched_rules") or []) == ["application-policy"] + full_order,
                "local priority fixture matched-rule order is incomplete")
        require((result.get("rule_outcomes") or [])
                == [self.expected_outcome(rule_id) for rule_id in full_order],
                "local priority fixture outcome metadata differs from the signed bundle")
        result.update(
            {
                "priority_override_order_verified": True,
                "priority_fixture_scope": "local_deterministic_5_10_20",
                "local_custom_priority_order": custom_order,
                "complete_priority_order": full_order,
                "not_a_substitute_for": "production_v2_descriptor_5_20_50",
            }
        )
        return {
            "scope": "local_deterministic_5_10_20",
            "custom_rule_order": custom_order,
            "custom_priorities": [5, 10, 20],
            "complete_rule_order": full_order,
            "complete_priorities": [5, 10, 20, 40],
            "configured_action": "monitor",
            "effective_action": "block",
            "override_applied": True,
            "status": result["status"],
            "upstream_hit_delta": result["upstream_hit_delta"],
            "local_activity_verified": True,
            "gateway_activity_verified": result.get("gateway_activity_verified") is True,
            "not_a_substitute_for": "production_v2_descriptor_5_20_50",
        }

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
            require(os.environ.get("REQUESTS_CA_BUNDLE") == str(aggregate), "Requests does not use the aggregate CA bundle")
        else:
            require(pathlib.Path(self.args.ca_cert) == ca_cert,
                    "macOS launchd CA identity differs from the explicit test root")
            for name in ("SSL_CERT_FILE", "REQUESTS_CA_BUNDLE"):
                require(not os.environ.get(name),
                        f"macOS must not replace public roots through {name}")

        corpus = read_json(self.args.corpus)
        require(isinstance(corpus, list) and corpus, "managed-rule corpus is empty")
        corpus_ids = [case.get("id") for case in corpus]
        require(len(corpus_ids) == len(set(corpus_ids)), "managed-rule corpus contains duplicate IDs")
        require(set(corpus_ids) == set(self.managed), "managed-rule corpus does not exactly cover the signed rule pack")
        near_misses = [case.get("near_miss") for case in corpus]
        require(all(isinstance(value, str) and value.strip() for value in near_misses),
                "managed-rule corpus contains an empty reviewed near-miss")
        require(len(near_misses) == len(set(near_misses)),
                "managed-rule corpus contains duplicate reviewed near-misses")
        require(all(case["near_miss"] != case.get("sample") for case in corpus),
                "managed-rule corpus near-miss repeats its positive probe")
        baseline = f"ordinary synthetic hello [wcf-{self.args.platform}-case:baseline]"
        status, hit_delta, entry, gateway_event = self.send_prompt("baseline", baseline)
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
                "complete_ordered_outcomes_verified": True,
                "policy_version": self.policy_version,
                "bundle_version": self.bundle_version,
                "assigned_role": self.assigned_role,
                "application_policy_version": entry.get("application_policy_version"),
                "application_id": entry.get("application_id"),
                "application_intent": entry.get("application_intent"),
                "application_disposition": entry.get("application_disposition"),
                "application_reason": entry.get("application_reason"),
                "gateway_activity_verified": gateway_event is not None,
                "privacy_sanitized": gateway_event is not None,
            }
        )

        for case in corpus:
            case_id = case["id"]
            self.validate_rule(case_id, case["sample"], self.managed[case_id], "managed")
            self.validate_absent_rule(
                case_id + "-near-miss", case["near_miss"], case_id, "managed_near_miss",
            )

        custom_samples = {
            "release-smoke-block": "wcf-release-smoke-block",
            "release-smoke-monitor": "wcf-release-smoke-monitor",
            "release-smoke-application": "wcf-release-smoke-application",
            "release-smoke-role": "wcf-release-smoke-role",
            "release-smoke-data": "wcf-release-smoke-data api_key = synthetic_value_000000000000",
            "release-smoke-exception": "wcf-release-smoke-exception",
            "release-smoke-priority-override": (
                "wcf-release-smoke-priority-override "
                "wcf-release-smoke-data api_key = synthetic_value_000000000000 "
                "wcf-release-smoke-monitor"
            ),
        }
        custom_positive_results = {}
        for case_id, sample in custom_samples.items():
            custom_positive_results[case_id] = self.validate_rule(
                case_id, sample, self.custom[case_id], "custom",
            )
            self.validate_absent_rule(
                case_id + "-near-miss",
                "ordinary synthetic custom-rule near miss for " + case_id.rsplit("-", 1)[-1],
                case_id,
                "custom_near_miss",
            )

        priority_override = self.validate_local_priority_override(
            custom_positive_results["release-smoke-priority-override"],
        )

        facet_controls = (
            (
                "release-smoke-application-keyword-control",
                "ordinary synthetic application facet control",
                "release-smoke-application",
                "keywords",
                ("applications",),
            ),
            (
                "release-smoke-role-keyword-control",
                "ordinary synthetic role facet control",
                "release-smoke-role",
                "keywords",
                ("roles",),
            ),
            (
                "release-smoke-data-type-control",
                "wcf-release-smoke-data api_key = synthetic_short",
                "release-smoke-data",
                "data_types",
                ("keywords",),
            ),
        )
        for case_id, sample, rule_id, mismatched_facet, retained_facets in facet_controls:
            self.validate_custom_facet_control(
                case_id,
                sample,
                rule_id,
                custom_positive_results[rule_id],
                mismatched_facet,
                retained_facets,
            )

        exception_pair = self.validate_exception_pair(
            "release-smoke-exception",
            custom_samples["release-smoke-exception"],
            "wcf-release-smoke-exception approved-smoke-exception",
            custom_positive_results["release-smoke-exception"],
        )

        status = (self.qualification_status() if self.args.platform == "macos" and self.args.macos_isolated
                  else self.dashboard_json("/api/status"))
        require(self.qualification_ready(status), "client lost enforcement readiness during traffic")
        require(status.get("policy_version") == self.policy_version
                and status.get("bundle_version") == self.bundle_version,
                "client changed the signed policy identity during traffic")
        request_ids = [item.get("request_id") for item in self.results]
        require(all(isinstance(value, str) and value for value in request_ids),
                "a rule-corpus result has no request ID")
        require(len(request_ids) == len(set(request_ids)),
                "rule-corpus Activity reused a request ID")
        return {
            "ok": True,
            "managed_rules_tested": len(corpus),
            "managed_near_misses_tested": len(corpus),
            "custom_positive_rules_tested": len(custom_samples),
            "custom_near_misses_tested": len(custom_samples),
            "custom_facet_controls_tested": len(facet_controls),
            "custom_facet_control_pairs_verified": True,
            "custom_negative_facets_isolated": ["data_types"],
            "custom_retained_facets_verified": ["applications", "roles", "keywords"],
            "custom_negative_facet_limitations": [
                "applications_require_a_distinct_service_phase",
                "roles_require_a_distinct_assigned_role_phase",
            ],
            "custom_exception_tests": 1,
            "custom_exception_pair_verified": True,
            "custom_exception_pair": exception_pair,
            "custom_priority_override_tests": 1,
            "custom_priority_override_verified": True,
            "custom_priority_override": priority_override,
            "policy_version": self.policy_version,
            "bundle_version": self.bundle_version,
            "application_policy_version": self.application_policy_version,
            "platform": self.args.platform,
            "gateway_activity_verified": (
                self.args.verify_gateway_activity
                and all(item.get("gateway_activity_verified") for item in self.results)
            ),
            "privacy_sanitized": (
                self.args.verify_gateway_activity
                and all(item.get("privacy_sanitized") for item in self.results)
            ),
            "request_ids_unique": True,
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
    parser.add_argument("--platform", choices=("linux", "macos"), default="linux")
    parser.add_argument("--macos-isolated", action="store_true")
    parser.add_argument("--ca-cert", default="")
    parser.add_argument("--verify-gateway-activity", action="store_true")
    parser.add_argument("--gateway-url", default="http://127.0.0.1:18431")
    parser.add_argument("--client-config", default="")
    parser.add_argument("--expected-version", default="")
    args = parser.parse_args()
    require(not args.macos_isolated or args.platform == "macos",
            "--macos-isolated requires --platform macos")

    if args.platform == "macos":
        require(args.ca_cert and pathlib.Path(args.ca_cert).is_file(),
                "macOS qualification requires --ca-cert")
        require(args.verify_gateway_activity, "macOS qualification requires gateway Activity verification")
    if args.verify_gateway_activity:
        require(args.client_config and pathlib.Path(args.client_config).is_file(),
                "gateway Activity verification requires --client-config")
        require(args.expected_version, "gateway Activity verification requires --expected-version")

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
