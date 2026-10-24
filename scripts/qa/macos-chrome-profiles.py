#!/usr/bin/env python3
"""Exercise two persistent Chrome profiles while macOS host routing is isolated.

The helper deliberately keeps the machine PAC disabled. Chrome is started with an
explicit loopback proxy for monitor/application-block cases and explicitly direct
for the route-exclusion case. Native PAC qualification is performed separately by
the macOS smoke harness under the routing safety watchdog.
"""

import argparse
import http.cookiejar
import json
import os
import pathlib
import subprocess
import time
import urllib.error
import urllib.request


class JourneyFailure(RuntimeError):
    pass


def require(condition, message):
    if not condition:
        raise JourneyFailure(message)


def read_json(path):
    with open(path, encoding="utf-8") as stream:
        return json.load(stream)


class Dashboard:
    def __init__(self, origin):
        self.origin = origin.rstrip("/")
        self.cookies = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            urllib.request.HTTPCookieProcessor(self.cookies),
        )
        with self.opener.open(self.origin + "/api/health", timeout=5) as response:
            require(response.status == 200, "dashboard health check failed")
            response.read()
        tokens = [cookie.value for cookie in self.cookies if cookie.name == "wcf_csrf"]
        require(len(tokens) == 1 and tokens[0], "dashboard CSRF cookie is missing or ambiguous")
        self.csrf = tokens[0]

    def json(self, path, timeout=5):
        request = urllib.request.Request(
            self.origin + path,
            headers={"Accept": "application/json", "X-WCF-CSRF": self.csrf},
        )
        with self.opener.open(request, timeout=timeout) as response:
            require(response.status == 200, f"dashboard returned HTTP {response.status} for {path}")
            return json.load(response)

    def require_isolation_preserved(self, status):
        # Policy identity and process readiness may converge, but observing a
        # native mutation or unsafe route must fail this isolated phase at once.
        require(
            (status.get("routing_state"), status.get("routing_code")) in (
                ("inactive", "routing_inactive"), ("error", "routing_inspection_busy"),
            )
            and all(status.get(key) is False for key in (
                "system_proxy_set", "host_routing_ready", "tls_trusted",
                "tls_trust_cleanup_required", "routing_partial", "routing_busy",
                "enforcement_ready",
            )),
            "isolated qualification observed unsafe native routing",
        )

    def qualification_ready(self, status):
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

    def qualification_status(self):
        # Retry only the explicit nonblocking inspection collision, within the
        # original single-request five-second budget. This does not authorize
        # routing changes or relax the independent operator-safety watchdog.
        deadline = time.monotonic() + 5
        while True:
            remaining = deadline - time.monotonic()
            require(remaining > 0, "routing readiness observation timed out")
            status = self.json("/api/status", timeout=min(5, remaining))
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


class Journey:
    def __init__(self, args):
        self.args = args
        self.dashboard = Dashboard(args.dashboard)
        self.direct = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        config = read_json(args.client_config)
        self.app_id = config.get("app_id")
        self.device_id = config.get("device_id")
        self.auth_token = config.get("auth_token")
        require(self.app_id == "smoke-new-app", "client config has the wrong smoke application")
        require(isinstance(self.device_id, str) and len(self.device_id) >= 8, "client config has no device ID")
        require(isinstance(self.auth_token, str) and self.auth_token, "client config has no desktop bearer")
        self.dashboard.qualification_status()
        self.before_ids = {
            item.get("request_id")
            for item in self.dashboard.json("/api/requests")
            if isinstance(item.get("request_id"), str) and item.get("request_id")
        }
        self.paths = set()
        self.cases = []
        self.phase_changes = []
        self.commands_contained_app_id = False

    def gateway_json(self, path, request=None):
        if request is None:
            request = urllib.request.Request(
                self.args.gateway_url.rstrip("/") + path,
                headers={"Accept": "application/json"},
            )
        with self.direct.open(request, timeout=5) as response:
            return json.load(response)

    def set_phase(self, phase):
        payload = json.dumps(
            {"app_id": self.app_id, "device_id": self.device_id, "phase": phase},
            separators=(",", ":"),
        ).encode("utf-8")
        request = urllib.request.Request(
            self.args.gateway_url.rstrip("/") + "/test/desktop-policy-phase",
            data=payload,
            method="POST",
            headers={
                "Authorization": "Bearer " + self.auth_token,
                "Content-Type": "application/json",
                "Accept": "application/json",
            },
        )
        changed = self.gateway_json("", request)
        require(changed.get("ok") is True and changed.get("phase") == phase,
                f"gateway rejected Chrome phase {phase}")
        deadline = time.monotonic() + self.args.policy_timeout
        bundle = {}
        while time.monotonic() < deadline:
            try:
                cache = read_json(self.args.policy_cache)
                bundle = cache.get("bundle") or {}
                remaining = deadline - time.monotonic()
                require(remaining > 0, "Chrome policy activation observation timed out")
                status = self.dashboard.json("/api/status", timeout=min(5, remaining))
                self.dashboard.require_isolation_preserved(status)
                if (bundle.get("policy_version") == changed.get("policy_version") and
                        bundle.get("bundle_version") == changed.get("bundle_version") and
                        status.get("policy_version") == changed.get("policy_version") and
                        status.get("bundle_version") == changed.get("bundle_version") and
                        status.get("policy_sync_ready") is True and
                        self.dashboard.qualification_ready(status) and
                        time.monotonic() < deadline):
                    break
            except (OSError, ValueError, urllib.error.URLError):
                pass
            time.sleep(min(0.1, max(0, deadline - time.monotonic())))
        else:
            raise JourneyFailure(f"client did not activate Chrome phase {phase}")
        application = bundle.get("application_policy") or {}
        services = {item.get("id"): item for item in application.get("services") or []}
        claude = services.get("claude") or {}
        expected = {
            "monitor": ("monitor_only", "inherit"),
            "denylist": ("denylist", "block"),
        }[phase]
        require(application.get("mode") == expected[0] and claude.get("intent") == expected[1],
                f"Chrome phase {phase} has the wrong signed application policy")
        proof = bundle.get("evidence_proof") or {}
        require(proof.get("version") == "1" and proof.get("key_id") and proof.get("signature"),
                f"Chrome phase {phase} has no signed evidence proof")
        self.phase_changes.append({
            "phase": phase,
            "policy_version": bundle.get("policy_version"),
            "bundle_version": bundle.get("bundle_version"),
        })
        return bundle

    def run_chrome(self, profile_number, cycle, case_name, direct_route=False):
        path = f"/macos-chrome/profile-{profile_number}/cycle-{cycle}/{case_name}"
        require(path not in self.paths, "Chrome journey generated a duplicate path")
        self.paths.add(path)
        profile = self.args.profiles_dir / f"profile-{profile_number}"
        profile.mkdir(mode=0o700, parents=True, exist_ok=True)
        command = [
            str(self.args.chrome),
            "--headless=new",
            "--disable-gpu",
            "--disable-quic",
            "--disable-background-networking",
            "--disable-background-mode",
            "--disable-component-update",
            "--disable-sync",
            "--disable-features=HttpsUpgrades,HttpsFirstModeV2",
            "--no-first-run",
            "--no-default-browser-check",
            "--user-data-dir=" + str(profile),
            "--dump-dom",
        ]
        if direct_route:
            command.append("--no-proxy-server")
            host = "excluded-ai.test"
        else:
            command.append("--proxy-server=" + self.args.proxy)
            host = "claude.ai"
        command.append(f"http://{host}{path}")
        self.commands_contained_app_id = self.commands_contained_app_id or any(
            self.app_id in argument for argument in command
        )
        completed = subprocess.run(
            command,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=30,
            check=False,
        )
        require(completed.returncode == 0,
                f"Chrome profile {profile_number} cycle {cycle} {case_name} exited {completed.returncode}")
        if case_name != "application-block":
            require(b"WCF Linux browser upstream OK" in completed.stdout,
                    f"Chrome profile {profile_number} cycle {cycle} {case_name} missed the upstream")
        return path, host

    def wait_activity(self, path):
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            matches = [
                item for item in self.dashboard.json("/api/requests")
                if item.get("request_id") not in self.before_ids and item.get("path") == path
            ]
            if len(matches) > 1:
                raise JourneyFailure(f"local Activity duplicated Chrome path {path}")
            if len(matches) == 1:
                request_id = matches[0].get("request_id")
                events = [
                    item for item in (self.gateway_json("/report").get("usage_events") or [])
                    if item.get("request_id") == request_id
                ]
                if len(events) > 1:
                    raise JourneyFailure(f"gateway Activity duplicated Chrome request {request_id}")
                if len(events) == 1:
                    return matches[0], events[0]
            time.sleep(0.05)
        raise JourneyFailure(f"Chrome path {path} did not produce exact local and gateway Activity")

    def assert_no_activity(self, path):
        deadline = time.monotonic() + 1.5
        while time.monotonic() < deadline:
            local = [item for item in self.dashboard.json("/api/requests") if item.get("path") == path]
            gateway = [
                item for item in (self.gateway_json("/report").get("usage_events") or [])
                if item.get("path") == path
            ]
            require(not local and not gateway, f"direct Chrome route unexpectedly entered Activity: {path}")
            time.sleep(0.1)

    def upstream_count(self, path):
        count = 0
        with open(self.args.upstream_hits, encoding="utf-8") as stream:
            for line in stream:
                if line.strip() and json.loads(line).get("path") == path:
                    count += 1
        return count

    def record_proxied(self, profile, cycle, case_name, bundle, expected_status, expected_hits):
        path, host = self.run_chrome(profile, cycle, case_name)
        local, event = self.wait_activity(path)
        expected = {
            "monitor": {
                "verdict": "observe", "matched_rules": ["application-policy"],
                "application_intent": "inherit", "application_disposition": "monitor",
                "application_reason": "application_monitor_only",
            },
            "application-block": {
                "verdict": "block", "matched_rules": ["application-policy"],
                "application_intent": "block", "application_disposition": "block",
                "application_reason": "application_denylisted",
            },
        }[case_name]
        require(local.get("host") == host and local.get("method") == "GET",
                f"{case_name}: local Chrome transport identity is wrong")
        expected_action = "blocked" if case_name == "application-block" else "direct"
        require(local.get("status_code") == expected_status and local.get("action") == expected_action,
                f"{case_name}: local Chrome status/action is wrong")
        require(local.get("provider") == "Claude" and (local.get("rule_outcomes") or []) == [],
                f"{case_name}: local Chrome provider/outcomes are wrong")
        require(local.get("policy_version") == bundle.get("policy_version") and
                local.get("bundle_version") == bundle.get("bundle_version"),
                f"{case_name}: local Chrome signed bundle identity is wrong")
        for field, value in expected.items():
            require(local.get(field, [] if field == "matched_rules" else "") == value,
                    f"{case_name}: local Chrome {field} is wrong")
        require(local.get("application_id") == "claude" and local.get("application_policy_version") ==
                (bundle.get("application_policy") or {}).get("version"),
                f"{case_name}: local Chrome application identity is wrong")
        for field in (
                "host", "path", "method", "status_code", "provider", "verdict", "matched_rules",
                "rule_outcomes", "policy_version", "bundle_version", "application_policy_version",
                "application_id", "application_intent", "application_disposition", "application_reason"):
            default = [] if field in ("matched_rules", "rule_outcomes") else ""
            require(event.get(field, default) == local.get(field, default),
                    f"{case_name}: gateway Chrome {field} differs from local Activity")
        require(event.get("source") == "macos" and event.get("usage_schema_version") == 2,
                f"{case_name}: gateway Chrome schema/source is wrong")
        require(event.get("evidence_proof") == bundle.get("evidence_proof"),
                f"{case_name}: gateway Chrome signed proof is wrong")
        require(not event.get("user_prompt") and not event.get("ai_response"),
                f"{case_name}: gateway Chrome evidence retained protected content")
        require(self.upstream_count(path) == expected_hits,
                f"{case_name}: Chrome upstream count is not exactly {expected_hits}")
        self.cases.append({
            "id": f"profile-{profile}-cycle-{cycle}-{case_name}",
            "profile": profile,
            "cycle": cycle,
            "case": case_name,
            "status": expected_status,
            "request_id": local.get("request_id"),
            "upstream_hit_count": expected_hits,
            "local_activity_verified": True,
            "gateway_activity_verified": True,
            "privacy_sanitized": True,
            "routing_qualification": "isolated_explicit_proxy",
        })

    def record_direct(self, profile, cycle):
        path, _ = self.run_chrome(profile, cycle, "routing-direct", direct_route=True)
        self.assert_no_activity(path)
        require(self.upstream_count(path) == 1, "direct Chrome route did not reach upstream exactly once")
        self.cases.append({
            "id": f"profile-{profile}-cycle-{cycle}-routing-direct",
            "profile": profile,
            "cycle": cycle,
            "case": "routing-direct",
            "status": 200,
            "request_id": "",
            "upstream_hit_count": 1,
            "local_activity_absence_verified": True,
            "gateway_activity_absence_verified": True,
            "privacy_sanitized": True,
            "routing_qualification": "isolated_explicit_direct",
        })

    def run(self):
        for cycle in (1, 2):
            monitor = self.set_phase("monitor")
            for profile in (1, 2):
                self.record_proxied(profile, cycle, "monitor", monitor, 200, 1)
                self.record_direct(profile, cycle)
            denylist = self.set_phase("denylist")
            for profile in (1, 2):
                self.record_proxied(profile, cycle, "application-block", denylist, 403, 0)
        self.set_phase("monitor")
        require(self.commands_contained_app_id is False, "Chrome process arguments contained the application ID")
        for profile in (1, 2):
            preferences = self.args.profiles_dir / f"profile-{profile}" / "Default" / "Preferences"
            require(preferences.is_file(), f"Chrome profile {profile} did not persist across restarts")
        return {
            "ok": True,
            "qualification_contract": "macos_isolated_chrome_profiles_v1",
            "browser_profiles": 2,
            "cycles_per_profile": 2,
            "profile_restart_verified": True,
            "native_system_routing_verified": False,
            "native_broad_mode_activation_verified": False,
            "case_classes": ["monitor", "application_block", "routing_direct"],
            "case_count": len(self.cases),
            "commands_contained_app_id": False,
            "app_id_matches_expected": self.app_id == "smoke-new-app",
            "local_activity_verified": all(
                item.get("local_activity_verified") or item.get("local_activity_absence_verified")
                for item in self.cases
            ),
            "gateway_activity_verified": all(
                item.get("gateway_activity_verified") or item.get("gateway_activity_absence_verified")
                for item in self.cases
            ),
            "exact_upstream_counts_verified": True,
            "privacy_sanitized": all(item["privacy_sanitized"] for item in self.cases),
            "phase_changes": self.phase_changes,
            "cases": self.cases,
        }


def parse_args():
    parser = argparse.ArgumentParser()
    parser.add_argument("--chrome", required=True, type=pathlib.Path)
    parser.add_argument("--dashboard", default="http://127.0.0.1:8401")
    parser.add_argument("--gateway-url", default="http://127.0.0.1:18431")
    parser.add_argument("--proxy", default="http://127.0.0.1:8400")
    parser.add_argument("--client-config", required=True, type=pathlib.Path)
    parser.add_argument("--policy-cache", required=True, type=pathlib.Path)
    parser.add_argument("--upstream-hits", required=True, type=pathlib.Path)
    parser.add_argument("--profiles-dir", required=True, type=pathlib.Path)
    parser.add_argument("--output", required=True, type=pathlib.Path)
    parser.add_argument("--policy-timeout", type=float, default=35.0)
    return parser.parse_args()


def main():
    args = parse_args()
    require(args.chrome.is_file() and os.access(args.chrome, os.X_OK), "Chrome binary is unavailable")
    require(args.client_config.is_file() and args.policy_cache.is_file(), "client state is unavailable")
    require(args.upstream_hits.is_file(), "upstream hit log is unavailable")
    require(not args.profiles_dir.exists(), "Chrome profiles directory must be new")
    args.profiles_dir.mkdir(mode=0o700, parents=True)
    result = Journey(args).run()
    encoded = json.dumps(result, indent=2, sort_keys=True) + "\n"
    app_id = read_json(args.client_config).get("app_id", "")
    require(not app_id or app_id not in encoded, "Chrome evidence contained the application ID")
    with open(args.output, "x", encoding="utf-8") as stream:
        stream.write(encoded)


if __name__ == "__main__":
    main()
