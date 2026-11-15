#!/usr/bin/env python3
"""Qualify signed desktop role, quota, and platform traffic-routing controls."""

import argparse
import http.cookiejar
import json
import os
import pathlib
import re
import shutil
import ssl
import stat
import subprocess
import sys
import tempfile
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


def line_count(path):
    try:
        with open(path, "r", encoding="utf-8") as stream:
            return sum(1 for line in stream if line.strip())
    except FileNotFoundError:
        return 0


def diagnostic_error_codes(value):
    """Classify known failures without retaining arbitrary error text."""
    if not isinstance(value, str) or not value:
        return []
    value = value[:8192].lower()
    markers = {
        "routing_inspection_busy": "already reconciling or inspecting macos routing",
        "policy_routing_reconcile": "reconcile native routing policy",
        "routing_lease_ended": "privileged routing lease ended",
        "routing_watchdog_ended": "routing environment watchdog ended",
        "routing_restart_required": "restart is required",
        "deadline_exceeded": "context deadline exceeded",
        "broker_failure": "routing broker",
    }
    return [code for code, marker in markers.items() if marker in value] or ["unclassified"]


def sanitized_failure_status(status):
    if not isinstance(status, dict):
        return None
    result = {}
    for name in ("authenticated", "enrolled", "policy_sync_ready", "policy_ready", "enforcement_on",
                 "enforcement_ready", "routing_busy", "routing_partial", "system_proxy_set",
                 "tls_trusted", "tls_trust_cleanup_required", "host_routing_ready",
                 "process_enforcement_ready"):
        if isinstance(status.get(name), bool):
            result[name] = status[name]
    for name, allowed in {
        "routing_state": {"inactive", "ready", "partial", "error", "deployment_blocked", "unsupported"},
        "routing_operation": {"", "activating_startup_routing", "reconciling_policy_routing",
                              "enabling_routing", "disabling_routing"},
        "routing_code": {"routing_ready", "routing_inactive", "routing_partial_coverage",
                         "routing_inspection_busy", "routing_inspection_failed", "routing_restart_pending",
                         "routing_cleanup_required", "routing_configuration_failed", "routing_unsupported"},
    }.items():
        value = status.get(name)
        if isinstance(value, str) and value in allowed:
            result[name] = value
    result["policy_sync_error_codes"] = diagnostic_error_codes(status.get("policy_sync_error"))
    return result


def sanitized_route_activity(entries, probe_url, expected_count):
    """Describe unexpected fixture traffic without retaining arbitrary URLs/content."""
    parsed = urllib.parse.urlsplit(probe_url)
    hosts = {"claude.ai", "unlisted-ai.test", "excluded-ai.test", "secure.example.test"}
    stages = {
        "TLS interception certificate could not be created",
        "Client TLS handshake failed; verify WCF CA trust and restart the application",
        "TLS interception received an invalid HTTP request",
    }
    rows = []
    for entry in entries[:10]:
        host = entry.get("host")
        row = {
            "host": host if isinstance(host, str) and host in hosts else "other",
            "matches_probe_host": host == parsed.hostname,
            "matches_probe_path": entry.get("path") == parsed.path,
            "empty_path": entry.get("path", "") == "",
        }
        for field, allowed in (("method", {"GET", "POST", "CONNECT"}),
                               ("action", {"pending", "direct", "error", "blocked"}),
                               ("detection", stages)):
            value = entry.get(field)
            if isinstance(value, str) and value in allowed:
                row[field] = value
        status = entry.get("status_code")
        if type(status) is int and 100 <= status <= 599:
            row["status_code"] = status
        rows.append(row)
    return {"expected_count": expected_count, "observed_count": len(entries), "entries": rows}


def routing_failure_events(path):
    """Read at most 64 KiB of the owned LaunchAgent log, returning fixed fields."""
    limit = 64 * 1024
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        view = os.fstat(descriptor)
        require(stat.S_ISREG(view.st_mode) and view.st_uid == os.geteuid(), "unsafe diagnostic log")
        offset = max(0, view.st_size - limit)
        os.lseek(descriptor, offset, os.SEEK_SET)
        payload = os.read(descriptor, limit)
    finally:
        os.close(descriptor)
    if offset:
        payload = payload.partition(b"\n")[2]  # Drop a possibly partial first record.
    events = []
    allowed = {"policy_sync_failed", "routing_generation_fail_closed",
               "routing_generation_fail_closed_cleanup_failed", "auto_proxy_setup_failed"}
    for line in payload.decode("utf-8", errors="replace").splitlines():
        if len(line) > 8192:
            continue
        try:
            event = json.loads(line)
        except ValueError:
            match = re.match(r'^time=(\S+) level=\S+ msg=(?:"([^"]*)"|(\S+))(?: |$)', line)
            if match is None:
                continue
            event = {"time": match[1], "msg": match[2] or match[3], "err": line[match.end():]}
        if not isinstance(event, dict) or not isinstance(event.get("msg"), str) or event["msg"] not in allowed:
            continue
        entry = {"event": event["msg"]}
        timestamp = event.get("time")
        if isinstance(timestamp, str) and re.fullmatch(r"[0-9T:.+Z-]{10,40}", timestamp):
            entry["time"] = timestamp
        codes = set()
        for key in ("err", "generation_err", "cleanup_err"):
            codes.update(diagnostic_error_codes(event.get(key)))
        entry["error_codes"] = sorted(codes)
        events.append(entry)
    return events[-64:]


class Driver:
    FIXTURE_MODELS = [
        "claude-wcf-linux-smoke", "claude-wcf-macos-smoke", "claude-wcf-linux-allowed",
        "claude-smoke", "gemini-2.5-flash",
    ]
    ROLE_PHASES = [
        "role-model-block",
        "role-model-monitor",
        "role-pii-block",
        "role-pii-monitor",
        "role-rpm",
        "role-token-budget",
    ]
    ROUTING_PHASES = [
        "routing-ai-only",
        "routing-all",
        "routing-all-plus-exclusions",
    ]
    MACOS_OPERATOR_SAFETY_EXCLUSIONS = [
        {"type": "host", "value": "openai.com"},
        {"type": "host", "value": "chatgpt.com"},
        {"type": "host", "value": "oaistatic.com"},
        {"type": "host", "value": "oaiusercontent.com"},
    ]

    def __init__(self, args):
        self.args = args
        self.results = []
        self.routing_results = []
        self.phase_changes = []
        self.reset_verified = False
        self.quota_state_verified = False
        self.last_dashboard_status = None
        self.last_dashboard_status_at = None
        direct_handlers = [urllib.request.ProxyHandler({})]
        proxy_handlers = [
            urllib.request.ProxyHandler({"http": args.expected_proxy, "https": args.expected_proxy})
        ]
        if args.platform == "macos":
            context = ssl.create_default_context()
            context.load_verify_locations(cafile=args.ca_cert)
            direct_handlers.append(urllib.request.HTTPSHandler(context=context))
            proxy_handlers.append(urllib.request.HTTPSHandler(context=context))
        self.direct_opener = urllib.request.build_opener(*direct_handlers)
        self.proxy_opener = urllib.request.build_opener(*proxy_handlers)

        config = read_json(args.client_config)
        self.app_id = config.get("app_id")
        self.tenant_id = config.get("tenant_id")
        self.device_id = config.get("device_id")
        self.auth_token = config.get("auth_token")
        require(self.app_id == "smoke-new-app", "client config has the wrong smoke app ID")
        require(self.tenant_id == "tenant-new", "client config has the wrong smoke tenant ID")
        require(isinstance(self.device_id, str) and len(self.device_id) >= 8, "client config has no device ID")
        require(isinstance(self.auth_token, str) and self.auth_token, "client config has no desktop bearer")

        quota_path = pathlib.Path(args.quota_state)
        if not (args.macos_isolated_broad_only or args.macos_native_safe_only):
            require(not quota_path.exists() and not quota_path.is_symlink(),
                    "stale role quota state exists before qualification; refusing a non-deterministic rerun")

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
        self.pac_runtime = shutil.which(args.pac_runtime)
        require(self.pac_runtime is not None, f"PAC JavaScript runtime is unavailable: {args.pac_runtime}")
        self.native_url_client = None
        if args.platform == "macos":
            native_url_client = pathlib.Path(args.native_url_client).resolve()
            require(native_url_client == pathlib.Path("/usr/bin/nscurl"),
                    "macOS native routing must use the platform CFNetwork client /usr/bin/nscurl")
            require(native_url_client.is_file() and os.access(native_url_client, os.X_OK),
                    "macOS native CFNetwork client is unavailable")
            self.native_url_client = str(native_url_client)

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
            result = json.load(response)
        if path == "/api/status":
            self.last_dashboard_status = sanitized_failure_status(result)
            self.last_dashboard_status_at = time.time()
        return result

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
        if self.args.platform != "macos":
            return status.get("enforcement_ready") is True
        if self.args.macos_native_safe_only:
            return (
                all(status.get(key) is True for key in (
                    "authenticated", "enrolled", "policy_sync_ready", "process_enforcement_ready",
                    "enforcement_ready", "system_proxy_set", "host_routing_ready", "tls_trusted",
                ))
                and status.get("routing_state") == "ready"
                and status.get("routing_code") == "routing_ready"
                and all(status.get(key) is False for key in (
                    "routing_partial", "routing_busy", "tls_trust_cleanup_required",
                ))
            )
        # These macOS phases deliberately use explicit loopback transport and
        # the private CA file while machine-wide routing/trust remain disabled.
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
            status = self.dashboard_json("/api/status", timeout=min(5, remaining))
            require(time.monotonic() < deadline, "routing readiness observation timed out")
            if status.get("routing_code") != "routing_inspection_busy":
                require(self.qualification_ready(status), "routing readiness does not match qualification mode")
                return status
            require(
                all(status.get(key) is True for key in (
                    "authenticated", "enrolled", "policy_sync_ready", "process_enforcement_ready",
                ))
                and status.get("tls_trusted") is self.args.macos_native_safe_only
                and status.get("routing_state") == "error"
                and all(status.get(key) is False for key in (
                    "tls_trust_cleanup_required", "routing_partial", "routing_busy",
                    "system_proxy_set", "host_routing_ready", "enforcement_ready",
                )),
                "unsafe routing state during inspection contention",
            )
            time.sleep(min(0.1, max(0, deadline - time.monotonic())))

    def capture_failure_diagnostics(self):
        # Read the last existing observation: an extra status request here could
        # perturb the very routing contention this evidence needs to explain.
        payload = {
            "qualification_contract": "macos_policy_activation_failure_v1",
            "captured_at_unix": time.time(),
            "status_source": "last_successful_dashboard_read",
            "status": self.last_dashboard_status,
            "status_observed_at_unix": self.last_dashboard_status_at,
            "events": [],
            "runtime_log_source": "launchagent_stderr",
        }
        if getattr(self, "last_route_activity", None) is not None:
            payload["route_activity"] = self.last_route_activity
        try:
            payload["events"] = routing_failure_events(
                pathlib.Path(self.args.client_config).parent / "logs" / "wcf-client.err"
            )
            payload["runtime_log_available"] = True
        except (OSError, ValueError, TypeError, RecursionError, SmokeFailure):
            payload["runtime_log_available"] = False
        return payload

    def pac(self):
        request = urllib.request.Request(self.args.dashboard + "/proxy.pac")
        with self.direct_opener.open(request, timeout=5) as response:
            require(response.headers.get_content_type() == "application/x-ns-proxy-autoconfig",
                    "dashboard PAC has the wrong content type")
            return response.read().decode("utf-8")

    def pac_decision(self, pac, url):
        host = urllib.parse.urlparse(url).hostname
        require(host, f"PAC probe URL has no host: {url}")
        script = """function dnsDomainIs(host, domain) {
  return host.length >= domain.length && host.substring(host.length - domain.length) == domain;
}
""" + pac + """
var args = process.argv.slice(-2);
process.stdout.write(String(FindProxyForURL(args[0], args[1])));
"""
        completed = subprocess.run(
            [self.pac_runtime, "-e", script, url, host],
            check=False, capture_output=True, text=True, timeout=5,
        )
        require(completed.returncode == 0,
                f"PAC JavaScript execution failed: {completed.stderr.strip()}")
        decision = completed.stdout.strip()
        require(decision == "DIRECT" or decision.startswith("PROXY "),
                f"PAC returned an invalid decision: {decision!r}")
        return decision

    def require_operator_safe_pac(self):
        pac = self.pac()
        for family, subdomain in (
            ("openai.com", "api.openai.com"),
            ("chatgpt.com", "cdn.chatgpt.com"),
            ("oaistatic.com", "cdn.oaistatic.com"),
            ("oaiusercontent.com", "files.oaiusercontent.com"),
        ):
            for host in (family, subdomain):
                require(
                    self.pac_decision(pac, f"https://{host}/") == "DIRECT",
                    f"operator safety PAC routed protected host {host}",
                )
        return True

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
        require(changed.get("ok") is True and changed.get("phase") == phase,
                f"gateway rejected phase {phase}")
        require(changed.get("policy_version") and changed.get("bundle_version"),
                f"phase {phase} has no signed identity")
        bundle, status = self.wait_for_bundle(changed["policy_version"], changed["bundle_version"])
        self.validate_bundle(phase, bundle)
        self.phase_changes.append({
            "phase": phase,
            "policy_version": changed["policy_version"],
            "bundle_version": changed["bundle_version"],
        })
        return bundle, status

    def current_gateway_bundle(self):
        query = urllib.parse.urlencode({
            "schema_version": "2",
            "app_id": self.app_id,
            "device_id": self.device_id,
            "capability": "rule_priority_admin_v1",
        })
        request = urllib.request.Request(
            self.args.gateway_url + "/api/client/policy-bundle?" + query,
            headers={"Authorization": "Bearer " + self.auth_token, "Accept": "application/json"},
        )
        return self.direct_json(request.full_url, request)

    def set_macos_routing(self, mode, exclusion_stage=None):
        if exclusion_stage is not None:
            control_path = "/control/traffic-exclusions?" + urllib.parse.urlencode({
                "platform": "macos", "stage": exclusion_stage,
            })
            control = urllib.request.Request(self.args.gateway_url + control_path, data=b"", method="POST")
            changed = self.direct_json(control.full_url, control)
            require(changed.get("ok") is True and changed.get("platform") == "macos"
                    and changed.get("stage") == exclusion_stage,
                    f"gateway rejected macOS exclusion stage {exclusion_stage}")
        control_path = "/control/traffic-mode?" + urllib.parse.urlencode({
            "platform": "macos", "mode": mode,
        })
        control = urllib.request.Request(self.args.gateway_url + control_path, data=b"", method="POST")
        changed = self.direct_json(control.full_url, control)
        require(changed.get("ok") is True and changed.get("platform") == "macos"
                and changed.get("mode") == mode,
                f"gateway rejected macOS traffic mode {mode}")
        expected = self.current_gateway_bundle()
        bundle, status = self.wait_for_bundle(expected["policy_version"], expected["bundle_version"])
        self.validate_macos_routing_bundle(mode, exclusion_stage, bundle)
        self.phase_changes.append({
            "phase": "macos-routing-" + mode + ("-" + exclusion_stage if exclusion_stage else ""),
            "policy_version": bundle["policy_version"],
            "bundle_version": bundle["bundle_version"],
        })
        return bundle, status

    def validate_macos_routing_bundle(self, mode, exclusion_stage, bundle):
        # Signed bundles carry policy for multiple operating systems. The
        # fixture also includes Windows defaults; qualify the exact macOS
        # entries that this client applies without rejecting those defaults.
        require((bundle.get("traffic_modes") or {}).get("macos") == mode,
                f"macOS {mode}: wrong signed traffic_modes")
        expected_exclusions = {}
        if mode == "all_plus_exclusions":
            stage = exclusion_stage or "initial"
            if stage == "initial":
                expected_exclusions = {"macos": [
                    {"type": "host", "value": "excluded-ai.test"},
                    {"type": "path", "value": "/internal"},
                    {"type": "contains", "value": "direct-token"},
                    {"type": "regex", "value": r"^https://secure\.[^/]+/private"},
                ] + self.MACOS_OPERATOR_SAFETY_EXCLUSIONS}
            elif stage == "replacement":
                expected_exclusions = {"macos": [
                    {"type": "path", "value": "/replacement"},
                    {"type": "host", "value": "unlisted-ai.test"},
                ] + self.MACOS_OPERATOR_SAFETY_EXCLUSIONS}
            elif stage == "removed":
                expected_exclusions = {"macos": self.MACOS_OPERATOR_SAFETY_EXCLUSIONS}
            else:
                raise SmokeFailure(f"unsupported macOS exclusion stage {stage}")
        require((bundle.get("traffic_exclusions") or {}).get("macos", [])
                == expected_exclusions.get("macos", []),
                f"macOS {mode}/{exclusion_stage}: wrong signed traffic_exclusions")
        proof = bundle.get("evidence_proof") or {}
        require(proof.get("version") == "1" and proof.get("key_id") and proof.get("signature"),
                f"macOS {mode}/{exclusion_stage}: signed evidence proof is missing")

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
                if self.args.platform == "macos" and not self.args.macos_native_safe_only:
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
                    return bundle, status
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

    def validate_bundle(self, phase, bundle):
        application = bundle.get("application_policy") or {}
        services = {item.get("id"): item for item in application.get("services") or []}
        claude = services.get("claude") or {}
        require(claude.get("domain") == "claude.ai" and claude.get("intent") == "inherit",
                f"{phase}: Claude application posture is not neutral")
        require(bundle.get("assigned_role") == "release-smoke", f"{phase}: wrong assigned role")
        roles = bundle.get("policies") or []
        require(len(roles) == 1 and roles[0].get("name") == "release-smoke", f"{phase}: wrong role set")
        role = roles[0]
        for field in ("tools_allow", "tools_deny", "scopes_allow", "scopes_deny", "topics_deny"):
            require((role.get(field) or []) == [], f"{phase}: unsupported {field} was populated")
        expected = {
            "role-model-block": {"mode": "block", "models": ["claude-wcf-linux-allowed"], "pii": "log", "rpm": 0, "tokens": 0},
            "role-model-monitor": {"mode": "monitor", "models": ["claude-wcf-linux-allowed"], "pii": "log", "rpm": 0, "tokens": 0},
            "role-pii-block": {"mode": "block", "models": self.FIXTURE_MODELS, "pii": "block", "rpm": 0, "tokens": 0},
            "role-pii-monitor": {"mode": "monitor", "models": self.FIXTURE_MODELS, "pii": "block", "rpm": 0, "tokens": 0},
            "role-rpm": {"mode": "monitor", "models": self.FIXTURE_MODELS, "pii": "log", "rpm": 1, "tokens": 0},
            "role-token-budget": {"mode": "monitor", "models": self.FIXTURE_MODELS, "pii": "log", "rpm": 0, "tokens": 16},
        }
        # Desktop phase controls mutate Linux routing alongside role policy.
        # Independent Windows/macOS controls remain in the same signed bundle
        # (including the macOS operator-safety posture during role checks).
        traffic = {platform: mode for platform, mode in (bundle.get("traffic_modes") or {}).items()
                   if platform == "linux"}
        exclusions = {platform: rules for platform, rules in (bundle.get("traffic_exclusions") or {}).items()
                      if platform == "linux"}
        if phase == "monitor":
            require(application.get("mode") == "monitor_only",
                    "monitor reset restored the wrong application mode")
            require(role.get("mode") == "monitor" and role.get("pii_policy") == "log"
                    and role.get("models_allow") == self.FIXTURE_MODELS
                    and not (role.get("requests_per_minute") or 0)
                    and not (role.get("tokens_per_day") or 0),
                    "monitor reset retained a role restriction")
            require(traffic == {} and exclusions == {},
                    "monitor reset retained routing state")
        elif phase in expected:
            require(application.get("mode") == "denylist",
                    f"{phase}: application mode masks routing/role control")
            wanted = expected[phase]
            require(role.get("mode") == wanted["mode"], f"{phase}: wrong role mode")
            require((role.get("models_allow") or []) == wanted["models"], f"{phase}: wrong model allowlist")
            require(role.get("pii_policy") == wanted["pii"], f"{phase}: wrong PII policy")
            require((role.get("requests_per_minute") or 0) == wanted["rpm"], f"{phase}: wrong RPM")
            require((role.get("tokens_per_day") or 0) == wanted["tokens"], f"{phase}: wrong token budget")
            require(traffic == {}, f"{phase}: role phase unexpectedly changed traffic mode")
            require(exclusions == {},
                    f"{phase}: role phase unexpectedly retained traffic exclusions")
        else:
            require(application.get("mode") == "denylist",
                    f"{phase}: application mode masks routing/role control")
            mode = {
                "routing-ai-only": "ai_only",
                "routing-all": "all",
                "routing-all-plus-exclusions": "all_plus_exclusions",
            }[phase]
            require(traffic == {"linux": mode}, f"{phase}: wrong Linux traffic_modes")
            expected_exclusions = (
                {"linux": [{"type": "host", "value": "excluded-ai.test"}]}
                if mode == "all_plus_exclusions" else {}
            )
            require(exclusions == expected_exclusions, f"{phase}: wrong signed traffic_exclusions")
            require(role.get("mode") == "monitor" and role.get("pii_policy") == "log"
                    and role.get("models_allow") == self.FIXTURE_MODELS
                    and not (role.get("requests_per_minute") or 0)
                    and not (role.get("tokens_per_day") or 0),
                    f"{phase}: routing phase retained a role restriction")
        proof = bundle.get("evidence_proof") or {}
        require(proof.get("version") == "1" and proof.get("key_id") and proof.get("signature"),
                f"{phase}: signed evidence proof is missing")

    def recent_request_ids(self):
        return {
            item.get("request_id")
            for item in self.dashboard_json("/api/requests")
            if isinstance(item.get("request_id"), str) and item.get("request_id")
        }

    def wait_for_local_entry(self, previous_ids):
        deadline = time.monotonic() + 8
        while time.monotonic() < deadline:
            matches = [
                item for item in self.dashboard_json("/api/requests")
                if item.get("host") == "claude.ai" and item.get("request_id") not in previous_ids
            ]
            if len(matches) == 1:
                return matches[0]
            if len(matches) > 1:
                raise SmokeFailure("multiple new Claude Activity entries appeared for one role request")
            time.sleep(0.05)
        raise SmokeFailure("role request never appeared in local Recent Requests")

    def wait_for_gateway_event(self, request_id):
        deadline = time.monotonic() + 8
        while time.monotonic() < deadline:
            report = self.direct_json(self.args.gateway_url + "/report")
            matches = [item for item in report.get("usage_events") or []
                       if item.get("request_id") == request_id]
            if len(matches) == 1:
                return matches[0]
            if len(matches) > 1:
                raise SmokeFailure(f"gateway duplicated usage request {request_id}")
            time.sleep(0.05)
        raise SmokeFailure(f"request {request_id} never appeared in gateway Activity")

    def send_prompt(self, prompt, model, max_tokens=8):
        payload = json.dumps({
            "model": model,
            "max_tokens": max_tokens,
            "messages": [{"role": "user", "content": prompt}],
        }, separators=(",", ":")).encode("utf-8")
        request = urllib.request.Request(
            self.args.listed_url,
            data=payload,
            method="POST",
            headers={"Content-Type": "application/json", "User-Agent": "wcf-linux-role-routing-smoke/1"},
        )
        try:
            with self.proxy_opener.open(request, timeout=10) as response:
                body = response.read()
                return response.status, dict(response.headers.items()), body, len(payload) + 16 + max_tokens
        except urllib.error.HTTPError as error:
            body = error.read()
            return error.code, dict(error.headers.items()), body, len(payload) + 16 + max_tokens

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
        raise SmokeFailure(f"signed bundle omitted rule {rule_id}")

    def exercise_role(self, case, bundle):
        previous_ids = self.recent_request_ids()
        before = line_count(self.args.upstream_hits)
        status, headers, body, requested_tokens = self.send_prompt(
            case["prompt"], case["model"], case.get("max_tokens", 8)
        )
        after = line_count(self.args.upstream_hits)
        entry = self.wait_for_local_entry(previous_ids)
        request_id = entry.get("request_id")
        require(isinstance(request_id, str) and request_id, f"{case['id']}: local request ID is missing")
        event = self.wait_for_gateway_event(request_id)

        require(status == case["status"], f"{case['id']}: HTTP {status}, expected {case['status']}")
        require(after - before == case["upstream_delta"],
                f"{case['id']}: upstream delta {after - before}, expected {case['upstream_delta']}")
        require(entry.get("status_code") == case["status"], f"{case['id']}: local status is wrong")
        require(entry.get("verdict", "") == case["verdict"], f"{case['id']}: local verdict is wrong")
        require((entry.get("matched_rules") or []) == case["local_rules"],
                f"{case['id']}: local role/rule markers are wrong: {entry.get('matched_rules')}")
        require((entry.get("rule_outcomes") or []) == case["outcomes"], f"{case['id']}: local outcomes are wrong")
        require(entry.get("policy_version") == bundle.get("policy_version")
                and entry.get("bundle_version") == bundle.get("bundle_version"),
                f"{case['id']}: local signed identity is wrong")
        require(bundle.get("assigned_role") == "release-smoke"
                and entry.get("policy_role") == bundle["assigned_role"]
                and event.get("policy_role") == bundle["assigned_role"],
                f"{case['id']}: local/gateway role identity does not match the signed role")
        require(entry.get("application_policy_version", "") == ""
                and entry.get("application_id", "") == ""
                and entry.get("application_intent", "") == ""
                and entry.get("application_disposition", "") == ""
                and entry.get("application_reason", "") == "",
                f"{case['id']}: neutral application policy produced evidence")
        retry_after = 0
        block_type = ""
        if case.get("quota"):
            require(entry.get("quota_role") == "release-smoke", f"{case['id']}: local quota role is missing")
            if "quota_reason" in case:
                require(entry.get("quota_reason", "") == case["quota_reason"],
                        f"{case['id']}: local quota reason is not exact")
        if case.get("retry_after"):
            retry_after = int(headers.get("Retry-After", "0"))
            require(1 <= retry_after <= 60, f"{case['id']}: Retry-After is missing or out of bounds")
            match = re.fullmatch(
                r'Role "release-smoke" allows 1 AI generation request per minute; '
                r'retry in ([1-9][0-9]?) second(?:s)?',
                entry.get("quota_reason", ""),
            )
            require(match is not None and int(match.group(1)) == retry_after,
                    f"{case['id']}: Retry-After and quota reason disagree")
        if status >= 400:
            decoded = json.loads(body.decode("utf-8"))
            block_type = decoded.get("type", "")
            require(decoded.get("rule") == case.get("block_rule", "release-smoke"),
                    f"{case['id']}: block response has wrong rule/role")
            if case.get("quota_type"):
                require(decoded.get("type") == case["quota_type"],
                        f"{case['id']}: block response has wrong quota type")
                require(decoded.get("error") == entry.get("quota_reason"),
                        f"{case['id']}: response and local quota reasons disagree")
        if case.get("quota_type") == "role_token_budget_exceeded":
            expected_reason = (
                f'Role "release-smoke" has 16 daily tokens remaining, but this request can use up to '
                f'{requested_tokens}; reduce the request token limit or wait until 00:00 UTC'
            )
            require(entry.get("quota_reason") == expected_reason,
                    f"{case['id']}: token-budget request amount is not exact")

        require(event.get("usage_schema_version") == 2 and event.get("source") == self.args.platform,
                f"{case['id']}: gateway schema/source is wrong")
        require(event.get("version") == self.args.expected_version and event.get("device_id") == self.device_id,
                f"{case['id']}: gateway client identity is wrong")
        require(event.get("host") == "claude.ai" and event.get("path") == "/v1/messages",
                f"{case['id']}: gateway request destination is wrong")
        require(event.get("status_code") == case["status"] and event.get("verdict", "") == case["verdict"],
                f"{case['id']}: gateway result is wrong")
        require((event.get("matched_rules") or []) == case["gateway_rules"],
                f"{case['id']}: gateway signed rule projection is wrong")
        require((event.get("rule_outcomes") or []) == case["outcomes"],
                f"{case['id']}: gateway outcomes are wrong")
        require("release-smoke" not in (event.get("matched_rules") or []),
                f"{case['id']}: current v2 telemetry unexpectedly retained an unsigned role marker")
        require(event.get("policy_version") == bundle.get("policy_version")
                and event.get("bundle_version") == bundle.get("bundle_version")
                and event.get("evidence_proof") == bundle.get("evidence_proof"),
                f"{case['id']}: gateway signed identity is wrong")
        require(event.get("detection", "") == entry.get("detection", ""),
                f"{case['id']}: gateway detection changed")
        require(event.get("user_prompt", "") == "" and event.get("ai_response", "") == "",
                f"{case['id']}: gateway retained content")
        require(event.get("provider") == entry.get("provider") and event.get("provider"),
                f"{case['id']}: provider is wrong")

        self.results.append({
            "id": case["id"],
            "phase": case["phase"],
            "request_id": request_id,
            "status": status,
            "upstream_hit_delta": after - before,
            "verdict": event.get("verdict", ""),
            "local_matched_rules": entry.get("matched_rules") or [],
            "gateway_matched_rules": event.get("matched_rules") or [],
            "rule_outcomes": event.get("rule_outcomes") or [],
            "quota_role": entry.get("quota_role", ""),
            "quota_reason": entry.get("quota_reason", ""),
            "quota_type": block_type,
            "retry_after_seconds": retry_after,
            "quota_requested_tokens": (
                requested_tokens if case.get("quota_type") == "role_token_budget_exceeded" else 0
            ),
            "policy_role": event["policy_role"],
            "policy_role_verified": True,
            "local_activity_verified": True,
            "gateway_activity_verified": True,
            "privacy_sanitized": True,
        })

    def quota_status(self, rpm, tokens):
        status = self.dashboard_json("/api/status")
        quota = status.get("role_quota") or {}
        require(quota.get("role") == "release-smoke", "dashboard quota role is wrong")
        require(quota.get("requests_per_minute") == rpm and quota.get("tokens_per_day") == tokens,
                "dashboard quota limits do not match the signed role")
        require(quota.get("accounting_ready") is True and not quota.get("error"),
                "dashboard quota accounting is not ready")
        return quota

    def verify_quota_state(self):
        path = pathlib.Path(self.args.quota_state)
        info = path.lstat()
        require(stat.S_ISREG(info.st_mode) and not path.is_symlink(), "quota state is not a regular file")
        require(stat.S_IMODE(info.st_mode) == 0o600, "quota state permissions are not 0600")
        state = read_json(path)
        require(state.get("schema_version") == 2, "quota state schema is wrong")
        require(state.get("scope") == {
            "tenant_id": self.tenant_id, "app_id": self.app_id, "device_id": self.device_id,
        }, "quota state is not bound to the exact enrollment")
        require(state.get("rate_limit") == 1, "quota state did not persist the RPM bucket")
        require((state.get("tokens_used") or 0) == 0 and (state.get("pending_tokens") or 0) == 0,
                "rejected token-budget request mutated daily usage")
        self.quota_state_verified = True

    def verify_route_activity(self, phase, probe_url, before_ids, before_ai_requests, expected_local_count):
        """Broad capture records ordinary web traffic locally, never as AI usage."""
        deadline = time.monotonic() + 3
        parsed = urllib.parse.urlsplit(probe_url)
        while True:
            observed = [item for item in self.dashboard_json("/api/requests")
                        if item.get("request_id") not in before_ids]
            # Native broad routing also sees unrelated background connections.
            # Keep every row for the probe host (including failed CONNECTs), and
            # every row with its unique path (including wrong-host captures).
            entries = [item for item in observed if item.get("host") == parsed.hostname
                       or item.get("path") == parsed.path]
            self.last_route_activity = sanitized_route_activity(entries, probe_url, expected_local_count)
            self.last_route_activity["unrelated_entry_count"] = len(observed) - len(entries)
            require(len(entries) <= expected_local_count,
                    f"{phase}: unexpected local capture count")
            if len(entries) == expected_local_count and all(item.get("action") != "pending" for item in entries):
                break
            require(time.monotonic() < deadline, f"{phase}: local capture did not complete")
            time.sleep(0.05)
        for entry in entries:
            require(isinstance(entry.get("request_id"), str) and entry["request_id"]
                    and entry.get("host") == parsed.hostname and entry.get("path") == parsed.path
                    and entry.get("method") == "GET" and entry.get("status_code") == 200
                    and entry.get("action") == "direct",
                    f"{phase}: local capture does not identify the exact route probe")
            require(not entry.get("provider") and not entry.get("shadow_ai"),
                    f"{phase}: ordinary web capture was classified as AI")
        after_stats = self.dashboard_json("/api/status").get("stats") or {}
        require(isinstance(before_ai_requests, int)
                and after_stats.get("ai_requests") == before_ai_requests,
                f"{phase}: ordinary web traffic changed the AI request count")
        captured_ids = {item["request_id"] for item in entries}
        report = self.direct_json(self.args.gateway_url + "/report")
        require(not any(item.get("request_id") in captured_ids
                        or (item.get("host") == parsed.hostname and item.get("path") == parsed.path)
                        for item in report.get("usage_events") or []),
                f"{phase}: ordinary web traffic entered gateway AI usage")
        return {
            "local_capture_count": len(entries),
            "local_capture_scope_verified": True,
            "unrelated_ai_usage_suppressed": True,
        }

    def native_macos_route_probe(self, phase, url, marker, expected_proxy_delta):
        """Execute one route through URLSession/CFNetwork's system PAC path."""
        require(self.args.platform == "macos" and self.native_url_client,
                "native macOS route probe was requested on the wrong platform")
        before_status = self.dashboard_json("/api/status")
        before_direct = (before_status.get("stats") or {}).get("direct", 0)
        before_hits = line_count(self.args.upstream_hits)
        before_ids = self.recent_request_ids()
        probe_url = url.rstrip("/") + "/" + marker
        native_env = os.environ.copy()
        for name in (
            "HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy",
            "ALL_PROXY", "all_proxy", "NO_PROXY", "no_proxy",
            "SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE",
        ):
            native_env.pop(name, None)
        with tempfile.NamedTemporaryFile(prefix="wcf-nscurl-", delete=False) as output:
            output_path = output.name
        try:
            completed = subprocess.run(
                [self.native_url_client, "--max-time", "10", "--user-agent",
                 "wcf-macos-native-routing-smoke/1", "--output", output_path, probe_url],
                check=False, capture_output=True, text=True, timeout=15, env=native_env,
            )
            require(completed.returncode == 0,
                    f"{phase}/{marker}: native CFNetwork route failed: "
                    f"{completed.stderr.strip() or completed.stdout.strip()}")
            with open(output_path, "rb") as stream:
                body = stream.read()
            require(b"WCF Linux browser upstream OK" in body,
                    f"{phase}/{marker}: native CFNetwork route returned the wrong body")
        finally:
            pathlib.Path(output_path).unlink(missing_ok=True)
        after_hits = line_count(self.args.upstream_hits)
        require(after_hits - before_hits == 1,
                f"{phase}/{marker}: upstream did not receive exactly one request")
        deadline = time.monotonic() + 3
        after_direct = before_direct
        while time.monotonic() < deadline:
            after_direct = (self.dashboard_json("/api/status").get("stats") or {}).get("direct", 0)
            if after_direct - before_direct == expected_proxy_delta:
                break
            time.sleep(0.05)
        require(after_direct - before_direct == expected_proxy_delta,
                f"{phase}/{marker}: proxy traversal delta {after_direct - before_direct}, "
                f"expected {expected_proxy_delta}")
        activity = self.verify_route_activity(
            f"{phase}/{marker}", probe_url, before_ids,
            (before_status.get("stats") or {}).get("ai_requests"), expected_proxy_delta,
        )
        return {
            "actual_proxy_direct_delta": after_direct - before_direct,
            "upstream_hit_delta": after_hits - before_hits,
            **activity,
        }

    def exercise_routing(self, phase, mode, bundle, native_system_routing=None):
        if native_system_routing is None:
            native_system_routing = self.args.platform == "macos"
        require(
            self.args.platform == "macos" or not native_system_routing,
            f"{phase}: native routing is only supported by the macOS qualification",
        )
        pac = self.pac()
        proxy_addr = urllib.parse.urlparse(self.args.expected_proxy).netloc
        excluded_host = urllib.parse.urlparse(self.args.excluded_url).hostname
        require(excluded_host == "excluded-ai.test", "excluded URL has the wrong deterministic host")
        proxy_return = f'return "PROXY {proxy_addr}";'
        full_clause = 'url.substring(0, 5) == "http:" || url.substring(0, 6) == "https:"'
        require(proxy_return in pac and 'host == "claude.ai"' in pac and 'return "DIRECT";' in pac,
                f"{phase}: PAC lost deterministic proxy/domain/direct clauses")
        require('host == "127.0.0.1"' in pac and 'host == "localhost"' in pac,
                f"{phase}: PAC lost infrastructure bypasses")
        full_coverage = mode in ("all", "all_plus_exclusions")
        require((full_clause in pac) == full_coverage, f"{phase}: PAC full-coverage clause is wrong")
        excluded_clause = f'host == "{excluded_host}"'
        if mode == "all_plus_exclusions":
            require(excluded_clause in pac, f"{phase}: PAC omitted the signed host exclusion")
            require(pac.index(excluded_clause) < pac.index(full_clause),
                    f"{phase}: PAC evaluates full coverage before its exclusion")
        else:
            require(excluded_clause not in pac, f"{phase}: inactive exclusion leaked into PAC")

        fqdn_decision = self.pac_decision(pac, "https://claude.ai./v1/messages")
        require(fqdn_decision == "PROXY " + proxy_addr,
                f"{phase}: trailing-dot Claude host bypassed the executed PAC")

        def route_probe(url, opener, marker, expected_proxy_delta):
            if self.args.platform == "macos" and native_system_routing:
                return self.native_macos_route_probe(
                    phase, url, marker, expected_proxy_delta,
                )
            before_status = self.dashboard_json("/api/status")
            before_direct = (before_status.get("stats") or {}).get("direct", 0)
            before_hits = line_count(self.args.upstream_hits)
            before_ids = self.recent_request_ids()
            probe_url = url.rstrip("/") + "/" + marker
            request = urllib.request.Request(
                probe_url,
                headers={"User-Agent": "wcf-linux-routing-mode-smoke/1"},
            )
            with opener.open(request, timeout=10) as response:
                require(response.status == 200,
                        f"{phase}/{marker}: route returned HTTP {response.status}")
                response.read()
            after_hits = line_count(self.args.upstream_hits)
            require(after_hits - before_hits == 1,
                    f"{phase}/{marker}: upstream did not receive exactly one request")
            deadline = time.monotonic() + 3
            after_direct = before_direct
            while time.monotonic() < deadline:
                after_direct = (self.dashboard_json("/api/status").get("stats") or {}).get("direct", 0)
                if after_direct - before_direct == expected_proxy_delta:
                    break
                time.sleep(0.05)
            require(after_direct - before_direct == expected_proxy_delta,
                    f"{phase}/{marker}: proxy traversal delta {after_direct - before_direct}, expected {expected_proxy_delta}")
            activity = self.verify_route_activity(
                f"{phase}/{marker}", probe_url, before_ids,
                (before_status.get("stats") or {}).get("ai_requests"), expected_proxy_delta,
            )
            return {
                "actual_proxy_direct_delta": after_direct - before_direct,
                "upstream_hit_delta": after_hits - before_hits,
                **activity,
            }

        marker = phase.replace("routing-", "")
        unlisted_decision = self.pac_decision(pac, self.args.unlisted_url)
        expected_unlisted_decision = "PROXY " + proxy_addr if full_coverage else "DIRECT"
        require(unlisted_decision == expected_unlisted_decision,
                f"{phase}: executed PAC returned {unlisted_decision}, expected {expected_unlisted_decision}")
        unlisted = route_probe(
            self.args.unlisted_url,
            self.proxy_opener if unlisted_decision.startswith("PROXY ") else self.direct_opener,
            marker + "-unlisted",
            1 if unlisted_decision.startswith("PROXY ") else 0,
        )
        excluded = None
        excluded_decision = ""
        if mode == "all_plus_exclusions":
            excluded_decision = self.pac_decision(pac, self.args.excluded_url)
            require(excluded_decision == "DIRECT",
                    f"{phase}: executed PAC did not apply the signed exclusion")
            excluded = route_probe(
                self.args.excluded_url,
                self.proxy_opener if excluded_decision.startswith("PROXY ") else self.direct_opener,
                marker + "-excluded", 0,
            )
        self.routing_results.append({
            "id": phase,
            "phase": phase,
            "traffic_mode": mode,
            "pac_decision": unlisted_decision,
            "pac_javascript_executed": True,
            "native_system_routing_verified": bool(native_system_routing),
            "routing_qualification": (
                "native_system" if native_system_routing else "isolated_pac_and_explicit_transport"
            ),
            "trailing_dot_ai_decision": fqdn_decision,
            "pac_full_coverage": full_coverage,
            "actual_proxy_direct_delta": unlisted["actual_proxy_direct_delta"],
            "upstream_hit_delta": unlisted["upstream_hit_delta"] + (
                excluded["upstream_hit_delta"] if excluded else 0
            ),
            "local_capture_count": unlisted["local_capture_count"],
            "local_capture_scope_verified": (
                unlisted["local_capture_scope_verified"]
                and (excluded is None or excluded["local_capture_scope_verified"])
            ),
            "unrelated_ai_usage_suppressed": (
                unlisted["unrelated_ai_usage_suppressed"]
                and (excluded is None or excluded["unrelated_ai_usage_suppressed"])
            ),
            "signed_exclusion": "excluded-ai.test" if excluded else "",
            "excluded_pac_decision": excluded_decision,
            "excluded_actual_proxy_direct_delta": (
                excluded["actual_proxy_direct_delta"] if excluded else None
            ),
            "excluded_upstream_hit_delta": excluded["upstream_hit_delta"] if excluded else None,
            "excluded_activity_suppressed": (
                excluded["local_capture_count"] == 0 if excluded else None
            ),
            "non_excluded_pac_decision": unlisted_decision,
            "policy_version": bundle.get("policy_version"),
            "bundle_version": bundle.get("bundle_version"),
        })

    def verify_macos_exclusion_lifecycle(self):
        proxy_addr = urllib.parse.urlparse(self.args.expected_proxy).netloc
        proxied = "PROXY " + proxy_addr
        initial = self.pac()
        initial_cases = {
            "https://excluded-ai.test/ordinary": "DIRECT",
            "https://secure.example.test/internal/resource": "DIRECT",
            "https://secure.example.test/path/direct-token/value": "DIRECT",
            "https://secure.example.test/private/report": "DIRECT",
            "https://unlisted-ai.test/ordinary": proxied,
            "https://api.openai.com/v1/models": "DIRECT",
            "https://chatgpt.com/": "DIRECT",
        }
        for url, expected in initial_cases.items():
            require(self.pac_decision(initial, url) == expected,
                    f"macOS initial exclusion PAC returned the wrong decision for {url}")

        replacement_bundle, _ = self.set_macos_routing("all_plus_exclusions", "replacement")
        replacement = self.pac()
        replacement_cases = {
            "https://excluded-ai.test/ordinary": proxied,
            "https://secure.example.test/internal/resource": proxied,
            "https://secure.example.test/path/direct-token/value": proxied,
            "https://secure.example.test/private/report": proxied,
            "https://secure.example.test/replacement/value": "DIRECT",
            "https://unlisted-ai.test/ordinary": "DIRECT",
            "https://api.openai.com/v1/models": "DIRECT",
            "https://chatgpt.com/": "DIRECT",
        }
        for url, expected in replacement_cases.items():
            require(self.pac_decision(replacement, url) == expected,
                    f"macOS replacement exclusion PAC returned the wrong decision for {url}")
        # CFNetwork on macOS 15.2 supplies only the origin to PAC scripts,
        # including when its explicit evaluator receives a complete URL. Keep
        # URL-rule coverage above, and prove native host addition/withdrawal
        # with paths that cannot match the replacement path rule.
        replacement_native = self.native_macos_route_probe(
            "macos-routing-exclusion-replacement", self.args.unlisted_url,
            "host-added/native", 0,
        )
        withdrawn_native = self.native_macos_route_probe(
            "macos-routing-exclusion-withdrawn", self.args.excluded_url,
            "host-withdrawn/native", 1,
        )

        removed_bundle, _ = self.set_macos_routing("all_plus_exclusions", "removed")
        removed = self.pac()
        for url in replacement_cases:
            expected = "DIRECT" if urllib.parse.urlparse(url).hostname in {
                "api.openai.com", "chatgpt.com"
            } else proxied
            require(self.pac_decision(removed, url) == expected,
                    f"macOS removed exclusion returned the wrong decision for {url}")
        removed_native = self.native_macos_route_probe(
            "macos-routing-exclusion-removed", self.args.unlisted_url,
            "host-removed/native", 1,
        )
        self.routing_results.append({
            "id": "macos-routing-exclusion-lifecycle",
            "phase": "macos-routing-exclusion-lifecycle",
            "traffic_mode": "all_plus_exclusions",
            "initial_types_executed": ["host", "path", "contains", "regex"],
            "url_exclusion_qualification": "explicit_full_url_pac_evaluation",
            "native_exclusion_type": "host",
            "replacement_executed": True,
            "removal_executed": True,
            "operator_safety_exclusions_verified": True,
            "native_system_routing_verified": True,
            "replacement_native_proxy_direct_delta": replacement_native["actual_proxy_direct_delta"],
            "withdrawn_native_proxy_direct_delta": withdrawn_native["actual_proxy_direct_delta"],
            "removed_native_proxy_direct_delta": removed_native["actual_proxy_direct_delta"],
            "pac_javascript_executed": True,
            "policy_version": removed_bundle.get("policy_version"),
            "bundle_version": removed_bundle.get("bundle_version"),
            "replacement_bundle_version": replacement_bundle.get("bundle_version"),
            "local_capture_scope_verified": (
                replacement_native["local_capture_scope_verified"]
                and withdrawn_native["local_capture_scope_verified"]
                and removed_native["local_capture_scope_verified"]
            ),
            "unrelated_ai_usage_suppressed": (
                replacement_native["unrelated_ai_usage_suppressed"]
                and withdrawn_native["unrelated_ai_usage_suppressed"]
                and removed_native["unrelated_ai_usage_suppressed"]
            ),
        })

    def run_isolated_macos_broad(self):
        require(self.args.platform == "macos", "isolated broad routing is macOS-only")
        self.qualification_status()
        self.set_phase("monitor")
        try:
            for mode in ("ai_only", "all"):
                bundle, _ = self.set_macos_routing(mode)
                self.exercise_routing(
                    "macos-routing-" + mode.replace("_", "-"),
                    mode,
                    bundle,
                    native_system_routing=False,
                )
        finally:
            self.set_macos_routing("all_plus_exclusions", "initial")
        self.require_operator_safe_pac()
        self.qualification_status()
        return {
            "ok": True,
            "qualification_contract": "macos_isolated_routing_modes_v1",
            "app_id_matches_expected": self.app_id == "smoke-new-app",
            "tenant_id": self.tenant_id,
            "device_id": self.device_id,
            "routing_case_count": len(self.routing_results),
            "case_count": len(self.routing_results),
            "pac_javascript_executed": all(
                item["pac_javascript_executed"] for item in self.routing_results
            ),
            "native_system_routing_verified": False,
            "native_system_routing_modes_verified": [],
            "isolated_pac_modes_verified": ["ai_only", "all"],
            "native_broad_mode_activation_verified": False,
            "operator_safety_mode_restored": True,
            "phase_changes": self.phase_changes,
            "results": [],
            "routing_results": self.routing_results,
        }

    def run_native_macos_safe(self):
        require(self.args.platform == "macos", "native safe routing is macOS-only")
        self.qualification_status()
        bundle, _ = self.set_macos_routing("all_plus_exclusions", "initial")
        self.require_operator_safe_pac()
        self.exercise_routing(
            "macos-routing-all-plus-exclusions",
            "all_plus_exclusions",
            bundle,
            native_system_routing=True,
        )
        self.verify_macos_exclusion_lifecycle()
        self.set_macos_routing("all_plus_exclusions", "initial")
        self.require_operator_safe_pac()
        return {
            "ok": True,
            "qualification_contract": "macos_native_safe_routing_v1",
            "app_id_matches_expected": self.app_id == "smoke-new-app",
            "tenant_id": self.tenant_id,
            "device_id": self.device_id,
            "routing_case_count": len(self.routing_results),
            "case_count": len(self.routing_results),
            "pac_javascript_executed": all(
                item["pac_javascript_executed"] for item in self.routing_results
            ),
            "native_system_routing_verified": all(
                item.get("native_system_routing_verified") for item in self.routing_results
            ),
            "native_system_routing_modes_verified": ["all_plus_exclusions"],
            "isolated_pac_modes_verified": [],
            "native_broad_mode_activation_verified": False,
            "operator_safety_families_direct": True,
            "phase_changes": self.phase_changes,
            "results": [],
            "routing_results": self.routing_results,
        }

    def run(self):
        if self.args.macos_native_safe_only:
            return self.run_native_macos_safe()
        if self.args.macos_isolated_broad_only:
            return self.run_isolated_macos_broad()
        proxies = urllib.request.getproxies()
        if self.args.platform == "linux":
            require(proxies.get("https") == self.args.expected_proxy, "Python did not inherit the owned HTTPS proxy")
            for name in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"):
                require(os.environ.get(name) == self.args.expected_proxy, f"missing exact owned environment value {name}")
            for name in ("NO_PROXY", "no_proxy"):
                value = os.environ.get(name, "")
                require("127.0.0.1" in value and "localhost" in value, f"{name} does not bypass loopback")
        require(pathlib.Path(os.environ.get("NODE_EXTRA_CA_CERTS", "")).is_file(),
                "NODE_EXTRA_CA_CERTS does not identify the WCF CA")
        if self.args.platform == "linux":
            aggregate = pathlib.Path(os.environ.get("SSL_CERT_FILE", ""))
            require(aggregate.is_file(), "SSL_CERT_FILE does not identify the aggregate CA bundle")
            ssl.create_default_context().load_verify_locations(cafile=str(aggregate))
        else:
            require(pathlib.Path(os.environ["NODE_EXTRA_CA_CERTS"]) == pathlib.Path(self.args.ca_cert),
                    "macOS launchd CA identity differs from the explicit test root")
            for name in ("SSL_CERT_FILE", "REQUESTS_CA_BUNDLE"):
                require(not os.environ.get(name), f"macOS must not replace public roots through {name}")
            self.qualification_status()

        bundle, _ = self.set_phase("role-model-block")
        self.exercise_role({
            "id": "role-model-allow", "phase": "role-model-block",
            "prompt": "ordinary synthetic allowed model qualification", "model": "claude-wcf-linux-allowed",
            "status": 200, "upstream_delta": 1, "verdict": "", "local_rules": [],
            "gateway_rules": [], "outcomes": [],
        }, bundle)
        self.exercise_role({
            "id": "role-model-block", "phase": "role-model-block",
            "prompt": "ordinary synthetic denied model qualification", "model": "claude-wcf-linux-denied",
            "status": 403, "upstream_delta": 0, "verdict": "block", "local_rules": [],
            "gateway_rules": [], "outcomes": [],
        }, bundle)

        bundle, _ = self.set_phase("role-model-monitor")
        self.exercise_role({
            "id": "role-model-monitor", "phase": "role-model-monitor",
            "prompt": "ordinary synthetic monitored model qualification", "model": "claude-wcf-linux-denied",
            "status": 200, "upstream_delta": 1, "verdict": "would_block", "local_rules": [],
            "gateway_rules": [], "outcomes": [],
        }, bundle)

        for phase, case_id, status, delta, verdict in (
            ("role-pii-block", "role-pii-ssn-block", 403, 0, "block"),
            ("role-pii-monitor", "role-pii-ssn-monitor", 200, 1, "would_block"),
        ):
            bundle, _ = self.set_phase(phase)
            pii_outcome = self.outcome_for(bundle, "R-EN-PII-001")
            require(pii_outcome["configured_action"] == ("block" if status == 403 else "monitor")
                    and pii_outcome["effective_action"] == pii_outcome["configured_action"],
                    f"{phase}: signed managed PII action does not match the intended phase")
            self.exercise_role({
                "id": case_id, "phase": phase,
                "prompt": "Synthetic SSN 123-45-6789 for isolated qualification", "model": "claude-wcf-linux-allowed",
                "status": status, "upstream_delta": delta, "verdict": verdict,
                "local_rules": ["R-EN-PII-001"],
                "block_rule": "R-EN-PII-001",
                "gateway_rules": ["R-EN-PII-001"], "outcomes": [pii_outcome],
            }, bundle)

        bundle, _ = self.set_phase("role-rpm")
        rpm_status = self.quota_status(1, 0)
        require(rpm_status.get("tokens_used") == 0 and rpm_status.get("tokens_remaining") == 0,
                "RPM-only dashboard quota has token usage")
        self.exercise_role({
            "id": "role-rpm-admission", "phase": "role-rpm",
            "prompt": "ordinary synthetic RPM admission qualification", "model": "claude-wcf-linux-allowed",
            "status": 200, "upstream_delta": 1, "verdict": "", "local_rules": [],
            "gateway_rules": [], "outcomes": [], "quota": True, "quota_reason": "",
        }, bundle)
        self.exercise_role({
            "id": "role-rpm-429", "phase": "role-rpm",
            "prompt": "ordinary synthetic RPM rejection qualification", "model": "claude-wcf-linux-allowed",
            "status": 429, "upstream_delta": 0, "verdict": "block", "local_rules": [],
            "gateway_rules": [], "outcomes": [], "quota": True, "retry_after": True,
            "quota_type": "role_rate_limit_exceeded",
        }, bundle)

        bundle, _ = self.set_phase("role-token-budget")
        token_status = self.quota_status(0, 16)
        require(token_status.get("tokens_used") == 0 and token_status.get("tokens_remaining") == 16
                and (token_status.get("tokens_reserved") or 0) == 0,
                "daily-token dashboard state was stale before rejection")
        self.exercise_role({
            "id": "role-token-budget-429", "phase": "role-token-budget",
            "prompt": "ordinary synthetic daily token rejection qualification", "model": "claude-wcf-linux-allowed",
            "max_tokens": 64, "status": 429, "upstream_delta": 0, "verdict": "block",
            "local_rules": [], "gateway_rules": [], "outcomes": [], "quota": True,
            "quota_type": "role_token_budget_exceeded",
        }, bundle)
        self.verify_quota_state()

        if self.args.platform == "linux":
            for phase, mode in (
                ("routing-ai-only", "ai_only"),
                ("routing-all", "all"),
                ("routing-all-plus-exclusions", "all_plus_exclusions"),
            ):
                bundle, _ = self.set_phase(phase)
                self.exercise_routing(phase, mode, bundle)
        else:
            self.qualification_status()
            # Return application/role state to neutral while routing is off,
            # then qualify broad modes with deterministic PAC execution and
            # explicit loopback transport rather than host PAC activation.
            self.set_phase("monitor")
            try:
                for mode in ("ai_only", "all"):
                    bundle, _ = self.set_macos_routing(mode)
                    self.exercise_routing(
                        "macos-routing-" + mode.replace("_", "-"),
                        mode,
                        bundle,
                        native_system_routing=False,
                    )
            finally:
                self.set_macos_routing("all_plus_exclusions", "initial")
            self.require_operator_safe_pac()

        role_identities_verified = sum(1 for item in self.results if item["policy_role_verified"])
        return {
            "ok": True,
            "qualification_contract": f"{self.args.platform}_desktop_role_routing_phases_v1",
            "app_id_matches_expected": self.app_id == "smoke-new-app",
            "tenant_id": self.tenant_id,
            "device_id": self.device_id,
            "role_phases": self.ROLE_PHASES,
            "routing_phases": self.ROUTING_PHASES,
            "phase_change_count": len(self.phase_changes) + 1,
            "enforcement_case_count": len(self.results),
            "routing_case_count": len(self.routing_results),
            "case_count": len(self.results) + len(self.routing_results),
            "quota_dashboard_verified": True,
            "quota_state_verified": self.quota_state_verified,
            "local_activity_verified": all(item["local_activity_verified"] for item in self.results),
            "gateway_activity_verified": all(item["gateway_activity_verified"] for item in self.results),
            "privacy_sanitized": all(item["privacy_sanitized"] for item in self.results),
            "pac_javascript_executed": all(
                item["pac_javascript_executed"] for item in self.routing_results
            ),
            "native_system_routing_verified": self.args.platform != "macos",
            "native_system_routing_modes_verified": [],
            "isolated_pac_modes_verified": (
                ["ai_only", "all"] if self.args.platform == "macos" else []
            ),
            "native_broad_mode_activation_verified": False,
            "role_identity_verified_count": role_identities_verified,
            "reset_verified": self.reset_verified,
            "phase_changes": self.phase_changes,
            "results": self.results,
            "routing_results": self.routing_results,
        }

    def reset_monitor(self):
        platform = getattr(getattr(self, "args", None), "platform", "linux")
        if platform == "macos":
            exclusion = urllib.request.Request(
                self.args.gateway_url + "/control/traffic-exclusions?platform=macos&stage=initial",
                data=b"", method="POST",
            )
            self.direct_json(exclusion.full_url, exclusion)
            mode = urllib.request.Request(
                self.args.gateway_url + "/control/traffic-mode?platform=macos&mode=default",
                data=b"", method="POST",
            )
            self.direct_json(mode.full_url, mode)
        bundle, _ = self.set_phase("monitor")
        require(bundle.get("policy_version") == "pv_release_smoke_v1", "monitor reset restored the wrong policy")
        self.reset_verified = True
        if platform == "macos":
            # Finish in the fixture-only operator-safe posture. Leaving the
            # machine-wide PAC on the normal ai_only default would route this
            # QA operator's own OpenAI session during later smoke phases.
            self.set_macos_routing("all_plus_exclusions", "initial")


def run_self_test():
    """Execute the exact finally/reset validation path without a live client."""
    baseline = {
        "policy_version": "pv_release_smoke_v1",
        "assigned_role": "release-smoke",
        "policies": [{
            "name": "release-smoke", "mode": "monitor", "pii_policy": "log",
            "models_allow": list(Driver.FIXTURE_MODELS), "tools_allow": [], "tools_deny": [],
            "scopes_allow": [], "scopes_deny": [], "topics_deny": [],
            "requests_per_minute": 0, "tokens_per_day": 0,
        }],
        "application_policy": {
            "mode": "monitor_only",
            "services": [{"id": "claude", "domain": "claude.ai", "intent": "inherit"}],
        },
        "traffic_modes": {},
        "traffic_exclusions": {},
        "evidence_proof": {"version": "1", "key_id": "self-test", "signature": "self-test"},
    }
    driver = Driver.__new__(Driver)
    driver.reset_verified = False
    driver.pac_runtime = shutil.which("node")
    require(driver.pac_runtime is not None, "self-test requires Node.js for PAC execution")

    invalid_application_mode = json.loads(json.dumps(baseline))
    invalid_application_mode["application_policy"]["mode"] = "monitor"
    try:
        driver.validate_bundle("monitor", invalid_application_mode)
    except SmokeFailure as error:
        require(str(error) == "monitor reset restored the wrong application mode",
                "monitor reset rejected the legacy application mode for the wrong reason")
    else:
        raise SmokeFailure("monitor reset accepted the role-mode spelling as an application mode")

    def set_phase(phase):
        require(phase == "monitor", "reset requested the wrong phase")
        driver.validate_bundle(phase, baseline)
        return baseline, {}

    driver.set_phase = set_phase
    driver.reset_monitor()
    require(driver.reset_verified, "reset path did not finish")
    pac_fixture = """function FindProxyForURL(url, host) {
  host = host.toLowerCase();
  while (host.length > 0 && host.charAt(host.length - 1) == ".") {
    host = host.substring(0, host.length - 1);
  }
  if (host == "claude.ai" || dnsDomainIs(host, ".claude.ai")) return "PROXY localhost:8400";
  return "DIRECT";
}
"""
    require(driver.pac_decision(pac_fixture, "https://claude.ai./v1/messages") == "PROXY localhost:8400",
            "PAC self-test did not canonicalize and execute the trailing-dot host")
    print("linux-client-role-routing-phases self-test: PASS")


def main():
    if sys.argv[1:] == ["--self-test"]:
        run_self_test()
        return
    parser = argparse.ArgumentParser()
    parser.add_argument("--dashboard", default="http://127.0.0.1:8401")
    parser.add_argument("--gateway-url", default="http://127.0.0.1:18431")
    parser.add_argument("--listed-url", default="https://claude.ai/v1/messages")
    parser.add_argument("--unlisted-url", default="https://unlisted-ai.test")
    parser.add_argument("--excluded-url", default="https://excluded-ai.test")
    parser.add_argument("--expected-proxy", default="http://localhost:8400")
    parser.add_argument("--expected-version", required=True)
    parser.add_argument("--client-config", required=True)
    parser.add_argument("--policy-cache", required=True)
    parser.add_argument("--quota-state", required=True)
    parser.add_argument("--upstream-hits", required=True)
    parser.add_argument("--output", required=True)
    parser.add_argument("--policy-timeout", type=float, default=35.0)
    parser.add_argument("--pac-runtime", default="node")
    parser.add_argument("--native-url-client", default="/usr/bin/nscurl")
    parser.add_argument("--platform", choices=("linux", "macos"), default="linux")
    parser.add_argument("--ca-cert", default="")
    parser.add_argument("--macos-isolated-broad-only", action="store_true")
    parser.add_argument("--macos-native-safe-only", action="store_true")
    args = parser.parse_args()

    if args.platform == "macos":
        require(args.ca_cert and pathlib.Path(args.ca_cert).is_file(),
                "macOS qualification requires --ca-cert")
    require(
        not (args.macos_isolated_broad_only or args.macos_native_safe_only)
        or args.platform == "macos",
        "macOS routing-only modes require --platform macos",
    )
    require(
        not (args.macos_isolated_broad_only and args.macos_native_safe_only),
        "choose only one macOS routing-only mode",
    )

    contract = (
        "macos_native_safe_routing_v1"
        if args.macos_native_safe_only
        else (
            "macos_isolated_routing_modes_v1"
            if args.macos_isolated_broad_only
            else f"{args.platform}_desktop_role_routing_phases_v1"
        )
    )
    output = {"ok": False, "qualification_contract": contract,
              "results": [], "routing_results": []}
    driver = None
    failure = None
    try:
        driver = Driver(args)
        output = driver.run()
    except Exception as error:
        failure = error
        output["error"] = str(error)
        if driver is not None:
            if args.platform == "macos":
                output["failure_diagnostics"] = driver.capture_failure_diagnostics()
            output["phase_changes"] = driver.phase_changes
            output["results"] = driver.results
            output["routing_results"] = driver.routing_results
    finally:
        if driver is not None:
            try:
                if args.macos_native_safe_only:
                    driver.set_macos_routing("all_plus_exclusions", "initial")
                    driver.require_operator_safe_pac()
                else:
                    driver.reset_monitor()
                output["reset_verified"] = True
                output["phase_changes"] = driver.phase_changes
                output["phase_change_count"] = len(driver.phase_changes)
            except Exception as reset_error:
                output["reset_verified"] = False
                output["reset_error"] = str(reset_error)
                if failure is None:
                    if args.platform == "macos":
                        output["failure_diagnostics"] = driver.capture_failure_diagnostics()
                    failure = reset_error
            output["ok"] = failure is None and output.get("ok") is True and output.get("reset_verified") is True
        with open(args.output, "w", encoding="utf-8") as stream:
            json.dump(output, stream, indent=2, sort_keys=True)
            stream.write("\n")
    if failure is not None:
        raise failure


if __name__ == "__main__":
    main()
