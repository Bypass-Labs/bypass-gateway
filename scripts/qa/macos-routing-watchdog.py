#!/usr/bin/env python3
"""Fail-safe guard for native macOS routing qualification.

The watchdog is intentionally a separate process from the smoke harness. Once
it observes the exact WCF PAC enabled, it continuously proves that the fixture
keeps the operator's OpenAI/ChatGPT traffic DIRECT. Loss of the parent, loss of
the dashboard, or an unsafe PAC disables only that exact PAC identity.  The
default fixture mode then asks the loopback fixture to restore its safety
policy.  Explicit production mode never calls fixture control endpoints; it
first quiesces one identity-bound foreground client and then proves the owned
PAC and launchd environment stay absent for a bounded dwell.
"""

from __future__ import annotations

import argparse
import errno
import hashlib
import http.cookiejar
import json
import os
import plistlib
import pwd
import re
import signal
import stat
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path


PROBE_CONTRACT = "openai_chatgpt_direct_v1"
PRODUCTION_PROBE_CONTRACT = "openai_chatgpt_production_direct_boundary_v1"
DIRECT_HOST_FAMILIES = (
    "openai.com",
    "chatgpt.com",
    "oaistatic.com",
    "oaiusercontent.com",
)
DIRECT_HOST_PROBES = tuple(
    probe
    for family, subdomain in (
        ("openai.com", "api.openai.com"),
        ("chatgpt.com", "cdn.chatgpt.com"),
        ("oaistatic.com", "cdn.oaistatic.com"),
        ("oaiusercontent.com", "files.oaiusercontent.com"),
    )
    for probe in (family, subdomain)
)
BOUNDARY_HOST_PROBES = tuple(
    host
    for family in DIRECT_HOST_FAMILIES
    for host in ("not" + family, family + ".invalid")
)
PRODUCTION_PROXY_ENV_PROBE_URLS = (
    "https://openai.com/",
    "https://api.openai.com/v1/models",
    "https://chatgpt.com/",
    "https://cdn.chatgpt.com/",
    "https://oaistatic.com/",
    "https://cdn.oaistatic.com/",
    "https://oaiusercontent.com/",
    "https://files.oaiusercontent.com/",
)
PRODUCTION_LIVE_HTTPS_HOSTS = (
    "openai.com",
    "api.openai.com",
    "chatgpt.com",
    "oaistatic.com",
    "cdn.oaistatic.com",
    "files.oaiusercontent.com",
)
PRODUCTION_LAUNCH_AGENT = "ai.webcook.wcf-client"
EXPECTED_NO_PROXY = ",".join(
    value
    for family in DIRECT_HOST_FAMILIES
    for value in (family, "." + family)
)
# Both fixture watchdogs start with the initial signed exclusion policy.
FIXTURE_INITIAL_NO_PROXY = "excluded-ai.test,.excluded-ai.test," + EXPECTED_NO_PROXY
PROXY_ENVIRONMENT_NAMES = (
    "HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy",
    "ALL_PROXY", "all_proxy", "NO_PROXY", "no_proxy",
)
PROBE_CLEARED_ENVIRONMENT_NAMES = PROXY_ENVIRONMENT_NAMES + (
    "REQUESTS_CA_BUNDLE", "SSL_CERT_FILE", "CURL_CA_BUNDLE",
    "GIT_SSL_CAINFO", "AWS_CA_BUNDLE", "REQUEST_METHOD",
)
MANUAL_PROXY_QUERIES = (
    "-getwebproxy",
    "-getsecurewebproxy",
    "-getsocksfirewallproxy",
)
PRODUCTION_SYSTEM_TOOLS = {
    "networksetup": "/usr/sbin/networksetup",
    "launchctl": "/bin/launchctl",
    "sudo": "/usr/bin/sudo",
    "ps": "/bin/ps",
    "lsof": "/usr/sbin/lsof",
}
PRODUCTION_TOOLING_CONTRACT = "macos_production_canonical_tools_v1"
TEST_TOOLING_CONTRACT = "macos_watchdog_test_tools_unqualified_v1"


class WatchdogError(RuntimeError):
    pass


class EvidenceLogError(WatchdogError):
    pass


class BoundEndpointRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise WatchdogError("bound dashboard endpoint attempted a redirect")


def require(condition: bool, message: str) -> None:
    if not condition:
        raise WatchdogError(message)


def canonical_pac_identity(raw: str) -> tuple[str, str, int, str] | None:
    try:
        parsed = urllib.parse.urlsplit(raw.strip())
        port = parsed.port
    except (TypeError, ValueError):
        return None
    if (
        parsed.scheme.lower() != "http"
        or parsed.username is not None
        or parsed.password is not None
        or parsed.fragment
        or ("?" in raw and not parsed.query)
        or parsed.path != "/proxy.pac"
        or not parsed.hostname
        or port is None
    ):
        return None
    host = parsed.hostname.lower()
    if host not in {"127.0.0.1", "localhost", "::1"}:
        return None
    if parsed.query:
        if not re.fullmatch(r"v=[0-9a-f]{64}", parsed.query):
            return None
        authority = f"[{host}]:{port}" if host == "::1" else f"{host}:{port}"
        if raw != f"http://{authority}/proxy.pac?{parsed.query}" or not 1 <= port <= 65535:
            return None
    return ("http", host, port, "/proxy.pac")


def loopback_http_base(raw: str) -> bool:
    try:
        parsed = urllib.parse.urlsplit(raw.strip())
        port = parsed.port
    except (TypeError, ValueError):
        return False
    return (
        parsed.scheme.lower() == "http"
        and parsed.username is None
        and parsed.password is None
        and parsed.hostname is not None
        and parsed.hostname.lower() in {"127.0.0.1", "localhost", "::1"}
        and port is not None
        and parsed.path in {"", "/"}
        and not parsed.query
        and not parsed.fragment
    )


class RoutingWatchdog:
    def __init__(self, args: argparse.Namespace):
        self.args = args
        self.expected_no_proxy = (
            EXPECTED_NO_PROXY if args.mode == "production" else FIXTURE_INITIAL_NO_PROXY
        )
        self.expected_pac = canonical_pac_identity(args.pac_url)
        require(self.expected_pac is not None, "PAC URL must be an explicit loopback /proxy.pac URL")
        self.verified_pac_versions: set[str] = set()
        self.active_pac_urls: list[str] = []
        self.observed_network_services: tuple[str, ...] = ()
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), BoundEndpointRedirectHandler())
        self.stop_reason = ""
        self.observed_enabled = False
        self.ready_written = False
        self.last_safe_probe = time.monotonic()
        self.safety_probe_deadline: float | None = None
        self.safe_probe_count = 0
        self.proxy_environment_probe_count = 0
        self.probe_contract = (
            PRODUCTION_PROBE_CONTRACT if args.mode == "production" else PROBE_CONTRACT
        )
        self.tooling_contract = (
            TEST_TOOLING_CONTRACT if args.test_tools else PRODUCTION_TOOLING_CONTRACT
        )
        self.client_start_identity: str | None = None
        self.client_executable_identity: tuple[int, int, int, int, int, int] | None = None
        self.client_quiesced_logged = False
        self.launch_agent_quiesce_count = 0
        self.bound_pac_services: tuple[str, ...] | None = None
        self.evidence_failed = False
        self.event_log_descriptor = -1
        self.event_log_identity: tuple[int, int, int, int] | None = None
        self.open_event_log()

    def open_event_log(self) -> None:
        flags = (
            os.O_WRONLY
            | os.O_APPEND
            | os.O_CREAT
            | os.O_EXCL
            | getattr(os, "O_CLOEXEC", 0)
            | getattr(os, "O_NOFOLLOW", 0)
        )
        descriptor = os.open(self.args.event_log, flags, 0o600)
        try:
            info = os.fstat(descriptor)
            require(
                stat.S_ISREG(info.st_mode)
                and info.st_uid == os.geteuid()
                and stat.S_IMODE(info.st_mode) == 0o600
                and info.st_size == 0,
                "watchdog event log identity is invalid",
            )
        except BaseException:
            os.close(descriptor)
            raise
        self.event_log_descriptor = descriptor
        self.event_log_identity = (
            info.st_dev,
            info.st_ino,
            info.st_uid,
            stat.S_IMODE(info.st_mode),
        )

    def close_event_log(self) -> None:
        if self.event_log_descriptor >= 0:
            os.close(self.event_log_descriptor)
            self.event_log_descriptor = -1

    def ensure_event_log_bound(self) -> None:
        require(self.event_log_descriptor >= 0 and self.event_log_identity is not None,
                "watchdog event log is not open")
        descriptor_info = os.fstat(self.event_log_descriptor)
        path_info = os.lstat(self.args.event_log)
        descriptor_identity = (
            descriptor_info.st_dev,
            descriptor_info.st_ino,
            descriptor_info.st_uid,
            stat.S_IMODE(descriptor_info.st_mode),
        )
        path_identity = (
            path_info.st_dev,
            path_info.st_ino,
            path_info.st_uid,
            stat.S_IMODE(path_info.st_mode),
        )
        require(
            stat.S_ISREG(descriptor_info.st_mode)
            and stat.S_ISREG(path_info.st_mode)
            and descriptor_identity == self.event_log_identity == path_identity,
            "watchdog event log identity changed",
        )

    def log(self, event: str, **fields: object) -> None:
        record = {
            "event": event,
            "monotonic_seconds": round(time.monotonic(), 6),
            **fields,
        }
        if self.args.mode == "production":
            record["tooling_contract"] = self.tooling_contract
        payload = (json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n").encode(
            "utf-8"
        )
        try:
            self.ensure_event_log_bound()
            offset = 0
            while offset < len(payload):
                written = os.write(self.event_log_descriptor, payload[offset:])
                require(written > 0, "watchdog event log write made no progress")
                offset += written
            self.ensure_event_log_bound()
        except (OSError, WatchdogError) as error:
            self.evidence_failed = True
            raise EvidenceLogError("watchdog event log became unavailable") from error

    def safe_log(self, event: str, **fields: object) -> bool:
        try:
            self.log(event, **fields)
            return True
        except (OSError, WatchdogError):
            self.evidence_failed = True
            return False

    def command(self, *arguments: str, timeout: float = 3.0) -> subprocess.CompletedProcess[str]:
        timeout = self.bounded_probe_timeout(timeout)
        require(timeout > 0, "routing safety probe deadline elapsed")
        return subprocess.run(
            arguments,
            check=False,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=timeout,
            env=self.clean_subprocess_environment(),
        )

    def bounded_probe_timeout(self, timeout: float) -> float:
        deadline = getattr(self, "safety_probe_deadline", None)
        if deadline is None:
            return timeout
        return max(0.0, min(timeout, deadline - time.monotonic()))

    def production_identity_failure_reason(self, unavailable_reason: str) -> str:
        deadline = self.safety_probe_deadline
        if deadline is not None and time.monotonic() >= deadline:
            return unavailable_reason + "_timeout"
        return "production_owner_identity_lost"

    def clean_subprocess_environment(self) -> dict[str, str]:
        return {
            "HOME": str(self.args.production_home) if self.args.mode == "production"
            else str(Path.home()),
            "LANG": "C",
            "LC_ALL": "C",
            "PATH": "/usr/bin:/bin:/usr/sbin:/sbin",
            "TMPDIR": os.environ.get("TMPDIR", "/tmp"),
        }

    def services(self) -> list[str]:
        completed = self.command(self.args.networksetup, "-listallnetworkservices")
        require(completed.returncode == 0, "networksetup could not list services")
        result: list[str] = []
        for raw in completed.stdout.splitlines():
            service = raw.strip()
            if not service or service.startswith("An asterisk") or service.startswith("*"):
                continue
            require("\x00" not in service and service not in result, "invalid network service list")
            result.append(service)
        require(bool(result), "networksetup returned no active services")
        return result

    def pac_state(self, service: str) -> tuple[str, bool]:
        completed = self.command(self.args.networksetup, "-getautoproxyurl", service)
        require(completed.returncode == 0, f"networksetup could not inspect {service}")
        url = None
        enabled = None
        for raw in completed.stdout.splitlines():
            value = raw.strip()
            if value.startswith("URL:"):
                require(url is None, "duplicate PAC URL field")
                url = value.removeprefix("URL:").strip()
                if url == "(null)":
                    url = ""
            elif value.startswith("Enabled:"):
                require(enabled is None, "duplicate PAC enabled field")
                state = value.removeprefix("Enabled:").strip()
                require(state in {"Yes", "No"}, "invalid PAC enabled field")
                enabled = state == "Yes"
        require(url is not None and enabled is not None, "incomplete PAC state")
        require("\x00" not in url and "\r" not in url and "\n" not in url, "invalid PAC URL")
        return url, enabled

    def exact_enabled_services(self) -> list[str]:
        exact: list[str] = []
        urls: list[str] = []
        services = self.services()
        self.observed_network_services = tuple(services)
        proof_deadline = time.monotonic() + 1.0
        for service in services:
            url, enabled = self.pac_state(service)
            if enabled and self.owns_pac_url(url, proof_deadline):
                exact.append(service)
                if url not in urls:
                    urls.append(url)
        self.active_pac_urls = urls
        return exact

    def validate_initial_service_transition(
        self, previous: list[str], current: list[str], inventory: tuple[str, ...],
    ) -> None:
        # The fixture starts its guard before the broker enables PAC on each
        # service in sequence. Only that initial monotonic activation is valid;
        # removal, replacement, reordering and inventory changes remain fatal.
        require(self.observed_network_services == inventory and (
            current == previous or (
                self.args.mode == "fixture"
                and bool(previous)
                and [service for service in current if service in previous] == previous
                and all(service in inventory for service in current)
            )
        ), "native PAC services changed during initial environment proof")
        if current != previous:
            require(self.manual_proxies_disabled(current),
                    "manual proxy became active on a WCF-bound service")

    def owns_pac_url(self, url: str, proof_deadline: float | None = None) -> bool:
        if canonical_pac_identity(url) != self.expected_pac:
            return False
        if not urllib.parse.urlsplit(url).query or url in self.verified_pac_versions:
            return True
        remaining = 1.0 if proof_deadline is None else proof_deadline - time.monotonic()
        require(remaining > 0, "PAC revision proof deadline elapsed")
        # A syntactically valid hash is not ownership evidence. The bound local
        # endpoint must serve the exact body identified by this revision first.
        try:
            self.fetch_pac(min(1.0, remaining), url)
        except UnicodeError as error:
            raise WatchdogError("PAC revision body is not UTF-8") from error
        require(len(self.verified_pac_versions) < 64, "PAC revision ownership set exceeded its bound")
        self.verified_pac_versions.add(url)
        return True

    def manual_proxies_disabled(self, services: tuple[str, ...] | list[str]) -> bool:
        for service in services:
            for query in MANUAL_PROXY_QUERIES:
                completed = self.command(self.args.networksetup, query, service)
                require(completed.returncode == 0,
                        f"networksetup could not inspect manual proxy state for {service}")
                enabled_values = [
                    line.removeprefix("Enabled:").strip()
                    for line in completed.stdout.splitlines()
                    if line.strip().startswith("Enabled:")
                ]
                require(len(enabled_values) == 1 and enabled_values[0] in {"Yes", "No"},
                        "networksetup returned invalid manual proxy state")
                if enabled_values[0] == "Yes":
                    return False
        return True

    def bind_or_validate_exact_services(self, services: list[str]) -> None:
        identity = tuple(services)
        require(bool(identity), "exact WCF PAC is not enabled")
        if self.bound_pac_services is None:
            self.bound_pac_services = identity
        else:
            require(identity == self.bound_pac_services,
                    "exact WCF PAC service identity changed")
        require(self.manual_proxies_disabled(identity),
                "manual proxy became active on a WCF-bound service")

    def bound_pac_services_disabled(self) -> bool:
        if self.bound_pac_services is None:
            return True
        current_services = set(self.services())
        for service in self.bound_pac_services:
            if service not in current_services:
                continue
            _url, enabled = self.pac_state(service)
            if enabled:
                return False
        return True

    def parent_alive(self) -> bool:
        try:
            os.kill(self.args.parent_pid, 0)
            return True
        except OSError as error:
            return error.errno == errno.EPERM

    def production_launch_agent_state(self) -> dict[str, str] | None:
        target = f"gui/{os.geteuid()}/{PRODUCTION_LAUNCH_AGENT}"
        completed = self.command(self.args.launchctl, "print", target)
        if completed.returncode != 0:
            require("could not find service" in completed.stdout.lower(),
                    "production LaunchAgent state could not be inspected")
            return None
        values: dict[str, str] = {}
        for raw in completed.stdout.splitlines():
            stripped = raw.strip()
            for field in ("path", "program", "pid"):
                prefix = field + " = "
                if stripped.startswith(prefix):
                    require(field not in values, "duplicate production LaunchAgent identity field")
                    values[field] = stripped.removeprefix(prefix).strip()
        require(set(values) in ({"path", "program"}, {"path", "program", "pid"}),
                "loaded production LaunchAgent identity is incomplete")
        if "pid" in values:
            require(values["pid"].isdigit(), "loaded production LaunchAgent PID is invalid")
        else:
            values["pid"] = "0"
        return values

    def production_launch_agent_absent(self) -> bool:
        return self.production_launch_agent_state() is None

    def validate_production_launch_agent_plist(self) -> None:
        path = Path(self.args.launch_agent_plist)
        flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
        descriptor = os.open(path, flags)
        try:
            before = os.fstat(descriptor)
            require(stat.S_ISREG(before.st_mode),
                    "production LaunchAgent plist is not a regular file")
            require(before.st_uid == os.geteuid() and stat.S_IMODE(before.st_mode) == 0o600,
                    "production LaunchAgent plist owner/mode is invalid")
            chunks = bytearray()
            while len(chunks) <= 65536:
                chunk = os.read(descriptor, min(65537 - len(chunks), 65536))
                if not chunk:
                    break
                chunks.extend(chunk)
            payload = bytes(chunks)
            after = os.fstat(descriptor)
            require(
                (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns,
                 before.st_ctime_ns)
                == (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns,
                    after.st_ctime_ns)
                and len(payload) == before.st_size,
                "production LaunchAgent plist changed while being read",
            )
        finally:
            os.close(descriptor)
        require(len(payload) <= 65536 and b"Managed by WebCook Firewall" in payload,
                "production LaunchAgent plist ownership marker is absent")
        try:
            value = plistlib.loads(payload)
        except (plistlib.InvalidFileException, TypeError, ValueError) as error:
            raise WatchdogError("production LaunchAgent plist is invalid") from error
        require(isinstance(value, dict), "production LaunchAgent plist is invalid")
        require(set(value) == {
            "Label", "ProgramArguments", "EnvironmentVariables", "ProcessType",
            "RunAtLoad", "KeepAlive", "ThrottleInterval", "Umask",
            "StandardOutPath", "StandardErrorPath",
        }, "production LaunchAgent plist schema is invalid")
        require(value.get("Label") == PRODUCTION_LAUNCH_AGENT,
                "production LaunchAgent label is invalid")
        require(value.get("ProgramArguments") == [self.args.client_executable],
                "production LaunchAgent executable is invalid")
        require(value.get("EnvironmentVariables") == {"WCF_BACKGROUND_SERVICE": "1"},
                "production LaunchAgent environment is invalid")
        require(value.get("RunAtLoad") is True and value.get("KeepAlive") is True,
                "production LaunchAgent lifecycle is invalid")
        require(value.get("ProcessType") == "Background"
                and value.get("ThrottleInterval") == 30 and value.get("Umask") == 63,
                "production LaunchAgent process contract is invalid")
        expected_log_dir = str(Path.home() / ".wcf" / "logs")
        require(value.get("StandardOutPath") == expected_log_dir + "/wcf-client.log"
                and value.get("StandardErrorPath") == expected_log_dir + "/wcf-client.err",
                "production LaunchAgent log paths are invalid")

    def quiesce_exact_production_launch_agent(self) -> bool:
        state = self.production_launch_agent_state()
        if state is None:
            return True
        require(
            state["path"] == self.args.launch_agent_plist
            and state["program"] == self.args.client_executable,
            "refuse to stop a foreign reserved production LaunchAgent",
        )
        self.validate_production_launch_agent_plist()
        current = self.production_launch_agent_state()
        require(
            current is not None
            and current["path"] == self.args.launch_agent_plist
            and current["program"] == self.args.client_executable,
            "production LaunchAgent identity changed before bootout",
        )
        target = f"gui/{os.geteuid()}/{PRODUCTION_LAUNCH_AGENT}"
        completed = self.command(self.args.launchctl, "bootout", target)
        require(completed.returncode == 0 or self.production_launch_agent_state() is None,
                "exact production LaunchAgent bootout failed")
        require(self.production_launch_agent_state() is None,
                "exact production LaunchAgent remained loaded after bootout")
        self.launch_agent_quiesce_count += 1
        return True

    def production_executable_identity(self) -> tuple[int, int, int, int, int, int]:
        info = os.stat(self.args.client_executable, follow_symlinks=False)
        require(stat.S_ISREG(info.st_mode), "production client executable is not regular")
        require(info.st_uid == 0, "production client executable is not root-owned")
        require(stat.S_IMODE(info.st_mode) & 0o022 == 0,
                "production client executable is group/world writable")
        require(os.access(self.args.client_executable, os.X_OK),
                "production client executable is not executable")
        return (
            info.st_dev,
            info.st_ino,
            info.st_size,
            info.st_mtime_ns,
            info.st_uid,
            stat.S_IMODE(info.st_mode),
        )

    def production_process_identity(self) -> str | None:
        completed = self.command(
            self.args.ps,
            "-p", str(self.args.client_pid),
            "-o", "uid=",
            "-o", "state=",
            "-o", "lstart=",
        )
        if completed.returncode != 0 or not completed.stdout.strip():
            try:
                os.kill(self.args.client_pid, 0)
            except ProcessLookupError:
                return None
            except PermissionError as error:
                raise WatchdogError("production client process inspection was denied") from error
            raise WatchdogError("production client process identity could not be inspected")
        fields = completed.stdout.strip().split(maxsplit=2)
        require(len(fields) == 3 and fields[0].isdigit() and fields[1],
                "production client process identity is invalid")
        if fields[1].upper().startswith("Z"):
            return None
        require(int(fields[0]) == os.geteuid(),
                "production client process is owned by another user")
        require("\x00" not in fields[2] and "\r" not in fields[2] and "\n" not in fields[2],
                "production client start identity is invalid")

        text = self.command(
            self.args.lsof,
            "-a", "-p", str(self.args.client_pid), "-d", "txt", "-Fn",
        )
        require(text.returncode == 0, "production client executable could not be inspected")
        paths = [line[1:] for line in text.stdout.splitlines() if line.startswith("n")]
        require(paths == [self.args.client_executable],
                "production client PID does not map to the exact executable")
        return f"{fields[0]}:{fields[2]}"

    def production_dashboard_listener_pid(self) -> int | None:
        port = urllib.parse.urlsplit(self.args.dashboard_url).port
        require(port is not None, "production dashboard port is invalid")
        return self.production_listener_pid(port)

    def production_proxy_listener_pid(self) -> int | None:
        port = urllib.parse.urlsplit(self.args.proxy_url).port
        require(port is not None, "production proxy port is invalid")
        return self.production_listener_pid(port)

    def production_listener_pid(self, port: int) -> int | None:
        completed = self.command(
            self.args.lsof,
            "-nP", f"-iTCP:{port}", "-sTCP:LISTEN", "-t",
        )
        if completed.returncode != 0 and not completed.stdout.strip():
            return None
        values = [value.strip() for value in completed.stdout.splitlines() if value.strip()]
        require(len(values) == 1 and values[0].isdigit(),
                "production dashboard listener identity is ambiguous")
        return int(values[0])

    def require_production_owner_identity(self) -> None:
        require(self.production_launch_agent_absent(),
                "WCF LaunchAgent appeared while production routing was active")
        require(self.production_client_still_exact(),
                "production client exited while routing was active")
        require(self.production_dashboard_listener_pid() == self.args.client_pid,
                "production dashboard listener identity changed")
        require(self.production_proxy_listener_pid() == self.args.client_pid,
                "production proxy listener identity changed")

    def bind_production_client(self) -> None:
        executable_identity = self.production_executable_identity()
        process_identity = self.production_process_identity()
        require(process_identity is not None, "production client PID is not running")
        # Retain the identity before listener validation.  If a foreign process
        # has stolen the dashboard port, cleanup may still signal this exact
        # foreground PID without sending CSRF to the foreign listener.
        self.client_executable_identity = executable_identity
        self.client_start_identity = process_identity
        self.validate_production_launch_agent_plist()
        require(self.production_launch_agent_absent(),
                "production foreground watchdog requires the WCF LaunchAgent to start unloaded")
        require(self.production_dashboard_listener_pid() == self.args.client_pid,
                "production client does not exclusively own the dashboard listener")
        require(self.production_proxy_listener_pid() == self.args.client_pid,
                "production client does not exclusively own the proxy listener")

    def production_client_still_exact(self) -> bool:
        identity = self.production_process_identity()
        if identity is None:
            return False
        require(identity == self.client_start_identity,
                "production client PID start identity changed")
        require(self.production_executable_identity() == self.client_executable_identity,
                "production client executable identity changed")
        return True

    def request_production_client_shutdown(self) -> None:
        require(self.production_client_still_exact(),
                "production client exited before authenticated shutdown")
        require(self.production_dashboard_listener_pid() == self.args.client_pid,
                "production dashboard listener changed before shutdown")
        require(self.production_proxy_listener_pid() == self.args.client_pid,
                "production proxy listener changed before shutdown")
        self.quiesce_exact_production_launch_agent()

        cookies = http.cookiejar.CookieJar()
        opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            urllib.request.HTTPCookieProcessor(cookies),
        )
        health_request = urllib.request.Request(
            self.args.dashboard_url.rstrip("/") + "/api/health",
            headers={"Accept": "application/json"},
        )
        with opener.open(health_request, timeout=2.0) as response:
            require(response.status == 200, "production dashboard health check failed")
            health_payload = response.read(4097)
        require(len(health_payload) <= 4096, "production dashboard health response is oversized")
        health = json.loads(health_payload)
        require(
            isinstance(health, dict)
            and health.get("status") == "ok"
            and health.get("version") == self.args.expected_client_version,
            "production dashboard health identity is invalid")
        tokens = [cookie.value for cookie in cookies if cookie.name == "wcf_csrf"]
        require(len(tokens) == 1 and 16 <= len(tokens[0]) <= 256,
                "production dashboard did not issue one bounded CSRF token")

        shutdown_request = urllib.request.Request(
            self.args.dashboard_url.rstrip("/") + "/api/shutdown",
            data=b"",
            method="POST",
            headers={
                "Accept": "application/json",
                "X-WCF-CSRF": tokens[0],
            },
        )
        with opener.open(shutdown_request, timeout=2.0) as response:
            require(response.status == 200, "production client rejected shutdown")
            shutdown_payload = response.read(4097)
        require(len(shutdown_payload) <= 4096 and json.loads(shutdown_payload) == {"ok": True},
                "production client shutdown response is invalid")

        deadline = time.monotonic() + self.args.client_stop_seconds
        while time.monotonic() < deadline:
            self.quiesce_exact_production_launch_agent()
            if not self.production_client_still_exact():
                require(self.production_dashboard_listener_pid() is None,
                        "dashboard listener remained after production client shutdown")
                require(self.production_proxy_listener_pid() is None,
                        "proxy listener remained after production client shutdown")
                self.safe_log("production_client_quiesced", client_kind="foreground")
                self.client_quiesced_logged = True
                return
            time.sleep(min(0.05, max(0.0, deadline - time.monotonic())))
        raise WatchdogError("production client did not stop within the bound")

    def signal_exact_production_client(self) -> None:
        require(self.client_start_identity is not None,
                "production client identity was never bound")
        launch_agent_error: WatchdogError | None = None
        try:
            self.quiesce_exact_production_launch_agent()
        except WatchdogError as error:
            # A foreign reserved service is never booted out, but it also must
            # not prevent termination of the separately bound foreground PID.
            launch_agent_error = error
        if not self.production_client_still_exact():
            if not self.client_quiesced_logged:
                self.safe_log("production_client_quiesced", client_kind="foreground")
                self.client_quiesced_logged = True
            if launch_agent_error is not None:
                raise launch_agent_error
            return
        os.kill(self.args.client_pid, signal.SIGTERM)
        deadline = time.monotonic() + self.args.client_stop_seconds
        while time.monotonic() < deadline:
            if launch_agent_error is None:
                self.quiesce_exact_production_launch_agent()
            if not self.production_client_still_exact():
                if not self.client_quiesced_logged:
                    self.safe_log("production_client_quiesced", client_kind="foreground")
                    self.client_quiesced_logged = True
                if launch_agent_error is not None:
                    raise launch_agent_error
                return
            time.sleep(min(0.05, max(0.0, deadline - time.monotonic())))
        raise WatchdogError("exact production client ignored SIGTERM")

    def mark_ready(self) -> None:
        if self.ready_written:
            return
        descriptor = os.open(self.args.ready_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            stream.write("ready\n")
        self.ready_written = True
        fields: dict[str, object] = {
            "probe_contract": self.probe_contract,
            "direct_host_families": list(DIRECT_HOST_FAMILIES),
        }
        if self.args.mode == "production":
            fields["mode"] = "production"
        self.log("watchdog_ready", **fields)

    def finish_requested(self) -> bool:
        path = Path(self.args.finish_file)
        try:
            descriptor = os.open(
                path,
                os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0),
            )
        except FileNotFoundError:
            return False
        try:
            before = os.fstat(descriptor)
            payload = os.read(descriptor, 8)
            after = os.fstat(descriptor)
            require(stat.S_ISREG(before.st_mode), "finish signal is unsafe")
            require(before.st_uid == os.geteuid(), "finish signal has the wrong owner")
            require(stat.S_IMODE(before.st_mode) == 0o600, "finish signal mode is not 0600")
            require(
                before.st_size == 7
                and payload == b"finish\n"
                and (before.st_dev, before.st_ino, before.st_mtime_ns, before.st_ctime_ns)
                == (after.st_dev, after.st_ino, after.st_mtime_ns, after.st_ctime_ns),
                "finish signal is invalid",
            )
            return True
        finally:
            os.close(descriptor)

    def fetch_pac(self, timeout: float, pac_url: str | None = None) -> str:
        if self.args.mode == "production":
            require(self.production_dashboard_listener_pid() == self.args.client_pid,
                    "production dashboard listener changed before PAC read")
        target = pac_url or self.args.pac_url
        require(canonical_pac_identity(target) == self.expected_pac,
                "PAC read left the bound local endpoint")
        query = urllib.parse.urlsplit(target).query
        request = urllib.request.Request(self.args.dashboard_url.rstrip("/") + "/proxy.pac"
                                         + ("?" + query if query else ""))
        timeout = self.bounded_probe_timeout(timeout)
        require(timeout > 0, "PAC read deadline elapsed")
        with self.opener.open(request, timeout=timeout) as response:
            require(response.status == 200, f"dashboard returned HTTP {response.status}")
            payload = response.read(65537)
        if self.args.mode == "production":
            require(self.production_dashboard_listener_pid() == self.args.client_pid,
                    "production dashboard listener changed during PAC read")
        require(len(payload) <= 65536, "dashboard PAC exceeded 64 KiB")
        if query:
            require(hashlib.sha256(payload).hexdigest() == query[2:],
                    "PAC revision does not identify the served body")
        return payload.decode("utf-8")

    def launchd_environment(self, name: str) -> str:
        try:
            completed = self.command(self.args.launchctl, "getenv", name, timeout=3.0)
        except subprocess.TimeoutExpired:
            raise WatchdogError("launchd_environment_read timed out after 3 seconds") from None
        if completed.returncode != 0:
            return ""
        value = completed.stdout.rstrip("\n")
        require("\x00" not in value and "\r" not in value and "\n" not in value,
                f"launchd returned an invalid {name}")
        return value

    def dashboard_requests(self) -> list[dict[str, object]]:
        if self.args.mode == "production":
            require(self.production_dashboard_listener_pid() == self.args.client_pid,
                    "production dashboard listener changed before Activity read")
        request = urllib.request.Request(self.args.dashboard_url.rstrip("/") + "/api/requests")
        with self.opener.open(request, timeout=2.0) as response:
            require(response.status == 200, "dashboard Activity request failed")
            payload = response.read((1 << 20) + 1)
        if self.args.mode == "production":
            require(self.production_dashboard_listener_pid() == self.args.client_pid,
                    "production dashboard listener changed during Activity read")
        require(len(payload) <= (1 << 20), "dashboard Activity response exceeded 1 MiB")
        value = json.loads(payload)
        require(isinstance(value, list) and all(isinstance(item, dict) for item in value),
                "dashboard Activity response is invalid")
        return value

    def exact_proxy_environment_values(self) -> dict[str, str]:
        values = {name: self.launchd_environment(name) for name in PROXY_ENVIRONMENT_NAMES}
        require(values["HTTP_PROXY"] == self.args.proxy_url,
                "launchd HTTP_PROXY is not the exact WCF endpoint")
        require(values["HTTPS_PROXY"] == self.args.proxy_url,
                "launchd HTTPS_PROXY is not the exact WCF endpoint")
        require(values["NO_PROXY"] == self.expected_no_proxy,
                "launchd NO_PROXY does not match the exact startup exclusion policy")
        for name in ("http_proxy", "https_proxy", "ALL_PROXY", "all_proxy", "no_proxy"):
            require(values[name] == "", f"launchd retained foreign proxy environment {name}")
        return values

    def capture_proxy_probe_stage(self, stream) -> None:
        if stream is None:
            return
        self.proxy_environment_probe_stage = {"probe_phase_available": False,
                                              "probe_phase_valid": False}
        phases = {"started", "environment_validated", "opener_start", "opener_ready",
                  "http_start", "dns_start", "dns_done", "dns_failed", "http_headers",
                  "http_done", "complete"}
        try:
            stream.seek(0)
            payload = stream.read(4097)
            if len(payload) > 4096 or payload and not payload.endswith(b"\n"):
                return
            rows = [json.loads(line) for line in payload.splitlines()]
            if len(rows) > 32:
                return
            for row in rows:
                if not isinstance(row, dict) or set(row) not in ({"phase"}, {"phase", "index"}):
                    return
                if not isinstance(row["phase"], str) or row["phase"] not in phases:
                    return
                if "index" in row and (type(row["index"]) is not int or not 0 <= row["index"] < 4):
                    return
            self.proxy_environment_probe_stage = {"probe_phase_available": bool(rows),
                                                  "probe_phase_valid": True,
                                                  "probe_phase_records": len(rows)}
            if rows:
                self.proxy_environment_probe_stage["probe_phase"] = rows[-1]["phase"]
                if "index" in rows[-1]:
                    self.proxy_environment_probe_stage["probe_phase_index"] = rows[-1]["index"]
        except (OSError, ValueError, UnicodeError):
            return

    def verify_proxy_environment(self) -> None:
        self.proxy_environment_probe_stage = {}
        values = self.exact_proxy_environment_values()

        before_ids = {
            item.get("request_id")
            for item in self.dashboard_requests()
            if isinstance(item.get("request_id"), str) and item.get("request_id")
        }
        environment = os.environ.copy()
        for name in PROBE_CLEARED_ENVIRONMENT_NAMES:
            environment.pop(name, None)
        environment.update({
            "HTTP_PROXY": values["HTTP_PROXY"],
            "HTTPS_PROXY": values["HTTPS_PROXY"],
            "NO_PROXY": values["NO_PROXY"],
        })
        command = [
            self.args.proxy_env_probe,
            "--expected-proxy", self.args.proxy_url,
        ]
        if self.args.mode == "production":
            command[1:1] = ["--mode", "production"]
        for url in self.args.proxy_env_probe_url:
            command.extend(("--url", url))
        diagnostic = tempfile.TemporaryFile(mode="w+b") if self.args.mode == "fixture" else None
        try:
            extra = {}
            if diagnostic is not None:
                descriptor = diagnostic.fileno()
                command.extend(("--diagnostic-fd", str(descriptor)))
                extra["pass_fds"] = (descriptor,)
            try:
                completed = subprocess.run(
                    command,
                    check=False,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,
                    env=environment,
                    timeout=10,
                    **extra,
                )
            except subprocess.TimeoutExpired:
                self.capture_proxy_probe_stage(diagnostic)
                raise WatchdogError("proxy_environment_probe timed out after 10 seconds") from None
            if completed.returncode != 0:
                self.capture_proxy_probe_stage(diagnostic)
        finally:
            if diagnostic is not None:
                diagnostic.close()
        require(completed.returncode == 0,
                f"proxy-environment probe exited with status {completed.returncode}")
        require(len(completed.stdout) <= 4096,
                "proxy-environment probe evidence exceeded 4096 bytes")
        try:
            result = json.loads(completed.stdout)
        except (UnicodeError, json.JSONDecodeError) as error:
            raise WatchdogError("proxy-environment probe returned invalid evidence") from error
        expected_result: dict[str, object] = {
                "ok": True,
                "families": list(DIRECT_HOST_FAMILIES),
                "proxy_bypass_environment_verified": True,
        }
        if self.args.mode == "production":
            expected_result.update({
                "mode": "production",
                "boundary_probe_count": len(BOUNDARY_HOST_PROBES),
                "logical_direct_probe_count": len(DIRECT_HOST_PROBES),
                "live_https_response_count": len(PRODUCTION_LIVE_HTTPS_HOSTS),
                "unauthenticated_https_probe_verified": True,
            })
        else:
            expected_result["direct_probe_count"] = 4
        require(
            result == expected_result,
            "proxy-environment probe evidence is incomplete",
        )

        probe_targets = {
            (urllib.parse.urlsplit(url).hostname, urllib.parse.urlsplit(url).path)
            for url in self.args.proxy_env_probe_url
        }
        production_hosts = {
            host for host in DIRECT_HOST_PROBES
        } if self.args.mode == "production" else set()
        deadline = time.monotonic() + 1.0
        while True:
            leaked = [
                item for item in self.dashboard_requests()
                if item.get("request_id") not in before_ids and
                (
                    (str(item.get("host", "")).lower(), item.get("path")) in probe_targets
                    or str(item.get("host", "")).lower() in production_hosts
                )
            ]
            require(not leaked, "protected-family proxy-environment probe reached WCF port 8400")
            if time.monotonic() >= deadline:
                break
            time.sleep(0.05)
        self.proxy_environment_probe_count += 1
        fields = {
            "probe_contract": self.probe_contract,
            "direct_host_families": list(DIRECT_HOST_FAMILIES),
            "no_proxy_sha256": hashlib.sha256(values["NO_PROXY"].encode("ascii")).hexdigest(),
        }
        if self.args.mode == "production":
            fields.update({
                "mode": "production",
                "boundary_probe_count": len(BOUNDARY_HOST_PROBES),
                "logical_direct_probe_count": len(DIRECT_HOST_PROBES),
                "live_https_response_count": len(PRODUCTION_LIVE_HTTPS_HOSTS),
                "unauthenticated_https_probe_verified": True,
                "activity_absence_verified": True,
            })
        else:
            fields["direct_probe_count"] = 4
        self.log("proxy_environment_probe", **fields)

    def pac_operator_safety(self, pac: str, timeout: float) -> str:
        timeout = self.bounded_probe_timeout(timeout)
        if timeout <= 0:
            return "unavailable"
        pairs = [[f"https://{host}/", host, "DIRECT"] for host in DIRECT_HOST_PROBES]
        if self.args.mode == "production":
            proxy = urllib.parse.urlsplit(self.args.proxy_url)
            expected_proxy = f"PROXY {proxy.hostname}:{proxy.port}"
            pairs.extend(
                [f"https://{host}/", host, expected_proxy]
                for host in BOUNDARY_HOST_PROBES
            )
        script = """function dnsDomainIs(host, domain) {
  return host.length >= domain.length && host.substring(host.length - domain.length) == domain;
}
""" + pac + """
for (const pair of """ + json.dumps(pairs, separators=(",", ":")) + """) {
  if (FindProxyForURL(pair[0], pair[1]) !== pair[2]) process.exit(41);
}
"""
        try:
            completed = subprocess.run(
                [self.args.node, "-e", script],
                check=False,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=timeout,
            )
        except OSError:
            return "unavailable"
        except subprocess.TimeoutExpired:
            return "unsafe"
        return "safe" if completed.returncode == 0 else "unsafe"

    def post_fixture_safety(self, path: str) -> None:
        request = urllib.request.Request(
            self.args.gateway_url.rstrip("/") + path,
            data=b"",
            method="POST",
        )
        with self.opener.open(request, timeout=2.0) as response:
            require(200 <= response.status < 300, f"fixture restore returned HTTP {response.status}")
            response.read(4096)

    def restore_fixture_safety(self) -> bool:
        try:
            self.post_fixture_safety("/control/traffic-exclusions?platform=macos&stage=initial")
            self.post_fixture_safety("/control/traffic-mode?platform=macos&mode=all_plus_exclusions")
        except (OSError, urllib.error.URLError, WatchdogError) as error:
            self.safe_log("fixture_restore_failed", error=type(error).__name__)
            return False

        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            try:
                pac = self.fetch_pac(min(1.0, deadline - time.monotonic()))
                if self.pac_operator_safety(pac, min(1.0, deadline - time.monotonic())) == "safe":
                    self.safe_log("fixture_safety_restored")
                    return True
            except (OSError, UnicodeError, urllib.error.URLError, WatchdogError):
                pass
            time.sleep(min(0.1, max(0.0, deadline - time.monotonic())))
        self.safe_log("fixture_restore_unverified")
        return False

    def disable_exact_pac(self) -> bool:
        success = True
        try:
            services = self.services()
        except (OSError, subprocess.TimeoutExpired, WatchdogError) as error:
            self.safe_log("pac_disable_inspection_failed", error=type(error).__name__)
            return False
        for service in services:
            try:
                # Re-read immediately before mutation. A foreign PAC, even on a
                # service that previously carried WCF, is never disabled.
                url, enabled = self.pac_state(service)
                if not enabled or not self.owns_pac_url(url):
                    continue
                completed = self.command(
                    self.args.networksetup, "-setautoproxystate", service, "off"
                )
                if completed.returncode != 0:
                    # A command may mutate and still fail. Reconcile before the
                    # passwordless-sudo fallback so the exact PAC is never
                    # toggled twice blindly.
                    current_url, current_enabled = self.pac_state(service)
                    if current_enabled and current_url == url and self.owns_pac_url(current_url):
                        completed = self.command(
                            self.args.sudo,
                            "-n",
                            self.args.networksetup,
                            "-setautoproxystate",
                            service,
                            "off",
                        )
                current_url, current_enabled = self.pac_state(service)
                if current_enabled and current_url == url and self.owns_pac_url(current_url):
                    success = False
                    if self.args.mode == "fixture":
                        self.safe_log("pac_disable_failed", service=service)
                elif self.args.mode == "fixture":
                    self.safe_log("exact_pac_disabled", service=service)
            except (OSError, subprocess.TimeoutExpired, WatchdogError) as error:
                success = False
                if self.args.mode == "fixture":
                    self.safe_log("pac_disable_failed", service=service, error=type(error).__name__)
        return success

    def clear_exact_environment(self) -> bool:
        """Remove only the four launchd values owned by this WCF session."""
        expected = {
            "HTTP_PROXY": self.args.proxy_url,
            "HTTPS_PROXY": self.args.proxy_url,
            "NO_PROXY": self.expected_no_proxy,
            "NODE_EXTRA_CA_CERTS": self.args.node_ca_path,
        }
        success = True
        for name, identity in expected.items():
            try:
                current = self.launchd_environment(name)
                if current != identity:
                    continue
                completed = self.command(self.args.launchctl, "unsetenv", name)
                # launchctl may apply the mutation and still report a failure;
                # the immediate readback is authoritative.
                remaining = self.launchd_environment(name)
                if remaining == identity:
                    success = False
                    if self.args.mode == "fixture":
                        self.safe_log("environment_clear_failed", name=name,
                                      command_status=completed.returncode)
                elif self.args.mode == "fixture":
                    self.safe_log("exact_environment_cleared", name=name)
            except (OSError, subprocess.TimeoutExpired, WatchdogError) as error:
                success = False
                if self.args.mode == "fixture":
                    self.safe_log("environment_clear_failed", name=name,
                                  error=type(error).__name__)
        return success

    def exact_environment_absent(self) -> bool:
        expected = {
            "HTTP_PROXY": self.args.proxy_url,
            "HTTPS_PROXY": self.args.proxy_url,
            "NO_PROXY": EXPECTED_NO_PROXY,
            "NODE_EXTRA_CA_CERTS": self.args.node_ca_path,
        }
        return all(self.launchd_environment(name) != identity
                   for name, identity in expected.items())

    def production_cleanup(self, reason: str) -> bool:
        self.safety_probe_deadline = None
        self.safe_log("production_cleanup_started", reason=reason)
        quiesced = False
        authenticated_shutdown = False
        try:
            self.request_production_client_shutdown()
            quiesced = True
            authenticated_shutdown = True
        except Exception as error:
            self.safe_log("production_client_quiesce_failed", error=type(error).__name__)
            try:
                self.signal_exact_production_client()
                quiesced = True
            except Exception as fallback_error:
                self.safe_log("production_client_signal_failed",
                              error=type(fallback_error).__name__)

        try:
            pac_disabled = self.disable_exact_pac()
        except Exception:
            pac_disabled = False
        try:
            environment_cleared = self.clear_exact_environment()
        except Exception:
            environment_cleared = False
        # Require two consecutive configured dwell windows. Remove any exact
        # PAC reapply observed during that period, but never qualify a cleanup
        # that had to race another routing owner.
        pac_reapplied = False
        quiet_deadline = time.monotonic() + (2 * self.args.cleanup_dwell_seconds)
        hard_deadline = quiet_deadline + self.args.cleanup_dwell_seconds
        while True:
            try:
                intervened = False
                if self.exact_enabled_services():
                    pac_reapplied = True
                    pac_disabled = self.disable_exact_pac() and pac_disabled
                    intervened = True
                if not self.bound_pac_services_disabled():
                    # Never mutate a foreign PAC that replaced WCF on a bound
                    # service, but do not claim that cleanup made routing safe.
                    pac_disabled = False
                if not self.manual_proxies_disabled(self.bound_pac_services or ()):
                    pac_disabled = False
                if not self.exact_environment_absent():
                    environment_cleared = self.clear_exact_environment() and environment_cleared
                    intervened = True
                if not self.production_launch_agent_absent():
                    self.quiesce_exact_production_launch_agent()
                    intervened = True
                require(not self.production_client_still_exact(),
                        "production client remained active during cleanup dwell")
                if intervened:
                    quiet_deadline = time.monotonic() + (2 * self.args.cleanup_dwell_seconds)
            except Exception:
                pac_disabled = False
                environment_cleared = False
            now = time.monotonic()
            if now >= quiet_deadline:
                break
            if now >= hard_deadline:
                pac_disabled = False
                environment_cleared = False
                break
            time.sleep(min(self.args.poll_seconds, max(0.01, quiet_deadline - now)))

        try:
            final_safe = (
                not self.exact_enabled_services()
                and self.bound_pac_services_disabled()
                and self.manual_proxies_disabled(self.bound_pac_services or ())
                and self.exact_environment_absent()
                and self.production_launch_agent_absent()
                and not self.production_client_still_exact()
            )
        except Exception:
            final_safe = False
        self.safe_log(
            "production_cleanup_verified",
            reason=reason,
            client_quiesced=quiesced,
            pac_disabled=pac_disabled,
            environment_cleared=environment_cleared,
            dwell_seconds=self.args.cleanup_dwell_seconds,
            final_safe=final_safe,
        )
        return (
            quiesced
            and pac_disabled
            and environment_cleared
            and final_safe
            and not pac_reapplied
            and not self.evidence_failed
            and (reason != "finish_requested" or authenticated_shutdown)
            and (reason != "finish_requested" or self.launch_agent_quiesce_count == 0)
        )

    def trip(self, reason: str) -> bool:
        # Cleanup retains its independent existing deadlines even when the
        # observation window has expired.
        self.safety_probe_deadline = None
        self.safe_log("watchdog_tripped", reason=reason)
        if self.args.mode == "production":
            safe = self.production_cleanup(reason)
            self.safe_log("watchdog_safe", reason=reason, production_cleanup_verified=safe)
            return safe
        # Remove the machine-wide route first so restoring the asynchronous
        # fixture policy cannot extend an unsafe PAC window beyond the bound.
        disabled = self.disable_exact_pac()
        environment_cleared = self.clear_exact_environment()
        restored = self.restore_fixture_safety()
        self.safe_log(
            "watchdog_safe",
            reason=reason,
            pac_disabled=disabled,
            environment_cleared=environment_cleared,
            fixture_restored=restored,
        )
        return disabled and environment_cleared and restored and not self.evidence_failed

    def safety_probe_window(self, probe_started: float, unsafe_since: float | None) -> tuple[float, float]:
        # Include all time since the last known-safe probe, including polling,
        # native inspection and a failed read. Starting at now-minus-poll would
        # silently discard slow inspection time from the safety deadline.
        anchor = unsafe_since if unsafe_since is not None else (
            self.last_safe_probe if self.safe_probe_count > 0 else probe_started
        )
        return anchor, max(0.0, self.args.timeout_seconds - (probe_started - anchor))

    def active_pac_operator_safety(self, remaining: float) -> str:
        require(bool(self.active_pac_urls), "active PAC safety proof has no bound URL")
        proof_deadline = time.monotonic() + min(1.0, remaining)
        for pac_url in self.active_pac_urls:
            budget = proof_deadline - time.monotonic()
            require(budget > 0, "active PAC safety proof deadline elapsed")
            pac = self.fetch_pac(budget, pac_url)
            budget = proof_deadline - time.monotonic()
            require(budget > 0, "active PAC safety proof deadline elapsed")
            safety = self.pac_operator_safety(pac, budget)
            if safety != "safe":
                return safety
        return "safe"

    def log_initial_routing_proof_failure(
        self, stage: str, error: Exception | None = None, safety: str = "",
    ) -> None:
        # Native errors can contain service names, endpoints, child command
        # lines or response data. Emit only fixed categories, never their text.
        category = "validation_failed"
        error_type = "none"
        if isinstance(error, WatchdogError):
            error_type = "WatchdogError"
            message = error.args[0] if len(error.args) == 1 and isinstance(error.args[0], str) else ""
            category = {
                "native PAC services changed during initial environment proof": "native_services_changed",
                "networksetup could not list services": "native_service_list_failed",
                "invalid network service list": "native_service_list_invalid",
                "networksetup returned no active services": "native_service_list_empty",
                "duplicate PAC URL field": "native_pac_state_invalid",
                "duplicate PAC enabled field": "native_pac_state_invalid",
                "invalid PAC enabled field": "native_pac_state_invalid",
                "incomplete PAC state": "native_pac_state_invalid",
                "invalid PAC URL": "native_pac_state_invalid",
                "PAC revision proof deadline elapsed": "revision_proof_deadline",
                "PAC revision body is not UTF-8": "invalid_pac_text",
                "active PAC safety proof has no bound URL": "no_bound_pac",
                "active PAC safety proof deadline elapsed": "pac_proof_deadline",
                "PAC read deadline elapsed": "pac_read_deadline",
                "PAC revision does not identify the served body": "pac_revision_mismatch",
                "dashboard PAC exceeded 64 KiB": "pac_body_too_large",
                "PAC read left the bound local endpoint": "pac_endpoint_mismatch",
            }.get(message, "validation_failed")
            if message.startswith("networksetup could not inspect "):
                category = "native_pac_inspection_failed"
            elif message.startswith("dashboard returned HTTP "):
                category = "unexpected_http_status"
        elif isinstance(error, subprocess.TimeoutExpired):
            error_type, category = "TimeoutExpired", "command_timeout"
        elif isinstance(error, urllib.error.URLError):
            error_type, category = "URLError", "transport_error"
        elif isinstance(error, OSError):
            error_type, category = "OSError", "os_error"
        elif isinstance(error, UnicodeError):
            error_type, category = "UnicodeError", "invalid_pac_text"
        elif error is not None:
            error_type = "other"
        elif safety:
            category = {"unsafe": "unsafe_pac", "unavailable": "pac_unavailable"}.get(safety, "unexpected_proof_result")
        self.safe_log(
            "initial_routing_proof_failed",
            stage=stage if stage in {"native_services", "pac_proof"} else "unknown",
            error_type=error_type,
            failure_category=category,
        )

    def run(self) -> int:
        unsafe_since: float | None = None
        unsafe_reason = ""
        started_fields: dict[str, object] = {
            "parent_pid": self.args.parent_pid,
            "probe_contract": self.probe_contract,
            "direct_host_families": list(DIRECT_HOST_FAMILIES),
        }
        if self.args.mode == "production":
            started_fields["mode"] = "production"
        self.log("watchdog_started", **started_fields)
        if self.args.mode == "production":
            try:
                self.bind_production_client()
            except Exception:
                return 70 if self.trip("client_identity_unproven") else 71
        while True:
            self.safety_probe_deadline = (
                (unsafe_since if unsafe_since is not None else self.last_safe_probe)
                + self.args.timeout_seconds if self.safe_probe_count > 0 else None
            )
            try:
                self.ensure_event_log_bound()
            except (OSError, WatchdogError):
                return 70 if self.trip("evidence_log_identity_lost") else 71
            if self.stop_reason:
                return 0 if self.trip(self.stop_reason) else 1
            if not self.parent_alive():
                return 0 if self.trip("parent_exited") else 1

            inspection_unavailable = False
            inspection_started = time.monotonic()
            try:
                exact_enabled = self.exact_enabled_services()
                initial_service_inventory = self.observed_network_services
            except (OSError, subprocess.TimeoutExpired, WatchdogError):
                if not self.observed_enabled or self.safe_probe_count == 0:
                    return 70 if self.trip("routing_inspection_unproven") else 71
                exact_enabled = ["inspection-unknown"]
                inspection_unavailable = True
            try:
                finish_requested = self.finish_requested()
            except (OSError, WatchdogError):
                return 70 if self.trip("invalid_finish_signal") else 71
            if finish_requested and self.args.mode == "production":
                if not self.observed_enabled or self.safe_probe_count == 0:
                    return 70 if self.trip("finish_before_routing") else 71
                if inspection_unavailable or not exact_enabled:
                    return 70 if self.trip("production_route_identity_lost") else 71
                try:
                    self.bind_or_validate_exact_services(exact_enabled)
                    self.require_production_owner_identity()
                except Exception:
                    return 70 if self.trip(self.production_identity_failure_reason(
                        unsafe_reason or "routing_inspection_unavailable")) else 71
                cleaned = self.production_cleanup("finish_requested")
                if not cleaned:
                    return 71
                self.log(
                    "watchdog_completed",
                    reason="production_finish_cleanup",
                    mode="production",
                    probe_contract=self.probe_contract,
                    safe_probe_count=self.safe_probe_count,
                    proxy_environment_probe_count=self.proxy_environment_probe_count,
                    production_cleanup_verified=True,
                )
                return 0
            if not exact_enabled:
                if self.args.mode == "production" and self.observed_enabled:
                    return 70 if self.trip("production_route_identity_lost") else 71
                # Fixture lifecycle tests deliberately stop routing while
                # launchd waits to restart the client. A complete native
                # inspection proving no owned PAC is enabled ends that outage;
                # dashboard availability is irrelevant while that route is off.
                # Never erase an overdue or failed inspection, and require a
                # fresh PAC evaluation as soon as the route returns.
                inactive_observed = time.monotonic()
                if self.safe_probe_count > 0:
                    _, remaining = self.safety_probe_window(inactive_observed, unsafe_since)
                    if remaining <= 0:
                        return 70 if self.trip((unsafe_reason or "routing_inspection_unavailable") + "_timeout") else 71
                    if unsafe_since is not None:
                        self.log("operator_safety_inactive", reason="exact_pac_no_longer_enabled")
                    unsafe_since = None
                    unsafe_reason = ""
                    self.last_safe_probe = inspection_started
                if finish_requested and self.observed_enabled:
                    self.log(
                        "watchdog_completed",
                        reason="exact_pac_no_longer_enabled",
                        probe_contract=self.probe_contract,
                        safe_probe_count=self.safe_probe_count,
                        proxy_environment_probe_count=self.proxy_environment_probe_count,
                    )
                    return 0
                if finish_requested:
                    return 70 if self.trip("finish_before_routing") else 71
                time.sleep(self.args.poll_seconds)
                continue
            if finish_requested:
                return 70 if self.trip("finish_while_pac_enabled") else 71

            self.observed_enabled = True
            probe_started = time.monotonic()
            interval_anchor, remaining = self.safety_probe_window(probe_started, unsafe_since)
            if remaining <= 0:
                return 70 if self.trip((unsafe_reason or "routing_inspection_unavailable") + "_timeout") else 71
            if self.args.mode == "production":
                try:
                    self.bind_or_validate_exact_services(exact_enabled)
                    self.require_production_owner_identity()
                except Exception:
                    return 70 if self.trip(self.production_identity_failure_reason(
                        unsafe_reason or "routing_inspection_unavailable")) else 71
            try:
                if inspection_unavailable:
                    raise WatchdogError("routing inspection unavailable")
                safety = self.active_pac_operator_safety(remaining)
                reason = "routing_inspection_unavailable" if safety == "unavailable" else ""
            except (OSError, urllib.error.URLError, subprocess.TimeoutExpired):
                safety = "unavailable"
                reason = "routing_inspection_unavailable" if inspection_unavailable else "dashboard_unavailable"
            except (UnicodeError, WatchdogError):
                if inspection_unavailable:
                    safety = "unavailable"
                    reason = "routing_inspection_unavailable"
                else:
                    safety = "unsafe"
                    reason = "unsafe_pac"

            if safety == "unsafe":
                # A PAC that was actually evaluated and routed any protected
                # family through the proxy gets no grace period. Remove the
                # exact machine-wide route before doing any fixture recovery.
                return 70 if self.trip("unsafe_pac") else 71
            if safety == "unavailable" and self.safe_probe_count == 0:
                return 70 if self.trip(reason + "_unproven") else 71
            if self.safe_probe_count > 0 and time.monotonic() - interval_anchor >= self.args.timeout_seconds:
                return 70 if self.trip((unsafe_reason or reason or "routing_inspection_unavailable") + "_timeout") else 71

            if self.args.mode == "production":
                try:
                    self.require_production_owner_identity()
                except Exception:
                    return 70 if self.trip(self.production_identity_failure_reason(
                        unsafe_reason or reason or "routing_inspection_unavailable")) else 71

            if safety == "safe":
                if self.args.mode == "production":
                    try:
                        self.require_production_owner_identity()
                        if self.proxy_environment_probe_count > 0:
                            self.exact_proxy_environment_values()
                    except Exception:
                        return 70 if self.trip(self.production_identity_failure_reason(
                            unsafe_reason or "routing_inspection_unavailable")) else 71
                # Fixture replacement/removal changes NO_PROXY after readiness;
                # PAC safety remains continuous, but startup identity is checked once.
                if self.proxy_environment_probe_count == 0:
                    try:
                        self.verify_proxy_environment()
                    except Exception as error:
                        # These validation errors contain fixed contract messages,
                        # never environment values or raw child output. Unexpected
                        # exceptions expose only their type (not paths/URLs/data).
                        self.safe_log(
                            "proxy_environment_failed",
                            error_type=type(error).__name__,
                            detail=str(error) if isinstance(error, WatchdogError)
                            else type(error).__name__,
                            **getattr(self, "proxy_environment_probe_stage", {}),
                        )
                        return 70 if self.trip("unsafe_proxy_environment") else 71
                    # The one-time environment proof can take longer than a
                    # polling interval. Establish a fresh native PAC proof before
                    # declaring readiness; never refresh the clock without proof.
                    proof_stage = "native_services"
                    try:
                        # Bound startup convergence, including native inspection.
                        # Every newly activated service must receive a fresh PAC
                        # proof, and readiness requires a stable final snapshot.
                        self.safety_probe_deadline = time.monotonic() + self.args.timeout_seconds
                        current = self.exact_enabled_services()
                        self.validate_initial_service_transition(exact_enabled, current, initial_service_inventory)
                        while True:
                            proof_stage = "pac_proof"
                            probe_started = time.monotonic()
                            remaining = self.safety_probe_deadline - probe_started
                            require(remaining > 0, "active PAC safety proof deadline elapsed")
                            proved_urls = tuple(self.active_pac_urls)
                            fresh_safety = self.active_pac_operator_safety(remaining)
                            if fresh_safety != "safe":
                                break
                            proof_stage = "native_services"
                            final = self.exact_enabled_services()
                            self.validate_initial_service_transition(current, final, initial_service_inventory)
                            require(time.monotonic() < self.safety_probe_deadline,
                                    "active PAC safety proof deadline elapsed")
                            if final == current and tuple(self.active_pac_urls) == proved_urls:
                                break
                            current = final
                    except (OSError, urllib.error.URLError) as error:
                        self.log_initial_routing_proof_failure(proof_stage, error)
                        return 70 if self.trip("dashboard_unavailable_unproven") else 71
                    except (UnicodeError, subprocess.TimeoutExpired, WatchdogError) as error:
                        self.log_initial_routing_proof_failure(proof_stage, error)
                        return 70 if self.trip("routing_inspection_unproven") else 71
                    finally:
                        self.safety_probe_deadline = None
                    if fresh_safety != "safe":
                        self.log_initial_routing_proof_failure(proof_stage, safety=fresh_safety)
                        return 70 if self.trip("unsafe_pac" if fresh_safety == "unsafe"
                                               else "dashboard_unavailable_unproven") else 71
                if self.args.mode == "production":
                    try:
                        self.require_production_owner_identity()
                    except Exception:
                        return 70 if self.trip(self.production_identity_failure_reason(
                            unsafe_reason or "routing_inspection_unavailable")) else 71
                if self.safe_probe_count > 0 and time.monotonic() - interval_anchor >= self.args.timeout_seconds:
                    return 70 if self.trip((unsafe_reason or "routing_inspection_unavailable") + "_timeout") else 71
                self.safe_probe_count += 1
                if unsafe_since is not None:
                    self.log(
                        "operator_safety_recovered",
                        probe_contract=self.probe_contract,
                        direct_host_families=list(DIRECT_HOST_FAMILIES),
                        **({"mode": "production"} if self.args.mode == "production" else {}),
                    )
                unsafe_since = None
                unsafe_reason = ""
                self.last_safe_probe = probe_started
                self.mark_ready()
            elif unsafe_since is None:
                unsafe_since = interval_anchor
                unsafe_reason = reason
                self.log(
                    "operator_safety_missing",
                    reason=reason,
                    interval_started_monotonic_seconds=round(unsafe_since, 6),
                    probe_started_monotonic_seconds=round(probe_started, 6),
                )

            now = time.monotonic()
            if unsafe_since is not None and now - unsafe_since >= self.args.timeout_seconds:
                return 70 if self.trip(unsafe_reason + "_timeout") else 71
            sleep_for = self.args.poll_seconds
            if unsafe_since is not None:
                sleep_for = min(sleep_for, self.args.timeout_seconds - (now - unsafe_since))
            time.sleep(max(0.01, sleep_for))


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument("--mode", choices=("fixture", "production"), default="fixture")
    parser.add_argument("--parent-pid", type=int, required=True)
    parser.add_argument("--dashboard-url", required=True)
    parser.add_argument("--gateway-url", default="")
    parser.add_argument("--pac-url", required=True)
    parser.add_argument("--proxy-url", required=True)
    parser.add_argument("--node-ca-path", required=True)
    parser.add_argument("--event-log", required=True)
    parser.add_argument("--ready-file", required=True)
    parser.add_argument("--finish-file", required=True)
    parser.add_argument("--timeout-seconds", type=float, default=20.0)
    parser.add_argument("--poll-seconds", type=float, default=1.0)
    parser.add_argument("--cleanup-dwell-seconds", type=float, default=3.0)
    parser.add_argument("--client-stop-seconds", type=float, default=10.0)
    parser.add_argument("--client-kind", choices=("foreground",), default="foreground")
    parser.add_argument("--client-pid", type=int, default=0)
    parser.add_argument("--client-executable", default="")
    parser.add_argument("--expected-client-version", default="")
    parser.add_argument("--launch-agent-plist", default="")
    parser.add_argument("--networksetup", default="/usr/sbin/networksetup")
    parser.add_argument("--launchctl", default="/bin/launchctl")
    parser.add_argument("--sudo", default="/usr/bin/sudo")
    parser.add_argument("--node", default="node")
    parser.add_argument("--ps", default="/bin/ps")
    parser.add_argument("--lsof", default="/usr/sbin/lsof")
    parser.add_argument("--proxy-env-probe", required=True)
    parser.add_argument("--proxy-env-probe-url", action="append", default=[])
    args = parser.parse_args()
    args.test_tools = os.environ.get("WCF_WATCHDOG_TEST_TOOLS") == "1"
    canonical_home = Path(pwd.getpwuid(os.geteuid()).pw_dir)
    args.production_home = (
        Path.home() if args.mode == "production" and args.test_tools else canonical_home
    )
    require(args.parent_pid > 1, "parent PID is invalid")
    require(loopback_http_base(args.dashboard_url), "dashboard URL must be an explicit loopback HTTP origin")
    if args.mode == "fixture":
        require(loopback_http_base(args.gateway_url),
                "gateway URL must be an explicit loopback HTTP origin")
    else:
        require(args.gateway_url == "",
                "production watchdog does not accept a fixture gateway URL")
    require(loopback_http_base(args.proxy_url), "proxy URL must be an explicit loopback HTTP endpoint")
    node_ca = Path(args.node_ca_path)
    require(node_ca.is_absolute() and node_ca.name == "wfca.crt",
            "Node CA path must be an absolute WCF CA certificate path")
    require(0.0 < args.timeout_seconds <= 20.0, "timeout must be in (0, 20] seconds")
    require(0.0 < args.poll_seconds <= min(1.0, args.timeout_seconds), "poll interval is invalid")
    require(0.1 <= args.cleanup_dwell_seconds <= 10.0,
            "cleanup dwell must be in [0.1, 10] seconds")
    require(1.0 <= args.client_stop_seconds <= 15.0,
            "client stop bound must be in [1, 15] seconds")
    for name in ("networksetup", "launchctl", "sudo", "node", "ps", "lsof", "proxy_env_probe"):
        value = getattr(args, name)
        require(os.path.isabs(value), f"{name} command must be absolute")
    require(Path(args.proxy_env_probe).is_file() and os.access(args.proxy_env_probe, os.X_OK),
            "proxy environment probe must be an executable regular file")
    if args.mode == "fixture":
        require(len(args.proxy_env_probe_url) == len(DIRECT_HOST_FAMILIES),
                "exactly four proxy environment probe URLs are required")
        probe_families = []
        for raw in args.proxy_env_probe_url:
            parsed = urllib.parse.urlsplit(raw)
            require(parsed.scheme == "http" and parsed.hostname and parsed.port in (None, 80) and
                    parsed.username is None and parsed.password is None and
                    parsed.path.startswith("/wcf-operator-no-proxy/") and
                    not parsed.query and not parsed.fragment,
                    "proxy environment probe URL is outside the bounded HTTP fixture")
            matches = [family for family in DIRECT_HOST_FAMILIES
                       if parsed.hostname.lower().endswith("." + family)]
            require(len(matches) == 1 and matches[0] not in probe_families,
                    "proxy environment probe URL has a duplicate/foreign family")
            probe_families.append(matches[0])
        require(set(probe_families) == set(DIRECT_HOST_FAMILIES),
                "proxy environment probes do not cover all four families")
    else:
        if not args.test_tools:
            for name, expected in PRODUCTION_SYSTEM_TOOLS.items():
                require(getattr(args, name) == expected,
                        f"production {name} must use the canonical Apple path")
        require(tuple(args.proxy_env_probe_url) == PRODUCTION_PROXY_ENV_PROBE_URLS,
                "production proxy probes must be the exact ordered public endpoint set")
        require(args.client_pid > 1 and args.client_pid not in {os.getpid(), args.parent_pid},
                "production foreground client PID is invalid")
        require(args.client_executable and os.path.isabs(args.client_executable),
                "production client executable must be absolute")
        require(os.path.realpath(args.client_executable) == args.client_executable,
                "production client executable must be a canonical non-symlink path")
        require(
            isinstance(args.expected_client_version, str)
            and 0 < len(args.expected_client_version) <= 64
            and all(0x21 <= ord(char) <= 0x7E for char in args.expected_client_version),
            "expected production client version is invalid",
        )
        expected_plist = args.production_home / "Library" / "LaunchAgents" / (
            PRODUCTION_LAUNCH_AGENT + ".plist"
        )
        require(args.launch_agent_plist == str(expected_plist),
                "production LaunchAgent plist must be the current user's reserved path")
        require(os.path.realpath(args.launch_agent_plist) == args.launch_agent_plist,
                "production LaunchAgent plist path must be canonical")
    event_path = Path(args.event_log)
    require(not event_path.exists(), "event log already exists")
    require(not Path(args.ready_file).exists(), "ready file already exists")
    require(not Path(args.finish_file).exists(), "finish file already exists")
    require(
        len({os.path.abspath(args.event_log), os.path.abspath(args.ready_file), os.path.abspath(args.finish_file)}) == 3,
        "watchdog state paths must be distinct",
    )
    event_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    return args


def main() -> int:
    watchdog: RoutingWatchdog | None = None
    try:
        args = parse_args()
        watchdog = RoutingWatchdog(args)
        def stop(_signal: int, _frame: object) -> None:
            watchdog.stop_reason = "parent_cleanup"
        signal.signal(signal.SIGTERM, stop)
        signal.signal(signal.SIGINT, stop)
        return watchdog.run()
    except Exception as error:
        emergency_status = 1
        if watchdog is not None:
            try:
                if watchdog.args.mode == "production" and watchdog.client_start_identity is not None:
                    watchdog.production_cleanup("watchdog_internal_error")
                    emergency_status = 71
                elif watchdog.observed_enabled:
                    watchdog.trip("watchdog_internal_error")
            except Exception:
                emergency_status = 71 if watchdog.args.mode == "production" else 1
        print(f"macos-routing-watchdog: {error}", file=sys.stderr)
        return emergency_status
    finally:
        if watchdog is not None:
            try:
                watchdog.close_event_log()
            except OSError:
                pass


if __name__ == "__main__":
    raise SystemExit(main())
