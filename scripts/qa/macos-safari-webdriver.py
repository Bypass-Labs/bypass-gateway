#!/usr/bin/env python3
"""Qualify shipping Safari through the installed macOS client's PAC and CA.

This phase is intentionally separate from the deterministic native smoke result.
It never enables Remote Automation or changes Safari settings.  A disposable,
active GUI login session must be provisioned with ``safaridriver --enable``
before the phase starts.  The implementation speaks the W3C WebDriver protocol
directly so the release gate does not depend on Selenium or a downloaded browser.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import http.client
import json
import os
import platform
import plistlib
import re
import secrets
import signal
import ssl
import stat
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from pathlib import Path
from typing import Any


MAX_JSON_BYTES = 4 * 1024 * 1024
MAX_DRIVER_BYTES = 1024 * 1024
MAX_COMMAND_BYTES = 128 * 1024
VERSION_PATTERN = re.compile(r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$")
COMMIT_PATTERN = re.compile(r"^[0-9a-f]{40}$")
FINGERPRINT_PATTERN = re.compile(r"^[0-9a-f]{64}$")
REQUEST_PATH_PATTERN = re.compile(r"^/safari-browser-smoke/[0-9a-f]{24}$")
SAFARI_APP = Path("/Applications/Safari.app")
SAFARI_DRIVER = Path("/usr/bin/safaridriver")
SYSTEM_KEYCHAIN = Path("/Library/Keychains/System.keychain")


class SafariQualificationError(RuntimeError):
    """Raised when the real-Safari gate cannot prove every required property."""


def reject_duplicate_fields(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise SafariQualificationError(f"duplicate JSON field: {key}")
        result[key] = value
    return result


def reject_json_constant(value: str) -> Any:
    raise SafariQualificationError(f"invalid JSON constant: {value}")


def regular_file(path: Path, label: str, *, private: bool = False) -> os.stat_result:
    try:
        metadata = path.lstat()
    except OSError as error:
        raise SafariQualificationError(f"{label} is unavailable: {path}: {error}") from error
    if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISREG(metadata.st_mode):
        raise SafariQualificationError(f"{label} must be a regular non-symlink file: {path}")
    if private and (metadata.st_uid != os.getuid() or stat.S_IMODE(metadata.st_mode) & 0o077):
        raise SafariQualificationError(f"{label} must be private and owned by the current user")
    return metadata


def read_bounded(path: Path, label: str, maximum: int, *, private: bool = False) -> bytes:
    metadata = regular_file(path, label, private=private)
    if metadata.st_size > maximum:
        raise SafariQualificationError(f"{label} exceeds {maximum} bytes")
    try:
        return path.read_bytes()
    except OSError as error:
        raise SafariQualificationError(f"read {label}: {error}") from error


def decode_json(payload: bytes, label: str) -> Any:
    try:
        return json.loads(
            payload.decode("utf-8"),
            object_pairs_hook=reject_duplicate_fields,
            parse_constant=reject_json_constant,
        )
    except SafariQualificationError:
        raise
    except (UnicodeError, json.JSONDecodeError) as error:
        raise SafariQualificationError(f"{label} is invalid JSON: {error}") from error


def read_json(path: Path, label: str, *, private: bool = False) -> Any:
    return decode_json(read_bounded(path, label, MAX_JSON_BYTES, private=private), label)


def write_exclusive_json(path: Path, payload: dict[str, Any]) -> None:
    if path.exists() or path.is_symlink():
        raise SafariQualificationError(f"refuse to overwrite Safari evidence: {path}")
    parent = path.parent
    parent_metadata = parent.lstat()
    if stat.S_ISLNK(parent_metadata.st_mode) or not stat.S_ISDIR(parent_metadata.st_mode):
        raise SafariQualificationError("Safari evidence parent must be a real directory")
    encoded = (json.dumps(payload, indent=2, sort_keys=True) + "\n").encode("utf-8")
    descriptor = os.open(
        path,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
        0o600,
    )
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(encoded)
            stream.flush()
            os.fsync(stream.fileno())
    except BaseException:
        try:
            path.unlink()
        except OSError:
            pass
        raise


def run_command(
    arguments: list[str], label: str, *, timeout: float = 15, allow_status: tuple[int, ...] = (0,)
) -> subprocess.CompletedProcess[bytes]:
    try:
        completed = subprocess.run(
            arguments,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise SafariQualificationError(f"{label} failed to run within {timeout:g}s: {error}") from error
    if len(completed.stdout) > MAX_COMMAND_BYTES:
        raise SafariQualificationError(f"{label} exceeded the bounded output limit")
    if completed.returncode not in allow_status:
        detail = completed.stdout.decode("utf-8", errors="replace").strip()[:1024]
        raise SafariQualificationError(
            f"{label} exited with status {completed.returncode}: {detail or 'no diagnostic output'}"
        )
    return completed


def parse_network_field(output: str, field: str) -> str:
    values = [line.split(":", 1)[1].strip() for line in output.splitlines() if line.startswith(field + ":")]
    if len(values) != 1:
        raise SafariQualificationError(f"networksetup returned an invalid {field} field")
    return values[0]


class BoundPACRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise SafariQualificationError("bound PAC endpoint attempted a redirect")


def validate_pac_revision(url: str, pac_url: str) -> None:
    if url == pac_url:
        return
    version = re.fullmatch(re.escape(pac_url) + r"\?v=([0-9a-f]{64})", url)
    if version is None:
        raise SafariQualificationError("system PAC does not match the exact bound endpoint")
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), BoundPACRedirectHandler())
    try:
        with opener.open(url, timeout=5) as response:
            if response.status != 200:
                raise SafariQualificationError("versioned PAC endpoint is unavailable")
            body = response.read(65537)
    except (OSError, urllib.error.URLError) as error:
        raise SafariQualificationError("versioned PAC body could not be verified") from error
    if len(body) > 65536 or hashlib.sha256(body).hexdigest() != version.group(1):
        raise SafariQualificationError("system PAC revision does not identify its exact body")


def validate_system_pac(pac_url: str, active_pac_url: str | None = None) -> tuple[list[str], str]:
    listing = run_command(
        ["/usr/sbin/networksetup", "-listallnetworkservices"], "network service discovery"
    ).stdout.decode("utf-8", errors="strict")
    services = []
    for raw in listing.splitlines():
        value = raw.strip()
        if not value or value.startswith("An asterisk") or value.startswith("*"):
            continue
        services.append(value)
    if not services or len(services) != len(set(services)):
        raise SafariQualificationError("networksetup returned an invalid active service set")
    for service in services:
        auto = run_command(
            ["/usr/sbin/networksetup", "-getautoproxyurl", service],
            f"PAC inspection for {service}",
        ).stdout.decode("utf-8", errors="strict")
        url = parse_network_field(auto, "URL")
        enabled = parse_network_field(auto, "Enabled")
        if enabled != "Yes" or (active_pac_url is not None and url != active_pac_url):
            raise SafariQualificationError(f"network service {service!r} lacks the exact enabled WCF PAC")
        if active_pac_url is None:
            active_pac_url = url
        for command, label in (
            ("-getwebproxy", "HTTP proxy"),
            ("-getsecurewebproxy", "HTTPS proxy"),
            ("-getsocksfirewallproxy", "SOCKS proxy"),
        ):
            state = run_command(
                ["/usr/sbin/networksetup", command, service], f"{label} inspection for {service}"
            ).stdout.decode("utf-8", errors="strict")
            if parse_network_field(state, "Enabled") != "No":
                raise SafariQualificationError(f"network service {service!r} has an enabled {label}")
    validate_pac_revision(active_pac_url, pac_url)
    return services, active_pac_url


def normalize_fingerprints(output: bytes) -> set[str]:
    return {
        match.decode("ascii").lower()
        for match in re.findall(rb"(?i)(?<![0-9a-f])[0-9a-f]{64}(?![0-9a-f])", output)
    }


def validate_login_keychain_trust(ownership_path: Path, ca_cert_path: Path) -> str:
    ownership = read_json(ownership_path, "CA trust ownership", private=True)
    if not isinstance(ownership, dict):
        raise SafariQualificationError("CA trust ownership must be a JSON object")
    identity = ownership.get("identity")
    if not isinstance(identity, dict):
        raise SafariQualificationError("CA trust ownership identity is missing")
    fingerprint = str(identity.get("sha256", "")).lower()
    if (
        ownership.get("schema_version") != 1
        or ownership.get("owner_uid") != os.getuid()
        or ownership.get("phase") != "active"
        or ownership.get("store") != "login"
        or identity.get("schema_version") != 1
        or not FINGERPRINT_PATTERN.fullmatch(fingerprint)
    ):
        raise SafariQualificationError("CA trust ownership is not an active login-Keychain record")
    keychain = ownership.get("keychain")
    if not isinstance(keychain, str) or not os.path.isabs(keychain) or os.path.normpath(keychain) != keychain:
        raise SafariQualificationError("CA trust ownership keychain path is invalid")

    default_output = run_command(
        ["/usr/bin/security", "default-keychain", "-d", "user"], "default Keychain inspection"
    ).stdout.decode("utf-8", errors="strict")
    default_keychain = default_output.strip().strip('"')
    if not os.path.isabs(default_keychain):
        if os.path.basename(default_keychain) != default_keychain or not default_keychain:
            raise SafariQualificationError("default login Keychain returned an unsafe relative path")
        default_keychain = os.path.join(
            os.path.expanduser("~"), "Library", "Keychains", default_keychain
        )
    if os.path.normpath(default_keychain) != keychain:
        raise SafariQualificationError("CA ownership does not name the current default login Keychain")

    # The CA certificate is public product material (0644); only its private key
    # and the durable ownership record are required to be private.
    pem = read_bounded(ca_cert_path, "WCF CA certificate", 1024 * 1024)
    try:
        der_bytes = ssl.PEM_cert_to_DER_cert(pem.decode("ascii"))
        owned_der = base64.b64decode(str(ownership.get("certificate_der", "")), validate=True)
    except (UnicodeError, ValueError) as error:
        raise SafariQualificationError(f"WCF CA certificate evidence is invalid: {error}") from error
    if der_bytes != owned_der or hashlib.sha256(der_bytes).hexdigest() != fingerprint:
        raise SafariQualificationError("WCF CA certificate differs from durable trust ownership")

    login_presence = run_command(
        [
            "/usr/bin/security",
            "find-certificate",
            "-a",
            "-Z",
            "-c",
            "WebCook Firewall CA",
            keychain,
        ],
        "login-Keychain certificate inspection",
    ).stdout
    if fingerprint not in normalize_fingerprints(login_presence):
        raise SafariQualificationError("the owned WCF CA is absent from the default login Keychain")
    system_presence = run_command(
        [
            "/usr/bin/security",
            "find-certificate",
            "-a",
            "-Z",
            "-c",
            "WebCook Firewall CA",
            str(SYSTEM_KEYCHAIN),
        ],
        "System Keychain certificate inspection",
    ).stdout
    if fingerprint in normalize_fingerprints(system_presence):
        raise SafariQualificationError("the WCF CA unexpectedly exists in the System Keychain")
    run_command(
        [
            "/usr/bin/security",
            "verify-cert",
            "-q",
            "-L",
            "-l",
            "-p",
            "basic",
            "-c",
            str(ca_cert_path),
            "-N",
            "-k",
            keychain,
        ],
        "native WCF CA trust evaluation",
    )
    return fingerprint


def direct_json(url: str, label: str, *, timeout: float = 5) -> Any:
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme != "http" or parsed.hostname not in ("127.0.0.1", "localhost"):
        raise SafariQualificationError(f"{label} URL must be loopback HTTP")
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    request = urllib.request.Request(url, headers={"Accept": "application/json"})
    try:
        with opener.open(request, timeout=timeout) as response:
            length = response.headers.get("Content-Length")
            if length is not None and int(length) > MAX_JSON_BYTES:
                raise SafariQualificationError(f"{label} response exceeds the bounded limit")
            payload = response.read(MAX_JSON_BYTES + 1)
    except (OSError, ValueError, urllib.error.URLError) as error:
        raise SafariQualificationError(f"read {label}: {error}") from error
    if len(payload) > MAX_JSON_BYTES:
        raise SafariQualificationError(f"{label} response exceeds the bounded limit")
    return decode_json(payload, label)


class WebDriverClient:
    def __init__(self, port: int):
        self.port = port

    def request(self, method: str, path: str, payload: Any | None = None, *, timeout: float = 20) -> Any:
        body = None if payload is None else json.dumps(payload, separators=(",", ":")).encode("utf-8")
        headers = {"Accept": "application/json"}
        if body is not None:
            headers["Content-Type"] = "application/json; charset=utf-8"
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=timeout)
        try:
            connection.request(method, path, body=body, headers=headers)
            response = connection.getresponse()
            response_body = response.read(MAX_DRIVER_BYTES + 1)
        except OSError as error:
            raise SafariQualificationError(f"WebDriver {method} {path} failed: {error}") from error
        finally:
            connection.close()
        if len(response_body) > MAX_DRIVER_BYTES:
            raise SafariQualificationError("WebDriver response exceeded the bounded limit")
        decoded = decode_json(response_body, "WebDriver response")
        if response.status < 200 or response.status >= 300:
            message = ""
            if isinstance(decoded, dict) and isinstance(decoded.get("value"), dict):
                message = str(decoded["value"].get("message", ""))[:1024]
            raise SafariQualificationError(
                f"WebDriver {method} {path} returned HTTP {response.status}: {message or 'request failed'}"
            )
        if not isinstance(decoded, dict) or "value" not in decoded:
            raise SafariQualificationError("WebDriver response lacks a value field")
        return decoded["value"]


def shipping_safari_processes() -> dict[int, str]:
    completed = run_command(
        ["/usr/bin/pgrep", "-x", "Safari"], "Safari process inspection", allow_status=(0, 1)
    )
    if completed.returncode == 1:
        return {}
    pids = []
    for raw in completed.stdout.decode("ascii", errors="strict").splitlines():
        if raw.strip().isdigit():
            pids.append(int(raw.strip()))
    processes: dict[int, str] = {}
    for pid in pids:
        completed = run_command(
            ["/bin/ps", "-ww", "-p", str(pid), "-o", "command="],
            f"Safari process {pid} inspection",
            allow_status=(0, 1),
        )
        if completed.returncode == 1:
            continue
        command = completed.stdout.decode("utf-8", errors="strict").strip()
        processes[pid] = command
    return processes


def validate_shipping_safari_process(processes: dict[int, str]) -> int:
    matching = shipping_safari_pids(processes)
    if len(matching) != 1 or len(processes) != 1:
        raise SafariQualificationError("WebDriver did not launch exactly one shipping Safari process")
    return next(iter(matching))


def shipping_safari_pids(processes: dict[int, str]) -> set[int]:
    expected = (SAFARI_APP / "Contents" / "MacOS" / "Safari").resolve(strict=True)
    matching: set[int] = set()
    for pid, command in processes.items():
        executable = command.split(" ", 1)[0]
        try:
            actual = Path(executable).resolve(strict=True)
        except OSError:
            continue
        if actual == expected:
            matching.add(pid)
    return matching


def terminate_processes(pids: set[int]) -> None:
    for pid in sorted(pids):
        try:
            os.kill(pid, signal.SIGTERM)
        except (OSError, ProcessLookupError):
            pass


def start_webdriver(port: int) -> subprocess.Popen[bytes]:
    environment = os.environ.copy()
    for name in (
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "http_proxy",
        "https_proxy",
        "ALL_PROXY",
        "all_proxy",
        "NO_PROXY",
        "no_proxy",
        "NODE_EXTRA_CA_CERTS",
        "REQUESTS_CA_BUNDLE",
        "SSL_CERT_FILE",
        "CURL_CA_BUNDLE",
        "GIT_SSL_CAINFO",
        "AWS_CA_BUNDLE",
    ):
        environment.pop(name, None)
    try:
        return subprocess.Popen(
            [str(SAFARI_DRIVER), "--port", str(port)],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.STDOUT,
            env=environment,
        )
    except OSError as error:
        raise SafariQualificationError(f"start shipping safaridriver: {error}") from error


def stop_webdriver(process: subprocess.Popen[bytes]) -> None:
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)


def wait_driver_ready(client: WebDriverClient, process: subprocess.Popen[bytes], timeout: float) -> None:
    deadline = time.monotonic() + timeout
    last_error = ""
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise SafariQualificationError(f"safaridriver exited before readiness with status {process.returncode}")
        try:
            value = client.request("GET", "/status", timeout=2)
            if isinstance(value, dict) and value.get("ready") is True:
                return
            last_error = "driver reported not ready"
        except SafariQualificationError as error:
            last_error = str(error)
        time.sleep(0.1)
    raise SafariQualificationError(f"safaridriver readiness timed out: {last_error}")


def session_identity(value: Any, expected_safari_version: str) -> tuple[str, dict[str, Any]]:
    if not isinstance(value, dict):
        raise SafariQualificationError("new-session response is not an object")
    session_id = value.get("sessionId")
    capabilities = value.get("capabilities")
    if not isinstance(session_id, str) or not re.fullmatch(r"[A-Za-z0-9-]{8,128}", session_id):
        raise SafariQualificationError("new-session response has an invalid session ID")
    if not isinstance(capabilities, dict):
        raise SafariQualificationError("new-session response lacks capabilities")
    if str(capabilities.get("browserName", "")).lower() != "safari":
        raise SafariQualificationError("WebDriver session is not shipping Safari")
    if capabilities.get("browserVersion") != expected_safari_version:
        raise SafariQualificationError("WebDriver Safari version differs from the installed application")
    if str(capabilities.get("platformName", "")).lower() not in ("mac", "macos"):
        raise SafariQualificationError("WebDriver session is not on macOS")
    if capabilities.get("acceptInsecureCerts") is not False:
        raise SafariQualificationError("Safari WebDriver did not preserve strict TLS verification")
    return session_id, capabilities


def count_path_hits(path: Path, request_path: str) -> int:
    payload = read_bounded(path, "upstream hit log", MAX_JSON_BYTES)
    count = 0
    for line_number, raw in enumerate(payload.splitlines(), 1):
        if not raw:
            continue
        row = decode_json(raw, f"upstream hit log line {line_number}")
        if not isinstance(row, dict):
            raise SafariQualificationError("upstream hit log row is not an object")
        if row.get("path") == request_path:
            count += 1
    return count


def verify_activity(
    rows: Any,
    report: Any,
    *,
    request_path: str,
    before_ids: set[str],
    device_id: str,
    expected_version: str,
    bundle: dict[str, Any],
) -> dict[str, Any] | None:
    if not isinstance(rows, list) or not isinstance(report, dict):
        raise SafariQualificationError("Activity endpoints returned invalid shapes")
    matches = [
        row
        for row in rows
        if isinstance(row, dict)
        and row.get("request_id") not in before_ids
        and row.get("host") == "claude.ai"
        and row.get("path") == request_path
    ]
    if len(matches) > 1:
        raise SafariQualificationError("Safari produced duplicate local Activity records")
    if not matches:
        return None
    local = matches[0]
    request_id = local.get("request_id")
    try:
        uuid.UUID(str(request_id))
    except ValueError as error:
        raise SafariQualificationError("Safari Activity has an invalid request ID") from error
    events = report.get("usage_events")
    if not isinstance(events, list):
        raise SafariQualificationError("gateway report lacks usage events")
    gateway_matches = [event for event in events if isinstance(event, dict) and event.get("request_id") == request_id]
    if len(gateway_matches) > 1:
        raise SafariQualificationError("Safari produced duplicate gateway Activity records")
    if not gateway_matches:
        return None
    gateway = gateway_matches[0]
    proof = bundle.get("evidence_proof")
    if not isinstance(proof, dict) or not all(proof.get(field) for field in ("version", "key_id", "signature")):
        raise SafariQualificationError("active policy lacks signed evidence proof")
    application = bundle.get("application_policy")
    if not isinstance(application, dict) or not application.get("version"):
        raise SafariQualificationError("active policy lacks application policy identity")
    expected_application = {
        "application_policy_version": application["version"],
        "application_id": "claude",
        "application_intent": "inherit",
        "application_disposition": "monitor",
        "application_reason": "application_monitor_only",
    }
    expected_local = {
        "method": "GET",
        "status_code": 200,
        "action": "direct",
        "provider": "Claude",
        "verdict": "observe",
        "policy_version": bundle.get("policy_version"),
        "bundle_version": bundle.get("bundle_version"),
        "matched_rules": ["application-policy"],
        "rule_outcomes": [],
        **expected_application,
    }
    for field, expected in expected_local.items():
        if local.get(field) != expected:
            raise SafariQualificationError(f"Safari local Activity {field} differs from policy")
    if not str(local.get("full_url", "")).startswith("https://claude.ai" + request_path):
        raise SafariQualificationError("Safari local Activity did not preserve the controlled HTTPS URL")
    if gateway.get("usage_schema_version") != 2 or gateway.get("source") != "macos":
        raise SafariQualificationError("Safari gateway Activity has the wrong schema or source")
    if gateway.get("version") != expected_version or gateway.get("device_id") != device_id:
        raise SafariQualificationError("Safari gateway Activity has the wrong client identity")
    for field in (
        "host",
        "path",
        "status_code",
        "provider",
        "verdict",
        "policy_version",
        "bundle_version",
        "matched_rules",
        "rule_outcomes",
        *expected_application.keys(),
    ):
        if gateway.get(field) != local.get(field):
            raise SafariQualificationError(f"Safari gateway Activity {field} differs from local Activity")
    if gateway.get("evidence_proof") != proof:
        raise SafariQualificationError("Safari gateway Activity lacks the active signed evidence proof")
    if gateway.get("user_prompt", "") or gateway.get("ai_response", ""):
        raise SafariQualificationError("Safari gateway Activity retained protected content")
    return {
        "request_id": str(request_id),
        "policy_version": str(local["policy_version"]),
        "bundle_version": str(local["bundle_version"]),
        "provider": "Claude",
        "verdict": "observe",
    }


def safari_versions() -> tuple[str, str]:
    info_path = SAFARI_APP / "Contents" / "Info.plist"
    payload = read_bounded(info_path, "Safari Info.plist", 1024 * 1024)
    try:
        info = plistlib.loads(payload)
    except plistlib.InvalidFileException as error:
        raise SafariQualificationError(f"Safari Info.plist is invalid: {error}") from error
    version = info.get("CFBundleShortVersionString")
    build = info.get("CFBundleVersion")
    if not isinstance(version, str) or not version or not isinstance(build, str) or not build:
        raise SafariQualificationError("Safari Info.plist lacks version identity")
    return version, build


def preflight(args: argparse.Namespace) -> tuple[str, str, list[str], str, str, dict[str, Any], str]:
    if os.environ.get("WCF_MACOS_SAFARI_WEBDRIVER") != "1":
        raise SafariQualificationError(
            "refusing to launch Safari without WCF_MACOS_SAFARI_WEBDRIVER=1"
        )
    if sys.platform != "darwin" or platform.system() != "Darwin":
        raise SafariQualificationError("the shipping-Safari gate requires macOS")
    if os.geteuid() == 0:
        raise SafariQualificationError("run the shipping-Safari gate as the signed-in user, never root")
    if not COMMIT_PATTERN.fullmatch(args.expected_build) or not COMMIT_PATTERN.fullmatch(args.source_commit):
        raise SafariQualificationError("build and source identities must be full lowercase Git commits")
    if args.expected_build != args.source_commit:
        raise SafariQualificationError("expected build and source commit differ")
    if not VERSION_PATTERN.fullmatch(args.expected_version):
        raise SafariQualificationError("expected version must be strict X.Y.Z")
    if args.driver_port < 1024 or args.driver_port > 65535:
        raise SafariQualificationError("driver port must be between 1024 and 65535")
    if SAFARI_DRIVER.resolve(strict=True) != Path("/usr/bin/safaridriver").resolve(strict=True):
        raise SafariQualificationError("shipping safaridriver identity is invalid")
    if shipping_safari_processes():
        raise SafariQualificationError("shipping Safari must be closed before qualification")
    console_uid = os.stat("/dev/console").st_uid
    if console_uid != os.getuid():
        raise SafariQualificationError("the current user does not own the active macOS console")
    run_command(
        ["/bin/launchctl", "print", f"gui/{os.getuid()}"], "active GUI launchd-domain inspection"
    )
    package = Path(args.package)
    regular_file(package, "exact macOS package")
    package_sha256 = hashlib.sha256(package.read_bytes()).hexdigest()
    services, active_pac_url = validate_system_pac(args.pac_url)
    ca_fingerprint = validate_login_keychain_trust(Path(args.ca_ownership), Path(args.ca_cert))
    config = read_json(Path(args.client_config), "client configuration", private=True)
    policy_cache = read_json(Path(args.policy_cache), "policy cache", private=True)
    if not isinstance(config, dict) or not isinstance(config.get("device_id"), str):
        raise SafariQualificationError("client configuration lacks a device identity")
    if not isinstance(policy_cache, dict) or not isinstance(policy_cache.get("bundle"), dict):
        raise SafariQualificationError("policy cache lacks an active bundle")
    safari_version, safari_build = safari_versions()
    return package_sha256, ca_fingerprint, services, active_pac_url, config["device_id"], policy_cache["bundle"], safari_version + "|" + safari_build


def qualify(args: argparse.Namespace) -> dict[str, Any]:
    (
        package_sha256,
        ca_fingerprint,
        services,
        active_pac_url,
        device_id,
        bundle,
        safari_identity,
    ) = preflight(args)
    safari_version, safari_build = safari_identity.split("|", 1)
    request_path = "/safari-browser-smoke/" + secrets.token_hex(12)
    if not REQUEST_PATH_PATTERN.fullmatch(request_path):
        raise SafariQualificationError("generated Safari request path is invalid")
    target_url = "https://claude.ai" + request_path
    before_rows = direct_json(args.dashboard_url.rstrip("/") + "/api/requests", "local Activity")
    if not isinstance(before_rows, list):
        raise SafariQualificationError("local Activity endpoint did not return a list")
    before_ids = {
        row.get("request_id")
        for row in before_rows
        if isinstance(row, dict) and isinstance(row.get("request_id"), str)
    }
    upstream_path = Path(args.upstream_hits)
    if count_path_hits(upstream_path, request_path) != 0:
        raise SafariQualificationError("Safari request path already exists in upstream evidence")

    driver = start_webdriver(args.driver_port)
    client = WebDriverClient(args.driver_port)
    session_id = ""
    cleanup_error: BaseException | None = None
    try:
        wait_driver_ready(client, driver, 10)
        value = client.request(
            "POST",
            "/session",
            {
                "capabilities": {
                    "alwaysMatch": {
                        "browserName": "Safari",
                        "browserVersion": safari_version,
                        "platformName": "macOS",
                        "acceptInsecureCerts": False,
                    }
                }
            },
            timeout=30,
        )
        session_id, _capabilities = session_identity(value, safari_version)
        validate_shipping_safari_process(shipping_safari_processes())
        client.request(
            "POST",
            f"/session/{session_id}/timeouts",
            {"script": 5000, "pageLoad": 20000, "implicit": 0},
        )
        client.request("POST", f"/session/{session_id}/url", {"url": target_url}, timeout=25)
        source = client.request("GET", f"/session/{session_id}/source", timeout=10)
        if not isinstance(source, str) or "WCF Linux browser upstream OK" not in source or request_path not in source:
            raise SafariQualificationError("shipping Safari did not render the deterministic HTTPS marker")
        current_url = client.request("GET", f"/session/{session_id}/url", timeout=5)
        if current_url != target_url:
            raise SafariQualificationError("shipping Safari did not retain the controlled HTTPS URL")
        # Recheck both product-owned prerequisites after the real browser request.
        if validate_system_pac(args.pac_url, active_pac_url) != (services, active_pac_url):
            raise SafariQualificationError("network service set changed during Safari qualification")
        if validate_login_keychain_trust(Path(args.ca_ownership), Path(args.ca_cert)) != ca_fingerprint:
            raise SafariQualificationError("login-Keychain trust identity changed during Safari qualification")

        deadline = time.monotonic() + 15
        activity = None
        while time.monotonic() < deadline:
            activity = verify_activity(
                direct_json(args.dashboard_url.rstrip("/") + "/api/requests", "local Activity"),
                direct_json(args.gateway_url.rstrip("/") + "/report", "gateway Activity"),
                request_path=request_path,
                before_ids=before_ids,
                device_id=device_id,
                expected_version=args.expected_version,
                bundle=bundle,
            )
            if activity is not None and count_path_hits(upstream_path, request_path) == 1:
                break
            time.sleep(0.1)
        if activity is None:
            raise SafariQualificationError("Safari local/gateway Activity timed out")
        if count_path_hits(upstream_path, request_path) != 1:
            raise SafariQualificationError("Safari did not produce exactly one controlled upstream hit")

        return {
            "schema_version": 1,
            "attestation_type": "safari",
            "qualification_contract": "macos_shipping_safari_activity_v1",
            "qualified": True,
            "safari_verified": True,
            "shipping_safari_verified": True,
            "system_pac_verified": True,
            "login_keychain_trust_verified": True,
            "accept_insecure_certs": False,
            "local_activity_verified": True,
            "gateway_activity_verified": True,
            "upstream_hit_verified": True,
            "webdriver_session_closed": True,
            "package_filename": Path(args.package).name,
            "package_sha256": package_sha256,
            "source_commit": args.source_commit,
            "version": args.expected_version,
            "build": args.expected_build,
            "safari_version": safari_version,
            "safari_build": safari_build,
            "safaridriver": "shipping",
            "host_macos": platform.mac_ver()[0],
            "host_architecture": platform.machine(),
            "pac_service_count": len(services),
            "ca_sha256": ca_fingerprint,
            "request_path": request_path,
            **activity,
        }
    finally:
        if session_id:
            try:
                client.request("DELETE", f"/session/{session_id}", timeout=10)
            except BaseException as error:  # Preserve cleanup failure over a false pass.
                cleanup_error = error
        try:
            stop_webdriver(driver)
        except BaseException as error:
            cleanup_error = cleanup_error or error
        new_pids = shipping_safari_pids(shipping_safari_processes())
        if new_pids:
            terminate_processes(new_pids)
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline and shipping_safari_processes():
                time.sleep(0.1)
            if shipping_safari_processes():
                cleanup_error = cleanup_error or SafariQualificationError(
                    "shipping Safari remained after WebDriver cleanup"
                )
        if cleanup_error is not None:
            raise SafariQualificationError(f"Safari WebDriver cleanup failed: {cleanup_error}")


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--package", required=True)
    parser.add_argument("--expected-version", required=True)
    parser.add_argument("--expected-build", required=True)
    parser.add_argument("--source-commit", required=True)
    parser.add_argument("--dashboard-url", default="http://127.0.0.1:8401")
    parser.add_argument("--gateway-url", required=True)
    parser.add_argument("--client-config", required=True)
    parser.add_argument("--policy-cache", required=True)
    parser.add_argument("--ca-cert", required=True)
    parser.add_argument("--ca-ownership", required=True)
    parser.add_argument("--upstream-hits", required=True)
    parser.add_argument("--pac-url", default="http://127.0.0.1:8401/proxy.pac")
    parser.add_argument("--driver-port", type=int, default=18432)
    parser.add_argument("--output", required=True)
    return parser.parse_args(argv)


def main(argv: list[str]) -> int:
    args = parse_args(argv)
    try:
        result = qualify(args)
        # This is set optimistically inside qualify only so the bounded result can
        # be assembled before cleanup.  No evidence is written unless cleanup did
        # in fact succeed and qualify returned normally.
        result["webdriver_session_closed"] = True
        write_exclusive_json(Path(args.output), result)
        print(f"macos-safari-webdriver: PASS ({result['safari_version']}; {result['request_id']})")
        return 0
    except (OSError, SafariQualificationError) as error:
        print(f"macos-safari-webdriver: FAIL: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
