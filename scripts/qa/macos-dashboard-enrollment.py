#!/usr/bin/env python3
"""Exercise installed WCF dashboard enrollment through a private Chrome profile.

The App ID is read from a 0600 one-use file, removed before Chrome starts, and
never appears in a process argument, diagnostic, or retained evidence. Chrome's
local DevTools protocol is used directly so the native package gate does not
download a browser or depend on a separately installed driver.
"""

from __future__ import annotations

import argparse
import base64
from collections import deque
import hashlib
import http.client
import json
import os
import secrets
import socket
import stat
import subprocess
import sys
import time
import urllib.parse
from pathlib import Path
from typing import Any


MAX_MESSAGE = 4 * 1024 * 1024
# A cold macOS QA VM completed its first navigation in 26.7 seconds (first
# HTTP request at 24.7 seconds). Navigation and its document-load event share
# this allowance; subsequent JavaScript/enrollment command deadlines stay 10s.
INITIAL_NAVIGATION_TIMEOUT = 60
STARTUP_STAGES = {"devtools_endpoint", "target_discovery", "websocket_connect",
                  "websocket_send", "websocket_upgrade"}
STARTUP_REASONS = {"startup_deadline", "chrome_exited", "invalid_startup_data",
                   "transport_timeout", "transport_error", "not_ready"}
CDP_STAGES = {
    "page_enable": "Page.enable",
    "runtime_enable": "Runtime.enable",
    "page_lifecycle_enable": "Page.setLifecycleEventsEnabled",
    "dashboard_navigation": "Page.navigate",
    "dashboard_readiness": "Runtime.evaluate",
    "welcome_next": "Runtime.evaluate",
    "mode_readiness": "Runtime.evaluate",
    "organization_select": "Runtime.evaluate",
    "enrollment_form_readiness": "Runtime.evaluate",
    "enrollment_connect": "Runtime.evaluate",
    "enrollment_post_completion": "Runtime.evaluate",
    "enrollment_status_start": "Runtime.evaluate",
    "enrollment_completion_status": "Runtime.evaluate",
}


class EnrollmentUIError(RuntimeError):
    pass


def require(condition: bool, message: str) -> None:
    if not condition:
        raise EnrollmentUIError(message)


def private_file(path: Path, label: str) -> bytes:
    descriptor = os.open(
        path,
        os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0),
    )
    try:
        info = os.fstat(descriptor)
        require(stat.S_ISREG(info.st_mode), f"{label} is not a regular file")
        require(info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) == 0o600, f"{label} is not private")
        require(0 < info.st_size <= 16 * 1024, f"{label} has an invalid size")
        payload = bytearray()
        while len(payload) <= 16 * 1024:
            chunk = os.read(descriptor, 16 * 1024 + 1 - len(payload))
            if not chunk:
                break
            payload.extend(chunk)
        require(len(payload) == info.st_size, f"{label} changed while being read")
        return bytes(payload)
    finally:
        os.close(descriptor)


def write_private_json(path: Path, value: object) -> None:
    descriptor = os.open(
        path,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
        0o600,
    )
    with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
        json.dump(value, stream, indent=2, sort_keys=True)
        stream.write("\n")


def read_exact(sock: socket.socket, length: int, buffered: bytearray) -> bytes:
    while len(buffered) < length:
        chunk = sock.recv(min(65536, length - len(buffered)))
        if not chunk:
            raise EnrollmentUIError("Chrome DevTools connection closed unexpectedly")
        buffered.extend(chunk)
        require(len(buffered) <= MAX_MESSAGE + 32, "Chrome DevTools frame is oversized")
    result = bytes(buffered[:length])
    del buffered[:length]
    return result


class WebSocket:
    def __init__(self, url: str, *, deadline: float | None = None,
                 startup: dict[str, str] | None = None):
        parsed = urllib.parse.urlsplit(url)
        require(parsed.scheme == "ws" and parsed.hostname == "127.0.0.1" and parsed.port, "unsafe DevTools URL")
        # Connect, request and every upgrade read consume one attempt budget.
        # The caller also bounds all pre-command attempts by its startup deadline.
        attempt_deadline = min(time.monotonic() + 5, deadline) if deadline is not None else None

        def remaining() -> float:
            value = 5 if attempt_deadline is None else attempt_deadline - time.monotonic()
            if value <= 0:
                raise TimeoutError("Chrome WebSocket startup deadline expired")
            return min(5, value)

        if startup is not None:
            startup["stage"] = "websocket_connect"
        self.sock = socket.create_connection((parsed.hostname, parsed.port), timeout=remaining())
        try:
            self.sock.settimeout(remaining())
            self.buffer = bytearray()
            key = base64.b64encode(secrets.token_bytes(16)).decode("ascii")
            request = (
                f"GET {parsed.path or '/'}{('?' + parsed.query) if parsed.query else ''} HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{parsed.port}\r\n"
                "Upgrade: websocket\r\nConnection: Upgrade\r\n"
                f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
            ).encode("ascii")
            if startup is not None:
                startup["stage"] = "websocket_send"
            if attempt_deadline is not None:
                self.sock.settimeout(remaining())
            self.sock.sendall(request)
            headers = bytearray()
            if startup is not None:
                startup["stage"] = "websocket_upgrade"
            while b"\r\n\r\n" not in headers:
                if attempt_deadline is not None:
                    self.sock.settimeout(remaining())
                chunk = self.sock.recv(4096)
                if not chunk:
                    raise ConnectionError("Chrome closed the DevTools WebSocket before upgrade")
                headers.extend(chunk)
                require(len(headers) <= 64 * 1024, "DevTools handshake is oversized")
            head, remainder = bytes(headers).split(b"\r\n\r\n", 1)
            lines = head.split(b"\r\n")
            require(lines[0].startswith(b"HTTP/1.1 101 "), "Chrome rejected the DevTools upgrade")
            values = {}
            for line in lines[1:]:
                name, separator, value = line.partition(b":")
                require(separator, "invalid DevTools handshake header")
                values.setdefault(name.strip().lower(), []).append(value.strip())
            expected = base64.b64encode(
                hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode("ascii")).digest()
            )
            require(values.get(b"sec-websocket-accept") == [expected], "invalid DevTools WebSocket identity")
            remaining()  # Never accept an upgrade returned at or after its deadline.
            self.buffer.extend(remainder)
        except BaseException:
            self.sock.close()
            raise

    def send_frame(self, opcode: int, payload: bytes) -> None:
        require(len(payload) <= MAX_MESSAGE, "DevTools command is oversized")
        mask = secrets.token_bytes(4)
        length = len(payload)
        header = bytearray([0x80 | opcode])
        if length < 126:
            header.append(0x80 | length)
        elif length <= 0xFFFF:
            header.extend((0x80 | 126, (length >> 8) & 0xFF, length & 0xFF))
        else:
            header.append(0x80 | 127)
            header.extend(length.to_bytes(8, "big"))
        header.extend(mask)
        masked = bytes(value ^ mask[index % 4] for index, value in enumerate(payload))
        self.sock.sendall(header + masked)

    def send_json(self, value: object) -> None:
        self.send_frame(1, json.dumps(value, separators=(",", ":")).encode("utf-8"))

    def receive_json(self) -> dict[str, Any]:
        fragments = bytearray()
        while True:
            first = read_exact(self.sock, 2, self.buffer)
            final = bool(first[0] & 0x80)
            opcode = first[0] & 0x0F
            require(not first[1] & 0x80, "Chrome sent an invalid masked frame")
            length = first[1] & 0x7F
            if length == 126:
                length = int.from_bytes(read_exact(self.sock, 2, self.buffer), "big")
            elif length == 127:
                length = int.from_bytes(read_exact(self.sock, 8, self.buffer), "big")
            require(length <= MAX_MESSAGE, "Chrome DevTools response is oversized")
            payload = read_exact(self.sock, length, self.buffer)
            if opcode == 8:
                raise EnrollmentUIError("Chrome closed the DevTools WebSocket")
            if opcode == 9:
                self.send_frame(10, payload)
                continue
            require(opcode in (0, 1), "Chrome sent an unsupported DevTools frame")
            fragments.extend(payload)
            require(len(fragments) <= MAX_MESSAGE, "fragmented DevTools response is oversized")
            if not final:
                continue
            try:
                value = json.loads(fragments.decode("utf-8"))
            except (UnicodeError, json.JSONDecodeError) as error:
                raise EnrollmentUIError("Chrome sent invalid DevTools JSON") from error
            require(isinstance(value, dict), "Chrome DevTools response is not an object")
            return value

    def close(self) -> None:
        try:
            self.send_frame(8, b"")
        except OSError:
            pass
        self.sock.close()


class DevTools:
    def __init__(self, websocket_url: str, *, startup_deadline: float | None = None,
                 startup: dict[str, str] | None = None):
        self.websocket = WebSocket(websocket_url, deadline=startup_deadline, startup=startup)
        self.next_id = 1
        self.exceptions = 0
        self.last_stage: str | None = None
        self.loaded_documents: deque[tuple[str, str]] = deque(maxlen=32)

    def receive_message(self) -> dict[str, Any]:
        message = self.websocket.receive_json()
        if message.get("method") == "Runtime.exceptionThrown":
            self.exceptions += 1
        if message.get("method") == "Page.lifecycleEvent":
            params = message.get("params") or {}
            if isinstance(params, dict) and params.get("name") == "load":
                identity = (params.get("frameId"), params.get("loaderId"))
                if all(isinstance(value, str) and 0 < len(value) <= 256 for value in identity):
                    if identity not in self.loaded_documents:
                        self.loaded_documents.append(identity)
        return message

    def call(self, method: str, params: dict[str, Any] | None = None, timeout: float = 10,
             *, stage: str | None = None, deadline: float | None = None) -> dict[str, Any]:
        require(stage is None or CDP_STAGES.get(stage) == method,
                "invalid fixed Chrome DevTools stage")
        self.last_stage = stage
        operation = method if stage is None else f"{method} ({stage})"
        request_id = self.next_id
        self.next_id += 1
        try:
            if deadline is not None:
                # The initial navigation/load phase includes the command send.
                deadline = min(deadline, time.monotonic() + timeout)
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError()
                self.websocket.sock.settimeout(remaining)
            self.websocket.send_json({"id": request_id, "method": method, "params": params or {}})
            if deadline is None:
                deadline = time.monotonic() + timeout
            while time.monotonic() < deadline:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                self.websocket.sock.settimeout(remaining)
                message = self.receive_message()
                if time.monotonic() >= deadline:
                    break
                if message.get("id") != request_id:
                    continue
                require("error" not in message, f"Chrome DevTools command failed: {operation}")
                result = message.get("result")
                require(isinstance(result, dict), f"Chrome DevTools returned no result: {operation}")
                return result
        except (TimeoutError, socket.timeout):
            raise EnrollmentUIError(f"Chrome DevTools command timed out: {operation}") from None
        raise EnrollmentUIError(f"Chrome DevTools command timed out: {operation}")

    def navigate(self, url: str) -> None:
        deadline = time.monotonic() + INITIAL_NAVIGATION_TIMEOUT
        self.loaded_documents.clear()
        result = self.call("Page.navigate", {"url": url}, timeout=INITIAL_NAVIGATION_TIMEOUT,
                           stage="dashboard_navigation", deadline=deadline)
        require(not result.get("errorText"), "Chrome dashboard navigation failed")
        identity = (result.get("frameId"), result.get("loaderId"))
        require(all(isinstance(value, str) and 0 < len(value) <= 256 for value in identity),
                "Chrome dashboard navigation returned no document identity")
        try:
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                # A load event may precede the navigation response. Bind both
                # frame and loader so about:blank or a subframe cannot satisfy it.
                if identity in self.loaded_documents:
                    return
                self.websocket.sock.settimeout(remaining)
                self.receive_message()
        except (TimeoutError, socket.timeout):
            pass
        raise EnrollmentUIError("Chrome dashboard document load timed out") from None

    def evaluate(self, expression: str, *, await_promise: bool = False,
                 stage: str | None = None, deadline: float | None = None) -> Any:
        result = self.call(
            "Runtime.evaluate",
            {
                "expression": expression,
                "awaitPromise": await_promise,
                "returnByValue": True,
                "userGesture": True,
            },
            stage=stage,
            deadline=deadline,
        )
        require("exceptionDetails" not in result, "dashboard JavaScript evaluation failed")
        remote = result.get("result") or {}
        return remote.get("value")

    def close(self) -> None:
        self.websocket.close()


def wait_until(description: str, predicate, timeout: float = 20, *, deadline: float | None = None) -> Any:
    if deadline is None:
        deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        last = predicate()
        if time.monotonic() >= deadline:
            break
        if last:
            return last
        time.sleep(min(0.1, max(0, deadline - time.monotonic())))
    raise EnrollmentUIError(f"timed out waiting for {description}")


def wait_for_enrollment_completion(devtools: DevTools) -> dict[str, Any]:
    # The POST includes native trust/routing setup. Read only its DOM barrier
    # while it is pending; /api/status performs separate native observations.
    # A single subsequent fetch and quick DOM/CDP polls share the original 360s.
    deadline = time.monotonic() + 360

    def post_complete():
        value = devtools.evaluate("""(() => {
          const connect = document.querySelector('#orgConnectBtn');
          const section = document.querySelector('#orgConnectSection');
          const success = document.querySelector('#orgMsg .msg.ok');
          const settled = !!connect && !connect.hasAttribute('aria-busy');
          return {request_settled: settled, enrollment_post_completed: settled && !!section &&
            section.style.display === 'none' && !!success};
        })()""", stage="enrollment_post_completion", deadline=deadline)
        require(isinstance(value, dict), "dashboard enrollment POST state is invalid")
        if value.get("request_settled") is True:
            require(value.get("enrollment_post_completed") is True,
                    "dashboard organization enrollment POST completed without UI success")
            return True
        return False

    wait_until("dashboard organization enrollment POST", post_complete, deadline=deadline)
    started = devtools.evaluate("""(() => {
      if (Object.prototype.hasOwnProperty.call(window, '__wcfEnrollmentStatusProbe')) return false;
      const probe = {state:'pending'};
      window.__wcfEnrollmentStatusProbe = probe;
      fetch('/api/status', {cache:'no-store'}).then(r => {
        if (!r.ok) throw new Error('status unavailable');
        return r.json();
      }).then(s => {
        if (!s || typeof s !== 'object' || Array.isArray(s)) throw new Error('invalid status');
        probe.value = {enrolled:s.enrolled === true, authenticated:s.authenticated === true,
          mode:s.mode === 'org' ? 'org' : 'other',
          has_app_id:Object.prototype.hasOwnProperty.call(s, 'app_id')};
        probe.state = 'complete';
      }).catch(() => {probe.state = 'failed';});
      return true;
    })()""", stage="enrollment_status_start", deadline=deadline)
    require(time.monotonic() < deadline, "timed out waiting for dashboard enrollment status")
    require(started is True, "dashboard enrollment status request was not started exactly once")

    def status_complete():
        value = devtools.evaluate("window.__wcfEnrollmentStatusProbe",
                                  stage="enrollment_completion_status", deadline=deadline)
        require(isinstance(value, dict) and value.get("state") in {"pending", "complete", "failed"},
                "dashboard enrollment status state is invalid")
        require(value["state"] != "failed", "dashboard enrollment status request failed")
        return value if value["state"] == "complete" else None

    result = wait_until("dashboard enrollment status", status_complete, deadline=deadline)
    status = result.get("value")
    require(isinstance(status, dict) and status.get("enrolled") is True and
            status.get("authenticated") is True and status.get("mode") == "org",
            "completed dashboard enrollment status is invalid")
    require(status.get("has_app_id") is False, "dashboard status exposed the App ID")
    return status


def cleanup_browser(devtools, process) -> list[str]:
    """Keep the existing two five-second waits; never hide a primary failure."""
    failures = []
    if devtools is not None:
        try:
            devtools.close()
        except Exception:
            failures.append("devtools_close_failed")
    try:
        process.terminate()
    except ProcessLookupError:
        pass
    except Exception:
        failures.append("chrome_terminate_failed")
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        try:
            process.kill()
        except ProcessLookupError:
            pass
        except Exception:
            failures.append("chrome_kill_failed")
        try:
            process.wait(timeout=5)
        except Exception:
            failures.append("chrome_exit_unconfirmed")
    except Exception:
        failures.append("chrome_wait_failed")
    return failures


def retain_enrollment_failure(path: Path, primary, devtools, cleanup_failures: list[str],
                              startup: dict[str, str] | None = None) -> None:
    # Exception text, JS expressions, browser responses, paths and arguments
    # may contain the one-use credential. Retain only fixed categories/stages.
    kind = ("enrollment_ui_error" if isinstance(primary, EnrollmentUIError) else
            "timeout" if isinstance(primary, TimeoutError) else
            "os_error" if isinstance(primary, OSError) else
            "invalid_data" if isinstance(primary, ValueError) else
            "unexpected_error" if primary is not None else "cleanup_failed")
    stage = getattr(devtools, "last_stage", None)
    startup_failure = not isinstance(stage, str) or stage not in CDP_STAGES
    if startup_failure:
        stage = "browser_discovery"
    reason = kind
    if isinstance(primary, EnrollmentUIError):
        message = str(primary)
        if any(message == f"Chrome DevTools command timed out: {method} ({name})"
               for name, method in CDP_STAGES.items()):
            reason = "devtools_command_timeout"
        elif message in {"timed out waiting for dashboard organization enrollment POST",
                         "timed out waiting for dashboard enrollment status"}:
            reason = "enrollment_deadline"
        elif message == "dashboard organization enrollment POST completed without UI success":
            reason = "enrollment_post_failed"
        elif message == "dashboard enrollment status request failed":
            reason = "enrollment_status_request_failed"
    if startup_failure and startup is not None:
        if isinstance(startup.get("stage"), str) and startup["stage"] in STARTUP_STAGES:
            stage = startup["stage"]
        if isinstance(startup.get("reason"), str) and startup["reason"] in STARTUP_REASONS:
            reason = startup["reason"]
    try:
        write_private_json(path, {
            "ok": False, "qualification_contract": "macos_installed_dashboard_enrollment_failure_v1",
            "primary_error_kind": kind, "last_cdp_stage": stage,
            "primary_reason": reason,
            "cleanup_failures": cleanup_failures,
        })
    except Exception:
        print("macos-dashboard-enrollment: failure evidence could not be retained", file=sys.stderr)


def devtools_page(port: int, timeout: float = 2) -> str | None:
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    try:
        connection.request("GET", "/json/list")
        response = connection.getresponse()
        require(response.status == 200, "Chrome target discovery failed")
        payload = response.read(MAX_MESSAGE + 1)
    finally:
        connection.close()
    require(len(payload) <= MAX_MESSAGE, "Chrome target discovery is oversized")
    try:
        targets = json.loads(payload.decode("utf-8"))
    except (UnicodeError, json.JSONDecodeError) as error:
        raise EnrollmentUIError("Chrome target discovery returned invalid JSON") from error
    require(isinstance(targets, list) and all(
        isinstance(item, dict) and isinstance(item.get("type"), str) and item["type"]
        for item in targets),
            "Chrome target discovery returned an invalid target list")
    pages = [item for item in targets if item.get("type") == "page"]
    if not pages:
        return None
    require(len(pages) == 1, "Chrome did not expose exactly one isolated page")
    url = pages[0].get("webSocketDebuggerUrl")
    require(isinstance(url, str), "Chrome page has no DevTools URL")
    try:
        parsed = urllib.parse.urlsplit(url)
        safe = (parsed.scheme == "ws" and parsed.hostname == "127.0.0.1"
                and parsed.port == port and not parsed.username and not parsed.password
                and not parsed.query and not parsed.fragment
                and parsed.path.startswith("/devtools/page/"))
    except ValueError as error:
        raise EnrollmentUIError("unsafe DevTools URL") from error
    require(safe, "unsafe DevTools URL")
    return url


def wait_for_chrome_devtools(process: subprocess.Popen, profile: Path,
                            startup: dict[str, str]) -> DevTools:
    # A published page may precede WebSocket readiness. Only pre-command
    # transport failures may retry, within the original single startup budget.
    deadline = time.monotonic() + 120
    port = None
    startup.update(stage="devtools_endpoint", reason="not_ready")

    def chrome_alive() -> None:
        if process.poll() is not None:
            startup["reason"] = "chrome_exited"
            raise EnrollmentUIError("Chrome exited before DevTools became ready")

    while time.monotonic() < deadline:
        chrome_alive()
        if port is None:
            try:
                descriptor = os.open(profile / "DevToolsActivePort", os.O_RDONLY
                                     | getattr(os, "O_NOFOLLOW", 0) | os.O_NONBLOCK)
            except FileNotFoundError:
                pass
            else:
                startup["reason"] = "invalid_startup_data"
                with os.fdopen(descriptor, "rb") as stream:
                    require(stat.S_ISREG(os.fstat(stream.fileno()).st_mode),
                            "Chrome DevTools endpoint is not a regular file")
                    payload = stream.read(16 * 1024 + 1)
                require(len(payload) <= 16 * 1024, "Chrome DevTools endpoint is oversized")
                try:
                    lines = payload.decode("ascii").splitlines()
                except UnicodeError as error:
                    raise EnrollmentUIError("Chrome DevTools port is invalid") from error
                require(lines and lines[0].isdigit(), "Chrome DevTools port is invalid")
                port = int(lines[0])
                require(1 <= port <= 65535, "Chrome DevTools port is out of range")
                startup["reason"] = "not_ready"
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        if port is not None:
            startup["stage"] = "target_discovery"
            try:
                page = devtools_page(port, timeout=min(2, remaining))
                chrome_alive()
                if time.monotonic() >= deadline:
                    break
                if page is not None:
                    startup["stage"] = "websocket_connect"
                    devtools = DevTools(page, startup_deadline=deadline, startup=startup)
                    # A child exit or late successful handshake cannot qualify.
                    if process.poll() is not None or time.monotonic() >= deadline:
                        devtools.close()
                        chrome_alive()
                        break
                    return devtools
            except (ConnectionError, TimeoutError, socket.timeout, http.client.RemoteDisconnected,
                    http.client.IncompleteRead) as error:
                startup["reason"] = "transport_timeout" if isinstance(error, TimeoutError) else "transport_error"
            except EnrollmentUIError:
                if startup["reason"] != "chrome_exited":
                    startup["reason"] = "invalid_startup_data"
                raise
            chrome_alive()
        time.sleep(min(0.1, max(0, deadline - time.monotonic())))
    startup["reason"] = "startup_deadline"
    raise EnrollmentUIError("timed out waiting for Chrome DevTools readiness")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--chrome", required=True)
    parser.add_argument("--dashboard", required=True)
    parser.add_argument("--profile-dir", required=True)
    parser.add_argument("--secret-file", required=True)
    parser.add_argument("--evidence", required=True)
    parser.add_argument("--chrome-stderr", required=True)
    parser.add_argument("--visible-browser", action="store_true",
                        help="use the dedicated QA desktop for browser rendering")
    args = parser.parse_args()

    chrome = Path(args.chrome)
    require(chrome.is_file() and not chrome.is_symlink() and os.access(chrome, os.X_OK), "Chrome is unavailable")
    parsed = urllib.parse.urlsplit(args.dashboard)
    require(
        parsed.scheme == "http" and parsed.hostname == "127.0.0.1" and parsed.port
        and parsed.path in ("", "/") and not parsed.query and not parsed.fragment,
        "dashboard must be an explicit loopback HTTP origin",
    )
    profile = Path(args.profile_dir)
    require(not profile.exists() and not profile.is_symlink(), "Chrome enrollment profile already exists")
    profile.mkdir(mode=0o700)
    secret_path = Path(args.secret_file)
    try:
        secret = json.loads(private_file(secret_path, "enrollment secret").decode("utf-8"))
    except (UnicodeError, json.JSONDecodeError) as error:
        raise EnrollmentUIError("enrollment secret is invalid JSON") from error
    require(isinstance(secret, dict) and set(secret) == {"tenant_url", "app_id"}, "enrollment secret schema is invalid")
    tenant_url = secret["tenant_url"]
    app_id = secret["app_id"]
    require(isinstance(tenant_url, str) and isinstance(app_id, str) and app_id, "enrollment secret is incomplete")
    tenant = urllib.parse.urlsplit(tenant_url)
    require(
        tenant.scheme == "http" and tenant.hostname == "127.0.0.1" and tenant.port
        and tenant.path in ("", "/") and not tenant.query and not tenant.fragment,
        "test tenant must be an explicit loopback HTTP origin",
    )
    secret_path.unlink()

    stderr_path = Path(args.chrome_stderr)
    stderr_descriptor = os.open(
        stderr_path,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
        0o600,
    )
    stderr_info = os.fstat(stderr_descriptor)
    require(
        stat.S_ISREG(stderr_info.st_mode)
        and stderr_info.st_uid == os.getuid()
        and stat.S_IMODE(stderr_info.st_mode) == 0o600,
        "Chrome diagnostic file is unsafe",
    )
    arguments = [
        str(chrome),
        *([] if args.visible_browser else ["--headless=new"]),
        "--disable-gpu",
        "--disable-quic",
        "--disable-background-networking",
        "--disable-component-update",
        "--disable-default-apps",
        "--disable-extensions",
        "--disable-sync",
        "--no-default-browser-check",
        "--no-first-run",
        "--remote-debugging-address=127.0.0.1",
        "--remote-debugging-port=0",
        f"--user-data-dir={profile}",
        "about:blank",
    ]
    require(app_id not in "\x00".join(arguments + sys.argv), "App ID leaked into process arguments")
    process = subprocess.Popen(arguments, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=stderr_descriptor)
    os.close(stderr_descriptor)
    devtools = None
    primary_error = None
    startup = {"stage": "devtools_endpoint", "reason": "not_ready"}
    try:
        devtools = wait_for_chrome_devtools(process, profile, startup)
        devtools.call("Page.enable", stage="page_enable")
        devtools.call("Runtime.enable", stage="runtime_enable")
        devtools.call("Page.setLifecycleEventsEnabled", {"enabled": True}, stage="page_lifecycle_enable")
        devtools.navigate(args.dashboard)
        wait_until(
            "dashboard document readiness",
            lambda: devtools.evaluate(
                "document.readyState === 'complete' && location.origin === %s && "
                "location.pathname === '/setup' && !!document.querySelector('#btnNext') && "
                "!!document.querySelector('#modeOrg')"
                % json.dumps(f"http://127.0.0.1:{parsed.port}"),
                stage="dashboard_readiness",
            ) is True,
        )
        require(
            devtools.evaluate(
                "document.querySelector('#btnNext').click(); true", stage="welcome_next",
            ) is True,
            "setup wizard welcome step could not be completed",
        )
        wait_until(
            "setup mode selection",
            lambda: devtools.evaluate("document.querySelector('#page1').classList.contains('active')",
                                      stage="mode_readiness")
            is True,
        )
        selected = devtools.evaluate(
            """(() => {
              const organization = document.querySelector('#modeOrg');
              const next = document.querySelector('#btnNext');
              if (!organization || !next) return false;
              organization.click();
              next.click();
              return true;
            })()""",
            stage="organization_select",
        )
        require(selected is True, "Organization setup mode is unavailable")
        wait_until(
            "organization enrollment form",
            lambda: devtools.evaluate(
                "document.querySelector('#page2b').classList.contains('active') && "
                "!!document.querySelector('#orgConnectBtn')", stage="enrollment_form_readiness",
            ),
        )
        action = devtools.evaluate(
            """(() => {
              const tenant = document.querySelector('#orgUrl');
              const app = document.querySelector('#orgId');
              const connect = document.querySelector('#orgConnectBtn');
              if (!tenant || !app || !connect) return false;
              tenant.value = %s;
              app.value = %s;
              for (const field of [tenant, app]) {
                field.dispatchEvent(new Event('input', {bubbles:true}));
                field.dispatchEvent(new Event('change', {bubbles:true}));
              }
              connect.click();
              return true;
            })()""" % (json.dumps(tenant_url), json.dumps(app_id)),
            stage="enrollment_connect",
        )
        require(action is True, "organization enrollment controls could not be exercised")

        wait_for_enrollment_completion(devtools)
        require(devtools.exceptions == 0, "dashboard emitted a JavaScript exception during enrollment")
    except Exception as error:
        primary_error = error
        raise
    finally:
        cleanup_failures = cleanup_browser(devtools, process)
        if primary_error is not None or cleanup_failures:
            retain_enrollment_failure(Path(args.evidence), primary_error, devtools, cleanup_failures, startup)
        if primary_error is None and cleanup_failures:
            raise EnrollmentUIError("Chrome enrollment cleanup failed")

    chrome_stderr = stderr_path.read_bytes()
    require(app_id.encode("utf-8") not in chrome_stderr, "App ID leaked into Chrome diagnostics")
    evidence = {
        "ok": True,
        "qualification_contract": "macos_installed_dashboard_enrollment_v2",
        "browser": "Google Chrome",
        "isolated_profile": True,
        "join_organization_clicked": True,
        "tenant_url_entered": True,
        "app_id_entered": True,
        "connect_clicked": True,
        "enrollment_post_completed": True,
        "enrolled": True,
        "authenticated": True,
        "app_id_in_process_arguments": False,
        "app_id_in_browser_diagnostics": False,
        "status_app_id_omitted": True,
        "javascript_exceptions": 0,
    }
    encoded = json.dumps(evidence, sort_keys=True)
    require(app_id not in encoded and tenant_url not in encoded, "enrollment credential leaked into evidence")
    write_private_json(Path(args.evidence), evidence)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (EnrollmentUIError, OSError, ValueError) as error:
        print(f"macos-dashboard-enrollment: {error}", file=sys.stderr)
        raise SystemExit(1)
