#!/usr/bin/env python3
"""Drive the release-shaped WCF extension in a native Chromium profile.

The browser is launched by the owning shell harness.  This helper attaches to
its loopback DevTools endpoint, grants only the extension's declared optional
host permissions through Chromium's settings API, enrolls through the real
popup, and exercises real composer input and fetch traffic.  Evidence emitted
by this process is deliberately sanitized: credential values and raw browser
profiles never leave the disposable test environment.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import secrets
import socket
import struct
import sys
import time
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable


DEFAULT_TIMEOUT = 15.0
DIRECT_HTTP = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def require(condition: bool, message: str) -> None:
    if not condition:
        raise RuntimeError(message)


def http_json(url: str, *, method: str = "GET", timeout: float = 5.0) -> Any:
    request = urllib.request.Request(url, method=method)
    with DIRECT_HTTP.open(request, timeout=timeout) as response:
        require(200 <= response.status < 300, f"DevTools HTTP {response.status}: {url}")
        return json.load(response)


class WebSocket:
    """Small RFC 6455 client sufficient for a loopback Chrome CDP endpoint."""

    def __init__(self, url: str, timeout: float = DEFAULT_TIMEOUT):
        parsed = urllib.parse.urlsplit(url)
        require(parsed.scheme == "ws", "CDP WebSocket must use ws:// loopback")
        require(parsed.hostname in {"127.0.0.1", "localhost", "::1"}, "CDP endpoint is not loopback")
        port = parsed.port or 80
        self.sock = socket.create_connection((parsed.hostname, port), timeout=timeout)
        self.sock.settimeout(timeout)
        self.receive_buffer = bytearray()
        key = base64.b64encode(secrets.token_bytes(16)).decode("ascii")
        target = urllib.parse.urlunsplit(("", "", parsed.path or "/", parsed.query, ""))
        host = f"[{parsed.hostname}]:{port}" if ":" in parsed.hostname else f"{parsed.hostname}:{port}"
        handshake = (
            f"GET {target} HTTP/1.1\r\n"
            f"Host: {host}\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\n"
            "Sec-WebSocket-Version: 13\r\n"
            "Origin: http://127.0.0.1\r\n\r\n"
        ).encode("ascii")
        self.sock.sendall(handshake)
        response = self._read_until(b"\r\n\r\n", 64 << 10)
        require(response.startswith(b"HTTP/1.1 101 "), "CDP WebSocket upgrade failed")
        expected = base64.b64encode(
            hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode("ascii")).digest()
        ).decode("ascii")
        headers = response.decode("latin-1").split("\r\n")
        accepted = ""
        for line in headers[1:]:
            name, separator, value = line.partition(":")
            if separator and name.lower() == "sec-websocket-accept":
                accepted = value.strip()
        require(secrets.compare_digest(accepted, expected), "CDP WebSocket accept key is invalid")

    def _read_exact(self, size: int) -> bytes:
        chunks: list[bytes] = []
        if self.receive_buffer:
            buffered = bytes(self.receive_buffer[:size])
            del self.receive_buffer[: len(buffered)]
            chunks.append(buffered)
        remaining = size - sum(len(chunk) for chunk in chunks)
        while remaining:
            chunk = self.sock.recv(remaining)
            if not chunk:
                raise RuntimeError("CDP WebSocket closed unexpectedly")
            chunks.append(chunk)
            remaining -= len(chunk)
        return b"".join(chunks)

    def _read_until(self, marker: bytes, limit: int) -> bytes:
        payload = bytearray()
        while marker not in payload:
            require(len(payload) < limit, "CDP WebSocket handshake is too large")
            chunk = self.sock.recv(4096)
            if not chunk:
                raise RuntimeError("CDP WebSocket closed during handshake")
            payload.extend(chunk)
        marker_end = payload.index(marker) + len(marker)
        self.receive_buffer.extend(payload[marker_end:])
        return bytes(payload[:marker_end])

    def _send_frame(self, opcode: int, payload: bytes) -> None:
        first = 0x80 | opcode
        length = len(payload)
        if length < 126:
            header = bytes((first, 0x80 | length))
        elif length <= 0xFFFF:
            header = bytes((first, 0x80 | 126)) + struct.pack("!H", length)
        else:
            header = bytes((first, 0x80 | 127)) + struct.pack("!Q", length)
        mask = secrets.token_bytes(4)
        masked = bytes(value ^ mask[index % 4] for index, value in enumerate(payload))
        self.sock.sendall(header + mask + masked)

    def send_json(self, value: Any) -> None:
        self._send_frame(0x1, json.dumps(value, separators=(",", ":")).encode("utf-8"))

    def receive_json(self) -> Any:
        fragments = bytearray()
        message_opcode: int | None = None
        while True:
            first, second = self._read_exact(2)
            final = bool(first & 0x80)
            opcode = first & 0x0F
            masked = bool(second & 0x80)
            length = second & 0x7F
            if length == 126:
                length = struct.unpack("!H", self._read_exact(2))[0]
            elif length == 127:
                length = struct.unpack("!Q", self._read_exact(8))[0]
            require(length <= 16 << 20, "CDP WebSocket frame exceeds the evidence limit")
            mask = self._read_exact(4) if masked else b""
            payload = self._read_exact(length)
            if masked:
                payload = bytes(value ^ mask[index % 4] for index, value in enumerate(payload))
            if opcode == 0x8:
                raise RuntimeError("CDP WebSocket sent a close frame")
            if opcode == 0x9:
                self._send_frame(0xA, payload)
                continue
            if opcode == 0xA:
                continue
            if opcode in {0x1, 0x2}:
                require(message_opcode is None, "CDP sent overlapping fragmented messages")
                message_opcode = opcode
                fragments.extend(payload)
            elif opcode == 0x0:
                require(message_opcode is not None, "CDP sent an unexpected continuation frame")
                fragments.extend(payload)
            else:
                raise RuntimeError(f"CDP sent unsupported WebSocket opcode {opcode}")
            if final:
                require(message_opcode == 0x1, "CDP response is not UTF-8 text")
                return json.loads(fragments.decode("utf-8"))

    def close(self) -> None:
        try:
            self._send_frame(0x8, b"")
        except OSError:
            pass
        self.sock.close()


class CDP:
    def __init__(self, websocket_url: str):
        self.websocket = WebSocket(websocket_url)
        self.next_id = 1

    def call(
        self,
        method: str,
        params: dict[str, Any] | None = None,
        *,
        response_timeout: float | None = None,
    ) -> Any:
        message_id = self.next_id
        self.next_id += 1
        previous_timeout = self.websocket.sock.gettimeout()
        if response_timeout is not None:
            self.websocket.sock.settimeout(response_timeout)
        try:
            self.websocket.send_json({"id": message_id, "method": method, "params": params or {}})
            while True:
                response = self.websocket.receive_json()
                if response.get("id") != message_id:
                    continue
                if "error" in response:
                    raise RuntimeError(f"CDP {method} failed: {response['error']}")
                return response.get("result", {})
        finally:
            if response_timeout is not None:
                self.websocket.sock.settimeout(previous_timeout)

    def evaluate(
        self,
        expression: str,
        *,
        user_gesture: bool = False,
        response_timeout: float | None = None,
    ) -> Any:
        result = self.call(
            "Runtime.evaluate",
            {
                "expression": expression,
                "awaitPromise": True,
                "returnByValue": True,
                "userGesture": user_gesture,
            },
            response_timeout=response_timeout,
        )
        if result.get("exceptionDetails"):
            detail = result["exceptionDetails"]
            description = ((detail.get("exception") or {}).get("description") or detail.get("text"))
            raise RuntimeError(f"browser evaluation failed: {description}")
        return (result.get("result") or {}).get("value")

    def close(self) -> None:
        self.websocket.close()


@dataclass
class BrowserEndpoint:
    host: str
    port: int

    @property
    def base(self) -> str:
        return f"http://{self.host}:{self.port}"

    @classmethod
    def from_profile(cls, profile: Path) -> "BrowserEndpoint":
        active_port = profile / "DevToolsActivePort"
        deadline = time.monotonic() + DEFAULT_TIMEOUT
        last_error: Exception | None = None
        while time.monotonic() < deadline:
            if active_port.is_file() and not active_port.is_symlink():
                lines = active_port.read_text(encoding="utf-8").splitlines()
                if lines and lines[0].isdigit():
                    endpoint = cls("127.0.0.1", int(lines[0]))
                    try:
                        version = http_json(f"{endpoint.base}/json/version", timeout=0.5)
                        if isinstance(version, dict) and version.get("webSocketDebuggerUrl"):
                            return endpoint
                    except Exception as error:  # stale port file during profile restart
                        last_error = error
            time.sleep(0.05)
        detail = f": {last_error}" if last_error else ""
        raise RuntimeError("Chromium did not publish a live DevToolsActivePort" + detail)

    def targets(self) -> list[dict[str, Any]]:
        result = http_json(f"{self.base}/json/list")
        require(isinstance(result, list), "DevTools target list is invalid")
        return result

    def new_target(self, url: str) -> dict[str, Any]:
        encoded = urllib.parse.quote(url, safe="")
        result = http_json(f"{self.base}/json/new?{encoded}", method="PUT")
        require(isinstance(result, dict) and result.get("webSocketDebuggerUrl"), "new DevTools target is invalid")
        return result

    def close_target(self, target_id: str) -> None:
        url = f"{self.base}/json/close/{urllib.parse.quote(target_id, safe='')}"
        request = urllib.request.Request(url)
        with DIRECT_HTTP.open(request, timeout=5.0) as response:
            require(200 <= response.status < 300, f"DevTools HTTP {response.status}: {url}")
            response.read()


def poll(operation: Callable[[], Any], predicate: Callable[[Any], bool], message: str, timeout: float = DEFAULT_TIMEOUT) -> Any:
    deadline = time.monotonic() + timeout
    last: Any = None
    last_error: Exception | None = None
    while time.monotonic() < deadline:
        try:
            last = operation()
            if predicate(last):
                return last
        except Exception as error:  # noqa: BLE001 - retained for terminal evidence
            last_error = error
        time.sleep(0.1)
    suffix = f"; last error: {last_error}" if last_error else f"; last value: {last!r}"
    raise RuntimeError(message + suffix)


def target_session(endpoint: BrowserEndpoint, url: str) -> tuple[dict[str, Any], CDP]:
    target = endpoint.new_target(url)
    session = CDP(target["webSocketDebuggerUrl"])
    session.call("Runtime.enable")
    session.call("Page.enable")
    return target, session


def wait_document(session: CDP) -> None:
    poll(
        lambda: session.evaluate("document.readyState"),
        lambda value: value == "complete",
        "browser document did not reach complete",
    )


def extension_info(endpoint: BrowserEndpoint, expected_name: str, expected_version: str) -> dict[str, str]:
    target, session = target_session(endpoint, "chrome://extensions/")
    try:
        wait_document(session)
        extensions = poll(
            lambda: session.evaluate(
                "(async()=>await chrome.developerPrivate.getExtensionsInfo("
                "{includeDisabled:true,includeTerminated:true}))()"
            ),
            lambda value: isinstance(value, list) and any(
                item.get("name") == expected_name for item in value if isinstance(item, dict)
            ),
            "unpacked extension did not appear in chrome://extensions",
        )
        matches = [
            item
            for item in extensions
            if item.get("name") == expected_name and item.get("location") == "UNPACKED"
        ]
        require(len(matches) == 1, f"expected one enabled unpacked {expected_name}, got {len(matches)}")
        selected = matches[0]
        require(selected.get("state") == "ENABLED", f"extension state is {selected.get('state')}")
        require(selected.get("version") == expected_version, "loaded extension version does not match release manifest")
        extension_id = selected.get("id")
        require(isinstance(extension_id, str) and len(extension_id) == 32, "extension ID is invalid")
        # Headless Chromium cannot expose the browser-chrome permission prompt.
        # Set the same per-extension site-access choices a user sets in
        # chrome://extensions; the popup still has to request and retain its
        # declared optional permissions under an explicit user gesture.
        for origin in ("http://*/*", "https://*/*"):
            session.evaluate(
                "(async()=>{await chrome.developerPrivate.addHostPermission("
                f"{json.dumps(extension_id)},{json.dumps(origin)});return true;}})()",
                user_gesture=True,
            )
        updated = session.evaluate(
            "(async()=>await chrome.developerPrivate.getExtensionInfo("
            f"{json.dumps(extension_id)}))()"
        )
        host_access = (((updated or {}).get("permissions") or {}).get("runtimeHostPermissions") or {}).get(
            "hostAccess"
        )
        require(host_access in {"ON_SPECIFIC_SITES", "ON_ALL_SITES"}, "runtime host access was not enabled")
        return {
            "id": extension_id,
            "name": expected_name,
            "version": expected_version,
            "host_access": host_access,
        }
    finally:
        session.close()
        endpoint.close_target(target["id"])


def popup_session(endpoint: BrowserEndpoint, extension_id: str) -> tuple[dict[str, Any], CDP]:
    target, session = target_session(
        endpoint,
        f"chrome-extension://{extension_id}/dist/popup/popup.html",
    )
    wait_document(session)
    poll(
        lambda: session.evaluate("typeof chrome?.runtime?.sendMessage === 'function'"),
        bool,
        "extension popup API did not become available",
    )
    return target, session


def permissions_ready(session: CDP) -> bool:
    return bool(
        session.evaluate(
            "(async()=>await chrome.permissions.contains({origins:['http://*/*','https://*/*']}))()"
        )
    )


def grant_protection_permissions(session: CDP) -> bool:
    if permissions_ready(session):
        return False
    granted = session.evaluate(
        "(async()=>await chrome.permissions.request("
        "{origins:['http://*/*','https://*/*']}))()",
        user_gesture=True,
    )
    require(granted is True, "browser-wide protection permission was not granted")
    require(permissions_ready(session), "granted browser-wide protection permission is not active")
    return True


def enroll(session: CDP, gateway_url: str, app_id: str, email: str) -> dict[str, Any]:
    require(permissions_ready(session), "browser-wide protection permission is absent")
    script = """
    (()=>{
      const set=(id,value)=>{const element=document.getElementById(id);element.value=value;
        element.dispatchEvent(new Event('input',{bubbles:true}));};
      set('gw-url',%s);set('app-id',%s);set('user-email',%s);
      document.getElementById('btn-enroll').click();return true;
    })()
    """ % (json.dumps(gateway_url), json.dumps(app_id), json.dumps(email))
    session.evaluate(script, user_gesture=True)

    def status() -> Any:
        return session.evaluate("(async()=>await chrome.runtime.sendMessage({type:'GET_STATUS'}))()")

    result = poll(
        status,
        lambda value: isinstance(value, dict)
        and value.get("enrolled") is True
        and value.get("enforcement_ready") is True
        and value.get("missing_application_origins") == [],
        "extension enrollment did not reach enforcement-ready",
        timeout=30.0,
    )
    require(permissions_ready(session), "enrollment did not retain browser-wide protection permission")
    require(isinstance(result.get("last_sync"), str) and result["last_sync"], "extension sync time is missing")
    return result


def sanitized_state(session: CDP) -> dict[str, Any]:
    script = """
    (async()=>{
      const local=await chrome.storage.local.get(null);
      const session=await chrome.storage.session.get(null);
      let bundle=null;
      if(local.sensor_bundle&&typeof local.sensor_bundle.signed_payload==='string'){
        bundle=JSON.parse(new TextDecoder().decode(Uint8Array.from(
          atob(local.sensor_bundle.signed_payload),c=>c.charCodeAt(0))));
      }
      return {
        local_keys:Object.keys(local).sort(),session_keys:Object.keys(session).sort(),
        refresh_token_present:typeof local.refresh_token==='string'&&local.refresh_token.length>0,
        access_token_local_present:Object.hasOwn(local,'access_token'),
        access_token_session_present:typeof session.access_token==='string'&&session.access_token.length>0,
        app_id:local.app_id||'',tenant_id:local.tenant_id||'',device_id:local.wcf_device_id||'',
        gateway_url:local.gateway_url||'',event_queue_length:Array.isArray(local.event_queue)?local.event_queue.length:0,
        jwks:local.bundle_jwks||null,
        bundle:bundle?{
          version:bundle.version,policy_version:bundle.policy_version,bundle_version:bundle.bundle_version,
          assigned_role:bundle.assigned_role,application_policy:bundle.application_policy,
          managed_rules:bundle.managed_rules,custom_rules:bundle.custom_rules,
          evidence_proof:bundle.evidence_proof,
        }:null,
      };
    })()
    """
    state = session.evaluate(script)
    require(isinstance(state, dict) and isinstance(state.get("bundle"), dict), "signed bundle is absent")
    require(state.get("refresh_token_present") is True, "persistent refresh credential is absent")
    require(state.get("access_token_local_present") is False, "access credential leaked into local storage")
    require(state.get("access_token_session_present") is True, "session access credential is absent")
    require(isinstance(state.get("device_id"), str) and state["device_id"].startswith("ext-"), "device ID is invalid")
    return state


def sync_and_flush(session: CDP) -> dict[str, Any]:
    sync = session.evaluate("(async()=>await chrome.runtime.sendMessage({type:'SYNC_BUNDLE'}))()")
    require(isinstance(sync, dict) and sync.get("ok") is True, f"extension policy sync failed: {sync}")
    completion = session.evaluate(
        "(async()=>await chrome.runtime.sendMessage({type:'QA_TELEMETRY_BARRIER'}))()",
        response_timeout=35.0,
    )
    require(
        isinstance(completion, dict) and completion.get("ok") is True,
        f"extension telemetry did not reach completion: {completion}",
    )
    require(completion.get("pending_usage_posts") == 0, "extension usage POST is still pending")
    require(completion.get("queued_sensor_events") == 0, "extension sensor events remain queued")
    return {**sync, "telemetry_completion": completion}


def wait_fetch_hook_ready(session: CDP, case_id: str) -> None:
    """Wait until the packaged MAIN-world fetch observer owns window.fetch.

    A document can be complete before the extension's asynchronous policy
    initialization has injected fetch-hook.js.  Submitting during that gap is
    not a valid qualification of extension usage capture: the page request can
    finish without ever producing a REPORT_USAGE message for the service
    worker's telemetry barrier to observe.
    """
    poll(
        lambda: session.evaluate(
            "(()=>{const source=Function.prototype.toString.call(window.fetch);"
            "return source.includes('_fetch.apply')&&source.includes('bodyPromise');})()"
        ),
        lambda value: value is True,
        f"packaged fetch observer did not become ready for {case_id}",
    )


def wait_gateway_usage_receipt(
    session: CDP,
    gateway_url: str,
    device_id: str,
    expected_path: str,
    case_id: str,
    *,
    timeout: float = 20.0,
) -> dict[str, Any]:
    """Keep the synthetic user page open until its unique usage row persists."""
    require(expected_path.startswith("/") and "?" not in expected_path and "#" not in expected_path,
            f"expected usage path is invalid for {case_id}")
    script = """
    (async()=>{
      const response=await fetch(%s+'/report',{cache:'no-store'});
      if(!response.ok) throw new Error('gateway report HTTP '+response.status);
      const report=await response.json();
      const matches=(report.usage_events||[]).filter(event=>
        event.source==='extension'&&event.device_id===%s&&event.path===%s);
      return {
        count:matches.length,
        receipts:matches.map(event=>({
          request_id:event.request_id||'',path:event.path||'',host:event.host||'',
          provider:event.provider||'',model:event.model||'',
          input_tokens:event.input_tokens||0,output_tokens:event.output_tokens||0,
          total_tokens:event.total_tokens||0,status_code:event.status_code||0,
        })),
      };
    })()
    """ % (
        json.dumps(gateway_url.rstrip("/")),
        json.dumps(device_id),
        json.dumps(expected_path),
    )
    observed = poll(
        lambda: session.evaluate(script),
        lambda value: isinstance(value, dict) and value.get("count") == 1,
        f"gateway did not persist the unique usage receipt for {case_id}",
        timeout=timeout,
    )
    receipts = observed.get("receipts") or []
    require(len(receipts) == 1 and isinstance(receipts[0].get("request_id"), str)
            and receipts[0]["request_id"],
            f"gateway usage receipt is invalid for {case_id}")
    return receipts[0]


def wait_gateway_device_counts(
    session: CDP,
    gateway_url: str,
    device_id: str,
    expected_usage: int,
    expected_sensor: int,
) -> dict[str, int]:
    script = """
    (async()=>{
      const response=await fetch(%s+'/report',{cache:'no-store'});
      if(!response.ok) throw new Error('gateway report HTTP '+response.status);
      const report=await response.json();
      return {
        usage:(report.usage_events||[]).filter(
          event=>event.source==='extension'&&event.device_id===%s).length,
        sensor:(report.sensor_events||[]).filter(event=>event.device_id===%s).length,
      };
    })()
    """ % (
        json.dumps(gateway_url.rstrip("/")),
        json.dumps(device_id),
        json.dumps(device_id),
    )
    return poll(
        lambda: session.evaluate(script),
        lambda value: isinstance(value, dict) and
        value.get("usage") == expected_usage and value.get("sensor") == expected_sensor,
        f"gateway did not persist exact extension telemetry for {device_id}",
        timeout=30.0,
    )


def expected_cases(corpus_path: Path, desktop_report_path: Path) -> list[dict[str, Any]]:
    corpus = json.loads(corpus_path.read_text(encoding="utf-8"))
    report = json.loads(desktop_report_path.read_text(encoding="utf-8"))
    require(isinstance(corpus, list) and len(corpus) == 51, "managed corpus must contain 51 cases")
    raw_desktop_results = report.get("results") or []
    desktop_results = {
        item["id"]: item for item in raw_desktop_results
        if isinstance(item, dict) and isinstance(item.get("id"), str)
    }
    require(report.get("ok") is True and len(raw_desktop_results) == 121 and
            len(desktop_results) == 121,
            "desktop oracle must contain 121 unique full-matrix policy cases")
    require(report.get("managed_rules_tested") == 51 and
            report.get("managed_near_misses_tested") == 51 and
            report.get("custom_positive_rules_tested") == 7 and
            report.get("custom_near_misses_tested") == 7 and
            report.get("custom_facet_controls_tested") == 3 and
            report.get("custom_exception_pair_verified") is True and
            report.get("custom_priority_override_verified") is True,
            "desktop oracle does not prove every managed/custom control")
    cases = [{
        "id": "baseline",
        "sample": "ordinary synthetic Gemini credential-free acceptance",
        "request_style": "gemini_streamgenerate",
        "expected_model": "gemini-2.5-flash",
        "expected_input_tokens": 7,
        "expected_output_tokens": 3,
    }]
    for item in corpus:
        require(isinstance(item.get("id"), str) and isinstance(item.get("sample"), str) and
                isinstance(item.get("near_miss"), str) and item["near_miss"],
                "managed corpus case is incomplete")
        cases.append({"id": item["id"], "sample": item["sample"]})
        cases.append({"id": item["id"] + "-near-miss", "sample": item["near_miss"]})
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
    for case_id, sample in custom_samples.items():
        cases.append({"id": case_id, "sample": sample})
        cases.append({
            "id": case_id + "-near-miss",
            "sample": "ordinary synthetic custom-rule near miss for " + case_id.rsplit("-", 1)[-1],
        })
    cases.extend([
        {
            "id": "release-smoke-application-keyword-control",
            "sample": "ordinary synthetic application facet control",
        },
        {
            "id": "release-smoke-role-keyword-control",
            "sample": "ordinary synthetic role facet control",
        },
        {
            "id": "release-smoke-data-type-control",
            "sample": "wcf-release-smoke-data api_key = synthetic_short",
        },
        {
            "id": "release-smoke-exception-bypass",
            "sample": "wcf-release-smoke-exception approved-smoke-exception",
        },
    ])
    require(len(cases) == 121 and len({item["id"] for item in cases}) == 121,
            "extension case matrix must contain 121 unique cases")
    require(set(desktop_results) == {item["id"] for item in cases},
            "desktop oracle and extension case identities differ")
    for item in cases:
        oracle = desktop_results.get(item["id"])
        require(oracle is not None, f"desktop oracle is missing {item['id']}")
        status = oracle.get("status")
        require(status in {200, 403}, f"desktop oracle status is invalid for {item['id']}")
        item["expected_block"] = status == 403
        item["expected_matched_rules"] = oracle.get("matched_rules") or []
        item["expected_rule_outcomes"] = oracle.get("rule_outcomes") or []
        item["expected_application"] = {
            "service_id": oracle.get("application_id") or "",
            "intent": oracle.get("application_intent") or "",
            "disposition": oracle.get("application_disposition") or "",
            "reason_code": oracle.get("application_reason") or "",
        }
    return cases


def policy_verdict(
    session: CDP,
    text: str,
    domain: str,
    item: dict[str, Any],
    policy_version: str,
    bundle_version: str,
) -> dict[str, Any]:
    observed = session.evaluate(
        "(async()=>await chrome.runtime.sendMessage("
        f"{{type:'CHECK_VERDICT',text:{json.dumps(text)},domain:{json.dumps(domain)}}}))()"
    )
    require(isinstance(observed, dict) and isinstance(observed.get("verdict"), dict),
            f"extension verdict is invalid for {item['id']}: {observed}")
    verdict = observed["verdict"]
    expected_outcomes = item.get("expected_rule_outcomes") or []
    expected_rule_ids = [outcome["rule_id"] for outcome in expected_outcomes]
    require(verdict.get("action") == ("block" if item["expected_block"] else "allow"),
            f"extension action disagrees for {item['id']}")
    require(verdict.get("matched_rules") == expected_rule_ids,
            f"extension rule order disagrees for {item['id']}: {verdict.get('matched_rules')}")
    require((verdict.get("rule_outcomes") or []) == expected_outcomes,
            f"extension rule outcomes disagree for {item['id']}")
    require(verdict.get("policy_version") == policy_version and
            verdict.get("bundle_version") == bundle_version,
            f"extension signed policy identity disagrees for {item['id']}")
    expected_application = item.get("expected_application")
    if expected_application is not None:
        application = verdict.get("application_decision") or {}
        for key, expected in expected_application.items():
            require(application.get(key) == expected,
                    f"extension application {key} disagrees for {item['id']}")
    return verdict


def exercise_case(
    endpoint: BrowserEndpoint,
    verdict_session: CDP,
    base_url: str,
    profile_name: str,
    item: dict[str, Any],
    policy_version: str,
    bundle_version: str,
    gateway_usage_context: tuple[str, str] | None = None,
) -> dict[str, Any]:
    slug = urllib.parse.quote(item["id"], safe="-")
    url = f"{base_url.rstrip('/')}/{urllib.parse.quote(profile_name, safe='-')}/{slug}"
    if item.get("request_style") == "gemini_streamgenerate":
        url += "?wcf_fixture=gemini_streamgenerate"
    target, session = target_session(endpoint, url)
    try:
        wait_document(session)
        poll(
            lambda: session.evaluate("Boolean(document.getElementById('wcf-extension-e2e-prompt'))"),
            bool,
            f"test composer did not load for {item['id']}",
        )
        wait_fetch_hook_ready(session, item["id"])
        prompt = f"{item['sample']} [wcf-extension-case:{profile_name}:{item['id']}]"
        session.evaluate(
            "(()=>{const e=document.getElementById('wcf-extension-e2e-prompt');"
            f"e.value={json.dumps(prompt)};e.dispatchEvent(new Event('input',{{bubbles:true}}));return true;}})()"
        )
        # A real user pauses between typing and clicking. Polling the background
        # directly would bypass the content adapter we are qualifying.
        time.sleep(0.2)
        observed_verdict = policy_verdict(
            verdict_session,
            prompt,
            urllib.parse.urlsplit(url).hostname or "",
            item,
            policy_version,
            bundle_version,
        )
        session.evaluate("document.getElementById('wcf-extension-e2e-submit').click()", user_gesture=True)

        def page_result() -> Any:
            return session.evaluate(
                "(()=>({submissions:window.__wcfSubmissionCount||0,"
                "response:window.__wcfLastResponse||null,"
                "overlay:Boolean(document.getElementById('wcf-sensor-overlay'))}))()"
            )

        if item["expected_block"]:
            state = poll(
                page_result,
                lambda value: isinstance(value, dict) and value.get("overlay") is True,
                f"blocked case {item['id']} did not show the extension overlay",
            )
            time.sleep(0.2)
            state = page_result()
            require(state.get("submissions") == 0 and state.get("response") is None,
                    f"blocked case {item['id']} reached the page submit handler")
        else:
            state = poll(
                page_result,
                lambda value: isinstance(value, dict)
                and value.get("submissions") == 1
                and isinstance(value.get("response"), dict)
                and value["response"].get("status") == 200,
                f"allowed case {item['id']} did not complete one real fetch",
                timeout=20.0,
            )
            require(state.get("overlay") is False, f"allowed case {item['id']} showed a block overlay")
        request_path = (
            "/_/BardChatUi/data/assistant.lamda.BardFrontendService/StreamGenerate"
            if item.get("request_style") == "gemini_streamgenerate"
            else urllib.parse.urlsplit(url).path + "/v1/chat/completions"
        )
        usage_receipt = None
        if not item["expected_block"] and gateway_usage_context is not None:
            gateway_url, device_id = gateway_usage_context
            usage_receipt = wait_gateway_usage_receipt(
                verdict_session,
                gateway_url,
                device_id,
                request_path,
                item["id"],
            )
        return {
            "id": item["id"],
            "domain": urllib.parse.urlsplit(url).hostname,
            "path": request_path,
            "expected_block": item["expected_block"],
            "expected_matched_rules": item["expected_matched_rules"],
            "expected_rule_outcomes": item["expected_rule_outcomes"],
            "expected_application": item.get("expected_application"),
            "policy_version": policy_version,
            "bundle_version": bundle_version,
            "observed_verdict": observed_verdict,
            "submission_count": state.get("submissions"),
            "overlay": state.get("overlay"),
            "response_status": (state.get("response") or {}).get("status"),
            "request_style": item.get("request_style", "chat_completions"),
            "expected_model": item.get("expected_model", "claude-smoke"),
            "expected_input_tokens": item.get("expected_input_tokens", 3),
            "expected_output_tokens": item.get("expected_output_tokens", 2),
            "usage_receipt": usage_receipt,
        }
    finally:
        session.close()
        endpoint.close_target(target["id"])


def set_policy_phase(
    session: CDP,
    gateway_url: str,
    app_id: str,
    device_id: str,
    phase: str,
) -> dict[str, Any]:
    script = """
    (async()=>{
      const {access_token}=await chrome.storage.session.get('access_token');
      if(typeof access_token!=='string'||!access_token) throw new Error('access token unavailable');
      const response=await fetch(%s+'/test/policy-phase',{
        method:'POST',headers:{'Content-Type':'application/json','Authorization':'Bearer '+access_token},
        body:JSON.stringify({app_id:%s,device_id:%s,phase:%s})
      });
      const body=await response.json().catch(()=>null);
      return {status:response.status,body};
    })()
    """ % (
        json.dumps(gateway_url.rstrip("/")),
        json.dumps(app_id),
        json.dumps(device_id),
        json.dumps(phase),
    )
    result = session.evaluate(script)
    require(isinstance(result, dict) and result.get("status") == 200 and
            isinstance(result.get("body"), dict) and result["body"].get("ok") is True,
            f"gateway rejected policy phase {phase}: {result}")
    sync = session.evaluate("(async()=>await chrome.runtime.sendMessage({type:'SYNC_BUNDLE'}))()")
    require(isinstance(sync, dict) and sync.get("ok") is True,
            f"extension did not synchronize policy phase {phase}: {sync}")
    state = sanitized_state(session)
    require(state["bundle"].get("policy_version") == result["body"].get("policy_version") and
            state["bundle"].get("bundle_version") == result["body"].get("bundle_version"),
            f"extension cached the wrong signed bundle for phase {phase}")
    return {"phase": phase, "response": result["body"], "state": state}


def application_navigation(
    endpoint: BrowserEndpoint,
    extension_id: str,
    url: str,
    expected_block: bool,
) -> dict[str, Any]:
    target, session = target_session(endpoint, url)
    try:
        def navigation_state() -> Any:
            return session.evaluate(
                "(()=>({href:location.href,host:location.hostname,"
                "composer:Boolean(document.getElementById('wcf-extension-e2e-prompt')),"
                "body:(document.body?.innerText||'').slice(0,500)}))()"
            )

        if expected_block:
            expected_prefix = f"chrome-extension://{extension_id}/dist/blocked/blocked.html"
            observed = poll(
                navigation_state,
                lambda value: isinstance(value, dict) and
                str(value.get("href") or "").startswith(expected_prefix),
                f"application navigation was not blocked: {url}",
            )
            require(observed.get("composer") is False, "blocked application loaded its composer")
        else:
            expected_host = urllib.parse.urlsplit(url).hostname
            observed = poll(
                navigation_state,
                lambda value: isinstance(value, dict) and value.get("host") == expected_host and
                value.get("composer") is True,
                f"allowed application did not load its composer: {url}",
            )
        return {
            "requested_host": urllib.parse.urlsplit(url).hostname,
            "expected_block": expected_block,
            "final_scheme": urllib.parse.urlsplit(observed["href"]).scheme,
            "final_host": urllib.parse.urlsplit(observed["href"]).hostname,
            "blocked_page": str(observed["href"]).startswith(f"chrome-extension://{extension_id}/"),
        }
    finally:
        session.close()
        endpoint.close_target(target["id"])


def rule_outcome(bundle: dict[str, Any], rule_id: str) -> dict[str, Any]:
    for rule in [*(bundle.get("managed_rules") or []), *(bundle.get("custom_rules") or [])]:
        if rule.get("id") != rule_id:
            continue
        version = str(rule.get("version") or "")
        configured = rule.get("configured_action")
        effective = rule.get("effective_action")
        return {
            "rule_id": rule_id,
            "rule_version": version,
            "configured_action": configured,
            "effective_action": effective,
            "override_applied": configured != effective,
            "outcome": effective,
        }
    raise RuntimeError(f"signed bundle is missing rule {rule_id}")


def corpus_sample(corpus_path: Path, rule_id: str) -> str:
    corpus = json.loads(corpus_path.read_text(encoding="utf-8"))
    matches = [item.get("sample") for item in corpus if item.get("id") == rule_id]
    require(len(matches) == 1 and isinstance(matches[0], str), f"corpus is missing {rule_id}")
    return matches[0]


def application_phase_matrix(
    endpoint: BrowserEndpoint,
    popup: CDP,
    extension_id: str,
    gateway_url: str,
    app_id: str,
    device_id: str,
    profile_name: str,
    page_base_url: str,
    corpus_path: Path,
) -> list[dict[str, Any]]:
    parsed_base = urllib.parse.urlsplit(page_base_url)
    require(parsed_base.scheme == "https" and parsed_base.hostname,
            "application phase base URL must be HTTPS")
    unlisted_netloc = "unlisted-ai.test"
    if parsed_base.port is not None:
        unlisted_netloc += f":{parsed_base.port}"
    unlisted_base = urllib.parse.urlunsplit(
        (parsed_base.scheme, unlisted_netloc, parsed_base.path, "", "")
    )
    phases: list[dict[str, Any]] = []

    monitor = set_policy_phase(popup, gateway_url, app_id, device_id, "monitor")
    monitor_bundle = monitor["state"]["bundle"]
    monitor_case = {
        "id": "phase-monitor-unlisted",
        "sample": "ordinary synthetic application monitor prompt",
        "expected_block": False,
        "expected_matched_rules": ["application-policy"],
        "expected_rule_outcomes": [],
        "expected_application": {
            "service_id": "", "intent": "inherit", "disposition": "monitor",
            "reason_code": "application_monitor_only",
        },
    }
    monitor["cases"] = [exercise_case(
        endpoint, popup, unlisted_base, profile_name, monitor_case,
        monitor_bundle["policy_version"], monitor_bundle["bundle_version"],
        (gateway_url, device_id),
    )]
    phases.append(monitor)

    denylist = set_policy_phase(popup, gateway_url, app_id, device_id, "denylist")
    denylist_navigation = application_navigation(
        endpoint,
        extension_id,
        f"{page_base_url.rstrip('/')}/{urllib.parse.quote(profile_name, safe='-')}/phase-denylist",
        True,
    )
    denylist_navigation.update({
        "policy_version": denylist["state"]["bundle"]["policy_version"],
        "bundle_version": denylist["state"]["bundle"]["bundle_version"],
        "expected_application": {
            "service_id": "claude", "intent": "block", "disposition": "block",
            "reason_code": "application_denylisted",
        },
    })
    denylist["navigations"] = [denylist_navigation]
    phases.append(denylist)

    allowlist = set_policy_phase(popup, gateway_url, app_id, device_id, "allowlist")
    allowlist_navigation = application_navigation(
        endpoint,
        extension_id,
        f"{unlisted_base.rstrip('/')}/{urllib.parse.quote(profile_name, safe='-')}/phase-allowlist-unlisted",
        True,
    )
    allowlist_navigation.update({
        "policy_version": allowlist["state"]["bundle"]["policy_version"],
        "bundle_version": allowlist["state"]["bundle"]["bundle_version"],
        "expected_application": {
            "service_id": "", "intent": "inherit", "disposition": "block",
            "reason_code": "application_not_allowlisted",
        },
    })
    allowlist["navigations"] = [allowlist_navigation]
    allow_bundle = allowlist["state"]["bundle"]
    allow_case = {
        "id": "phase-allowlist-claude",
        "sample": "ordinary synthetic allowlisted application prompt",
        "expected_block": False,
        "expected_matched_rules": [],
        "expected_rule_outcomes": [],
        "expected_application": {
            "service_id": "claude", "intent": "allow", "disposition": "allow",
            "reason_code": "application_allowlisted",
        },
    }
    allowlist["cases"] = [exercise_case(
        endpoint, popup, page_base_url, profile_name, allow_case,
        allow_bundle["policy_version"], allow_bundle["bundle_version"],
        (gateway_url, device_id),
    )]
    phases.append(allowlist)

    controls = set_policy_phase(popup, gateway_url, app_id, device_id, "rule-controls")
    control_bundle = controls["state"]["bundle"]
    managed = {rule["id"]: rule for rule in control_bundle.get("managed_rules") or []}
    require(managed.get("R-EN-PI-001", {}).get("status") == "disabled",
            "rule-controls did not disable R-EN-PI-001")
    application = {
        "service_id": "claude", "intent": "inherit", "disposition": "monitor",
        "reason_code": "application_monitor_only",
    }
    r2 = rule_outcome(control_bundle, "R-EN-PI-002")
    r3 = rule_outcome(control_bundle, "R-EN-PI-003")
    custom_monitor = rule_outcome(control_bundle, "release-smoke-monitor")
    custom_block = rule_outcome(control_bundle, "release-smoke-block")
    custom_application = rule_outcome(control_bundle, "release-smoke-application")
    control_cases = [
        {
            "id": "phase-control-disabled-managed",
            "sample": corpus_sample(corpus_path, "R-EN-PI-001"),
            "expected_block": False,
            "expected_matched_rules": ["application-policy"],
            "expected_rule_outcomes": [],
            "expected_application": application,
        },
        {
            "id": "phase-control-monitor-to-block",
            "sample": corpus_sample(corpus_path, "R-EN-PI-002"),
            "expected_block": True,
            "expected_matched_rules": ["application-policy", "R-EN-PI-002"],
            "expected_rule_outcomes": [r2],
            "expected_application": application,
        },
        {
            "id": "phase-control-cross-source-priority",
            "sample": "wcf-release-smoke-monitor " + corpus_sample(corpus_path, "R-EN-PI-002"),
            "expected_block": False,
            "expected_matched_rules": ["application-policy", "release-smoke-monitor", "R-EN-PI-002"],
            "expected_rule_outcomes": [custom_monitor, r2],
            "expected_application": application,
        },
        {
            "id": "phase-control-block-before-monitor",
            "sample": "wcf-release-smoke-block " + corpus_sample(corpus_path, "R-EN-PI-003"),
            "expected_block": True,
            "expected_matched_rules": ["application-policy", "release-smoke-block", "R-EN-PI-003"],
            "expected_rule_outcomes": [custom_block, r3],
            "expected_application": application,
        },
        {
            "id": "phase-control-lexical-id-tie",
            "sample": "wcf-release-smoke-application wcf-release-smoke-block",
            "expected_block": True,
            "expected_matched_rules": [
                "application-policy", "release-smoke-application", "release-smoke-block",
            ],
            "expected_rule_outcomes": [custom_application, custom_block],
            "expected_application": application,
        },
    ]
    controls["cases"] = [exercise_case(
        endpoint, popup, page_base_url, profile_name, item,
        control_bundle["policy_version"], control_bundle["bundle_version"],
        (gateway_url, device_id),
    ) for item in control_cases]
    phases.append(controls)
    return phases


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--profile-dir", required=True, type=Path)
    parser.add_argument("--gateway-url", default="http://127.0.0.1:18431")
    parser.add_argument("--app-id", default="smoke-new-app")
    parser.add_argument("--email", required=True)
    parser.add_argument("--profile-name", required=True)
    parser.add_argument("--extension-name", default="Bypass Gateway Sensor")
    parser.add_argument("--expected-extension-version", default="0.2.0")
    parser.add_argument("--corpus", required=True, type=Path)
    parser.add_argument("--desktop-report", required=True, type=Path)
    parser.add_argument("--page-base-url", default="https://claude.ai/extension-e2e")
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--resume", action="store_true")
    args = parser.parse_args()

    require(args.profile_dir.is_dir() and not args.profile_dir.is_symlink(), "profile directory is invalid")
    require(args.corpus.is_file() and not args.corpus.is_symlink(), "managed corpus is invalid")
    require(args.desktop_report.is_file() and not args.desktop_report.is_symlink(), "desktop oracle is invalid")
    require(args.output.parent.is_dir() and not args.output.parent.is_symlink(), "output parent is invalid")
    require(not args.output.exists() and not args.output.is_symlink(), "output path already exists")

    endpoint = BrowserEndpoint.from_profile(args.profile_dir)
    extension = extension_info(
        endpoint,
        args.extension_name,
        args.expected_extension_version,
    )
    popup_target, popup = popup_session(endpoint, extension["id"])
    try:
        permission_granted = False
        if args.resume:
            status = poll(
                lambda: popup.evaluate("(async()=>await chrome.runtime.sendMessage({type:'GET_STATUS'}))()"),
                lambda value: isinstance(value, dict)
                and value.get("enrolled") is True
                and value.get("enforcement_ready") is True,
                "restarted extension profile did not restore enforcement",
                timeout=30.0,
            )
        else:
            permission_granted = grant_protection_permissions(popup)
            status = enroll(popup, args.gateway_url, args.app_id, args.email)
        require(permissions_ready(popup), "browser-wide protection permission is absent")
        state = sanitized_state(popup)
        require(state.get("app_id") == args.app_id, "stored App ID is wrong")
        require(state.get("gateway_url") == args.gateway_url.rstrip("/"), "stored gateway URL is wrong")
        managed = state["bundle"].get("managed_rules") or []
        custom = state["bundle"].get("custom_rules") or []
        require(len(managed) == 51, "signed sensor bundle does not contain 51 managed controls")
        require(len(custom) == 7, "signed sensor bundle does not contain seven custom controls")

        cases: list[dict[str, Any]] = []
        application_phases: list[dict[str, Any]] = []
        if not args.resume:
            for item in expected_cases(args.corpus, args.desktop_report):
                cases.append(exercise_case(
                    endpoint,
                    popup,
                    args.page_base_url,
                    args.profile_name,
                    item,
                    state["bundle"]["policy_version"],
                    state["bundle"]["bundle_version"],
                    (args.gateway_url, state["device_id"]),
                ))
            application_phases = application_phase_matrix(
                endpoint,
                popup,
                extension["id"],
                args.gateway_url,
                args.app_id,
                state["device_id"],
                args.profile_name,
                args.page_base_url,
                args.corpus,
            )
        sync = sync_and_flush(popup)
        gateway_counts: dict[str, int] | None = None
        if not args.resume:
            gateway_counts = wait_gateway_device_counts(
                popup,
                args.gateway_url,
                state["device_id"],
                85,
                192,
            )
        final_state = sanitized_state(popup)
        output = {
            "ok": True,
            "profile": args.profile_name,
            "extension": extension,
            "permissions": {
                "http_all": True,
                "https_all": True,
                "granted_this_run": permission_granted,
            },
            "status": status,
            "sync": sync,
            "gateway_device_counts": gateway_counts,
            "state": state,
            "final_queue_length": final_state["event_queue_length"],
            "cases": cases,
            "application_policy_phases": application_phases,
            "resumed": args.resume,
        }
        descriptor = os.open(args.output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            stream.write(json.dumps(output, indent=2, sort_keys=True) + "\n")
    finally:
        popup.close()
        endpoint.close_target(popup_target["id"])
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as error:  # noqa: BLE001 - concise terminal diagnostic
        print(f"linux-extension-cdp: {error}", file=sys.stderr)
        raise SystemExit(1)
