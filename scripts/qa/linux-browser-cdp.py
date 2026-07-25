#!/usr/bin/env python3
"""Bounded native Chromium navigation and screenshot evidence through CDP.

The owning shell harness starts and stops Chromium. This helper connects to the
loopback endpoint published in the profile's ``DevToolsActivePort`` file, owns
only the tab it creates, and emits sanitized evidence without browser profile
paths or page bodies.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import importlib.util
import json
import math
import os
import pathlib
import re
import stat
import struct
import sys
import urllib.parse
import zlib
from typing import Any, Sequence


QUALIFICATION_CONTRACT = "linux_browser_cdp_v1"
CERTIFICATE_ERROR = "net::ERR_CERT_AUTHORITY_INVALID"
MAX_MARKER_BYTES = 4096
MAX_DEVTOOLS_ACTIVE_PORT_BYTES = 4096
MAX_SCREENSHOT_BYTES = 10 << 20
MAX_SCREENSHOT_DECODED_BYTES = 64 << 20
MAX_SCREENSHOT_DIMENSION = 8192
MAX_SCREENSHOT_PIXELS = 32 << 20
PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
VALID_WINDOW_STATES = {"normal", "minimized", "maximized", "fullscreen"}


class BrowserQualificationFailure(RuntimeError):
    """Raised when browser evidence violates the bounded contract."""


def require(condition: bool, message: str) -> None:
    if not condition:
        raise BrowserQualificationFailure(message)


def load_cdp_support(path: pathlib.Path) -> Any:
    """Load the existing loopback-only CDP transport as a trusted local module."""
    require(path.is_file() and not path.is_symlink(), "CDP support helper is invalid")
    spec = importlib.util.spec_from_file_location("wcf_linux_browser_cdp_support", path)
    require(spec is not None and spec.loader is not None, "cannot load CDP support helper")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def read_devtools_active_port(profile: pathlib.Path) -> tuple[int, str]:
    """Read the complete, bounded Chromium endpoint descriptor without following links."""
    active_port = profile / "DevToolsActivePort"
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    if hasattr(os, "O_CLOEXEC"):
        flags |= os.O_CLOEXEC
    try:
        descriptor = os.open(active_port, flags)
    except (FileNotFoundError, OSError) as error:
        raise BrowserQualificationFailure("DevToolsActivePort is unavailable") from error
    try:
        info = os.fstat(descriptor)
        require(stat.S_ISREG(info.st_mode), "DevToolsActivePort is not a regular file")
        require(0 < info.st_size <= MAX_DEVTOOLS_ACTIVE_PORT_BYTES,
                "DevToolsActivePort has an invalid size")
        payload = bytearray()
        while len(payload) <= MAX_DEVTOOLS_ACTIVE_PORT_BYTES:
            block = os.read(descriptor, min(1024, MAX_DEVTOOLS_ACTIVE_PORT_BYTES + 1 - len(payload)))
            if not block:
                break
            payload.extend(block)
        require(0 < len(payload) <= MAX_DEVTOOLS_ACTIVE_PORT_BYTES,
                "DevToolsActivePort exceeds the evidence limit")
    finally:
        os.close(descriptor)
    try:
        text = bytes(payload).decode("ascii")
    except UnicodeDecodeError as error:
        raise BrowserQualificationFailure("DevToolsActivePort is not ASCII") from error
    # Chromium writes the descriptor as ``port + "\n" + browser_guid`` with
    # no terminal newline.  Accept one optional terminal newline as well, but
    # split only on LF so other ASCII line separators cannot broaden the
    # two-field format.
    lines = text.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    require(len(lines) == 2, "DevToolsActivePort must contain exactly two lines")
    require(re.fullmatch(r"[0-9]+", lines[0]) is not None,
            "DevToolsActivePort port is invalid")
    port = int(lines[0])
    require(1 <= port <= 65535, "DevToolsActivePort port is out of range")
    browser_path = lines[1]
    require(re.fullmatch(r"/devtools/browser/[A-Za-z0-9._-]+", browser_path) is not None,
            "DevToolsActivePort browser path is invalid")
    return port, browser_path


def verify_devtools_active_port(profile: pathlib.Path, support: Any, endpoint: Any) -> None:
    """Bind the profile descriptor to the live loopback browser WebSocket."""
    expected_port, expected_path = read_devtools_active_port(profile)
    require(getattr(endpoint, "host", None) in {"127.0.0.1", "localhost", "::1"},
            "CDP endpoint host is not loopback")
    require(getattr(endpoint, "port", None) == expected_port,
            "live CDP endpoint does not match DevToolsActivePort")
    version = support.http_json(f"{endpoint.base}/json/version", timeout=1.0)
    websocket_url = version.get("webSocketDebuggerUrl") if isinstance(version, dict) else None
    require(isinstance(websocket_url, str) and websocket_url,
            "live CDP endpoint omitted its browser WebSocket")
    try:
        parsed = urllib.parse.urlsplit(websocket_url)
        observed_port = parsed.port
    except ValueError as error:
        raise BrowserQualificationFailure("live browser WebSocket URL is invalid") from error
    require(parsed.scheme == "ws" and parsed.hostname in {"127.0.0.1", "localhost", "::1"},
            "live browser WebSocket is not loopback")
    require(parsed.username is None and parsed.password is None and not parsed.query and not parsed.fragment,
            "live browser WebSocket URL contains unsupported components")
    require(observed_port == expected_port and parsed.path == expected_path,
            "live browser WebSocket does not match DevToolsActivePort")


def validate_existing_directory(path: pathlib.Path, label: str) -> None:
    try:
        info = path.lstat()
    except FileNotFoundError as error:
        raise BrowserQualificationFailure(f"{label} does not exist") from error
    require(stat.S_ISDIR(info.st_mode) and not stat.S_ISLNK(info.st_mode), f"{label} is invalid")


def validate_new_file(path: pathlib.Path, label: str) -> None:
    require(path.name not in {"", ".", ".."}, f"{label} name is invalid")
    validate_existing_directory(path.parent, f"{label} parent")
    require(not path.exists() and not path.is_symlink(), f"{label} already exists")


def write_exclusive_bytes(path: pathlib.Path, payload: bytes) -> None:
    """Create one evidence file without replacement and force its mode to 0600."""
    validate_new_file(path, "evidence output")
    parent_flags = os.O_RDONLY
    if hasattr(os, "O_DIRECTORY"):
        parent_flags |= os.O_DIRECTORY
    if hasattr(os, "O_CLOEXEC"):
        parent_flags |= os.O_CLOEXEC
    parent_descriptor = os.open(path.parent, parent_flags)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    if hasattr(os, "O_CLOEXEC"):
        flags |= os.O_CLOEXEC
    descriptor = -1
    created = False
    try:
        descriptor = os.open(path.name, flags, 0o600, dir_fd=parent_descriptor)
        created = True
        os.fchmod(descriptor, 0o600)
        with os.fdopen(descriptor, "wb", closefd=False) as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        info = os.fstat(descriptor)
        require(stat.S_ISREG(info.st_mode), "evidence output is not a regular file")
        require(stat.S_IMODE(info.st_mode) == 0o600, "evidence output mode is not 0600")
    except Exception:
        if created:
            try:
                os.unlink(path.name, dir_fd=parent_descriptor)
            except FileNotFoundError:
                pass
        raise
    finally:
        if descriptor >= 0:
            os.close(descriptor)
        os.close(parent_descriptor)


def write_exclusive_json(path: pathlib.Path, value: Any) -> None:
    payload = (json.dumps(value, indent=2, sort_keys=True) + "\n").encode("utf-8")
    write_exclusive_bytes(path, payload)


def png_metadata(payload: bytes, *, max_bytes: int = MAX_SCREENSHOT_BYTES) -> dict[str, int]:
    """Validate a bounded PNG structure and return its dimensions."""
    require(isinstance(payload, bytes), "screenshot payload is not bytes")
    require(0 < len(payload) <= max_bytes, "screenshot PNG exceeds the evidence byte limit")
    require(payload.startswith(PNG_SIGNATURE), "screenshot payload is not a PNG")

    offset = len(PNG_SIGNATURE)
    chunk_index = 0
    width = 0
    height = 0
    bit_depth = 0
    color_type = -1
    interlace = -1
    idat_payload = bytearray()
    saw_idat = False
    saw_iend = False
    while offset < len(payload):
        require(offset + 12 <= len(payload), "screenshot PNG has a truncated chunk")
        length = struct.unpack(">I", payload[offset:offset + 4])[0]
        chunk_type = payload[offset + 4:offset + 8]
        data_start = offset + 8
        data_end = data_start + length
        chunk_end = data_end + 4
        require(chunk_end <= len(payload), "screenshot PNG chunk exceeds the payload")
        chunk_data = payload[data_start:data_end]
        expected_crc = struct.unpack(">I", payload[data_end:chunk_end])[0]
        actual_crc = zlib.crc32(chunk_type)
        actual_crc = zlib.crc32(chunk_data, actual_crc) & 0xFFFFFFFF
        require(expected_crc == actual_crc, "screenshot PNG chunk CRC is invalid")

        if chunk_index == 0:
            require(chunk_type == b"IHDR" and length == 13, "screenshot PNG does not start with IHDR")
            width, height, bit_depth, color_type, compression, filter_method, interlace = struct.unpack(
                ">IIBBBBB", chunk_data
            )
            allowed_depths = {
                0: {1, 2, 4, 8, 16},
                2: {8, 16},
                3: {1, 2, 4, 8},
                4: {8, 16},
                6: {8, 16},
            }
            require(color_type in allowed_depths and bit_depth in allowed_depths[color_type],
                    "screenshot PNG has an invalid color format")
            require(compression == 0 and filter_method == 0 and interlace in {0, 1},
                    "screenshot PNG has invalid encoding fields")
            require(0 < width <= MAX_SCREENSHOT_DIMENSION and 0 < height <= MAX_SCREENSHOT_DIMENSION,
                    "screenshot PNG dimensions exceed the evidence limit")
            require(width * height <= MAX_SCREENSHOT_PIXELS,
                    "screenshot PNG pixel count exceeds the evidence limit")
        elif chunk_type == b"IHDR":
            raise BrowserQualificationFailure("screenshot PNG contains multiple IHDR chunks")

        if chunk_type == b"IDAT":
            saw_idat = True
            idat_payload.extend(chunk_data)
        if chunk_type == b"IEND":
            require(length == 0, "screenshot PNG IEND chunk is invalid")
            saw_iend = True
            offset = chunk_end
            require(offset == len(payload), "screenshot PNG has trailing data")
            break

        offset = chunk_end
        chunk_index += 1

    require(width > 0 and height > 0, "screenshot PNG is missing IHDR")
    require(saw_idat, "screenshot PNG is missing image data")
    require(saw_iend, "screenshot PNG is missing IEND")
    require(interlace == 0, "screenshot PNG interlacing is unsupported")
    channels = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}[color_type]
    row_bytes = (width * channels * bit_depth + 7) // 8
    expected_decoded_size = height * (row_bytes + 1)
    require(expected_decoded_size <= MAX_SCREENSHOT_DECODED_BYTES,
            "screenshot PNG decoded size exceeds the evidence limit")
    try:
        decompressor = zlib.decompressobj()
        decoded = decompressor.decompress(bytes(idat_payload), expected_decoded_size + 1)
    except zlib.error as error:
        raise BrowserQualificationFailure("screenshot PNG image data is invalid") from error
    require(len(decoded) == expected_decoded_size and decompressor.eof
            and not decompressor.unconsumed_tail and not decompressor.unused_data,
            "screenshot PNG decoded image size is invalid")
    stride = row_bytes + 1
    require(all(decoded[offset] <= 4 for offset in range(0, len(decoded), stride)),
            "screenshot PNG contains an invalid row filter")
    return {"width": width, "height": height}


def capture_screenshot(session: Any, path: pathlib.Path) -> dict[str, Any]:
    """Capture one viewport PNG and retain only bounded, basename-only metadata."""
    validate_new_file(path, "screenshot")
    response = session.call(
        "Page.captureScreenshot",
        {"format": "png", "fromSurface": True, "captureBeyondViewport": False},
    )
    encoded = response.get("data") if isinstance(response, dict) else None
    require(isinstance(encoded, str) and encoded, "CDP screenshot response is invalid")
    maximum_encoded_size = ((MAX_SCREENSHOT_BYTES + 2) // 3) * 4
    require(len(encoded) <= maximum_encoded_size, "encoded screenshot exceeds the evidence byte limit")
    try:
        payload = base64.b64decode(encoded, validate=True)
    except (binascii.Error, ValueError, TypeError) as error:
        raise BrowserQualificationFailure("CDP screenshot is not valid base64") from error
    dimensions = png_metadata(payload)
    write_exclusive_bytes(path, payload)
    return {
        "file": path.name,
        "height": dimensions["height"],
        "mime_type": "image/png",
        "mode": "0600",
        "sha256": hashlib.sha256(payload).hexdigest(),
        "size": len(payload),
        "width": dimensions["width"],
    }


def _integer(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def window_bounds(session: Any, target_id: str) -> dict[str, Any]:
    """Return a strict, sanitized snapshot of the target's native window bounds."""
    require(isinstance(target_id, str) and target_id, "DevTools target ID is invalid")
    located = session.call("Browser.getWindowForTarget", {"targetId": target_id})
    window_id = located.get("windowId") if isinstance(located, dict) else None
    require(_integer(window_id) and window_id > 0, "browser window ID is invalid")
    observed = session.call("Browser.getWindowBounds", {"windowId": window_id})
    bounds = observed.get("bounds") if isinstance(observed, dict) else None
    require(isinstance(bounds, dict), "browser window bounds are invalid")
    state = bounds.get("windowState")
    require(state in VALID_WINDOW_STATES, "browser window state is invalid")
    require(state != "minimized", "browser window is minimized")
    for field in ("left", "top", "width", "height"):
        require(_integer(bounds.get(field)), f"browser window {field} is invalid")
    require(0 < bounds["width"] <= 32768 and 0 < bounds["height"] <= 32768,
            "browser window dimensions are invalid")
    return {
        "height": bounds["height"],
        "left": bounds["left"],
        "state": state,
        "top": bounds["top"],
        "width": bounds["width"],
        "window_id": window_id,
    }


def _document_state(session: Any, marker: str | None) -> Any:
    marker_expression = json.dumps(marker) if marker is not None else "null"
    return session.evaluate(
        "(()=>{"
        f"const marker={marker_expression};"
        "const body=document.body?.textContent||'';"
        "return {ready:document.readyState,url:location.href,"
        "marker_present:marker===null?null:body.includes(marker)};"
        "})()"
    )


def navigate_success(support: Any, session: Any, url: str, marker: str, timeout: float) -> dict[str, Any]:
    """Require an exact final URL and an exact body substring after complete load."""
    navigation = session.call("Page.navigate", {"url": url})
    require(isinstance(navigation, dict), "CDP navigation response is invalid")
    require(not navigation.get("errorText"), f"browser navigation failed: {navigation.get('errorText')}")
    require(navigation.get("isDownload") is not True, "browser navigation unexpectedly became a download")
    require(isinstance(navigation.get("frameId"), str) and bool(navigation["frameId"]),
            "successful navigation did not return a frame ID")
    require(isinstance(navigation.get("loaderId"), str) and bool(navigation["loaderId"]),
            "successful navigation did not return a loader ID")
    state = support.poll(
        lambda: _document_state(session, marker),
        lambda value: isinstance(value, dict)
        and value.get("ready") == "complete"
        and value.get("url") == url
        and value.get("marker_present") is True,
        "browser did not reach the exact URL and body marker",
        timeout=timeout,
    )
    return {
        "body_marker": {
            "length": len(marker.encode("utf-8")),
            "present": True,
            "sha256": hashlib.sha256(marker.encode("utf-8")).hexdigest(),
        },
        "document_ready_state": state["ready"],
        "error_text": "",
        "final_url": state["url"],
        "loader_id_present": True,
        "requested_url": url,
    }


def navigate_certificate_error(
    support: Any,
    session: Any,
    url: str,
    forbidden_marker: str | None,
    timeout: float,
) -> dict[str, Any]:
    """Require Chromium's exact untrusted-authority error and its rendered error document."""
    navigation = session.call("Page.navigate", {"url": url})
    require(isinstance(navigation, dict), "CDP navigation response is invalid")
    require(navigation.get("errorText") == CERTIFICATE_ERROR,
            f"browser returned the wrong certificate error: {navigation.get('errorText')}")
    require(navigation.get("isDownload") is not True, "certificate failure unexpectedly became a download")
    require(isinstance(navigation.get("frameId"), str) and bool(navigation["frameId"]),
            "certificate-error navigation did not return a frame ID")

    def rendered_error(value: Any) -> bool:
        if not isinstance(value, dict) or value.get("ready") != "complete":
            return False
        final_url = value.get("url")
        if final_url != url and not str(final_url).startswith("chrome-error://"):
            return False
        return forbidden_marker is None or value.get("marker_present") is False

    state = support.poll(
        lambda: _document_state(session, forbidden_marker),
        rendered_error,
        "Chromium did not render the expected certificate error document",
        timeout=timeout,
    )
    evidence: dict[str, Any] = {
        "document_ready_state": state["ready"],
        "error_text": CERTIFICATE_ERROR,
        "final_url": state["url"],
        "loader_id_present": isinstance(navigation.get("loaderId"), str) and bool(navigation["loaderId"]),
        "requested_url": url,
    }
    if forbidden_marker is not None:
        evidence["forbidden_body_marker"] = {
            "length": len(forbidden_marker.encode("utf-8")),
            "present": False,
            "sha256": hashlib.sha256(forbidden_marker.encode("utf-8")).hexdigest(),
        }
    return evidence


def close_created_target(session: Any, endpoint: Any, target_id: str) -> None:
    """Attempt both cleanup operations and fail qualification if either fails."""
    errors: list[Exception] = []
    try:
        session.close()
    except Exception as error:  # noqa: BLE001 - both cleanup operations must be attempted
        errors.append(error)
    if target_id:
        try:
            endpoint.close_target(target_id)
        except Exception as error:  # noqa: BLE001 - retained as terminal evidence
            errors.append(error)
    if errors:
        raise BrowserQualificationFailure("created DevTools target cleanup failed") from errors[0]


def qualify_browser(
    support: Any,
    endpoint: Any,
    *,
    action: str,
    url: str,
    expected_body_marker: str,
    forbidden_body_marker: str,
    screenshot: pathlib.Path,
    timeout: float,
) -> dict[str, Any]:
    """Create one target, qualify it, capture evidence, and leave Chromium alive."""
    target, session = support.target_session(endpoint, "about:blank")
    target_id = target.get("id") if isinstance(target, dict) and isinstance(target.get("id"), str) else ""
    try:
        require(bool(target_id), "new DevTools target is invalid")
        session.call("Page.bringToFront")
        if action == "success":
            navigation = navigate_success(support, session, url, expected_body_marker, timeout)
        elif action == "certificate-error":
            navigation = navigate_certificate_error(
                support,
                session,
                url,
                forbidden_body_marker or None,
                timeout,
            )
        else:
            raise BrowserQualificationFailure("unsupported browser action")
        window = window_bounds(session, target_id)
        screenshot_evidence = capture_screenshot(session, screenshot)
        return {
            "action": action,
            "connected_via_devtools_active_port": True,
            "navigation": navigation,
            "ok": True,
            "qualification_contract": QUALIFICATION_CONTRACT,
            "screenshot": screenshot_evidence,
            "window": window,
        }
    finally:
        close_created_target(session, endpoint, target_id)


def validate_url(url: str, action: str) -> None:
    try:
        parsed = urllib.parse.urlsplit(url)
        _ = parsed.port
    except ValueError as error:
        raise BrowserQualificationFailure("navigation URL is invalid") from error
    require(parsed.scheme in {"http", "https"} and bool(parsed.hostname),
            "navigation URL must be absolute HTTP(S)")
    require(parsed.username is None and parsed.password is None,
            "navigation URL must not contain credentials")
    if action == "certificate-error":
        require(parsed.scheme == "https", "certificate-error action requires HTTPS")


def validate_arguments(args: argparse.Namespace) -> None:
    validate_existing_directory(args.profile_dir, "browser profile")
    validate_new_file(args.screenshot, "screenshot")
    validate_new_file(args.output, "result output")
    require(os.path.abspath(args.screenshot) != os.path.abspath(args.output),
            "screenshot and result output must be different files")
    require(math.isfinite(args.timeout) and 0 < args.timeout <= 120,
            "timeout must be greater than zero and no more than 120 seconds")
    validate_url(args.url, args.action)
    expected_size = len(args.expected_body_marker.encode("utf-8"))
    forbidden_size = len(args.forbidden_body_marker.encode("utf-8"))
    require(expected_size <= MAX_MARKER_BYTES and forbidden_size <= MAX_MARKER_BYTES,
            "body marker exceeds the evidence limit")
    if args.action == "success":
        require(expected_size > 0, "success action requires --expected-body-marker")
        require(forbidden_size == 0, "success action does not accept --forbidden-body-marker")
    else:
        require(expected_size == 0, "certificate-error action does not accept --expected-body-marker")


def run_qualification(args: argparse.Namespace, support: Any | None = None) -> dict[str, Any]:
    support = support or load_cdp_support(args.cdp_support)
    # BrowserEndpoint.from_profile is the sole connection path; it validates the
    # profile-owned DevToolsActivePort and probes its loopback /json/version URL.
    endpoint = support.BrowserEndpoint.from_profile(args.profile_dir)
    verify_devtools_active_port(args.profile_dir, support, endpoint)
    return qualify_browser(
        support,
        endpoint,
        action=args.action,
        url=args.url,
        expected_body_marker=args.expected_body_marker,
        forbidden_body_marker=args.forbidden_body_marker,
        screenshot=args.screenshot,
        timeout=args.timeout,
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Capture bounded navigation evidence from an already-running Chromium profile.",
    )
    parser.add_argument("--profile-dir", required=True, type=pathlib.Path)
    parser.add_argument("--action", required=True, choices=("success", "certificate-error"))
    parser.add_argument("--url", required=True)
    parser.add_argument("--expected-body-marker", default="")
    parser.add_argument("--forbidden-body-marker", default="")
    parser.add_argument("--screenshot", required=True, type=pathlib.Path)
    parser.add_argument("--output", required=True, type=pathlib.Path)
    parser.add_argument(
        "--cdp-support",
        type=pathlib.Path,
        default=pathlib.Path(__file__).with_name("linux-extension-cdp.py"),
    )
    parser.add_argument("--timeout", type=float, default=30.0)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    validate_arguments(args)
    try:
        result = run_qualification(args)
    except Exception as error:
        failure = {
            "action": args.action,
            "error": str(error),
            "ok": False,
            "qualification_contract": QUALIFICATION_CONTRACT,
        }
        try:
            write_exclusive_json(args.output, failure)
        except Exception:
            pass
        raise
    write_exclusive_json(args.output, result)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as error:  # noqa: BLE001 - concise terminal diagnostic
        print(f"linux-browser-cdp: {error}", file=sys.stderr)
        raise SystemExit(1)
