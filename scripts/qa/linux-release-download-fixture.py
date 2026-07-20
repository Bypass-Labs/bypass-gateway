#!/usr/bin/env python3
"""Serve one exact extension release ZIP behind the demo download contract.

This is an installed-product QA fixture, not a release publisher.  It supplies
coherent mutable and immutable metadata so the demo's verified download route
can redirect a real onboarding click to the exact ZIP already selected by the
outer journey.
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import pathlib
import re
import signal
import stat
import sys
import zipfile
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit


SEMVER = re.compile(r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$")
SHA256 = re.compile(r"^[0-9a-f]{64}$")
MAX_EXTENSION_BYTES = 64 * 1024 * 1024
FIXTURE_ARTIFACTS = {
    "wcf-client-windows-amd64.msi": b"WCF installed-product QA metadata fixture (Windows artifact not exercised)\n",
    "wcf-client-macos-universal": b"WCF installed-product QA metadata fixture (macOS artifact not exercised)\n",
}


class FixtureFailure(RuntimeError):
    """Raised for an invalid or unsafe fixture input."""


def require(condition: bool, message: str) -> None:
    if not condition:
        raise FixtureFailure(message)


def sha256(body: bytes) -> str:
    return hashlib.sha256(body).hexdigest()


def exact_regular_file(path: pathlib.Path, label: str) -> bytes:
    require(path.is_absolute(), f"{label} path must be absolute")
    metadata = path.lstat()
    require(stat.S_ISREG(metadata.st_mode), f"{label} must be a regular file")
    require(not path.is_symlink(), f"{label} must not be a symlink")
    require(metadata.st_uid in {0, os.getuid()}, f"{label} must be owned by root or the current user")
    require(0 < metadata.st_size <= MAX_EXTENSION_BYTES, f"{label} size is invalid")
    return path.read_bytes()


def validate_extension_zip(body: bytes) -> None:
    require(body.startswith(b"PK"), "extension artifact is not a ZIP archive")
    try:
        with zipfile.ZipFile(io.BytesIO(body)) as archive:
            require(bool(archive.infolist()), "extension ZIP is empty")
            require(archive.testzip() is None, "extension ZIP contains a corrupt member")
            names = {item.filename.rstrip("/") for item in archive.infolist()}
            require("manifest.json" in names, "extension ZIP has no root manifest.json")
    except (OSError, zipfile.BadZipFile) as error:
        raise FixtureFailure("extension artifact is not a valid ZIP archive") from error


class ReleaseFixture:
    def __init__(self, version: str, extension_body: bytes, extension_sum: str):
        self.version = version
        self.tag = f"v{version}"
        self.extension_body = extension_body
        self.extension_sum = extension_sum
        self.manifest = (
            json.dumps(
                {
                    "schema_version": 1,
                    "version": version,
                    "tag": self.tag,
                    "published": "2026-07-19",
                    "channel": "evaluation",
                },
                separators=(",", ":"),
                sort_keys=True,
            )
            + "\n"
        ).encode("utf-8")
        artifact_bodies = dict(FIXTURE_ARTIFACTS)
        artifact_bodies["wcf-sensor-chrome.zip"] = extension_body
        checksums = {"version.json": sha256(self.manifest)}
        checksums.update({name: sha256(body) for name, body in artifact_bodies.items()})
        self.checksums = "".join(
            f"{checksum}  {name}\n" for name, checksum in sorted(checksums.items())
        ).encode("ascii")
        self.artifact_bodies = artifact_bodies

    def response(self, path: str) -> tuple[int, str, bytes, str | None, str]:
        if path == "/readyz":
            return 200, "text/plain; charset=utf-8", b"ok\n", None, "no-store"
        prefixes = ("/latest", f"/{self.tag}")
        prefix = next((item for item in prefixes if path.startswith(item + "/")), None)
        if prefix is None:
            return 404, "text/plain; charset=utf-8", b"not found\n", None, "no-store"
        suffix = path[len(prefix) + 1 :]
        if "/" in suffix or not suffix:
            return 404, "text/plain; charset=utf-8", b"not found\n", None, "no-store"
        cache = "no-store" if prefix == "/latest" else "public, max-age=31536000, immutable"
        if suffix == "version.json":
            return 200, "application/json", self.manifest, None, cache
        if suffix == "checksums.txt":
            return 200, "text/plain; charset=utf-8", self.checksums, None, cache
        body = self.artifact_bodies.get(suffix)
        if body is None or prefix == "/latest":
            return 404, "text/plain; charset=utf-8", b"not found\n", None, "no-store"
        return 200, "application/octet-stream", body, suffix, cache


def handler_for(fixture: ReleaseFixture):
    class Handler(BaseHTTPRequestHandler):
        server_version = "WCFInstalledProductReleaseFixture/1"
        sys_version = ""

        def do_GET(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler API
            self._serve(include_body=True)

        def do_HEAD(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler API
            self._serve(include_body=False)

        def _serve(self, include_body: bool) -> None:
            parsed = urlsplit(self.path)
            if parsed.query or parsed.fragment:
                self.send_error(400, "query strings are not accepted")
                return
            status_code, content_type, body, attachment, cache = fixture.response(parsed.path)
            self.send_response(status_code)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", cache)
            self.send_header("X-Content-Type-Options", "nosniff")
            if attachment:
                self.send_header("Content-Disposition", f'attachment; filename="{attachment}"')
            self.end_headers()
            if include_body:
                self.wfile.write(body)

        def log_message(self, pattern: str, *args: object) -> None:
            print(f"release-fixture: {self.address_string()} {pattern % args}", flush=True)

    return Handler


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument("--listen", default="127.0.0.1")
    parser.add_argument("--port", required=True, type=int)
    parser.add_argument("--extension-zip", required=True, type=pathlib.Path)
    parser.add_argument("--extension-sha256", required=True)
    parser.add_argument("--release-version", required=True)
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    require(args.listen == "127.0.0.1", "fixture must listen on 127.0.0.1")
    require(1024 <= args.port <= 65535, "fixture port is outside the allowed range")
    require(bool(SEMVER.fullmatch(args.release_version)), "release version must be strict semver")
    require(bool(SHA256.fullmatch(args.extension_sha256)), "extension SHA-256 is invalid")
    extension_body = exact_regular_file(args.extension_zip, "extension ZIP")
    validate_extension_zip(extension_body)
    actual_sum = sha256(extension_body)
    require(actual_sum == args.extension_sha256, "extension ZIP does not match its supplied SHA-256")

    fixture = ReleaseFixture(args.release_version, extension_body, actual_sum)
    server = HTTPServer((args.listen, args.port), handler_for(fixture))
    server.timeout = 0.25
    stopping = False

    def stop(_signum: int, _frame: object) -> None:
        nonlocal stopping
        stopping = True

    signal.signal(signal.SIGINT, stop)
    signal.signal(signal.SIGTERM, stop)
    print(
        f"release-fixture: ready http://{args.listen}:{args.port}/latest "
        f"version={args.release_version} extension_sha256={actual_sum}",
        flush=True,
    )
    try:
        while not stopping:
            server.handle_request()
    finally:
        server.server_close()


if __name__ == "__main__":
    try:
        main()
    except (FixtureFailure, OSError) as error:
        print(f"linux-release-download-fixture: {error}", file=sys.stderr)
        raise SystemExit(1)
