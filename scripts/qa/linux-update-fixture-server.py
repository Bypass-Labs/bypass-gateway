#!/usr/bin/env python3
"""Serve one bounded, checksum-described update fixture on numeric loopback.

The Linux native qualification uses this server to prove that an installed
client reads a manifest directly (without self-proxying), advertises only a
published distro/architecture artifact, and exposes the exact immutable URL in
the local dashboard.  It is test infrastructure, not an update repository.
"""

from __future__ import annotations

import argparse
import hashlib
import http.server
import ipaddress
import json
import os
import pathlib
import re
import sys
import urllib.parse


def fail(message: str) -> None:
    raise SystemExit("linux-update-fixture-server: " + message)


class FixtureServer(http.server.ThreadingHTTPServer):
    allow_reuse_address = False
    daemon_threads = True


class Handler(http.server.BaseHTTPRequestHandler):
    server_version = "WCFUpdateFixture/1"
    protocol_version = "HTTP/1.1"

    def do_GET(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler contract
        parsed = urllib.parse.urlsplit(self.path)
        if parsed.query or parsed.fragment:
            self._json(400, {"error": "query_not_allowed"})
            return
        if parsed.path == "/latest/version.json":
            self._record("manifest")
            self._json(200, self.server.manifest)  # type: ignore[attr-defined]
            return
        if parsed.path == self.server.artifact_url_path:  # type: ignore[attr-defined]
            self._record("artifact")
            payload = self.server.artifact_payload  # type: ignore[attr-defined]
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
            return
        self._json(404, {"error": "not_found"})

    def do_HEAD(self) -> None:  # noqa: N802 - reject unproved request paths
        self._json(405, {"error": "method_not_allowed"})

    def do_POST(self) -> None:  # noqa: N802 - immutable fixture
        self._json(405, {"error": "method_not_allowed"})

    def log_message(self, _format: str, *_args: object) -> None:
        return

    def _record(self, kind: str) -> None:
        record = {
            "kind": kind,
            "method": self.command,
            "path": self.path,
            "client": self.client_address[0],
        }
        encoded = (json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n").encode()
        descriptor = self.server.request_log_fd  # type: ignore[attr-defined]
        os.write(descriptor, encoded)
        os.fsync(descriptor)

    def _json(self, status: int, value: object) -> None:
        payload = (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--listen", default="127.0.0.1:18432")
    parser.add_argument("--version", required=True)
    parser.add_argument("--artifact-name", required=True)
    parser.add_argument("--artifact", required=True, type=pathlib.Path)
    parser.add_argument("--request-log", required=True, type=pathlib.Path)
    parser.add_argument("--manifest-output", required=True, type=pathlib.Path)
    parser.add_argument("--omit-artifact", action="store_true")
    args = parser.parse_args()

    try:
        host, raw_port = args.listen.rsplit(":", 1)
        port = int(raw_port)
        parsed_address = ipaddress.ip_address(host)
    except ValueError:
        fail("--listen must be a numeric IPv4 loopback host and port")
    if parsed_address.version != 4 or not parsed_address.is_loopback:
        fail("--listen must be a numeric IPv4 loopback host and port")
    address = str(parsed_address)
    if not (1 <= port <= 65535):
        fail("listen port is outside the valid range")
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", args.version):
        fail("--version must be a numeric MAJOR.MINOR.PATCH triple")
    if not args.artifact_name.startswith("wcf-client-linux-") or "/" in args.artifact_name:
        fail("artifact name is outside the Linux release namespace")
    if args.artifact_name not in {
        "wcf-client-linux-amd64.deb",
        "wcf-client-linux-arm64.deb",
        "wcf-client-linux-amd64.rpm",
        "wcf-client-linux-arm64.rpm",
        "wcf-client-linux-amd64",
        "wcf-client-linux-arm64",
    }:
        fail("artifact name is not a supported release filename")
    if not args.artifact.is_file() or args.artifact.is_symlink():
        fail("artifact must be a regular non-symlink file")
    if args.request_log.exists() or args.request_log.is_symlink():
        fail("request log must not already exist")
    if args.manifest_output.exists() or args.manifest_output.is_symlink():
        fail("manifest output must not already exist")
    if not args.request_log.parent.is_dir() or args.request_log.parent.is_symlink():
        fail("request log parent is unsafe")
    if not args.manifest_output.parent.is_dir() or args.manifest_output.parent.is_symlink():
        fail("manifest output parent is unsafe")

    artifact_size = args.artifact.stat().st_size
    if artifact_size <= 0 or artifact_size > 256 << 20:
        fail("artifact size is outside the qualification bound")
    artifact_payload = args.artifact.read_bytes()
    if len(artifact_payload) != artifact_size:
        fail("artifact changed while it was read")
    digest = hashlib.sha256(artifact_payload).hexdigest()
    artifacts: dict[str, object] = {}
    if not args.omit_artifact:
        artifacts[args.artifact_name] = {"sha256": digest, "size": len(artifact_payload)}
    manifest = {
        "schema_version": 3,
        "version": args.version,
        "tag": "v" + args.version,
        "notes": "Native Linux update selection qualification fixture",
        "artifacts": artifacts,
    }
    manifest_bytes = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode()
    descriptor = os.open(
        args.manifest_output,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
        0o600,
    )
    try:
        os.write(descriptor, manifest_bytes)
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    request_log_fd = os.open(
        args.request_log,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0),
        0o600,
    )

    server = FixtureServer((address, port), Handler)
    server.manifest = manifest
    server.artifact_url_path = f"/v{args.version}/{args.artifact_name}"
    server.artifact_payload = artifact_payload
    server.request_log_fd = request_log_fd
    try:
        try:
            server.serve_forever(poll_interval=0.1)
        except KeyboardInterrupt:
            pass
    finally:
        server.server_close()
        os.close(request_log_fd)


if __name__ == "__main__":
    main()
