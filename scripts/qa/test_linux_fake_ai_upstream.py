#!/usr/bin/env python3
"""Focused regression tests for deterministic desktop browser fixture traffic."""

from __future__ import annotations

import hashlib
import http.client
import importlib.util
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.request
from typing import Any


def load_fixture() -> Any:
    path = pathlib.Path(__file__).with_name("linux-fake-ai-upstream.py")
    spec = importlib.util.spec_from_file_location("wcf_linux_fake_ai_upstream", path)
    if spec is None or spec.loader is None:
        raise RuntimeError("cannot load Linux AI fixture")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


FIXTURE = load_fixture()


def receive_exact(sock, length: int) -> bytes:
    chunks = []
    remaining = length
    while remaining:
        chunk = sock.recv(remaining)
        if not chunk:
            raise AssertionError("websocket peer closed before completing the echo frame")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


class FixturePageTests(unittest.TestCase):
    def start_server(self, hit_log):
        descriptor = FIXTURE.open_hit_log(str(hit_log))
        server = FIXTURE.http.server.ThreadingHTTPServer(
            ("127.0.0.1", 0), FIXTURE.SmokeHandler
        )
        server.hit_log_fd = descriptor
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        return server, thread, descriptor

    @unittest.skipUnless(sys.platform == "darwin", "macOS native recovery fixture")
    def test_native_recovery_page_submits_one_generation_before_dump_dom(self) -> None:
        chrome = (shutil.which("google-chrome") or shutil.which("chromium") or
                  "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome")
        if not pathlib.Path(chrome).is_file():
            self.skipTest("native Chrome is unavailable")
        with tempfile.TemporaryDirectory() as directory:
            hit_log = pathlib.Path(directory) / "hits.jsonl"
            hit_log.touch(mode=0o600)
            server, thread, descriptor = self.start_server(hit_log)
            try:
                result = subprocess.run([
                    chrome, "--headless=new", "--disable-gpu", "--no-proxy-server",
                    "--disable-background-networking", "--disable-background-mode",
                    "--disable-component-update", "--disable-sync", "--no-first-run",
                    "--no-default-browser-check", "--user-data-dir=" + directory + "/profile",
                    "--dump-dom", f"http://127.0.0.1:{server.server_address[1]}/routing-broker-auto-recovery",
                ], capture_output=True, timeout=30, check=True)
                self.assertIn(b">WCF native generation recovery OK</output>", result.stdout)
                hits = [json.loads(line) for line in hit_log.read_text().splitlines()]
                self.assertEqual([(hit["method"], hit["path"]) for hit in hits], [
                    ("GET", "/routing-broker-auto-recovery"),
                    ("POST", "/routing-broker-auto-recovery/v1/messages")])
                payload = json.dumps({"model": "claude-smoke", "messages": [
                    {"role": "user", "content": "native broker recovery probe"}]},
                    separators=(",", ":")).encode()
                self.assertEqual(hits[1]["body_bytes"], len(payload))
                self.assertEqual(hits[1]["body_sha256"], hashlib.sha256(payload).hexdigest())
            finally:
                server.shutdown()
                server.server_close()
                thread.join(timeout=5)
                os.close(descriptor)

    def test_composer_page_suppresses_implicit_favicon_navigation(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            hit_log = pathlib.Path(directory) / "hits.jsonl"
            hit_log.touch(mode=0o600)
            server, thread, descriptor = self.start_server(hit_log)
            try:
                url = (
                    f"http://127.0.0.1:{server.server_address[1]}"
                    "/extension-e2e/linux-product"
                )
                with urllib.request.urlopen(url, timeout=5) as response:
                    payload = response.read().decode("utf-8")
                self.assertEqual(response.status, 200)
                self.assertEqual(payload.count('rel="icon" href="data:,"'), 1)
                self.assertNotIn("/favicon.ico", payload)
                self.assertIn('id="wcf-extension-e2e-prompt"', payload)
                self.assertIn("gemini_streamgenerate", payload)
                self.assertIn("BardFrontendService/StreamGenerate", payload)
            finally:
                server.shutdown()
                server.server_close()
                thread.join(timeout=5)
                os.close(descriptor)

    def test_gemini_streamgenerate_fixture_returns_usage_metadata(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            hit_log = pathlib.Path(directory) / "hits.jsonl"
            hit_log.touch(mode=0o600)
            server, thread, descriptor = self.start_server(hit_log)
            try:
                connection = http.client.HTTPConnection(
                    "127.0.0.1", server.server_address[1], timeout=5
                )
                body = json.dumps({
                    "model": "gemini-2.5-flash",
                    "contents": [{
                        "role": "user",
                        "parts": [{"text": "credential-free marker"}],
                    }],
                })
                connection.request(
                    "POST",
                    "/_/BardChatUi/data/assistant.lamda.BardFrontendService/StreamGenerate",
                    body=body,
                    headers={"Content-Type": "application/json"},
                )
                response = connection.getresponse()
                payload = json.loads(response.read())
                self.assertEqual(response.status, 200)
                self.assertEqual(
                    payload["candidates"][0]["content"]["parts"][0]["text"],
                    "GEMINI-SYNTHETIC-OK",
                )
                self.assertEqual(payload["usageMetadata"]["promptTokenCount"], 7)
                self.assertEqual(payload["usageMetadata"]["candidatesTokenCount"], 3)
                connection.close()
            finally:
                server.shutdown()
                server.server_close()
                thread.join(timeout=5)
                os.close(descriptor)

    def test_websocket_upgrade_echoes_a_masked_text_frame(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            hit_log = pathlib.Path(directory) / "hits.jsonl"
            hit_log.touch(mode=0o600)
            server, thread, descriptor = self.start_server(hit_log)
            try:
                connection = http.client.HTTPConnection(
                    "127.0.0.1", server.server_address[1], timeout=5
                )
                connection.request(
                    "GET",
                    "/websocket-smoke",
                    headers={
                        "Connection": "Upgrade",
                        "Upgrade": "websocket",
                        "Sec-WebSocket-Version": "13",
                        # RFC 6455 example nonce; this is deliberately public test data.
                        "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ==",  # gitleaks:allow
                    },
                )
                response = connection.getresponse()
                self.assertEqual(response.status, 101)
                self.assertEqual(response.getheader("Upgrade"), "websocket")
                self.assertEqual(
                    response.getheader("Sec-WebSocket-Accept"),
                    "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=",
                )
                payload = b"wcf-websocket-frame-echo"
                mask = bytes.fromhex("01020304")
                masked = bytes(
                    value ^ mask[index % 4] for index, value in enumerate(payload)
                )
                self.assertLessEqual(len(payload), 125)
                connection.sock.sendall(bytes((0x81, 0x80 | len(payload))) + mask + masked)
                header = receive_exact(connection.sock, 2)
                self.assertEqual(header, bytes((0x81, len(payload))))
                self.assertEqual(receive_exact(connection.sock, len(payload)), payload)
                connection.close()
                records = [
                    json.loads(line)
                    for line in hit_log.read_text(encoding="utf-8").splitlines()
                ]
                self.assertEqual(len(records), 1)
                self.assertEqual(records[0]["path"], "/websocket-smoke")
                self.assertEqual(records[0]["body_bytes"], len(payload))
                self.assertEqual(
                    records[0]["body_sha256"], hashlib.sha256(payload).hexdigest()
                )
            finally:
                server.shutdown()
                server.server_close()
                thread.join(timeout=5)
                os.close(descriptor)

    def test_open_hit_log_rejects_symlink_and_wrong_identity(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            hit_log = root / "hits.jsonl"
            hit_log.touch(mode=0o600)
            link = root / "hits-link.jsonl"
            link.symlink_to(hit_log)
            with self.assertRaises(OSError):
                FIXTURE.open_hit_log(str(link))
            view = hit_log.stat()
            with self.assertRaisesRegex(ValueError, "device identity"):
                FIXTURE.open_hit_log(
                    str(hit_log), expected_dev=view.st_dev + 1, expected_ino=view.st_ino
                )
            with self.assertRaisesRegex(ValueError, "inode identity"):
                FIXTURE.open_hit_log(
                    str(hit_log), expected_dev=view.st_dev, expected_ino=view.st_ino + 1
                )

    def test_server_keeps_original_log_descriptor_after_path_replacement(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            hit_log = root / "hits.jsonl"
            retained = root / "hits.original.jsonl"
            foreign = root / "foreign.txt"
            hit_log.touch(mode=0o600)
            foreign.write_text("foreign\n", encoding="utf-8")
            server, thread, descriptor = self.start_server(hit_log)
            try:
                hit_log.rename(retained)
                hit_log.symlink_to(foreign)
                url = f"http://127.0.0.1:{server.server_address[1]}/descriptor-bound"
                with urllib.request.urlopen(url, timeout=5) as response:
                    self.assertEqual(response.status, 200)
                    response.read()
                self.assertEqual(foreign.read_text(encoding="utf-8"), "foreign\n")
                records = [
                    json.loads(line)
                    for line in retained.read_text(encoding="utf-8").splitlines()
                ]
                self.assertEqual([record["path"] for record in records], ["/descriptor-bound"])
            finally:
                server.shutdown()
                server.server_close()
                thread.join(timeout=5)
                os.close(descriptor)


if __name__ == "__main__":
    unittest.main()
