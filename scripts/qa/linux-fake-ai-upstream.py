#!/usr/bin/env python3
"""Deterministic HTTP/TLS upstream used by desktop-client native smoke tests."""

import argparse
import base64
import fcntl
import hashlib
import html
import http.server
import json
import os
import ssl
import stat
import threading
import time


MAX_BODY_BYTES = 1 << 20
MAX_WEBSOCKET_FRAME_BYTES = 4 << 10


class SmokeHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    log_lock = threading.Lock()

    def log_message(self, _format, *_args):
        return

    def _read_body(self):
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self.send_error(400)
            return None
        if length < 0 or length > MAX_BODY_BYTES:
            self.send_error(413)
            return None
        return self.rfile.read(length)

    def _record(self, body):
        record = {
            "method": self.command,
            "path": self.path,
            "body_bytes": len(body),
            "body_sha256": hashlib.sha256(body).hexdigest(),
            "recorded_unix_ms": int(time.time() * 1000),
        }
        payload = (json.dumps(record, separators=(",", ":")) + "\n").encode("utf-8")
        descriptor = self.server.hit_log_fd
        with self.log_lock:
            fcntl.flock(descriptor, fcntl.LOCK_EX)
            try:
                view = memoryview(payload)
                while view:
                    written = os.write(descriptor, view)
                    if written <= 0:
                        raise OSError("upstream hit-log write made no progress")
                    view = view[written:]
            finally:
                fcntl.flock(descriptor, fcntl.LOCK_UN)

    def _write(self, status, content_type, payload):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(payload)

    def _read_exact(self, length):
        chunks = []
        remaining = length
        while remaining:
            chunk = self.rfile.read(remaining)
            if not chunk:
                raise ConnectionError("websocket peer closed before completing a frame")
            chunks.append(chunk)
            remaining -= len(chunk)
        return b"".join(chunks)

    def _read_masked_websocket_text(self):
        header = self._read_exact(2)
        if header[0] != 0x81 or not (header[1] & 0x80):
            raise ValueError("expected one final masked websocket text frame")
        length = header[1] & 0x7F
        if length == 126:
            length = int.from_bytes(self._read_exact(2), "big")
        elif length == 127:
            length = int.from_bytes(self._read_exact(8), "big")
        if length > MAX_WEBSOCKET_FRAME_BYTES:
            raise ValueError("websocket smoke frame is too large")
        mask = self._read_exact(4)
        encoded = self._read_exact(length)
        payload = bytes(value ^ mask[index % 4] for index, value in enumerate(encoded))
        payload.decode("utf-8", errors="strict")
        return payload

    def _write_websocket_text(self, payload):
        if len(payload) <= 125:
            header = bytes((0x81, len(payload)))
        elif len(payload) <= 0xFFFF:
            header = bytes((0x81, 126)) + len(payload).to_bytes(2, "big")
        else:
            header = bytes((0x81, 127)) + len(payload).to_bytes(8, "big")
        self.wfile.write(header + payload)
        self.wfile.flush()

    def do_OPTIONS(self):
        self._record(b"")
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Headers", "content-type")
        self.send_header("Access-Control-Allow-Methods", "GET,POST,OPTIONS")
        self.send_header("Content-Length", "0")
        self.send_header("Connection", "close")
        self.end_headers()

    def do_GET(self):
        if self.path.startswith("/websocket-smoke"):
            key = self.headers.get("Sec-WebSocket-Key", "")
            if (self.headers.get("Upgrade", "").lower() != "websocket"
                    or "upgrade" not in self.headers.get("Connection", "").lower()
                    or self.headers.get("Sec-WebSocket-Version") != "13"
                    or not key):
                self._record(b"")
                self._write(400, "application/json", b'{"ok":false,"error":"bad websocket handshake"}\n')
                return
            accept = base64.b64encode(hashlib.sha1(
                (key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode("ascii")
            ).digest()).decode("ascii")
            self.send_response(101, "Switching Protocols")
            self.send_header("Upgrade", "websocket")
            self.send_header("Connection", "Upgrade")
            self.send_header("Sec-WebSocket-Accept", accept)
            self.end_headers()
            self.wfile.flush()
            self.connection.settimeout(5)
            try:
                payload = self._read_masked_websocket_text()
            except (ConnectionError, OSError, UnicodeDecodeError, ValueError):
                self.close_connection = True
                return
            self._record(payload)
            self._write_websocket_text(payload)
            self.close_connection = True
            return
        self._record(b"")
        if self.path == "/health":
            self._write(200, "application/json", b'{"ok":true,"upstream":"wcf-linux-smoke"}\n')
            return
        if self.path == "/routing-broker-auto-recovery":
            # This test-only page submits one actual generation. Synchronous XHR
            # makes --dump-dom wait for the result without virtual-time races.
            payload = (
                '<!doctype html><html><head><link rel="icon" href="data:,"></head><body>'
                '<output id="result">pending</output><script>'
                'const request=new XMLHttpRequest();'
                'request.open("POST",location.pathname+"/v1/messages",false);'
                'request.setRequestHeader("Content-Type","application/json");'
                'request.send(JSON.stringify({model:"claude-smoke",messages:['
                '{role:"user",content:"native broker recovery probe"}]}));'
                'const response=JSON.parse(request.responseText);'
                'if(request.status===200&&response.content[0].text==="synthetic upstream response")'
                'document.getElementById("result").textContent="WCF native generation recovery OK";'
                '</script></body></html>'
            ).encode("utf-8")
            self._write(200, "text/html; charset=utf-8", payload)
            return
        if self.path.startswith("/extension-e2e/"):
            marker = html.escape(self.path[:256], quote=True)
            payload = (
                '<!doctype html><html><head><link rel="icon" href="data:,"></head><body>'
                '<main id="wcf-linux-browser-smoke">WCF Linux browser upstream OK: '
                + marker
                + "</main>"
                '<form id="wcf-extension-e2e-form">'
                '<label for="wcf-extension-e2e-prompt">Prompt</label>'
                '<textarea id="wcf-extension-e2e-prompt"></textarea>'
                '<button id="wcf-extension-e2e-submit" type="submit">Send</button>'
                "</form>"
                '<output id="wcf-extension-e2e-result"></output>'
                "<script>"
                "window.__wcfSubmissionCount=0;window.__wcfLastResponse=null;"
                "document.getElementById('wcf-extension-e2e-form').addEventListener('submit',async function(e){"
                "e.preventDefault();window.__wcfSubmissionCount++;"
                "var prompt=document.getElementById('wcf-extension-e2e-prompt').value;"
                "var out=document.getElementById('wcf-extension-e2e-result');"
                "var gemini=new URLSearchParams(location.search).get('wcf_fixture')==='gemini_streamgenerate';"
                "var requestPath=gemini"
                "? '/_/BardChatUi/data/assistant.lamda.BardFrontendService/StreamGenerate'"
                ": location.pathname.replace(/\\/$/,'')+'/v1/chat/completions';"
                "var requestBody=gemini"
                "? {model:'gemini-2.5-flash',contents:[{role:'user',parts:[{text:prompt}]}]}"
                ": {model:'claude-smoke',messages:[{role:'user',content:prompt}]};"
                "try{var response=await fetch(requestPath,{"
                "method:'POST',headers:{'Content-Type':'application/json'},"
                "body:JSON.stringify(requestBody)});"
                "var body=await response.json();window.__wcfLastResponse={status:response.status,body:body};"
                "out.dataset.status=String(response.status);out.textContent='complete';}"
                "catch(error){window.__wcfLastResponse={error:String(error)};out.dataset.status='error';out.textContent='error';}"
                "});"
                "</script></body></html>"
            ).encode("utf-8")
            self._write(200, "text/html; charset=utf-8", payload)
            return
        marker = html.escape(self.path[:256], quote=True)
        payload = (
            '<!doctype html><html><head><link rel="icon" href="data:,"></head><body>'
            '<main id="wcf-linux-browser-smoke">WCF Linux browser upstream OK: '
            + marker
            + "</main></body></html>"
        ).encode("utf-8")
        self._write(200, "text/html; charset=utf-8", payload)

    def do_POST(self):
        body = self._read_body()
        if body is None:
            return
        self._record(body)
        if "BardFrontendService/StreamGenerate" in self.path:
            payload = json.dumps(
                {
                    "candidates": [
                        {"content": {"parts": [{"text": "GEMINI-SYNTHETIC-OK"}]}}
                    ],
                    "usageMetadata": {
                        "promptTokenCount": 7,
                        "candidatesTokenCount": 3,
                    },
                },
                separators=(",", ":"),
            ).encode("utf-8")
            self._write(200, "application/json", payload)
            return
        payload = json.dumps(
            {
                "id": "msg_wcf_linux_smoke",
                "type": "message",
                "role": "assistant",
                "content": [{"type": "text", "text": "synthetic upstream response"}],
                "usage": {"input_tokens": 3, "output_tokens": 2},
            },
            separators=(",", ":"),
        ).encode("utf-8")
        self._write(200, "application/json", payload)


def open_hit_log(path, *, require_root_owned=False, expected_dev=None, expected_ino=None):
    flags = os.O_WRONLY | os.O_APPEND | os.O_CLOEXEC
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    descriptor = os.open(path, flags)
    try:
        view = os.fstat(descriptor)
        if not stat.S_ISREG(view.st_mode) or view.st_nlink != 1:
            raise ValueError("upstream hit log is not a single-link regular file")
        if require_root_owned and (
                view.st_uid != 0 or view.st_gid != 0 or stat.S_IMODE(view.st_mode) != 0o644):
            raise ValueError("upstream hit log is not the exact root-owned 0644 file")
        if expected_dev is not None and view.st_dev != expected_dev:
            raise ValueError("upstream hit-log device identity changed")
        if expected_ino is not None and view.st_ino != expected_ino:
            raise ValueError("upstream hit-log inode identity changed")
        return descriptor
    except BaseException:
        os.close(descriptor)
        raise


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--listen", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=443)
    parser.add_argument("--cert", required=True)
    parser.add_argument("--key", required=True)
    parser.add_argument("--hit-log", required=True)
    parser.add_argument("--require-root-owned-hit-log", action="store_true")
    parser.add_argument("--expected-hit-log-dev", type=int)
    parser.add_argument("--expected-hit-log-ino", type=int)
    parser.add_argument("--plain-http", action="store_true")
    args = parser.parse_args()

    if (args.expected_hit_log_dev is None) != (args.expected_hit_log_ino is None):
        parser.error("hit-log device and inode identities must be supplied together")
    if args.require_root_owned_hit_log and (
            args.expected_hit_log_dev is None or args.expected_hit_log_dev <= 0
            or args.expected_hit_log_ino is None or args.expected_hit_log_ino <= 0):
        parser.error("root-owned hit log requires positive device and inode identities")

    hit_log_fd = open_hit_log(
        args.hit_log,
        require_root_owned=args.require_root_owned_hit_log,
        expected_dev=args.expected_hit_log_dev,
        expected_ino=args.expected_hit_log_ino,
    )

    try:
        server = http.server.ThreadingHTTPServer((args.listen, args.port), SmokeHandler)
        server.hit_log_fd = hit_log_fd
        if not args.plain_http:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            context.load_cert_chain(args.cert, args.key)
            server.socket = context.wrap_socket(server.socket, server_side=True)
        server.serve_forever()
    finally:
        os.close(hit_log_fd)


if __name__ == "__main__":
    main()
