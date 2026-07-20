#!/usr/bin/env python3
"""Deterministic TLS upstream used by the Linux client native smoke test."""

import argparse
import hashlib
import html
import http.server
import json
import ssl
import threading
import time


MAX_BODY_BYTES = 1 << 20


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
        with self.log_lock:
            with open(self.server.hit_log, "a", encoding="utf-8") as stream:
                stream.write(json.dumps(record, separators=(",", ":")) + "\n")
                stream.flush()

    def _write(self, status, content_type, payload):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(payload)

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
        self._record(b"")
        if self.path == "/health":
            self._write(200, "application/json", b'{"ok":true,"upstream":"wcf-linux-smoke"}\n')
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
                "try{var response=await fetch(location.pathname.replace(/\\/$/,'')+'/v1/chat/completions',{"
                "method:'POST',headers:{'Content-Type':'application/json'},"
                "body:JSON.stringify({model:'claude-smoke',messages:[{role:'user',content:prompt}]})});"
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


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--listen", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=443)
    parser.add_argument("--cert", required=True)
    parser.add_argument("--key", required=True)
    parser.add_argument("--hit-log", required=True)
    args = parser.parse_args()

    server = http.server.ThreadingHTTPServer((args.listen, args.port), SmokeHandler)
    server.hit_log = args.hit_log
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(args.cert, args.key)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
