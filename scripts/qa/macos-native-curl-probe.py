#!/usr/bin/env python3
"""One native-trust request with bounded, private pre-cleanup diagnostics."""

import argparse
from contextlib import ExitStack
import ipaddress
import json
import os
from pathlib import Path
import re
import selectors
import stat
import subprocess
import sys
import urllib.parse


CURL = "/usr/bin/curl"
LIMIT = 64 * 1024
MARKER = b"WCF_NATIVE_CURL_METRICS "
INTEGER_FIELDS = {"http_code", "http_connect", "ssl_verify_result", "proxy_used",
                  "remote_port", "local_port", "size_download", "size_header", "size_request"}
TIME_FIELDS = {"time_namelookup", "time_connect", "time_appconnect", "time_pretransfer",
               "time_starttransfer", "time_total"}
IP_FIELDS = {"remote_ip", "local_ip"}
PORT_FIELDS = {"remote_port", "local_port"}
FIELDS = sorted(INTEGER_FIELDS | TIME_FIELDS | IP_FIELDS)
# These variables are supported by the installed Apple curl 8.7.1.
# https://curl.se/docs/manpage.html#-w
WRITE_OUT = "%{stderr}\n" + MARKER.decode() + "{" + ",".join(
    json.dumps(key) + ':"%{' + key + '}"' for key in FIELDS
) + "}\n"
LOGS = {"client-main": ("wcf-client.log",),
        "client-stderr": ("logs", "wcf-client.err"),
        "client-stdout": ("logs", "wcf-client.log")}


def directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        view = os.fstat(fd)
        if view.st_uid != os.getuid() or stat.S_IMODE(view.st_mode) != 0o700:
            raise ValueError("unsafe diagnostic directory")
    except BaseException:
        os.close(fd)
        raise
    return fd


def artifact(directory_fd, name):
    return os.fdopen(os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                             0o600, dir_fd=directory_fd), "wb", buffering=0)


def write_all(output, data):
    view = memoryview(data)
    while view:
        count = output.write(view)
        if not count:
            raise OSError("diagnostic write made no progress")
        view = view[count:]


def metrics(stderr):
    candidates = [line[len(MARKER):] for line in stderr.splitlines() if line.startswith(MARKER)]
    if len(candidates) != 1:
        return None
    try:
        value = json.loads(candidates[0])
        if not isinstance(value, dict) or set(value) != set(FIELDS):
            return None
        result = {}
        for key, raw in value.items():
            if not isinstance(raw, str) or len(raw) > 48:
                return None
            if key in PORT_FIELDS:
                # curl uses -1 when no connection supplied a port (e.g. early failure).
                if raw != "-1" and (re.fullmatch(r"[0-9]{1,5}", raw) is None or int(raw) > 65535):
                    return None
                result[key] = int(raw)
            elif key in INTEGER_FIELDS:
                if re.fullmatch(r"[0-9]{1,15}", raw) is None:
                    return None
                result[key] = int(raw)
            elif key in TIME_FIELDS:
                if re.fullmatch(r"[0-9]{1,9}(?:\.[0-9]{1,9})?", raw) is None:
                    return None
                result[key] = float(raw)
            else:
                result[key] = str(ipaddress.ip_address(raw)) if raw else ""
        return result
    except (ValueError, TypeError):
        return None


def classification(exit_code):
    return {0: "success", 5: "proxy_name_resolution", 6: "name_resolution",
            7: "connection", 22: "http_error", 28: "timeout", 35: "tls_handshake",
            51: "certificate_verification", 60: "certificate_verification",
            52: "empty_response", 55: "transport_send", 56: "transport_receive"}.get(
                exit_code, "signal" if exit_code < 0 else "curl_error")


def capture_request(proxy):
    # -q disables curlrc retries/trust overrides. No retry, redirect, or CA bypass.
    command = [CURL, "-q", "--proxy", proxy, "-fsS", "--max-time", "10",
               "--verbose", "--write-out", WRITE_OUT, "https://claude.ai/health"]
    body, diagnostic = bytearray(), bytearray()
    totals = {"body": 0, "diagnostic": 0}
    with subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE) as process, selectors.DefaultSelector() as poll:
        poll.register(process.stdout, selectors.EVENT_READ, "body")
        poll.register(process.stderr, selectors.EVENT_READ, "diagnostic")
        while poll.get_map():
            for key, _ in poll.select(0.25):
                chunk = os.read(key.fd, 16384)
                if not chunk:
                    poll.unregister(key.fileobj)
                    continue
                totals[key.data] += len(chunk)
                if key.data == "body":
                    body.extend(chunk[:max(0, LIMIT - len(body))])
                else:
                    diagnostic.extend(chunk)
                    del diagnostic[:-LIMIT]
        exit_code = process.wait()
    return exit_code, bytes(body), bytes(diagnostic), totals


def capture_client_logs(client_dir, output_fd):
    results = {}
    try:
        root = directory(client_dir)
    except (OSError, ValueError):
        return {name: {"state": "directory_unavailable"} for name in LOGS}
    try:
        for label, parts in LOGS.items():
            try:
                with ExitStack() as stack:
                    parent = root
                    for component in parts[:-1]:
                        parent = os.open(component, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                                         dir_fd=parent)
                        stack.callback(os.close, parent)
                        info = os.fstat(parent)
                        if info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) & 0o022:
                            raise ValueError("unsafe log directory")
                    fd = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                                 dir_fd=parent)
                    stack.callback(os.close, fd)
                    info = os.fstat(fd)
                    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1:
                        raise ValueError("unsafe client log")
                    os.lseek(fd, max(0, info.st_size - LIMIT), os.SEEK_SET)
                    data = bytearray()
                    read_limit = min(info.st_size, LIMIT)
                    while len(data) < read_limit:
                        chunk = os.read(fd, min(16384, read_limit - len(data)))
                        if not chunk:
                            break
                        data.extend(chunk)
                    with artifact(output_fd, "native-curl-" + label + ".private.log") as output:
                        write_all(output, data)
                    after = os.fstat(fd)
                    results[label] = {"state": "captured", "bytes": len(data),
                                      "truncated": info.st_size > len(data) or after.st_size != info.st_size}
            except FileNotFoundError:
                results[label] = {"state": "missing"}
            except (OSError, ValueError):
                results[label] = {"state": "unavailable"}
    finally:
        os.close(root)
    return results


def probe(proxy, evidence_dir, client_dir):
    parsed = urllib.parse.urlsplit(proxy)
    if (parsed.scheme != "http" or parsed.hostname != "127.0.0.1" or not parsed.port
            or parsed.username or parsed.password or parsed.path not in {"", "/"}
            or parsed.query or parsed.fragment):
        raise ValueError("proxy must be the explicit loopback fixture")
    output_fd = directory(evidence_dir)
    try:
        with ExitStack() as stack:
            # Refuse replacement of existing evidence before issuing any request.
            body_file = stack.enter_context(artifact(output_fd, "native-curl-through-wcf.json"))
            diagnostic_file = stack.enter_context(artifact(output_fd, "native-curl-stderr.private.log"))
            summary_file = stack.enter_context(artifact(output_fd, "native-curl-summary.json"))
            exit_code, body, stderr, totals = capture_request(proxy)
            values = metrics(stderr)
            summary = {"qualification_contract": "macos_native_curl_probe_v1",
                       "curl_path": CURL, "curl_exit": exit_code,
                       "classification": classification(exit_code), "request_limit_seconds": 10,
                       "request_count": 1, "automatic_retry": False, "metrics": values,
                       "body_bytes_retained": len(body), "body_truncated": totals["body"] > LIMIT,
                       "stderr_bytes_retained": len(stderr), "stderr_truncated": totals["diagnostic"] > LIMIT,
                       "ok": exit_code == 0 and values is not None}
            if exit_code == 0 and values is None:
                summary["classification"] = "diagnostic_error"
            # Read only the three fixed log files while the installed client still exists.
            if not summary["ok"]:
                summary["client_logs"] = capture_client_logs(client_dir, output_fd)
            try:
                write_all(body_file, body)
                write_all(diagnostic_file, stderr)
                write_all(summary_file, (json.dumps(summary, indent=2, sort_keys=True) + "\n").encode())
            except OSError:
                print("native curl diagnostic write failed", file=sys.stderr)
                return exit_code or 1
            code = values["http_code"] if values is not None else "unavailable"
            print(f"native curl probe: {summary['classification']}; curl exit {exit_code}; HTTP {code}")
            return exit_code or (0 if summary["ok"] else 1)
    finally:
        os.close(output_fd)


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser()
    parser.add_argument("--proxy", required=True)
    parser.add_argument("--evidence-dir", required=True, type=Path)
    parser.add_argument("--client-dir", required=True, type=Path)
    args = parser.parse_args()
    try:
        return probe(args.proxy, args.evidence_dir, args.client_dir)
    except (OSError, ValueError):
        print("native curl diagnostic setup failed", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
