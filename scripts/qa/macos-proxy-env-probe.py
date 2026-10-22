#!/usr/bin/env python3
"""Launch-time HTTP_PROXY/NO_PROXY operator-safety probe for macOS QA.

Fixture mode retains the deterministic four-host HTTP contract used by the
native smoke harness, with its exact initial signed host exclusions. Production
mode is deliberately narrower: it sends
credential-free HEAD requests to a fixed set of public OpenAI endpoints and
proves that both those endpoints and their boundary controls are interpreted
correctly by a newly launched process.
"""

import argparse
import concurrent.futures
import contextlib
import fcntl
import json
import os
import socket
import stat
import urllib.error
import urllib.parse
import urllib.request


FAMILIES = ("openai.com", "chatgpt.com", "oaistatic.com", "oaiusercontent.com")
EXPECTED_NO_PROXY = ",".join(value for family in FAMILIES for value in (family, "." + family))
FIXTURE_INITIAL_NO_PROXY = "excluded-ai.test,.excluded-ai.test," + EXPECTED_NO_PROXY
PRODUCTION_PROBE_URLS = (
    "https://openai.com/",
    "https://api.openai.com/v1/models",
    "https://chatgpt.com/",
    "https://cdn.chatgpt.com/",
    "https://oaistatic.com/",
    "https://cdn.oaistatic.com/",
    "https://oaiusercontent.com/",
    "https://files.oaiusercontent.com/",
)
PRODUCTION_PROBE_HOSTS = tuple(
    urllib.parse.urlsplit(url).hostname for url in PRODUCTION_PROBE_URLS
)
LIVE_HTTPS_PROBE_HOSTS = (
    "openai.com",
    "api.openai.com",
    "chatgpt.com",
    "oaistatic.com",
    "cdn.oaistatic.com",
    "files.oaiusercontent.com",
)
BOUNDARY_HOSTS = tuple(
    host for family in FAMILIES for host in ("not" + family, family + ".invalid")
)
ENVIRONMENT_NAMES = (
    "HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "ALL_PROXY", "all_proxy",
    "NO_PROXY", "no_proxy", "REQUESTS_CA_BUNDLE", "SSL_CERT_FILE", "CURL_CA_BUNDLE",
    "GIT_SSL_CAINFO", "AWS_CA_BUNDLE",
)


def require(condition, message):
    if not condition:
        raise SystemExit("macOS proxy environment probe: " + message)


class StageDiagnostic:
    """Fixed fixture-only stages on an inherited private, anonymous file."""

    PHASES = {"started", "environment_validated", "opener_start", "opener_ready",
              "http_start", "dns_start", "dns_done", "dns_failed", "http_headers",
              "http_done", "complete"}

    def __init__(self, descriptor=None):
        self.descriptor = descriptor
        self.records = 0
        if descriptor is None:
            return
        require(descriptor >= 3, "diagnostic descriptor is invalid")
        view = os.fstat(descriptor)
        require(stat.S_ISREG(view.st_mode) and view.st_uid == os.geteuid()
                and stat.S_IMODE(view.st_mode) == 0o600 and view.st_nlink == 0
                and view.st_size == 0, "diagnostic descriptor is not private and anonymous")
        require(fcntl.fcntl(descriptor, fcntl.F_GETFL) & os.O_ACCMODE == os.O_RDWR,
                "diagnostic descriptor is not read-write")

    def emit(self, phase, index=None):
        if self.descriptor is None:
            return
        require(phase in self.PHASES and (index is None or type(index) is int and 0 <= index < 4),
                "diagnostic stage is invalid")
        self.records += 1
        require(self.records <= 32, "diagnostic stage count exceeded its bound")
        record = {"phase": phase}
        if index is not None:
            record["index"] = index
        payload = (json.dumps(record, separators=(",", ":")) + "\n").encode("ascii")
        require(os.fstat(self.descriptor).st_size + len(payload) <= 4096,
                "diagnostic stages exceeded their byte bound")
        while payload:
            written = os.write(self.descriptor, payload)
            require(written > 0, "diagnostic stage write made no progress")
            payload = payload[written:]

    @contextlib.contextmanager
    def trace_dns(self, index):
        if self.descriptor is None:
            yield
            return
        original = socket.getaddrinfo

        def traced(*args, **kwargs):
            self.emit("dns_start", index)
            try:
                value = original(*args, **kwargs)
            except Exception:
                self.emit("dns_failed", index)
                raise
            self.emit("dns_done", index)
            return value

        socket.getaddrinfo = traced
        try:
            yield
        finally:
            socket.getaddrinfo = original


def family_for_host(host):
    matches = [family for family in FAMILIES if host == family or host.endswith("." + family)]
    require(len(matches) == 1, f"probe hostname is not in one exact protected family: {host}")
    return matches[0]


def validate_urls(raw_urls, mode="fixture"):
    expected_count = len(FAMILIES) if mode == "fixture" else len(PRODUCTION_PROBE_URLS)
    require(len(raw_urls) == expected_count,
            f"exactly {expected_count} protected-family probe URLs are required")
    parsed_urls = []
    hosts = []
    for raw in raw_urls:
        try:
            parsed = urllib.parse.urlsplit(raw)
            port = parsed.port
        except ValueError as error:
            raise SystemExit("macOS proxy environment probe: invalid probe URL") from error
        if mode == "fixture":
            require(
                parsed.scheme == "http" and parsed.hostname and parsed.username is None and
                parsed.password is None and port in (None, 80) and
                parsed.path.startswith("/wcf-operator-no-proxy/") and not parsed.query and
                not parsed.fragment,
                "probe URL is outside the bounded direct HTTP fixture",
            )
        else:
            require(raw == PRODUCTION_PROBE_URLS[len(parsed_urls)],
                    "production probe URLs must be the exact ordered public endpoint set")
        host = parsed.hostname.lower()
        family_for_host(host)
        require(host not in hosts, f"duplicate protected endpoint probe: {host}")
        hosts.append(host)
        parsed_urls.append(parsed)
    require(set(family_for_host(host) for host in hosts) == set(FAMILIES),
            "probe URLs do not cover all protected families")
    return parsed_urls


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """Treat the first public response as evidence without following a redirect."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def response_status(opener, parsed):
    request = urllib.request.Request(
        parsed.geturl(),
        method="HEAD",
        headers={
            "Accept": "*/*",
            "Connection": "close",
            "User-Agent": "wcf-macos-production-routing-watchdog/1",
        },
    )
    try:
        with opener.open(request, timeout=5) as response:
            return response.status
    except urllib.error.HTTPError as error:
        # Authentication, bot protection, redirects, and missing root objects
        # are safe expected outcomes.  Receiving the endpoint's HTTP response
        # is the routing proof; no credential, cookie, or request body is sent.
        return error.code


def run_self_test():
    proxies = {"http": "http://127.0.0.1:8400", "https": "http://127.0.0.1:8400",
               "no": EXPECTED_NO_PROXY}
    for family in FAMILIES:
        require(urllib.request.proxy_bypass_environment(family, proxies), f"apex does not bypass: {family}")
        require(urllib.request.proxy_bypass_environment("probe." + family, proxies),
                f"subdomain does not bypass: {family}")
        require(not urllib.request.proxy_bypass_environment(family + ".invalid", proxies),
                f"near-miss unexpectedly bypasses: {family}")
    print(json.dumps({"ok": True, "families": list(FAMILIES)}, separators=(",", ":")))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--mode", choices=("fixture", "production"), default="fixture")
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--expected-proxy", default="")
    parser.add_argument("--url", action="append", default=[])
    parser.add_argument("--diagnostic-fd", type=int)
    args = parser.parse_args()
    require(args.diagnostic_fd is None or args.mode == "fixture",
            "stage diagnostics are fixture-only")
    if args.self_test:
        require(args.mode == "fixture" and not args.expected_proxy and not args.url
                and args.diagnostic_fd is None,
                "--self-test accepts no live probe arguments")
        run_self_test()
        return

    diagnostic = StageDiagnostic(args.diagnostic_fd)
    diagnostic.emit("started")

    parsed_proxy = urllib.parse.urlsplit(args.expected_proxy)
    require(
        parsed_proxy.scheme == "http" and parsed_proxy.hostname in ("127.0.0.1", "localhost", "::1")
        and parsed_proxy.port is not None and parsed_proxy.username is None and parsed_proxy.password is None
        and parsed_proxy.path == "" and not parsed_proxy.query and not parsed_proxy.fragment,
        "expected proxy is not an explicit credential-free loopback HTTP endpoint",
    )
    parsed_urls = validate_urls(args.url, args.mode)
    expected_no_proxy = EXPECTED_NO_PROXY if args.mode == "production" else FIXTURE_INITIAL_NO_PROXY
    require(os.environ.get("HTTP_PROXY") == args.expected_proxy, "HTTP_PROXY readback is not exact")
    require(os.environ.get("HTTPS_PROXY") == args.expected_proxy, "HTTPS_PROXY readback is not exact")
    require(os.environ.get("NO_PROXY") == expected_no_proxy, "NO_PROXY readback is not exact")
    for name in ENVIRONMENT_NAMES:
        if name in ("HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY"):
            continue
        require(not os.environ.get(name), f"foreign proxy environment is present: {name}")

    proxies = urllib.request.getproxies_environment()
    require(proxies.get("http") == args.expected_proxy and proxies.get("https") == args.expected_proxy,
            "new process did not recognize the exact proxy environment")
    require(proxies.get("no") == expected_no_proxy, "new process did not recognize exact NO_PROXY")
    for host in PRODUCTION_PROBE_HOSTS if args.mode == "production" else ():
        require(urllib.request.proxy_bypass_environment(host, proxies),
                f"new process did not bypass protected endpoint {host}")
    for host in BOUNDARY_HOSTS:
        require(not urllib.request.proxy_bypass_environment(host, proxies),
                f"new process bypassed protected-family boundary control {host}")
    diagnostic.emit("environment_validated")
    diagnostic.emit("opener_start")
    opener = urllib.request.build_opener(urllib.request.ProxyHandler(proxies), NoRedirect())
    diagnostic.emit("opener_ready")
    live_statuses = {}
    if args.mode == "production":
        live_urls = [parsed for parsed in parsed_urls if parsed.hostname in LIVE_HTTPS_PROBE_HOSTS]
        with concurrent.futures.ThreadPoolExecutor(max_workers=len(live_urls)) as executor:
            futures = {executor.submit(response_status, opener, parsed): parsed for parsed in live_urls}
            for future, parsed in ((future, futures[future]) for future in futures):
                live_statuses[parsed.hostname] = future.result()
    families = []
    for parsed in parsed_urls:
        host = parsed.hostname.lower()
        family = family_for_host(host)
        require(urllib.request.proxy_bypass_environment(host, proxies),
                f"new process did not bypass protected family {family}")
        if args.mode == "fixture":
            index = len(families)
            diagnostic.emit("http_start", index)
            with diagnostic.trace_dns(index):
                with opener.open(parsed.geturl(), timeout=5) as response:
                    diagnostic.emit("http_headers", index)
                    body = response.read(65537)
                    require(response.status == 200 and len(body) <= 65536,
                            f"direct fixture response failed for {family}")
            require(b"WCF Linux browser upstream OK" in body,
                    f"direct fixture marker was absent for {family}")
            diagnostic.emit("http_done", index)
        else:
            if host in LIVE_HTTPS_PROBE_HOSTS:
                status = live_statuses.get(host)
                require(isinstance(status, int) and 100 <= status <= 599,
                        f"public endpoint did not return an HTTP response for {parsed.hostname}")
        families.append(family)
    result = {
        "ok": True,
        "families": list(FAMILIES) if args.mode == "production" else families,
        "proxy_bypass_environment_verified": True,
    }
    if args.mode == "fixture":
        result["direct_probe_count"] = len(families)
    else:
        result.update({
            "mode": "production",
            "boundary_probe_count": len(BOUNDARY_HOSTS),
            "logical_direct_probe_count": len(PRODUCTION_PROBE_HOSTS),
            "live_https_response_count": len(LIVE_HTTPS_PROBE_HOSTS),
            "unauthenticated_https_probe_verified": True,
        })
    diagnostic.emit("complete")
    print(json.dumps(result, separators=(",", ":"), sort_keys=True))


if __name__ == "__main__":
    main()
