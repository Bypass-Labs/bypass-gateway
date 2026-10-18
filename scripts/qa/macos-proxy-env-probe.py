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
import json
import os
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
    args = parser.parse_args()
    if args.self_test:
        require(args.mode == "fixture" and not args.expected_proxy and not args.url,
                "--self-test accepts no live probe arguments")
        run_self_test()
        return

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
    opener = urllib.request.build_opener(urllib.request.ProxyHandler(proxies), NoRedirect())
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
            with opener.open(parsed.geturl(), timeout=5) as response:
                body = response.read(65537)
                require(response.status == 200 and len(body) <= 65536,
                        f"direct fixture response failed for {family}")
            require(b"WCF Linux browser upstream OK" in body,
                    f"direct fixture marker was absent for {family}")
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
    print(json.dumps(result, separators=(",", ":"), sort_keys=True))


if __name__ == "__main__":
    main()
