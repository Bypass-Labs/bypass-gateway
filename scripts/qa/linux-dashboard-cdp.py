#!/usr/bin/env python3
"""Drive user-visible WCF dashboard controls through a native Chromium tab."""

from __future__ import annotations

import argparse
import ipaddress
import importlib.util
import json
import pathlib
import sys
import time
import urllib.parse
from typing import Any


def require(condition: bool, message: str) -> None:
    if not condition:
        raise RuntimeError(message)


def load_cdp_support(path: pathlib.Path) -> Any:
    require(path.is_file() and not path.is_symlink(), "CDP support helper is invalid")
    spec = importlib.util.spec_from_file_location("wcf_linux_cdp_support", path)
    require(spec is not None and spec.loader is not None, "cannot load CDP support helper")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def canonical_dashboard_url(raw: str) -> str:
    parsed = urllib.parse.urlsplit(raw)
    require(parsed.scheme == "http", "dashboard URL must use HTTP")
    require(parsed.username is None and parsed.password is None, "dashboard URL cannot contain credentials")
    try:
        address = ipaddress.ip_address(parsed.hostname or "")
        port = parsed.port
    except ValueError as error:
        raise RuntimeError("dashboard URL must use a numeric loopback address and explicit port") from error
    require(address.version == 4 and address.is_loopback, "dashboard URL must use numeric IPv4 loopback")
    require(port is not None and 1 <= port <= 65535, "dashboard URL must include a valid explicit port")
    require(parsed.path in ("", "/") and not parsed.query and not parsed.fragment,
            "dashboard URL must identify the root document")
    return f"http://{address.compressed}:{port}/"


def open_dashboard_session(cdp: Any, endpoint: Any, dashboard_url: str) -> tuple[dict[str, Any], Any, dict[str, Any]]:
    expected_url = canonical_dashboard_url(dashboard_url)
    target, session = cdp.target_session(endpoint, "about:blank")
    try:
        navigation = session.call("Page.navigate", {"url": expected_url})
        require(isinstance(navigation, dict), "dashboard navigation result is invalid")
        require(not navigation.get("errorText"), f"dashboard navigation failed: {navigation.get('errorText')}")
        require(navigation.get("isDownload") is not True, "dashboard navigation became a download")
        require(isinstance(navigation.get("frameId"), str) and navigation["frameId"],
                "dashboard navigation has no frame identity")
        require(isinstance(navigation.get("loaderId"), str) and navigation["loaderId"],
                "dashboard navigation has no loader identity")
        observed_url = cdp.poll(
            lambda: session.evaluate("location.href"),
            lambda value: value == expected_url,
            "browser target did not commit the exact dashboard URL",
            timeout=20.0,
        )
        require(observed_url == expected_url, "browser target committed an unexpected dashboard URL")
        return target, session, wait_dashboard(cdp, session)
    except Exception as original:
        cleanup_errors: list[Exception] = []
        try:
            session.close()
        except Exception as error:  # noqa: BLE001 - preserve both cleanup failures
            cleanup_errors.append(error)
        try:
            endpoint.close_target(target["id"])
        except Exception as error:  # noqa: BLE001 - preserve both cleanup failures
            cleanup_errors.append(error)
        if cleanup_errors:
            detail = "; ".join(str(error) for error in cleanup_errors)
            raise RuntimeError(f"{original}; dashboard target cleanup failed: {detail}") from original
        raise


def page_status(session: Any) -> dict[str, Any]:
    value = session.evaluate("(async()=>await (await fetch('/api/status',{cache:'no-store'})).json())()")
    require(isinstance(value, dict), "dashboard status response is invalid")
    return value


def status_evidence(status: dict[str, Any]) -> dict[str, Any]:
    """Retain product state needed by QA without enrollment/account fields."""
    allowed = (
        "mode", "enrolled", "authenticated", "version", "platform",
        "enforcement_on", "policy_sync_ready", "enforcement_ready",
        "policy_sync_error", "policy_synced_at", "policy_version",
        "bundle_version", "policy_source", "active_policies",
        "system_proxy_set", "system_proxy_auto_supported", "routing_state",
        "routing_code", "routing_detail", "routing_partial", "routing_busy",
        "tls_inspect", "tls_trusted", "tls_trust_state", "tls_trust_code",
        "tls_trust_detail", "tls_trust_cleanup_required",
        "update_available", "latest_version", "update_notes", "update_url",
    )
    return {key: status[key] for key in allowed if key in status}


def dashboard_readiness(session: Any) -> dict[str, Any]:
    value = session.evaluate(
        "(async()=>{const response=await fetch('/api/status',{cache:'no-store'});"
        "let status={};try{status=await response.json();}catch(error){}"
        "return {ready:document.readyState,"
        "hidden:document.getElementById('viewDashboard')?.classList.contains('hidden'),"
        "http_status:response.status,version:typeof status.version==='string'?status.version:'',"
        "mode:typeof status.mode==='string'?status.mode:'',enrolled:status.enrolled===true,"
        "authenticated:status.authenticated===true};})()"
    )
    require(isinstance(value, dict), "dashboard readiness response is invalid")
    return value


def dashboard_is_ready(value: Any) -> bool:
    return (
        isinstance(value, dict)
        and value.get("ready") == "complete"
        and value.get("hidden") is False
        and value.get("http_status") == 200
        and bool(value.get("version"))
        and value.get("mode") == "org"
        and value.get("enrolled") is True
        and value.get("authenticated") is True
    )


def wait_dashboard(cdp: Any, session: Any) -> dict[str, Any]:
    cdp.wait_document(session)
    return cdp.poll(
        lambda: dashboard_readiness(session),
        dashboard_is_ready,
        "local dashboard did not reach its enrolled main view",
        timeout=20.0,
    )


def prove_update(cdp: Any, session: Any, expected_version: str, expected_url: str) -> dict[str, Any]:
    observed = cdp.poll(
        lambda: session.evaluate(
            "(()=>{const b=document.getElementById('updateBanner');return {"
            "hidden:b.classList.contains('hidden'),text:document.getElementById('updateText').textContent,"
            "url:b.dataset.url||'',version:b.dataset.version||'',"
            "buttonVisible:getComputedStyle(document.getElementById('updateBtn')).display!=='none'};})()"
        ),
        lambda value: isinstance(value, dict) and value.get("hidden") is False,
        "update banner did not become visible",
        timeout=20.0,
    )
    require(observed.get("version") == expected_version, "update banner has the wrong version")
    require(observed.get("url") == expected_url, "update banner has the wrong immutable URL")
    require(observed.get("buttonVisible") is True, "update action is not visible")
    require(expected_version in str(observed.get("text")), "update banner text omits the version")

    opened = session.evaluate(
        "(()=>{window.__wcfOpened=null;window.open=(url,target)=>{window.__wcfOpened={url,target};return null;};"
        "document.getElementById('updateBtn').click();return window.__wcfOpened;})()",
        user_gesture=True,
    )
    require(
        isinstance(opened, dict) and opened.get("url") == expected_url and opened.get("target") == "_blank",
        "Update button did not open the exact immutable URL",
    )

    dismissed = session.evaluate(
        "(async()=>{const buttons=[...document.querySelectorAll('#updateBanner button')];"
        "const button=buttons.find(x=>x.id!=='updateBtn');if(!button)throw new Error('dismiss button missing');"
        "button.click();for(let i=0;i<100;i++){if(document.getElementById('updateBanner').classList.contains('hidden'))return true;"
        "await new Promise(r=>setTimeout(r,50));}return false;})()",
        user_gesture=True,
    )
    require(dismissed is True, "Not now did not hide the update banner")
    status = cdp.poll(
        lambda: page_status(session),
        lambda value: value.get("update_available") is False,
        "dismissed update remained available in dashboard status",
    )
    session.call("Page.reload", {"ignoreCache": True})
    cdp.wait_document(session)
    cdp.poll(
        lambda: session.evaluate(
            "(()=>{const b=document.getElementById('updateBanner');"
            "return Boolean(b&&b.classList.contains('hidden'));})()"
        ),
        bool,
        "dismissed update banner returned after reload",
    )
    return {
        "banner": observed,
        "opened": opened,
        "status_after_dismiss": status_evidence(status),
    }


def prove_routing_enable(cdp: Any, session: Any) -> dict[str, Any]:
    before = page_status(session)
    require(before.get("enforcement_on") is True, "organization enforcement is not active")
    require(before.get("policy_sync_ready") is True, "organization policy is not synchronized")
    require(before.get("tls_inspect") is True, "TLS inspection is not available")
    require(before.get("system_proxy_auto_supported") is True, "automatic system routing is not supported")
    require(before.get("system_proxy_set") is False, "routing was already enabled before UI proof")
    require(before.get("routing_state") == "inactive", "routing was not cleanly inactive before UI proof")
    require(before.get("routing_partial") is False, "partial routing existed before UI proof")
    require(before.get("tls_trusted") is False, "device CA trust already existed before UI proof")
    require(
        before.get("tls_trust_cleanup_required") is False,
        "device CA trust cleanup was already required before UI proof",
    )
    require(before.get("enforcement_ready") is False, "organization protection was already fully ready")
    clicked = session.evaluate(
        "(()=>{window.confirm=()=>true;const button=document.getElementById('enableProxyBtn');"
        "if(!button||button.disabled)throw new Error('enable routing button unavailable');button.click();return true;})()",
        user_gesture=True,
    )
    require(clicked is True, "routing enable click failed")
    after = cdp.poll(
        lambda: page_status(session),
        lambda value: value.get("system_proxy_set") is True and value.get("routing_state") == "ready"
        and value.get("tls_trusted") is True and value.get("tls_inspect") is True
        and value.get("policy_sync_ready") is True and value.get("enforcement_ready") is True,
        "dashboard UI did not complete routing/trust enablement",
        timeout=45.0,
    )
    presentation = session.evaluate(
        "(()=>({button:document.getElementById('enableProxyBtn')?.textContent||'',"
        "routing:document.getElementById('proxyEnvStatus')?.textContent||'',"
        "tls:document.getElementById('tlsDesc')?.textContent||''}))()"
    )
    require(isinstance(presentation, dict), "routing presentation evidence is invalid")
    return {
        "status_before": status_evidence(before),
        "status_after": status_evidence(after),
        "presentation": presentation,
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--profile-dir", required=True, type=pathlib.Path)
    parser.add_argument("--dashboard-url", default="http://127.0.0.1:8401/")
    parser.add_argument("--cdp-support", type=pathlib.Path)
    parser.add_argument("--action", required=True, choices=("update", "routing-enable"))
    parser.add_argument("--expected-update-version", default="")
    parser.add_argument("--expected-update-url", default="")
    parser.add_argument("--output", required=True, type=pathlib.Path)
    args = parser.parse_args()

    require(args.profile_dir.is_dir() and not args.profile_dir.is_symlink(), "browser profile is invalid")
    require(args.output.parent.is_dir() and not args.output.parent.is_symlink(), "output parent is invalid")
    require(not args.output.exists() and not args.output.is_symlink(), "output already exists")
    support = args.cdp_support or pathlib.Path(__file__).with_name("linux-extension-cdp.py")
    cdp = load_cdp_support(support)
    endpoint = cdp.BrowserEndpoint.from_profile(args.profile_dir)
    output: dict[str, Any] = {"ok": False, "action": args.action}
    target: dict[str, Any] | None = None
    session: Any = None
    try:
        target, session, output["dashboard"] = open_dashboard_session(cdp, endpoint, args.dashboard_url)
        if args.action == "update":
            require(args.expected_update_version and args.expected_update_url, "update expectations are required")
            output["evidence"] = prove_update(
                cdp, session, args.expected_update_version, args.expected_update_url
            )
        else:
            output["evidence"] = prove_routing_enable(cdp, session)
        output["ok"] = True
    except Exception as error:
        output["error"] = str(error)
        raise
    finally:
        if session is not None:
            session.close()
        if target is not None:
            endpoint.close_target(target["id"])
        descriptor = args.output.open("x", encoding="utf-8")
        with descriptor:
            json.dump(output, descriptor, indent=2, sort_keys=True)
            descriptor.write("\n")


if __name__ == "__main__":
    main()
