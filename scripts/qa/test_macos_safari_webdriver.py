#!/usr/bin/env python3

from __future__ import annotations

import importlib.util
import contextlib
import base64
import hashlib
import json
import os
import tempfile
import unittest
import subprocess
from pathlib import Path
from unittest import mock


SCRIPT = Path(__file__).with_name("macos-safari-webdriver.py")
SPEC = importlib.util.spec_from_file_location("macos_safari_webdriver", SCRIPT)
assert SPEC is not None and SPEC.loader is not None
SAFARI = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(SAFARI)


REQUEST_ID = "de305d54-75b4-431b-adb2-eb6b9e546014"
REQUEST_PATH = "/safari-browser-smoke/0123456789abcdef01234567"
COMMIT = "0123456789abcdef0123456789abcdef01234567"


class SafariWebDriverTests(unittest.TestCase):
    def test_qualification_rechecks_exact_revision_from_preflight_after_navigation(self):
        base = "http://127.0.0.1:8401/proxy.pac"
        version = base + "?v=" + "a" * 64
        args = mock.Mock(pac_url=base, dashboard_url="http://127.0.0.1:8401",
                         upstream_hits="/unused/upstream.jsonl", driver_port=18432)
        request_path = "/safari-browser-smoke/" + "1" * 24
        client = mock.Mock()
        def request(method, path, *args, **kwargs):
            if method == "GET" and path.endswith("/source"):
                return "WCF Linux browser upstream OK " + request_path
            if method == "GET" and path.endswith("/url"):
                return "https://claude.ai" + request_path
            return {}
        client.request.side_effect = request
        with contextlib.ExitStack() as stack:
            for name, value in {
                "preflight": ("package-hash", "ca-hash", ["Wi-Fi"], version, "device", {}, "18.2|build"),
                "direct_json": [], "count_path_hits": 0, "start_webdriver": mock.Mock(),
                "WebDriverClient": client, "wait_driver_ready": None,
                "session_identity": ("test-session", {}), "validate_shipping_safari_process": None,
                "shipping_safari_processes": {}, "stop_webdriver": None,
            }.items():
                stack.enter_context(mock.patch.object(SAFARI, name, return_value=value))
            stack.enter_context(mock.patch.object(SAFARI.secrets, "token_hex", return_value="1" * 24))
            recheck = stack.enter_context(mock.patch.object(SAFARI, "validate_system_pac",
                side_effect=SAFARI.SafariQualificationError("stop after revision recheck")))
            with self.assertRaisesRegex(SAFARI.SafariQualificationError, "stop after revision recheck"):
                SAFARI.qualify(args)
        recheck.assert_called_once_with(base, version)
        self.assertIn(mock.call("POST", "/session/test-session/url",
                              {"url": "https://claude.ai" + request_path}, timeout=25),
                      client.request.call_args_list)
        self.assertIn(mock.call("DELETE", "/session/test-session", timeout=10), client.request.call_args_list)

    def test_versioned_pac_requires_hash_body_and_exact_bound_endpoint(self):
        base = "http://127.0.0.1:8401/proxy.pac"
        body = b'function FindProxyForURL(url, host) { return "DIRECT"; }'
        version = base + "?v=" + hashlib.sha256(body).hexdigest()
        response = mock.MagicMock(status=200)
        response.__enter__.return_value = response
        response.read.return_value = body
        opener = mock.Mock()
        opener.open.return_value = response
        with mock.patch.object(SAFARI.urllib.request, "build_opener", return_value=opener):
            SAFARI.validate_pac_revision(version, base)
            opener.open.assert_called_once_with(version, timeout=5)
            response.read.return_value = body + b"changed"
            with self.assertRaises(SAFARI.SafariQualificationError):
                SAFARI.validate_pac_revision(version, base)
        with mock.patch.object(SAFARI.urllib.request, "build_opener") as build:
            for foreign in [version.replace(":8401/", ":9401/"), version + "&other=1", base + "?", base + "?v=" + "A" * 64]:
                with self.assertRaises(SAFARI.SafariQualificationError):
                    SAFARI.validate_pac_revision(foreign, base)
            build.assert_not_called()

    def test_safari_recheck_requires_exact_original_pac_revision(self):
        base = "http://127.0.0.1:8401/proxy.pac"
        original = base + "?v=" + "a" * 64
        replacement = base + "?v=" + "b" * 64
        def command(args, label):
            if args[1] == "-listallnetworkservices":
                output = "Wi-Fi\n"
            elif args[1] == "-getautoproxyurl":
                output = f"URL: {replacement}\nEnabled: Yes\n"
            else:
                output = "Enabled: No\n"
            return subprocess.CompletedProcess(args, 0, stdout=output.encode())
        with mock.patch.object(SAFARI, "run_command", side_effect=command), mock.patch.object(SAFARI, "validate_pac_revision") as verify:
            with self.assertRaises(SAFARI.SafariQualificationError):
                SAFARI.validate_system_pac(base, original)
            verify.assert_not_called()
            self.assertEqual(SAFARI.validate_system_pac(base), (["Wi-Fi"], replacement))
            verify.assert_called_once_with(replacement, base)

    def activity_fixture(self):
        proof = {"version": "1", "key_id": "smoke-key", "signature": "signed-proof"}
        bundle = {
            "policy_version": "policy-4",
            "bundle_version": "bundle-9",
            "evidence_proof": proof,
            "application_policy": {"version": "applications-3"},
        }
        shared = {
            "request_id": REQUEST_ID,
            "host": "claude.ai",
            "path": REQUEST_PATH,
            "status_code": 200,
            "provider": "Claude",
            "verdict": "observe",
            "policy_version": "policy-4",
            "bundle_version": "bundle-9",
            "matched_rules": ["application-policy"],
            "rule_outcomes": [],
            "application_policy_version": "applications-3",
            "application_id": "claude",
            "application_intent": "inherit",
            "application_disposition": "monitor",
            "application_reason": "application_monitor_only",
        }
        local = {
            **shared,
            "method": "GET",
            "action": "direct",
            "full_url": "https://claude.ai" + REQUEST_PATH,
        }
        gateway = {
            **shared,
            "usage_schema_version": 2,
            "source": "macos",
            "version": "4.5.6",
            "device_id": "device-safari",
            "evidence_proof": proof,
            "user_prompt": "",
            "ai_response": "",
        }
        return [local], {"usage_events": [gateway]}, bundle

    def test_duplicate_json_fields_are_rejected(self):
        with self.assertRaisesRegex(SAFARI.SafariQualificationError, "duplicate JSON field"):
            SAFARI.decode_json(b'{"ok":true,"ok":false}', "fixture")

    def test_security_fingerprints_are_normalized_as_text(self):
        fingerprint = "A1" * 32
        self.assertEqual(
            SAFARI.normalize_fingerprints(("SHA-256 hash: " + fingerprint + "\n").encode()),
            {fingerprint.lower()},
        )

    def test_login_keychain_ownership_accepts_public_certificate_mode(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            keychain = root / "login.keychain-db"
            der = b"bounded synthetic DER identity"
            fingerprint = hashlib.sha256(der).hexdigest()
            certificate = root / "wfca.crt"
            certificate.write_text(
                "-----BEGIN CERTIFICATE-----\n"
                + base64.b64encode(der).decode("ascii")
                + "\n-----END CERTIFICATE-----\n",
                encoding="ascii",
            )
            certificate.chmod(0o644)
            ownership = root / "ca-trust-darwin-ownership.json"
            ownership.write_text(
                json.dumps(
                    {
                        "schema_version": 1,
                        "owner_uid": os.getuid(),
                        "phase": "active",
                        "store": "login",
                        "keychain": str(keychain),
                        "identity": {
                            "schema_version": 1,
                            "sha1": "1" * 40,
                            "sha256": fingerprint,
                        },
                        "certificate_der": base64.b64encode(der).decode("ascii"),
                    }
                ),
                encoding="utf-8",
            )
            ownership.chmod(0o600)

            def command(arguments, _label, **_kwargs):
                if arguments[1:4] == ["default-keychain", "-d", "user"]:
                    output = f'"{keychain}"\n'.encode()
                elif "find-certificate" in arguments and str(SAFARI.SYSTEM_KEYCHAIN) in arguments:
                    output = b""
                elif "find-certificate" in arguments:
                    output = ("SHA-256 hash: " + fingerprint.upper() + "\n").encode()
                else:
                    output = b""
                return subprocess.CompletedProcess(arguments, 0, output)

            with mock.patch.object(SAFARI, "run_command", side_effect=command):
                self.assertEqual(
                    SAFARI.validate_login_keychain_trust(ownership, certificate),
                    fingerprint,
                )

    def test_system_pac_requires_every_active_service_and_no_manual_proxy(self):
        pac_url = "http://127.0.0.1:8401/proxy.pac"

        def command(arguments, _label, **_kwargs):
            operation = arguments[1]
            if operation == "-listallnetworkservices":
                output = b"An asterisk denotes a disabled service.\nWi-Fi\nEthernet\n*Disabled\n"
            elif operation == "-getautoproxyurl":
                output = f"URL: {pac_url}\nEnabled: Yes\n".encode()
            else:
                output = b"Enabled: No\nServer: 127.0.0.1\nPort: 0\nAuthenticated Proxy Enabled: 0\n"
            return subprocess.CompletedProcess(arguments, 0, output)

        with mock.patch.object(SAFARI, "run_command", side_effect=command):
            self.assertEqual(SAFARI.validate_system_pac(pac_url), (["Wi-Fi", "Ethernet"], pac_url))

        def foreign_command(arguments, label, **kwargs):
            result = command(arguments, label, **kwargs)
            if arguments[1] == "-getautoproxyurl" and arguments[2] == "Ethernet":
                result.stdout = b"URL: http://foreign.test/proxy.pac\nEnabled: Yes\n"
            return result

        with mock.patch.object(SAFARI, "run_command", side_effect=foreign_command):
            with self.assertRaisesRegex(SAFARI.SafariQualificationError, "exact enabled WCF PAC"):
                SAFARI.validate_system_pac(pac_url)

    def test_session_must_be_shipping_safari_with_strict_tls(self):
        session_id, capabilities = SAFARI.session_identity(
            {
                "sessionId": "01234567-abcd-4321-abcd-0123456789ab",
                "capabilities": {
                    "browserName": "Safari",
                    "browserVersion": "26.3.1",
                    "platformName": "macOS",
                    "acceptInsecureCerts": False,
                },
            },
            "26.3.1",
        )
        self.assertTrue(session_id)
        self.assertFalse(capabilities["acceptInsecureCerts"])

        with self.assertRaisesRegex(SAFARI.SafariQualificationError, "strict TLS"):
            SAFARI.session_identity(
                {
                    "sessionId": "01234567-abcd-4321-abcd-0123456789ab",
                    "capabilities": {
                        "browserName": "Safari",
                        "browserVersion": "26.3.1",
                        "platformName": "macOS",
                        "acceptInsecureCerts": True,
                    },
                },
                "26.3.1",
            )

    def test_activity_requires_identical_local_and_gateway_evidence(self):
        rows, report, bundle = self.activity_fixture()
        result = SAFARI.verify_activity(
            rows,
            report,
            request_path=REQUEST_PATH,
            before_ids=set(),
            device_id="device-safari",
            expected_version="4.5.6",
            bundle=bundle,
        )
        self.assertEqual(result["request_id"], REQUEST_ID)
        self.assertEqual(result["policy_version"], "policy-4")

    def test_activity_waits_for_gateway_but_rejects_duplicates(self):
        rows, report, bundle = self.activity_fixture()
        self.assertIsNone(
            SAFARI.verify_activity(
                rows,
                {"usage_events": []},
                request_path=REQUEST_PATH,
                before_ids=set(),
                device_id="device-safari",
                expected_version="4.5.6",
                bundle=bundle,
            )
        )
        with self.assertRaisesRegex(SAFARI.SafariQualificationError, "duplicate local"):
            SAFARI.verify_activity(
                rows + rows,
                report,
                request_path=REQUEST_PATH,
                before_ids=set(),
                device_id="device-safari",
                expected_version="4.5.6",
                bundle=bundle,
            )

    def test_activity_rejects_content_or_wrong_client_source(self):
        rows, report, bundle = self.activity_fixture()
        report["usage_events"][0]["user_prompt"] = "must never be retained"
        with self.assertRaisesRegex(SAFARI.SafariQualificationError, "protected content"):
            SAFARI.verify_activity(
                rows,
                report,
                request_path=REQUEST_PATH,
                before_ids=set(),
                device_id="device-safari",
                expected_version="4.5.6",
                bundle=bundle,
            )

        rows, report, bundle = self.activity_fixture()
        report["usage_events"][0]["source"] = "extension"
        with self.assertRaisesRegex(SAFARI.SafariQualificationError, "schema or source"):
            SAFARI.verify_activity(
                rows,
                report,
                request_path=REQUEST_PATH,
                before_ids=set(),
                device_id="device-safari",
                expected_version="4.5.6",
                bundle=bundle,
            )

    def test_upstream_hit_count_is_exact_and_strict(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "hits.jsonl"
            path.write_text(
                json.dumps({"method": "GET", "path": REQUEST_PATH})
                + "\n"
                + json.dumps({"method": "GET", "path": "/other"})
                + "\n",
                encoding="utf-8",
            )
            self.assertEqual(SAFARI.count_path_hits(path, REQUEST_PATH), 1)
            path.write_text('{"path":"x","path":"y"}\n', encoding="utf-8")
            with self.assertRaisesRegex(SAFARI.SafariQualificationError, "duplicate JSON field"):
                SAFARI.count_path_hits(path, REQUEST_PATH)

    def test_evidence_write_is_private_and_never_overwrites(self):
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "safari.json"
            SAFARI.write_exclusive_json(output, {"qualified": True})
            self.assertEqual(output.stat().st_mode & 0o777, 0o600)
            self.assertTrue(json.loads(output.read_text(encoding="utf-8"))["qualified"])
            with self.assertRaisesRegex(SAFARI.SafariQualificationError, "overwrite"):
                SAFARI.write_exclusive_json(output, {"qualified": False})

    def test_opt_in_fails_before_any_browser_or_system_action(self):
        args = mock.Mock(
            expected_build=COMMIT,
            source_commit=COMMIT,
            expected_version="4.5.6",
            driver_port=18432,
        )
        with mock.patch.dict(os.environ, {}, clear=True):
            with mock.patch.object(SAFARI, "shipping_safari_processes") as process_check:
                with self.assertRaisesRegex(SAFARI.SafariQualificationError, "refusing to launch"):
                    SAFARI.preflight(args)
                process_check.assert_not_called()

    def test_driver_launch_does_not_inherit_proxy_or_ca_overrides(self):
        overrides = {
            "HTTP_PROXY": "http://127.0.0.1:9",
            "HTTPS_PROXY": "http://127.0.0.1:9",
            "NODE_EXTRA_CA_CERTS": "/tmp/foreign-ca.pem",
            "SSL_CERT_FILE": "/tmp/foreign-ca.pem",
        }
        with mock.patch.dict(os.environ, overrides, clear=True):
            with mock.patch.object(SAFARI.subprocess, "Popen", return_value=mock.Mock()) as popen:
                SAFARI.start_webdriver(18432)
        environment = popen.call_args.kwargs["env"]
        for name in overrides:
            self.assertNotIn(name, environment)

    def test_source_never_enables_remote_automation(self):
        source = SCRIPT.read_text(encoding="utf-8")
        self.assertNotIn('"--enable"', source)
        self.assertIn('"acceptInsecureCerts": False', source)
        self.assertIn('SAFARI_DRIVER = Path("/usr/bin/safaridriver")', source)


if __name__ == "__main__":
    unittest.main()
