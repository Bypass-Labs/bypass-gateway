#!/usr/bin/env python3

from __future__ import annotations

import importlib.util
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
            self.assertEqual(SAFARI.validate_system_pac(pac_url), ["Wi-Fi", "Ethernet"])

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
