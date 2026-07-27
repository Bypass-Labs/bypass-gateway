#!/usr/bin/env python3
"""Deterministic contract checks for the bounded Linux headless acceptance harness."""

from __future__ import annotations

import pathlib
import re
import unittest


HARNESS = pathlib.Path(__file__).with_name("linux-headless-acceptance.sh")


class LinuxHeadlessAcceptanceHarnessTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.source = HARNESS.read_text(encoding="utf-8")

    def test_usage_requires_exact_package_gateway_and_evidence_inputs(self) -> None:
        for fragment in (
            "--candidate-deb FILE",
            "--candidate-sha256 SHA256",
            "--gateway-binary FILE",
            "--expected-client-version VER",
            "--expected-client-build BUILD",
            "--evidence-dir DIR",
            "WCF_LINUX_HEADLESS_DISPOSABLE=1",
        ):
            with self.subTest(fragment=fragment):
                self.assertIn(fragment, self.source)

    def test_exact_headless_contract_commands_are_present(self) -> None:
        for fragment in (
            'enroll --tenant-url "$gateway_url" --app-id "$app_id"',
            'start --headless --foreground',
            'doctor --headless',
            '"$installed_client" run -- /usr/bin/python3 - "$model"',
        ):
            with self.subTest(fragment=fragment):
                self.assertIn(fragment, self.source)

    def test_gateway_fixture_is_release_strict_and_linux_source_aware(self) -> None:
        for fragment in (
            '--expected-version "$expected_client_version"',
            '--expected-build "$expected_client_build"',
            'wait_for_gateway_usage',
            'assert event.get("source") == "linux"',
            'assert event.get("version") == expected_version',
        ):
            with self.subTest(fragment=fragment):
                self.assertIn(fragment, self.source)

    def test_ready_status_requires_process_scoped_identity(self) -> None:
        for fragment in (
            'assert status.get("coverage_mode") == "process"',
            'assert status.get("process_enforcement_ready") is True',
            'assert status.get("host_routing_supported") is False',
            'assert status.get("ready") is True',
            'assert status.get("proxy_addr") == expected_proxy',
            'assert os.path.realpath(status.get("ca_cert_path", "")) == expected_ca',
        ):
            with self.subTest(fragment=fragment):
                self.assertIn(fragment, self.source)

    def test_doctor_contract_is_exact(self) -> None:
        match = re.search(
            r"expected = \[(?P<body>.*?)\n\s*\]",
            self.source,
            flags=re.DOTALL,
        )
        self.assertIsNotNone(match)
        body = match.group("body") if match else ""
        for line in (
            "PASS enrollment",
            "PASS gateway authentication",
            "PASS signed policy",
            "PASS local proxy",
            "PASS local TLS CA",
            "PASS process-scoped enforcement",
            "SKIP desktop routing — no supported GUI session detected",
            "coverage_mode=process ready=true",
        ):
            with self.subTest(line=line):
                self.assertIn(line, body)

    def test_real_tls_fixture_and_hosts_mutation_are_bounded(self) -> None:
        for fragment in (
            '127.0.0.1 claude.ai',
            'openssl req -new -newkey rsa:2048',
            '--port 443',
            '--require-root-owned-hit-log',
            'curl --noproxy \'*\' --silent --show-error --fail --max-time 2 --cacert "$ca_cert" \\',
            'https://claude.ai/health',
        ):
            with self.subTest(fragment=fragment):
                self.assertIn(fragment, self.source)

    def test_local_and_gateway_activity_are_sanitized_before_retention(self) -> None:
        for fragment in (
            '"local-request-before-restart.json"',
            '"local-request-after-restart.json"',
            '"gateway-usage-before-restart.json"',
            '"gateway-usage-after-restart.json"',
            'assert event.get("user_prompt") == ""',
            'assert event.get("ai_response") == ""',
            '"omitted_fields": [',
            '"tenant_id"',
            '"device_id"',
            '"auth_token"',
            '"refresh_token"',
            '"raw_gateway_report"',
            '"raw_transport_errors"',
        ):
            with self.subTest(fragment=fragment):
                self.assertIn(fragment, self.source)

    def test_restart_persistence_checks_exact_identity_without_retaining_ids(self) -> None:
        for fragment in (
            '[[ "$restart_device_id" == "$initial_device_id" ]]',
            '[[ "$restart_tenant_id" == "$initial_tenant_id" ]]',
            '[[ "$restart_policy_version" == "$initial_policy_version" ]]',
            '[[ "$restart_bundle_version" == "$initial_bundle_version" ]]',
            '[[ "$(openssl x509 -in "$ca_cert" -noout -fingerprint -sha256 | tr -d \':\' | cut -d= -f2)" == "$ca_fingerprint" ]]',
        ):
            with self.subTest(fragment=fragment):
                self.assertIn(fragment, self.source)

    def test_cleanup_requires_uninstall_hosts_restore_and_clean_state(self) -> None:
        for fragment in (
            '"$installed_client" --uninstall-cleanup',
            'sudo -n apt-get remove -y wcf-client',
            'restore_hosts_exact || cleanup_failure=1',
            'assert_clean_state || cleanup_failure=1',
            '[[ ! -e /usr/local/share/ca-certificates/webcook-firewall.crt ]] || return 1',
            'ensure_port_free 443 || return 1',
            'result.json',
        ):
            with self.subTest(fragment=fragment):
                self.assertIn(fragment, self.source)


if __name__ == "__main__":
    unittest.main()
