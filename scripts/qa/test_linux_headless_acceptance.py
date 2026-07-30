#!/usr/bin/env python3
"""Deterministic contract checks for the bounded Linux headless acceptance harness."""

from __future__ import annotations

import pathlib
import re
import subprocess
import tempfile
import textwrap
import unittest


HARNESS = pathlib.Path(__file__).with_name("linux-headless-acceptance.sh")


class LinuxHeadlessAcceptanceHarnessTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.source = HARNESS.read_text(encoding="utf-8")

    def source_block(self, start: str, end: str) -> str:
        block_start = self.source.index(start)
        block_end = self.source.index(end, block_start)
        return self.source[block_start:block_end]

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

    def test_preflight_requires_every_external_command_and_exact_amd64_package(self) -> None:
        for command in ("cat", "cut", "id", "mkdir", "seq"):
            with self.subTest(command=command):
                self.assertRegex(
                    self.source,
                    rf"for command in [^;]*\b{command}\b[^;]*; do",
                )
        for fragment in (
            '[[ "$(uname -m)" == "x86_64" ]]',
            '[[ "$(dpkg-deb -f "$candidate_deb" Package)" == "wcf-client" ]]',
            '[[ "$(dpkg-deb -f "$candidate_deb" Architecture)" == "amd64" ]]',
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
            'assert status.get("policy_source") == "gateway"',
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
            'restore_hosts_exact || {',
            'assert_clean_state || {',
            '[[ ! -e /usr/local/share/ca-certificates/webcook-firewall.crt ]] || return 1',
            'linux-headless-acceptance: cleanup failed: fixture was not proven clean',
            'ensure_port_free 443 || return 1',
            'result.json',
        ):
            with self.subTest(fragment=fragment):
                self.assertIn(fragment, self.source)

    def test_failed_install_still_runs_exit_cleanup_and_restores_fixture(self) -> None:
        cleanup = self.source_block("cleanup() {", "\n\ntrap cleanup EXIT")
        install = self.source_block(
            'dpkg-deb -x "$candidate_deb" "$package_extract_dir"',
            '\n[[ -x "$installed_client" ]] || die \'installed client binary is missing\'',
        )

        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary)
            cleanup_log = root / "cleanup.log"
            installed_client = root / "fake-root" / "usr" / "bin" / "wcf-client"
            residue_dir = root / "residue"

            script = textwrap.dedent(
                f"""\
                set -Eeuo pipefail

                {cleanup}

                work_dir={str(root / "work")!r}
                sandbox_home={str(root / "home")!r}
                evidence_dir={str(root / "evidence")!r}
                package_extract_dir={str(root / "package")!r}
                candidate_deb={str(root / "candidate.deb")!r}
                upstream_hits={str(root / "upstream-hits.jsonl")!r}
                installed_client={str(installed_client)!r}
                hosts_backup={str(root / "hosts.before")!r}
                hosts_candidate={str(root / "hosts.candidate")!r}
                hosts_before_sha={str(root / "hosts-before.sha256")!r}
                hosts_after_sha={str(root / "hosts-after.sha256")!r}
                cleanup_log={str(cleanup_log)!r}
                residue_dir={str(residue_dir)!r}
                gateway_pid=''
                wcf_pid=''
                upstream_unit='fixture-upstream'
                upstream_active=0
                hosts_installed=0
                package_install_attempted=0
                main_succeeded=0

                mkdir -p -- "$work_dir" "$sandbox_home" "$evidence_dir" "$package_extract_dir" "$(dirname -- "$installed_client")"
                : >"$candidate_deb"

                stop_wcf() {{
                  printf 'stop_wcf\\n' >>"$cleanup_log"
                }}

                stop_gateway() {{
                  printf 'stop_gateway\\n' >>"$cleanup_log"
                }}

                stop_upstream() {{
                  printf 'stop_upstream\\n' >>"$cleanup_log"
                }}

                restore_hosts_exact() {{
                  printf 'restore_hosts_exact\\n' >>"$cleanup_log"
                }}

                client_env() {{
                  printf 'client_env:%s\\n' "$*" >>"$cleanup_log"
                  if [[ "$1" == "$installed_client" && "${{2:-}}" == "--uninstall-cleanup" ]]; then
                    rm -f -- "$installed_client"
                    rm -rf -- "$residue_dir/client-state"
                  fi
                }}

                sudo() {{
                  printf 'sudo:%s\\n' "$*" >>"$cleanup_log"
                  if [[ "${{1:-}}" == "-n" && "${{2:-}}" == "apt-get" && "${{3:-}}" == "install" ]]; then
                    mkdir -p -- "$residue_dir/client-state"
                    printf '#!/usr/bin/env bash\\nexit 0\\n' >"$installed_client"
                    chmod 0755 "$installed_client"
                    printf 'mutated\\n' >"$residue_dir/client-state/config.json"
                    return 42
                  fi
                  if [[ "${{1:-}}" == "-n" && "${{2:-}}" == "apt-get" && "${{3:-}}" == "remove" ]]; then
                    rm -f -- "$installed_client"
                    rm -rf -- "$residue_dir"
                    return 0
                  fi
                  return 0
                }}

                dpkg-deb() {{
                  printf 'dpkg-deb:%s\\n' "$*" >>"$cleanup_log"
                  return 0
                }}

                assert_clean_state() {{
                  printf 'assert_clean_state\\n' >>"$cleanup_log"
                  [[ ! -e "$installed_client" ]] || return 1
                  [[ ! -e "$residue_dir/client-state/config.json" ]] || return 1
                }}

                write_result() {{
                  printf 'write_result\\n' >>"$cleanup_log"
                }}

                trap cleanup EXIT

                {install}
                """
            )
            result = subprocess.run(
                ["bash", "-c", script],
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                check=False,
            )

            log = cleanup_log.read_text(encoding="utf-8")
            self.assertEqual(result.returncode, 42, f"stderr={result.stderr}\nlog={log}")
            self.assertIn(
                f"client_env:{installed_client} --uninstall-cleanup",
                log,
                log,
            )
            self.assertIn("sudo:-n apt-get remove -y wcf-client", log, log)
            self.assertLess(
                log.index(f"client_env:{installed_client} --uninstall-cleanup"),
                log.index("sudo:-n apt-get remove -y wcf-client"),
            )
            self.assertIn("assert_clean_state", log, log)
            self.assertFalse(installed_client.exists())
            self.assertFalse((residue_dir / "client-state" / "config.json").exists())


if __name__ == "__main__":
    unittest.main()
