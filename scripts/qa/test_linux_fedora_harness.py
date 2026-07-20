#!/usr/bin/env python3
"""Regression checks for Fedora's native Chromium executable wiring."""

from __future__ import annotations

import pathlib
import re
import unittest


HARNESS = pathlib.Path(__file__).with_name("linux-client-fedora-smoke.sh")
UBUNTU_HARNESS = pathlib.Path(__file__).with_name("linux-client-smoke.sh")
LEGACY_HARNESS = pathlib.Path(__file__).with_name(
    "linux-client-fedora-legacy-upgrade-smoke.sh"
)
UBUNTU_LEGACY_HARNESS = pathlib.Path(__file__).with_name(
    "linux-client-legacy-upgrade-smoke.sh"
)
NATIVE_UPDATE_HARNESS = pathlib.Path(__file__).with_name(
    "linux-native-update-qualification.sh"
)
EXTENSION_HARNESS = pathlib.Path(__file__).with_name(
    "linux-extension-native-smoke.sh"
)
INSTALLED_PRODUCT_HARNESS = pathlib.Path(__file__).with_name(
    "linux-installed-product-journey.sh"
)
RPM_SPEC = (
    pathlib.Path(__file__).parents[2]
    / "deployments"
    / "linux"
    / "wcf-client.spec"
)
CI_WORKFLOW = pathlib.Path(__file__).parents[2] / ".github" / "workflows" / "ci.yml"


class FedoraChromiumPathTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.source = HARNESS.read_text(encoding="utf-8")

    def test_discovery_accepts_fedoras_chromium_browser_command(self) -> None:
        self.assertRegex(
            self.source,
            r"for browser_candidate in chromium-browser chromium; do",
        )
        self.assertIn('chromium_binary="$(realpath -e -- ', self.source)

    def test_native_updater_reuses_the_discovered_executable(self) -> None:
        match = re.search(
            r"run_native_update_qualification\(\) \{(?P<body>.*?)\n\}",
            self.source,
            flags=re.DOTALL,
        )
        self.assertIsNotNone(match)
        body = match.group("body") if match else ""
        self.assertIn('[[ -x "$chromium_binary"', body)
        self.assertIn('--browser-executable "$chromium_binary"', body)
        self.assertNotRegex(body, r"/usr/bin/chromium(?:\s|$)")


class FedoraPackageCleanupTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.source = HARNESS.read_text(encoding="utf-8")
        cls.legacy_source = LEGACY_HARNESS.read_text(encoding="utf-8")
        cls.spec = RPM_SPEC.read_text(encoding="utf-8")
        cls.ci = CI_WORKFLOW.read_text(encoding="utf-8")

    def test_rpm_owns_its_package_specific_documentation_directory(self) -> None:
        self.assertIn("%dir %{_docdir}/wcf-client", self.spec)
        self.assertIn(
            "rpm -qf --qf '%{NAME}\\n' /usr/share/doc/wcf-client",
            self.source,
        )

    def test_pristine_and_removal_gates_cover_the_owned_directory(self) -> None:
        self.assertIn("package_payload_paths=(", self.source)
        self.assertIn("  /usr/share/doc/wcf-client\n", self.source)
        self.assertEqual(
            self.source.count('for payload_path in "${package_payload_paths[@]}"'),
            2,
        )
        self.assertIn(
            "assert_package_payload_absent || cleanup_failure=1",
            self.source,
        )
        self.assertIn(
            "if ((package_install_attempted == 1)) && ! rpm -q wcf-client",
            self.source,
        )
        self.assertIn(
            '"package_documentation_directory_removed": true',
            self.source,
        )

    def test_legacy_and_ci_gates_cover_directory_ownership_and_cleanup(self) -> None:
        self.assertIn(
            '"/usr/share/doc/wcf-client",',
            self.legacy_source,
        )
        self.assertIn(
            '"package_documentation_directory_removed": true',
            self.legacy_source,
        )
        self.assertIn(
            "[%{FILEMODES:perms} %{FILENAMES}\\n]",
            self.ci,
        )
        self.assertIn(
            "drwxr-xr-x /usr/share/doc/wcf-client",
            self.ci,
        )


class InstalledProductNodeRuntimeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.source = INSTALLED_PRODUCT_HARNESS.read_text(encoding="utf-8")

    def test_validated_node_is_bound_to_every_package_and_playwright_phase(self) -> None:
        self.assertIn(
            'node_binary="$(realpath -e -- "$(command -v node)")"',
            self.source,
        )
        self.assertIn(
            'npm_cli="$(realpath -e -- "$(command -v npm)")"',
            self.source,
        )
        self.assertIn('"$node_binary" "$npm_cli" ci', self.source)
        self.assertIn(
            '"$node_binary" "$playwright_bin" install chromium',
            self.source,
        )
        self.assertIn('"$node_binary" "$playwright_bin" test', self.source)
        self.assertEqual(
            self.source.count('"$node_binary" "$playwright_bin"'),
            2,
        )
        self.assertNotRegex(self.source, r"(?m)^\s+npm ci(?:\s|$)")
        self.assertNotRegex(self.source, r"(?m)^\s+npx(?:\s|$)")

    def test_runtime_identity_is_safety_checked_and_recorded(self) -> None:
        self.assertIn(
            '/usr/bin/python3 -I - "$node_binary" "$npm_cli"',
            self.source,
        )
        check_start = self.source.index(
            'if ! /usr/bin/python3 -I - "$node_binary" "$npm_cli"'
        )
        runtime_check = self.source[
            check_start : self.source.index("\nPY\nthen", check_start)
        ]
        self.assertNotRegex(runtime_check, r"(?m)^\s*assert\s")
        self.assertIn(
            '"$node_binary" -e \'const [major,minor]=process.versions.node',
            self.source,
        )
        self.assertGreaterEqual(
            self.source.count("env -u NODE_OPTIONS -u NODE_PATH"),
            5,
        )
        self.assertIn('>"$evidence_dir/node-runtime.txt"', self.source)
        self.assertIn("node_sha256=%s", self.source)
        self.assertIn("npm_cli_sha256=%s", self.source)


class HeadedBrowserHarnessTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.harnesses = {
            "fedora": HARNESS.read_text(encoding="utf-8"),
            "ubuntu": UBUNTU_HARNESS.read_text(encoding="utf-8"),
        }

    @staticmethod
    def function_body(source: str, name: str, next_name: str) -> str:
        start = source.index(f"{name}() {{")
        end = source.index(f"\n{next_name}() {{", start)
        return source[start:end]

    def test_headed_gate_is_additive_to_existing_headless_profiles(self) -> None:
        for distribution, source in self.harnesses.items():
            with self.subTest(distribution=distribution):
                headless = self.function_body(
                    source,
                    "run_chromium_profile",
                    "capture_diagnostics" if distribution == "fedora" else "wait_for_browser_activity",
                )
                self.assertIn("--headless=new", headless)
                self.assertIn("--password-store=basic", headless)
                self.assertIn("run_chromium_profile", source)
                self.assertIn("run_headed_browser_qualification success", source)
                self.assertIn(
                    "run_headed_browser_qualification certificate-error", source
                )

    def test_headed_launch_uses_session_and_never_bypasses_tls(self) -> None:
        for distribution, source in self.harnesses.items():
            with self.subTest(distribution=distribution):
                headed = self.function_body(
                    source, "run_headed_browser_qualification", "run_chromium_profile"
                )
                self.assertNotIn("--headless", headed)
                self.assertNotIn("--ignore-certificate-errors", source)
                self.assertNotIn("--allow-insecure-localhost", source)
                self.assertIn("--remote-debugging-address=127.0.0.1", headed)
                self.assertIn("--remote-debugging-port=0", headed)
                self.assertIn("--password-store=basic", headed)
                self.assertIn("--user-data-dir=\"$profile\"", headed)
                self.assertIn("--window-size=1280,900", headed)
                self.assertEqual(headed.count('"$(stat -c \'%a\' -- "$profile")" == 700'), 2)
                self.assertEqual(headed.count('"$(stat -c \'%a\' -- "$owner")" == 600'), 2)
                self.assertNotIn("-u DISPLAY", headed)
                self.assertNotIn("-u WAYLAND_DISPLAY", headed)
                self.assertNotIn("-u DBUS_SESSION_BUS_ADDRESS", headed)
                self.assertIn(
                    "must expose DISPLAY or WAYLAND_DISPLAY for headed Chromium",
                    source,
                )

    def test_headed_helper_and_evidence_are_bounded_and_independently_checked(self) -> None:
        for distribution, source in self.harnesses.items():
            with self.subTest(distribution=distribution):
                headed = self.function_body(
                    source, "run_headed_browser_qualification", "run_chromium_profile"
                )
                validator = self.function_body(
                    source,
                    "validate_headed_browser_evidence",
                    "run_headed_browser_qualification",
                )
                self.assertIn('browser_cdp_helper="$script_dir/linux-browser-cdp.py"', source)
                self.assertIn("timeout --signal=TERM --kill-after=3s 55s", headed)
                self.assertIn("--timeout 25", headed)
                self.assertIn('stat.S_IMODE(info.st_mode) == 0o600', validator)
                self.assertIn('screenshot_record.get("sha256")', validator)
                self.assertIn('struct.unpack(">II", screenshot[16:24])', validator)
                self.assertIn('window.get("state")', validator)
                self.assertIn('"net::ERR_CERT_AUTHORITY_INVALID"', validator)

    def test_failure_cleanup_stops_browser_before_owned_profile_removal(self) -> None:
        for distribution, source in self.harnesses.items():
            with self.subTest(distribution=distribution):
                on_exit_start = source.index("on_exit() {")
                trap_start = source.index("trap on_exit EXIT", on_exit_start)
                on_exit = source[on_exit_start:trap_start]
                stop_index = on_exit.index("stop_headed_browser")
                remove_index = on_exit.index('remove_owned_tree "$browser_root"')
                self.assertLess(stop_index, remove_index)
                stopper = self.function_body(
                    source, "stop_headed_browser", "validate_headed_browser_evidence"
                )
                self.assertIn("kill \"$pid\"", stopper)
                self.assertIn("kill -KILL \"$pid\"", stopper)
                self.assertIn('"--user-data-dir=$headed_browser_profile"', stopper)
                self.assertIn("wait \"$pid\"", stopper)

    def test_result_distinguishes_headed_and_headless_evidence(self) -> None:
        expected_headless = {"fedora": 2, "ubuntu": 4}
        for distribution, source in self.harnesses.items():
            with self.subTest(distribution=distribution):
                self.assertIn('"browser_qualification": {', source)
                self.assertIn('"headless": {', source)
                self.assertIn('"headed": {', source)
                self.assertIn(
                    f'"success_profiles": {expected_headless[distribution]}', source
                )
                self.assertIn(
                    '"qualification_contract": "linux_browser_cdp_v1"', source
                )
                self.assertIn(
                    '"certificate_error_qualified": $headed_certificate_error_qualified',
                    source,
                )

    def test_disposable_profiles_never_wait_for_an_os_keyring(self) -> None:
        expected_counts = {
            "fedora": 4,
            "ubuntu": 4,
            "native-update": 1,
            "extension": 1,
            "installed-product": 1,
        }
        sources = {
            **self.harnesses,
            "native-update": NATIVE_UPDATE_HARNESS.read_text(encoding="utf-8"),
            "extension": EXTENSION_HARNESS.read_text(encoding="utf-8"),
            "installed-product": INSTALLED_PRODUCT_HARNESS.read_text(encoding="utf-8"),
        }
        for harness, source in sources.items():
            with self.subTest(harness=harness):
                self.assertEqual(
                    source.count("--password-store=basic"),
                    expected_counts[harness],
                )
                self.assertNotIn("--password-store=gnome", source)
                self.assertNotIn("--password-store=kwallet", source)

        post_removal_segments = {
            "fedora-post-removal": self.harnesses["fedora"][
                self.harnesses["fedora"].index(
                    "log_step 'Proving fresh native Chromium rejects"
                ) : self.harnesses["fedora"].index(
                    "log_step 'Proving a visible native Chromium window renders",
                    self.harnesses["fedora"].index(
                        "log_step 'Proving fresh native Chromium rejects"
                    ),
                )
            ],
            "ubuntu-post-removal": self.harnesses["ubuntu"][
                self.harnesses["ubuntu"].index(
                    "log_step 'Proving Chromium rejects"
                ) : self.harnesses["ubuntu"].index(
                    "log_step 'Proving a visible snap Chromium window renders",
                    self.harnesses["ubuntu"].index(
                        "log_step 'Proving Chromium rejects"
                    ),
                )
            ],
        }
        shared_launch_segments = {
            "native-update": sources["native-update"][
                sources["native-update"].index("launch_browser() {") :
                sources["native-update"].index("\nprintf 'Phase 1/2:")
            ],
            "extension": sources["extension"][
                sources["extension"].index("launch_browsers() {") :
                sources["extension"].index("\nlaunch_browsers initial")
            ],
            "installed-product": sources["installed-product"][
                sources["installed-product"].index("launch_browser() {") :
                sources["installed-product"].index("\nnss_db_has_exact_ca() {")
            ],
        }
        for launch, segment in {
            **post_removal_segments,
            **shared_launch_segments,
        }.items():
            with self.subTest(launch=launch):
                self.assertIn("--password-store=basic", segment)
                self.assertIn("--user-data-dir", segment)


class FedoraLegacySystemdFixtureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.source = LEGACY_HARNESS.read_text(encoding="utf-8")

    def test_pristine_missing_user_chain_is_a_supported_fixture(self) -> None:
        self.assertIn(
            '"$HOME/.config/systemd/user/default.target.wants"', self.source
        )
        self.assertIn(
            'if [[ ! -e "$path" && ! -L "$path" ]]; then\n'
            "      systemd_user_parent_preexisted+=(0)",
            self.source,
        )
        self.assertIn('mkdir -m 0700 -- "$path"', self.source)
        self.assertIn('systemd_user_parent_devices[$index]="$device"', self.source)
        self.assertIn('systemd_user_parent_inodes[$index]="$inode"', self.source)

    def test_created_chain_is_removed_only_when_exact_and_empty(self) -> None:
        restore = re.search(
            r"restore_systemd_user_parent_modes_exact\(\) \{(?P<body>.*?)\n\}",
            self.source,
            flags=re.DOTALL,
        )
        self.assertIsNotNone(restore)
        body = restore.group("body") if restore else ""
        self.assertIn(
            'for ((index=${#systemd_user_parent_paths[@]} - 1; index >= 0; index--))',
            body,
        )
        self.assertIn('"$(stat -c \'%d\' -- "$path")"', body)
        self.assertIn('"$(stat -c \'%i\' -- "$path")"', body)
        self.assertIn(
            '[[ -z "$(find "$path" -mindepth 1 -maxdepth 1 -print -quit)" ]]',
            body,
        )
        self.assertIn('rmdir -- "$path"', body)
        self.assertIn(
            'cmp -s -- "$evidence_dir/systemd-user-parent-modes-before.txt"', body
        )

    def test_systemd_may_remove_only_a_baseline_absent_directory(self) -> None:
        restore = re.search(
            r"restore_systemd_user_parent_modes_exact\(\) \{(?P<body>.*?)\n\}",
            self.source,
            flags=re.DOTALL,
        )
        self.assertIsNotNone(restore)
        body = restore.group("body") if restore else ""
        absent_guard = (
            'if [[ "${systemd_user_parent_preexisted[$index]}" == 0 \\\n'
            '      && ! -e "$path" && ! -L "$path" ]]; then'
        )
        self.assertIn(absent_guard, body)
        self.assertNotIn(
            '"${systemd_user_parent_preexisted[$index]}" == 1 '
            '&& ! -e "$path"',
            body,
        )
        created_branch = body.rsplit(
            'if [[ "${systemd_user_parent_preexisted[$index]}" == 0 ]]; then', 1
        )[-1]
        self.assertIn('if [[ ! -e "$path" && ! -L "$path" ]]; then', created_branch)
        self.assertIn('"$(stat -c \'%d\' -- "$path")"', created_branch)
        self.assertIn('"$(stat -c \'%i\' -- "$path")"', created_branch)
        self.assertIn(
            '[[ -z "$(find "$path" -mindepth 1 -maxdepth 1 -print -quit)" ]]',
            created_branch,
        )

    def test_offline_restart_allows_only_atomic_config_inode_replacement(self) -> None:
        compare = re.search(
            r"compare_preserved_state\(\) \{(?P<body>.*?)\n\}",
            self.source,
            flags=re.DOTALL,
        )
        self.assertIsNotNone(compare)
        body = compare.group("body") if compare else ""
        self.assertIn("assert before_hashes == after_hashes", body)
        self.assertIn(
            'stable_fields = ("uid", "gid", "mode", "type", "device")', body
        )
        self.assertIn(
            "path != config_path or not allow_config_inode_change", body
        )
        self.assertIn('"all_other_inodes_unchanged": True', body)
        self.assertIn(
            "compare_preserved_state candidate-transaction 0", self.source
        )
        self.assertIn("compare_preserved_state candidate-offline 1", self.source)

    def test_reconnect_requires_exact_no_priority_to_priority_refresh(self) -> None:
        compare = re.search(
            r"compare_reconnected_preserved_state\(\) \{(?P<body>.*?)\n\}",
            self.source,
            flags=re.DOTALL,
        )
        self.assertIsNotNone(compare)
        body = compare.group("body") if compare else ""
        self.assertIn(
            'for key in ("schema_version", "enrollment", "signing_key")', body
        )
        self.assertIn("after_policy == before_policy", body)
        self.assertIn('rule.pop("priority", None)', body)
        self.assertIn('all("priority" not in rule for rule in before_rules)', body)
        self.assertIn('rule["priority"] > 0 for rule in after_rules', body)
        self.assertIn('rule.get("override_locked") is False', body)
        self.assertIn(
            '"capability_transition": '
            '"v1.0.16_no_priority_to_rule_priority_admin_v1"',
            body,
        )
        self.assertNotIn('stable_keys = ("schema_version", "enrollment", "signing_key", "bundle")', body)
        self.assertIn(
            "candidate reconnect did not perform the exact capability-only signed policy refresh",
            self.source,
        )

    def test_security_snapshot_canonicalizes_kde_inactive_states(self) -> None:
        capture = re.search(
            r"capture_security_snapshot\(\) \{(?P<body>.*?)\n\}",
            self.source,
            flags=re.DOTALL,
        )
        self.assertIsNotNone(capture)
        body = capture.group("body") if capture else ""
        self.assertIn('mode="$(kde_mode)"', body)
        self.assertIn('[[ -n "$mode" ]] || mode=0', body)
        self.assertIn("printf 'kde_mode=%s\\n' \"$mode\"", body)
        self.assertNotIn("printf 'kde_mode=%s\\n' \"$(kde_mode)\"", body)

    def test_normal_and_trap_paths_restore_the_fixture(self) -> None:
        self.assertEqual(
            self.source.count("restore_systemd_user_parent_modes_exact ||"), 2
        )
        self.assertIn("printf '%s|state=absent\\n'", self.source)


class UbuntuLegacySystemdFixtureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.sources = {
            "legacy": UBUNTU_LEGACY_HARNESS.read_text(encoding="utf-8"),
            "full": UBUNTU_HARNESS.read_text(encoding="utf-8"),
        }

    def test_pristine_missing_user_chain_is_supported(self) -> None:
        for harness, source in self.sources.items():
            with self.subTest(harness=harness):
                self.assertIn(
                    '"$HOME/.config/systemd/user/default.target.wants"', source
                )
                self.assertIn(
                    'if [[ ! -e "$path" && ! -L "$path" ]]; then\n'
                    "      systemd_user_parent_preexisted+=(0)",
                    source,
                )
                self.assertIn("printf '%s|state=absent\\n'", source)
                self.assertIn('mkdir -m 0700 -- "$path"', source)

    def test_created_chain_is_pinned_and_removed_only_if_empty(self) -> None:
        for harness, source in self.sources.items():
            with self.subTest(harness=harness):
                restore = re.search(
                    r"restore_systemd_user_parent_modes_exact\(\) \{(?P<body>.*?)\n\}",
                    source,
                    flags=re.DOTALL,
                )
                self.assertIsNotNone(restore)
                body = restore.group("body") if restore else ""
                self.assertIn(
                    'for ((index=${#systemd_user_parent_paths[@]} - 1; index >= 0; index--))',
                    body,
                )
                self.assertIn('"$(stat -c \'%d\' -- "$path")"', body)
                self.assertIn('"$(stat -c \'%i\' -- "$path")"', body)
                self.assertIn(
                    '[[ -z "$(find "$path" -mindepth 1 -maxdepth 1 -print -quit)" ]]',
                    body,
                )
                self.assertIn('rmdir -- "$path"', body)

    def test_preexisting_chain_is_never_removed(self) -> None:
        for harness, source in self.sources.items():
            with self.subTest(harness=harness):
                restore = re.search(
                    r"restore_systemd_user_parent_modes_exact\(\) \{(?P<body>.*?)\n\}",
                    source,
                    flags=re.DOTALL,
                )
                self.assertIsNotNone(restore)
                body = restore.group("body") if restore else ""
                created_branch = body.rsplit(
                    'if [[ "${systemd_user_parent_preexisted[$index]}" == 0 ]]; then', 1
                )[-1]
                self.assertIn('rmdir -- "$path"', created_branch)
                self.assertNotIn(
                    '"${systemd_user_parent_preexisted[$index]}" == 1 && rmdir',
                    body,
                )

    def test_normal_and_trap_paths_restore_the_fixture(self) -> None:
        for harness, source in self.sources.items():
            with self.subTest(harness=harness):
                self.assertEqual(
                    source.count("restore_systemd_user_parent_modes_exact ||"),
                    2,
                )
                self.assertIn(
                    "printf 'created_paths=%s\\n' \"$systemd_user_parent_created_count\"",
                    source,
                )

    def test_ubuntu_legacy_reconnect_requires_capability_only_refresh(self) -> None:
        source = self.sources["legacy"]
        compare = re.search(
            r"compare_reconnected_preserved_state\(\) \{(?P<body>.*?)\n\}",
            source,
            flags=re.DOTALL,
        )
        self.assertIsNotNone(compare)
        body = compare.group("body") if compare else ""
        self.assertIn(
            'for key in ("schema_version", "enrollment", "signing_key")', body
        )
        self.assertIn("after_policy == before_policy", body)
        self.assertIn('rule.pop("priority", None)', body)
        self.assertIn('all("priority" not in rule for rule in before_rules)', body)
        self.assertIn('rule["priority"] > 0 for rule in after_rules', body)
        self.assertIn('rule.get("override_locked") is False', body)
        self.assertIn(
            '"capability_transition": '
            '"v1.0.16_no_priority_to_rule_priority_admin_v1"',
            body,
        )
        self.assertNotIn(
            'stable_keys = ("schema_version", "enrollment", "signing_key", "bundle")',
            body,
        )


if __name__ == "__main__":
    unittest.main()
