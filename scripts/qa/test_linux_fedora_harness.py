#!/usr/bin/env python3
"""Regression checks for Fedora's native Chromium executable wiring."""

from __future__ import annotations

import json
import os
import pathlib
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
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
CI_WORKFLOW = (
    pathlib.Path(__file__).parents[2]
    / ".github"
    / "workflows"
    / "ci-engine.yml"
)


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


class NativeUpdaterBrowserLaunchTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.source = NATIVE_UPDATE_HARNESS.read_text(encoding="utf-8")

    def test_process_group_identity_check_is_bounded_and_retrying(self) -> None:
        start = self.source.index("wait_for_browser_process_group() {")
        end = self.source.index("\nstop_unsettled_browser() {", start)
        helper = self.source[start:end]
        launch_start = self.source.index("launch_browser() {")
        launch_end = self.source.index("\nprintf 'Phase 1/2:", launch_start)
        launch = self.source[launch_start:launch_end]

        self.assertIn("for _attempt in $(seq 1 100)", helper)
        self.assertIn('kill -0 "$pid"', helper)
        self.assertIn('[[ "$observed_pgid" == "$pid" ]] && return 0', helper)
        self.assertIn('[[ "$observed_state" == Z* ]] && return 1', helper)
        self.assertIn('|| observation=""', helper)
        self.assertLess(
            helper.index('[[ "$observed_state" == Z* ]] && return 1'),
            helper.index('[[ "$observed_pgid" == "$pid" ]] && return 0'),
        )
        self.assertIn('wait_for_browser_process_group "$browser_pgid"', launch)
        self.assertIn("stop_unsettled_browser || return 1", launch)
        self.assertNotIn(
            '[[ "$(ps -o pgid= -p "$browser_pgid" | tr -d \' \')" '
            '== "$browser_pgid" ]] || return 1',
            launch,
        )

    @unittest.skipUnless(
        sys.platform.startswith("linux") and shutil.which("setsid") is not None,
        "requires Linux util-linux setsid",
    )
    def test_process_group_wait_accepts_a_delayed_setsid_child(self) -> None:
        start = self.source.index("wait_for_browser_process_group() {")
        end = self.source.index("\nstop_unsettled_browser() {", start)
        helper = self.source[start:end]
        script = f"""
set -Eeuo pipefail
{helper}
bash -c 'sleep 0.2; exec setsid sleep 10' &
child_pid=$!
cleanup_child() {{
  kill -TERM -- "-$child_pid" 2>/dev/null || kill -TERM "$child_pid" 2>/dev/null || true
  wait "$child_pid" 2>/dev/null || true
}}
trap cleanup_child EXIT
wait_for_browser_process_group "$child_pid"
[[ "$(ps -o pgid= -p "$child_pid" | tr -d ' ')" == "$child_pid" ]]
"""
        subprocess.run(["bash", "-c", script], check=True, timeout=10)

    @unittest.skipUnless(
        sys.platform.startswith("linux") and shutil.which("setsid") is not None,
        "requires Linux util-linux setsid",
    )
    def test_setsid_zombie_is_never_accepted_as_ready(self) -> None:
        start = self.source.index("wait_for_browser_process_group() {")
        end = self.source.index("\nstop_browser() {", start)
        helpers = self.source[start:end]
        script = f"""
set -Eeuo pipefail
{helpers}
pid_file="$(mktemp)"
python3 - "$pid_file" <<'PY' &
import os
import pathlib
import signal
import sys
import time

pid_file = pathlib.Path(sys.argv[1])
child_pid = os.fork()
if child_pid == 0:
    os.setsid()
    os._exit(0)

def reap_child():
    try:
        os.waitpid(child_pid, 0)
    except ChildProcessError:
        pass

def cleanup(_signum, _frame):
    reap_child()
    raise SystemExit(0)

signal.signal(signal.SIGTERM, cleanup)
pid_file.write_text(str(child_pid), encoding="ascii")
deadline = time.monotonic() + 8
while time.monotonic() < deadline:
    time.sleep(0.1)
reap_child()
PY
holder_pid=$!
cleanup_holder() {{
  kill -TERM "$holder_pid" 2>/dev/null || true
  wait "$holder_pid" 2>/dev/null || true
  rm -f -- "$pid_file"
}}
trap cleanup_holder EXIT
for unused_attempt in $(seq 1 100); do
  [[ -s "$pid_file" ]] && break
  sleep 0.01
done
[[ -s "$pid_file" ]]
browser_pgid="$(<"$pid_file")"
child_pid=$browser_pgid
child_state=''
for unused_attempt in $(seq 1 100); do
  child_state="$(ps -o stat= -p "$child_pid" 2>/dev/null | tr -d ' ')" || child_state=''
  [[ "$child_state" == Z* ]] && break
  sleep 0.01
done
[[ "$child_state" == Z* ]]
[[ "$(ps -o pgid= -p "$child_pid" | tr -d ' ')" == "$child_pid" ]]
if wait_for_browser_process_group "$browser_pgid"; then
  exit 93
fi
"""
        subprocess.run(["bash", "-c", script], check=True, timeout=10)

    def test_exited_unsettled_child_is_reaped_under_errexit(self) -> None:
        start = self.source.index("wait_for_browser_process_group() {")
        end = self.source.index("\nstop_browser() {", start)
        helpers = self.source[start:end]
        script = f"""
set -Eeuo pipefail
{helpers}
browser_processes_running() {{ return 1; }}
bash -c 'exit 0' &
browser_pgid=$!
child_pid=$browser_pgid
if wait_for_browser_process_group "$browser_pgid"; then
  exit 91
fi
stop_unsettled_browser
[[ -z "$browser_pgid" ]]
if kill -0 "$child_pid" 2>/dev/null; then
  exit 92
fi
"""
        subprocess.run(["bash", "-c", script], check=True, timeout=10)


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
            'expected.add("/usr/share/doc/wcf-client")',
            self.legacy_source,
        )
        self.assertGreaterEqual(
            sum(
                "/usr/share/doc/wcf-client \\" in line
                for line in self.legacy_source.splitlines()
            ),
            3,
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

    def test_legacy_rpm_payload_contract_preserves_historical_directory_ownership(self) -> None:
        match = re.search(
            r'python3 - "\$evidence_dir/rpm-\$prefix-payload\.txt" '
            r'"\$payload_contract" <<\'PY\' \|\| return 1\n'
            r'(?P<body>.*?)\nPY\n',
            self.legacy_source,
            flags=re.DOTALL,
        )
        self.assertIsNotNone(match)
        validator = match.group("body") if match else ""
        historical_paths = {
            "/usr/bin/wcf-client",
            "/usr/lib/systemd/user/wcf-client.service",
            "/usr/share/applications/wcf-client.desktop",
            "/usr/share/doc/wcf-client/README.Linux",
        }
        current_paths = historical_paths | {"/usr/share/doc/wcf-client"}

        def validate(
            paths: set[str],
            contract: str,
            *,
            optimized: bool,
        ) -> subprocess.CompletedProcess[str]:
            with tempfile.TemporaryDirectory() as temporary:
                payload = pathlib.Path(temporary) / "payload.txt"
                payload.write_text(
                    "\n".join(sorted(paths)) + "\n",
                    encoding="utf-8",
                )
                command = [sys.executable]
                if optimized:
                    command.append("-O")
                command.extend(["-", str(payload), contract])
                return subprocess.run(
                    command,
                    input=validator,
                    text=True,
                    capture_output=True,
                    check=False,
                )

        for optimized in (False, True):
            with self.subTest(optimized=optimized):
                self.assertEqual(
                    validate(
                        historical_paths,
                        "legacy-implicit-doc-directory",
                        optimized=optimized,
                    ).returncode,
                    0,
                )
                self.assertEqual(
                    validate(
                        current_paths,
                        "current-owned-doc-directory",
                        optimized=optimized,
                    ).returncode,
                    0,
                )
                self.assertNotEqual(
                    validate(
                        historical_paths,
                        "current-owned-doc-directory",
                        optimized=optimized,
                    ).returncode,
                    0,
                )
                self.assertNotEqual(
                    validate(
                        current_paths,
                        "legacy-implicit-doc-directory",
                        optimized=optimized,
                    ).returncode,
                    0,
                )
                self.assertNotEqual(
                    validate(
                        current_paths | {"/unexpected"},
                        "current-owned-doc-directory",
                        optimized=optimized,
                    ).returncode,
                    0,
                )
                self.assertNotEqual(
                    validate(
                        historical_paths,
                        "unknown-contract",
                        optimized=optimized,
                    ).returncode,
                    0,
                )
        self.assertIn(
            'audit_rpm "$legacy_package" "$legacy_version" legacy '
            "legacy-implicit-doc-directory",
            self.legacy_source,
        )
        self.assertIn(
            'audit_rpm "$current_package" "$current_version" current '
            "current-owned-doc-directory",
            self.legacy_source,
        )
        self.assertIn(
            "printf '%s\\n' \"$payload_contract\" "
            '>"$evidence_dir/rpm-$prefix-payload-contract.txt" || return 1',
            self.legacy_source,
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


class InstalledProductLoggerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.source = INSTALLED_PRODUCT_HARNESS.read_text(encoding="utf-8")

    @classmethod
    def function_body(cls, name: str, next_name: str) -> str:
        start = cls.source.index(f"{name}() {{")
        end = cls.source.index(f"\n{next_name}() {{", start)
        return cls.source[start:end]

    def logger_fixture_source(self, root: pathlib.Path, inherit_writer: bool) -> str:
        functions = "\n\n".join(
            (
                self.function_body("process_start_time", "process_executable_identity"),
                self.function_body("process_executable_identity", "wait_for_process_quiescent"),
                self.function_body("wait_for_process_quiescent", "journey_tee_is_exact"),
                self.function_body("journey_tee_is_exact", "process_command_exact"),
                self.function_body("process_state", "manager_value"),
                self.function_body("start_journey_log", "close_journey_log"),
                self.function_body("close_journey_log", "capture_manager_environment_observation"),
            )
        )
        evidence = root / "evidence"
        work = root / "work"
        child_launch = (
            "sleep 30 &"
            if inherit_writer
            else "sleep 30 >/dev/null 2>&1 3>&- 4>&- 5>&- &"
        )
        expected_status = "-ne 0" if inherit_writer else "-eq 0"
        return f"""
set -uo pipefail
umask 077
evidence_dir={shlex.quote(str(evidence))}
work_dir={shlex.quote(str(work))}
mkdir -m 0700 -- "$evidence_dir" "$work_dir"
journey_log_fifo="$work_dir/journey-log.fifo"
journey_log_fifo_created=0
journey_log_open=0
journey_log_fifo_device=""
journey_log_fifo_inode=""
journey_log_writer_open=0
journey_tee_pid=""
journey_tee_started=0
journey_tee_binary=""
journey_tee_process_start=""
journey_tee_executable_identity=""
journey_terminal_fds_saved=0
{functions}
start_journey_log
printf 'logger-regression-byte\\n'
{child_launch}
holder_pid=$!
set +e
close_journey_log
close_status=$?
set -e
kill -TERM "$holder_pid" >/dev/null 2>&1 || true
wait "$holder_pid" 2>/dev/null || true
[[ "$close_status" {expected_status} ]]
[[ "$journey_tee_started" == 0 ]]
[[ ! -r "/proc/$journey_tee_pid/stat" ]]
grep -Fxq 'logger-regression-byte' "$evidence_dir/journey.log"
"""

    def test_process_identity_dereferences_proc_executable(self) -> None:
        helper = self.function_body(
            "process_executable_identity", "wait_for_process_quiescent"
        )
        self.assertIn("stat -L -c '%d:%i'", helper)
        self.assertNotRegex(
            self.source,
            r"stat -c ['\"]%[di]['\"] -- ['\"]?/proc/\$[^/]+/exe",
        )
        for stored_name in (
            "demo_executable_identity",
            "download_fixture_executable_identity",
            "journey_tee_executable_identity",
        ):
            self.assertGreaterEqual(self.source.count(stored_name), 3)

    def test_long_lived_children_do_not_inherit_logger_descriptors(self) -> None:
        tee = self.function_body("start_journey_log", "close_journey_log")
        browser = self.function_body("launch_browser", "nss_db_has_exact_ca")
        fixture_start = self.source[
            self.source.index(
                "log_step 'Starting the owned immutable release-download fixture"
            ) : self.source.index(
                "log_step 'Starting the exact real aifw-demo binary"
            )
        ]
        demo_start = self.source[
            self.source.index("log_step 'Starting the exact real aifw-demo binary") :
            self.source.index(
                "log_step 'Creating a real account, organization, and active"
            )
        ]
        self.assertIn('>&3 2>&4 3>&- 4>&- 5>&- &', tee)
        for segment in (browser, fixture_start, demo_start):
            with self.subTest(segment=segment[:40]):
                self.assertIn("3>&- 4>&- 5>&- &", segment)

    def test_logger_close_is_bounded_and_identity_checked(self) -> None:
        close = self.function_body(
            "close_journey_log", "capture_manager_environment_observation"
        )
        self.assertIn('wait_for_process_quiescent "$journey_tee_pid"', close)
        self.assertEqual(close.count("if journey_tee_is_exact; then"), 2)
        self.assertIn('kill -TERM "$journey_tee_pid"', close)
        self.assertIn('kill -KILL "$journey_tee_pid"', close)
        wait_index = close.index('wait "$journey_tee_pid"')
        quiescent_guard = close.rfind("if ((tee_quiescent == 1)); then", 0, wait_index)
        self.assertGreaterEqual(quiescent_guard, 0)

    def test_quiescence_polling_reads_proc_without_process_startup_overhead(self) -> None:
        state = self.function_body("process_state", "manager_value")
        self.assertIn('IFS= read -r stat_line <"/proc/$pid/stat"', state)
        self.assertIn('tail="${stat_line##*) }"', state)
        self.assertIn('state="${tail%% *}"', state)
        self.assertNotIn("python", state)

    def test_protected_status_evidence_is_allowlisted_not_raw(self) -> None:
        sanitizer = self.function_body(
            "write_client_status_observation", "wait_for_client_policy"
        )
        self.assertNotIn('"app_id"', sanitizer)
        self.assertNotIn('"email"', sanitizer)
        self.assertNotIn('"token"', sanitizer)
        self.assertNotIn(
            'cp -- "$status_file" "$evidence_dir/status-protected-restart.json"',
            self.source,
        )
        self.assertIn(
            'write_client_status_observation '
            '"$evidence_dir/status-protected-restart.json" protected',
            self.source,
        )

    def test_protected_status_sanitizer_drops_ephemeral_credentials(self) -> None:
        status = {
            "mode": "org",
            "enrolled": True,
            "authenticated": True,
            "platform": "linux",
            "version": "1.2.3",
            "enforcement_on": True,
            "enforcement_ready": True,
            "routing_busy": False,
            "policy_sync_ready": True,
            "policy_sync_error": "",
            "policy_version": "policy-v1",
            "bundle_version": "bundle-v1",
            "policy_source": "gateway",
            "system_proxy_set": True,
            "system_proxy_auto_supported": True,
            "routing_state": "ready",
            "routing_partial": False,
            "tls_trusted": True,
            "tls_trust_cleanup_required": False,
            "app_id": "ephemeral-app-id",
            "email": "ephemeral@example.test",
            "token": "ephemeral-token",
        }
        sanitizer = self.function_body(
            "write_client_status_observation", "wait_for_client_policy"
        )
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary)
            evidence = root / "evidence"
            evidence.mkdir(mode=0o700)
            status_path = root / "status.json"
            status_path.write_text(json.dumps(status), encoding="utf-8")
            output = evidence / "protected.json"
            script = f"""
set -euo pipefail
status_file={shlex.quote(str(status_path))}
evidence_dir={shlex.quote(str(evidence))}
expected_client_version=1.2.3
{sanitizer}
write_client_status_observation {shlex.quote(str(output))} protected
"""
            result = subprocess.run(
                ["bash", "-c", script],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                check=False,
            )
            self.assertEqual(
                result.returncode,
                0,
                msg=f"stdout={result.stdout!r}\nstderr={result.stderr!r}",
            )
            observation = json.loads(output.read_text(encoding="utf-8"))
            self.assertFalse({"app_id", "email", "token"} & observation.keys())
            retained = output.read_text(encoding="utf-8")
            for secret in (
                "ephemeral-app-id",
                "ephemeral@example.test",
                "ephemeral-token",
            ):
                self.assertNotIn(secret, retained)
            self.assertEqual(stat.S_IMODE(output.stat().st_mode), 0o600)

    @unittest.skipUnless(
        sys.platform.startswith("linux") and pathlib.Path("/proc/self/exe").exists(),
        "requires Linux procfs",
    )
    def test_proc_executable_identity_matches_target_not_magic_link(self) -> None:
        proc_exe = pathlib.Path("/proc/self/exe")
        canonical = pathlib.Path(os.path.realpath(proc_exe))
        link_info = os.lstat(proc_exe)
        target_info = os.stat(proc_exe)
        canonical_info = os.stat(canonical)
        self.assertEqual(
            (target_info.st_dev, target_info.st_ino),
            (canonical_info.st_dev, canonical_info.st_ino),
        )
        self.assertNotEqual(
            (link_info.st_dev, link_info.st_ino),
            (target_info.st_dev, target_info.st_ino),
        )

    @unittest.skipUnless(sys.platform.startswith("linux"), "requires Linux procfs")
    def test_logger_normal_eof_and_leaked_writer_paths_are_bounded(self) -> None:
        for inherit_writer in (False, True):
            with self.subTest(inherit_writer=inherit_writer):
                with tempfile.TemporaryDirectory() as temporary:
                    result = subprocess.run(
                        [
                            "timeout",
                            "15s",
                            "bash",
                            "-c",
                            self.logger_fixture_source(
                                pathlib.Path(temporary), inherit_writer
                            ),
                        ],
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                        text=True,
                        check=False,
                    )
                self.assertEqual(
                    result.returncode,
                    0,
                    msg=f"stdout={result.stdout!r}\nstderr={result.stderr!r}",
                )


class RetainedEvidencePermissionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.sources = {
            "ubuntu": UBUNTU_HARNESS.read_text(encoding="utf-8"),
            "fedora": HARNESS.read_text(encoding="utf-8"),
        }

    def test_every_user_transient_unit_has_a_private_umask(self) -> None:
        expected_counts = {"ubuntu": 8, "fedora": 5}
        for distribution, source in self.sources.items():
            with self.subTest(distribution=distribution):
                launches = re.findall(r"systemd-run --user[^\n]*", source)
                self.assertEqual(len(launches), expected_counts[distribution])
                self.assertTrue(
                    all("--property=UMask=0077" in launch for launch in launches)
                )

    def test_upstream_evidence_is_never_made_world_writable(self) -> None:
        for distribution, source in self.sources.items():
            with self.subTest(distribution=distribution):
                self.assertIn('chmod 0600 "$upstream_hits"', source)
                self.assertNotIn('chmod 0666 "$upstream_hits"', source)

    def test_final_trap_rejects_nonprivate_or_special_evidence(self) -> None:
        for distribution, source in self.sources.items():
            with self.subTest(distribution=distribution):
                start = source.index("assert_evidence_permissions() {")
                end = source.index("\nwait_for_http() {", start)
                assertion = source[start:end]
                self.assertIn("! -perm 0700", assertion)
                self.assertIn("! -perm 0600", assertion)
                self.assertEqual(assertion.count('! -uid "$expected_uid"'), 2)
                self.assertIn("! -type d ! -type f", assertion)
                on_exit = source[source.index("on_exit() {") : source.index("trap on_exit EXIT")]
                check_index = on_exit.index(
                    "assert_evidence_permissions || cleanup_failure=1"
                )
                failure_index = on_exit.index("if ((cleanup_failure == 1)); then")
                self.assertLess(check_index, failure_index)

    def test_evidence_root_is_pinned_to_the_user_and_mode_0700(self) -> None:
        for distribution, source in self.sources.items():
            with self.subTest(distribution=distribution):
                creation = source[
                    source.index('mkdir -p -- "$evidence_dir"') :
                    source.index('exec > >(tee "$evidence_dir/smoke.log")')
                ]
                self.assertIn('! -L "$evidence_dir"', creation)
                self.assertIn('"$(realpath -e -- "$evidence_dir")" == "$evidence_dir"', creation)
                self.assertIn(
                    '"$(stat -c \'%u:%a\' -- "$evidence_dir")" == "$(id -u):700"',
                    creation,
                )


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
            # Chromium uses the command-line launch; branded Google Chrome
            # first uses one headed, pid-scoped Developer Mode picker launch.
            "extension": 2,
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
