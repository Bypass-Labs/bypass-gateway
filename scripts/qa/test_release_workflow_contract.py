import pathlib
import re
import os
import json
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
from typing import Optional


REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
WORKFLOW_PATH = REPO_ROOT / ".github" / "workflows" / "release.yml"
MACOS_SMOKE_WORKFLOW_PATH = (
    REPO_ROOT / ".github" / "workflows" / "macos-runner-smoke.yml"
)
MACOS_PRIVILEGED_WORKFLOW_PATH = (
    REPO_ROOT / ".github" / "workflows" / "macos-release-privileged.yml"
)
MACOS_RUNNER_DOC_PATH = REPO_ROOT / "docs" / "macos-self-hosted-runner.md"
MACOS_PREFLIGHT_PATH = REPO_ROOT / "scripts" / "qa" / "macos-runner-preflight.sh"
MACOS_CLEANUP_PATH = (
    REPO_ROOT / "scripts" / "qa" / "scrub-persistent-macos-runner.sh"
)
WINDOWS_SMOKE_WORKFLOW_PATH = (
    REPO_ROOT / ".github" / "workflows" / "windows-runner-smoke.yml"
)
WINDOWS_RELEASE_WORKFLOW_PATH = (
    REPO_ROOT / ".github" / "workflows" / "windows-release.yml"
)
WINDOWS_PREFLIGHT_PATH = (
    REPO_ROOT / "scripts" / "qa" / "windows-runner-preflight.ps1"
)
WINDOWS_CLEANUP_PATH = (
    REPO_ROOT / "scripts" / "qa" / "scrub-persistent-windows-runner.ps1"
)
WINDOWS_POST_RELEASE_SMOKE_PATH = (
    REPO_ROOT / "scripts" / "qa" / "windows-release-smoke.ps1"
)


class ReleaseWorkflowContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.workflow = WORKFLOW_PATH.read_text(encoding="utf-8")
        cls.windows_caller_job = cls._job(
            "build-windows", "authorize-macos-runner"
        )
        cls.windows_job = WINDOWS_RELEASE_WORKFLOW_PATH.read_text(encoding="utf-8")
        cls.windows_build_job = cls._workflow_job(
            cls.windows_job, "build-windows", "sign-windows"
        )
        cls.windows_signing_job = cls._workflow_job(
            cls.windows_job, "sign-windows", "qualify-windows"
        )
        cls.windows_qualification_job = cls._workflow_job(
            cls.windows_job, "qualify-windows", None
        )
        cls.macos_call_job = cls._job("build-macos", "build-linux")
        cls.macos_privileged_workflow = MACOS_PRIVILEGED_WORKFLOW_PATH.read_text(
            encoding="utf-8"
        )
        cls.macos_job = cls._workflow_job(
            cls.macos_privileged_workflow, "build-macos", "qualify-macos-candidate"
        )
        cls.macos_native_job = cls._workflow_job(
            cls.macos_privileged_workflow, "qualify-macos-candidate", None
        )
        cls.candidate_job = cls._job(
            "qualify-release-candidate", "qualify-macos-release"
        )
        cls.macos_qualification_job = cls._job(
            "qualify-macos-release", "release"
        )
        cls.release_job = cls.workflow[
            cls.workflow.index("\n  release:\n") :
        ]
        cls.macos_smoke_workflow = MACOS_SMOKE_WORKFLOW_PATH.read_text(
            encoding="utf-8"
        )
        cls.macos_preflight = MACOS_PREFLIGHT_PATH.read_text(encoding="utf-8")
        cls.macos_cleanup = MACOS_CLEANUP_PATH.read_text(encoding="utf-8")
        cls.macos_runner_doc = MACOS_RUNNER_DOC_PATH.read_text(encoding="utf-8")
        cls.windows_smoke_workflow = WINDOWS_SMOKE_WORKFLOW_PATH.read_text(
            encoding="utf-8"
        )
        cls.windows_preflight = WINDOWS_PREFLIGHT_PATH.read_text(encoding="utf-8")
        cls.windows_cleanup = WINDOWS_CLEANUP_PATH.read_text(encoding="utf-8")
        cls.windows_post_release_smoke = WINDOWS_POST_RELEASE_SMOKE_PATH.read_text(
            encoding="utf-8"
        )

    @classmethod
    def _job(cls, name: str, next_name: str) -> str:
        return cls._workflow_job(cls.workflow, name, next_name)

    @staticmethod
    def _workflow_job(workflow: str, name: str, next_name: Optional[str]) -> str:
        start = workflow.index(f"\n  {name}:\n")
        if next_name is None:
            return workflow[start:]
        end = workflow.index(f"\n  {next_name}:\n", start)
        return workflow[start:end]

    def test_build_vm_never_runs_client_or_system_qa(self) -> None:
        build = self.macos_privileged_workflow.split("\n  build-macos:\n", 1)[1].split("\n  qualify-macos-candidate:\n", 1)[0]
        for forbidden in ("sudo", "authorizationdb", "macos-client-smoke.sh", "go test", "test-postinstall", "test_macos_chrome"):
            self.assertNotIn(forbidden, build)
        self.assertIn("\n  qualify-macos-candidate:\n", self.macos_privileged_workflow)
        qa = self.macos_privileged_workflow.split("\n  qualify-macos-candidate:\n", 1)[1]
        for required in ("group: webcook-macos-qa", "needs: [authorize-macos-runner, build-macos]", "digest-mismatch: error", "artifact-ids:", "validate-macos-artifact-handoff.py", "--expected-run-attempt", "macos-client-smoke.sh"):
            self.assertIn(required, qa)
        for forbidden in ("APPLE_APPLICATION_P12_B64:", "APPLE_INSTALLER_P12_B64:", "APPLE_NOTARY_KEY_P8_B64:", "build-package.sh"):
            self.assertNotIn(forbidden, qa)

    def test_early_qa_failure_cannot_include_an_unqualified_optional_platform(self) -> None:
        self.assertNotIn("name: macos-artifacts", self.macos_job)
        self.assertIn("name: macos-candidate-stage", self.macos_job)
        self.assertIn('--name "macos-candidate-stage"', self.macos_native_job)
        promotion = self.macos_native_job.split("- name: Retain canonical macOS candidate after QA", 1)[1].split("- name:", 1)[0]
        for guard in ("always()", "steps.handoff.outcome == 'success'", "steps.native_tests.outcome == 'success'", "steps.harness_tests.outcome == 'success'", "(vars.APPLE_SIGNING_ENABLED != 'true' || success())"):
            self.assertIn(guard, promotion)
        self.assertIn("name: macos-artifacts", promotion)
        self.assertIn('include_macos = "macos-artifacts" in artifact_names', self.candidate_job)
        self.assertNotIn('include_macos = "macos-candidate-stage"', self.candidate_job)

    def test_develop_fixture_tests_use_separate_qa_role(self) -> None:
        build = self._workflow_job(self.macos_smoke_workflow, "develop-release-candidate", "test-develop-candidate")
        qa = self._workflow_job(self.macos_smoke_workflow, "test-develop-candidate", None)
        for forbidden in ("go test", "test-postinstall", "test_macos_chrome", "sudo"):
            self.assertNotIn(forbidden, build)
        for required in ("group: webcook-macos-qa", "needs: develop-release-candidate", "digest-mismatch: error", "shasum -a 256 -c SHA256SUMS", ".run_attempt == $attempt", "go test -race", "macos-role-controls/validate-macos-artifact-handoff.py"):
            self.assertIn(required, qa)
        self.assertIn("ref: ${{ github.sha }}", build)
        self.assertIn("ref: ${{ github.sha }}", qa)
        self.assertNotIn("macos-client-smoke.sh", qa)

    def test_role_preflight_does_not_require_build_vm_privilege_or_browser(self) -> None:
        self.assertNotIn("build|qualification|all", self.macos_preflight)
        self.assertIn("expected_runner=webcook-macos-release-01", self.macos_preflight)
        self.assertIn('[[ "$mode" == qualification ]] && expected_runner=webcook-macos-qa-01', self.macos_preflight)
        self.assertIn('if [[ "$mode" == qualification ]]; then\n  console_user=', self.macos_preflight)
        browser = self.macos_preflight.split('browser_identities=()\n', 1)[1].split('runner_temp=', 1)[0]
        self.assertTrue(browser.startswith('if [[ "$mode" == qualification ]]; then\n'))
        self.assertIn('/usr/bin/sudo -n /usr/bin/true', browser)
        self.assertTrue(browser.rstrip().endswith('fi'))

    def test_macos_qualification_toolchain_matches_committed_go_module(self) -> None:
        versions = re.findall(r'^go (1\.[0-9]+\.[0-9]+)$',
                              (REPO_ROOT / 'go.mod').read_text(), re.MULTILINE)
        self.assertEqual(len(versions), 1, 'go.mod must pin one exact patch release')
        version = versions[0]
        for relative in (
            'scripts/qa/macos-client-smoke.sh',
            'scripts/qa/macos-production-extension-evidence.py',
            'scripts/qa/macos-production-desktop-evidence.py',
            'deployments/macos/aggregate-qualification.py',
        ):
            with self.subTest(path=relative):
                source = (REPO_ROOT / relative).read_text()
                self.assertEqual(set(re.findall(r'\bgo(1\.[0-9]+\.[0-9]+)\b', source)), {version})
        smoke = (REPO_ROOT / 'scripts/qa/macos-client-smoke.sh').read_text()
        self.assertIn(f'source_go_version" == \'{version}\'', smoke)
        self.assertIn(f'committed_source.get("go_mod_version") != "{version}"', smoke)
        fixture = (REPO_ROOT / 'scripts/qa/test_macos_production_extension_evidence.py').read_text()
        self.assertIn('"GOTOOLCHAIN": EVIDENCE.EXACT_GO_VERSION', fixture)

    def _run_build_preflight_fixture(self, failure="", mode="build", runner_name="webcook-macos-release-01", groups="staff"):
        # Only fixture executables run; the actual helper programs are never run.
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            fake_bin = root / "bin"
            fake_bin.mkdir()
            developer = root / "CommandLineTools"
            (developer / "SDKs/MacOSX.sdk").mkdir(parents=True)
            tools = ("bash curl dscl git gh jq openssl python3 rg security shasum sw_vers "
                     "brew codesign go clang lipo pkgbuild pkgutil productbuild productsign spctl "
                     "xcode-select xcrun uname id df vtool notarytool stapler").split()
            bodies = {
                "uname": 'if [ "$1" = "-s" ]; then echo Darwin; else echo arm64; fi',
                "id": 'case "$1" in -u) echo 501;; -Gn) echo "$FIXTURE_GROUPS";; *) echo webcook-runner;; esac',
                "xcode-select": 'echo "$FIXTURE_DEVELOPER"',
                "brew": 'echo Homebrew-test',
                "dscl": 'echo "NFSHomeDirectory: $HOME"',
                "df": "printf 'Filesystem 1024-blocks Used Available Capacity Mounted\\nfixture 99999999 0 99999999 0%% /\\n'",
                "xcrun": '''if [ "$1" = "--find" ]; then
  [ "$FIXTURE_FAILURE" != "missing-$2" ] || exit 1
  echo "$FIXTURE_BIN/$2"
elif [ "$1 $2 $3" = "--sdk macosx --show-sdk-path" ]; then
  [ "$FIXTURE_FAILURE" != "missing-sdk" ] || exit 1
  echo "$FIXTURE_DEVELOPER/SDKs/MacOSX.sdk"
elif [ "$1 $2 $3" = "--sdk macosx --show-sdk-version" ]; then
  echo 15.5
elif [ "$1" = vtool ]; then
  if [ "$FIXTURE_FAILURE" = wrong-target ]; then
    printf '    minos 12.0\\n    minos 13.0\\n'
  else
    printf '    minos 12.0\\n    minos 12.0\\n'
  fi
else
  exit 2
fi''',
                "clang": '''if [ "$1" = "--version" ]; then echo 'Apple clang version fixture'; exit 0; fi
printf '%s\\n' "$*" >> "$FIXTURE_COMPILE_LOG"
case " $* " in
  *" -framework $FIXTURE_FAILURE "*) echo 'fixture framework is unavailable' >&2; exit 42 ;;
esac
while [ "$#" -gt 0 ]; do
  if [ "$1" = -o ]; then shift; : > "$1"; exit 0; fi
  shift
done
exit 2''',
                "lipo": '''if [ "$FIXTURE_FAILURE" = wrong-architecture ]; then echo arm64
else echo 'x86_64 arm64'; fi''',
            }
            for name in tools:
                path = fake_bin / name
                path.write_text("#!/bin/sh\n" + bodies.get(name, "exit 0") + "\n")
                path.chmod(0o700)
            env = dict(os.environ, PATH=str(fake_bin) + ":/usr/bin:/bin", HOME=str(root),
                       RUNNER_OS="macOS", RUNNER_ARCH="ARM64", RUNNER_TEMP=str(root),
                       RUNNER_WORKSPACE=str(root / "actions-runner/_work/repo"),
                       GITHUB_WORKSPACE=str(REPO_ROOT), RUNNER_NAME=runner_name,
                       FIXTURE_FAILURE=failure, FIXTURE_GROUPS=groups, FIXTURE_DEVELOPER=str(developer),
                       FIXTURE_BIN=str(fake_bin), FIXTURE_COMPILE_LOG=str(root / "compile.log"))
            command = ["/bin/bash", str(MACOS_PREFLIGHT_PATH), mode]
            if mode == "qualification":
                # Stop at the real GUI boundary before any host browser/sudo probe.
                command = ["/bin/bash", "-c",
                           'function /usr/bin/stat() { echo fixture-GUI-boundary >&2; return 97; }\n'
                           'source "$1" "$2"', "fixture", str(MACOS_PREFLIGHT_PATH), mode]
            result = subprocess.run(command,
                                    env=env, text=True, capture_output=True)
            log = root / "compile.log"
            commands = log.read_text().splitlines() if log.exists() else []
            self.assertEqual(list(root.glob("macos-toolchain.*")), [], "probe must clean up on every exit")
            return result, commands

    def test_qualification_preflight_requires_admin_process_membership(self) -> None:
        for groups in ("staff", "staff administrator", ""):
            with self.subTest(groups=groups):
                result, commands = self._run_build_preflight_fixture(
                    mode="qualification", runner_name="webcook-macos-qa-01", groups=groups)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn("QA runner process must have macOS admin group membership", result.stderr)
                self.assertNotIn("fixture-GUI-boundary", result.stderr)
                self.assertEqual(commands, [])
        result, commands = self._run_build_preflight_fixture(
            mode="qualification", runner_name="webcook-macos-qa-01", groups="staff admin everyone")
        self.assertEqual(result.returncode, 97, result.stderr)
        self.assertIn("fixture-GUI-boundary", result.stderr)
        self.assertEqual(commands, [])

    def test_background_qa_requires_adhoc_and_own_aqua_session(self) -> None:
        boundary = self.macos_preflight.split('common_tools=(', 1)[0]
        fixtures = '''
function uname() { if [[ "$1" == -s ]]; then echo Darwin; else echo arm64; fi; }
function id() { case "$1" in -u) echo 504;; -Gn) echo 'staff admin';; *) echo webcook-runner;; esac; }
function /usr/bin/stat() { echo stepan; }
function /bin/launchctl() {
  if [[ "$1" == print ]]; then [[ "$FIXTURE_GUI" == present ]];
  else echo "$FIXTURE_MANAGER"; fi
}
'''
        for background, adhoc, gui, manager, success in (
            ('1', '1', 'present', 'Aqua', True),
            ('0', '1', 'present', 'Aqua', False),
            ('1', '0', 'present', 'Aqua', False),
            ('1', '1', 'missing', 'Aqua', False),
            ('1', '1', 'present', 'System', False),
        ):
            with self.subTest(background=background, adhoc=adhoc, gui=gui, manager=manager):
                env = dict(os.environ, RUNNER_OS='macOS', RUNNER_ARCH='ARM64',
                           RUNNER_NAME='webcook-macos-qa-01', WCF_MACOS_BACKGROUND_QA=background,
                           WCF_MACOS_SMOKE_ALLOW_ADHOC=adhoc, FIXTURE_GUI=gui, FIXTURE_MANAGER=manager)
                result = subprocess.run(['/bin/bash', '-c', fixtures + boundary, 'fixture', 'qualification'],
                                        env=env, text=True, capture_output=True)
                self.assertEqual(result.returncode == 0, success, result.stderr)

    def test_build_preflight_runs_without_gui_browser_or_sudo(self) -> None:
        result, commands = self._run_build_preflight_fixture()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("preflight passed for mode=build", result.stdout)
        self.assertEqual(len(commands), 2)
        for command in commands:
            for flag in ("-arch arm64", "-arch x86_64", "-mmacosx-version-min=12.0", "-fobjc-arc", "-Wall -Wextra -Werror"):
                self.assertIn(flag, command)
        self.assertIn("-framework Foundation -framework SystemConfiguration", commands[0])
        self.assertIn("wcf-routing-mutator.m", commands[0])
        self.assertIn("-framework AppKit -DWCF_LAUNCHER_PRODUCTION_BUILD=1", commands[1])
        self.assertIn("wcf-app-launcher.m", commands[1])
        for mode, name in (("qualification", "webcook-macos-release-01"),
                           ("build", "webcook-macos-qa-01")):
            result, commands = self._run_build_preflight_fixture(mode=mode, runner_name=name)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("Wrong runner identity", result.stderr)
            self.assertEqual(commands, [])

    def test_preflight_rejects_missing_selected_compiler_sdk_or_notary_tools(self) -> None:
        for failure, message in (("missing-clang", "Apple toolchain executable is unavailable: clang"),
                                 ("missing-sdk", "Selected macOS SDK is unavailable"),
                                 ("missing-notarytool", "Apple toolchain executable is unavailable: notarytool"),
                                 ("missing-stapler", "Apple toolchain executable is unavailable: stapler"),
                                 ("missing-vtool", "Apple toolchain executable is unavailable: vtool")):
            with self.subTest(failure=failure):
                result, commands = self._run_build_preflight_fixture(failure)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(message, result.stderr)
                self.assertEqual(commands, [])

    def test_preflight_rejects_missing_framework_or_wrong_native_output(self) -> None:
        for failure, message in (("Foundation", "cannot compile/link routing helper"),
                                 ("SystemConfiguration", "cannot compile/link routing helper"),
                                 ("AppKit", "cannot compile/link launcher helper"),
                                 ("wrong-architecture", "is not exactly arm64 and x86_64"),
                                 ("wrong-target", "must target macOS 12.0")):
            with self.subTest(failure=failure):
                result, commands = self._run_build_preflight_fixture(failure)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(message, result.stderr)
                self.assertGreater(len(commands), 0)

    def test_adhoc_macos_alpha_cannot_fail_the_candidate_run(self) -> None:
        self.assertIn(
            "continue-on-error: ${{ vars.APPLE_SIGNING_ENABLED != 'true' }}",
            self.macos_job,
        )

    def test_macos_release_compute_is_self_hosted_and_fail_closed(self) -> None:
        runner_contract = (
            "runs-on:\n"
            "      group: webcook-macos-release\n"
            "      labels: [self-hosted, macOS, ARM64, webcook-macos-release]"
        )
        self.assertIn(runner_contract, self.macos_job)
        qa_runner_contract = runner_contract.replace("webcook-macos-release", "webcook-macos-qa")
        for job in (self.macos_native_job, self.macos_qualification_job):
            self.assertIn(qa_runner_contract, job)
            self.assertIn("group: macos-release-host", job)
            self.assertIn("cancel-in-progress: false", job)
            self.assertNotIn("macos-latest", job)
        labels = (REPO_ROOT / ".github/actionlint.yaml").read_text()
        self.assertIn("    - webcook-macos-qa\n", labels)
        self.assertNotIn("macos-latest", self.macos_smoke_workflow)
        self.assertIn(runner_contract, self.macos_smoke_workflow)

    def test_macos_runner_smoke_is_manual_and_non_secret(self) -> None:
        self.assertIn("on:\n  workflow_dispatch:\n", self.macos_smoke_workflow)
        for forbidden in ("pull_request:", "push:", "secrets."):
            self.assertNotIn(forbidden, self.macos_smoke_workflow)
        self.assertIn("permissions:\n  contents: read", self.macos_smoke_workflow)
        self.assertIn(
            "if: github.ref == 'refs/heads/main'",
            self.macos_smoke_workflow,
        )
        self.assertIn(
            "./scripts/qa/macos-runner-preflight.sh qualification",
            self.macos_smoke_workflow,
        )

    def test_windows_release_compute_is_self_hosted_and_serialized(self) -> None:
        runner_contract = (
            "runs-on:\n"
            "      group: webcook-windows-release\n"
            "      labels: [self-hosted, Windows, webcook-windows-release]"
        )
        for workflow in (self.windows_build_job, self.windows_smoke_workflow):
            self.assertIn(runner_contract, workflow)
            self.assertIn("group: windows-release-host", workflow)
            self.assertIn("cancel-in-progress: false", workflow)
            self.assertNotIn("windows-latest", workflow)

    def test_windows_native_qualification_uses_clean_interactive_hosted_vm(
        self,
    ) -> None:
        for required in (
            "needs: [build-windows, sign-windows]",
            "runs-on: windows-2025",
            "ref: ${{ needs.build-windows.outputs.source_sha }}",
            "name: windows-signed-candidate-stage",
            "$groups -notcontains 'S-1-5-4'",
            "$groups -contains 'S-1-5-6'",
            "$sessionID -eq 0",
            "Signed Windows handoff hash mismatch",
            "Get-AuthenticodeSignature",
            "Native Windows MSI enrollment smoke with signed policy sync",
            "Native Windows v1.0.9 MSI upgrade preserves enrollment",
            "name: windows-artifacts",
        ):
            self.assertIn(required, self.windows_qualification_job)
        for forbidden in (
            "group: webcook-windows-release",
            "labels: [self-hosted, Windows, webcook-windows-release]",
            "signing-account-name:",
        ):
            self.assertNotIn(forbidden, self.windows_qualification_job)

    def test_post_release_windows_msi_smoke_is_bounded(self) -> None:
        for required in (
            "$process.WaitForExit(120000)",
            "Stop-Process -Id $process.Id -Force",
            "msiexec exceeded the 120 second Windows QA limit",
        ):
            self.assertIn(required, self.windows_post_release_smoke)
        self.assertNotIn(
            "Start-Process msiexec.exe -ArgumentList $Arguments -Wait",
            self.windows_post_release_smoke,
        )

    def test_windows_vm_build_is_secretless_and_binds_unsigned_handoff(self) -> None:
        for required in (
            "version: ${{ steps.ver.outputs.VER }}",
            "source_sha: ${{ steps.authority.outputs.source_sha }}",
            "Bind unsigned Windows handoff to exact source",
            "windows-build-manifest.json",
            "name: windows-build-candidate-stage",
            "retention-days: 1",
            "CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -o bin/enrollment-smoke-gateway.exe",
            "Scrub persistent Windows build runner state",
        ):
            self.assertIn(required, self.windows_build_job)
        for forbidden in ("secrets.", "signing-account-name:", "windows-artifacts", "Native Windows MSI enrollment smoke"):
            self.assertNotIn(forbidden, self.windows_build_job)
        self.assertLess(
            self.windows_build_job.index("Upload immutable unsigned Windows handoff"),
            self.windows_build_job.index("Scrub persistent Windows build runner state"),
        )

    def test_windows_signing_is_clean_x64_and_checks_handoff_before_secrets(self) -> None:
        for required in (
            "needs: build-windows",
            "runs-on: windows-2025",
            "ref: ${{ needs.build-windows.outputs.source_sha }}",
            "windows-build-manifest.json",
            "Unsigned Windows handoff hash mismatch",
            "Unsigned Windows handoff authority does not match",
            "$env:RUNNER_ARCH -ne 'X64'",
            "choco install wixtoolset --version=3.14.1.20250415",
            "files: ${{ github.workspace }}\\bin\\wcf-client.exe",
            "files: ${{ github.workspace }}\\bin\\wcf-client.msi",
            "$env:UPGRADE_FIXTURE_AVAILABLE -ne 'true'",
            "Bind signed Windows handoff to exact source",
            "windows-candidate-manifest.json",
            "name: windows-signed-candidate-stage",
        ):
            self.assertIn(required, self.windows_signing_job)
        self.assertNotIn("self-hosted", self.windows_signing_job)
        self.assertNotIn("files-folder:", self.windows_signing_job)
        self.assertNotIn("Native Windows MSI enrollment smoke", self.windows_signing_job)
        self.assertLess(
            self.windows_signing_job.index("Verify unsigned handoff before signing"),
            self.windows_signing_job.index("Require Azure release credentials"),
        )
        self.assertLess(
            self.windows_signing_job.index("Sign executable with Azure"),
            self.windows_signing_job.index("Build MSI"),
        )
        self.assertLess(
            self.windows_signing_job.index("Verify Windows signatures"),
            self.windows_signing_job.index("Upload immutable signed Windows handoff"),
        )

    def test_windows_release_job_is_main_pinned_reusable_compute(self) -> None:
        caller_permissions = self.workflow[: self.workflow.index("\njobs:\n")]
        self.assertIn(
            "permissions:\n  actions: read\n  contents: read",
            caller_permissions,
        )
        for required in (
            "if: github.event_name == 'push'",
            "needs: test",
            "uses: Bypass-Labs/bypass-gateway/.github/workflows/windows-release.yml@main",
            "secrets: inherit",
        ):
            self.assertIn(required, self.windows_caller_job)
        self.assertIn("on:\n  workflow_call:\n", self.windows_job)
        for forbidden in ("workflow_dispatch:", "pull_request:", "\n  push:"):
            self.assertNotIn(forbidden, self.windows_job)
        self.assertIn(
            "permissions:\n  actions: read\n  contents: read",
            self.windows_job,
        )

    def test_windows_reusable_workflow_authorizes_source_before_checkout(self) -> None:
        authority = self.windows_job.index(
            "- name: Authorize exact reviewed tag source before checkout"
        )
        checkout = self.windows_job.index(
            "- uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1"
        )
        self.assertLess(authority, checkout)
        for required in (
            "github.repository == 'Bypass-Labs/bypass-gateway'",
            "github.event_name == 'push'",
            "startsWith(github.ref, 'refs/tags/v')",
            "$apiRoot/git/ref/tags/$env:SOURCE_TAG",
            "$apiRoot/git/ref/heads/main",
            "$apiRoot/compare/$($target.sha)...$mainSHA",
            "The release tag source is not a reviewed main-branch commit.",
            "ref: ${{ steps.authority.outputs.source_sha }}",
            "main.buildID=$SOURCE_SHA",
            "EXPECTED_BUILD: ${{ steps.authority.outputs.source_sha }}",
        ):
            self.assertIn(required, self.windows_job)

    def test_windows_runner_smoke_is_manual_main_only_and_non_secret(self) -> None:
        self.assertIn("on:\n  workflow_dispatch:\n", self.windows_smoke_workflow)
        for forbidden in ("pull_request:", "push:", "secrets."):
            self.assertNotIn(forbidden, self.windows_smoke_workflow)
        for required in (
            "permissions:\n  contents: read",
            "github.repository == 'Bypass-Labs/bypass-gateway'",
            "github.event_name == 'workflow_dispatch'",
            "github.ref == 'refs/heads/main'",
            "windows-runner-smoke.yml@refs/heads/main",
            "persist-credentials: false",
            "go-version-file: go.mod\n          cache: false",
            "./scripts/qa/windows-runner-preflight.ps1 -Mode all",
            "./scripts/qa/scrub-persistent-windows-runner.ps1",
        ):
            self.assertIn(required, self.windows_smoke_workflow)

    def test_windows_jobs_verify_and_scrub_the_persistent_runner(self) -> None:
        self.assertNotIn("choco install wixtoolset", self.windows_build_job)
        dotnet_setup = (
            "actions/setup-dotnet@0f4a354dd5547a28c70b7853dbd95d5b67886e73"
        )
        self.assertIn(dotnet_setup, self.windows_signing_job)
        self.assertIn("dotnet-version: '8.0.423'\n          cache: false", self.windows_signing_job)
        self.assertNotIn(dotnet_setup, self.windows_build_job)
        self.assertNotIn(dotnet_setup, self.windows_smoke_workflow)
        for required in (
            "go-version-file: go.mod\n          cache: false",
            "./scripts/qa/windows-runner-preflight.ps1 -Mode build",
            "if: always()",
            "./scripts/qa/scrub-persistent-windows-runner.ps1",
            "'FinalizeMachineInstallRoot'",
            "left its profile container behind",
            "left an empty MSI registry container behind",
        ):
            self.assertIn(required, self.windows_job)
        for required in (
            "$identity.User.Value -eq 'S-1-5-18'",
            "'C:\\actions-runner\\webcook-release'",
            "mutationRights",
            "$env:RUNNER_ARCH -in @('X64', 'ARM64')",
            "minimumFreeBytes = 50GB",
            "Set-Service -Name W32Time -StartupType Automatic",
            "Start-Service -Name W32Time",
            "$timeService.WaitForStatus(",
            "/manualpeerlist:time.cloudflare.com,0x8",
            "/syncfromflags:manual /update",
            "Restart-Service -Name W32Time -Force",
            "w32tm.exe /resync /rediscover",
            "time\\.cloudflare\\.com|time\\.windows\\.com",
            "clockSkewSeconds -le 120",
            "HKLM:\\Software\\WCF",
            "A WCF loopback PAC configuration remains",
            "WebCook Firewall CA",
        ):
            self.assertIn(required, self.windows_preflight)
        self.assertNotIn("trusted-signing-account-name:", self.windows_job)
        self.assertEqual(self.windows_job.count("signing-account-name:"), 2)
        for required in (
            "Stop-Process -Force",
            "WCF_SKIP_LAUNCH=1",
            "Cert:\\LocalMachine\\Root",
            "HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings",
            "$userEnvironment.PSObject.Properties[$name]",
            "HKLM:\\Software\\WCF",
            "git.exe clean -ffdx",
            "Persistent Windows runner cleanup failed",
        ):
            self.assertIn(required, self.windows_cleanup)

    def test_windows_native_smokes_allow_missing_local_system_user_menu(self) -> None:
        self.assertEqual(
            self.windows_job.count(
                "[string]::IsNullOrWhiteSpace($userProgramMenuRoot)"
            ),
            2,
        )
        for required in (
            "$userCurrentShortcutPath = if (",
            "$userLegacyShortcutPath = $null",
            "$userCurrentShortcutPath = $null",
            "$null -ne $userCurrentShortcutPath -and",
            "$null -ne $path -and $userProgramMenuRoot -ine $programMenuRoot -and",
        ):
            self.assertIn(required, self.windows_job)

    def test_macos_develop_candidate_is_exact_and_non_publishing(self) -> None:
        for required in (
            "develop-release-candidate:",
            "inputs.mode == 'develop-release-candidate'",
            "SOURCE_SHA: ${{ inputs.develop_sha }}",
            "Requested source is not the current develop commit.",
            "ref: ${{ inputs.develop_sha }}",
            "persist-credentials: false",
            "go-version-file: go.mod\n          cache: false",
            "actions/setup-node@949feb2413d6458794dcd2491c4babbbce0c15c1",
            "node-version: '24'",
            'bash "$RUNNER_TEMP/macos-role-controls/macos-runner-preflight.sh" build',
            "--adhoc",
            '"purpose": "non_publishing_develop_release_candidate_test"',
            '"distribution": "internal_test_only"',
            '"notarized": False',
            "name: macos-develop-rc-artifacts",
            'bash "$RUNNER_TEMP/macos-role-controls/scrub-persistent-macos-runner.sh" build',
        ):
            self.assertIn(required, self.macos_smoke_workflow)
        for forbidden in (
            "contents: write",
            "gh release",
            "R2_",
            "APPLE_",
            "AZURE_",
        ):
            self.assertNotIn(forbidden, self.macos_smoke_workflow)

    def test_macos_jobs_verify_and_scrub_the_persistent_runner(self) -> None:
        self.assertNotIn("brew install", self.macos_job)
        self.assertIn(
            "actions/setup-node@949feb2413d6458794dcd2491c4babbbce0c15c1",
            self.macos_native_job,
        )
        self.assertIn("node-version: '24'", self.macos_native_job)
        self.assertIn(
            "./scripts/qa/macos-runner-preflight.sh build",
            self.macos_job,
        )
        self.assertIn(
            "./scripts/qa/macos-runner-preflight.sh qualification",
            self.macos_qualification_job,
        )
        for job in (self.macos_job, self.macos_qualification_job):
            self.assertIn("if: always()", job)
            self.assertIn("scrub-persistent-macos-runner.sh", job)
        for required in (
            '[[ "$(uname -s)" == "Darwin" ]]',
            '[[ "${RUNNER_ARCH:-}" == "ARM64" && "$(uname -m)" == "arm64" ]]',
            '[[ "$(id -u)" -ne 0 ]]',
            '[[ "$runner_user" == "webcook-runner" ]]',
            'console_user="$(/usr/bin/stat -f \'%Su\' /dev/console)"',
            "/usr/bin/sudo -n /usr/bin/true",
            "minimum_kib=$((20 * 1024 * 1024))",
            "clang vtool notarytool stapler",
            'developer_dir="$(xcode-select -p)"',
            'brew_version="$(brew --version | head -n 1)"',
            "/Applications/Safari.app:com.apple.Safari",
            "/Applications/Google Chrome.app:com.google.Chrome",
        ):
            self.assertIn(required, self.macos_preflight)

    def test_macos_authority_gate_precedes_privileged_jobs(self) -> None:
        publication_authority = self._job(
            "authorize-macos-runner", "build-macos"
        )
        self.assertIn(
            "vars.MACOS_RELEASE_ENABLED == 'true' && "
            "vars.APPLE_SIGNING_ENABLED == 'true'",
            publication_authority,
        )
        authority = self._workflow_job(
            self.macos_privileged_workflow,
            "authorize-macos-runner",
            "build-macos",
        )
        for required in (
            "environment: macos-production-qualification",
            "/branches/main/protection",
            'name == "macos-release-tags"',
            "/actions/runner-groups",
            "validate-macos-runner-authority.py",
            "Retain organization-owner authority evidence",
        ):
            self.assertIn(required, authority)
        for collector in (authority, publication_authority):
            for required in ('name == "webcook-macos-qa"', 'qa_runner_group_repositories:', 'qa_runner_group_workflows:', '{schema: 2, source_commit:'):
                self.assertIn(required, collector)
        self.assertIn("needs: [authorize-macos-runner]", self.macos_job)
        self.assertIn("needs: [test, build-extension]", self.macos_call_job)
        reusable_permissions = (
            "permissions:\n"
            "      actions: read\n"
            "      contents: read"
        )
        self.assertIn(reusable_permissions, self.macos_call_job)
        self.assertIn(reusable_permissions, authority)
        self.assertIn(
            "uses: Bypass-Labs/bypass-gateway/.github/workflows/"
            "macos-release-privileged.yml@main",
            self.macos_call_job,
        )
        self.assertNotIn("workflow_ref", authority + self.macos_job)
        self.assertNotIn("workflow_sha", authority + self.macos_job)
        self.assertIn("ref: refs/heads/main", authority)
        self.assertIn(
            'trusted_workflow_commit="$(git rev-parse \'HEAD^{commit}\')"',
            authority,
        )
        self.assertIn(
            '[[ "$trusted_workflow_commit" == "$main_commit" ]]',
            authority,
        )
        self.assertIn("SOURCE_COMMIT: ${{ github.sha }}", authority)
        self.assertIn("--arg source_commit", authority)
        self.assertIn(
            "- name: Bind ad-hoc alpha authority to exact current main",
            authority,
        )
        self.assertIn(
            "if: vars.APPLE_SIGNING_ENABLED != 'true'",
            authority,
        )
        self.assertIn("GH_TOKEN: ${{ github.token }}", authority)
        self.assertIn(
            '[[ "$GITHUB_EVENT_NAME" == \'push\' ]]',
            authority,
        )
        self.assertIn(
            '[[ "$GITHUB_REF" == "refs/tags/${RELEASE_TAG}" ]]',
            authority,
        )
        self.assertIn(
            '"$SOURCE_COMMIT" == "$tag_commit" &&',
            authority,
        )
        self.assertIn(
            '"$SOURCE_COMMIT" == "$main_commit" &&',
            authority,
        )
        self.assertIn(
            '"$SOURCE_COMMIT" == "$trusted_workflow_commit"',
            authority,
        )
        self.assertIn('authority_mode: "adhoc_alpha_current_main"', authority)
        self.assertIn(
            "- name: Retain and validate production runner authority",
            authority,
        )
        self.assertIn(
            "if: vars.APPLE_SIGNING_ENABLED == 'true'",
            authority,
        )
        self.assertIn(
            "GH_TOKEN: ${{ secrets.MACOS_RUNNER_AUTHORITY_TOKEN }}",
            authority,
        )
        self.assertIn("ref: ${{ github.sha }}", self.macos_job)
        self.assertIn(
            "needs: [qualify-release-candidate, authorize-macos-runner]",
            self.macos_qualification_job,
        )

    def test_macos_runner_runbook_describes_the_enforced_trust_boundary(self) -> None:
        normalized = " ".join(self.macos_runner_doc.split())
        self.assertNotIn("github.workflow_ref", normalized)
        self.assertNotIn("job.workflow_ref", normalized)
        self.assertNotIn("job.workflow_sha", normalized)
        self.assertIn("selected-workflow allowlist", normalized)
        self.assertIn("protected `refs/heads/main` checkout", normalized)
        self.assertIn("exact live main API commit", normalized)
        self.assertIn("caller event commit", normalized)

    def test_cleanup_failure_cannot_be_masked_by_later_success(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            fake_bin = root / "bin"
            fake_bin.mkdir()
            for name, body in (
                ("security", "#!/bin/sh\nexit 23\n"),
                ("git", "#!/bin/sh\nexit 0\n"),
            ):
                path = fake_bin / name
                path.write_text(body, encoding="utf-8")
                path.chmod(path.stat().st_mode | stat.S_IXUSR)
            env = os.environ.copy()
            env["PATH"] = f"{fake_bin}:{env['PATH']}"
            env["RUNNER_TEMP"] = str(root)
            (root / "wcf-signing.keychain-db").touch()
            result = subprocess.run(
                ["bash", str(MACOS_CLEANUP_PATH), "build"],
                cwd=REPO_ROOT,
                env=env,
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("persistent macOS runner cleanup failed", result.stderr)

    def test_preflight_requires_capabilities_browser_and_homebrew(self) -> None:
        self.assertNotIn("xcodebuild", self.macos_preflight)
        self.assertNotIn("/Applications/Xcode*.app", self.macos_preflight)
        self.assertIn('xcrun --sdk macosx --show-sdk-path', self.macos_preflight)
        self.assertIn('xcrun vtool -show-build', self.macos_preflight)
        self.assertIn("Required qualification browser is missing", self.macos_preflight)
        self.assertIn("Could not identify Homebrew", self.macos_preflight)

    def test_adhoc_macos_publication_summary_is_retained_and_truthful(self) -> None:
        self.assertIn(
            "- name: Record tagged ad-hoc publication qualification summary",
            self.macos_native_job,
        )
        self.assertIn(
            'if: ${{ always() && startsWith(github.ref, \'refs/tags/v\') }}',
            self.macos_job,
        )
        for required in (
            "publication-qualification.json",
            '"native_validation_state": "native_alpha_smoke_failed"',
            'summary["native_validation_state"] = "native_alpha_smoke_passed"',
            'cmp "$publication_summary" "$qualification"',
            '"native_validation": native_validation_state',
            '"candidate_run_id": candidate_run_id',
            '"candidate_run_attempt": candidate_run_attempt',
            "failed publication summary must not claim a native attestation",
        ):
            self.assertIn(
                required,
                self.workflow + self.macos_privileged_workflow,
            )
        for forbidden in (
            "> [!WARNING]",
            "macOS is an alpha artifact",
            "not Apple-notarized",
        ):
            self.assertNotIn(forbidden, self.release_job)

    def test_adhoc_macos_trust_authorization_is_leased_and_restored(self) -> None:
        exact_package = self.macos_native_job[
            self.macos_native_job.index(
                "- name: Exact-package native macOS qualification"
            ) :
            self.macos_native_job.index(
                "- name: Validate exact-package macOS qualification claim"
            )
        ]
        snapshot = exact_package.index(
            'authorizationdb read "$authorization_right"'
        )
        activate = exact_package.index(
            'authorizationdb write \\\n'
            '              "$authorization_right" allow'
        )
        qualification = exact_package.index(
            "./scripts/qa/macos-client-smoke.sh"
        )
        explicit_restore = exact_package.index(
            "restore_trust_settings_authorization || exit 97",
            qualification,
        )
        self.assertLess(snapshot, activate)
        self.assertLess(activate, qualification)
        self.assertLess(qualification, explicit_restore)
        self.assertIn(
            "trap 'restore_trust_settings_authorization || exit 97' EXIT",
            exact_package,
        )
        self.assertIn(
            'if [[ "$WCF_MACOS_SMOKE_ALLOW_ADHOC" == \'1\' ]]; then',
            exact_package,
        )
        self.assertIn(
            'authorizationdb write \\\n'
            '                "$authorization_right" < "$authorization_original"',
            exact_package,
        )
        self.assertIn(
            'value.pop("created", None)',
            exact_package,
        )
        self.assertIn(
            'value.pop("modified", None)',
            exact_package,
        )

    def test_prior_alpha_recovery_uses_only_authenticated_package_uninstaller(
        self,
    ) -> None:
        self.assertIn(
            "Refusing to recover an incomplete or foreign prior macOS "
            "qualification install.",
            self.macos_native_job,
        )
        self.assertIn(
            '/usr/bin/git rev-parse --verify '
            '"refs/tags/v$installed_version^{commit}"',
            self.macos_native_job,
        )
        self.assertIn(
            'retained_cleanup="$HOME/.wcf/ca-trust-cleanup-required.json"',
            self.macos_native_job,
        )
        self.assertIn(
            "/usr/sbin/pkgutil --pkg-info ai.webcook.wcf-client",
            self.macos_native_job,
        )
        self.assertIn(
            '"$installed_uninstaller"',
            self.macos_native_job,
        )
        for forbidden in (
            'rm -rf "$HOME/.wcf"',
            'rm -rf "/Library/Application Support/WebCook',
            'pkgutil --forget ai.webcook.wcf-client',
        ):
            self.assertNotIn(forbidden, self.macos_native_job)

    def test_required_stable_artifacts_remain_fail_closed(self) -> None:
        for name in (
            "extension-artifacts",
            "linux-artifacts",
            "windows-artifacts",
        ):
            self.assertIn(f'"{name}"', self.candidate_job)
        self.assertIn(
            "candidate workflow is missing required artifacts",
            self.candidate_job,
        )

    def test_macos_is_included_only_with_package_and_native_evidence(self) -> None:
        self.assertIn(
            'include_macos = "macos-artifacts" in artifact_names',
            self.candidate_job,
        )
        self.assertIn(
            'if include_macos and "macos-native-qualification-evidence" '
            "not in artifact_names:",
            self.candidate_job,
        )
        self.assertRegex(
            self.candidate_job,
            re.compile(
                r"include_macos=\{'true' if include_macos else 'false'\}"
            ),
        )

    def test_publication_uses_candidate_artifacts_not_enablement_intent(self) -> None:
        self.assertNotIn(
            "${{ vars.MACOS_RELEASE_ENABLED }}",
            self.release_job,
        )
        derived_value = (
            "MACOS_RELEASE_ENABLED: "
            "${{ needs.qualify-release-candidate.outputs.include_macos }}"
        )
        self.assertEqual(self.release_job.count(derived_value), 3)
        self.assertIn(
            "needs.qualify-release-candidate.outputs.include_macos != 'true'",
            self.release_job,
        )

    def test_adhoc_publication_summary_keeps_candidate_provenance_name(self) -> None:
        revalidate_step = self.release_job[
            self.release_job.index(
                "- name: Revalidate exact ad-hoc macOS alpha artifact and evidence"
            ) : self.release_job.index("- name: Write version manifest")
        ]
        self.assertIn(
            'provenance=release/wcf-client-macos-universal.pkg.provenance.json',
            revalidate_step,
        )
        self.assertIn(
            'cmp "$validated_provenance" "$provenance"',
            revalidate_step,
        )
        self.assertIn(
            'if provenance_name != "macos-candidate-provenance.json":',
            revalidate_step,
        )
        self.assertNotIn(
            "if provenance_name != provenance_path.name:",
            revalidate_step,
        )
        manifest_step = self.release_job[
            self.release_job.index("- name: Write version manifest") :
        ]
        self.assertRegex(
            manifest_step,
            re.compile(
                r'\(qualification_data\.get\("provenance"\) or \{\}\)\.get\("filename"\)\s*\n'
                r'\s*!= "macos-candidate-provenance\.json"'
            ),
        )
        self.assertIn(
            '"filename": provenance.name',
            manifest_step,
        )


class OperatorPACBudgetTests(unittest.TestCase):
    pairs = (
        ("https://openai.com/", "openai.com"),
        ("https://api.openai.com/v1/responses", "api.openai.com"),
        ("https://chatgpt.com/", "chatgpt.com"),
        ("https://cdn.chatgpt.com/", "cdn.chatgpt.com"),
        ("https://oaistatic.com/", "oaistatic.com"),
        ("https://cdn.oaistatic.com/", "cdn.oaistatic.com"),
        ("https://oaiusercontent.com/", "oaiusercontent.com"),
        ("https://files.oaiusercontent.com/", "files.oaiusercontent.com"),
    )

    def setUp(self):
        self.node = shutil.which("node")
        self.assertIsNotNone(self.node, "Node.js is required for the real PAC budget regression")
        self.smoke = (REPO_ROOT / "scripts/qa/macos-client-smoke.sh").read_text(encoding="utf-8")
        self.marker = 'python3 - "$work_dir/operator-safe.pac" <<\'PY\'\n'
        self.assertEqual(self.smoke.count(self.marker), 1)
        self.check = self.smoke.split(self.marker, 1)[1].split("\nPY\n", 1)[0]

    def run_pac(self, pac, startup_delay=0):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            path = root / "operator-safe.pac"
            path.write_text(pac, encoding="utf-8")
            env = os.environ.copy()
            if startup_delay:
                launcher = root / "node"
                launcher.write_text(
                    "#!/usr/bin/env python3\nimport os, sys, time\n"
                    f"time.sleep({startup_delay!r})\n"
                    f"os.execv({self.node!r}, [{self.node!r}, *sys.argv[1:]])\n",
                    encoding="utf-8",
                )
                launcher.chmod(0o700)
                env["PATH"] = str(root) + os.pathsep + env["PATH"]
            return subprocess.run(
                [sys.executable, "-c", self.check, str(path)], env=env,
                text=True, capture_output=True, timeout=40, check=False,
            )

    def test_valid_pac_and_dns_helper_pass_all_operator_routes(self):
        result = self.run_pac('''function FindProxyForURL(url, host) {
          return ["openai.com", "chatgpt.com", "oaistatic.com", "oaiusercontent.com"]
            .some(domain => dnsDomainIs(host, domain)) ? "DIRECT" : "PROXY 127.0.0.1:8400";
        }''')
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_each_of_the_eight_exact_operator_routes_must_be_direct(self):
        for url, host in self.pairs:
            with self.subTest(host=host):
                result = self.run_pac(
                    "function FindProxyForURL(url, host) { return url === " + json.dumps(url)
                    + " && host === " + json.dumps(host)
                    + ' ? "PROXY 127.0.0.1:8400" : "DIRECT"; }'
                )
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("operator-safety PAC route is not DIRECT", result.stderr)

    def test_invalid_pac_has_fixed_diagnostic_without_program_text(self):
        result = self.run_pac("function FindProxyForURL( PRIVATE_PAC_SENTINEL")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("operator-safety PAC evaluation failed", result.stderr)
        self.assertNotIn("PRIVATE_PAC_SENTINEL", result.stdout + result.stderr)

    def test_top_level_route_and_microtask_loops_hit_javascript_budget(self):
        for pac in (
            'while (true) {} function FindProxyForURL() { return "DIRECT"; }',
            'function FindProxyForURL() { while (true) {} }',
            'Promise.resolve().then(() => { while (true) {} }); '
            'function FindProxyForURL() { return "DIRECT"; }',
        ):
            with self.subTest(pac=pac):
                result = self.run_pac(pac)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("operator-safety PAC JavaScript exceeded 5000ms", result.stderr)

    def test_all_eight_calls_share_one_javascript_budget(self):
        result = self.run_pac('''function FindProxyForURL() {
          const until = Date.now() + 750;
          while (Date.now() < until) {}
          return "DIRECT";
        }''')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("operator-safety PAC JavaScript exceeded 5000ms", result.stderr)

    def test_slow_node_startup_does_not_consume_or_expand_javascript_budget(self):
        valid = self.run_pac('function FindProxyForURL() { return "DIRECT"; }', startup_delay=5.5)
        self.assertEqual(valid.returncode, 0, valid.stderr)
        looping = self.run_pac('function FindProxyForURL() { while (true) {} }', startup_delay=5.5)
        self.assertNotEqual(looping.returncode, 0)
        self.assertIn("operator-safety PAC JavaScript exceeded 5000ms", looping.stderr)

    def test_pac_context_has_no_process_require_or_host_schedulers(self):
        result = self.run_pac('''function FindProxyForURL() {
          return typeof process === "undefined" && typeof require === "undefined"
            && typeof setTimeout === "undefined" && typeof queueMicrotask === "undefined"
            ? "DIRECT" : "PROXY 127.0.0.1:8400";
        }''')
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_total_process_timeout_is_bounded_and_does_not_dump_pac(self):
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory) / "operator-safe.pac"
            path.write_text("PRIVATE_PAC_SENTINEL", encoding="utf-8")
            for stdout, stage in ((None, "Node ready marker absent"),
                                  (b"PAC_NODE_READY\n", "Node ready marker observed")):
                with self.subTest(stage=stage):
                    failure = subprocess.TimeoutExpired("node", 30, output=stdout)
                    with mock.patch.object(sys, "argv", ["operator-check", str(path)]), \
                            mock.patch.object(subprocess, "run", side_effect=failure) as run:
                        with self.assertRaises(SystemExit) as raised:
                            exec(compile(self.check, "operator-check", "exec"), {})
                    self.assertEqual(str(raised.exception),
                                     "operator-safety PAC Node process exceeded 30s total budget (" + stage + ")")
                    self.assertEqual(run.call_args.kwargs["timeout"], 30)
                    self.assertNotIn("PRIVATE_PAC_SENTINEL", repr(run.call_args.args))

    def test_pac_gate_still_precedes_machine_wide_routing(self):
        end = self.smoke.index("\nPY\n", self.smoke.index(self.marker))
        self.assertLess(end, self.smoke.index("start_routing_watchdog initial-safe"))
        self.assertLess(end, self.smoke.index("dashboard_post '/api/proxy-env' '{\"enable\":true}'"))


if __name__ == "__main__":
    unittest.main()
