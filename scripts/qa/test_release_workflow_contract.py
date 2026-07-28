import pathlib
import re
import unittest


REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
WORKFLOW_PATH = REPO_ROOT / ".github" / "workflows" / "release.yml"


class ReleaseWorkflowContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.workflow = WORKFLOW_PATH.read_text(encoding="utf-8")
        cls.macos_job = cls._job("build-macos", "build-linux")
        cls.candidate_job = cls._job(
            "qualify-release-candidate", "qualify-macos-release"
        )
        cls.release_job = cls.workflow[
            cls.workflow.index("\n  release:\n") :
        ]

    @classmethod
    def _job(cls, name: str, next_name: str) -> str:
        start = cls.workflow.index(f"\n  {name}:\n")
        end = cls.workflow.index(f"\n  {next_name}:\n", start)
        return cls.workflow[start:end]

    def test_adhoc_macos_alpha_cannot_fail_the_candidate_run(self) -> None:
        self.assertIn(
            "continue-on-error: ${{ vars.APPLE_SIGNING_ENABLED != 'true' }}",
            self.macos_job,
        )

    def test_adhoc_macos_publication_summary_is_retained_and_truthful(self) -> None:
        self.assertIn(
            "- name: Record tagged ad-hoc publication qualification summary",
            self.macos_job,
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
            self.assertIn(required, self.workflow)
        for forbidden in (
            "> [!WARNING]",
            "macOS is an alpha artifact",
            "not Apple-notarized",
        ):
            self.assertNotIn(forbidden, self.release_job)

    def test_adhoc_macos_trust_authorization_is_leased_and_restored(self) -> None:
        exact_package = self.macos_job[
            self.macos_job.index(
                "- name: Exact-package native macOS qualification"
            ) :
            self.macos_job.index(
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
            self.macos_job,
        )
        self.assertIn(
            '/usr/bin/git rev-parse --verify '
            '"refs/tags/v$installed_version^{commit}"',
            self.macos_job,
        )
        self.assertIn(
            'retained_cleanup="$HOME/.wcf/ca-trust-cleanup-required.json"',
            self.macos_job,
        )
        self.assertIn(
            "/usr/sbin/pkgutil --pkg-info ai.webcook.wcf-client",
            self.macos_job,
        )
        self.assertIn(
            '"$installed_uninstaller"',
            self.macos_job,
        )
        for forbidden in (
            'rm -rf "$HOME/.wcf"',
            'rm -rf "/Library/Application Support/WebCook',
            'pkgutil --forget ai.webcook.wcf-client',
        ):
            self.assertNotIn(forbidden, self.macos_job)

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


if __name__ == "__main__":
    unittest.main()
