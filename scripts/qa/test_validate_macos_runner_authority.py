import importlib.util
import pathlib
import unittest

SPEC = importlib.util.spec_from_file_location(
    "validate_macos_runner_authority",
    pathlib.Path(__file__).with_name("validate-macos-runner-authority.py"),
)
authority = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(authority)


def valid_evidence():
    return {
        "schema": 1,
        "source_commit": "a" * 40,
        "tag_commit": "a" * 40,
        "main_commit": "a" * 40,
        "main_protection": {
            "required_pull_request_reviews": {},
            "required_status_checks": {"contexts": ["ci"]},
            "enforce_admins": {"enabled": True},
        },
        "tag_ruleset": {
            "enforcement": "active",
            "target": "tag",
            "conditions": {"ref_name": {"include": ["refs/tags/v*"]}},
            "rules": [{"type": name} for name in ("creation", "update", "deletion")],
        },
        "environment": {
            "name": "macos-production-qualification",
            "protection_rules": [{
                "type": "required_reviewers",
                "reviewers": [{
                    "type": "Team",
                    "reviewer": {
                        "slug": "release-maintainers",
                        "organization_url": "https://api.github.com/orgs/webcook-ai",
                    },
                }],
            }],
            "deployment_branch_policy": {"protected_branches": True},
            "can_admins_bypass": False,
        },
        "runner_group": {
            "name": "webcook-macos-release",
            "visibility": "selected",
            "restricted_to_workflows": True,
        },
        "runner_group_repositories": [{"full_name": "webcook-ai/walter"}],
        "runner_group_workflows": [
            "webcook-ai/walter/.github/workflows/release.yml@refs/heads/main",
            "webcook-ai/walter/.github/workflows/macos-release-privileged.yml@refs/heads/main",
            "webcook-ai/walter/.github/workflows/macos-runner-smoke.yml@refs/heads/main",
        ],
    }


class AuthorityTests(unittest.TestCase):
    def test_accepts_complete_primary_evidence(self):
        authority.validate(valid_evidence())

    def test_rejects_tag_not_at_protected_main(self):
        evidence = valid_evidence()
        evidence["tag_commit"] = "b" * 40
        with self.assertRaisesRegex(authority.AuthorityError, "exact protected main"):
            authority.validate(evidence)

    def test_rejects_event_source_not_at_protected_main(self):
        evidence = valid_evidence()
        evidence["source_commit"] = "b" * 40
        with self.assertRaisesRegex(authority.AuthorityError, "event source"):
            authority.validate(evidence)

    def test_rejects_missing_protected_authorities(self):
        for path in ("main_protection", "tag_ruleset", "environment"):
            evidence = valid_evidence()
            evidence[path] = {}
            with self.subTest(path=path), self.assertRaises(authority.AuthorityError):
                authority.validate(evidence)

    def test_rejects_wait_timer_without_required_reviewers(self):
        evidence = valid_evidence()
        evidence["environment"]["protection_rules"] = [{"type": "wait_timer"}]
        with self.assertRaisesRegex(authority.AuthorityError, "required-reviewers"):
            authority.validate(evidence)

    def test_rejects_empty_required_reviewers(self):
        evidence = valid_evidence()
        evidence["environment"]["protection_rules"][0]["reviewers"] = []
        with self.assertRaisesRegex(authority.AuthorityError, "rule is empty"):
            authority.validate(evidence)

    def test_rejects_unrelated_environment_rule(self):
        evidence = valid_evidence()
        evidence["environment"]["protection_rules"] = [{"type": "branch_policy"}]
        with self.assertRaisesRegex(authority.AuthorityError, "required-reviewers"):
            authority.validate(evidence)

    def test_rejects_unapproved_reviewer(self):
        evidence = valid_evidence()
        evidence["environment"]["protection_rules"][0]["reviewers"][0]["reviewer"]["slug"] = "other-team"
        with self.assertRaisesRegex(authority.AuthorityError, "approved"):
            authority.validate(evidence)

    def test_rejects_environment_admin_bypass(self):
        evidence = valid_evidence()
        evidence["environment"]["can_admins_bypass"] = True
        with self.assertRaisesRegex(authority.AuthorityError, "administrator bypass"):
            authority.validate(evidence)

    def test_rejects_workflow_ref_not_pinned_to_protected_main(self):
        evidence = valid_evidence()
        evidence["runner_group_workflows"][0] = (
            f"webcook-ai/walter/.github/workflows/release.yml@{'a' * 40}"
        )
        with self.assertRaisesRegex(authority.AuthorityError, "protected main"):
            authority.validate(evidence)

    def test_rejects_unrestricted_runner_group(self):
        for key in ("visibility", "restricted_to_workflows"):
            evidence = valid_evidence()
            evidence["runner_group"][key] = None
            with self.subTest(key=key), self.assertRaises(authority.AuthorityError):
                authority.validate(evidence)

    def test_rejects_extra_repository_or_workflow(self):
        for key, extra in (
            ("runner_group_repositories", {"full_name": "webcook-ai/other"}),
            ("runner_group_workflows", "webcook-ai/walter/.github/workflows/ci.yml@refs/heads/main"),
        ):
            evidence = valid_evidence()
            evidence[key].append(extra)
            with self.subTest(key=key), self.assertRaises(authority.AuthorityError):
                authority.validate(evidence)
