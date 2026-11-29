import copy
import pathlib
import re
import types
import unittest


WORKFLOWS = pathlib.Path(__file__).resolve().parents[2] / ".github" / "workflows"


def job(workflow, name):
    return re.search(
        rf"^  {re.escape(name)}:\n(.*?)(?=^  [\w-]+:\n|\Z)",
        workflow, re.MULTILINE | re.DOTALL,
    ).group(1)


def namespace(value):
    if isinstance(value, dict):
        return types.SimpleNamespace(**{key: namespace(item) for key, item in value.items()})
    return value


def scheduled(job_text, context):
    # Evaluate the actual boolean scheduling guard, not a second implementation.
    guard = re.search(r"^    if: >-\n((?:      .+\n)+)", job_text, re.MULTILINE).group(1)
    expression = " ".join(guard.split()).replace("&&", "and").replace("||", "or")
    return bool(eval(expression, {"__builtins__": {}}, {"github": namespace(context)}))


def successful_deployment():
    return {
        "repository": "Bypass-Labs/bypass-gateway",
        "event_name": "workflow_run",
        "ref": "refs/heads/main",
        "base_ref": "main",
        "event": {
            "workflow_run": {
                "name": "Deploy demo", "conclusion": "success",
                "head_branch": "main", "event": "workflow_run",
            },
            "pull_request": {"head": {"repo": {"full_name": "Bypass-Labs/bypass-gateway"}}},
        },
    }


class ProductionSmokeAuthorityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.engine = (WORKFLOWS / "ci-engine.yml").read_text()
        cls.public = job(cls.engine, "public-downloads")
        cls.auth_workflow = (WORKFLOWS / "super-admin-production-smoke.yml").read_text()
        cls.auth = job(cls.auth_workflow, "authenticated-read")
        cls.caller = (WORKFLOWS / "public-downloads-production-smoke.yml").read_text()

    def test_only_successful_main_deployments_and_releases_schedule_public_smoke(self):
        context = successful_deployment()
        self.assertTrue(scheduled(self.public, context))
        self.assertTrue(scheduled(self.auth, context))
        context["event"]["workflow_run"]["name"] = "Release"
        context["event"]["workflow_run"]["event"] = "push"
        self.assertTrue(scheduled(self.public, context))
        self.assertFalse(scheduled(self.auth, context))

    def test_unsafe_contexts_are_rejected_before_runner_allocation(self):
        mutations = [
            (("repository",), "fork/walter"),
            (("event_name",), "push"),
            (("event_name",), "pull_request"),
            (("event_name",), "workflow_dispatch"),
            (("ref",), "refs/heads/develop"),
            (("event", "workflow_run", "name"), "CI"),
            (("event", "workflow_run", "conclusion"), "failure"),
            (("event", "workflow_run", "conclusion"), "cancelled"),
            (("event", "workflow_run", "head_branch"), "develop"),
            (("event", "workflow_run", "event"), "pull_request"),
        ]
        for path, value in mutations:
            context = copy.deepcopy(successful_deployment())
            target = context
            for key in path[:-1]:
                target = target[key]
            target[path[-1]] = value
            with self.subTest(path=path, value=value):
                self.assertFalse(scheduled(self.public, context))
                self.assertFalse(scheduled(self.auth, context))

    def test_required_ci_jobs_keep_push_and_same_repository_pr_gates(self):
        for name in ("ci", "integration", "webdemo", "extension"):
            current = job(self.engine, name)
            context = successful_deployment()
            with self.subTest(job=name):
                self.assertFalse(scheduled(current, context))
                context["event_name"] = "push"
                self.assertTrue(scheduled(current, context))
                context["ref"] = "refs/heads/develop"
                self.assertTrue(scheduled(current, context))
                context["ref"] = "refs/heads/untrusted"
                self.assertFalse(scheduled(current, context))
                context["event_name"] = "pull_request"
                self.assertTrue(scheduled(current, context))
                context["event"]["pull_request"]["head"]["repo"]["full_name"] = "fork/walter"
                self.assertFalse(scheduled(current, context))

    def test_public_caller_uses_only_the_allowlisted_main_workflow(self):
        self.assertIn("workflows: [Deploy demo, Release]", self.caller)
        self.assertIn("branches: [main]", self.caller)
        self.assertIn("types: [completed]", self.caller)
        self.assertIn("uses: Bypass-Labs/bypass-gateway/.github/workflows/ci-engine.yml@main", self.caller)
        for forbidden in ("runs-on:", "secrets:", "with:"):
            self.assertNotIn(forbidden, self.caller)

    def test_production_credentials_stay_off_the_ci_worker(self):
        self.assertIn("runs-on: [self-hosted, demo]", self.auth)
        self.assertIn("secrets.PROD_SUPER_ADMIN_PASSWORD", self.auth)
        self.assertIn("group: webcook-ci-linux", self.public)
        for workflow in (self.engine, self.caller):
            self.assertNotRegex(workflow, r"\$\{\{[^}]*\bsecrets[.\[]")
            self.assertNotIn("secrets: inherit", workflow)
        for workflow in (self.engine, self.caller, self.auth_workflow):
            self.assertNotIn("ubuntu-latest", workflow)
            self.assertIn("permissions:\n  contents: read", workflow)

    def test_exact_main_source_is_verified_before_executing_checked_out_code(self):
        for current, source_var, execution in (
            (self.public, "SOURCE_SHA", "- run: npm ci"),
            (self.auth, "DEPLOYED_SHA", "- name: Verify authenticated production access"),
        ):
            with self.subTest(source=source_var):
                select = current.index("^[0-9a-f]{40}$")
                checkout = current.index("uses: actions/checkout@")
                exact_head = current.index("git rev-parse 'HEAD^{commit}'")
                ancestry = current.index(
                    f'git merge-base --is-ancestor "${source_var}" refs/remotes/origin/main'
                )
                self.assertLess(select, checkout)
                self.assertLess(checkout, exact_head)
                self.assertLess(exact_head, ancestry)
                self.assertLess(ancestry, current.index(execution))
                self.assertIn("github.event.workflow_run.head_sha", current[:checkout])
                self.assertIn("ref: ${{ steps.", current[checkout:exact_head])
                self.assertIn("fetch-depth: 0", current[checkout:exact_head])
                self.assertIn("persist-credentials: false", current[checkout:exact_head])


if __name__ == "__main__":
    unittest.main()
