import pathlib
import unittest


REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
WORKFLOW = REPO_ROOT / ".github" / "workflows" / "deploy.yml"
DIAGNOSTICS_WORKFLOW = REPO_ROOT / ".github" / "workflows" / "production-diagnostics.yml"
SERVICE = REPO_ROOT / "deployments" / "systemd" / "aifw-demo.service"
SCRIPT = REPO_ROOT / "scripts" / "deploy-demo.sh"

DEPLOY_DIR = "/home/walter/walter/ai-firewall-deploy"
SHARED_DIR = "/home/walter/walter/ai-firewall"


class LinuxDeployWorkflowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.workflow = WORKFLOW.read_text(encoding="utf-8")
        cls.diagnostics = DIAGNOSTICS_WORKFLOW.read_text(encoding="utf-8")
        cls.service = SERVICE.read_text(encoding="utf-8")
        cls.script = SCRIPT.read_text(encoding="utf-8")

    def test_develop_deploy_is_manual_and_explicit(self) -> None:
        for contract in (
            "branches: [main]",
            "github.event.workflow_run.head_branch == 'main'",
            "github.ref == 'refs/heads/main'",
            "inputs.target == 'develop'",
            "inputs.confirm_develop == 'DEPLOY DEVELOP TO PUBLIC DEMO'",
            "Type DEPLOY DEVELOP TO PUBLIC DEMO for a develop test",
            "from the allowlisted main workflow revision",
        ):
            self.assertIn(contract, self.workflow)
        self.assertNotIn("branches: [main, develop]", self.workflow)
        self.assertNotIn("github.ref == 'refs/heads/develop'", self.workflow)

    def test_manual_target_is_pinned_after_branch_checkout(self) -> None:
        self.assertIn("ref: ${{ steps.target.outputs.branch }}", self.workflow)
        self.assertIn("- name: Pin manual deployment revision", self.workflow)
        self.assertIn('sha="$(git rev-parse HEAD)"', self.workflow)
        self.assertIn(
            "steps.manual_target.outputs.sha || steps.target.outputs.sha",
            self.workflow,
        )

    def test_manual_target_is_bound_to_the_selected_branch_head(self) -> None:
        for contract in (
            'case "$TARGET_BRANCH" in',
            "main|develop)",
            '"+refs/heads/$TARGET_BRANCH:refs/remotes/origin/$TARGET_BRANCH"',
            '"refs/remotes/origin/$TARGET_BRANCH"',
            'if [ "$TARGET_SHA" != "$remote_sha" ]; then',
            "tested revision is no longer the head of origin/$TARGET_BRANCH",
        ):
            self.assertIn(contract, self.workflow)

    def test_deploy_uses_an_isolated_checkout(self) -> None:
        self.assertIn(f"DEPLOY_DIR: {DEPLOY_DIR}", self.workflow)
        self.assertIn('git -C "$DEPLOY_DIR" checkout --detach --force', self.workflow)
        self.assertIn('"$DEPLOY_DIR/scripts/deploy-demo.sh"', self.workflow)
        self.assertNotIn(f"cd {SHARED_DIR}", self.workflow)
        self.assertNotIn('git reset --hard "$TARGET_SHA"', self.workflow)

    def test_isolated_checkout_fails_closed(self) -> None:
        for contract in (
            "deployment checkout must not be a symlink",
            "deployment path exists but is not a Git checkout",
            "deployment Git metadata must not be a symlink",
            "deployment checkout is not owned by the runner account",
            "deployment checkout has an unexpected origin",
            "deployment environment file must not be a symlink",
        ):
            self.assertIn(contract, self.workflow)

    def test_runtime_paths_match_the_isolated_checkout(self) -> None:
        self.assertIn(
            f'REPO_DIR="${{REPO_DIR:-{DEPLOY_DIR}}}"',
            self.script,
        )
        for directive in (
            f"WorkingDirectory={DEPLOY_DIR}",
            f"EnvironmentFile={DEPLOY_DIR}/.env.demo",
            f"{DEPLOY_DIR}/bin/aifw-demo",
        ):
            self.assertIn(directive, self.service)
        self.assertNotIn(f"WorkingDirectory={SHARED_DIR}\n", self.service)

    def test_credentials_and_rollback_migrate_once(self) -> None:
        self.assertIn('install -m 0600 "$legacy" "$dest"', self.workflow)
        self.assertIn('install -D -m 0700 "$legacy" "$current"', self.workflow)

    def test_super_admin_validation_precedes_environment_mutation(self) -> None:
        validate = self.workflow.index("- name: Validate production super-admin secrets")
        write_environment = self.workflow.index("- name: Write .env.demo from secret")
        configure = self.workflow.index("- name: Configure production super-admin")
        restart = self.workflow.index("- name: Build and restart demo")
        self.assertLess(validate, write_environment)
        self.assertLess(write_environment, configure)
        self.assertLess(configure, restart)
        self.assertIn(
            "$DEPLOY_DIR/scripts/configure-super-admin-env.py --check-required",
            self.workflow[validate:write_environment],
        )
        self.assertNotIn(
            "if: needs.test_gate.outputs.target_branch == 'develop'",
            self.workflow[validate:write_environment],
        )
        self.assertIn(
            "$DEPLOY_DIR/scripts/configure-super-admin-env.py --require",
            self.workflow[configure:restart],
        )
        self.assertNotIn(
            "if: needs.test_gate.outputs.target_branch == 'develop'",
            self.workflow[configure:restart],
        )

    def test_production_diagnostics_are_manual_exact_and_content_safe(self) -> None:
        for contract in (
            "workflow_dispatch:",
            "READ SANITIZED PRODUCTION DIAGNOSTICS",
            "runs-on: [self-hosted, demo]",
            'test "$(git -C "$DEPLOY_DIR" rev-parse HEAD)" = "$GITHUB_SHA"',
            "demo.fleet_activity_events",
            "prompt_present",
            "response_present",
            "usage_error_count",
            "AIFW_DEMO_CAPTURE_CONTENT",
            "target_kind:",
            "audit_chain",
            "report diagnose-chain",
        ):
            self.assertIn(contract, self.diagnostics)
        for forbidden in (
            "event_payload::text",
            "SELECT *",
            "set -x",
            "env |",
            "printenv",
        ):
            self.assertNotIn(forbidden, self.diagnostics)

if __name__ == "__main__":
    unittest.main()
