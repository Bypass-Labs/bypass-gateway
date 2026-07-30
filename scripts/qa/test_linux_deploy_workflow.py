import pathlib
import unittest


REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
WORKFLOW = REPO_ROOT / ".github" / "workflows" / "deploy.yml"
SERVICE = REPO_ROOT / "deployments" / "systemd" / "aifw-demo.service"
SCRIPT = REPO_ROOT / "scripts" / "deploy-demo.sh"

DEPLOY_DIR = "/home/walter/walter/ai-firewall-deploy"
SHARED_DIR = "/home/walter/walter/ai-firewall"


class LinuxDeployWorkflowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.workflow = WORKFLOW.read_text(encoding="utf-8")
        cls.service = SERVICE.read_text(encoding="utf-8")
        cls.script = SCRIPT.read_text(encoding="utf-8")

    def test_deploy_uses_an_isolated_checkout(self) -> None:
        self.assertIn(f"DEPLOY_DIR: {DEPLOY_DIR}", self.workflow)
        self.assertIn('git -C "$DEPLOY_DIR" checkout --detach --force', self.workflow)
        self.assertIn(
            '"$DEPLOY_DIR/scripts/deploy-demo.sh"',
            self.workflow,
        )
        self.assertNotIn(f"cd {SHARED_DIR}", self.workflow)
        self.assertNotIn(
            "refusing to overwrite tracked changes in the deployment checkout",
            self.workflow,
        )

    def test_isolated_checkout_fails_closed(self) -> None:
        for contract in (
            "deployment checkout must not be a symlink",
            "deployment path exists but is not a Git checkout",
            "deployment Git metadata must not be a symlink",
            "deployment checkout is not owned by the runner account",
            "deployment checkout has an unexpected origin",
            "deployment environment file must not be a symlink",
            'merge-base --is-ancestor \\\n            "$TARGET_SHA"',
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

    def test_first_migration_retains_credentials_and_rollback(self) -> None:
        self.assertIn('install -m 0600 "$legacy" "$dest"', self.workflow)
        self.assertIn('install -D -m 0700 "$legacy" "$current"', self.workflow)


if __name__ == "__main__":
    unittest.main()
