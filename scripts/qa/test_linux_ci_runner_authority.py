import pathlib
import unittest


REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
ENTRYPOINT = REPO_ROOT / ".github" / "workflows" / "ci.yml"
ENGINE = REPO_ROOT / ".github" / "workflows" / "ci-engine.yml"
DEPLOY = REPO_ROOT / ".github" / "workflows" / "deploy.yml"


class LinuxCIRunnerAuthorityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.entrypoint = ENTRYPOINT.read_text(encoding="utf-8")
        cls.engine = ENGINE.read_text(encoding="utf-8")
        cls.required_ci = cls.engine.split("\n  public-downloads:\n", 1)[0]
        cls.deploy = DEPLOY.read_text(encoding="utf-8")

    def test_entrypoint_is_the_only_general_event_surface(self) -> None:
        self.assertIn("pull_request:\n    branches: [main, develop]", self.entrypoint)
        self.assertIn("push:\n    branches: [main, develop]", self.entrypoint)
        self.assertIn(
            "uses: Bypass-Labs/bypass-gateway/.github/workflows/ci-engine.yml@main",
            self.entrypoint,
        )
        self.assertNotIn("runs-on:", self.entrypoint)

    def test_engine_is_reusable_only_and_least_privilege(self) -> None:
        self.assertIn("on:\n  workflow_call:", self.engine)
        for forbidden in ("pull_request:", "\n  push:", "workflow_dispatch:"):
            self.assertNotIn(forbidden, self.engine)
        self.assertIn("permissions:\n  contents: read", self.engine)

    def test_all_linux_compute_stays_on_the_dedicated_runner(self) -> None:
        runner = (
            "runs-on:\n"
            "      group: webcook-ci-linux\n"
            "      labels: [self-hosted, Linux, X64, hetzner-ci]"
        )
        self.assertEqual(self.engine.count(runner), 5)
        self.assertIn(runner, self.deploy)
        self.assertNotIn("ubuntu-latest", self.engine)

    def test_engine_rejects_unrelated_and_fork_callers_before_scheduling(self) -> None:
        self.assertEqual(
            self.required_ci.count("github.repository == 'Bypass-Labs/bypass-gateway'"),
            4,
        )
        self.assertEqual(
            self.required_ci.count("github.ref == 'refs/heads/main'"),
            4,
        )
        self.assertEqual(
            self.required_ci.count("github.ref == 'refs/heads/develop'"),
            4,
        )
        self.assertEqual(
            self.required_ci.count(
                "github.event.pull_request.head.repo.full_name "
                "== github.repository"
            ),
            4,
        )

    def test_untrusted_checkout_never_persists_credentials(self) -> None:
        self.assertEqual(self.engine.count("uses: actions/checkout@"), 5)
        self.assertEqual(self.engine.count("persist-credentials: false"), 5)

    def test_persistent_linux_jobs_do_not_round_trip_go_caches(self) -> None:
        setup = (
            "uses: actions/setup-go@"
            "b7ad1dad31e06c5925ef5d2fc7ad053ef454303e # v7.0.0\n"
            "        with:\n"
            "          go-version-file: go.mod\n"
            "          cache: false"
        )
        self.assertEqual(self.engine.count(setup), 3)
        self.assertIn(
            "if: github.event_name == 'workflow_dispatch'\n"
            "        with:\n"
            "          go-version-file: go.mod\n"
            "          cache: false",
            self.deploy,
        )

    def test_deploy_checkout_does_not_mutate_the_shared_worktree(self) -> None:
        self.assertIn(
            'git -C "$DEPLOY_DIR" checkout --detach --force "$TARGET_SHA"',
            self.deploy,
        )
        self.assertIn(
            "LEGACY_DEPLOY_DIR: /home/walter/walter/ai-firewall",
            self.deploy,
        )
        self.assertNotIn('git reset --hard "$TARGET_SHA"', self.deploy)


if __name__ == "__main__":
    unittest.main()
