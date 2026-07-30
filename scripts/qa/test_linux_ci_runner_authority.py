import pathlib
import subprocess
import tempfile
import unittest


REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
ENTRYPOINT = REPO_ROOT / ".github" / "workflows" / "ci.yml"
ENGINE = REPO_ROOT / ".github" / "workflows" / "ci-engine.yml"
DEPLOY = REPO_ROOT / ".github" / "workflows" / "deploy.yml"
PREPARE_DEPLOY_CHECKOUT = (
    REPO_ROOT / "scripts" / "qa" / "prepare-demo-deploy-checkout.sh"
)


class LinuxCIRunnerAuthorityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.entrypoint = ENTRYPOINT.read_text(encoding="utf-8")
        cls.engine = ENGINE.read_text(encoding="utf-8")
        cls.deploy = DEPLOY.read_text(encoding="utf-8")
        cls.prepare_deploy_checkout = PREPARE_DEPLOY_CHECKOUT.read_text(
            encoding="utf-8"
        )

    def test_entrypoint_is_the_only_general_event_surface(self) -> None:
        self.assertIn("pull_request:\n    branches: [main, develop]", self.entrypoint)
        self.assertIn("push:\n    branches: [main]", self.entrypoint)
        self.assertIn(
            "uses: webcook-ai/walter/.github/workflows/ci-engine.yml@main",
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
        self.assertEqual(self.engine.count(runner), 4)
        self.assertIn(runner, self.deploy)
        self.assertNotIn("ubuntu-latest", self.engine)

    def test_engine_rejects_unrelated_and_fork_callers_before_scheduling(self) -> None:
        self.assertEqual(
            self.engine.count("github.repository == 'webcook-ai/walter'"),
            4,
        )
        self.assertEqual(
            self.engine.count("github.ref == 'refs/heads/main'"),
            4,
        )
        self.assertEqual(
            self.engine.count(
                "github.event.pull_request.head.repo.full_name "
                "== github.repository"
            ),
            4,
        )

    def test_untrusted_checkout_never_persists_credentials(self) -> None:
        self.assertEqual(self.engine.count("uses: actions/checkout@"), 4)
        self.assertEqual(self.engine.count("persist-credentials: false"), 4)

    def test_deploy_checkout_does_not_mutate_a_stale_local_branch(self) -> None:
        self.assertIn(
            'git show "$TARGET_SHA:scripts/qa/prepare-demo-deploy-checkout.sh"',
            self.deploy,
        )
        self.assertIn('bash -s -- "$TARGET_SHA"', self.deploy)
        self.assertIn("if ! git diff --quiet; then", self.prepare_deploy_checkout)
        self.assertIn(
            'index_tree="$(git write-tree)"',
            self.prepare_deploy_checkout,
        )
        self.assertIn(
            "git log --format='%H %T' \"$target_sha\" --",
            self.prepare_deploy_checkout,
        )
        self.assertIn(
            "staged changes that are not an exact historical main tree",
            self.prepare_deploy_checkout,
        )
        self.assertIn(
            'git checkout --detach --force "$target_sha"',
            self.prepare_deploy_checkout,
        )
        self.assertNotIn("\ngit reset --hard", self.prepare_deploy_checkout)

    @staticmethod
    def _git(repo: pathlib.Path, *args: str) -> str:
        result = subprocess.run(
            ["git", "-C", str(repo), *args],
            check=True,
            capture_output=True,
            text=True,
        )
        return result.stdout.strip()

    def _checkout_fixture(
        self, directory: str
    ) -> tuple[pathlib.Path, str, str]:
        repo = pathlib.Path(directory)
        self._git(repo, "init", "--quiet")
        self._git(repo, "config", "user.name", "CI Test")
        self._git(repo, "config", "user.email", "ci@example.test")
        tracked = repo / "tracked.txt"
        tracked.write_text("first\n", encoding="utf-8")
        self._git(repo, "add", "tracked.txt")
        self._git(repo, "commit", "--quiet", "-m", "first")
        first = self._git(repo, "rev-parse", "HEAD")
        tracked.write_text("second\n", encoding="utf-8")
        self._git(repo, "add", "tracked.txt")
        self._git(repo, "commit", "--quiet", "-m", "second")
        target = self._git(repo, "rev-parse", "HEAD")
        return repo, first, target

    def _run_prepare(self, repo: pathlib.Path, target: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["bash", str(PREPARE_DEPLOY_CHECKOUT), target],
            cwd=repo,
            check=False,
            capture_output=True,
            text=True,
        )

    def test_partial_reset_tree_is_recovered_detached(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            repo, first, target = self._checkout_fixture(directory)
            self._git(repo, "checkout", "--quiet", "-b", "stale", first)
            self._git(repo, "read-tree", "--reset", "-u", f"{target}^{{tree}}")

            result = self._run_prepare(repo, target)

            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("Recovering exact historical main tree", result.stdout)
            self.assertEqual(self._git(repo, "rev-parse", "HEAD"), target)
            self.assertEqual(
                self._git(repo, "rev-parse", "--abbrev-ref", "HEAD"),
                "HEAD",
            )
            self.assertEqual(self._git(repo, "status", "--short"), "")

    def test_non_ancestor_staged_tree_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            repo, first, target = self._checkout_fixture(directory)
            self._git(repo, "checkout", "--quiet", "-b", "side", target)
            (repo / "tracked.txt").write_text("side\n", encoding="utf-8")
            self._git(repo, "add", "tracked.txt")
            self._git(repo, "commit", "--quiet", "-m", "side")
            side = self._git(repo, "rev-parse", "HEAD")
            self._git(repo, "checkout", "--quiet", "-b", "stale", first)
            self._git(repo, "read-tree", "--reset", "-u", f"{side}^{{tree}}")

            result = self._run_prepare(repo, target)

            self.assertNotEqual(result.returncode, 0)
            self.assertIn("not an exact historical main tree", result.stderr)
            self.assertEqual(self._git(repo, "rev-parse", "HEAD"), first)

    def test_unstaged_operator_change_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            repo, first, target = self._checkout_fixture(directory)
            self._git(repo, "checkout", "--quiet", "-b", "stale", first)
            self._git(repo, "read-tree", "--reset", "-u", f"{target}^{{tree}}")
            (repo / "tracked.txt").write_text("operator edit\n", encoding="utf-8")

            result = self._run_prepare(repo, target)

            self.assertNotEqual(result.returncode, 0)
            self.assertIn("unstaged tracked changes", result.stderr)
            self.assertEqual(self._git(repo, "rev-parse", "HEAD"), first)


if __name__ == "__main__":
    unittest.main()
