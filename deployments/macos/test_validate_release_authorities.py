#!/usr/bin/env python3

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]
VALIDATOR = ROOT / "deployments/macos/validate-release-authorities.py"
CANDIDATE_SHA = "2" * 40
PRIOR_SHA = "1" * 40


class ReleaseAuthorityValidatorTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="wcf-release-authority-")
        self.addCleanup(self.temporary.cleanup)
        self.work = Path(self.temporary.name)
        self.repo = self.work / "repo"
        self.repo.mkdir()
        self.git("init", "-q")
        self.git("config", "user.name", "Release Authority Test")
        self.git("config", "user.email", "release-authority@invalid.example")
        self.commit("prior")
        self.git("tag", "v1.0.223")
        self.prior_sha = self.git("rev-parse", "HEAD")
        self.commit("candidate")
        self.git("tag", "v1.0.224")
        self.candidate_sha = self.git("rev-parse", "HEAD")
        self.main_branch = self.git("branch", "--show-current")
        self.releases = self.work / "releases.json"
        self.r2 = self.work / "r2.json"
        self.write_json(
            self.releases,
            [{
                "tag_name": "v1.0.223",
                "target_commitish": self.prior_sha,
                "draft": False,
                "prerelease": False,
                "published_at": "2026-07-20T23:22:00Z",
                "assets": [],
            }],
        )
        self.write_json(
            self.r2,
            self.manifest("1.0.223", self.prior_sha),
        )

    def git(self, *args: str) -> str:
        return subprocess.run(
            ["git", "-C", str(self.repo), *args],
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        ).stdout.strip()

    def commit(self, message: str) -> None:
        history = self.repo / "history"
        with history.open("a", encoding="utf-8") as stream:
            stream.write(message + "\n")
        self.git("add", "history")
        self.git("commit", "-qm", message)

    @staticmethod
    def write_json(path: Path, value: object) -> None:
        path.write_text(json.dumps(value), encoding="utf-8")

    @staticmethod
    def manifest(version: str, commit: str) -> dict[str, object]:
        return {
            "schema_version": 4,
            "version": version,
            "tag": "v" + version,
            "commit": commit,
            "published": "2026-07-20",
            "channel": "evaluation",
            "artifacts": {},
        }

    def run_validator(self, *extra: str, success: bool = True) -> subprocess.CompletedProcess[str]:
        result = subprocess.run(
            [
                "python3",
                str(VALIDATOR),
                "--candidate-tag",
                "v1.0.224",
                "--candidate-commit",
                self.candidate_sha,
                "--repo",
                str(self.repo),
                "--github-releases",
                str(self.releases),
                "--r2-latest",
                str(self.r2),
                "--phase",
                "candidate",
                *extra,
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        if success and result.returncode != 0:
            self.fail(result.stderr)
        if not success and result.returncode == 0:
            self.fail("validator unexpectedly accepted adversarial authorities")
        return result

    def test_accepts_new_candidate_over_all_lower_authorities(self) -> None:
        summary = json.loads(self.run_validator().stdout)
        self.assertEqual(summary["r2_latest_state"], "older")

    def test_rejects_unmerged_higher_git_tag(self) -> None:
        self.git("checkout", "-qb", "future", "HEAD~1")
        self.commit("future")
        self.git("tag", "v9.0.0")
        self.git("checkout", "-q", self.main_branch)
        self.run_validator(success=False)

    def test_rejects_higher_published_release(self) -> None:
        self.write_json(
            self.releases,
            [{
                "tag_name": "v1.0.225", "target_commitish": PRIOR_SHA,
                "draft": False, "prerelease": False,
                "published_at": "2026-07-20T23:22:00Z", "assets": [],
            }],
        )
        self.run_validator(success=False)

    def test_rejects_malformed_published_release_tag(self) -> None:
        self.write_json(
            self.releases,
            [{
                "tag_name": "v1.00.223", "target_commitish": self.prior_sha,
                "draft": False, "prerelease": False,
                "published_at": "2026-07-20T23:22:00Z", "assets": [],
            }],
        )
        self.run_validator(success=False)

    def test_rejects_higher_or_wrong_equal_r2_latest(self) -> None:
        for manifest in (
            self.manifest("1.0.225", PRIOR_SHA),
            self.manifest("1.0.224", PRIOR_SHA),
        ):
            with self.subTest(manifest=manifest):
                self.write_json(self.r2, manifest)
                self.run_validator(success=False)
        malformed = self.manifest("1.0.223", self.prior_sha)
        del malformed["schema_version"]
        self.write_json(self.r2, malformed)
        self.run_validator(success=False)

    def test_rejects_missing_or_duplicate_authority_json(self) -> None:
        self.releases.unlink()
        self.run_validator(success=False)
        self.releases.write_text('[{"draft":false,"draft":false}]', encoding="utf-8")
        self.run_validator(success=False)

    def test_r2_absence_is_allowed_only_for_a_true_first_state(self) -> None:
        command = [
            "python3",
            str(VALIDATOR),
            "--candidate-tag",
            "v1.0.224",
            "--candidate-commit",
            self.candidate_sha,
            "--repo",
            str(self.repo),
            "--github-releases",
            str(self.releases),
            "--r2-latest-absent",
            "--phase",
            "candidate",
        ]
        self.assertNotEqual(subprocess.run(command).returncode, 0)

        first = self.work / "first"
        first.mkdir()
        subprocess.run(["git", "-C", str(first), "init", "-q"], check=True)
        subprocess.run(["git", "-C", str(first), "config", "user.name", "First"], check=True)
        subprocess.run(["git", "-C", str(first), "config", "user.email", "first@invalid.example"], check=True)
        (first / "history").write_text("first\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(first), "add", "history"], check=True)
        subprocess.run(["git", "-C", str(first), "commit", "-qm", "first"], check=True)
        first_sha = subprocess.run(
            ["git", "-C", str(first), "rev-parse", "HEAD"], check=True, text=True, stdout=subprocess.PIPE
        ).stdout.strip()
        subprocess.run(["git", "-C", str(first), "tag", "v0.0.1"], check=True)
        self.write_json(self.releases, [])
        command[command.index("v1.0.224")] = "v0.0.1"
        command[command.index(self.candidate_sha)] = first_sha
        command[command.index(str(self.repo))] = str(first)
        self.assertEqual(subprocess.run(command).returncode, 0)

    def test_publication_rerun_requires_byte_identical_manifest_and_assets(self) -> None:
        release_dir = self.work / "release"
        release_dir.mkdir()
        artifact = release_dir / "artifact.bin"
        artifact.write_bytes(b"candidate")
        manifest = release_dir / "version.json"
        self.write_json(
            manifest,
            self.manifest("1.0.224", self.candidate_sha),
        )
        self.r2.write_bytes(manifest.read_bytes())
        assets = []
        for path in sorted(release_dir.iterdir()):
            assets.append(
                {
                    "name": path.name,
                    "size": path.stat().st_size,
                    "digest": "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest(),
                }
            )
        self.write_json(
            self.releases,
            [{
                "tag_name": "v1.0.224",
                "target_commitish": self.candidate_sha,
                "draft": False,
                "prerelease": False,
                "published_at": "2026-07-20T23:22:00Z",
                "assets": assets,
            }],
        )
        base = [
            "python3", str(VALIDATOR),
            "--candidate-tag", "v1.0.224",
            "--candidate-commit", self.candidate_sha,
            "--repo", str(self.repo),
            "--github-releases", str(self.releases),
            "--r2-latest", str(self.r2),
            "--phase", "publication",
            "--candidate-manifest", str(manifest),
            "--release-dir", str(release_dir),
        ]
        accepted = subprocess.run(base, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        self.assertEqual(accepted.returncode, 0, accepted.stderr)

        self.r2.write_text(self.r2.read_text(encoding="utf-8") + "\n", encoding="utf-8")
        self.assertNotEqual(subprocess.run(base).returncode, 0)
        self.r2.write_bytes(manifest.read_bytes())
        artifact.write_bytes(b"replacement")
        self.assertNotEqual(subprocess.run(base).returncode, 0)


if __name__ == "__main__":
    unittest.main()
