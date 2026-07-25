#!/usr/bin/env python3

from __future__ import annotations

import argparse
import importlib.util
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "deployments/macos/validate-prior-release-bootstrap.py"
CONFIG = ROOT / "deployments/macos/prior-release-bootstrap.json"


def load_validator():
    spec = importlib.util.spec_from_file_location("prior_release_bootstrap", SCRIPT)
    if spec is None or spec.loader is None:
        raise RuntimeError("cannot import bootstrap validator")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class PriorReleaseBootstrapTests(unittest.TestCase):
    def setUp(self) -> None:
        self.validator = load_validator()
        self.temporary = tempfile.TemporaryDirectory(prefix="wcf-prior-bootstrap-")
        self.addCleanup(self.temporary.cleanup)
        self.work = Path(self.temporary.name)
        self.asset = self.work / "wcf-client-macos-universal"
        with self.asset.open("wb") as stream:
            stream.truncate(45652898)
        self.metadata = self.work / "release.json"
        self.metadata.write_text(
            json.dumps({
                "tag_name": "v1.0.223",
                "target_commitish": "af067af2cbca1688d6802f4fed17ed61cc593cc8",
                "draft": False,
                "prerelease": False,
                "assets": [{
                    "name": "wcf-client-macos-universal",
                    "size": 45652898,
                    "digest": "sha256:a6fbbe9ab226f6c01116a71e42dc591933d16b07673fd010930aa18e3dce637f",
                }],
            }),
            encoding="utf-8",
        )
        self.args = argparse.Namespace(
            config=str(CONFIG),
            candidate_version="1.0.224",
            expected_repository="drawrowfly/walter",
            release_metadata=str(self.metadata),
            asset=str(self.asset),
            repo=str(ROOT),
        )

    def test_reviewed_contract_is_exact_and_one_release_only(self) -> None:
        completed = subprocess.CompletedProcess([], 0, stdout="af067af2cbca1688d6802f4fed17ed61cc593cc8\n", stderr="")
        fake_hash = mock.Mock()
        fake_hash.hexdigest.return_value = "a6fbbe9ab226f6c01116a71e42dc591933d16b07673fd010930aa18e3dce637f"
        with mock.patch.object(self.validator.subprocess, "run", return_value=completed), mock.patch.object(
            self.validator.hashlib, "sha256", return_value=fake_hash
        ):
            self.validator.validate(self.args)
        self.args.candidate_version = "1.0.225"
        with self.assertRaises(self.validator.BootstrapError):
            self.validator.validate(self.args)

    def test_rejects_any_config_drift(self) -> None:
        changed = self.work / "bootstrap.json"
        value = json.loads(CONFIG.read_text(encoding="utf-8"))
        value["trust"] = "developer_id_notarized"
        changed.write_text(json.dumps(value), encoding="utf-8")
        self.args.config = str(changed)
        with self.assertRaises(self.validator.BootstrapError):
            self.validator.validate(self.args)

    def test_rejects_release_or_download_authority_drift(self) -> None:
        value = json.loads(self.metadata.read_text(encoding="utf-8"))
        value["assets"][0]["size"] -= 1
        self.metadata.write_text(json.dumps(value), encoding="utf-8")
        with self.assertRaises(self.validator.BootstrapError):
            self.validator.validate(self.args)

        value["assets"][0]["size"] = 45652898
        self.metadata.write_text(json.dumps(value), encoding="utf-8")
        self.asset.unlink()
        self.asset.write_bytes(b"replacement")
        with self.assertRaises(self.validator.BootstrapError):
            self.validator.validate(self.args)

    def test_rejects_duplicate_config_fields(self) -> None:
        changed = self.work / "bootstrap.json"
        changed.write_text('{"schema_version":1,"schema_version":1}', encoding="utf-8")
        self.args.config = str(changed)
        with self.assertRaises(self.validator.BootstrapError):
            self.validator.validate(self.args)


if __name__ == "__main__":
    unittest.main()
