#!/usr/bin/env python3
"""Validate the exact, one-release macOS raw-binary upgrade bootstrap."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import stat
import subprocess
import sys
from typing import Any


EXPECTED = {
    "schema_version": 1,
    "qualification_contract": "macos_prior_release_bootstrap_v1",
    "repository": "drawrowfly/walter",
    "prior_tag": "v1.0.223",
    "prior_commit": "af067af2cbca1688d6802f4fed17ed61cc593cc8",
    "candidate_version": "1.0.224",
    "asset_filename": "wcf-client-macos-universal",
    "asset_sha256": "a6fbbe9ab226f6c01116a71e42dc591933d16b07673fd010930aa18e3dce637f",
    "asset_size": 45652898,
    "version": "1.0.223",
    "trust": "unsigned_raw_binary",
    "architectures": ["arm64", "x86_64"],
    "codesign_state": "absent",
    "gatekeeper_state": "rejected",
}
MAX_METADATA_BYTES = 1024 * 1024


class BootstrapError(ValueError):
    pass


def strict_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise BootstrapError(f"duplicate JSON field {key!r}")
        result[key] = value
    return result


def read_json(path: Path, label: str) -> Any:
    metadata = path.lstat()
    if not stat.S_ISREG(metadata.st_mode) or path.is_symlink():
        raise BootstrapError(f"{label} must be a regular non-symlink file")
    if metadata.st_size <= 0 or metadata.st_size > MAX_METADATA_BYTES:
        raise BootstrapError(f"{label} is empty or oversized")
    try:
        return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=strict_object)
    except (UnicodeError, json.JSONDecodeError) as error:
        raise BootstrapError(f"cannot parse {label}: {error}") from error


def validate(args: argparse.Namespace) -> None:
    config = read_json(Path(args.config), "prior-release bootstrap config")
    if config != EXPECTED:
        raise BootstrapError("prior-release bootstrap config differs from the reviewed contract")
    if args.candidate_version != EXPECTED["candidate_version"]:
        raise BootstrapError("prior-release bootstrap is authorized only for candidate 1.0.224")
    if args.expected_repository != EXPECTED["repository"]:
        raise BootstrapError("workflow repository differs from the reviewed bootstrap repository")

    metadata = read_json(Path(args.release_metadata), "prior GitHub release metadata")
    if not isinstance(metadata, dict):
        raise BootstrapError("prior GitHub release metadata must be an object")
    expected_release = {
        "tag_name": EXPECTED["prior_tag"],
        "target_commitish": EXPECTED["prior_commit"],
        "draft": False,
        "prerelease": False,
    }
    for field, expected in expected_release.items():
        if metadata.get(field) != expected:
            raise BootstrapError(f"prior GitHub release {field} differs from {expected!r}")
    assets = metadata.get("assets")
    if not isinstance(assets, list):
        raise BootstrapError("prior GitHub release has no asset authority")
    matching = [asset for asset in assets if isinstance(asset, dict) and asset.get("name") == EXPECTED["asset_filename"]]
    if len(matching) != 1:
        raise BootstrapError("prior GitHub release does not name exactly one bootstrap asset")
    asset_authority = matching[0]
    if asset_authority.get("size") != EXPECTED["asset_size"] or asset_authority.get("digest") != "sha256:" + EXPECTED["asset_sha256"]:
        raise BootstrapError("prior GitHub release asset size or digest differs")

    repo = Path(args.repo).resolve()
    try:
        prior_commit = subprocess.run(
            ["git", "-C", str(repo), "rev-parse", f"refs/tags/{EXPECTED['prior_tag']}^{{commit}}"],
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        ).stdout.strip()
    except (OSError, subprocess.CalledProcessError) as error:
        raise BootstrapError("cannot resolve the reviewed prior tag") from error
    if prior_commit != EXPECTED["prior_commit"]:
        raise BootstrapError("reviewed prior tag no longer resolves to the pinned commit")

    artifact = Path(args.asset)
    artifact_metadata = artifact.lstat()
    if not stat.S_ISREG(artifact_metadata.st_mode) or artifact.is_symlink():
        raise BootstrapError("downloaded prior artifact must be a regular non-symlink file")
    if artifact.name != EXPECTED["asset_filename"] or artifact_metadata.st_size != EXPECTED["asset_size"]:
        raise BootstrapError("downloaded prior artifact name or size differs")
    actual_digest = hashlib.sha256(artifact.read_bytes()).hexdigest()
    if actual_digest != EXPECTED["asset_sha256"]:
        raise BootstrapError("downloaded prior artifact digest differs")


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", required=True)
    parser.add_argument("--candidate-version", required=True)
    parser.add_argument("--expected-repository", required=True)
    parser.add_argument("--release-metadata", required=True)
    parser.add_argument("--asset", required=True)
    parser.add_argument("--repo", default=".")
    try:
        validate(parser.parse_args(argv))
    except (BootstrapError, OSError) as error:
        print(f"prior-release bootstrap validation: {error}", file=sys.stderr)
        return 1
    print("prior-release bootstrap validation: PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
