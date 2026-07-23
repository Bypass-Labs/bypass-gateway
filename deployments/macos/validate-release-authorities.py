#!/usr/bin/env python3
"""Fail closed when a release candidate could roll an authority backward."""

from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
from typing import Any


STRICT_TAG = re.compile(r"^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$")
FULL_SHA = re.compile(r"^[0-9a-f]{40}$")
MAX_AUTHORITY_BYTES = 8 * 1024 * 1024


class AuthorityError(ValueError):
    pass


def strict_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise AuthorityError(f"duplicate JSON field {key!r}")
        result[key] = value
    return result


def read_json(path: Path, label: str) -> Any:
    try:
        metadata = path.lstat()
    except OSError as error:
        raise AuthorityError(f"cannot inspect {label}: {error}") from error
    if not stat.S_ISREG(metadata.st_mode) or path.is_symlink():
        raise AuthorityError(f"{label} must be a regular non-symlink file")
    if metadata.st_size <= 0 or metadata.st_size > MAX_AUTHORITY_BYTES:
        raise AuthorityError(f"{label} is empty or oversized")
    try:
        return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=strict_object)
    except (OSError, UnicodeError, json.JSONDecodeError) as error:
        raise AuthorityError(f"cannot parse {label}: {error}") from error


def version_from_tag(tag: str, label: str) -> tuple[int, int, int]:
    match = STRICT_TAG.fullmatch(tag)
    if not match:
        raise AuthorityError(f"{label} is not a strict vMAJOR.MINOR.PATCH tag: {tag!r}")
    return tuple(int(part) for part in match.groups())  # type: ignore[return-value]


def git(repo: Path, *arguments: str) -> str:
    try:
        result = subprocess.run(
            ["git", "-C", os.fspath(repo), *arguments],
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
    except (OSError, subprocess.CalledProcessError) as error:
        raise AuthorityError(f"git authority lookup failed: {' '.join(arguments)}") from error
    return result.stdout.strip()


def release_pages(value: Any) -> list[Any]:
    if not isinstance(value, list):
        raise AuthorityError("GitHub releases authority must be a JSON array")
    if value and all(isinstance(page, list) for page in value):
        return [release for page in value for release in page]
    if any(isinstance(page, list) for page in value):
        raise AuthorityError("GitHub releases authority has inconsistent pagination")
    return value


def digest(path: Path) -> str:
    hasher = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            hasher.update(chunk)
    return hasher.hexdigest()


def validate_equal_release_assets(release: dict[str, Any], release_dir: Path) -> None:
    if not release_dir.is_dir() or release_dir.is_symlink():
        raise AuthorityError("publication release directory is missing or unsafe")
    local: dict[str, Path] = {}
    for path in release_dir.iterdir():
        metadata = path.lstat()
        if not stat.S_ISREG(metadata.st_mode) or path.is_symlink():
            raise AuthorityError(f"publication release entry is unsafe: {path.name}")
        local[path.name] = path
    assets = release.get("assets")
    if not isinstance(assets, list):
        raise AuthorityError("equal GitHub release is missing its asset authority")
    remote: dict[str, tuple[int, str]] = {}
    for asset in assets:
        if not isinstance(asset, dict):
            raise AuthorityError("GitHub release asset authority is not an object")
        name, size, remote_digest = asset.get("name"), asset.get("size"), asset.get("digest")
        if (
            not isinstance(name, str)
            or not name
            or "/" in name
            or "\\" in name
            or name in remote
            or type(size) is not int
            or size < 0
            or not isinstance(remote_digest, str)
            or not re.fullmatch(r"sha256:[0-9a-f]{64}", remote_digest)
        ):
            raise AuthorityError("GitHub release contains malformed or duplicate asset authority")
        remote[name] = (size, remote_digest.removeprefix("sha256:"))
    if set(remote) != set(local):
        raise AuthorityError("equal GitHub release asset set differs from the candidate")
    for name, (size, expected_digest) in remote.items():
        path = local[name]
        if path.stat().st_size != size or digest(path) != expected_digest:
            raise AuthorityError(f"equal GitHub release asset bytes differ for {name}")


def validate(args: argparse.Namespace) -> dict[str, Any]:
    repo = Path(args.repo).resolve()
    candidate_version = version_from_tag(args.candidate_tag, "candidate tag")
    if not FULL_SHA.fullmatch(args.candidate_commit):
        raise AuthorityError("candidate commit must be a full lowercase Git SHA")
    if git(repo, "rev-parse", "--is-inside-work-tree") != "true":
        raise AuthorityError("release repository is not a Git worktree")
    tag_commit = git(repo, "rev-parse", f"refs/tags/{args.candidate_tag}^{{commit}}")
    if tag_commit != args.candidate_commit:
        raise AuthorityError("candidate tag does not resolve to the candidate commit")

    prior_tags = 0
    for tag in git(repo, "tag", "--list").splitlines():
        match = STRICT_TAG.fullmatch(tag)
        if not match or tag == args.candidate_tag:
            continue
        prior_tags += 1
        other = tuple(int(part) for part in match.groups())
        if other >= candidate_version:
            raise AuthorityError(
                f"candidate {args.candidate_tag} is not newer than Git tag {tag}"
            )

    releases = release_pages(read_json(Path(args.github_releases), "GitHub releases authority"))
    published_count = 0
    equal_release: dict[str, Any] | None = None
    published_tags: set[str] = set()
    for index, release in enumerate(releases):
        if not isinstance(release, dict):
            raise AuthorityError(f"GitHub release {index} is not an object")
        draft = release.get("draft")
        if type(draft) is not bool:
            raise AuthorityError(f"GitHub release {index} has invalid draft state")
        if draft:
            continue
        published_count += 1
        prerelease = release.get("prerelease")
        target = release.get("target_commitish")
        published_at = release.get("published_at")
        assets = release.get("assets")
        if type(prerelease) is not bool or not isinstance(target, str) or not target:
            raise AuthorityError(f"published GitHub release {index} has invalid identity fields")
        if not isinstance(published_at, str):
            raise AuthorityError(f"published GitHub release {index} has no publication timestamp")
        try:
            datetime.datetime.strptime(published_at, "%Y-%m-%dT%H:%M:%SZ")
        except ValueError as error:
            raise AuthorityError(
                f"published GitHub release {index} has an invalid publication timestamp"
            ) from error
        if not isinstance(assets, list):
            raise AuthorityError(f"published GitHub release {index} has no asset authority")
        tag = release.get("tag_name")
        if not isinstance(tag, str):
            raise AuthorityError(f"published GitHub release {index} has no tag")
        version = version_from_tag(tag, f"published GitHub release {index} tag")
        if tag in published_tags:
            raise AuthorityError(f"published GitHub release tag is duplicated: {tag}")
        published_tags.add(tag)
        if version > candidate_version:
            raise AuthorityError(
                f"candidate {args.candidate_tag} would roll back published GitHub release {tag}"
            )
        if version == candidate_version:
            if tag != args.candidate_tag or equal_release is not None:
                raise AuthorityError("GitHub release authority has an ambiguous candidate version")
            target = release.get("target_commitish")
            if target != args.candidate_commit:
                raise AuthorityError("equal GitHub release targets a different candidate commit")
            equal_release = release

    if args.phase == "publication" and equal_release is not None:
        if not args.release_dir:
            raise AuthorityError("publication rerun requires the exact local release asset set")
        validate_equal_release_assets(equal_release, Path(args.release_dir))

    if bool(args.r2_latest) == bool(args.r2_latest_absent):
        raise AuthorityError("provide exactly one R2 latest authority state")
    r2_state = "absent"
    if args.r2_latest_absent:
        if prior_tags or published_count:
            raise AuthorityError("R2 latest is absent even though prior release authorities exist")
    else:
        r2_path = Path(args.r2_latest)
        manifest = read_json(r2_path, "R2 latest version manifest")
        if not isinstance(manifest, dict):
            raise AuthorityError("R2 latest version manifest must be an object")
        version_text, tag, commit = (
            manifest.get("version"), manifest.get("tag"), manifest.get("commit")
        )
        schema_version = manifest.get("schema_version")
        published = manifest.get("published")
        artifacts = manifest.get("artifacts")
        channel = manifest.get("channel")
        if type(schema_version) is not int or not 0 <= schema_version <= 4:
            raise AuthorityError("R2 latest has an unsupported schema version")
        if not isinstance(published, str):
            raise AuthorityError("R2 latest has no publication date")
        try:
            datetime.datetime.strptime(published, "%Y-%m-%d")
        except ValueError as error:
            raise AuthorityError("R2 latest has an invalid publication date") from error
        if not isinstance(artifacts, dict):
            raise AuthorityError("R2 latest has no artifact authority")
        if channel not in ("evaluation", "production"):
            raise AuthorityError("R2 latest has an invalid channel")
        if not isinstance(version_text, str) or not re.fullmatch(
            r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)", version_text
        ):
            raise AuthorityError("R2 latest has an invalid strict version")
        if tag != "v" + version_text:
            raise AuthorityError("R2 latest tag does not match its version")
        if not isinstance(commit, str) or not FULL_SHA.fullmatch(commit):
            raise AuthorityError("R2 latest has an invalid commit")
        version = tuple(int(part) for part in version_text.split("."))
        if version > candidate_version:
            raise AuthorityError(
                f"candidate {args.candidate_tag} would roll back R2 latest {tag}"
            )
        if version == candidate_version:
            if tag != args.candidate_tag or commit != args.candidate_commit:
                raise AuthorityError("equal R2 latest belongs to a different release identity")
            r2_state = "equal"
            if args.phase == "publication":
                if not args.candidate_manifest:
                    raise AuthorityError("publication rerun requires the local candidate manifest")
                candidate_manifest = Path(args.candidate_manifest)
                # Parse it strictly before comparing the byte-stable commit marker.
                read_json(candidate_manifest, "candidate version manifest")
                if r2_path.read_bytes() != candidate_manifest.read_bytes():
                    raise AuthorityError(
                        "equal R2 latest differs from the candidate tag, commit, or digests"
                    )
        else:
            r2_state = "older"

    return {
        "candidate_tag": args.candidate_tag,
        "candidate_commit": args.candidate_commit,
        "phase": args.phase,
        "published_release_count": published_count,
        "strict_prior_tag_count": prior_tags,
        "github_equal_release": equal_release is not None,
        "r2_latest_state": r2_state,
    }


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument("--candidate-tag", required=True)
    parser.add_argument("--candidate-commit", required=True)
    parser.add_argument("--repo", default=".")
    parser.add_argument("--github-releases", required=True)
    r2 = parser.add_mutually_exclusive_group(required=True)
    r2.add_argument("--r2-latest")
    r2.add_argument("--r2-latest-absent", action="store_true")
    parser.add_argument("--phase", choices=("candidate", "publication"), required=True)
    parser.add_argument("--candidate-manifest")
    parser.add_argument("--release-dir")
    return parser.parse_args(argv)


def main(argv: list[str]) -> int:
    try:
        summary = validate(parse_args(argv))
    except AuthorityError as error:
        print(f"release authority validation: {error}", file=sys.stderr)
        return 1
    print(json.dumps(summary, sort_keys=True, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
