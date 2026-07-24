#!/usr/bin/env python3
"""Validate immutable provenance for an ad-hoc signed macOS alpha candidate."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import stat
import sys
from pathlib import Path


COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")
VERSION_RE = re.compile(r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$")
EXPECTED_FIELDS = {
    "schema_version",
    "candidate_run_id",
    "candidate_run_attempt",
    "source_commit",
    "version",
    "build",
    "package_filename",
    "package_sha256",
    "package_trust",
    "distribution",
    "notarized",
    "gatekeeper",
}


class ProvenanceError(ValueError):
    """Raised when alpha candidate provenance is incomplete or inconsistent."""


def regular_file(path: Path, label: str) -> os.stat_result:
    try:
        metadata = path.lstat()
    except OSError as error:
        raise ProvenanceError(f"{label} is unavailable: {path}: {error}") from error
    if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISREG(metadata.st_mode):
        raise ProvenanceError(f"{label} must be a regular non-symlink file: {path}")
    return metadata


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        while chunk := stream.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def read_json(path: Path) -> dict[str, object]:
    metadata = regular_file(path, "alpha candidate provenance")
    if metadata.st_size > 32 * 1024:
        raise ProvenanceError("alpha candidate provenance exceeds 32 KiB")

    def reject_duplicates(pairs: list[tuple[str, object]]) -> dict[str, object]:
        result: dict[str, object] = {}
        for key, value in pairs:
            if key in result:
                raise ProvenanceError(
                    f"alpha candidate provenance duplicates field {key!r}"
                )
            result[key] = value
        return result

    try:
        with path.open("r", encoding="utf-8") as stream:
            result = json.load(
                stream,
                object_pairs_hook=reject_duplicates,
                parse_constant=lambda value: (_ for _ in ()).throw(
                    ProvenanceError(
                        f"alpha candidate provenance contains {value!r}"
                    )
                ),
            )
    except (OSError, UnicodeError, json.JSONDecodeError) as error:
        raise ProvenanceError(
            f"alpha candidate provenance is invalid JSON: {error}"
        ) from error
    if not isinstance(result, dict):
        raise ProvenanceError("alpha candidate provenance must be a JSON object")
    missing = EXPECTED_FIELDS - result.keys()
    unexpected = result.keys() - EXPECTED_FIELDS
    if missing or unexpected:
        raise ProvenanceError(
            f"alpha candidate provenance fields differ: missing={sorted(missing)}, "
            f"unexpected={sorted(unexpected)}"
        )
    return result


def require_exact(result: dict[str, object], field: str, expected: object) -> None:
    actual = result[field]
    if type(actual) is not type(expected) or actual != expected:
        raise ProvenanceError(f"{field}={actual!r}, expected {expected!r}")


def validate(args: argparse.Namespace) -> dict[str, object]:
    package = Path(args.package)
    regular_file(package, "alpha candidate package")
    provenance = read_json(Path(args.provenance))

    if not isinstance(args.expected_run_id, int) or args.expected_run_id <= 0:
        raise ProvenanceError("expected candidate run ID must be positive")
    if (
        not isinstance(args.expected_run_attempt, int)
        or args.expected_run_attempt <= 0
    ):
        raise ProvenanceError("expected candidate run attempt must be positive")
    if not COMMIT_RE.fullmatch(args.expected_source):
        raise ProvenanceError("expected source must be a full lowercase Git commit")
    if not VERSION_RE.fullmatch(args.expected_version):
        raise ProvenanceError("expected version must be strict X.Y.Z")

    package_sha256 = sha256_file(package)
    expected = {
        "schema_version": 1,
        "candidate_run_id": args.expected_run_id,
        "candidate_run_attempt": args.expected_run_attempt,
        "source_commit": args.expected_source,
        "version": args.expected_version,
        "build": args.expected_source,
        "package_filename": package.name,
        "package_sha256": package_sha256,
        "package_trust": "local_adhoc",
        "distribution": "alpha",
        "notarized": False,
        "gatekeeper": "manual_override_required",
    }
    for field, value in expected.items():
        require_exact(provenance, field, value)
    return expected


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument("--provenance", required=True)
    parser.add_argument("--package", required=True)
    parser.add_argument("--expected-run-id", type=int, required=True)
    parser.add_argument("--expected-run-attempt", type=int, required=True)
    parser.add_argument("--expected-source", required=True)
    parser.add_argument("--expected-version", required=True)
    parser.add_argument("--write-validated")
    return parser.parse_args(argv)


def main(argv: list[str]) -> int:
    args = parse_args(argv)
    try:
        validated = validate(args)
        encoded = json.dumps(validated, indent=2, sort_keys=True) + "\n"
        if args.write_validated:
            output = Path(args.write_validated)
            if output.exists() or output.is_symlink():
                raise ProvenanceError(
                    f"refuse to overwrite validated provenance: {output}"
                )
            with output.open("x", encoding="utf-8") as stream:
                stream.write(encoded)
            output.chmod(0o644)
        sys.stdout.write(encoded)
        return 0
    except (OSError, ProvenanceError) as error:
        print(f"macOS alpha candidate provenance rejected: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
