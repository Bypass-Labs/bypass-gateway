#!/usr/bin/env python3
"""Validate macOS qualification evidence against the exact release package.

The native smoke journey and public release are deliberately different
assurance levels. This validator can bind a local diagnostic or immutable
notarized candidate to its deterministic evidence, but only
aggregate-qualification.py may combine independent Safari, production,
prior-upgrade, and native lab-matrix evidence into release assurance.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import stat
import sys
import zipfile
from pathlib import Path


SHA256_PATTERN = re.compile(r"^[0-9a-f]{64}$")
VERSION_PATTERN = re.compile(r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$")
COMMIT_PATTERN = re.compile(r"^[0-9a-f]{40}$")
QUALIFICATION_FLAGS = (
    "native_mock_qualified",
    "production_enrollment",
    "safari_verified",
    "prior_version_upgrade_verified",
    "full_parity_qualified",
)
EXTENSION_FILENAME = "wcf-sensor-chrome.zip"
EXTENSION_SUMMARY_FIELDS = {
    "ok",
    "qualification_contract",
    "extension_install_mode",
    "profile_count",
    "case_count",
    "application_policy_phases",
    "telemetry_verified",
    "evidence_proof_verified",
    "refresh_verified",
    "cleanup_verified",
    "extension_usage_events",
    "sensor_events",
    "profiles",
}
EXTENSION_PACKAGE_FIELDS = {
    "ok",
    "archive_sha256",
    "entries",
    "expanded_bytes",
    "name",
    "version",
}
EXTENSION_SANITIZATION_FIELDS = {
    "ok",
    "app_id_absent",
    "gateway_url_replaced_by_match_witness",
    "json_files_sanitized",
    "identity_fields_replaced",
}


class QualificationError(ValueError):
    """Raised when evidence does not satisfy the requested assurance level."""


def regular_file(path: Path, label: str) -> os.stat_result:
    try:
        metadata = path.lstat()
    except OSError as error:
        raise QualificationError(f"{label} is unavailable: {path}: {error}") from error
    if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISREG(metadata.st_mode):
        raise QualificationError(f"{label} must be a regular non-symlink file: {path}")
    return metadata


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        while chunk := stream.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def read_json_object(
    path: Path, label: str, *, maximum_bytes: int = 64 * 1024
) -> dict[str, object]:
    metadata = regular_file(path, label)
    if metadata.st_size > maximum_bytes:
        raise QualificationError(f"{label} exceeds {maximum_bytes} bytes")
    try:
        with path.open("r", encoding="utf-8") as stream:
            def reject_duplicate_fields(pairs: list[tuple[str, object]]) -> dict[str, object]:
                result_object: dict[str, object] = {}
                for key, value in pairs:
                    if key in result_object:
                        raise QualificationError(
                            f"{label} contains duplicate field {key!r}"
                        )
                    result_object[key] = value
                return result_object

            result = json.load(
                stream,
                object_pairs_hook=reject_duplicate_fields,
                parse_constant=lambda value: (_ for _ in ()).throw(
                    QualificationError(
                        f"{label} contains invalid constant {value!r}"
                    )
                ),
            )
    except (OSError, UnicodeError, json.JSONDecodeError) as error:
        raise QualificationError(f"{label} is invalid JSON: {error}") from error
    if not isinstance(result, dict):
        raise QualificationError(f"{label} must be a JSON object")
    return result


def read_result(path: Path) -> dict[str, object]:
    return read_json_object(path, "qualification result")


def require_exact(result: dict[str, object], field: str, expected: object) -> None:
    actual = result.get(field)
    if type(actual) is not type(expected) or actual != expected:  # bool is an int subclass.
        raise QualificationError(f"{field}={actual!r}, expected {expected!r}")


def require_exact_fields(
    result: dict[str, object], expected: set[str], label: str
) -> None:
    actual = set(result)
    if actual != expected:
        raise QualificationError(
            f"{label} fields differ: missing={sorted(expected - actual)!r}, "
            f"unexpected={sorted(actual - expected)!r}"
        )


def validate_extension_archive(
    path: Path, expected_version: str
) -> tuple[Path, str, int, int]:
    metadata = regular_file(path, "Chrome extension ZIP")
    if path.name != EXTENSION_FILENAME:
        raise QualificationError(
            f"Chrome extension filename is {path.name!r}, expected {EXTENSION_FILENAME!r}"
        )
    if metadata.st_size > 64 << 20:
        raise QualificationError("Chrome extension ZIP exceeds 64 MiB")
    extension = path.resolve(strict=True)
    expanded_size = 0
    try:
        with zipfile.ZipFile(extension) as bundle:
            infos = bundle.infolist()
            if not infos or len(infos) > 4096:
                raise QualificationError("Chrome extension ZIP entry count is invalid")
            seen: set[str] = set()
            manifest_info: zipfile.ZipInfo | None = None
            for info in infos:
                name = info.filename.rstrip("/")
                parts = name.split("/") if name else []
                mode = (info.external_attr >> 16) & 0o170000
                if (
                    not name
                    or info.filename.startswith("/")
                    or "\\" in info.filename
                    or any(part in {"", ".", ".."} for part in parts)
                    or mode not in {0, stat.S_IFREG, stat.S_IFDIR}
                ):
                    raise QualificationError(
                        f"Chrome extension ZIP contains unsafe entry {info.filename!r}"
                    )
                if name in seen:
                    raise QualificationError(
                        f"Chrome extension ZIP contains duplicate entry {name!r}"
                    )
                seen.add(name)
                if info.flag_bits & 0x1:
                    raise QualificationError(
                        f"Chrome extension ZIP contains encrypted entry {name!r}"
                    )
                if info.file_size > 16 << 20:
                    raise QualificationError(
                        f"Chrome extension ZIP entry is oversized: {name!r}"
                    )
                expanded_size += info.file_size
                if expanded_size > 64 << 20:
                    raise QualificationError("Chrome extension ZIP expands beyond 64 MiB")
                if name == "manifest.json":
                    manifest_info = info
            if (
                manifest_info is None
                or manifest_info.is_dir()
                or not any(name.startswith("dist/") for name in seen)
                or not any(name.startswith("icons/") for name in seen)
            ):
                raise QualificationError("Chrome extension ZIP is not release-shaped")
            if manifest_info.file_size > 64 * 1024:
                raise QualificationError("Chrome extension manifest exceeds 64 KiB")
            raw_manifest = bundle.read(manifest_info)
    except (OSError, RuntimeError, zipfile.BadZipFile) as error:
        raise QualificationError(f"Chrome extension ZIP is invalid: {error}") from error

    try:
        def reject_duplicate_manifest_fields(
            pairs: list[tuple[str, object]],
        ) -> dict[str, object]:
            manifest_object: dict[str, object] = {}
            for key, value in pairs:
                if key in manifest_object:
                    raise QualificationError(
                        f"Chrome extension manifest contains duplicate field {key!r}"
                    )
                manifest_object[key] = value
            return manifest_object

        manifest = json.loads(
            raw_manifest.decode("utf-8"),
            object_pairs_hook=reject_duplicate_manifest_fields,
            parse_constant=lambda value: (_ for _ in ()).throw(
                QualificationError(
                    f"Chrome extension manifest contains invalid constant {value!r}"
                )
            ),
        )
    except (UnicodeError, json.JSONDecodeError) as error:
        raise QualificationError(f"Chrome extension manifest is invalid JSON: {error}") from error
    if not isinstance(manifest, dict):
        raise QualificationError("Chrome extension manifest must be a JSON object")
    for field, expected in (
        ("manifest_version", 3),
        ("name", "Bypass Gateway Sensor"),
        ("version", expected_version),
    ):
        actual = manifest.get(field)
        if type(actual) is not type(expected) or actual != expected:
            raise QualificationError(
                f"Chrome extension manifest {field}={actual!r}, expected {expected!r}"
            )
    return extension, sha256_file(extension), len(infos), expanded_size


def validate_extension_evidence(
    evidence_dir: Path,
    *,
    extension_digest: str,
    extension_entries: int,
    extension_expanded_bytes: int,
    expected_version: str,
) -> None:
    input_dir = evidence_dir / "chrome-extension"
    try:
        metadata = input_dir.lstat()
    except OSError as error:
        raise QualificationError(
            f"Chrome extension evidence directory is unavailable: {input_dir}: {error}"
        ) from error
    if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISDIR(metadata.st_mode):
        raise QualificationError(
            "Chrome extension evidence directory must be a real non-symlink directory"
        )
    extension_evidence = input_dir.resolve(strict=True)
    if extension_evidence.parent != evidence_dir:
        raise QualificationError("Chrome extension evidence escaped its parent directory")

    package = read_json_object(
        extension_evidence / "extension-package.json", "extension package evidence"
    )
    require_exact_fields(package, EXTENSION_PACKAGE_FIELDS, "extension package evidence")
    for field, expected in (
        ("ok", True),
        ("archive_sha256", extension_digest),
        ("entries", extension_entries),
        ("expanded_bytes", extension_expanded_bytes),
        ("name", "Bypass Gateway Sensor"),
        ("version", expected_version),
    ):
        require_exact(package, field, expected)

    summary = read_json_object(
        extension_evidence / "macos-extension-summary.json",
        "Chrome extension summary",
    )
    require_exact_fields(summary, EXTENSION_SUMMARY_FIELDS, "Chrome extension summary")
    for field, expected in (
        ("ok", True),
        ("qualification_contract", "extension_full_rule_parity_v2"),
        ("extension_install_mode", "macos-ui"),
        ("profile_count", 2),
        ("case_count", 242),
        (
            "application_policy_phases",
            ["monitor", "denylist", "allowlist", "rule-controls"],
        ),
        ("telemetry_verified", True),
        ("evidence_proof_verified", True),
        ("refresh_verified", True),
        ("cleanup_verified", True),
        ("extension_usage_events", 170),
        ("sensor_events", 384),
    ):
        require_exact(summary, field, expected)
    profiles = summary.get("profiles")
    if not isinstance(profiles, list) or len(profiles) != 2:
        raise QualificationError("Chrome extension summary must contain two profiles")
    device_ids: set[str] = set()
    for number, profile in enumerate(profiles, 1):
        if not isinstance(profile, dict) or set(profile) != {
            "profile",
            "device_id",
            "cases",
            "application_policy_phases",
            "restart_ok",
        }:
            raise QualificationError(
                f"Chrome extension profile {number} has an invalid schema"
            )
        for field, expected in (
            ("profile", number),
            ("cases", 121),
            (
                "application_policy_phases",
                ["monitor", "denylist", "allowlist", "rule-controls"],
            ),
            ("restart_ok", True),
        ):
            actual = profile.get(field)
            if type(actual) is not type(expected) or actual != expected:
                raise QualificationError(
                    f"Chrome extension profile {number} {field}={actual!r}, "
                    f"expected {expected!r}"
                )
        device_id = profile.get("device_id")
        if (
            not isinstance(device_id, str)
            or not re.fullmatch(r"ext-[A-Za-z0-9._-]{1,120}", device_id)
            or device_id in device_ids
        ):
            raise QualificationError(
                f"Chrome extension profile {number} has an invalid device identity"
            )
        device_ids.add(device_id)

    sanitization = read_json_object(
        extension_evidence / "retained-evidence-sanitization.json",
        "extension evidence sanitization record",
    )
    require_exact_fields(
        sanitization,
        EXTENSION_SANITIZATION_FIELDS,
        "extension evidence sanitization record",
    )
    for field in (
        "ok",
        "app_id_absent",
        "gateway_url_replaced_by_match_witness",
    ):
        require_exact(sanitization, field, True)
    for field in ("json_files_sanitized", "identity_fields_replaced"):
        value = sanitization.get(field)
        if type(value) is not int or value < 1:
            raise QualificationError(
                f"extension evidence sanitization record {field} must be positive"
            )


def read_recorded_package_digest(path: Path, package_name: str) -> str:
    metadata = regular_file(path, "recorded package checksum")
    if metadata.st_size > 4096:
        raise QualificationError("recorded package checksum exceeds 4 KiB")
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeError) as error:
        raise QualificationError(f"recorded package checksum is unreadable: {error}") from error
    if len(lines) != 1:
        raise QualificationError("recorded package checksum must contain exactly one line")
    fields = lines[0].split()
    if len(fields) != 2:
        raise QualificationError("recorded package checksum has an invalid format")
    digest = fields[0].lower()
    recorded_name = os.path.basename(fields[1].lstrip("*"))
    if not SHA256_PATTERN.fullmatch(digest):
        raise QualificationError("recorded package checksum is not SHA-256")
    if recorded_name != package_name:
        raise QualificationError(
            f"recorded package filename is {recorded_name!r}, expected {package_name!r}"
        )
    return digest


def validate(args: argparse.Namespace) -> dict[str, object]:
    package_input = Path(args.package)
    regular_file(package_input, "macOS package")
    package = package_input.resolve(strict=True)
    evidence_input = Path(args.evidence_dir)
    try:
        evidence_metadata = evidence_input.lstat()
    except OSError as error:
        raise QualificationError(
            f"evidence directory is unavailable: {evidence_input}: {error}"
        ) from error
    if stat.S_ISLNK(evidence_metadata.st_mode) or not stat.S_ISDIR(evidence_metadata.st_mode):
        raise QualificationError(
            f"evidence directory must be a real non-symlink directory: {evidence_input}"
        )
    evidence_dir = evidence_input.resolve(strict=True)

    if not VERSION_PATTERN.fullmatch(args.expected_version):
        raise QualificationError("expected version must be strict X.Y.Z")
    if not VERSION_PATTERN.fullmatch(args.expected_extension_version):
        raise QualificationError("expected extension version must be strict X.Y.Z")
    expected_build = args.expected_build.lower()
    source_commit = args.source_commit.lower()
    if not COMMIT_PATTERN.fullmatch(expected_build):
        raise QualificationError("expected build must be a full lowercase Git commit")
    if not COMMIT_PATTERN.fullmatch(source_commit):
        raise QualificationError("source commit must be a full lowercase Git commit")
    if expected_build != source_commit:
        raise QualificationError("expected build and source commit must identify the same commit")

    result = read_result(evidence_dir / "result.json")
    require_exact(result, "ok", True)
    require_exact(result, "expected_version", args.expected_version)
    require_exact(result, "expected_build", expected_build)
    require_exact(result, "source_commit", source_commit)

    extension, extension_digest, extension_entries, extension_expanded_bytes = (
        validate_extension_archive(
            Path(args.extension_zip), args.expected_extension_version
        )
    )
    require_exact(
        result,
        "qualification_contract",
        "macos_desktop_package_native_mock_v2",
    )
    for field, expected in (
        ("custom_rule_classes", 7),
        ("extension_zip_sha256", extension_digest),
        ("extension_version", args.expected_extension_version),
        ("chrome_extension_full_rule_parity", True),
        ("chrome_extension_install_mode", "macos-ui"),
        ("chrome_extension_profiles", 2),
        ("chrome_extension_policy_cases", 242),
        ("chrome_extension_usage_events", 170),
        ("chrome_extension_sensor_events", 384),
        ("chrome_extension_restart_verified", True),
        ("operator_openai_access_protected", True),
        ("operator_proxy_environment_protected", True),
        ("operator_proxy_environment_probe_count", 2),
        ("watchdog_verified", True),
        ("watchdog_lifecycles_verified", 2),
        ("max_unsafe_interval", 0),
    ):
        require_exact(result, field, expected)
    validate_extension_evidence(
        evidence_dir,
        extension_digest=extension_digest,
        extension_entries=extension_entries,
        extension_expanded_bytes=extension_expanded_bytes,
        expected_version=args.expected_extension_version,
    )

    package_digest = sha256_file(package)
    require_exact(result, "package_sha256", package_digest)
    recorded_digest = read_recorded_package_digest(
        evidence_dir / "package.sha256", package.name
    )
    if recorded_digest != package_digest:
        raise QualificationError(
            "recorded package checksum does not match the exact package under validation"
        )

    for field in QUALIFICATION_FLAGS:
        if type(result.get(field)) is not bool:
            raise QualificationError(f"{field} must be an explicit JSON boolean")

    require_exact(result, "native_mock_qualified", True)
    if args.level not in ("native", "candidate"):
        raise QualificationError(
            "release assurance must be produced by aggregate-qualification.py"
        )
    for field in QUALIFICATION_FLAGS[1:]:
        require_exact(result, field, False)
    expected_trust = (
        "local_adhoc" if args.level == "native" else "developer_id_notarized"
    )
    require_exact(result, "package_trust", expected_trust)

    # Emit only the bounded, non-secret fields suitable for retention or public
    # release.  Do not copy arbitrary smoke-result keys into the attestation.
    return {
        "schema_version": 2,
        "attestation_type": "native",
        "qualification_contract": "macos_desktop_package_native_attestation_v2",
        "qualified": True,
        "qualification_level": args.level,
        "package_filename": package.name,
        "package_sha256": package_digest,
        "source_commit": source_commit,
        "version": args.expected_version,
        "build": expected_build,
        "package_trust": result["package_trust"],
        "extension_filename": extension.name,
        "extension_zip_sha256": extension_digest,
        "extension_version": args.expected_extension_version,
        "custom_rule_classes": 7,
        "chrome_extension_full_rule_parity": True,
        "chrome_extension_install_mode": "macos-ui",
        "chrome_extension_profiles": 2,
        "chrome_extension_policy_cases": 242,
        "chrome_extension_usage_events": 170,
        "chrome_extension_sensor_events": 384,
        "chrome_extension_restart_verified": True,
        "operator_openai_access_protected": True,
        "watchdog_verified": True,
        **{field: result[field] for field in QUALIFICATION_FLAGS},
    }


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument("--evidence-dir", required=True)
    parser.add_argument("--package", required=True)
    parser.add_argument("--extension-zip", required=True)
    parser.add_argument("--expected-version", required=True)
    parser.add_argument("--expected-extension-version", required=True)
    parser.add_argument("--expected-build", required=True)
    parser.add_argument("--source-commit", required=True)
    parser.add_argument(
        "--level", choices=("native", "candidate"), required=True
    )
    parser.add_argument("--write-attestation")
    return parser.parse_args(argv)


def main(argv: list[str]) -> int:
    args = parse_args(argv)
    try:
        attestation = validate(args)
        encoded = json.dumps(attestation, indent=2, sort_keys=True) + "\n"
        if args.write_attestation:
            output = Path(args.write_attestation)
            if output.exists() or output.is_symlink():
                raise QualificationError(f"refuse to overwrite attestation: {output}")
            output.parent.mkdir(parents=False, exist_ok=True)
            with output.open("x", encoding="utf-8") as stream:
                stream.write(encoded)
            output.chmod(0o644)
        sys.stdout.write(encoded)
        return 0
    except (OSError, QualificationError) as error:
        print(f"macOS qualification evidence rejected: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
