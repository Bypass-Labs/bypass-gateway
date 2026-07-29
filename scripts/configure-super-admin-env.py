#!/usr/bin/env python3
"""Atomically merge GitHub-held super-admin values into the private demo env."""

from __future__ import annotations

import os
import re
import stat
import sys
import tempfile
from pathlib import Path


SOURCE_NAMES = {
    "AIFW_SUPER_ADMIN_EMAIL": "AIFW_DEPLOY_SUPER_ADMIN_EMAIL",
    "AIFW_SUPER_ADMIN_PASSWORD_BCRYPT": "AIFW_DEPLOY_SUPER_ADMIN_PASSWORD_BCRYPT",
    "AIFW_SUPER_ADMIN_SESSION_SECRET": "AIFW_DEPLOY_SUPER_ADMIN_SESSION_SECRET",
    "AIFW_SUPER_ADMIN_RECOVERY_DAYS": "AIFW_DEPLOY_SUPER_ADMIN_RECOVERY_DAYS",
}
REQUIRED_SOURCES = tuple(name for key, name in SOURCE_NAMES.items() if key != "AIFW_SUPER_ADMIN_RECOVERY_DAYS")
MANAGED_KEYS = frozenset((*SOURCE_NAMES, "AIFW_SUPER_ADMIN_ALLOW_INSECURE_LOOPBACK"))
ASSIGNMENT = re.compile(r"^[ \t]*(?:export[ \t]+)?([A-Za-z_][A-Za-z0-9_]*)[ \t]*=")
BCRYPT = re.compile(r"^\$2[aby]\$(\d\d)\$[./A-Za-z0-9]{53}$")
HEX_32_BYTES = re.compile(r"^[0-9a-fA-F]{64}$")


class ConfigurationError(RuntimeError):
    pass


def source_values(required: bool = False) -> dict[str, str]:
    values = {name: os.environ.get(name, "") for name in SOURCE_NAMES.values()}
    present = [name for name in REQUIRED_SOURCES if values[name] != ""]
    if not present:
        if any(values[name] != "" for name in values):
            raise ConfigurationError("partial production super-admin configuration")
        if required:
            raise ConfigurationError("production super-admin email, password hash, and session secret are required")
        return {}
    if len(present) != len(REQUIRED_SOURCES):
        raise ConfigurationError("production super-admin email, password hash, and session secret must be set together")
    return values


def validate(values: dict[str, str]) -> dict[str, str]:
    if not values:
        return {}
    for name, value in values.items():
        if "\x00" in value or "\n" in value or "\r" in value:
            raise ConfigurationError(f"{name} contains a forbidden control character")

    source_email = values["AIFW_DEPLOY_SUPER_ADMIN_EMAIL"]
    email = source_email.strip()
    if email != source_email or len(email) > 320:
        raise ConfigurationError("production super-admin email has invalid surrounding whitespace or length")
    local, separator, domain = email.rpartition("@")
    if separator == "" or not local or "." not in domain or domain.startswith(".") or domain.endswith("."):
        raise ConfigurationError("production super-admin email is invalid")

    password_hash = values["AIFW_DEPLOY_SUPER_ADMIN_PASSWORD_BCRYPT"]
    match = BCRYPT.fullmatch(password_hash)
    if match is None or int(match.group(1)) < 12:
        raise ConfigurationError("production super-admin password must be a bcrypt hash with cost 12 or higher")

    session_secret = values["AIFW_DEPLOY_SUPER_ADMIN_SESSION_SECRET"]
    if HEX_32_BYTES.fullmatch(session_secret) is None:
        raise ConfigurationError("production super-admin session secret must be exactly 32 hex-encoded bytes")

    raw_recovery_days = values["AIFW_DEPLOY_SUPER_ADMIN_RECOVERY_DAYS"] or "30"
    try:
        recovery_days = int(raw_recovery_days, 10)
    except ValueError as exc:
        raise ConfigurationError("production super-admin recovery days must be an integer") from exc
    if not 1 <= recovery_days <= 90 or str(recovery_days) != raw_recovery_days:
        raise ConfigurationError("production super-admin recovery days must be canonical and between 1 and 90")

    return {
        "AIFW_SUPER_ADMIN_EMAIL": email.lower(),
        "AIFW_SUPER_ADMIN_PASSWORD_BCRYPT": password_hash,
        "AIFW_SUPER_ADMIN_SESSION_SECRET": session_secret.lower(),
        "AIFW_SUPER_ADMIN_RECOVERY_DAYS": str(recovery_days),
    }


def read_private_regular_file(path: Path) -> tuple[str, int]:
    try:
        descriptor = os.open(
            path,
            os.O_RDONLY
            | getattr(os, "O_CLOEXEC", 0)
            | getattr(os, "O_NOFOLLOW", 0),
        )
    except FileNotFoundError as exc:
        raise ConfigurationError(f"{path} does not exist") from exc
    except OSError as exc:
        raise ConfigurationError(f"{path} cannot be opened safely: {exc.strerror}") from exc
    try:
        metadata = os.fstat(descriptor)
        if not stat.S_ISREG(metadata.st_mode):
            raise ConfigurationError(f"{path} must be a regular, non-symlink file")
        if metadata.st_mode & 0o077:
            raise ConfigurationError(f"{path} must not be accessible to group or other users")
        with os.fdopen(descriptor, encoding="utf-8") as stream:
            descriptor = -1
            return stream.read(), metadata.st_uid
    finally:
        if descriptor >= 0:
            os.close(descriptor)


def merge(contents: str, values: dict[str, str]) -> str:
    retained: list[str] = []
    for line in contents.splitlines():
        match = ASSIGNMENT.match(line)
        if match is not None and match.group(1) in MANAGED_KEYS:
            continue
        retained.append(line)
    while retained and retained[-1] == "":
        retained.pop()
    if retained:
        retained.append("")
    retained.append("# Production super-admin values managed by the deploy workflow.")
    retained.extend(f"{key}={value}" for key, value in values.items())
    return "\n".join(retained) + "\n"


def atomic_write(path: Path, contents: str, expected_uid: int) -> None:
    descriptor, temporary_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    temporary = Path(temporary_name)
    try:
        os.fchmod(descriptor, 0o600)
        with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as stream:
            stream.write(contents)
            stream.flush()
            os.fsync(stream.fileno())
        if temporary.lstat().st_uid != expected_uid:
            raise ConfigurationError("temporary environment file owner differs from destination owner")
        os.replace(temporary, path)
        directory = os.open(path.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass


def main() -> int:
    check_required = len(sys.argv) == 2 and sys.argv[1] == "--check-required"
    require_merge = len(sys.argv) == 3 and sys.argv[1] == "--require"
    optional_merge = len(sys.argv) == 2 and not sys.argv[1].startswith("--")
    if not (check_required or require_merge or optional_merge):
        print(
            f"usage: {Path(sys.argv[0]).name} [--require] ENV_FILE | --check-required",
            file=sys.stderr,
        )
        return 2
    try:
        values = validate(source_values(required=check_required or require_merge))
        if check_required:
            print("==> Production super-admin secrets are complete and valid")
            return 0
        if not values:
            print("==> Production super-admin secrets are absent; preserving existing runtime configuration")
            return 0
        path = Path(sys.argv[2] if require_merge else sys.argv[1])
        contents, owner = read_private_regular_file(path)
        atomic_write(path, merge(contents, values), owner)
        print("==> Production super-admin runtime configuration updated")
        return 0
    except (ConfigurationError, OSError, UnicodeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
