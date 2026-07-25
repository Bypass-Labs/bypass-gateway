#!/usr/bin/env python3
"""Safely materialize one Git archive as a root-owned read-only source tree."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import pathlib
import re
import stat
import tarfile


SHA256_RE = re.compile(r"[0-9a-f]{64}")
COMMIT_RE = re.compile(r"[0-9a-f]{40}")
STAGE_RE = re.compile(r"/private/var/tmp/wcf-macos-smoke\.[A-Za-z0-9]{6,}")
MAX_ARCHIVE_BYTES = 256 * 1024 * 1024
MAX_FILE_BYTES = 64 * 1024 * 1024
MAX_FILES = 100_000


def fail(message: str) -> None:
    raise SystemExit("macOS root source stage: " + message)


def write_all(descriptor: int, payload: bytes) -> None:
    view = memoryview(payload)
    while view:
        written = os.write(descriptor, view)
        if written <= 0:
            raise OSError("source-stage write made no progress")
        view = view[written:]


def clean_member_name(raw: str) -> str:
    if (not raw or len(raw) > 4096 or raw.startswith("/") or "\\" in raw or
            any(ord(character) < 0x20 or ord(character) == 0x7F for character in raw)):
        fail("archive contains an unsafe path")
    parts = raw.rstrip("/").split("/")
    if any(part in {"", ".", ".."} or len(part) > 255 for part in parts):
        fail("archive contains a non-canonical path")
    value = "/".join(parts)
    if pathlib.PurePosixPath(value).as_posix() != value:
        fail("archive path normalization changed")
    return value


def inspect_archive(path: str, expected_sha256: str, source_commit: str):
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK
    descriptor = os.open(path, flags)
    try:
        view = os.fstat(descriptor)
        if (not stat.S_ISREG(view.st_mode) or view.st_uid != 0 or view.st_gid != 0 or
                stat.S_IMODE(view.st_mode) != 0o444 or view.st_nlink != 1 or
                view.st_size <= 0 or view.st_size > MAX_ARCHIVE_BYTES):
            fail("source archive metadata is unsafe")
        digest = hashlib.sha256()
        remaining = view.st_size
        while remaining:
            chunk = os.read(descriptor, min(1 << 20, remaining))
            if not chunk:
                fail("source archive changed while hashing")
            digest.update(chunk)
            remaining -= len(chunk)
        if os.read(descriptor, 1):
            fail("source archive grew while hashing")
        after = os.fstat(descriptor)
        identity = lambda item: (
            item.st_dev, item.st_ino, item.st_mode, item.st_nlink, item.st_uid,
            item.st_gid, item.st_size, item.st_mtime_ns, item.st_ctime_ns,
        )
        if identity(view) != identity(after) or digest.hexdigest() != expected_sha256:
            fail("source archive identity or hash changed")
        os.lseek(descriptor, 0, os.SEEK_SET)
        stream = os.fdopen(descriptor, "rb", closefd=False)
        archive = tarfile.open(fileobj=stream, mode="r:")
        if archive.pax_headers.get("comment") != source_commit:
            fail("source archive does not identify the expected Git commit")
        return descriptor, stream, archive
    except BaseException:
        os.close(descriptor)
        raise


def extract_source(args: argparse.Namespace) -> dict[str, object]:
    if not SHA256_RE.fullmatch(args.expected_archive_sha256):
        fail("expected archive SHA-256 is invalid")
    if not COMMIT_RE.fullmatch(args.source_commit):
        fail("source commit is invalid")
    if not STAGE_RE.fullmatch(args.stage):
        fail("root-stage path is unsafe")
    if args.archive != args.stage + "/source.tar":
        fail("source archive is outside the exact root stage")
    if args.destination != args.stage + "/source":
        fail("source destination is outside the exact root stage")
    if args.stage_dev <= 0 or args.stage_ino <= 0:
        fail("root-stage filesystem identity is invalid")

    archive_fd, archive_stream, archive = inspect_archive(
        args.archive, args.expected_archive_sha256, args.source_commit
    )
    stage_fd = os.open(
        args.stage,
        os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK,
    )
    source_fd = -1
    try:
        stage_view = os.fstat(stage_fd)
        if ((stage_view.st_dev, stage_view.st_ino) != (args.stage_dev, args.stage_ino) or
                stage_view.st_uid != 0 or stage_view.st_gid != 0 or
                stat.S_IMODE(stage_view.st_mode) != 0o711):
            fail("root-stage directory identity changed")
        members = archive.getmembers()
        if not members or len(members) > MAX_FILES:
            fail("source archive inventory is empty or too large")
        inventory: dict[str, tarfile.TarInfo] = {}
        total_size = 0
        for member in members:
            name = clean_member_name(member.name)
            if name in inventory:
                fail("source archive contains a duplicate path")
            if not (member.isdir() or member.isreg()):
                fail("source archive contains a non-file object")
            if member.uid != 0 or member.gid != 0:
                fail("source archive ownership metadata is unexpected")
            if member.isdir():
                if member.mode & 0o7777 != 0o775:
                    fail("source archive directory mode is unexpected")
            else:
                if member.mode & 0o7777 not in {0o664, 0o775}:
                    fail("source archive file mode is unexpected")
                if member.size < 0 or member.size > MAX_FILE_BYTES:
                    fail("source archive file size is unsafe")
                total_size += member.size
                if total_size > MAX_ARCHIVE_BYTES:
                    fail("expanded source archive exceeds its bound")
            inventory[name] = member

        os.mkdir("source", 0o700, dir_fd=stage_fd)
        source_fd = os.open(
            "source",
            os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW,
            dir_fd=stage_fd,
        )
        source_view = os.fstat(source_fd)
        if (source_view.st_uid != 0 or source_view.st_gid != 0 or
                stat.S_IMODE(source_view.st_mode) != 0o700):
            fail("new source-stage directory metadata is unsafe")

        directories = sorted(
            (name for name, member in inventory.items() if member.isdir()),
            key=lambda value: (value.count("/"), value),
        )
        for name in directories:
            os.mkdir(name, 0o700, dir_fd=source_fd)

        manifest_rows: list[str] = []
        file_count = 0
        for name in sorted(inventory):
            member = inventory[name]
            if member.isdir():
                continue
            extracted = archive.extractfile(member)
            if extracted is None:
                fail("source archive file payload is unavailable")
            mode = 0o555 if member.mode & 0o111 else 0o444
            output = os.open(
                name,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW,
                0o600,
                dir_fd=source_fd,
            )
            digest = hashlib.sha256()
            try:
                remaining = member.size
                while remaining:
                    chunk = extracted.read(min(1 << 20, remaining))
                    if not chunk:
                        fail("source archive file ended early")
                    digest.update(chunk)
                    write_all(output, chunk)
                    remaining -= len(chunk)
                if extracted.read(1):
                    fail("source archive file exceeded its declared size")
                os.fchmod(output, mode)
                os.fsync(output)
                landed = os.fstat(output)
                if (not stat.S_ISREG(landed.st_mode) or landed.st_uid != 0 or
                        landed.st_gid != 0 or stat.S_IMODE(landed.st_mode) != mode or
                        landed.st_nlink != 1 or landed.st_size != member.size):
                    fail("landed source file metadata is unsafe")
            finally:
                os.close(output)
                extracted.close()
            manifest_rows.append(f"{mode:o} {digest.hexdigest()} {name}\n")
            file_count += 1

        for name in sorted(directories, key=lambda value: (-value.count("/"), value)):
            os.chmod(name, 0o555, dir_fd=source_fd)
        os.fchmod(source_fd, 0o555)
        os.fsync(source_fd)
        linked = os.stat("source", dir_fd=stage_fd, follow_symlinks=False)
        landed = os.fstat(source_fd)
        if ((linked.st_dev, linked.st_ino) != (landed.st_dev, landed.st_ino) or
                landed.st_uid != 0 or landed.st_gid != 0 or
                stat.S_IMODE(landed.st_mode) != 0o555 or
                landed.st_dev != args.stage_dev or landed.st_ino <= 0):
            fail("source-stage path identity changed")
        return {
            "ok": True,
            "qualification_contract": "macos_committed_source_tree_v1",
            "source_commit": args.source_commit,
            "source_archive_sha256": args.expected_archive_sha256,
            "source_file_count": file_count,
            "source_inventory_sha256": hashlib.sha256(
                "".join(manifest_rows).encode("utf-8")
            ).hexdigest(),
            "root_stage_device": str(args.stage_dev),
            "root_stage_inode": str(args.stage_ino),
            "source_tree_device": str(landed.st_dev),
            "source_tree_inode": str(landed.st_ino),
            "root_owned_read_only_tree": True,
            "symlinks_and_special_files_absent": True,
        }
    finally:
        if source_fd >= 0:
            os.close(source_fd)
        os.close(stage_fd)
        archive.close()
        archive_stream.close()
        os.close(archive_fd)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument("--archive", required=True)
    parser.add_argument("--expected-archive-sha256", required=True)
    parser.add_argument("--source-commit", required=True)
    parser.add_argument("--stage", required=True)
    parser.add_argument("--stage-dev", type=int, required=True)
    parser.add_argument("--stage-ino", type=int, required=True)
    parser.add_argument("--destination", required=True)
    return parser.parse_args()


def main() -> None:
    evidence = extract_source(parse_args())
    print(json.dumps(evidence, sort_keys=True, separators=(",", ":")))


if __name__ == "__main__":
    main()
