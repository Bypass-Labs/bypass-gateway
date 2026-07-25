#!/usr/bin/env python3
"""Add/remove one exact, tagged QA block without restoring all of /etc/hosts."""

import argparse
import fcntl
import hashlib
import os
import pathlib
import re
import stat
import sys


TOKEN_RE = re.compile(r"[0-9a-f]{32}")
SHA256_RE = re.compile(r"[0-9a-f]{64}")
ENTRY_RE = re.compile(r"127\.0\.0\.1 [a-z0-9.-]+(?: [a-z0-9.-]+)*")


def fail(message):
    raise SystemExit("macOS hosts ownership: " + message)


def owned_block(token, entries):
    return (
        f"# WCF_MACOS_SMOKE_BEGIN {token}\n"
        + "\n".join(entries)
        + f"\n# WCF_MACOS_SMOKE_END {token}\n"
    ).encode("ascii")


def parse_args():
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=("add", "remove"))
    parser.add_argument("--path", required=True, type=pathlib.Path)
    parser.add_argument("--token", required=True)
    parser.add_argument("--baseline-sha256", default="")
    parser.add_argument("--entry", action="append", default=[])
    parser.add_argument("--require-root-owner", action="store_true")
    return parser.parse_args()


def main():
    args = parse_args()
    if not TOKEN_RE.fullmatch(args.token):
        fail("token must be exactly 32 lowercase hexadecimal characters")
    if args.action == "add":
        if not SHA256_RE.fullmatch(args.baseline_sha256):
            fail("add requires an exact lowercase baseline SHA-256")
    elif args.baseline_sha256:
        fail("remove does not accept a baseline")
    if not args.entry or len(args.entry) != len(set(args.entry)):
        fail("the exact owned block requires unique entries")
    if any(not ENTRY_RE.fullmatch(entry) for entry in args.entry):
        fail("an entry is outside the bounded 127.0.0.1 hostname grammar")

    flags = os.O_RDWR
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        descriptor = os.open(args.path, flags)
    except OSError as error:
        fail(f"could not safely open target: {error.strerror}")
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode):
            fail("target is not a regular file")
        if args.require_root_owner and (
                info.st_uid != 0 or stat.S_IMODE(info.st_mode) & (stat.S_IWGRP | stat.S_IWOTH)):
            fail("target is not a non-group/world-writable root-owned file")
        fcntl.flock(descriptor, fcntl.LOCK_EX)
        os.lseek(descriptor, 0, os.SEEK_SET)
        current = b""
        while True:
            chunk = os.read(descriptor, 65536)
            if not chunk:
                break
            current += chunk
            if len(current) > (1 << 20):
                fail("target exceeds the 1 MiB safety bound")
        if b"\x00" in current:
            fail("target contains NUL bytes")
        begin_prefix = b"# WCF_MACOS_SMOKE_BEGIN "
        end_prefix = b"# WCF_MACOS_SMOKE_END "

        if args.action == "add":
            if hashlib.sha256(current).hexdigest() != args.baseline_sha256:
                fail("target changed after the accepted baseline snapshot")
            if not current.endswith(b"\n"):
                fail("target must end in a newline before adding the owned block")
            if begin_prefix in current or end_prefix in current:
                fail("target already contains a WCF smoke ownership marker")
            replacement = current + owned_block(args.token, args.entry)
        else:
            begin = begin_prefix + args.token.encode("ascii") + b"\n"
            end = end_prefix + args.token.encode("ascii") + b"\n"
            if current.count(begin) != 1 or current.count(end) != 1:
                fail("owned marker pair is absent or ambiguous")
            start = current.index(begin)
            finish = current.index(end, start) + len(end)
            candidate = current[start:finish]
            if candidate != owned_block(args.token, args.entry):
                fail("owned block contents changed; refusing ambiguous removal")
            replacement = current[:start] + current[finish:]

        os.lseek(descriptor, 0, os.SEEK_SET)
        view = memoryview(replacement)
        while view:
            written = os.write(descriptor, view)
            if written <= 0:
                fail("target write made no progress")
            view = view[written:]
        os.ftruncate(descriptor, len(replacement))
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


if __name__ == "__main__":
    main()
