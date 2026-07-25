#!/usr/bin/env python3

import hashlib
import os
import pathlib
import subprocess
import tempfile
import unittest


HELPER = pathlib.Path(__file__).with_name("macos-hosts-owned-block.py")
TOKEN = "0123456789abcdef0123456789abcdef"  # gitleaks:allow -- deterministic synthetic ownership token
ENTRIES = [
    "127.0.0.1 claude.ai unlisted-ai.test",
    "127.0.0.1 excluded-ai.test secure.example.test",
]


class OwnedHostsBlockTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self.temp.name)
        self.hosts = self.root / "hosts"
        self.baseline = b"127.0.0.1 localhost\n::1 localhost\n"
        self.hosts.write_bytes(self.baseline)

    def tearDown(self):
        self.temp.cleanup()

    def run_helper(self, action, *, baseline=None, entries=(), check=True, path=None):
        command = [str(HELPER), action, "--path", str(path or self.hosts), "--token", TOKEN]
        if baseline is not None:
            command.extend(("--baseline-sha256", baseline))
        for entry in entries:
            command.extend(("--entry", entry))
        return subprocess.run(command, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=check)

    def add(self):
        self.run_helper(
            "add", baseline=hashlib.sha256(self.baseline).hexdigest(), entries=ENTRIES,
        )

    def test_add_then_remove_restores_unmodified_file(self):
        self.add()
        self.run_helper("remove", entries=ENTRIES)
        self.assertEqual(self.hosts.read_bytes(), self.baseline)

    def test_remove_preserves_concurrent_foreign_append(self):
        self.add()
        with self.hosts.open("ab") as stream:
            stream.write(b"192.0.2.8 foreign.concurrent.test\n")
        self.run_helper("remove", entries=ENTRIES)
        self.assertEqual(
            self.hosts.read_bytes(),
            self.baseline + b"192.0.2.8 foreign.concurrent.test\n",
        )

    def test_wrong_baseline_fails_without_mutation(self):
        before = self.hosts.read_bytes()
        result = self.run_helper("add", baseline="0" * 64, entries=ENTRIES, check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.hosts.read_bytes(), before)

    def test_duplicate_add_fails_without_mutation(self):
        self.add()
        before = self.hosts.read_bytes()
        result = self.run_helper(
            "add", baseline=hashlib.sha256(before).hexdigest(), entries=ENTRIES, check=False,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.hosts.read_bytes(), before)

    def test_tampered_block_refuses_removal_without_mutation(self):
        self.add()
        tampered = self.hosts.read_bytes().replace(b"claude.ai", b"claude.example")
        self.hosts.write_bytes(tampered)
        result = self.run_helper("remove", entries=ENTRIES, check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.hosts.read_bytes(), tampered)

    def test_symlink_target_is_rejected(self):
        link = self.root / "hosts-link"
        link.symlink_to(self.hosts)
        result = self.run_helper(
            "add", baseline=hashlib.sha256(self.baseline).hexdigest(), entries=ENTRIES,
            check=False, path=link,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.hosts.read_bytes(), self.baseline)


if __name__ == "__main__":
    unittest.main()
