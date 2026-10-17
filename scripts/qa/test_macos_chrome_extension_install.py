#!/usr/bin/env python3
"""Regression tests for pid-scoped Google Chrome extension installation."""

from __future__ import annotations

import importlib.util
import json
import os
import pathlib
import stat
import sys
import tempfile
import unittest
from unittest import mock


SCRIPT = pathlib.Path(__file__).with_name("macos-chrome-extension-install.py")


def load_module():
    specification = importlib.util.spec_from_file_location(
        "test_macos_chrome_extension_install_target", SCRIPT
    )
    assert specification is not None and specification.loader is not None
    module = importlib.util.module_from_spec(specification)
    sys.modules[specification.name] = module
    specification.loader.exec_module(module)
    return module


class OwnedLayoutTests(unittest.TestCase):
    def setUp(self) -> None:
        self.module = load_module()

    def owned_tree(self, root: pathlib.Path) -> tuple[pathlib.Path, pathlib.Path]:
        profile = root / "profile-1"
        extension = root / "extension"
        profile.mkdir()
        extension.mkdir()
        owner_marker = ("0123" * 4) + "\n"
        (root / ".wcf-extension-smoke-owner").write_text(owner_marker, encoding="ascii")
        (profile / ".wcf-extension-smoke-owner").write_text(owner_marker, encoding="ascii")
        return profile, extension

    def test_accepts_one_owner_bound_run_root(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            profile, extension = self.owned_tree(pathlib.Path(temporary))
            actual_profile, actual_extension = self.module.validate_owned_layout(profile, extension)
            self.assertEqual(actual_profile, profile.resolve())
            self.assertEqual(actual_extension, extension.resolve())

    def test_rejects_mismatched_owner_and_symlinked_extension(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary)
            profile, extension = self.owned_tree(root)
            (profile / ".wcf-extension-smoke-owner").write_text(
                "fedcba9876543210\n", encoding="ascii"
            )
            with self.assertRaisesRegex(self.module.InstallFailure, "does not match"):
                self.module.validate_owned_layout(profile, extension)
            (profile / ".wcf-extension-smoke-owner").write_text(
                "0123456789abcdef\n", encoding="ascii"
            )
            extension.rmdir()
            (root / "real-extension").mkdir()
            extension.symlink_to(root / "real-extension", target_is_directory=True)
            with self.assertRaisesRegex(self.module.InstallFailure, "regular directory"):
                self.module.validate_owned_layout(profile, extension)


class BrowserIdentityTests(unittest.TestCase):
    def setUp(self) -> None:
        self.module = load_module()

    def test_validates_kernel_argv_without_shell_parsing(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary)
            browser = root / "Google Chrome"
            browser.write_bytes(b"browser")
            browser.chmod(stat.S_IRUSR | stat.S_IWUSR | stat.S_IXUSR)
            profile = root / "profile with spaces"
            profile.mkdir()
            arguments = [
                str(browser),
                "--remote-debugging-port=0",
                f"--user-data-dir={profile}",
                "--no-proxy-server",
            ]
            with mock.patch.object(self.module, "process_executable", return_value=browser.resolve()), \
                    mock.patch.object(self.module, "process_arguments", return_value=arguments):
                self.module.validate_browser_process(123, browser, profile.resolve())

            forbidden = [*arguments, "--load-extension=/tmp/untrusted"]
            with mock.patch.object(self.module, "process_executable", return_value=browser.resolve()), \
                    mock.patch.object(self.module, "process_arguments", return_value=forbidden):
                with self.assertRaisesRegex(self.module.InstallFailure, "forbidden"):
                    self.module.validate_browser_process(123, browser, profile.resolve())

    @unittest.skipUnless(sys.platform == "darwin", "requires Darwin KERN_PROCARGS2")
    def test_reads_current_process_kernel_argument_vector(self) -> None:
        arguments = self.module.process_arguments(os.getpid())
        self.assertGreaterEqual(len(arguments), 1)
        self.assertTrue(pathlib.Path(arguments[0]).name.lower().startswith("python"))


class ExtensionEvidenceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.module = load_module()

    def test_requires_exact_enabled_unpacked_path_and_version(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            extension = pathlib.Path(temporary)

            class FakeCDP:
                def evaluate(self, _expression):
                    return [{
                        "id": "a" * 32,
                        "location": "UNPACKED",
                        "name": "Bypass Gateway Sensor",
                        "path": str(extension),
                        "state": "ENABLED",
                        "version": "0.2.0",
                    }]

            self.assertEqual(
                self.module.installed_extension(FakeCDP(), extension, "0.2.0")["id"],
                "a" * 32,
            )

    def test_picker_is_pid_scoped_and_never_names_the_global_chrome_app(self) -> None:
        source = SCRIPT.read_text(encoding="utf-8")
        picker = self.module.PICKER_APPLESCRIPT
        self.assertIn("unix id of candidateProcess", picker)
        self.assertIn("if (count of windows) is not 1", picker)
        self.assertIn("UI elements enabled", picker)
        self.assertNotIn('tell application "Google Chrome"', picker)
        self.assertIn("--load-extension", source)
        self.assertIn("--disable-extensions-except", source)
        self.assertIn("forbidden command-line extension loading", source)

    def test_manifest_must_be_exact_mv3_release_identity(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary)
            manifest = {
                "manifest_version": 3,
                "name": "Bypass Gateway Sensor",
                "version": "0.2.0",
            }
            (root / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
            self.assertEqual(self.module.extension_manifest(root, "0.2.0"), manifest)
            manifest["version"] = "0.2.1"
            (root / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
            with self.assertRaisesRegex(self.module.InstallFailure, "version"):
                self.module.extension_manifest(root, "0.2.0")


if __name__ == "__main__":
    unittest.main()
