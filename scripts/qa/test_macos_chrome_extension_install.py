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
                "--enable-unsafe-extension-debugging",
                f"--user-data-dir={profile}",
                "--no-proxy-server",
            ]
            with mock.patch.object(self.module, "process_executable", return_value=browser.resolve()), \
                    mock.patch.object(self.module, "process_arguments", return_value=arguments):
                self.module.validate_browser_process(123, browser, profile.resolve())

            without_bootstrap = [a for a in arguments if a != "--enable-unsafe-extension-debugging"]
            with mock.patch.object(self.module, "process_executable", return_value=browser.resolve()), \
                    mock.patch.object(self.module, "process_arguments", return_value=without_bootstrap):
                with self.assertRaisesRegex(self.module.InstallFailure, "scoped CDP bootstrap"):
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

    def test_reload_waits_for_unload_then_load_and_removes_listener(self) -> None:
        session = mock.Mock()
        session.evaluate.side_effect = [True, True, ["UNLOADED"], ["UNLOADED", "LOADED"], True]
        with mock.patch.object(self.module.time, "sleep"):
            self.module.drive_developer_reload(session, "a" * 32)
        calls = session.evaluate.call_args_list
        self.assertIn("element.data?.id===id", calls[0].args[0])
        self.assertIn("#dev-reload-button", calls[1].args[0])
        self.assertTrue(calls[1].kwargs["user_gesture"])
        self.assertIn("removeListener", calls[-1].args[0])

    def test_reload_rejects_reversed_lifecycle_and_still_cleans_up(self) -> None:
        session = mock.Mock()
        session.evaluate.side_effect = [True, True, ["LOADED", "UNLOADED"], True]
        with self.assertRaisesRegex(self.module.InstallFailure, "out of order"):
            self.module.drive_developer_reload(session, "a" * 32)
        self.assertIn("removeListener", session.evaluate.call_args.args[0])

    def test_bootstrap_load_alone_cannot_satisfy_reload(self) -> None:
        session = mock.Mock()
        session.evaluate.side_effect = [True, True, ["LOADED"], True]
        with mock.patch.object(self.module.time, "monotonic", side_effect=[0, 0, 0, 0, 0, 0, 100]), \
                mock.patch.object(self.module.time, "sleep"):
            with self.assertRaisesRegex(self.module.InstallFailure, "did not complete"):
                self.module.drive_developer_reload(session, "a" * 32)
        self.assertIn("removeListener", session.evaluate.call_args.args[0])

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
