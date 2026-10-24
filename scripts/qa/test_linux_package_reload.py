import importlib.util
from pathlib import Path
import tempfile
import unittest


spec = importlib.util.spec_from_file_location("package_reload", Path(__file__).with_name("linux-package-reload-smoke.py"))
reload = importlib.util.module_from_spec(spec)
spec.loader.exec_module(reload)


class PackageReloadTests(unittest.TestCase):
    def test_old_packages_without_hooks_remain_valid(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertFalse(reload.validate_deb(Path(tmp)))
        self.assertFalse(reload.validate_rpm("", ""))

    def test_reviewed_reload_hooks_and_behavior(self):
        with tempfile.TemporaryDirectory() as tmp:
            post = Path(tmp) / "postinst"
            post.write_text(reload.DEB_POSTINST + "\n")
            post.chmod(0o755)
            self.assertTrue(reload.validate_deb(Path(tmp)))
        scripts = "postinstall scriptlet (using /bin/sh):\n" + reload.RPM_POSTINST + "\n"
        self.assertTrue(reload.validate_rpm(scripts, ""))
        reload.smoke_hooks(True, True)

    def test_debian_rejects_other_actions_and_lifecycle_hooks(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            post = root / "postinst"
            for body in (reload.DEB_POSTINST.replace("daemon-reload", "start wcf-client"), reload.DEB_POSTINST + "\nwcf-client --enroll\n"):
                post.write_text(body)
                post.chmod(0o755)
                with self.assertRaises(ValueError):
                    reload.validate_deb(root)
            post.write_text(reload.DEB_POSTINST)
            post.chmod(0o644)
            with self.assertRaises(ValueError):
                reload.validate_deb(root)
            post.chmod(0o755)
            for name in ("preinst", "prerm", "postrm", "config", "triggers"):
                extra = root / name
                extra.touch()
                with self.assertRaises(ValueError):
                    reload.validate_deb(root)
                extra.unlink()

    def test_rpm_rejects_additional_scriptlets_triggers_and_service_start(self):
        scripts = "postinstall scriptlet (using /bin/sh):\n" + reload.RPM_POSTINST
        for modified in (scripts.replace("daemon-reload", "start wcf-client"), scripts + "\npreuninstall scriptlet (using /bin/sh):\ntrue", scripts.replace("/bin/sh", "/bin/bash")):
            with self.assertRaises(ValueError):
                reload.validate_rpm(modified, "")
        with self.assertRaises(ValueError):
            reload.validate_rpm(scripts, "triggerin scriptlet: wcf-client --enroll")


if __name__ == "__main__":
    unittest.main()
