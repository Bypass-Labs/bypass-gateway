"""Execute the production installer waits against deterministic lifecycle races."""

import os
import fcntl
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


REPO = Path(__file__).resolve().parents[2]


class ForegroundFixtureReadinessTests(unittest.TestCase):
    def probe(self, path):
        script = (REPO / "scripts/qa/macos-client-smoke.sh").read_text()
        body = script.split("<<'PROFILE_UNLOCKED' >/dev/null 2>&1\n", 1)[1].split(
            "\nPROFILE_UNLOCKED\n", 1)[0]
        return subprocess.run([sys.executable, "-", str(path)], input=body,
                              text=True, capture_output=True, timeout=5)

    def test_foreground_wait_requires_released_profile_lock(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "lock"
            descriptor = os.open(path, os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600)
            try:
                fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
                self.assertNotEqual(self.probe(path).returncode, 0)
                fcntl.flock(descriptor, fcntl.LOCK_UN)
                self.assertEqual(self.probe(path).returncode, 0)
                # The readiness observation must not retain ownership itself.
                fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
            finally:
                os.close(descriptor)

    def test_foreground_wait_rejects_missing_unsafe_or_aliased_lock(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "lock"
            self.assertNotEqual(self.probe(path).returncode, 0)
            path.touch(mode=0o600)
            path.chmod(0o644)
            self.assertNotEqual(self.probe(path).returncode, 0)
            path.chmod(0o600)
            alias = Path(directory) / "alias"
            alias.symlink_to(path)
            self.assertNotEqual(self.probe(alias).returncode, 0)
            alias.unlink()
            os.link(path, alias)
            self.assertNotEqual(self.probe(path).returncode, 0)
            alias.unlink()
            path.unlink()
            path.mkdir()
            self.assertNotEqual(self.probe(path).returncode, 0)
            path.rmdir()
            os.mkfifo(path, 0o600)
            self.assertNotEqual(self.probe(path).returncode, 0)

    def test_foreground_launch_is_gated_on_lock_release(self):
        script = (REPO / "scripts/qa/macos-client-smoke.sh").read_text()
        section = script.split("printf '==> Proving package preflight quiesces", 1)[1]
        barrier = "wait_until 'LaunchAgent profile released for foreground replacement case' 15 client_profile_unlocked"
        self.assertLess(section.index('launchctl bootout'), section.index(barrier))
        self.assertLess(section.index(barrier), section.index('WCF_BACKGROUND_SERVICE=1'))


class InstallerReadinessTests(unittest.TestCase):
    def run_shell(self, body, fixture, **values):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / ".wcf").mkdir()
            (root / ".wcf/.client-instance.lock").touch()
            (root / "config").touch()
            (root / "tick").write_text("0\n")
            env = dict(os.environ, FIXTURE=directory, **values)
            return subprocess.run(
                ["/bin/sh", "-eu"],
                input="""
die() { echo "$*" >&2; exit 1; }
date() { cat "$FIXTURE/tick"; }
sleep() { tick=$(cat "$FIXTURE/tick"); echo $((tick + 1)) >"$FIXTURE/tick"; }
""" + fixture + body,
                text=True, capture_output=True, env=env, timeout=10,
            )

    def preinstall(self, **values):
        script = (REPO / "deployments/macos/preinstall").read_text()
        start = script.index("deadline=$(( $(date +%s) + 15 ))\nshutdown_requested=0")
        end = script.index('\nfor address in "$proxy_addr" "$dashboard_addr";', start)
        return self.run_shell(script[start:end], """
service_stopped=$STOPPED
service_runtime_pid=6161
lock_pids() {
  if [ "$FAULT" = forever ] || [ "$FAULT" = vanished ] || [ "$(date)" -lt 2 ]; then
    echo "$HOLDER"
  fi
}
validate_owned_runtime_pid() {
  [ "$FAULT" != foreign ] || die 'foreign runtime'
  [ "$FAULT" != vanished ]
}
request_owned_shutdown() {
  echo 'dashboard shutdown requested'
  [ "$STOPPED" != 1 ] || die 'dashboard already closed'
}
""", STOPPED=values.get("STOPPED", "1"),
            HOLDER=values.get("HOLDER", "6161"), FAULT=values.get("FAULT", ""))

    def test_bootout_waits_for_lock_after_dashboard_closes(self):
        result = self.preinstall()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("dashboard shutdown requested", result.stdout)

    def test_foreground_holder_still_requires_authenticated_shutdown(self):
        result = self.preinstall(STOPPED="0")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.count("dashboard shutdown requested"), 1)
        result = self.preinstall(HOLDER="7171")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("dashboard shutdown requested", result.stdout)

    def test_shutdown_rejects_foreign_holder_and_bounds_disappearing_snapshots(self):
        for fault in ("foreign", "forever", "vanished"):
            with self.subTest(fault=fault):
                result = self.preinstall(FAULT=fault)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("foreign runtime" if fault == "foreign" else "timed out", result.stderr)

    def postinstall(self, fault="", foreground=False):
        script = (REPO / "deployments/macos/postinstall").read_text()
        function = script.split("complete_install_transaction() {", 1)[1]
        branches = function.split('case "$tx_prior_client_state" in', 1)[1]
        body = branches.split("    loaded)\n", 1)[1].split("      ;;", 1)[0]
        if foreground:
            body = "wait_for_foreground_client_readiness() {" + script.split(
                "wait_for_foreground_client_readiness() {", 1
            )[1].split("\nstart_recorded_foreground_client() {", 1)[0]
            body += "\nwait_for_foreground_client_readiness\n"
        for command in ("lsof", "curl"):
            body = body.replace(f"/usr/{'sbin' if command == 'lsof' else 'bin'}/{command}", command)
        return self.run_shell(body, """
user_home=$FIXTURE
config=$FIXTURE/config
state_file=$FIXTURE/state
binary=/fixture/client
plist=/fixture/client.plist
target=gui/504/fixture
console_uid=504
candidate_package_version=1.0.271
final_client_loaded=1
final_client_pid=6161
restart_launcher_pid=8181
dashboard_addr=127.0.0.1:8401
health_file=$FIXTURE/health
kill() { [ "$FAULT" != dead-launcher ]; }
postinstall_lock_pids() {
  [ "$FAULT" != unsafe-lock ] || return 1
  [ "$(date)" -ge 1 ] || return 0
  [ "$FAULT" != never-ready ] || return 0
  [ "$FAULT" != shared-lock ] || { printf '6161\\n7171\\n'; return; }
  [ "$FAULT" != foreign-lock ] || { echo 7171; return; }
  if [ "$FAULT" = changed-pid ] && [ "$(date)" -ge 2 ]; then echo 7171; else echo 6161; fi
}
exists() { [ "$1" != "$user_home/.wcf/.client-instance.lock" ] || [ "$(date)" -gt 0 ]; }
stat() { if [ "$FAULT" = unsafe-lock ] && [ "$3" != "$config" ]; then echo 504:644; else echo 504:600; fi; }
read_client_address() { echo 127.0.0.1:8401; }
launchctl() {
  echo 'path = /fixture/client.plist'; echo 'program = /fixture/client'
  if [ "$FAULT" = changed-pid ]; then echo 'pid = 7171'; else echo 'pid = 6161'; fi
}
ps() { if [ "$FAULT" = foreign-user ] || [ "$2" = 7171 ]; then echo 999; else echo 504; fi; }
process_executable_path() { if [ "$FAULT" = foreign-image ]; then echo /foreign/client; else echo /fixture/client; fi; }
lsof() {
  case " $* " in
    *' -iTCP:'*)
      if [ "$FAULT" = transient-shared-listener ] && [ "$(date)" -lt 3 ]; then
        printf '6161\\n7171\\n'; return
      fi
      [ "$FAULT" != foreign-listener ] || { echo 7171; return; }
      [ "$(date)" -ge 2 ] || return 0 ;;
    *)
      if [ "$FAULT" = transient-shared-lock ] && [ "$(date)" -lt 3 ]; then
        printf '6161\\n7171\\n'; return
      fi
      [ "$FAULT" != foreign-lock ] || { echo 7171; return; }
      [ "$FAULT" != shared-lock ] || { printf '6161\\n7171\\n'; return; }
      [ "$(date)" -ge 1 ] || return 0 ;;
  esac
  [ "$FAULT" = never-ready ] || echo 6161
}
curl() {
  echo 'health attempted' >&2
  [ "$(date)" -ge 3 ] && [ "$FAULT" != health-unavailable ]
}
plutil() {
  if [ "$2" = status ]; then echo ok
  elif [ "$FAULT" = wrong-version ]; then echo 1.0.270
  else echo 1.0.271; fi
}
""", FAULT=fault)

    def test_loaded_client_waits_for_lock_listener_and_health(self):
        result = self.postinstall()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr.count("health attempted"), 2)

    def test_startup_wait_preserves_identity_checks_and_timeout(self):
        for fault, error in (
            ("foreign-lock", "profile lock"), ("shared-lock", "profile lock"),
            ("foreign-listener", "dashboard listener"), ("unsafe-lock", "lock is unsafe"),
            ("changed-pid", "identity changed"), ("foreign-user", "identity changed"),
            ("foreign-image", "identity changed"), ("wrong-version", "health identity"),
            ("never-ready", "timed out"), ("health-unavailable", "timed out"),
        ):
            with self.subTest(fault=fault):
                result = self.postinstall(fault)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(error, result.stderr)

    def test_loaded_client_waits_for_transient_shared_descriptors(self):
        for fault in ("transient-shared-lock", "transient-shared-listener"):
            with self.subTest(fault=fault):
                result = self.postinstall(fault)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stderr.count("health attempted"), 1)

    def test_foreground_replacement_waits_for_listener_and_health(self):
        result = self.postinstall(foreground=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr.count("health attempted"), 2)

    def test_foreground_replacement_rejects_changed_identity_and_times_out(self):
        for fault in ("foreign-lock", "shared-lock", "foreign-listener", "unsafe-lock",
                      "changed-pid", "foreign-user", "foreign-image", "wrong-version",
                      "never-ready", "health-unavailable", "dead-launcher"):
            with self.subTest(fault=fault):
                self.assertNotEqual(self.postinstall(fault, foreground=True).returncode, 0)


if __name__ == "__main__":
    unittest.main()
