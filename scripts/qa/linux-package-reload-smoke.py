#!/usr/bin/env python3
"""Permit only reviewed user-manager reload hooks in built Linux packages.

Old packages with no lifecycle hooks remain valid. Compare the complete script
body before executing anything; package transactions must never start a client,
enroll a device, or modify certificate trust.
"""

import argparse
import os
from pathlib import Path
import stat
import subprocess
import tempfile


DEB_POSTINST = '''#!/bin/sh
set -e

case "$1" in
  configure)
    # Reload active user managers after replacing the packaged unit. Do not
    # enable/restart services or change enrollment in a package transaction.
    if command -v deb-systemd-invoke >/dev/null 2>&1; then
      deb-systemd-invoke --user daemon-reload || true
    fi
    ;;
esac
exit 0'''

RPM_POSTINST = '''# Reload existing user managers without enabling or restarting any service.
if [ -x /usr/bin/systemctl ]; then
  for unit in $(/usr/bin/systemctl list-units --state=running --no-legend --plain 'user@*.service' 2>/dev/null | awk '{print $1}'); do
    uid=${unit#user@}; uid=${uid%.service}
    case "$uid" in ''|*[!0-9]*) continue ;; esac
    /usr/bin/systemctl --quiet --user --machine="$uid@.host" daemon-reload || :
  done
fi'''


def validate_deb(control):
    for name in ("preinst", "prerm", "postrm", "config", "triggers"):
        if (control / name).exists() or (control / name).is_symlink():
            raise ValueError(f"unexpected Debian hook: {name}")
    post = control / "postinst"
    if not post.exists() and not post.is_symlink():
        return False
    if post.is_symlink() or not post.is_file():
        raise ValueError("Debian postinst must be a regular file")
    if stat.S_IMODE(post.stat().st_mode) != 0o755:
        raise ValueError("Debian postinst must have mode 0755")
    if post.read_text().strip() != DEB_POSTINST:
        raise ValueError("Debian postinst differs from the reviewed reload-only hook")
    return True


def validate_rpm(scripts, triggers):
    if triggers.strip():
        raise ValueError("unexpected RPM trigger")
    if not scripts.strip():
        return False
    expected = "postinstall scriptlet (using /bin/sh):\n" + RPM_POSTINST
    if scripts.strip() != expected:
        raise ValueError("RPM scripts differ from the reviewed reload-only hook")
    return True


def smoke_hooks(deb, rpm):
    with tempfile.TemporaryDirectory(prefix="wcf-package-reload-") as tmp:
        root = Path(tmp)
        calls = root / "calls"
        env = dict(os.environ, PATH=str(root) + os.pathsep + os.environ["PATH"], CALLS=str(calls))
        helper = root / "deb-systemd-invoke"
        helper.write_text('#!/bin/sh\nprintf "%s\\n" "$*" >> "$CALLS"\n')
        helper.chmod(0o755)
        if deb:
            for action in ("configure", "abort-upgrade"):
                subprocess.run(["/bin/sh", "-c", DEB_POSTINST, "postinst", action], env=env, check=True)
            if calls.read_text().splitlines() != ["--user daemon-reload"]:
                raise ValueError("Debian hook did more than one configure-time reload")
            calls.unlink()
        if rpm:
            systemctl = root / "systemctl"
            systemctl.write_text('''#!/bin/sh
printf "%s\\n" "$*" >> "$CALLS"
if [ "$1" = list-units ]; then
  printf '%s\\n' 'user@1000.service loaded active running' 'user@1001.service loaded active running' 'user@bad.service loaded active running' 'other.service loaded active running'
fi
''')
            systemctl.chmod(0o755)
            script = RPM_POSTINST.replace("/usr/bin/systemctl", str(systemctl))
            subprocess.run(["/bin/sh", "-c", script], env=env, check=True)
            if calls.read_text().splitlines() != [
                "list-units --state=running --no-legend --plain user@*.service",
                "--quiet --user --machine=1000@.host daemon-reload",
                "--quiet --user --machine=1001@.host daemon-reload",
            ]:
                raise ValueError("RPM hook did more than reload active user managers")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--deb-control", type=Path)
    parser.add_argument("--rpm-package", type=Path)
    args = parser.parse_args()
    if args.deb_control is None and args.rpm_package is None:
        parser.error("provide --deb-control and/or --rpm-package")
    deb = validate_deb(args.deb_control) if args.deb_control is not None else False
    rpm = False
    if args.rpm_package is not None:
        env = dict(os.environ, LC_ALL="C")
        scripts = subprocess.check_output(["rpm", "-qp", "--scripts", str(args.rpm_package)], text=True, env=env)
        triggers = subprocess.check_output(["rpm", "-qp", "--triggers", str(args.rpm_package)], text=True, env=env)
        rpm = validate_rpm(scripts, triggers)
    smoke_hooks(deb, rpm)
    print(f"PASS: package lifecycle hooks are reload-only (deb={deb}, rpm={rpm})")


if __name__ == "__main__":
    main()
