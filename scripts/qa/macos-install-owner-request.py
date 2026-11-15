#!/usr/bin/env python3
"""Install the exact QA package for the sudo caller, using the product handoff.

Run only from the immutable, root-owned source stage. The package preinstall
validates this schema, live installer PID, directory identity and payload hashes.
The operator's foreground desktop is never used to choose the installation owner.
"""
from __future__ import annotations

import argparse
import hashlib
import os
from pathlib import Path
import pwd
import re
import secrets
import stat
import subprocess
import tempfile
import xml.etree.ElementTree as ET

REQUEST_ROOT = Path('/private/var/db/ai.webcook.wcf-client.install-request')
CLIENT = 'Library/Application Support/WebCook/WCF Client/'
APP = 'Applications/WebCook Firewall.app/Contents/'
PAYLOAD_FILES = {
    'candidate_binary_sha256': CLIENT + 'wcf-client',
    'candidate_uninstaller_sha256': CLIENT + 'uninstall.sh',
    'candidate_mutator_sha256': CLIENT + 'wcf-routing-mutator',
    'candidate_broker_plist_sha256': 'Library/LaunchDaemons/ai.webcook.wcf-client.routing-broker.plist',
    'candidate_launcher_sha256': APP + 'MacOS/WebCook Firewall',
    'candidate_launcher_info_sha256': APP + 'Info.plist',
    'candidate_launcher_resources_sha256': APP + '_CodeSignature/CodeResources',
}


def output(*args: str) -> str:
    return subprocess.check_output(args, text=True, timeout=15).strip()


def protected_file(path: Path) -> None:
    if path != path.resolve(strict=True):
        raise ValueError('protected input contains a symlink')
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_nlink != 1 or info.st_mode & 0o022:
        raise ValueError('protected input must be a root-owned, single-link regular file')
    for parent in path.parents:
        info = parent.lstat()
        if info.st_uid != 0 or info.st_mode & 0o022:
            # The root stage lives below the root-owned sticky system temp dir.
            if parent != Path('/private/var/tmp') or not info.st_mode & stat.S_ISVTX:
                raise ValueError('protected input has an unsafe ancestor')


def owner_identity() -> dict[str, str]:
    if os.getuid() != 0:
        raise ValueError('the installer handoff requires sudo')
    uid = int(os.environ.get('SUDO_UID', '0'))
    owner = pwd.getpwuid(uid)
    if uid == 0 or owner.pw_name != 'webcook-runner' or os.environ.get('SUDO_USER') != owner.pw_name:
        raise ValueError('only the dedicated QA account may request this installation')
    if owner.pw_dir != '/Users/webcook-runner' or Path(owner.pw_dir).stat().st_uid != uid:
        raise ValueError('QA home identity is invalid')
    output('/bin/launchctl', 'print', f'gui/{uid}')
    guid = output('/usr/bin/dscl', '.', '-read', '/Users/' + owner.pw_name, 'GeneratedUID')
    guid = guid.removeprefix('GeneratedUID: ')
    if not re.fullmatch(r'[0-9A-F]{8}(?:-[0-9A-F]{4}){3}-[0-9A-F]{12}', guid):
        raise ValueError('QA directory identity is invalid')
    return dict(owner_user=owner.pw_name, owner_uid=str(uid), owner_home=owner.pw_dir,
                owner_generated_uid=guid)


def candidate_identity(package: Path, digest: str, version: str) -> dict[str, str]:
    protected_file(package)
    if not re.fullmatch(r'[0-9a-f]{64}', digest) or hashlib.sha256(package.read_bytes()).hexdigest() != digest:
        raise ValueError('root-staged package checksum changed')
    if not re.fullmatch(r'(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)', version):
        raise ValueError('candidate version is invalid')
    with tempfile.TemporaryDirectory(prefix='wcf-owner-request.', dir='/private/var/tmp') as directory:
        expanded = Path(directory) / 'expanded'
        subprocess.run(['/usr/sbin/pkgutil', '--expand-full', str(package), str(expanded)],
                       check=True, timeout=120, stdout=subprocess.DEVNULL)
        component = expanded / 'wcf-client-component.pkg'
        metadata = ET.parse(component / 'PackageInfo').getroot()
        if metadata.get('identifier') != 'ai.webcook.wcf-client' or metadata.get('version') != version:
            raise ValueError('candidate component identity differs')
        result = dict(candidate_package_version=version)
        for field, relative in PAYLOAD_FILES.items():
            path = component / 'Payload' / relative
            # The root-only extraction directory protects payload ancestors,
            # including the package's intentionally group-writable /Applications.
            info = path.lstat()
            if (path != path.resolve(strict=True) or not stat.S_ISREG(info.st_mode)
                    or info.st_uid != 0 or info.st_nlink != 1 or info.st_mode & 0o022):
                raise ValueError('candidate payload is not a protected regular file')
            result[field] = hashlib.sha256(path.read_bytes()).hexdigest()
        return result


def install(package: Path, identity: dict[str, str]) -> int:
    # No stale or foreign request is removed here. Pristine QA must start empty.
    nonce = secrets.token_hex(16)
    request = REQUEST_ROOT / (nonce + '.request')
    boot = re.search(r'\bsec = ([0-9]+),', output('/usr/sbin/sysctl', '-n', 'kern.boottime'))
    if boot is None:
        raise ValueError('boot identity is unavailable')
    REQUEST_ROOT.mkdir(mode=0o700)
    os.chown(REQUEST_ROOT, 0, 0)
    read_fd, write_fd = os.pipe()
    child = os.fork()
    if child == 0:
        os.close(write_fd)
        ready = os.read(read_fd, 1)
        os.close(read_fd)
        if ready != b'1':
            os._exit(125)
        os.execv('/usr/sbin/installer', ['/usr/sbin/installer', '-verboseR', '-dumplog',
                                      '-pkg', str(package), '-target', '/'])
    os.close(read_fd)
    request_inode = None
    try:
        fields = dict(schema='2', installer_pid=str(child), boot_id=boot.group(1), nonce=nonce,
                      **identity, end='1')
        with request.open('x', encoding='utf-8') as stream:
            request_inode = os.fstat(stream.fileno()).st_ino
            os.chmod(request, 0o600)
            stream.write(''.join(f'{key}={value}\n' for key, value in fields.items()))
            stream.flush()
            os.fsync(stream.fileno())
        os.sync()
        os.write(write_fd, b'1')
    finally:
        os.close(write_fd)
        _, status = os.waitpid(child, 0)
        # Successful preinstall consumes the handoff. If installation failed
        # before that, remove only this invocation's exact protected request.
        if request.exists() and request.lstat().st_ino == request_inode:
            request.unlink()
        try:
            REQUEST_ROOT.rmdir()
        except FileNotFoundError:
            pass
    return os.waitstatus_to_exitcode(status)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--package', required=True, type=Path)
    parser.add_argument('--package-sha256', required=True)
    parser.add_argument('--expected-version', required=True)
    args = parser.parse_args()
    os.umask(0o077)
    protected_file(Path(__file__))
    identity = owner_identity()
    identity.update(candidate_identity(args.package, args.package_sha256, args.expected_version))
    return install(args.package, identity)


if __name__ == '__main__':
    raise SystemExit(main())
