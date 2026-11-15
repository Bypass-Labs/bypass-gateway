import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock


spec = importlib.util.spec_from_file_location('owner_request', Path(__file__).with_name('macos-install-owner-request.py'))
helper = importlib.util.module_from_spec(spec)
spec.loader.exec_module(helper)


class OwnerRequestTests(unittest.TestCase):
    def test_foreign_sudo_caller_is_rejected_before_any_system_command(self):
        with mock.patch.dict(os.environ, {'SUDO_UID': str(os.getuid()), 'SUDO_USER': 'foreign'}), \
                mock.patch.object(helper.os, 'getuid', return_value=0), \
                mock.patch.object(helper, 'output') as command:
            with self.assertRaisesRegex(ValueError, 'dedicated QA account'):
                helper.owner_identity()
            command.assert_not_called()

    def test_package_must_be_protected_before_expansion(self):
        with tempfile.TemporaryDirectory() as directory:
            package = Path(directory) / 'candidate.pkg'
            package.write_bytes(b'package')
            package.chmod(0o666)
            with mock.patch.object(helper.subprocess, 'run') as command:
                with self.assertRaises(ValueError):
                    helper.candidate_identity(package, '0' * 64, '1.0.270')
                command.assert_not_called()

    def test_candidate_checksum_mismatch_never_expands_or_installs(self):
        with tempfile.TemporaryDirectory() as directory:
            package = Path(directory) / 'candidate.pkg'
            package.write_bytes(b'package')
            with mock.patch.object(helper, 'protected_file'), mock.patch.object(helper.subprocess, 'run') as command:
                with self.assertRaisesRegex(ValueError, 'checksum changed'):
                    helper.candidate_identity(package, '0' * 64, '1.0.270')
                command.assert_not_called()

    @unittest.skipUnless(hasattr(os, 'fork'), 'POSIX installer process handoff')
    def test_live_pid_exact_schema_and_cleanup_on_success_and_failure(self):
        real_exec = os.execv
        identity = dict(owner_user='webcook-runner', owner_uid='504',
                        owner_home='/Users/webcook-runner',
                        owner_generated_uid='AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE',
                        candidate_package_version='1.0.270')
        identity.update({field: str(i) * 64 for i, field in enumerate(helper.PAYLOAD_FILES, 1)})
        for exit_code in (0, 42):
            with self.subTest(exit_code=exit_code), tempfile.TemporaryDirectory() as directory:
                root = Path(directory) / 'request'
                observed = Path(directory) / 'observed.json'
                fake_installer = '''import json,os,pathlib,sys
root=pathlib.Path(sys.argv[1]); files=list(root.iterdir()); assert len(files)==1
p=files[0]; lines=p.read_text().splitlines(); assert len(lines)==17
fields=dict(line.split('=',1) for line in lines)
assert fields['installer_pid']==str(os.getpid())
assert fields['nonce']+'.request'==p.name
assert fields['schema']=='2' and fields['end']=='1'
assert p.stat().st_mode & 0o777 == 0o600
assert root.stat().st_mode & 0o777 == 0o700
pathlib.Path(sys.argv[2]).write_text(json.dumps(fields))
if sys.argv[3]=='0': p.unlink(); root.rmdir()
sys.exit(int(sys.argv[3]))
'''
                def execute(path, arguments):
                    assert path == '/usr/sbin/installer'
                    assert arguments[-2:] == ['-target', '/']
                    real_exec(sys.executable, [sys.executable, '-c', fake_installer,
                                              str(root), str(observed), str(exit_code)])
                with mock.patch.object(helper, 'REQUEST_ROOT', root), \
                        mock.patch.object(helper, 'output', return_value='{ sec = 12345, usec = 1 }'), \
                        mock.patch.object(helper.os, 'chown'), mock.patch.object(helper.os, 'sync'), \
                        mock.patch.object(helper.os, 'execv', side_effect=execute):
                    self.assertEqual(helper.install(Path('/exact/candidate.pkg'), identity), exit_code)
                fields = json.loads(observed.read_text())
                for key, value in identity.items():
                    self.assertEqual(fields[key], value)
                self.assertFalse(root.exists(), 'only this request must be cleaned on failure')

    def test_existing_foreign_request_is_preserved(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / 'request'
            root.mkdir()
            foreign = root / 'foreign'
            foreign.write_text('retain me')
            with mock.patch.object(helper, 'REQUEST_ROOT', root), \
                    mock.patch.object(helper, 'output', return_value='{ sec = 12345, usec = 1 }'):
                with self.assertRaises(FileExistsError):
                    helper.install(Path('/unused.pkg'), {})
            self.assertEqual(foreign.read_text(), 'retain me')


if __name__ == '__main__':
    unittest.main()
