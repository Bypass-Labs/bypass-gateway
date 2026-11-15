#!/usr/bin/env python3
"""Exercise the actual extension launch functions with stock Bash nounset."""
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest

SCRIPT = pathlib.Path(__file__).with_name('linux-extension-native-smoke.sh')


class ExtensionShellTests(unittest.TestCase):
    def sanitize_report(self, root, report):
        source = SCRIPT.read_text()
        marker = 'python3 - "$evidence_dir" "$app_id" "$gateway_url" <<\'PY\'\n'
        program = source.split(marker, 1)[1].split('\nPY\n', 1)[0]
        (root / 'report.json').write_text(json.dumps(report))
        return subprocess.run(
            [sys.executable, '-c', program, str(root), 'private-app', 'https://gateway.test'],
            capture_output=True, text=True, timeout=10,
        )

    def test_sanitizer_replaces_scenario_keys_and_preserves_counters(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary)
            result = self.sanitize_report(root, {
                'scenarios': {'private-app': {'attempts': 2}, 'another-private-app': {'attempts': 1}},
                'nested': [{'app_id': 'private-app', 'gateway_url': 'https://gateway.test/'}],
            })
            self.assertEqual(result.returncode, 0, result.stderr)
            encoded = (root / 'report.json').read_text()
            self.assertNotIn('private-app', encoded)
            report = json.loads(encoded)
            counts = {row['app_id_matches_expected']: row['counters']['attempts'] for row in report['scenarios']}
            self.assertEqual(counts, {True: 2, False: 1})
            self.assertEqual(report['nested'], [{'app_id_matches_expected': True, 'gateway_url_matches_expected': True}])
            self.assertEqual((root / 'report.json').stat().st_mode & 0o777, 0o600)
            self.assertTrue(json.loads((root / 'retained-evidence-sanitization.json').read_text())['app_id_absent'])

    def test_sanitizer_rejects_unexpected_identity_or_unhandled_leak(self):
        for report, error in (
            ({'app_id': 'different-app'}, 'unexpected App ID'),
            ({'unknown': 'embedded private-app value'}, 'App ID survived'),
            ({'scenarios': []}, 'not an App ID map'),
        ):
            with self.subTest(report=report), tempfile.TemporaryDirectory() as temporary:
                result = self.sanitize_report(pathlib.Path(temporary), report)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(error, result.stderr)

    def test_empty_and_spaced_arguments_survive_both_install_modes(self):
        source = SCRIPT.read_text()
        validation = 'for browser_arg in ' + source.split('for browser_arg in ', 1)[1].split('\ndone', 1)[0] + '\ndone\n'
        functions = 'install_macos_ui_extensions() {' + source.split('install_macos_ui_extensions() {', 1)[1].split('\nif [[ "$extension_install_mode" == macos-ui ]]; then', 1)[0]
        shells = {str(pathlib.Path('/bin/bash').resolve())}
        if shutil.which('bash'):
            shells.add(str(pathlib.Path(shutil.which('bash')).resolve()))
        for shell in sorted(shells):
            for mode in ('macos-ui', 'command-line'):
                for extras in ([], ['--host-resolver-rules=MAP fixture.test 127.0.0.1']):
                    with self.subTest(shell=shell, mode=mode, extras=extras), tempfile.TemporaryDirectory() as temporary:
                        root = pathlib.Path(temporary)
                        browser = root / 'fake-browser'
                        browser.write_text('''#!/usr/bin/env python3
import json,os,pathlib,sys
profile=next(a.split('=',1)[1] for a in sys.argv[1:] if a.startswith('--user-data-dir='))
phase='headless' if '--headless=new' in sys.argv else 'install'
(pathlib.Path(os.environ['CAPTURE_DIR'])/(pathlib.Path(profile).name+'-'+phase+'.json')).write_text(json.dumps(sys.argv[1:]))
''')
                        browser.chmod(0o700)
                        helper = root / 'install-helper.py'
                        helper.write_text('raise SystemExit(0)\n')
                        shell_script = '''set -euo pipefail
browser_mode=native
profile_prefix=test
expected_version=0.2.0
run_root="$CAPTURE_DIR"
evidence_dir="$CAPTURE_DIR"
extension_dir="$CAPTURE_DIR/extension"
browser="$CAPTURE_DIR/fake-browser"
macos_install_helper="$CAPTURE_DIR/install-helper.py"
extension_install_mode="$TEST_MODE"
browser_pids=()
browser_extra_args=()
if [[ -n "$TEST_EXTRA" ]]; then browser_extra_args+=("$TEST_EXTRA"); fi
die() { printf '%s\\n' "$*" >&2; exit 1; }
prepare_profile() { mkdir -p "$run_root/profile-$1"; printf '%s\\n' "$run_root/profile-$1"; }
stop_browsers() { for pid in "${browser_pids[@]:-}"; do [[ -z "$pid" ]] || wait "$pid"; done; browser_pids=(); }
''' + validation + functions + '''
if [[ "$extension_install_mode" == macos-ui ]]; then install_macos_ui_extensions; fi
launch_browsers initial
stop_browsers
'''
                        environment = dict(os.environ, CAPTURE_DIR=str(root), TEST_MODE=mode, TEST_EXTRA=extras[0] if extras else '')
                        result = subprocess.run([shell, '-c', shell_script], env=environment, capture_output=True, text=True, timeout=20)
                        self.assertEqual(result.returncode, 0, result.stderr)
                        for number in (1, 2):
                            arguments = json.loads((root / f'profile-{number}-headless.json').read_text())
                            self.assertNotIn('', arguments)
                            self.assertIn('--no-proxy-server', arguments)
                            self.assertIn('--headless=new', arguments)
                            self.assertNotIn('--enable-unsafe-extension-debugging', arguments)
                            for extra in extras:
                                self.assertIn(extra, arguments)
                            loaders = [a for a in arguments if a.startswith(('--load-extension=', '--disable-extensions-except='))]
                            self.assertEqual(len(loaders), 2 if mode == 'command-line' else 0)
                            if mode == 'macos-ui':
                                initial = json.loads((root / f'profile-{number}-install.json').read_text())
                                self.assertIn('--enable-unsafe-extension-debugging', initial)
                                self.assertNotIn('--headless=new', initial)
                                self.assertFalse(any(a.startswith(('--load-extension=', '--disable-extensions-except=')) for a in initial))


if __name__ == '__main__':
    unittest.main()
