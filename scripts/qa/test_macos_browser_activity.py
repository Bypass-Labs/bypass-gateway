#!/usr/bin/env python3
"""Native browser QA must retain local transport proof without inventing AI usage."""
import copy
import importlib.util
import os
import pathlib
import re
import socket
import ssl
import subprocess
import tempfile
import threading
import types
import unittest
import uuid
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[2]
SMOKE = (ROOT / 'scripts/qa/macos-client-smoke.sh').read_text()
spec = importlib.util.spec_from_file_location('chrome', ROOT / 'scripts/qa/macos-chrome-profiles.py')
CHROME = importlib.util.module_from_spec(spec)
spec.loader.exec_module(CHROME)


class Clock:
    now = 0

    def monotonic(self):
        return self.now

    def sleep(self, seconds):
        self.now += seconds


class BrowserActivityTests(unittest.TestCase):
    def chrome(self, rows, events=()):
        journey = CHROME.Journey.__new__(CHROME.Journey)
        journey.before_ids = {'old'}
        journey.dashboard = types.SimpleNamespace(json=lambda _: rows)
        journey.gateway_json = lambda _: {'usage_events': events}
        clock = Clock()
        with mock.patch.object(CHROME, 'time', clock):
            return journey.wait_activity('/probe'), clock.now

    def test_completed_browser_get_stays_local(self):
        row = dict(request_id='new', path='/probe', action='direct')
        result, elapsed = self.chrome([row, dict(row, request_id='old')])
        self.assertEqual(result, row)
        self.assertGreaterEqual(elapsed, 1.5)

    def test_duplicate_or_pending_local_activity_is_rejected(self):
        row = dict(request_id='new', path='/probe', action='direct')
        for rows in ([row, row], [dict(row, action='pending')], []):
            with self.subTest(rows=rows), self.assertRaises(CHROME.JourneyFailure):
                self.chrome(rows)

    def test_browser_gateway_event_rejected_by_path_or_identity(self):
        row = dict(request_id='new', path='/probe', action='direct')
        for event in (dict(path='/probe'), dict(path='/other', request_id='new')):
            with self.subTest(event=event), self.assertRaisesRegex(CHROME.JourneyFailure, 'AI usage'):
                self.chrome([row], [event])

    def protocol(self, mutate=None):
        # Execute the actual inline verifier against deterministic endpoint data.
        source = SMOKE.split('# These are page visits and a non-generation WebSocket control payload. Keep\n', 1)[1]
        source = source.split('case_hits = {case["id"]: [] for case in cases}', 1)[0]
        cases = [dict(id='http', scheme='http', host='claude.ai', path='/http', status=200,
                      provider='Claude', application_id='claude'),
                 dict(id='ws', scheme='http', host='claude.ai', path='/ws', status=101,
                      provider='Claude', application_id='claude')]
        bundle = dict(policy_version='p', bundle_version='b', application_policy=dict(version='a'))
        rows = []
        for case in cases:
            for method in (['GET', 'WEBSOCKET'] if case['status'] == 101 else ['GET']):
                rows.append(dict(request_id=str(uuid.uuid4()), host=case['host'], path=case['path'],
                                 method=method, status_code=case['status'], action='direct', provider='Claude',
                                 verdict='observe', policy_version='p', bundle_version='b',
                                 matched_rules=['application-policy'], full_url='http://claude.ai'+case['path'],
                                 application_policy_version='a', application_id='claude',
                                 application_intent='inherit', application_disposition='monitor',
                                 application_reason='application_monitor_only'))
        events = []
        if mutate:
            mutate(rows, events)
        clock = Clock()
        scope = dict(time=clock, uuid=uuid, cases=cases, before=set(), bundle=bundle,
                     sys=types.SimpleNamespace(argv=['verify', 'local', 'gateway']),
                     read_url=lambda url: rows if url == 'local' else dict(usage_events=events))
        exec(compile(source, 'native-protocol-verifier', 'exec'), scope)
        return scope['safe_results'], clock.now

    def test_protocol_checks_both_handshake_and_frame_without_ai_usage(self):
        result, elapsed = self.protocol()
        self.assertEqual([len(case['request_ids']) for case in result], [1, 2])
        self.assertTrue(all(case['gateway_activity_absence_verified'] for case in result))
        self.assertGreaterEqual(elapsed, 1.5)

    def test_protocol_rejects_missing_duplicate_or_failed_frame(self):
        def missing(rows, events):
            rows.pop()
        def duplicate(rows, events):
            rows.append(copy.deepcopy(rows[-1]))
        def failed(rows, events):
            rows[-1]['action'] = 'error'
        def identity(rows, events):
            rows[-1]['policy_version'] = 'wrong'
        def unexpected(rows, events):
            rows[-1]['method'] = 'CONNECT'
        for mutate in (missing, duplicate, failed, identity, unexpected):
            with self.subTest(mutate=mutate.__name__), self.assertRaises(SystemExit):
                self.protocol(mutate)

    def test_protocol_rejects_gateway_usage_for_control_traffic(self):
        for selector in ('path', 'request_id'):
            def mutate(rows, events):
                events.append({selector: rows[-1][selector]})
            with self.subTest(selector=selector), self.assertRaisesRegex(SystemExit, 'AI usage'):
                self.protocol(mutate)

    def test_macos_quota_path_matches_product_persistence_contract(self):
        product = (ROOT / 'cmd/wcf-client/quota.go').read_text()
        filename = re.search(r'roleQuotaStateFile\s*=\s*"([^"]+)"', product).group(1)
        self.assertIn('quota_state="$wcf_dir/' + filename + '"', SMOKE)

    def broker_telemetry_comparison(self, local, event):
        start = SMOKE.index('for field in ("host", "path", "status_code", "provider", "verdict", "matched_rules",')
        end = SMOKE.index('for field, expected in expected_application.items():', start)
        exec(compile(SMOKE[start:end], 'broker-recovery-telemetry-comparison', 'exec'),
             dict(local=local, event=event))

    def test_broker_telemetry_accepts_empty_outcomes_wire_representations(self):
        for local in ({}, {'rule_outcomes': None}, {'rule_outcomes': []}):
            for event in ({}, {'rule_outcomes': None}, {'rule_outcomes': []}):
                with self.subTest(local=local, event=event):
                    self.broker_telemetry_comparison(
                        dict(local, matched_rules=['application-policy']),
                        dict(event, matched_rules=['application-policy']))

    def test_broker_telemetry_rejects_changed_or_malformed_evidence(self):
        local = dict(host='claude.ai', path='/probe/v1/messages', status_code=200,
                     provider='Claude', verdict='observe', matched_rules=['application-policy'],
                     rule_outcomes=[], policy_version='p', bundle_version='b')
        for field, value in (
            ('rule_outcomes', [{'rule_id': 'forged'}]), ('rule_outcomes', ''),
            ('rule_outcomes', False), ('rule_outcomes', 0), ('rule_outcomes', {}),
            ('matched_rules', None), ('matched_rules', []), ('matched_rules', 'application-policy'),
            ('host', 'wrong.test'), ('path', '/wrong'), ('status_code', 403),
            ('provider', 'wrong'), ('verdict', 'block'), ('policy_version', 'wrong'),
            ('bundle_version', 'wrong'),
        ):
            event = dict(local, **{field: value})
            with self.subTest(field=field, value=value), self.assertRaises(SystemExit):
                self.broker_telemetry_comparison(local, event)
        for value in ('', False, 0, {}):
            with self.subTest(matching_malformed=value), self.assertRaises(SystemExit):
                self.broker_telemetry_comparison(
                    dict(local, rule_outcomes=value), dict(local, rule_outcomes=value))


class FixtureTLSCompatibilityTests(unittest.TestCase):
    def test_exact_native_fixture_passes_strict_python_tls_validation(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary)
            config = root / 'ca.cnf'
            config.write_text("[req]\ndistinguished_name=dn\nx509_extensions=ca\nprompt=no\n"
                              "[dn]\nCN=Fixture CA\n[ca]\nbasicConstraints=critical,CA:TRUE,pathlen:0\n"
                              "keyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\n")
            subprocess.run(['openssl', 'req', '-new', '-x509', '-newkey', 'rsa:2048', '-nodes',
                            '-sha256', '-days', '1', '-config', str(config),
                            '-keyout', str(root/'ca.key'), '-out', str(root/'ca.crt')],
                           capture_output=True, check=True, timeout=10)
            start = SMOKE.index("openssl req -new -newkey rsa:2048 -nodes -sha256 -subj '/CN=claude.ai'")
            script = SMOKE[start:SMOKE.index('stage_upstream_runtime_assets', start)]
            generated = subprocess.run(['/bin/bash', '-euc', script], capture_output=True, timeout=10,
                           env={**os.environ, 'work_dir': str(root), 'ca_cert': str(root/'ca.crt'),
                                'ca_key': str(root/'ca.key')})
            self.assertEqual(generated.returncode, 0, generated.stderr.decode())
            client = ssl.create_default_context(cafile=str(root/'ca.crt'))
            client.verify_flags |= ssl.VERIFY_X509_STRICT
            server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            server.load_cert_chain(str(root/'upstream.crt'), str(root/'upstream.key'))
            left, right = socket.socketpair()
            left.settimeout(5)
            right.settimeout(5)
            errors = []
            def serve():
                try:
                    with server.wrap_socket(left, server_side=True) as secure:
                        secure.sendall(b'OK')
                except Exception as error:
                    errors.append(error)
            thread = threading.Thread(target=serve)
            thread.start()
            try:
                with client.wrap_socket(right, server_hostname='unlisted-ai.test') as secure:
                    self.assertEqual(secure.recv(2), b'OK')
            finally:
                left.close()
                right.close()
                thread.join(timeout=6)
            self.assertFalse(thread.is_alive())
            self.assertFalse(errors)


if __name__ == '__main__':
    unittest.main()
