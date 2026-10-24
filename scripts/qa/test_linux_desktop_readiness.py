#!/usr/bin/env python3
"""Cross-helper readiness tests, also fed real Dashboard JSON by the Go test."""

import copy
import importlib.util
import json
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest import mock


def load(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


ROLE = load('linux-client-role-routing-phases')
POLICY = load('linux-client-policy-phases')
TRAFFIC = load('linux-client-traffic')
CHROME = load('macos-chrome-profiles')


def consumers():
    for module, native in ((ROLE, True), (ROLE, False), (POLICY, False),
                           (TRAFFIC, False), (CHROME, False)):
        cls = module.Dashboard if module is CHROME else module.Driver
        driver = cls.__new__(cls)
        driver.args = SimpleNamespace(platform='macos', macos_native_safe_only=native,
                                      macos_isolated=True, policy_timeout=0.2,
                                      policy_cache='unused')
        yield module, driver, native


def fixture(native=False, busy=False):
    status = dict.fromkeys(('authenticated', 'enrolled', 'policy_sync_ready',
                           'process_enforcement_ready'), True)
    status.update(dict.fromkeys(('routing_partial', 'routing_busy',
                                 'tls_trust_cleanup_required'), False))
    status.update(tls_trusted=native, system_proxy_set=native and not busy,
                  host_routing_ready=native and not busy, enforcement_ready=native and not busy,
                  routing_state='error' if busy else ('ready' if native else 'inactive'),
                  routing_code='routing_inspection_busy' if busy else
                  ('routing_ready' if native else 'routing_inactive'),
                  policy_version='pv_readiness', bundle_version='pb_readiness')
    return status


class Clock:
    def __init__(self):
        self.now = 100.0

    def monotonic(self):
        return self.now

    def sleep(self, duration):
        self.now += duration


def read_with_clock(module, driver, responses, elapsed=0):
    clock = Clock()
    calls = []
    sequence = iter(responses)

    def read(path, timeout):
        assert path == '/api/status'
        assert 0 < timeout <= 5
        calls.append(timeout)
        clock.now += elapsed
        return next(sequence)

    attribute = 'json' if module is CHROME else 'dashboard_json'
    with mock.patch.object(module.time, 'monotonic', clock.monotonic), \
            mock.patch.object(module.time, 'sleep', clock.sleep), \
            mock.patch.object(driver, attribute, side_effect=read):
        return driver.qualification_status(), calls


class ReadinessTests(unittest.TestCase):
    def test_explicit_busy_then_ready_for_all_consumers(self):
        for module, driver, native in consumers():
            with self.subTest(module=module.__name__, native=native):
                ready = fixture(native)
                observed, calls = read_with_clock(module, driver, [fixture(native, True), ready])
                self.assertEqual(observed, ready)
                self.assertEqual(len(calls), 2)
                self.assertLess(calls[1], calls[0])

    def test_busy_never_counts_as_success(self):
        for module, driver, native in consumers():
            with self.subTest(module=module.__name__, native=native):
                with self.assertRaisesRegex(RuntimeError, 'timed out'):
                    read_with_clock(module, driver, [fixture(native, True)] * 100)

    def test_success_at_or_after_deadline_is_rejected(self):
        for module, driver, native in consumers():
            for elapsed in (5, 5.1):
                with self.subTest(module=module.__name__, native=native, elapsed=elapsed):
                    with self.assertRaisesRegex(RuntimeError, 'timed out'):
                        read_with_clock(module, driver, [fixture(native)], elapsed=elapsed)

    def test_request_time_counts_against_the_shared_budget(self):
        for module, driver, native in consumers():
            with self.subTest(module=module.__name__, native=native):
                with self.assertRaisesRegex(RuntimeError, 'timed out'):
                    read_with_clock(module, driver,
                                    [fixture(native, True)] * 2 + [fixture(native)], elapsed=2)

    def test_transport_failure_is_not_retried(self):
        for module, driver, native in consumers():
            attribute = 'json' if module is CHROME else 'dashboard_json'
            with self.subTest(module=module.__name__, native=native), \
                    mock.patch.object(driver, attribute, side_effect=OSError('offline')) as read:
                with self.assertRaisesRegex(OSError, 'offline'):
                    driver.qualification_status()
                read.assert_called_once()

    def test_policy_bundle_cannot_be_accepted_at_deadline(self):
        for module, driver, native in consumers():
            if module not in (ROLE, POLICY):
                continue
            clock = Clock()
            status = fixture(native)
            bundle = {'policy_version': status['policy_version'], 'bundle_version': status['bundle_version']}

            def read(path, timeout):
                self.assertLessEqual(timeout, driver.args.policy_timeout + 1e-9)
                clock.now += driver.args.policy_timeout
                return status

            with self.subTest(module=module.__name__, native=native), \
                    mock.patch.object(module, 'read_json', return_value={'bundle': bundle}), \
                    mock.patch.object(driver, 'dashboard_json', side_effect=read), \
                    mock.patch.object(module.time, 'monotonic', clock.monotonic), \
                    mock.patch.object(module.time, 'sleep', clock.sleep):
                with self.assertRaisesRegex(RuntimeError, 'did not activate'):
                    driver.wait_for_bundle(bundle['policy_version'], bundle['bundle_version'])

    def test_process_readiness_diagnostic_keeps_only_boolean(self):
        self.assertIs(ROLE.sanitized_failure_status({'process_enforcement_ready': True})
                      ['process_enforcement_ready'], True)
        self.assertNotIn('process_enforcement_ready', ROLE.sanitized_failure_status(
            {'process_enforcement_ready': 'private-value'}))

    def test_isolated_phase_rejects_unsafe_observation_before_later_success(self):
        mutations = [('system_proxy_set', True), ('host_routing_ready', True),
                     ('tls_trusted', True), ('tls_trust_cleanup_required', True),
                     ('routing_partial', True), ('routing_busy', True),
                     ('enforcement_ready', True), ('routing_code', 'routing_inspection_failed'),
                     ('routing_state', 'partial'), ('tls_trust_cleanup_required', None)]
        for module, driver, native in consumers():
            if native or module is TRAFFIC:
                continue
            ready = fixture()
            bundle = {'policy_version': ready['policy_version'], 'bundle_version': ready['bundle_version']}
            for key, value in mutations:
                unsafe = dict(ready, **{key: value})
                attribute = 'json' if module is CHROME else 'dashboard_json'
                with self.subTest(module=module.__name__, key=key), \
                        mock.patch.object(module, 'read_json', return_value={'bundle': bundle}), \
                        mock.patch.object(driver, attribute, side_effect=[unsafe, ready]) as read:
                    with self.assertRaisesRegex(RuntimeError, 'unsafe native routing'):
                        if module is CHROME:
                            journey = module.Journey.__new__(module.Journey)
                            journey.args = SimpleNamespace(gateway_url='http://127.0.0.1',
                                                           policy_cache='unused', policy_timeout=0.2)
                            journey.dashboard = driver
                            journey.app_id = journey.device_id = journey.auth_token = 'synthetic'
                            journey.gateway_json = mock.Mock(return_value=dict(bundle, ok=True, phase='monitor'))
                            journey.set_phase('monitor')
                        else:
                            driver.wait_for_bundle(bundle['policy_version'], bundle['bundle_version'])
                    read.assert_called_once()

    def test_isolation_guard_allows_policy_convergence_but_never_routing_activation(self):
        for module, driver, native in consumers():
            if native or module is TRAFFIC:
                continue
            for busy in (False, True):
                status = fixture(False, busy)
                status.update(policy_sync_ready=False, process_enforcement_ready=False)
                with self.subTest(module=module.__name__, busy=busy):
                    driver.require_isolation_preserved(status)
                    self.assertFalse(driver.qualification_ready(status))

    def test_busy_with_unsafe_or_missing_state_fails_without_retry(self):
        mutations = [('tls_trusted', None), ('tls_trust_cleanup_required', True),
                     ('routing_partial', True), ('routing_busy', True),
                     ('routing_state', 'partial'), ('system_proxy_set', True),
                     ('host_routing_ready', True), ('enforcement_ready', True),
                     ('policy_sync_ready', False), ('process_enforcement_ready', False),
                     ('authenticated', False), ('enrolled', False)]
        for module, driver, native in consumers():
            for key, value in mutations:
                with self.subTest(module=module.__name__, native=native, key=key):
                    status = fixture(native, True)
                    status[key] = value
                    # Only one response: an accidental retry fails the test.
                    with self.assertRaisesRegex(RuntimeError, 'unsafe routing state'):
                        read_with_clock(module, driver, [status])

    def test_other_errors_fail_without_retry(self):
        for module, driver, native in consumers():
            for code in ('routing_inspection_failed', 'routing_foreign_owner', '', None):
                with self.subTest(module=module.__name__, native=native, code=code):
                    status = fixture(native, True)
                    status['routing_code'] = code
                    with self.assertRaisesRegex(RuntimeError, 'does not match'):
                        read_with_clock(module, driver, [status])

    def test_every_required_isolation_field_is_strict(self):
        for module, driver, native in consumers():
            if native:
                continue
            status = fixture()
            self.assertTrue(driver.qualification_ready(status))
            for key in status.keys() - {'policy_version', 'bundle_version'}:
                for value in (None, 'false', 0, 1):
                    altered = copy.deepcopy(status)
                    altered[key] = value
                    with self.subTest(module=module.__name__, key=key, value=value):
                        self.assertFalse(driver.qualification_ready(altered))

    def test_isolated_mode_does_not_relax_default_desktop_or_linux(self):
        for module in (ROLE, POLICY, TRAFFIC):
            driver = module.Driver.__new__(module.Driver)
            driver.args = SimpleNamespace(platform='linux', macos_native_safe_only=False,
                                          macos_isolated=False)
            self.assertFalse(driver.qualification_ready(fixture()))
            self.assertTrue(driver.qualification_ready(fixture(True)))
            if module is not ROLE:
                driver.args.platform = 'macos'
                self.assertFalse(driver.qualification_ready(fixture()))
                self.assertTrue(driver.qualification_ready(fixture(True)))


def verify_production_statuses(statuses):
    """Called by Go after handleStatus serializes real enforcer/proxy state."""
    for module, driver, native in consumers():
        accepted = 'native' if native else 'isolated'
        for name, status in statuses.items():
            assert driver.qualification_ready(status) is (name == accepted), (module.__name__, name)
        ready = statuses[accepted]
        busy = statuses['native_busy' if native else 'isolated_busy']
        observed, calls = read_with_clock(module, driver, [busy, ready])
        assert observed == ready and len(calls) == 2
        if module in (ROLE, POLICY):
            bundle = {'policy_version': ready['policy_version'], 'bundle_version': ready['bundle_version']}
            with mock.patch.object(module, 'read_json', return_value={'bundle': bundle}), \
                    mock.patch.object(driver, 'dashboard_json', return_value=ready):
                result = driver.wait_for_bundle(bundle['policy_version'], bundle['bundle_version'])
                assert (result[0] if module is ROLE else result) == bundle
            stale = dict(ready, bundle_version='stale')
            clock = Clock()
            with mock.patch.object(module, 'read_json', return_value={'bundle': bundle}), \
                    mock.patch.object(driver, 'dashboard_json', return_value=stale), \
                    mock.patch.object(module.time, 'monotonic', clock.monotonic), \
                    mock.patch.object(module.time, 'sleep', clock.sleep):
                try:
                    driver.wait_for_bundle(bundle['policy_version'], bundle['bundle_version'])
                except module.SmokeFailure:
                    pass
                else:
                    raise AssertionError('stale policy identity accepted')
    print('real Dashboard status accepted only for its explicit native/isolated mode')


if __name__ == '__main__':
    if sys.argv[1:] == ['--production-status']:
        verify_production_statuses(json.load(sys.stdin))
    else:
        unittest.main()
