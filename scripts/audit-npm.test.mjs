import assert from 'node:assert/strict';
import { test } from 'node:test';
import { auditFailures } from './audit-npm.mjs';

const now = Date.parse('2026-11-18T00:00:00Z');
const fixtures = () => ({
  report: { auditReportVersion: 2, vulnerabilities: {
    picomatch: { severity: 'high', nodes: ['node_modules/picomatch'], via: [{
      dependency: 'picomatch', severity: 'high', range: '<=4.0.7',
      url: 'https://github.com/advisories/GHSA-fc5q-39xc-vjpf',
    }] },
    vitest: { severity: 'high', nodes: ['node_modules/vitest'], via: ['picomatch'] },
  } },
  lock: { packages: {
    'node_modules/picomatch': { version: '4.0.7', dev: true },
    'node_modules/vitest': { version: '5.1.0', dev: true },
  } },
});

test('accepts only the documented development dependency and its derived findings', () => {
  const { report, lock } = fixtures();
  assert.deepEqual(auditFailures(report, lock, now), []);
});

test('fails closed on expiry, runtime dependencies, changed versions, or unknown advisories', () => {
  for (const mutate of [
    ({ lock }) => { lock.packages['node_modules/picomatch'].dev = false; },
    ({ lock }) => { lock.packages['node_modules/vitest'].dev = false; },
    ({ lock }) => { lock.packages['node_modules/picomatch'].version = '4.0.8'; },
    ({ report }) => { report.vulnerabilities.picomatch.via[0].url += '-unknown'; },
    ({ report }) => { report.vulnerabilities.vitest.via.push('unknown'); },
    ({ report }) => { report.vulnerabilities.vitest.via.push('vitest'); },
    ({ report }) => { report.vulnerabilities.picomatch.via[0].severity = 'critical'; },
    ({ report }) => { report.vulnerabilities.vitest.severity = 'critical'; },
  ]) {
    const input = fixtures();
    mutate(input);
    assert.ok(auditFailures(input.report, input.lock, now).length > 0);
  }
  const { report, lock } = fixtures();
  assert.equal(auditFailures(report, lock, Date.parse('2026-12-01T00:00:00Z')).length, 2);
});

test('rejects audit failures and unsupported data, and accepts a clean report', () => {
  const { report, lock } = fixtures();
  assert.throws(() => auditFailures({ ...report, error: 'registry unavailable' }, lock, now));
  assert.throws(() => auditFailures({}, lock, now));
  assert.deepEqual(auditFailures({ auditReportVersion: 2, vulnerabilities: {} }, lock, now), []);
});
