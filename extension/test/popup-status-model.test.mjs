import assert from 'node:assert/strict';
import { Buffer } from 'node:buffer';
import { fileURLToPath } from 'node:url';
import test from 'node:test';
import { build } from 'esbuild';

const result = await build({
  entryPoints: [fileURLToPath(new URL('../src/popup/status-model.ts', import.meta.url))],
  bundle: true,
  format: 'esm',
  platform: 'browser',
  write: false,
});
const { buildPopupStatusView } = await import(
  `data:text/javascript;base64,${Buffer.from(result.outputFiles[0].text).toString('base64')}`
);

const activePolicy = 'pv_1_0123456789abcdef';
const publishedPolicy = 'pv_2_0123456789abcdef';

function status(overrides = {}) {
  return {
    enrolled: true,
    enforcement_ready: true,
    last_sync: '2026-07-28T12:00:00Z',
    version: '1234567890abcdef',
    policy_version: activePolicy,
    published_policy_version: activePolicy,
    missing_application_origins: [],
    ...overrides,
  };
}

test('shows an active policy when the published and enforced versions match', () => {
  const view = buildPopupStatusView(status());
  assert.equal(view.badgeTone, 'ok');
  assert.equal(view.badgeLabel, 'Policy active');
  assert.equal(view.activePolicyLabel, activePolicy);
  assert.equal(view.publishedPolicyLabel, null);
  assert.equal(view.note, null);
  assert.equal(view.showSyncButton, false);
  assert.equal(view.showAppAccessButton, false);
});

test('shows a published update pending when a newer policy is waiting on browser access', () => {
  const view = buildPopupStatusView(status({
    enforcement_ready: false,
    policy_version: activePolicy,
    published_policy_version: publishedPolicy,
    missing_application_origins: ['https://*/*'],
  }));
  assert.equal(view.badgeTone, 'warn');
  assert.equal(view.badgeLabel, 'Published update pending');
  assert.equal(view.activePolicyLabel, activePolicy);
  assert.equal(view.publishedPolicyLabel, publishedPolicy);
  assert.equal(view.showSyncButton, false);
  assert.equal(view.showAppAccessButton, true);
  assert.equal(view.appAccessButtonLabel, 'Grant browser access');
  assert.match(view.note, new RegExp(`${publishedPolicy}.*${activePolicy}`));
});

test('shows coverage incomplete when the active policy needs broader browser access', () => {
  const view = buildPopupStatusView(status({
    enforcement_ready: false,
    missing_application_origins: ['https://*/*'],
  }));
  assert.equal(view.badgeTone, 'warn');
  assert.equal(view.badgeLabel, 'Coverage incomplete');
  assert.equal(view.activePolicyLabel, activePolicy);
  assert.equal(view.publishedPolicyLabel, null);
  assert.equal(view.showSyncButton, false);
  assert.equal(view.showAppAccessButton, true);
  assert.match(view.note, /needs additional access/);
});

test('shows policy sync required when the browser has no active organization policy yet', () => {
  const view = buildPopupStatusView(status({
    enforcement_ready: false,
    version: 'none',
    policy_version: 'none',
    published_policy_version: 'none',
    last_sync: null,
  }));
  assert.equal(view.badgeTone, 'warn');
  assert.equal(view.badgeLabel, 'Policy sync required');
  assert.equal(view.activePolicyLabel, 'none');
  assert.equal(view.showSyncButton, true);
  assert.equal(view.showAppAccessButton, false);
  assert.match(view.note, /has not activated an organization policy yet/);
});

test('shows not enrolled when no organization is connected', () => {
  const view = buildPopupStatusView(status({
    enrolled: false,
    enforcement_ready: false,
    version: 'none',
    policy_version: 'none',
    published_policy_version: 'none',
    last_sync: null,
  }));
  assert.equal(view.badgeTone, 'off');
  assert.equal(view.badgeLabel, 'Not enrolled');
  assert.equal(view.activePolicyLabel, 'none');
  assert.equal(view.publishedPolicyLabel, null);
  assert.equal(view.showSyncButton, false);
  assert.equal(view.showAppAccessButton, false);
});
