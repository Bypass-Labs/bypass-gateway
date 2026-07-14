import assert from 'node:assert/strict';
import { Buffer } from 'node:buffer';
import { fileURLToPath } from 'node:url';
import test from 'node:test';
import { build } from 'esbuild';

const result = await build({
  entryPoints: [fileURLToPath(new URL('../src/background/enrollment-activation.ts', import.meta.url))],
  bundle: true,
  format: 'esm',
  platform: 'browser',
  write: false,
});
const activation = await import(
  `data:text/javascript;base64,${Buffer.from(result.outputFiles[0].text).toString('base64')}`
);

function activationHarness(previousIdentity, nextIdentity, syncOK) {
  const state = {
    identity: previousIdentity,
    activePolicy: previousIdentity ? 'last-known-good' : null,
    controls: previousIdentity ? `policy:${previousIdentity.appID}` : 'none',
    events: previousIdentity ? ['old-tenant-event'] : [],
  };
  const original = structuredClone(state);
  const sequence = [];
  const hooks = {
    async currentIdentity() { return state.identity; },
    async enterQuarantine(identity) {
      sequence.push(`quarantine:${identity.gatewayURL}`);
      state.controls = `quarantine:${identity.gatewayURL}`;
    },
    async commitIdentity(identityChanged) {
      sequence.push('commit');
      state.identity = nextIdentity;
      if (identityChanged) state.events = [];
    },
    async rollbackCommit() {
      sequence.push('rollback');
      Object.assign(state, structuredClone(original));
    },
    deactivatePreviousPolicy() {
      sequence.push('deactivate');
      state.activePolicy = null;
    },
    async syncPolicy(identity) {
      sequence.push('sync');
      if (!syncOK) return { ok: false, error: 'gateway unavailable' };
      state.activePolicy = `signed:${identity.appID}`;
      state.controls = `policy:${identity.appID}`;
      return { ok: true };
    },
  };
  return { state, sequence, hooks };
}

test('first enrollment sync failure leaves a full quarantine active', async () => {
  const next = { appID: 'app-new', gatewayURL: 'https://gateway.example' };
  const harness = activationHarness(null, next, false);
  const result = await activation.activateEnrollment(next, harness.hooks);

  assert.deepEqual(result, {
    ok: false,
    error: 'gateway unavailable',
    enrollment_saved: true,
    identity_changed: true,
  });
  assert.equal(harness.state.controls, 'quarantine:https://gateway.example');
  assert.equal(harness.state.activePolicy, null);
  assert.deepEqual(harness.sequence, [
    'quarantine:https://gateway.example', 'commit', 'deactivate', 'sync',
  ]);
});

test('gateway switch quarantines the new recovery origin and clears stale tenant state before sync', async () => {
  const previous = { appID: 'app-current', gatewayURL: 'https://old-gateway.example' };
  const next = { appID: 'app-current', gatewayURL: 'https://new-gateway.example' };
  const harness = activationHarness(previous, next, false);
  await activation.activateEnrollment(next, harness.hooks);

  assert.equal(harness.state.identity.gatewayURL, next.gatewayURL);
  assert.equal(harness.state.controls, `quarantine:${next.gatewayURL}`);
  assert.equal(harness.state.activePolicy, null);
  assert.deepEqual(harness.state.events, []);
});

test('App ID switch on one gateway cannot retain the old application policy', async () => {
  const gatewayURL = 'https://gateway.example';
  const previous = { appID: 'app-old', gatewayURL };
  const next = { appID: 'app-new', gatewayURL };
  const harness = activationHarness(previous, next, false);
  const result = await activation.activateEnrollment(next, harness.hooks);

  assert.equal(result.identity_changed, true);
  assert.equal(harness.state.controls, `quarantine:${gatewayURL}`);
  assert.equal(harness.state.activePolicy, null);
  assert.deepEqual(harness.state.events, []);
});

test('same-identity refresh failure retains the validated last-known-good policy', async () => {
  const identity = { appID: 'app-current', gatewayURL: 'https://gateway.example' };
  const harness = activationHarness(identity, { ...identity }, false);
  const result = await activation.activateEnrollment(identity, harness.hooks);

  assert.equal(result.identity_changed, false);
  assert.equal(harness.state.controls, 'policy:app-current');
  assert.equal(harness.state.activePolicy, 'last-known-good');
  assert.deepEqual(harness.state.events, ['old-tenant-event']);
  assert.deepEqual(harness.sequence, ['commit', 'sync']);
});

test('verified sync replaces quarantine only after the new identity is committed', async () => {
  const previous = { appID: 'app-old', gatewayURL: 'https://old.example' };
  const next = { appID: 'app-new', gatewayURL: 'https://new.example' };
  const harness = activationHarness(previous, next, true);
  const result = await activation.activateEnrollment(next, harness.hooks);

  assert.equal(result.ok, true);
  assert.equal(harness.state.activePolicy, 'signed:app-new');
  assert.equal(harness.state.controls, 'policy:app-new');
  assert.deepEqual(harness.sequence, [
    'quarantine:https://new.example', 'commit', 'deactivate', 'sync',
  ]);
});

test('credential commit failure restores the previous identity and controls', async () => {
  const previous = { appID: 'app-old', gatewayURL: 'https://old.example' };
  const next = { appID: 'app-new', gatewayURL: 'https://new.example' };
  const harness = activationHarness(previous, next, true);
  harness.hooks.commitIdentity = async () => {
    harness.sequence.push('commit');
    harness.state.identity = next;
    throw new Error('storage unavailable');
  };

  await assert.rejects(
    activation.activateEnrollment(next, harness.hooks),
    /storage unavailable/,
  );
  assert.deepEqual(harness.state, {
    identity: previous,
    activePolicy: 'last-known-good',
    controls: 'policy:app-old',
    events: ['old-tenant-event'],
  });
  assert.deepEqual(harness.sequence, [
    'quarantine:https://new.example', 'commit', 'rollback',
  ]);
});
