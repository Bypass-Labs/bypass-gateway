import assert from 'node:assert/strict';
import { Buffer } from 'node:buffer';
import { fileURLToPath } from 'node:url';
import test from 'node:test';
import { build } from 'esbuild';

const result = await build({
  entryPoints: [fileURLToPath(new URL('../src/shared/enrollment-transition.ts', import.meta.url))],
  bundle: true,
  format: 'esm',
  platform: 'browser',
  write: false,
});
const transition = await import(
  `data:text/javascript;base64,${Buffer.from(result.outputFiles[0].text).toString('base64')}`
);

test('gateway switch resets stale policy and events and releases only owned old access', () => {
  const planned = transition.planEnrollmentTransition(
    { appID: 'app-current', gatewayURL: 'https://gateway-old.example' },
    { appID: 'app-current', gatewayURL: 'https://gateway-new.example' },
    'https://gateway-old.example/*',
    'https://gateway-new.example/*',
    true,
  );

  assert.equal(planned.identityChanged, true);
  assert.deepEqual(planned.resetState.event_queue, []);
  assert.equal(planned.resetState.sensor_bundle, null);
  assert.equal(planned.resetState.bundle_gateway_url, '');
  assert.equal(planned.staleOwnedGatewayOrigin, 'https://gateway-old.example/*');
  assert.equal(planned.ownedGatewayOrigin, 'https://gateway-new.example/*');
});

test('same-identity refresh preserves policy, events, and permission ownership', () => {
  const identity = { appID: 'app-current', gatewayURL: 'https://gateway.example' };
  const planned = transition.planEnrollmentTransition(
    identity,
    { ...identity },
    'https://gateway.example/*',
    'https://gateway.example/*',
    false,
  );

  assert.equal(planned.identityChanged, false);
  assert.deepEqual(planned.resetState, {});
  assert.equal(planned.staleOwnedGatewayOrigin, null);
  assert.equal(planned.ownedGatewayOrigin, 'https://gateway.example/*');
});

test('App ID switch on the same gateway retains validated permission ownership', () => {
  const planned = transition.planEnrollmentTransition(
    { appID: 'app-old', gatewayURL: 'https://gateway.example' },
    { appID: 'app-new', gatewayURL: 'https://gateway.example' },
    'https://gateway.example/*',
    'https://gateway.example/*',
    false,
  );

  assert.equal(planned.identityChanged, true);
  assert.deepEqual(planned.resetState.event_queue, []);
  assert.equal(planned.staleOwnedGatewayOrigin, null);
  assert.equal(planned.ownedGatewayOrigin, 'https://gateway.example/*');
});

test('never claims or removes an untracked pre-existing gateway permission', () => {
  const planned = transition.planEnrollmentTransition(
    { appID: 'app-current', gatewayURL: 'https://gateway-old.example' },
    { appID: 'app-current', gatewayURL: 'https://gateway-new.example' },
    undefined,
    'https://gateway-new.example/*',
    false,
  );

  assert.equal(planned.ownedGatewayOrigin, '');
  assert.equal(planned.staleOwnedGatewayOrigin, null);
});
