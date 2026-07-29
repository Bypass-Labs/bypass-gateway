import assert from 'node:assert/strict';
import { Buffer } from 'node:buffer';
import { fileURLToPath } from 'node:url';
import test from 'node:test';
import { build } from 'esbuild';

const result = await build({
  entryPoints: [fileURLToPath(new URL('../src/background/published-policy-state.ts', import.meta.url))],
  bundle: true,
  format: 'esm',
  platform: 'browser',
  write: false,
});
const state = await import(
  `data:text/javascript;base64,${Buffer.from(result.outputFiles[0].text).toString('base64')}`
);

async function freshStatusRuntime() {
  const built = await build({
    entryPoints: [fileURLToPath(new URL('../src/background/published-policy-status.ts', import.meta.url))],
    bundle: true,
    format: 'esm',
    platform: 'browser',
    write: false,
  });
  // A new data URL creates a genuinely fresh module instance, matching a
  // terminated and restarted MV3 worker rather than reusing module globals.
  return import(`data:text/javascript;base64,${
    Buffer.from(`${built.outputFiles[0].text}\n// ${Math.random()}`).toString('base64')
  }`);
}

test('presentation-state cleanup cannot fail an already active policy transition', async () => {
  const warnings = [];
  const cleared = await state.clearPublishedPolicyStateBestEffort(
    async () => { throw new Error('storage unavailable'); },
    ['published_policy_version'],
    undefined,
    (message, error) => warnings.push([message, error.message]),
  );
  assert.equal(cleared, false);
  assert.deepEqual(warnings, [[
    '[wcf-sensor] active policy state cleanup failed:',
    'storage unavailable',
  ]]);
});

test('persists a coherent active snapshot when cleanup fails so restart cannot revive stale pending state', async () => {
  const storage = {
    published_policy_version: 'stale-policy',
    published_missing_application_origins: ['https://stale.example/*'],
  };
  const cleared = await state.clearPublishedPolicyStateBestEffort(
    async () => { throw new Error('remove unavailable'); },
    ['published_policy_version', 'published_missing_application_origins'],
    async () => Object.assign(storage, {
      published_policy_version: 'active-policy',
      published_missing_application_origins: [],
    }),
    () => undefined,
  );

  assert.equal(cleared, false);
  // Kill the original runtime and execute the exact status projection used by
  // GET_STATUS in a fresh module, before any network sync is available.
  const restartedWorker = await freshStatusRuntime();
  const status = restartedWorker.publishedPolicyStatus(
    'active-policy',
    [],
    structuredClone(storage),
    false,
  );
  assert.deepEqual(status, {
    policyVersion: 'active-policy',
    missingOrigins: [],
    pending: false,
  });
});

test('fresh GET_STATUS projection exposes a genuinely stale published transition', async () => {
  const restartedWorker = await freshStatusRuntime();
  assert.deepEqual(restartedWorker.publishedPolicyStatus(
    'cached-active-policy',
    [],
    {
      published_policy_version: 'newer-unapplied-policy',
      published_missing_application_origins: ['https://missing.example/*'],
    },
    false,
  ), {
    policyVersion: 'newer-unapplied-policy',
    missingOrigins: ['https://missing.example/*'],
    pending: true,
  });
});

test('surfaces non-success when neither cleanup nor persistent repair is possible', async () => {
  const warnings = [];
  await assert.rejects(
    state.clearPublishedPolicyStateBestEffort(
      async () => { throw new Error('remove unavailable'); },
      ['published_policy_version'],
      async () => { throw new Error('repair unavailable'); },
      (message, error) => warnings.push([message, error.message]),
    ),
    /repair unavailable/,
  );
  assert.deepEqual(warnings, [
    ['[wcf-sensor] active policy state cleanup failed:', 'remove unavailable'],
    ['[wcf-sensor] active policy state repair failed:', 'repair unavailable'],
  ]);
});

test('reports successful cleanup when presentation state is removed', async () => {
  const removals = [];
  const cleared = await state.clearPublishedPolicyStateBestEffort(
    async keys => { removals.push(keys); },
    ['published_policy_version', 'published_missing_application_origins'],
  );
  assert.equal(cleared, true);
  assert.deepEqual(removals, [[
    'published_policy_version',
    'published_missing_application_origins',
  ]]);
});
