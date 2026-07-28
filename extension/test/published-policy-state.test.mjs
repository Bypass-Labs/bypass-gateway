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

test('presentation-state cleanup cannot fail an already active policy transition', async () => {
  const warnings = [];
  const cleared = await state.clearPublishedPolicyStateBestEffort(
    async () => { throw new Error('storage unavailable'); },
    ['published_policy_version'],
    (message, error) => warnings.push([message, error.message]),
  );
  assert.equal(cleared, false);
  assert.deepEqual(warnings, [[
    '[wcf-sensor] active policy state cleanup failed:',
    'storage unavailable',
  ]]);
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
