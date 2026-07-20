import assert from 'node:assert/strict';
import { Buffer } from 'node:buffer';
import { fileURLToPath } from 'node:url';
import test from 'node:test';
import { build } from 'esbuild';

const result = await build({
  entryPoints: [fileURLToPath(new URL('../src/background/block-activity.ts', import.meta.url))],
  bundle: true,
  format: 'esm',
  platform: 'browser',
  write: false,
});
const activity = await import(
  `data:text/javascript;base64,${Buffer.from(result.outputFiles[0].text).toString('base64')}`
);

test('derives truthful local-block Activity context from the sender tab', () => {
  assert.deepEqual(
    activity.blockActivityContext(
      'https://claude.ai/extension-e2e/profile-1/restart-custom-block?ignored=1#fragment',
      'claude.ai',
      '0.2.0',
    ),
    {
      host: 'claude.ai',
      path: '/extension-e2e/profile-1/restart-custom-block',
      status_code: 403,
      version: '0.2.0',
    },
  );
});

test('uses the canonical content-script sender URL with a tab URL fallback', () => {
  assert.equal(activity.blockActivitySenderURL({
    url: 'https://claude.ai/canonical',
    tab: { url: 'https://claude.ai/permission-dependent' },
  }), 'https://claude.ai/canonical');
  assert.equal(activity.blockActivitySenderURL({
    tab: { url: 'https://claude.ai/fallback' },
  }), 'https://claude.ai/fallback');
  assert.equal(activity.blockActivitySenderURL({}), undefined);
});

test('derives application-only navigation block context from sanitized main-frame fields', () => {
  assert.deepEqual(
    activity.blockActivityPageContext(
      'Claude.AI',
      '/extension-e2e/profile-1/application-block',
      'claude.ai',
      '0.2.0',
    ),
    {
      host: 'claude.ai',
      path: '/extension-e2e/profile-1/application-block',
      status_code: 403,
      version: '0.2.0',
    },
  );
});

test('rejects spoofed and invalid local-block Activity context', () => {
  const invalid = [
    ['https://attacker.example/send', 'claude.ai', '0.2.0'],
    ['chrome-extension://abcdefghijkl/popup.html', 'claude.ai', '0.2.0'],
    ['https://claude.ai/send', 'claude.ai', 'not-semver'],
    [undefined, 'claude.ai', '0.2.0'],
  ];
  for (const args of invalid) {
    assert.throws(() => activity.blockActivityContext(...args));
  }
  assert.throws(() => activity.blockActivityPageContext(
    'claude.ai', '/send?secret=value', 'claude.ai', '0.2.0',
  ));
});
