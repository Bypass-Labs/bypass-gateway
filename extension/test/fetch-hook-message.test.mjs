import assert from 'node:assert/strict';
import { Buffer } from 'node:buffer';
import { fileURLToPath } from 'node:url';
import test from 'node:test';
import { build } from 'esbuild';

const result = await build({
  entryPoints: [fileURLToPath(new URL('../src/content/fetch-hook-message.ts', import.meta.url))],
  bundle: true,
  format: 'esm',
  platform: 'browser',
  write: false,
});
const messageModule = await import(
  `data:text/javascript;base64,${Buffer.from(result.outputFiles[0].text).toString('base64')}`
);

const pageWindow = { location: { origin: 'https://app.example' } };
globalThis.window = pageWindow;

function event(overrides = {}) {
  return {
    source: pageWindow,
    origin: pageWindow.location.origin,
    data: { type: 'WCF_AI_REQUEST', nonce: 'nonce-current' },
    ...overrides,
  };
}

test('accepts a fetch-hook message from the current page with the current nonce', () => {
  assert.equal(messageModule.isTrustedFetchHookMessage(event(), 'nonce-current'), true);
});

test('rejects messages from another origin or window', () => {
  assert.equal(messageModule.isTrustedFetchHookMessage(
    event({ origin: 'https://attacker.example' }),
    'nonce-current',
  ), false);
  assert.equal(messageModule.isTrustedFetchHookMessage(
    event({ source: {} }),
    'nonce-current',
  ), false);
});

test('rejects forged and stale message payloads', () => {
  assert.equal(messageModule.isTrustedFetchHookMessage(
    event({ data: { type: 'WCF_AI_REQUEST', nonce: 'nonce-old' } }),
    'nonce-current',
  ), false);
  assert.equal(messageModule.isTrustedFetchHookMessage(
    event({ data: { type: 'OTHER', nonce: 'nonce-current' } }),
    'nonce-current',
  ), false);
  assert.equal(messageModule.isTrustedFetchHookMessage(
    event({ data: null }),
    'nonce-current',
  ), false);
});
