import assert from 'node:assert/strict';
import { Buffer } from 'node:buffer';
import { webcrypto } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import test from 'node:test';
import { build } from 'esbuild';

if (typeof globalThis.crypto === 'undefined') {
  Object.defineProperty(globalThis, 'crypto', { value: webcrypto, configurable: true });
}

const messages = [];
const insertedScripts = [];
globalThis.window = {
  location: { hostname: 'unlisted-ai.example', origin: 'https://unlisted-ai.example' },
  addEventListener() {},
};
globalThis.document = {
  body: {},
  documentElement: { prepend(script) { insertedScripts.push(script); } },
  querySelectorAll() { return []; },
  createElement() {
    return { dataset: {}, remove() {} };
  },
};
globalThis.MutationObserver = class {
  observe() {}
};
globalThis.chrome = { runtime: {
  getURL(path) { return `chrome-extension://test/${path}`; },
  async sendMessage(message) {
    messages.push(message);
    if (message.type === 'GET_APPLICATION_DECISION') return {
      decision: {
        disposition: 'monitor',
        reason_code: 'application_monitor_only',
        policy_version: 'policy-1',
        service_id: '',
        service_domain: '',
        intent: 'inherit',
        listed: false,
        matched: false,
      },
      policy_version: 'policy-1',
      bundle_version: 'bundle-1',
    };
    return { ok: true };
  },
} };

const result = await build({
  entryPoints: [fileURLToPath(new URL('../src/content/bootstrap.ts', import.meta.url))],
  bundle: true,
  format: 'esm',
  platform: 'browser',
  write: false,
});
await import(`data:text/javascript;base64,${Buffer.from(result.outputFiles[0].text).toString('base64')}`);
await new Promise(resolve => setTimeout(resolve, 0));

test('unlisted monitor-only pages install capture without duplicating navigation evidence', () => {
  assert.deepEqual(messages.map(message => message.type), ['GET_APPLICATION_DECISION']);
  assert.equal(insertedScripts.length, 1);
  assert.equal(insertedScripts[0].src, 'chrome-extension://test/dist/content/fetch-hook.js');
  assert.match(insertedScripts[0].dataset.wcfNonce, /^[0-9a-f-]{36}$/);
});
