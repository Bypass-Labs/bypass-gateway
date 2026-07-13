import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';

const manifest = JSON.parse(await readFile(new URL('../manifest.json', import.meta.url), 'utf8'));

test('limits always-on host access and requests arbitrary gateways only during enrollment', () => {
  assert.equal(manifest.host_permissions.includes('https://*/*'), false);
  assert.equal(manifest.optional_host_permissions.includes('https://*/*'), true);
  assert.ok(manifest.host_permissions.includes('https://chatgpt.com/*'));
  assert.ok(manifest.host_permissions.includes('http://[::1]/*'));
});
