import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';

const manifest = JSON.parse(await readFile(new URL('../manifest.json', import.meta.url), 'utf8'));

test('limits always-on host access and requests arbitrary gateways only during enrollment', () => {
  assert.equal(manifest.host_permissions.includes('https://*/*'), false);
  assert.equal(manifest.host_permissions.includes('http://*/*'), false);
  assert.equal(manifest.optional_host_permissions.includes('https://*/*'), true);
  assert.equal(manifest.optional_host_permissions.includes('http://*/*'), true);
  assert.ok(manifest.host_permissions.includes('https://chatgpt.com/*'));
  assert.ok(manifest.host_permissions.includes('http://[::1]/*'));
});

test('publishes a deterministic URL-free application-policy block page', async () => {
	const resource = manifest.web_accessible_resources.find(item =>
		item.resources.includes('dist/blocked/blocked.html'));
	assert.deepEqual(resource.matches, ['http://*/*', 'https://*/*']);
	const html = await readFile(new URL('../src/blocked/blocked.html', import.meta.url), 'utf8');
	assert.match(html, /WebCook Gateway/);
	assert.match(html, /Application access blocked/);
	assert.match(html, /Policy decision: block/);
	assert.doesNotMatch(html, /location\.|document\.URL|URLSearchParams/);
});

test('exposes the capture hook to user-granted HTTP and HTTPS monitor coverage', () => {
	const resource = manifest.web_accessible_resources.find(item =>
		item.resources.includes('dist/content/fetch-hook.js'));
	assert.deepEqual(resource.matches, ['http://*/*', 'https://*/*']);
});
