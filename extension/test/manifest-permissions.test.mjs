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
  assert.ok(manifest.host_permissions.includes('https://platform.claude.com/*'));
  assert.ok(manifest.host_permissions.includes('https://bridge.claudeusercontent.com/*'));
  assert.ok(manifest.host_permissions.includes('http://[::1]/*'));
});

test('ships static Claude coverage for signed first-party alias surfaces', () => {
  const matches = new Set(manifest.content_scripts.flatMap(script => script.matches ?? []));
  assert.ok(matches.has('https://claude.ai/*'));
  assert.ok(matches.has('https://platform.claude.com/*'));
});

test('publishes a deterministic URL-free application-policy block page', async () => {
	const resource = manifest.web_accessible_resources.find(item =>
		item.resources.includes('dist/blocked/blocked.html'));
	assert.deepEqual(resource.matches, ['http://*/*', 'https://*/*']);
	const html = await readFile(new URL('../src/blocked/blocked.html', import.meta.url), 'utf8');
	assert.match(html, /Bypass Gateway/);
	assert.match(html, /Application access blocked/);
	assert.match(html, /Policy decision: block/);
	assert.doesNotMatch(html, /location\.|document\.URL|URLSearchParams/);
});

test('exposes the capture hook to user-granted HTTP and HTTPS monitor coverage', () => {
	const resource = manifest.web_accessible_resources.find(item =>
		item.resources.includes('dist/content/fetch-hook.js'));
	assert.deepEqual(resource.matches, ['http://*/*', 'https://*/*']);
});

test('uses the complete Bypass Gateway icon set for the extension and browser action', async () => {
	const expectedIcons = {
		'16': 'icons/icon-16.png',
		'32': 'icons/icon-32.png',
		'48': 'icons/icon-48.png',
		'128': 'icons/icon-128.png',
	};
	assert.deepEqual(manifest.icons, expectedIcons);
	assert.deepEqual(manifest.action.default_icon, expectedIcons);

	const popup = await readFile(new URL('../src/popup/popup.html', import.meta.url), 'utf8');
	assert.match(popup, /src="\.\.\/\.\.\/icons\/webcook-shield\.svg"/);
	assert.doesNotMatch(popup, /M4 12\.5l5 5 11-11/);

	const shield = await readFile(new URL('../icons/webcook-shield.svg', import.meta.url), 'utf8');
	assert.match(shield, /fill="#E8391F"/);
	assert.match(shield, /fill="#161311"/);
	assert.match(shield, /fill="#F5F4F0"/);
	assert.doesNotMatch(shield, /<script|https?:\/\/(?!www\.w3\.org)/i);

	const overlay = await readFile(new URL('../src/content/overlay.ts', import.meta.url), 'utf8');
	assert.match(overlay, /viewBox="-8 -8 116 116" width="24" height="24"/);
	assert.match(overlay, /<rect x="-8" y="-8" width="116" height="116" rx="18" fill="#F5F4F0"/);

	for (const size of [16, 32, 48, 128]) {
		const icon = await readFile(new URL(`../icons/icon-${size}.png`, import.meta.url));
		assert.equal(icon.subarray(1, 4).toString('ascii'), 'PNG');
		assert.equal(icon.readUInt32BE(16), size);
		assert.equal(icon.readUInt32BE(20), size);
	}
});


test('packages local brand fonts and their licenses without broadening host permissions', async () => {
  for (const family of ['space-grotesk', 'jetbrains-mono']) {
    const font = await readFile(new URL(`../icons/fonts/${family}-latin.woff2`, import.meta.url));
    assert.equal(font.subarray(0, 4).toString('ascii'), 'wOF2');
    const license = await readFile(new URL(`../icons/fonts/${family}-OFL.txt`, import.meta.url), 'utf8');
    assert.match(license, /SIL OPEN FONT LICENSE/);
    for (const page of ['popup/popup.html', 'blocked/blocked.html']) {
      const html = await readFile(new URL(`../src/${page}`, import.meta.url), 'utf8');
      assert.ok(html.includes(`../../icons/fonts/${family}-latin.woff2`));
    }
  }
  assert.equal(manifest.name, 'Bypass Gateway Sensor');
  assert.equal(manifest.action.default_title, 'Bypass Gateway Sensor');
});
