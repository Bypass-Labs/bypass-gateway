import assert from 'node:assert/strict';
import { Buffer } from 'node:buffer';
import { fileURLToPath } from 'node:url';
import test from 'node:test';
import { build } from 'esbuild';

const listeners = [];
globalThis.chrome = { webRequest: { onBeforeRequest: {
  addListener(listener, filter) { listeners.push({ listener, filter }); },
} } };

const result = await build({
  entryPoints: [fileURLToPath(new URL('../src/background/web-request.ts', import.meta.url))],
  bundle: true,
  format: 'esm',
  platform: 'browser',
  write: false,
});
const observer = await import(
  `data:text/javascript;base64,${Buffer.from(result.outputFiles[0].text).toString('base64')}`
);

test('registers a browser-wide main-frame observer without permanent manifest access', () => {
  const mainFrame = listeners.find(item => item.filter.types?.includes('main_frame'));
  assert.deepEqual(mainFrame.filter, {
    urls: ['http://*/*', 'https://*/*'],
    types: ['main_frame'],
  });
});

test('main-frame policy evidence exposes only a normalized hostname to the service worker', () => {
  const hosts = [];
  observer.setMainFrameRequestObserver(hostname => hosts.push(hostname));
  const mainFrame = listeners.find(item => item.filter.types?.includes('main_frame'));

  mainFrame.listener({
    method: 'GET',
    type: 'main_frame',
    url: 'https://Unknown.Example/private/path?secret=value',
  });
  assert.deepEqual(hosts, ['unknown.example']);
});

test('main-frame observer ignores malformed event URLs without leaking them to diagnostics', () => {
  const hosts = [];
  observer.setMainFrameRequestObserver(hostname => hosts.push(hostname));
  const mainFrame = listeners.find(item => item.filter.types?.includes('main_frame'));
  mainFrame.listener({ method: 'GET', type: 'main_frame', url: 'not a URL' });
  assert.deepEqual(hosts, []);
});
