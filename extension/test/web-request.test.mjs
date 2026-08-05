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

test('main-frame policy evidence exposes only normalized host and path to the service worker', () => {
  const requests = [];
  observer.setMainFrameRequestObserver(request => requests.push(request));
  const mainFrame = listeners.find(item => item.filter.types?.includes('main_frame'));

  mainFrame.listener({
    method: 'GET',
    type: 'main_frame',
    url: 'https://Unknown.Example/private/path?secret=value',
  });
  assert.deepEqual(requests, [{ hostname: 'unknown.example', path: '/private/path' }]);
  assert.equal(JSON.stringify(requests).includes('secret'), false);
});

test('main-frame observer ignores malformed event URLs without leaking them to diagnostics', () => {
  const requests = [];
  observer.setMainFrameRequestObserver(request => requests.push(request));
  const mainFrame = listeners.find(item => item.filter.types?.includes('main_frame'));
  mainFrame.listener({ method: 'GET', type: 'main_frame', url: 'not a URL' });
  assert.deepEqual(requests, []);
});

test('main-frame observer rejects credential-bearing URLs', () => {
  const requests = [];
  observer.setMainFrameRequestObserver(request => requests.push(request));
  const mainFrame = listeners.find(item => item.filter.types?.includes('main_frame'));
  mainFrame.listener({
    method: 'GET',
    type: 'main_frame',
    url: 'https://user:password@unknown.example/private/path',
  });
  assert.deepEqual(requests, []);
});

test('AI diagnostics recognize only current completion routes', () => {
  const apiListener = listeners.find(item => !item.filter.types);
  const originalLog = console.log;
  const logs = [];
  console.log = (...args) => logs.push(args);
  try {
    apiListener.listener({
      method: 'POST',
      url: 'https://chatgpt.com/backend-api/f/conversation',
    });
    apiListener.listener({
      method: 'POST',
      url: 'https://chatgpt.com/backend-api/f/conversation/prepare',
    });
    apiListener.listener({
      method: 'POST',
      url: 'https://claude.ai/api/organizations/o/chat_conversations/c/title',
    });
    apiListener.listener({
      method: 'POST',
      url: 'https://claude.ai/api/organizations/o/chat_conversations/c/completion',
    });
    apiListener.listener({
      method: 'POST',
      url: 'https://perplexity.ai/v1/sonar',
    });
    apiListener.listener({
      method: 'POST',
      url: 'https://gemini.google.com/v1beta/interactions',
    });
  } finally {
    console.log = originalLog;
  }

  assert.deepEqual(logs, [
    ['[wcf-sensor] AI request detected:', 'chatgpt'],
    ['[wcf-sensor] AI request detected:', 'claude'],
    ['[wcf-sensor] AI request detected:', 'perplexity'],
    ['[wcf-sensor] AI request detected:', 'gemini'],
  ]);
});
