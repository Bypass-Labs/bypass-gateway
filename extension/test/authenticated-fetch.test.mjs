import assert from 'node:assert/strict';
import { Buffer } from 'node:buffer';
import { webcrypto } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import test from 'node:test';
import { build } from 'esbuild';

if (typeof globalThis.crypto === 'undefined') {
  Object.defineProperty(globalThis, 'crypto', { value: webcrypto, configurable: true });
}
Object.defineProperty(globalThis, 'navigator', {
  value: { userAgent: 'test-browser' },
  configurable: true,
});

const result = await build({
  entryPoints: [fileURLToPath(new URL('../src/background/auth.ts', import.meta.url))],
  bundle: true,
  format: 'esm',
  platform: 'browser',
  write: false,
});
const authModule = await import(
  `data:text/javascript;base64,${Buffer.from(result.outputFiles[0].text).toString('base64')}`
);

function storageArea(initial = {}) {
  const values = { ...initial };
  return {
    values,
    async get(keys) {
      const names = Array.isArray(keys) ? keys : [keys];
      return Object.fromEntries(names.map(key => [key, values[key]]));
    },
    async set(update) {
      Object.assign(values, update);
    },
  };
}

function installChrome({ accessToken = 'access-old', deviceID = 'device-test-123' } = {}) {
  const session = storageArea(accessToken ? { access_token: accessToken } : {});
  const local = storageArea({
    gateway_url: 'https://gateway.example',
    app_id: 'app-test',
    refresh_token: 'refresh-old',
    ...(deviceID ? { wcf_device_id: deviceID } : {}),
  });
  globalThis.chrome = { storage: { session, local } };
  return { session, local };
}

test('normalizes enrollment credentials without exposing an unquarantined identity', async () => {
  const { session, local } = installChrome({ accessToken: '', deviceID: '' });
  let enrollBody;
  globalThis.fetch = async (_url, init) => {
    enrollBody = JSON.parse(init.body);
    return Response.json({
      auth_token: 'access-enrolled',
      refresh_token: 'refresh-enrolled',
      project_id: 'tenant-from-project',
    });
  };

  const result = await authModule.requestEnrollmentCredentials('https://gateway.example', 'app-test');

  assert.equal(result.tenant_id, 'tenant-from-project');
  assert.equal(session.values.access_token, undefined);
  assert.equal(local.values.tenant_id, undefined);
  assert.equal(local.values.refresh_token, 'refresh-old');
  assert.match(local.values.wcf_device_id, /^ext-[0-9a-f-]{36}$/);
  assert.equal(enrollBody.device_id, local.values.wcf_device_id);
});

test('requires HTTPS for remote enrollment gateways but allows loopback HTTP', async () => {
  installChrome({ accessToken: '', deviceID: 'device-test-123' });
  let calls = 0;
  const urls = [];
  globalThis.fetch = async url => {
    calls++;
    urls.push(url);
    return Response.json({
      auth_token: 'access', refresh_token: 'refresh', project_id: 'tenant-a',
    });
  };

  await assert.rejects(
    authModule.requestEnrollmentCredentials('http://gateway.example', 'app-test'),
    /Remote gateways must use HTTPS/,
  );
  await assert.rejects(
    authModule.requestEnrollmentCredentials('https://user:pass@gateway.example', 'app-test'),
    /must not contain credentials/,
  );
  await authModule.requestEnrollmentCredentials('http://127.0.0.1:8081/', 'app-test');
  await authModule.requestEnrollmentCredentials('http://[::1]:8081/', 'app-test');
  await authModule.requestEnrollmentCredentials('https://Gateway.Example./', 'app-test');
  assert.equal(calls, 3);
  assert.equal(urls.at(-1), 'https://gateway.example/api/client/enroll');
});

test('adds the access token and returns non-OK responses to the caller', async () => {
  installChrome();
  const calls = [];
  globalThis.fetch = async (url, init) => {
    calls.push({ url, init });
    return new Response('failed', { status: 500 });
  };

  const response = await authModule.authenticatedFetch('https://gateway.example/resource', {
    headers: { 'X-Test': 'kept' },
  });

  assert.equal(response.status, 500);
  assert.equal(calls.length, 1);
  assert.equal(new Headers(calls[0].init.headers).get('Authorization'), 'Bearer access-old');
  assert.equal(new Headers(calls[0].init.headers).get('X-Test'), 'kept');
  assert.equal(calls[0].init.redirect, 'error');
});

test('refreshes once after a 401 and retries with the rotated token', async () => {
  const { session, local } = installChrome();
  const calls = [];
  globalThis.fetch = async (url, init) => {
    calls.push({ url, init });
    if (url.endsWith('/api/client/refresh')) {
      return Response.json({ auth_token: 'access-new', refresh_token: 'refresh-new' });
    }
    if (calls.filter(call => call.url.endsWith('/resource')).length === 1) {
      return new Response('expired', { status: 401 });
    }
    return new Response(null, { status: 204 });
  };

  const response = await authModule.authenticatedFetch('https://gateway.example/resource', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: '{}',
  });

  assert.equal(response.status, 204);
  assert.deepEqual(calls.map(call => call.url), [
    'https://gateway.example/resource',
    'https://gateway.example/api/client/refresh',
    'https://gateway.example/resource',
  ]);
  assert.equal(new Headers(calls[0].init.headers).get('Authorization'), 'Bearer access-old');
  assert.equal(new Headers(calls[2].init.headers).get('Authorization'), 'Bearer access-new');
  assert.deepEqual(JSON.parse(calls[1].init.body), {
    app_id: 'app-test',
    refresh_token: 'refresh-old',
    device_id: 'device-test-123',
  });
  assert.equal(session.values.access_token, 'access-new');
  assert.equal(local.values.refresh_token, 'refresh-new');
});

test('does not retry more than once when the retried request is also unauthorized', async () => {
  installChrome();
  let resourceCalls = 0;
  let refreshCalls = 0;
  globalThis.fetch = async (url) => {
    if (url.endsWith('/api/client/refresh')) {
      refreshCalls++;
      return Response.json({ auth_token: 'access-new', refresh_token: 'refresh-new' });
    }
    resourceCalls++;
    return new Response('unauthorized', { status: 401 });
  };

  const response = await authModule.authenticatedFetch('https://gateway.example/resource');

  assert.equal(response.status, 401);
  assert.equal(resourceCalls, 2);
  assert.equal(refreshCalls, 1);
});

test('propagates a request deadline through token refresh and the authenticated request', async () => {
  installChrome({ accessToken: '' });
  const controller = new AbortController();
  const observedSignals = [];
  globalThis.fetch = async (url, init) => {
    observedSignals.push(init.signal);
    if (url.endsWith('/api/client/refresh')) {
      return Response.json({ auth_token: 'access-new', refresh_token: 'refresh-new' });
    }
    return new Response(null, { status: 204 });
  };

  const response = await authModule.authenticatedFetch('https://gateway.example/resource', {
    signal: controller.signal,
  });

  assert.equal(response.status, 204);
  assert.deepEqual(observedSignals, [controller.signal, controller.signal]);
});

test('honors a deadline while waiting on a refresh started by another request', async () => {
  installChrome({ accessToken: '' });
  let finishRefresh;
  globalThis.fetch = async url => {
    if (!url.endsWith('/api/client/refresh')) return new Response(null, { status: 204 });
    return new Promise(resolve => { finishRefresh = resolve; });
  };

  const sharedRefresh = authModule.refreshToken();
  const controller = new AbortController();
  const request = authModule.authenticatedFetch('https://gateway.example/resource', {
    signal: controller.signal,
  });
  controller.abort(new DOMException('request timed out', 'TimeoutError'));

  await assert.rejects(request, error => error.name === 'TimeoutError');
  finishRefresh(Response.json({ auth_token: 'access-new', refresh_token: 'refresh-new' }));
  await sharedRefresh;
});
