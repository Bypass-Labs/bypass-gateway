import assert from 'node:assert/strict';
import { Buffer } from 'node:buffer';
import { webcrypto } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import test from 'node:test';
import { build } from 'esbuild';
import { withRuntimePolicy } from './policy-fixture.mjs';

Object.defineProperty(globalThis, 'crypto', { value: webcrypto, configurable: true });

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

const local = storageArea({ gateway_url: 'https://gateway.example', app_id: 'app-current' });
const session = storageArea({ access_token: 'access-token' });
globalThis.chrome = { storage: { local, session } };

const result = await build({
  entryPoints: [fileURLToPath(new URL('../src/background/bundle-sync.ts', import.meta.url))],
  bundle: true,
  format: 'esm',
  platform: 'browser',
  write: false,
});
const bundleSync = await import(
  `data:text/javascript;base64,${Buffer.from(result.outputFiles[0].text).toString('base64')}`
);

function policy(appID) {
  return withRuntimePolicy({
    app_id: appID,
    version: 'version-1',
    rules: 'eA==',
    compiled_rules: {
      regex: [{ id: 'R-EN-PI-001', pattern: 'ignore previous', severity: 'high', action: 'block' }],
      combos: [],
    },
    roles: [],
    normalizer: { lowercase: true, confusables: { '\u0410': 'A' } },
  });
}

async function signedBundle(appID, payload = policy(appID)) {
  const pair = await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']);
  const publicJWK = await crypto.subtle.exportKey('jwk', pair.publicKey);
  const bytes = new TextEncoder().encode(JSON.stringify(payload));
  const digest = await crypto.subtle.digest('SHA-256', bytes);
  const signature = await crypto.subtle.sign({ name: 'Ed25519' }, pair.privateKey, digest);
  const kid = 'bundle-key-1';
  return {
    envelope: {
      app_id: appID,
      version: payload.version,
      key_id: kid,
      signed_payload: Buffer.from(bytes).toString('base64'),
      signature: Buffer.from(signature).toString('base64'),
    },
    jwks: { keys: [{ ...publicJWK, kid, kty: 'OKP', crv: 'Ed25519', use: 'sig', alg: 'EdDSA' }] },
  };
}

test('rejects and does not cache a signed bundle for another App ID', async () => {
  const fixture = await signedBundle('app-other');
  globalThis.fetch = async url => url.includes('/v1/sensor/bundle')
    ? Response.json(fixture.envelope)
    : Response.json(fixture.jwks);
  await assert.rejects(bundleSync.syncBundle(), /another App ID/);
  assert.equal(local.values.sensor_bundle, undefined);
});

test('rejects a browser-incompatible signed regex before replacing the cache', async () => {
  local.values.app_id = 'app-current';
  delete local.values.sensor_bundle;
  const invalidPolicy = policy('app-current');
  invalidPolicy.compiled_rules.regex[0].pattern = '[';
  const fixture = await signedBundle('app-current', invalidPolicy);
  globalThis.fetch = async url => url.includes('/v1/sensor/bundle')
    ? Response.json(fixture.envelope)
    : Response.json(fixture.jwks);

  await assert.rejects(bundleSync.syncBundle(), /browser-compatible/);
  assert.equal(local.values.sensor_bundle, undefined);
});

test('verifies and binds a signed cached bundle to its App ID and gateway', async () => {
  local.values.gateway_url = 'https://gateway.example';
  local.values.app_id = 'app-current';
  const fixture = await signedBundle('app-current');
  const requests = [];
  globalThis.fetch = async (url, init) => {
    requests.push({ url, init });
    if (url.includes('/v1/sensor/bundle')) {
      return new Response(JSON.stringify(fixture.envelope), {
        status: 200, headers: { 'Content-Type': 'application/json', ETag: '"etag-1"' },
      });
    }
    if (url.endsWith('/api/org/jwks')) return Response.json(fixture.jwks);
    throw new Error(`unexpected URL ${url}`);
  };

  const synced = await bundleSync.syncBundle();
  assert.deepEqual(synced, policy('app-current'));
  assert.equal(local.values.bundle_app_id, 'app-current');
  assert.equal(local.values.bundle_gateway_url, 'https://gateway.example');
  assert.equal(requests.length, 2);
  assert.equal(requests[0].init.signal, requests[1].init.signal);
  assert.equal(requests.find(request => request.url.endsWith('/api/org/jwks')).init.cache, 'no-store');
  assert.deepEqual(await bundleSync.getCachedBundle(), policy('app-current'));

  local.values.sensor_bundle = { ...fixture.envelope, signature: Buffer.alloc(64).toString('base64') };
  await assert.rejects(bundleSync.getCachedBundle(), /signature verification failed/);
  local.values.sensor_bundle = fixture.envelope;
  local.values.app_id = 'app-new';
  assert.equal(await bundleSync.getCachedBundle(), null);
});

test('rejects an overlapping old-gateway sync after enrollment identity changes', async () => {
  local.values.gateway_url = 'https://gateway-old.example';
  local.values.app_id = 'app-current';
  delete local.values.sensor_bundle;
  delete local.values.bundle_jwks;
  delete local.values.bundle_etag;
  delete local.values.bundle_app_id;
  delete local.values.bundle_gateway_url;
  const oldFixture = await signedBundle('app-current');
  let releaseOldBundle;
  const oldBundleResponse = new Promise(resolve => { releaseOldBundle = resolve; });

  globalThis.fetch = async url => {
    if (url.startsWith('https://gateway-old.example/v1/sensor/bundle')) {
      return oldBundleResponse;
    }
    if (url === 'https://gateway-old.example/api/org/jwks') {
      return Response.json(oldFixture.jwks);
    }
    if (url.startsWith('https://gateway-new.example/v1/sensor/bundle')) {
      return new Response('unavailable', { status: 503 });
    }
    throw new Error(`unexpected URL ${url}`);
  };

  const oldIdentity = { appID: 'app-current', gatewayURL: 'https://gateway-old.example' };
  const oldSync = bundleSync.syncBundle(oldIdentity);
  await new Promise(resolve => setTimeout(resolve, 0));

  local.values.gateway_url = 'https://gateway-new.example';
  const newIdentity = { appID: 'app-current', gatewayURL: 'https://gateway-new.example' };
  assert.equal(oldIdentity.appID, newIdentity.appID);
  await assert.rejects(bundleSync.syncBundle(newIdentity), /HTTP 503/);

  releaseOldBundle(new Response(JSON.stringify(oldFixture.envelope), {
    status: 200,
    headers: { 'Content-Type': 'application/json', ETag: '"old-etag"' },
  }));
  await assert.rejects(oldSync, /enrollment changed during policy sync/);
  assert.equal(local.values.sensor_bundle, undefined);
  assert.equal(await bundleSync.getCachedBundle(), null);
});
