import assert from 'node:assert/strict';
import { Buffer } from 'node:buffer';
import { fileURLToPath } from 'node:url';
import test from 'node:test';
import { build } from 'esbuild';

const result = await build({
  entryPoints: [fileURLToPath(new URL('../src/popup/gateway-permission.ts', import.meta.url))],
  bundle: true,
  format: 'esm',
  platform: 'browser',
  write: false,
});
const gatewayPermission = await import(
  `data:text/javascript;base64,${Buffer.from(result.outputFiles[0].text).toString('base64')}`
);

test('does not remove a gateway permission that existed before enrollment', async () => {
  let requests = 0;
  let removals = 0;
  globalThis.chrome = { permissions: {
    async contains() { return true; },
    async request() { requests++; return true; },
    async remove() { removals++; return true; },
  } };

  const grant = await gatewayPermission.ensureGatewayPermission('https://gateway.example/path');
  await gatewayPermission.rollbackGatewayPermission(grant);

  assert.deepEqual(grant, { originPattern: 'https://gateway.example/*', newlyGranted: false });
  assert.equal(requests, 0);
  assert.equal(removals, 0);
});

test('rolls back an optional origin granted for a failed enrollment attempt', async () => {
  const removed = [];
  globalThis.chrome = { permissions: {
    async contains() { return false; },
    async request(permission) {
      assert.deepEqual(permission, { origins: ['https://gateway.example/*'] });
      return true;
    },
    async remove(permission) { removed.push(permission); return true; },
  } };

  const grant = await gatewayPermission.ensureGatewayPermission('https://gateway.example');
  await gatewayPermission.rollbackGatewayPermission(grant);

  assert.equal(grant.newlyGranted, true);
  assert.deepEqual(removed, [{ origins: ['https://gateway.example/*'] }]);
});

test('reports denied optional gateway access', async () => {
  globalThis.chrome = { permissions: {
    async contains() { return false; },
    async request() { return false; },
  } };
  await assert.rejects(
    gatewayPermission.ensureGatewayPermission('https://gateway.example'),
    /permission was not granted/,
  );
});

test('requests only missing browser-wide quarantine origins and rolls back only those it granted', async () => {
  const requested = [];
  const removed = [];
  globalThis.chrome = { permissions: {
    async contains({ origins }) { return origins[0] === 'https://*/*'; },
    async request(permission) { requested.push(permission); return true; },
    async remove(permission) { removed.push(permission); return true; },
  } };

  const grant = await gatewayPermission.ensureQuarantinePermission();
  assert.deepEqual(grant, { newlyGrantedOrigins: ['http://*/*'] });
  assert.deepEqual(requested, [{ origins: ['http://*/*'] }]);
  await gatewayPermission.rollbackQuarantinePermission(grant);
  assert.deepEqual(removed, [{ origins: ['http://*/*'] }]);
});

test('does not claim pre-existing browser-wide permission ownership', async () => {
  let requests = 0;
  let removals = 0;
  globalThis.chrome = { permissions: {
    async contains() { return true; },
    async request() { requests++; return true; },
    async remove() { removals++; return true; },
  } };

  const grant = await gatewayPermission.ensureQuarantinePermission();
  await gatewayPermission.rollbackQuarantinePermission(grant);
  assert.deepEqual(grant, { newlyGrantedOrigins: [] });
  assert.equal(requests, 0);
  assert.equal(removals, 0);
});

test('refuses enrollment quarantine when browser-wide coverage is denied', async () => {
  globalThis.chrome = { permissions: {
    async contains() { return false; },
    async request() { return false; },
  } };
  await assert.rejects(
    gatewayPermission.ensureQuarantinePermission(),
    /Browser-wide protection permission was not granted/,
  );
});
