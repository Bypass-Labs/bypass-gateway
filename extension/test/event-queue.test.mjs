import assert from 'node:assert/strict';
import { Buffer } from 'node:buffer';
import { webcrypto } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import test from 'node:test';
import { build } from 'esbuild';

if (typeof globalThis.crypto === 'undefined') {
  Object.defineProperty(globalThis, 'crypto', { value: webcrypto, configurable: true });
}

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

const local = storageArea({ gateway_url: 'https://gateway.example' });
const session = storageArea({ access_token: 'access-token' });
globalThis.chrome = {
  storage: { local, session },
  alarms: {
    create() {},
    onAlarm: { addListener() {} },
  },
};

const result = await build({
  entryPoints: [fileURLToPath(new URL('../src/background/event-queue.ts', import.meta.url))],
  bundle: true,
  format: 'esm',
  platform: 'browser',
  write: false,
});
const queueModule = await import(
  `data:text/javascript;base64,${Buffer.from(result.outputFiles[0].text).toString('base64')}`
);

test('assigns one stable event id and preserves it in the posted batch', async () => {
  let posted;
  globalThis.fetch = async (_url, init) => {
    posted = JSON.parse(init.body);
    return new Response(null, { status: 204 });
  };

  await queueModule.enqueueEvent({
    type: 'block',
    domain: 'chatgpt.com',
    timestamp: new Date().toISOString(),
    tenant: 'tenant-a',
    device_id: 'device-a',
    verdict: 'block',
  });

  const queued = local.values.event_queue;
  assert.equal(queued.length, 1);
  assert.match(queued[0].id, /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
  const eventID = queued[0].id;

  await queueModule.flush();

  assert.equal(posted.events.length, 1);
  assert.equal(posted.events[0].id, eventID);
  assert.deepEqual(local.values.event_queue, []);
});
