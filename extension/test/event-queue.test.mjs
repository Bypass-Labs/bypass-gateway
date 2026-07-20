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

const local = storageArea({
  gateway_url: 'https://gateway.example',
  app_id: 'app-current',
});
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
  let requestSignal;
  globalThis.fetch = async (_url, init) => {
    posted = JSON.parse(init.body);
    requestSignal = init.signal;
    return Response.json({ schema_version: 2, accepted: 1, rejected: 0 });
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
  assert.equal(posted.schema_version, 2);
  assert.equal(posted.events[0].id, eventID);
  assert.ok(requestSignal instanceof AbortSignal);
  assert.deepEqual(local.values.event_queue, []);
});

test('requires an exact schema-v2 acknowledgement before dropping a batch', () => {
  assert.equal(queueModule.isCompleteSensorBatchResponse(
    { schema_version: 2, accepted: 2, rejected: 0 }, 2,
  ), true);
  assert.equal(queueModule.isCompleteSensorBatchResponse(
    { schema_version: 2, accepted: 1, rejected: 1 }, 2,
  ), false);
  assert.equal(queueModule.isCompleteSensorBatchResponse(
    { accepted: 2, rejected: 0 }, 2,
  ), false);
  assert.equal(queueModule.isCompleteSensorBatchResponse(null, 2), false);
});

test('retries a partial 2xx acknowledgement without losing the extracted event', async () => {
  local.values.gateway_url = 'https://gateway.example';
  local.values.app_id = 'app-current';
  local.values.event_queue = [];
  let requests = 0;
  globalThis.fetch = async () => {
    requests++;
    if (requests === 1) {
      return Response.json({ schema_version: 2, accepted: 0, rejected: 1 });
    }
    return Response.json({ schema_version: 2, accepted: 1, rejected: 0 });
  };
  await queueModule.enqueueEvent({
    type: 'block', domain: 'chatgpt.com', timestamp: new Date().toISOString(),
    tenant: 'tenant-a', device_id: 'device-a', verdict: 'block',
  });

  await queueModule.flush();

  assert.equal(requests, 2);
  assert.deepEqual(local.values.event_queue, []);
});

test('recovers the queue mutex after a transient storage failure', async () => {
  const originalSet = local.set;
  let failNext = true;
  local.set = async update => {
    if (failNext) {
      failNext = false;
      throw new Error('storage unavailable');
    }
    return originalSet.call(local, update);
  };

  await assert.rejects(queueModule.enqueueEvent({
    type: 'discovery', domain: 'claude.ai', timestamp: new Date().toISOString(), tenant: 'tenant-a',
  }), /storage unavailable/);
  await queueModule.enqueueEvent({
    type: 'discovery', domain: 'gemini.google.com', timestamp: new Date().toISOString(), tenant: 'tenant-a',
  });

  local.set = originalSet;
  assert.equal(local.values.event_queue.at(-1).domain, 'gemini.google.com');
});

test('bounds persistent telemetry while retaining the newest events', () => {
  const events = Array.from({ length: 510 }, (_, index) => ({ id: String(index) }));
  const bounded = queueModule.boundEventQueue(events);
  assert.equal(bounded.length, 500);
  assert.equal(bounded[0].id, '10');
  assert.equal(bounded.at(-1).id, '509');
});

test('serializes transition queue clearing after an in-flight enqueue', async () => {
  local.values.event_queue = [];
  const originalGet = local.get;
  let releaseRead;
  const readGate = new Promise(resolve => { releaseRead = resolve; });
  let readStarted;
  const started = new Promise(resolve => { readStarted = resolve; });
  let delayed = false;
  local.get = async keys => {
    if (!delayed && keys === 'event_queue') {
      delayed = true;
      readStarted();
      await readGate;
    }
    return originalGet.call(local, keys);
  };

  const enqueue = queueModule.enqueueEvent({
    type: 'discovery', domain: 'old.example', timestamp: new Date().toISOString(), tenant: 'old',
  });
  await started;
  const clear = queueModule.clearEventQueue();
  releaseRead();
  await Promise.all([enqueue, clear]);

  local.get = originalGet;
  assert.deepEqual(local.values.event_queue, []);
});

test('drops an extracted old-identity batch instead of sending it to a new gateway', async () => {
  local.values.gateway_url = 'https://gateway-old.example';
  local.values.app_id = 'app-current';
  local.values.event_queue = [{
    id: 'old-event',
    type: 'block',
    domain: 'chatgpt.com',
    timestamp: new Date().toISOString(),
    tenant: 'tenant-old',
  }];
  const originalGet = local.get;
  let identityReads = 0;
  local.get = async keys => {
    if (Array.isArray(keys) && keys.includes('gateway_url')) {
      identityReads++;
      if (identityReads === 2) local.values.gateway_url = 'https://gateway-new.example';
    }
    return originalGet.call(local, keys);
  };
  let requests = 0;
  globalThis.fetch = async () => {
    requests++;
    return new Response(null, { status: 204 });
  };

  await queueModule.flush();

  local.get = originalGet;
  assert.equal(requests, 0);
  assert.deepEqual(local.values.event_queue, []);
});
