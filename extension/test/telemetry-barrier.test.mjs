import assert from 'node:assert/strict';
import { Buffer } from 'node:buffer';
import { fileURLToPath } from 'node:url';
import test from 'node:test';
import { build } from 'esbuild';

const result = await build({
  entryPoints: [fileURLToPath(new URL('../src/background/telemetry-barrier.ts', import.meta.url))],
  bundle: true,
  format: 'esm',
  platform: 'browser',
  write: false,
});
const { TelemetryBarrier, TelemetryBarrierError } = await import(
  `data:text/javascript;base64,${Buffer.from(result.outputFiles[0].text).toString('base64')}`
);

function deferred() {
  let resolve;
  let reject;
  const promise = new Promise((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

test('completes only after awaiting the sensor flush even when the stored queue is empty', async () => {
  const barrier = new TelemetryBarrier();
  let flushes = 0;

  const completion = await barrier.waitForCompletion({
    flushSensorEvents: async () => { flushes++; },
    queuedSensorEvents: async () => 0,
    timeoutMs: 100,
  });

  assert.equal(flushes, 1);
  assert.deepEqual(completion, {
    pending_usage_posts: 0,
    queued_sensor_events: 0,
    sensor_flushes: 1,
  });
});

test('waits for a pending usage POST before completing', async () => {
  const barrier = new TelemetryBarrier();
  const usage = deferred();
  barrier.track('usage', usage.promise, response => response.ok === true);
  let settled = false;

  const completion = barrier.waitForCompletion({
    flushSensorEvents: async () => undefined,
    queuedSensorEvents: async () => 0,
    timeoutMs: 100,
  }).then(value => {
    settled = true;
    return value;
  });
  await Promise.resolve();
  assert.equal(settled, false);
  assert.equal(barrier.pendingUsagePosts, 1);

  usage.resolve({ ok: true });
  await completion;
  assert.equal(barrier.pendingUsagePosts, 0);
});

test('flushes every queued sensor batch before reporting success', async () => {
  const barrier = new TelemetryBarrier();
  let queued = 45;
  let flushes = 0;

  const completion = await barrier.waitForCompletion({
    flushSensorEvents: async () => {
      flushes++;
      queued = Math.max(0, queued - 20);
    },
    queuedSensorEvents: async () => queued,
    timeoutMs: 100,
  });

  assert.equal(flushes, 3);
  assert.equal(completion.queued_sensor_events, 0);
});

test('reports a rejected usage POST without changing the original operation result', async () => {
  const barrier = new TelemetryBarrier();
  const usage = Promise.reject(new Error('gateway rejected usage'));
  assert.equal(barrier.track('usage', usage), usage);
  await assert.rejects(usage, /gateway rejected usage/);

  await assert.rejects(
    barrier.waitForCompletion({
      flushSensorEvents: async () => undefined,
      queuedSensorEvents: async () => 0,
      timeoutMs: 100,
    }),
    error => error instanceof TelemetryBarrierError && error.code === 'usage_post_failed',
  );
});

test('fails when a sensor flush makes no progress', async () => {
  const barrier = new TelemetryBarrier();
  await assert.rejects(
    barrier.waitForCompletion({
      flushSensorEvents: async () => undefined,
      queuedSensorEvents: async () => 1,
      timeoutMs: 100,
    }),
    error => error instanceof TelemetryBarrierError && error.code === 'sensor_flush_failed',
  );
});

test('times out while a usage POST remains pending', async () => {
  const barrier = new TelemetryBarrier();
  barrier.track('usage', new Promise(() => undefined));

  await assert.rejects(
    barrier.waitForCompletion({
      flushSensorEvents: async () => undefined,
      queuedSensorEvents: async () => 0,
      timeoutMs: 10,
    }),
    error => error instanceof TelemetryBarrierError && error.code === 'telemetry_timeout',
  );
});
