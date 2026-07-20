// event-queue.ts — batch sensor events and POST to /v1/sensor/events with retry.
//
// Uses chrome.alarms for the flush timer instead of setInterval,
// because MV3 service workers are killed after ~30s of inactivity
// and setInterval dies with them.

import { API_PATHS, EVENT_BATCH_SIZE, MAX_EVENT_QUEUE, MAX_RETRY } from '../shared/constants.js';
import { sameEnrollmentIdentity, toEnrollmentIdentity } from '../shared/enrollment-identity.js';
import { gatewayRequestSignal } from '../shared/network-timeout.js';
import { getAccessToken, getEnrollmentIdentity, refreshToken } from './auth.js';
import type { EnrollmentIdentity } from '../shared/enrollment-identity.js';
import type { SensorEvent } from '../shared/types.js';

const QUEUE_KEY = 'event_queue';
const FLUSH_ALARM = 'wcf-event-flush';

// Module-level promise chain used as a mutex so all read-modify-write
// operations on the queue storage run strictly one at a time.
let queueLock: Promise<void> = Promise.resolve();

// In-flight flush guard: if a flush is already running, subsequent callers
// await the same promise instead of starting a second concurrent flush.
let flushInFlight: Promise<void> | null = null;

export async function enqueueEvent(event: SensorEvent): Promise<void> {
  await withQueueLock(async () => {
    const { event_queue = [] } = await chrome.storage.local.get(QUEUE_KEY) as { event_queue?: SensorEvent[] };
    const queue = Array.isArray(event_queue) ? event_queue : [];
    const bounded = boundEventQueue([...queue, { ...event, id: event.id || crypto.randomUUID() }]);
    await chrome.storage.local.set({ [QUEUE_KEY]: bounded });
    console.log('[wcf-sensor] event queued, queue size:', bounded.length);

    if (bounded.length >= EVENT_BATCH_SIZE) {
      // Trigger flush outside the lock so the lock is released first,
      // allowing flush to acquire it for the splice/persist step.
      // We intentionally don't await here — the flush runs independently.
      flush().catch(e => console.warn('[wcf-sensor] enqueue-triggered flush error:', e));
    }
  });
}

export async function clearEventQueue(): Promise<void> {
  await withQueueLock(async () => {
    await chrome.storage.local.set({ [QUEUE_KEY]: [] });
  });
}

export async function eventQueueLength(): Promise<number> {
  let length = 0;
  await withQueueLock(async () => {
    const { event_queue = [] } = await chrome.storage.local.get(QUEUE_KEY) as {
      event_queue?: SensorEvent[];
    };
    length = Array.isArray(event_queue) ? event_queue.length : 0;
  });
  return length;
}

export async function flush(): Promise<void> {
  // If a flush is already in flight, await it and return — don't start another.
  if (flushInFlight) {
    await flushInFlight;
    return;
  }

  flushInFlight = _doFlush().finally(() => {
    flushInFlight = null;
  });
  await flushInFlight;
}

async function _doFlush(): Promise<void> {
  // Splice the batch out of storage under the queue lock.
  let batch: SensorEvent[] = [];
  let enrollment: EnrollmentIdentity | null = null;
  await withQueueLock(async () => {
    const { event_queue = [], app_id, gateway_url } = await chrome.storage.local.get([
      QUEUE_KEY, 'app_id', 'gateway_url',
    ]) as { event_queue?: SensorEvent[]; app_id?: string; gateway_url?: string };
    const queue = Array.isArray(event_queue) ? event_queue : [];
    if (queue.length === 0) return;
    enrollment = toEnrollmentIdentity(app_id, gateway_url);
    batch = queue.splice(0, EVENT_BATCH_SIZE);
    // Persist remaining immediately so SW restart doesn't lose them.
    await chrome.storage.local.set({ [QUEUE_KEY]: queue });
  });

  if (batch.length === 0) return;

  const expectedEnrollment = enrollment as EnrollmentIdentity | null;
  if (!expectedEnrollment) {
    console.warn('[wcf-sensor] flush: no gateway URL, re-queuing', batch.length, 'events');
    await requeue(batch);
    return;
  }

  for (let attempt = 0; attempt < MAX_RETRY; attempt++) {
    if (!await enrollmentIsCurrent(expectedEnrollment)) {
      console.warn('[wcf-sensor] flush: enrollment changed, dropping stale queued events');
      return;
    }
    const signal = gatewayRequestSignal();
    let token = await getAccessToken();
    if (!token) {
      console.log('[wcf-sensor] flush: no access token, attempting refresh');
      try { token = await refreshToken(signal); } catch (e) {
        console.warn('[wcf-sensor] flush: refresh failed:', e);
        break;
      }
    }

    try {
      if (!await enrollmentIsCurrent(expectedEnrollment)) {
        console.warn('[wcf-sensor] flush: enrollment changed, dropping stale queued events');
        return;
      }
      const url = `${expectedEnrollment.gatewayURL}${API_PATHS.EVENTS}`;
      console.log('[wcf-sensor] flush: posting', batch.length, 'events');
      const resp = await fetch(url, {
        method: 'POST',
        redirect: 'error',
        headers: {
          'Content-Type': 'application/json',
          'Authorization': `Bearer ${token}`,
        },
        body: JSON.stringify({ schema_version: 2, events: batch }),
        signal,
      });

      if (resp.ok) {
        let result: unknown;
        try { result = await resp.json(); } catch { result = null; }
        if (isCompleteSensorBatchResponse(result, batch.length)) {
          console.log('[wcf-sensor] flush: success, posted', batch.length, 'events');
          return;
        }
        console.warn('[wcf-sensor] flush: incomplete or invalid success response');
        await delay(1000 * Math.pow(2, attempt));
        continue;
      }

      if (resp.status === 401) {
        console.log('[wcf-sensor] flush: 401, refreshing token');
        if (!await enrollmentIsCurrent(expectedEnrollment)) return;
        try { await refreshToken(signal); } catch {
          console.warn('[wcf-sensor] flush: refresh after 401 failed');
          break;
        }
        continue;
      }

      console.warn('[wcf-sensor] flush: server error', resp.status);
      await delay(1000 * Math.pow(2, attempt));
    } catch (e) {
      console.warn('[wcf-sensor] flush: network error:', e);
      await delay(1000 * Math.pow(2, attempt));
    }
  }

  // All retries exhausted — re-enqueue.
  console.warn('[wcf-sensor] flush: all retries failed, re-queuing', batch.length, 'events');
  await requeue(batch, expectedEnrollment);
}

export function isCompleteSensorBatchResponse(value: unknown, batchLength: number): boolean {
  if (typeof value !== 'object' || value === null) return false;
  const response = value as Record<string, unknown>;
  return response.schema_version === 2 &&
    response.accepted === batchLength && response.rejected === 0;
}

async function requeue(
  events: SensorEvent[],
  expectedEnrollment?: EnrollmentIdentity,
): Promise<void> {
  await withQueueLock(async () => {
    const { event_queue = [], app_id, gateway_url } = await chrome.storage.local.get([
      QUEUE_KEY, 'app_id', 'gateway_url',
    ]) as { event_queue?: SensorEvent[]; app_id?: string; gateway_url?: string };
    if (expectedEnrollment && !sameEnrollmentIdentity(
      expectedEnrollment,
      toEnrollmentIdentity(app_id, gateway_url),
    )) return;
    const queue = Array.isArray(event_queue) ? event_queue : [];
    await chrome.storage.local.set({ [QUEUE_KEY]: boundEventQueue([...events, ...queue]) });
  });
}

async function enrollmentIsCurrent(expected: EnrollmentIdentity): Promise<boolean> {
  return sameEnrollmentIdentity(expected, await getEnrollmentIdentity());
}

function withQueueLock(operation: () => Promise<void>): Promise<void> {
  const run = queueLock.catch(() => undefined).then(operation);
  // Keep the mutex usable after a transient storage failure while still
  // returning the original rejection to the caller that observed it.
  queueLock = run.then(() => undefined, () => undefined);
  return run;
}

export function boundEventQueue(events: SensorEvent[]): SensorEvent[] {
  return events.length > MAX_EVENT_QUEUE ? events.slice(-MAX_EVENT_QUEUE) : events;
}

function delay(ms: number): Promise<void> {
  return new Promise(resolve => setTimeout(resolve, ms));
}

// Use chrome.alarms instead of setInterval — survives SW restarts.
export function startFlushTimer(): void {
  chrome.alarms.create(FLUSH_ALARM, { periodInMinutes: 0.5 }); // 30 seconds
  console.log('[wcf-sensor] flush alarm created');
}

// Register alarm handler at module scope for MV3.
chrome.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name === FLUSH_ALARM) {
    flush().catch(e => console.warn('[wcf-sensor] alarm flush error:', e));
  }
});
