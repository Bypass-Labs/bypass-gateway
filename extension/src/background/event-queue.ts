// event-queue.ts — batch sensor events and POST to /v1/sensor/events with retry.
//
// Uses chrome.alarms for the flush timer instead of setInterval,
// because MV3 service workers are killed after ~30s of inactivity
// and setInterval dies with them.

import { API_PATHS, EVENT_BATCH_SIZE, MAX_RETRY } from '../shared/constants.js';
import { getAccessToken, getGatewayURL, refreshToken } from './auth.js';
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
  queueLock = queueLock.then(async () => {
    const { event_queue = [] } = await chrome.storage.local.get(QUEUE_KEY) as { event_queue?: SensorEvent[] };
    event_queue.push({ ...event, id: event.id || crypto.randomUUID() });
    await chrome.storage.local.set({ [QUEUE_KEY]: event_queue });
    console.log('[wcf-sensor] event queued, queue size:', event_queue.length);

    if (event_queue.length >= EVENT_BATCH_SIZE) {
      // Trigger flush outside the lock so the lock is released first,
      // allowing flush to acquire it for the splice/persist step.
      // We intentionally don't await here — the flush runs independently.
      flush().catch(e => console.warn('[wcf-sensor] enqueue-triggered flush error:', e));
    }
  });
  await queueLock;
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
  queueLock = queueLock.then(async () => {
    const { event_queue = [] } = await chrome.storage.local.get(QUEUE_KEY) as { event_queue?: SensorEvent[] };
    if (event_queue.length === 0) return;
    batch = event_queue.splice(0, EVENT_BATCH_SIZE);
    // Persist remaining immediately so SW restart doesn't lose them.
    await chrome.storage.local.set({ [QUEUE_KEY]: event_queue });
  });
  await queueLock;

  if (batch.length === 0) return;

  const gw = await getGatewayURL();
  if (!gw) {
    console.warn('[wcf-sensor] flush: no gateway URL, re-queuing', batch.length, 'events');
    await requeue(batch);
    return;
  }

  for (let attempt = 0; attempt < MAX_RETRY; attempt++) {
    let token = await getAccessToken();
    if (!token) {
      console.log('[wcf-sensor] flush: no access token, attempting refresh');
      try { token = await refreshToken(); } catch (e) {
        console.warn('[wcf-sensor] flush: refresh failed:', e);
        break;
      }
    }

    try {
      const url = `${gw}${API_PATHS.EVENTS}`;
      console.log('[wcf-sensor] flush: posting', batch.length, 'events to', url);
      const resp = await fetch(url, {
        method: 'POST',
        redirect: 'error',
        headers: {
          'Content-Type': 'application/json',
          'Authorization': `Bearer ${token}`,
        },
        body: JSON.stringify({ events: batch }),
      });

      if (resp.ok) {
        console.log('[wcf-sensor] flush: success, posted', batch.length, 'events');
        return;
      }

      if (resp.status === 401) {
        console.log('[wcf-sensor] flush: 401, refreshing token');
        try { await refreshToken(); } catch {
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
  await requeue(batch);
}

async function requeue(events: SensorEvent[]): Promise<void> {
  queueLock = queueLock.then(async () => {
    const { event_queue = [] } = await chrome.storage.local.get(QUEUE_KEY) as { event_queue?: SensorEvent[] };
    await chrome.storage.local.set({ [QUEUE_KEY]: [...events, ...event_queue] });
  });
  await queueLock;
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
