// event-queue.ts — batch sensor events and POST to /v1/sensor/events with retry.

import { API_PATHS, EVENT_BATCH_SIZE, EVENT_FLUSH_INTERVAL_MS, MAX_RETRY } from '../shared/constants.js';
import { getAccessToken, getGatewayURL, refreshToken } from './auth.js';
import type { SensorEvent } from '../shared/types.js';

const QUEUE_KEY = 'event_queue';

export async function enqueueEvent(event: SensorEvent): Promise<void> {
  const { event_queue = [] } = await chrome.storage.local.get(QUEUE_KEY);
  event_queue.push(event);
  await chrome.storage.local.set({ [QUEUE_KEY]: event_queue });

  if (event_queue.length >= EVENT_BATCH_SIZE) {
    await flush();
  }
}

export async function flush(): Promise<void> {
  const { event_queue = [] } = await chrome.storage.local.get(QUEUE_KEY);
  if (event_queue.length === 0) return;

  const batch: SensorEvent[] = event_queue.splice(0, EVENT_BATCH_SIZE);
  // Persist remaining immediately so SW restart doesn't lose them.
  await chrome.storage.local.set({ [QUEUE_KEY]: event_queue });

  const gw = await getGatewayURL();
  if (!gw) {
    // Re-enqueue on failure.
    await requeue(batch);
    return;
  }

  for (let attempt = 0; attempt < MAX_RETRY; attempt++) {
    let token = await getAccessToken();
    if (!token) {
      try { token = await refreshToken(); } catch { break; }
    }

    try {
      const resp = await fetch(`${gw}${API_PATHS.EVENTS}`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Authorization': `Bearer ${token}`,
        },
        body: JSON.stringify({ events: batch }),
      });

      if (resp.ok) return; // success

      if (resp.status === 401) {
        // Token expired — refresh and retry.
        try { await refreshToken(); } catch { break; }
        continue;
      }

      // Server error — backoff and retry.
      await delay(1000 * Math.pow(2, attempt));
    } catch {
      await delay(1000 * Math.pow(2, attempt));
    }
  }

  // All retries exhausted — re-enqueue.
  await requeue(batch);
}

async function requeue(events: SensorEvent[]): Promise<void> {
  const { event_queue = [] } = await chrome.storage.local.get(QUEUE_KEY);
  await chrome.storage.local.set({ [QUEUE_KEY]: [...events, ...event_queue] });
}

function delay(ms: number): Promise<void> {
  return new Promise(resolve => setTimeout(resolve, ms));
}

export function startFlushTimer(): void {
  setInterval(() => flush(), EVENT_FLUSH_INTERVAL_MS);
}
