// bundle-sync.ts — periodically fetches /v1/sensor/bundle and caches in storage.

import { API_PATHS } from '../shared/constants.js';
import { authenticatedFetch, getGatewayURL } from './auth.js';
import type { SensorBundle } from '../shared/types.js';

export async function syncBundle(): Promise<SensorBundle | null> {
  const gw = await getGatewayURL();
  const { app_id } = await chrome.storage.local.get('app_id') as { app_id?: string };
  if (!gw || !app_id) return null;

  const { bundle_etag } = await chrome.storage.local.get('bundle_etag') as { bundle_etag?: string };

  const headers: Record<string, string> = {};
  if (bundle_etag) headers['If-None-Match'] = bundle_etag;

  const resp = await authenticatedFetch(`${gw}${API_PATHS.BUNDLE}?app_id=${encodeURIComponent(app_id)}`, { headers });

  if (resp.status === 304) {
    // Not modified — return cached.
    const { sensor_bundle } = await chrome.storage.local.get('sensor_bundle') as { sensor_bundle?: SensorBundle };
    return sensor_bundle ?? null;
  }

  if (!resp.ok) {
    console.warn('[wcf-sensor] bundle sync failed:', resp.status);
    return null;
  }

  const bundle: SensorBundle = await resp.json();
  const etag = resp.headers.get('ETag') ?? '';

  await chrome.storage.local.set({
    sensor_bundle: bundle,
    bundle_etag: etag,
    last_sync: new Date().toISOString(),
  });

  return bundle;
}

export async function getCachedBundle(): Promise<SensorBundle | null> {
  const { sensor_bundle } = await chrome.storage.local.get('sensor_bundle') as { sensor_bundle?: SensorBundle };
  return sensor_bundle ?? null;
}
