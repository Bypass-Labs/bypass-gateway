// bundle-sync.ts — fetches, verifies, and caches signed sensor policy bundles.

import { API_PATHS } from '../shared/constants.js';
import { gatewayRequestSignal } from '../shared/network-timeout.js';
import {
  authenticatedFetch,
  getEnrollmentIdentity,
  sameEnrollmentIdentity,
} from './auth.js';
import type { EnrollmentIdentity } from './auth.js';
import {
  validateGatewayJWKSet,
  validateSignedSensorBundle,
  verifySignedSensorBundle,
} from './bundle-verifier.js';
import type { GatewayJWKSet } from './bundle-verifier.js';
import type { SensorBundle, SignedSensorBundle } from '../shared/types.js';

export async function syncBundle(
  requestedIdentity?: EnrollmentIdentity,
): Promise<SensorBundle | null> {
  const identity = requestedIdentity ?? await getEnrollmentIdentity();
  if (!identity) return null;
  await requireCurrentEnrollment(identity);
  const { appID, gatewayURL } = identity;

  const { bundle_etag, bundle_app_id, bundle_gateway_url } = await chrome.storage.local.get([
    'bundle_etag', 'bundle_app_id', 'bundle_gateway_url',
  ]) as { bundle_etag?: string; bundle_app_id?: string; bundle_gateway_url?: string };
  const headers: Record<string, string> = {};
  if (bundle_etag && bundle_app_id === appID && bundle_gateway_url === gatewayURL) {
    headers['If-None-Match'] = bundle_etag;
  }

  const signal = gatewayRequestSignal();
  const response = await authenticatedFetch(
    `${gatewayURL}${API_PATHS.BUNDLE}?app_id=${encodeURIComponent(appID)}`,
    { headers, signal },
  );

  if (response.status === 304) {
    const { sensor_bundle, bundle_app_id: cachedAppID, bundle_gateway_url: cachedGateway } =
      await chrome.storage.local.get(['sensor_bundle', 'bundle_app_id', 'bundle_gateway_url']) as {
        sensor_bundle?: SignedSensorBundle;
        bundle_app_id?: string;
        bundle_gateway_url?: string;
      };
    if (!sensor_bundle || cachedAppID !== appID || cachedGateway !== gatewayURL) {
      throw new Error('gateway returned 304 without a matching signed bundle');
    }
    const jwks = await fetchGatewayJWKSet(gatewayURL, signal);
    const bundle = await verifySignedSensorBundle(sensor_bundle, jwks, appID);
    await requireCurrentEnrollment(identity);
    await chrome.storage.local.set({ bundle_jwks: jwks, last_sync: new Date().toISOString() });
    await requireCurrentEnrollment(identity);
    return bundle;
  }

  if (!response.ok) throw new Error(`bundle sync failed: HTTP ${response.status}`);

  const envelope = validateSignedSensorBundle(await response.json());
  if (envelope.app_id !== appID) throw new Error('gateway returned a bundle for another App ID');
  const jwks = await fetchGatewayJWKSet(gatewayURL, signal);
  const bundle = await verifySignedSensorBundle(envelope, jwks, appID);
  const etag = response.headers.get('ETag') ?? '';

  await requireCurrentEnrollment(identity);
  await chrome.storage.local.set({
    sensor_bundle: envelope,
    bundle_jwks: jwks,
    bundle_etag: etag,
    bundle_app_id: appID,
    bundle_gateway_url: gatewayURL,
    last_sync: new Date().toISOString(),
  });
  await requireCurrentEnrollment(identity);
  return bundle;
}

export async function getCachedBundle(
  requestedIdentity?: EnrollmentIdentity,
): Promise<SensorBundle | null> {
  const identity = requestedIdentity ?? await getEnrollmentIdentity();
  if (!identity) return null;
  const { appID, gatewayURL } = identity;
  const { sensor_bundle, bundle_jwks, bundle_app_id, bundle_gateway_url, app_id } =
    await chrome.storage.local.get([
      'sensor_bundle', 'bundle_jwks', 'bundle_app_id', 'bundle_gateway_url', 'app_id',
    ]) as {
      sensor_bundle?: SignedSensorBundle;
      bundle_jwks?: GatewayJWKSet;
      bundle_app_id?: string;
      bundle_gateway_url?: string;
      app_id?: string;
    };
  if (!sensor_bundle || !bundle_jwks || !app_id || app_id.trim() !== appID ||
      bundle_app_id !== appID || bundle_gateway_url !== gatewayURL) return null;
  const bundle = await verifySignedSensorBundle(sensor_bundle, bundle_jwks, appID);
  await requireCurrentEnrollment(identity);
  return bundle;
}

async function requireCurrentEnrollment(expected: EnrollmentIdentity): Promise<void> {
  const current = await getEnrollmentIdentity();
  if (!sameEnrollmentIdentity(current, expected)) {
    throw new Error('enrollment changed during policy sync');
  }
}

async function fetchGatewayJWKSet(gatewayURL: string, signal: AbortSignal): Promise<GatewayJWKSet> {
  const response = await fetch(`${gatewayURL}${API_PATHS.JWKS}`, {
    method: 'GET',
    redirect: 'error',
    cache: 'no-store',
    headers: { Accept: 'application/json' },
    signal,
  });
  if (!response.ok) throw new Error(`gateway JWKS fetch failed: HTTP ${response.status}`);
  return validateGatewayJWKSet(await response.json());
}
