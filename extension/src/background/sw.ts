// sw.ts — MV3 service worker: lifecycle, alarms, message router.
//
// IMPORTANT: All event listeners (webRequest, alarms, messages) must be
// registered synchronously in the top-level module scope. Chrome will NOT
// wake the SW for events whose listeners were registered asynchronously.

import { API_PATHS, BUNDLE_SYNC_INTERVAL_MIN } from '../shared/constants.js';
import { syncBundle, getCachedBundle } from './bundle-sync.js';
import { validateSensorBundle } from './bundle-policy.js';
import { clearRules, detect, isRulesReady, loadRules } from './detector.js';
import { enqueueEvent, startFlushTimer, flush } from './event-queue.js';
import {
  authenticatedFetch,
  getEnrollmentIdentity,
  isEnrolled,
} from './auth.js';
import { sameEnrollmentIdentity } from '../shared/enrollment-identity.js';
import { detectAccountContext } from './inventory.js';
import { buildUsagePayload } from './usage-payload.js';
// Importing web-request registers the webRequest listener at module scope.
import { startWebRequestObserver } from './web-request.js';
import type { EnrollmentIdentity } from '../shared/enrollment-identity.js';
import type { SensorBundle, SensorMessage, CheckVerdictResponse, GetStatusResponse, SyncBundleResponse } from '../shared/types.js';

console.log('[wcf-sensor] service worker starting');

// Access tokens are only needed by extension pages and the service worker.
chrome.storage.session.setAccessLevel({ accessLevel: 'TRUSTED_CONTEXTS' });

// ---------- lifecycle ----------

chrome.runtime.onInstalled.addListener(() => {
  chrome.alarms.create('bundle-sync', { periodInMinutes: BUNDLE_SYNC_INTERVAL_MIN });
  console.log('[wcf-sensor] installed, bundle-sync alarm set');
});

chrome.alarms.onAlarm.addListener(async (alarm) => {
  if (alarm.name === 'bundle-sync') {
    await doSync();
  }
  // Note: 'wcf-event-flush' alarm is handled in event-queue.ts
});

// Start flush timer (uses chrome.alarms, not setInterval).
startFlushTimer();

// Log that the observer is active.
startWebRequestObserver();

// Restore the last validated policy before attempting a network refresh.
const rulesInitialization = initializeRules();

// Also flush any queued events on SW startup.
flush().catch(e => console.warn('[wcf-sensor] startup flush error:', e));

// ---------- bundle sync ----------

const bundleSyncsInFlight = new Map<string, Promise<SyncBundleResponse>>();
let activePolicyIdentity: EnrollmentIdentity | null = null;

async function initializeRules(): Promise<void> {
  try {
    const identity = await getEnrollmentIdentity();
    const cached = identity ? await getCachedBundle(identity) : null;
    if (cached) {
      const validated = validateSensorBundle(cached);
      if (!identity || validated.app_id !== identity.appID) {
        throw new Error('cached policy belongs to another enrollment');
      }
      applyBundle(validated, identity);
      console.log('[wcf-sensor] restored cached policy bundle', cached.version);
    }
  } catch (err) {
    clearRules();
    activePolicyIdentity = null;
    console.warn('[wcf-sensor] cached policy rejected:', err);
  }
  try {
    if (await isEnrolled()) await doSync();
  } catch (err) {
    console.warn('[wcf-sensor] initial policy sync failed:', err);
  }
}

function applyBundle(bundle: SensorBundle, identity: EnrollmentIdentity): void {
  if (bundle.app_id !== identity.appID) {
    throw new Error('policy bundle belongs to another enrollment');
  }
  loadRules(bundle.compiled_rules.regex, bundle.compiled_rules.combos, bundle.normalizer);
  if (!isRulesReady()) throw new Error('bundle did not contain any usable regex rules');
  activePolicyIdentity = identity;
}

async function doSync(): Promise<SyncBundleResponse> {
  const identity = await getEnrollmentIdentity();
  if (!identity) return { ok: false, error: 'Extension is not enrolled.' };
  const key = JSON.stringify([identity.appID, identity.gatewayURL]);
  const existing = bundleSyncsInFlight.get(key);
  if (existing) return existing;
  const sync = performSync(identity).finally(() => {
    if (bundleSyncsInFlight.get(key) === sync) bundleSyncsInFlight.delete(key);
  });
  bundleSyncsInFlight.set(key, sync);
  return sync;
}

async function performSync(identity: EnrollmentIdentity): Promise<SyncBundleResponse> {
  try {
    const bundle = await syncBundle(identity);
    if (bundle) {
      const currentIdentity = await getEnrollmentIdentity();
      if (!sameEnrollmentIdentity(currentIdentity, identity)) {
        throw new Error('enrollment changed during policy sync');
      }
      applyBundle(bundle, identity);
      console.log('[wcf-sensor] bundle synced, loaded', bundle.compiled_rules.regex.length, 'regex rules and', bundle.compiled_rules.combos.length, 'combos');
      return { ok: true };
    }
    return { ok: false, error: 'Extension is not enrolled.' };
  } catch (err) {
    console.warn('[wcf-sensor] sync error:', err);
    return { ok: false, error: err instanceof Error ? err.message : String(err) };
  }
}

// ---------- message router ----------

chrome.runtime.onMessage.addListener(
  (msg: SensorMessage, _sender, sendResponse: (resp: unknown) => void) => {
    // Always send a response, even on rejection — otherwise the message port
    // closes with no reply and the content script's awaited verdict resolves to
    // undefined and throws (and, for block-critical checks, fails open).
    handleMessage(msg)
      .then(sendResponse)
      .catch((err) => sendResponse({ error: String(err) }));
    return true; // async response
  },
);

async function handleMessage(msg: SensorMessage): Promise<unknown> {
  switch (msg.type) {
    case 'CHECK_VERDICT': {
      await rulesInitialization;
      const identity = await getEnrollmentIdentity();
      const enrolled = await isEnrolled();
      if (!enrolled) {
        const resp: CheckVerdictResponse = {
          verdict: { action: 'allow', matched_rules: [], redactions: [] },
        };
        return resp;
      }
      if (!isRulesReady() || !sameEnrollmentIdentity(activePolicyIdentity, identity)) return {
        verdict: { action: 'block', matched_rules: ['policy-unavailable'], redactions: [] },
      } satisfies CheckVerdictResponse;
      const verdict = detect(msg.text);
      const resp: CheckVerdictResponse = { verdict };
      return resp;
    }

    case 'REPORT_DISCOVERY': {
      const acct = detectAccountContext(msg.domain);
      const { tenant_id: dTenant, wcf_device_id: dDevId } = await chrome.storage.local.get(['tenant_id', 'wcf_device_id']) as { tenant_id?: string; wcf_device_id?: string };
      await enqueueEvent({
        type: 'discovery',
        domain: msg.domain,
        timestamp: new Date().toISOString(),
        tenant: dTenant || '',
        device_id: dDevId || '',
        verdict: 'allow',
      });
      return { ok: true, account_type: acct };
    }

    case 'REPORT_BLOCK': {
      const { tenant_id: bTenant, wcf_device_id: bDevId } = await chrome.storage.local.get(['tenant_id', 'wcf_device_id']) as { tenant_id?: string; wcf_device_id?: string };
      await enqueueEvent({
        type: 'block',
        domain: msg.domain,
        timestamp: new Date().toISOString(),
        tenant: bTenant || '',
        device_id: bDevId || '',
        verdict: 'block',
        rule_ids: msg.rule_ids ?? [],
      });
      return { ok: true };
    }

    case 'REPORT_FLAG': {
      const { tenant_id: fTenant, wcf_device_id: fDevID } = await chrome.storage.local.get(['tenant_id', 'wcf_device_id']) as { tenant_id?: string; wcf_device_id?: string };
      await enqueueEvent({
        type: 'allow',
        domain: msg.domain,
        timestamp: new Date().toISOString(),
        tenant: fTenant || '',
        device_id: fDevID || '',
        verdict: 'allow',
        rule_ids: msg.rule_ids ?? [],
      });
      return { ok: true };
    }

    case 'REPORT_USAGE': {
      const { app_id, wcf_device_id, gateway_url, wcf_username, wcf_hostname, capture_content } = await chrome.storage.local.get(['app_id', 'wcf_device_id', 'gateway_url', 'wcf_username', 'wcf_hostname', 'capture_content']) as { app_id?: string; wcf_device_id?: string; gateway_url?: string; wcf_username?: string; wcf_hostname?: string; capture_content?: boolean };
      if (!app_id || !gateway_url) return { ok: false, error: 'not enrolled' };

      const payload = buildUsagePayload(msg, {
        appID: app_id,
        deviceID: wcf_device_id || '',
        hostname: wcf_hostname || '',
        username: wcf_username || '',
        extensionVersion: chrome.runtime.getManifest().version,
        captureContent: capture_content === true,
      });

      const usageResp = await authenticatedFetch(`${gateway_url}${API_PATHS.USAGE}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      });
      if (!usageResp.ok) {
        const responseBody = await usageResp.text().catch(() => '');
        const detail = responseBody ? ` ${responseBody.slice(0, 200)}` : '';
        throw new Error(`usage POST failed: ${usageResp.status}${detail}`);
      }

      return { ok: true };
    }

    case 'GET_STATUS': {
      await rulesInitialization;
      const enrolled = await isEnrolled();
      const { last_sync } = await chrome.storage.local.get('last_sync') as { last_sync?: string };
      const identity = await getEnrollmentIdentity();
      const bundle = identity ? await getCachedBundle(identity) : null;
      const resp: GetStatusResponse = {
        enrolled,
        enforcement_ready: isRulesReady() && sameEnrollmentIdentity(activePolicyIdentity, identity),
        last_sync: bundle ? last_sync ?? null : null,
        version: bundle?.version ?? 'none',
      };
      return resp;
    }

    case 'SYNC_BUNDLE':
      return doSync();

    case 'UNENROLL': {
      const identity = await getEnrollmentIdentity();
      const { gateway_permission_origin } = await chrome.storage.local.get(
        'gateway_permission_origin',
      ) as { gateway_permission_origin?: string };
      const ownedGatewayOrigin = identity &&
        gateway_permission_origin === `${identity.gatewayURL}/*`
        ? gateway_permission_origin
        : null;
      await chrome.storage.session.remove('access_token');
      await chrome.storage.local.remove([
        'gateway_url', 'refresh_token', 'tenant_id', 'app_id',
        'sensor_bundle', 'bundle_jwks', 'bundle_etag', 'bundle_app_id',
        'bundle_gateway_url', 'last_sync',
        'event_queue', 'wcf_username', 'wcf_hostname', 'capture_content',
        'gateway_permission_origin',
      ]);
      clearRules();
      activePolicyIdentity = null;
      if (ownedGatewayOrigin) {
        try {
          await chrome.permissions.remove({ origins: [ownedGatewayOrigin] });
        } catch (_) {}
      }
      return { ok: true };
    }

    default:
      return { error: 'unknown message type' };
  }
}
