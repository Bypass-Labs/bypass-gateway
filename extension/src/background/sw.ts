// sw.ts — MV3 service worker: lifecycle, alarms, message router.
//
// IMPORTANT: All event listeners (webRequest, alarms, messages) must be
// registered synchronously in the top-level module scope. Chrome will NOT
// wake the SW for events whose listeners were registered asynchronously.

import { API_PATHS, BUNDLE_SYNC_INTERVAL_MIN } from '../shared/constants.js';
import { syncBundle, getCachedBundle } from './bundle-sync.js';
import { detect, loadRules } from './detector.js';
import { enqueueEvent, startFlushTimer, flush } from './event-queue.js';
import { authenticatedFetch, isEnrolled } from './auth.js';
import { detectAccountContext } from './inventory.js';
// Importing web-request registers the webRequest listener at module scope.
import { startWebRequestObserver } from './web-request.js';
import type { SensorMessage, CheckVerdictResponse, GetStatusResponse, Rule } from '../shared/types.js';

console.log('[wcf-sensor] service worker starting');

// Allow popup and content scripts to access session storage (access_token).
chrome.storage.session.setAccessLevel({ accessLevel: 'TRUSTED_AND_UNTRUSTED_CONTEXTS' });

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

// Initial bundle sync — wrapped in try/catch so it never blocks the SW.
doSync();

// Also flush any queued events on SW startup.
flush().catch(e => console.warn('[wcf-sensor] startup flush error:', e));

// ---------- bundle sync ----------

async function doSync(): Promise<void> {
  try {
    const bundle = await syncBundle();
    if (bundle) {
      const rules = parseRulesFromYAML(atob(bundle.rules));
      loadRules(rules);
      console.log('[wcf-sensor] bundle synced, loaded', rules.length, 'rules');
    }
  } catch (err) {
    console.warn('[wcf-sensor] sync error:', err);
  }
}

function parseRulesFromYAML(yaml: string): Rule[] {
  const rules: Rule[] = [];
  let current: Partial<Rule> = {};

  for (const line of yaml.split('\n')) {
    const trimmed = line.trim();
    if (trimmed.startsWith('- id:')) {
      if (current.id && current.pattern) rules.push(current as Rule);
      current = { id: trimmed.slice(5).trim().replace(/^["']|["']$/g, '') };
    } else if (trimmed.startsWith('pattern:')) {
      current.pattern = trimmed.slice(8).trim().replace(/^["']|["']$/g, '');
    } else if (trimmed.startsWith('severity:')) {
      current.severity = trimmed.slice(9).trim();
    } else if (trimmed.startsWith('action:')) {
      current.action = trimmed.slice(7).trim() as 'block' | 'flag';
    } else if (trimmed.startsWith('description:')) {
      current.description = trimmed.slice(12).trim().replace(/^["']|["']$/g, '');
    }
  }
  if (current.id && current.pattern) rules.push(current as Rule);

  return rules;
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

    case 'REPORT_USAGE': {
      const { app_id, wcf_device_id, gateway_url, wcf_username, wcf_hostname } = await chrome.storage.local.get(['app_id', 'wcf_device_id', 'gateway_url', 'wcf_username', 'wcf_hostname']) as { app_id?: string; wcf_device_id?: string; gateway_url?: string; wcf_username?: string; wcf_hostname?: string };
      if (!app_id || !gateway_url) return { ok: false, error: 'not enrolled' };

      let host = msg.domain;
      let path = '';
      try { const u = new URL(msg.url || '', 'https://' + msg.domain); host = u.hostname; path = u.pathname; } catch {}

      const payload = {
        request_id: crypto.randomUUID(),
        device_id: wcf_device_id || '',
        hostname: wcf_hostname || '',
        username: wcf_username || '',
        app_id,
        version: chrome.runtime.getManifest().version,
        provider: msg.domain,
        model: msg.model,
        host,
        path,
        status_code: msg.status_code,
        duration_ms: msg.duration_ms,
        input_tokens: msg.input_tokens,
        output_tokens: msg.output_tokens,
        total_tokens: (msg.input_tokens || 0) + (msg.output_tokens || 0),
        user_prompt: msg.user_prompt,
        ai_response: msg.ai_response,
        streaming: msg.streaming,
        verdict: 'allow',
      };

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
      const enrolled = await isEnrolled();
      const { last_sync } = await chrome.storage.local.get('last_sync') as { last_sync?: string };
      const bundle = await getCachedBundle();
      const resp: GetStatusResponse = {
        enrolled,
        last_sync: last_sync ?? null,
        version: bundle?.version ?? 'none',
      };
      return resp;
    }

    default:
      return { error: 'unknown message type' };
  }
}
