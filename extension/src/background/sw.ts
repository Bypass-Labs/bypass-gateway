// sw.ts — MV3 service worker: lifecycle, alarms, message router.

import { BUNDLE_SYNC_INTERVAL_MIN } from '../shared/constants.js';
import { syncBundle, getCachedBundle } from './bundle-sync.js';
import { detect, loadRules } from './detector.js';
import { enqueueEvent, startFlushTimer } from './event-queue.js';
import { isEnrolled } from './auth.js';
import { detectAccountContext } from './inventory.js';
import { startWebRequestObserver } from './web-request.js';
import type { SensorMessage, CheckVerdictResponse, GetStatusResponse, Rule } from '../shared/types.js';

// ---------- lifecycle ----------

chrome.runtime.onInstalled.addListener(() => {
  chrome.alarms.create('bundle-sync', { periodInMinutes: BUNDLE_SYNC_INTERVAL_MIN });
  console.log('[wcf-sensor] installed, alarm set');
});

chrome.alarms.onAlarm.addListener(async (alarm) => {
  if (alarm.name === 'bundle-sync') {
    await doSync();
  }
});

// Initial sync on SW start.
doSync();
startFlushTimer();
startWebRequestObserver();

// ---------- bundle sync ----------

async function doSync(): Promise<void> {
  try {
    const bundle = await syncBundle();
    if (bundle) {
      // Parse base64-encoded YAML rules into Rule[].
      // Phase 0: extract rule IDs and patterns from YAML via simple line parsing.
      const rules = parseRulesFromYAML(atob(bundle.rules));
      loadRules(rules);
    }
  } catch (err) {
    console.warn('[wcf-sensor] sync error:', err);
  }
}

// Phase 0: minimal YAML parser for starter rules.
// Extracts id, pattern, severity, action from the YAML structure.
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
    handleMessage(msg).then(sendResponse);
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
      await enqueueEvent({
        type: 'discovery',
        domain: msg.domain,
        timestamp: new Date().toISOString(),
        tenant: '', // filled by event-queue from storage
        verdict: 'allow',
      });
      return { ok: true, account_type: acct };
    }

    case 'REPORT_BLOCK': {
      await enqueueEvent({
        type: 'block',
        domain: msg.domain,
        timestamp: new Date().toISOString(),
        tenant: '',
        verdict: 'block',
        rule_ids: msg.rule_ids ?? [],
      });
      return { ok: true };
    }

    case 'GET_STATUS': {
      const enrolled = await isEnrolled();
      const { last_sync } = await chrome.storage.local.get('last_sync');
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
