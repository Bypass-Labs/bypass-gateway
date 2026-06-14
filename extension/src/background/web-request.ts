// web-request.ts — observe API requests to AI domains and enqueue usage events.
//
// Uses chrome.webRequest.onBeforeRequest (non-blocking, MV3-compatible).
// We use onBeforeRequest instead of onCompleted because AI streaming
// responses can take minutes, and the tab/SW may close before completion.
//
// The listener is registered at module scope so Chrome can wake the SW
// when matching events occur — this is required for MV3.

import { AI_DOMAINS } from '../shared/constants.js';
import { enqueueEvent } from './event-queue.js';

// API path patterns for actual AI completions (not auth, static assets, etc.).
const API_PATTERNS: RegExp[] = [
  /\/api\/.*\/(completion|chat|message)/i,   // Claude
  /\/backend-api\/conversation/i,            // ChatGPT
  /\/v1\/chat\/completions/i,                // OpenAI-compatible (also Groq, Mistral)
  /\/v1beta.*:generate/i,                    // Gemini
  /\/api\/chat/i,                            // Perplexity, generic
  /\/v0\/chat\/completions/i,                // DeepSeek
  /\/v1\/responses/i,                        // xAI/Grok
  /\/rest\/api\/.*\/conversation/i,          // Grok web
  /\/api\/search/i,                          // You.com
];

function urlToProvider(url: string): string | null {
  try {
    const host = new URL(url).hostname.toLowerCase();
    for (const d of AI_DOMAINS) {
      if (host === d || host.endsWith('.' + d)) return d.split('.')[0];
    }
  } catch { /* ignore */ }
  return null;
}

function isAPIRequest(url: string): boolean {
  return API_PATTERNS.some(p => p.test(url));
}

// Build URL filter at module level.
const urlFilter = AI_DOMAINS.flatMap(d => [`https://${d}/*`, `https://*.${d}/*`]);

// Register listener at module scope — critical for MV3 SW wake-up.
chrome.webRequest.onBeforeRequest.addListener(
  (details) => {
    if (details.method !== 'POST') return;
    if (!isAPIRequest(details.url)) return;

    const provider = urlToProvider(details.url);
    if (!provider) return;

    console.log('[wcf-sensor] AI request:', provider, details.url.substring(0, 100));

    // Read tenant and device identity from local storage for event attribution.
    chrome.storage.local.get(['tenant_id', 'wcf_device_id']).then(({ tenant_id, wcf_device_id }) => {
      enqueueEvent({
        type: 'allow',
        domain: provider,
        timestamp: new Date().toISOString(),
        tenant: tenant_id || '',
        device_id: wcf_device_id || '',
        verdict: 'allow',
        model: '',
      });
    });
  },
  { urls: urlFilter },
);

// No-op export for backward compat — listener is registered at import time.
export function startWebRequestObserver(): void {
  console.log('[wcf-sensor] webRequest observer active, watching', urlFilter.length, 'URL patterns');
}
