// web-request.ts — observe API requests to AI domains for debugging/logging.
//
// Uses chrome.webRequest.onBeforeRequest (non-blocking, MV3-compatible).
// The listener is registered at module scope so Chrome can wake the SW
// when matching events occur — this is required for MV3.
//
// Usage data is captured by the fetch interceptor in bootstrap.ts and sent
// through REPORT_USAGE. Raw prompt/response capture is on by default and can
// be disabled explicitly. This listener logs only the provider and never the
// request URL or body.

import { AI_DOMAINS } from '../shared/constants.js';

export interface MainFrameRequestContext {
  hostname: string;
  path: string;
}

export type MainFrameRequestObserver = (request: MainFrameRequestContext) => void;

let mainFrameRequestObserver: MainFrameRequestObserver | null = null;

// API path patterns for actual AI completions (not auth, static assets, etc.).
const API_PATTERNS: RegExp[] = [
  /\/api\/.*\/(?:completion|chat|message)(?:[?#]|$)/i, // Claude
  /\/backend-api\/(?:f\/)?conversation(?:[?#]|$)/i, // ChatGPT
  /\/chat\/completions(?:[?#]|$)/i,          // OpenAI-compatible, any base path
  /\/v1beta.*:generate/i,                    // Gemini public API
  /BardFrontendService\/StreamGenerate/i,    // Gemini web
  /\/api\/chat/i,                            // Perplexity, generic
  /\/v0\/chat\/completions/i,                // DeepSeek
  /\/responses(?:[?#]|$)/i,                   // OpenAI Responses, any base path
  /\/v1\/sonar(?:[?#]|$)/i,                  // Perplexity Sonar
  /\/v1(?:beta\d*)?\/interactions(?:[?#]|$)/i, // Gemini Interactions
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

chrome.webRequest.onBeforeRequest.addListener(
  (details) => {
    if (!mainFrameRequestObserver) return;
    try {
      const parsed = new URL(details.url);
      if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return;
      // Keep query strings, fragments, and credentials out of the policy
      // observer. Application-block Activity needs only the normalized host and
      // truthful top-level page path.
      if (parsed.username || parsed.password) return;
      mainFrameRequestObserver({
        hostname: parsed.hostname.toLowerCase(),
        path: parsed.pathname || '/',
      });
    } catch {
      // Ignore malformed browser event data without logging the request URL.
    }
  },
  { urls: ['http://*/*', 'https://*/*'], types: ['main_frame'] },
);

// Register listener at module scope — critical for MV3 SW wake-up.
// NOTE: This listener is for provider-level diagnostics only. Usage metadata is
// captured by the fetch interceptor in bootstrap.ts → REPORT_USAGE.
// We do NOT enqueue sensor events here to avoid duplicate sparse events.
chrome.webRequest.onBeforeRequest.addListener(
  (details) => {
    if (details.method !== 'POST') return;
    if (!isAPIRequest(details.url)) return;

    const provider = urlToProvider(details.url);
    if (!provider) return;

    console.log('[wcf-sensor] AI request detected:', provider);
  },
  { urls: urlFilter },
);

// No-op export for backward compat — listener is registered at import time.
export function startWebRequestObserver(): void {
  console.log('[wcf-sensor] webRequest observer active, watching', urlFilter.length, 'URL patterns');
}

export function setMainFrameRequestObserver(observer: MainFrameRequestObserver): void {
  mainFrameRequestObserver = observer;
}
