// web-request.ts — observe completed API requests to AI domains and enqueue usage events.

import { AI_DOMAINS } from '../shared/constants.js';
import { enqueueEvent } from './event-queue.js';

// API path patterns that indicate actual AI completions (not static assets, auth, etc.).
const API_PATTERNS: RegExp[] = [
  /\/api\/.*\/(completion|chat|message)/i,   // Claude: /api/organizations/.../completion
  /\/backend-api\/conversation/i,            // ChatGPT
  /\/v1\/chat\/completions/i,                // OpenAI-compatible APIs
  /\/v1beta.*:generate/i,                    // Gemini
  /\/api\/chat/i,                            // Perplexity, generic chat
  /\/v0\/chat\/completions/i,                // DeepSeek
];

// Map a URL to a provider name.
function urlToProvider(url: string): string | null {
  try {
    const u = new URL(url);
    const host = u.hostname.toLowerCase();
    for (const d of AI_DOMAINS) {
      if (host === d || host.endsWith('.' + d)) {
        return d.split('.')[0]; // "claude", "chatgpt", "gemini", etc.
      }
    }
  } catch { /* ignore */ }
  return null;
}

function isAPIRequest(url: string): boolean {
  return API_PATTERNS.some(p => p.test(url));
}

export function startWebRequestObserver(): void {
  // Build URL filter from AI_DOMAINS.
  const urls = AI_DOMAINS.flatMap(d => [`https://${d}/*`, `https://*.${d}/*`]);

  chrome.webRequest.onCompleted.addListener(
    (details) => {
      // Only POST requests (API calls, not page loads).
      if (details.method !== 'POST') return;
      // Only main frame or XHR (not images, scripts, etc.).
      if (details.type !== 'xmlhttprequest' && details.type !== 'other') return;
      // Must match an API pattern.
      if (!isAPIRequest(details.url)) return;

      const provider = urlToProvider(details.url);
      if (!provider) return;

      enqueueEvent({
        type: 'allow',
        domain: provider,
        timestamp: new Date().toISOString(),
        tenant: '', // filled from JWT claims server-side
        verdict: details.statusCode < 400 ? 'allow' : 'block',
        model: '', // not available from webRequest API
      });
    },
    { urls },
  );
}
