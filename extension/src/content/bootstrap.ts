// bootstrap.ts — content script entry point.
// Injects a fetch interceptor into the main world to capture AI API
// request/response data (model, prompt, response, tokens, etc.).

import { AI_DOMAINS } from '../shared/constants.js';
import { isTrustedFetchHookMessage } from './fetch-hook-message.js';

const hostname = window.location.hostname.toLowerCase();

function matchesDomain(): boolean {
  return AI_DOMAINS.some(d => hostname === d || hostname.endsWith('.' + d));
}

if (matchesDomain()) {
  const fetchHookNonce = crypto.randomUUID();

  // Report discovery to background.
  chrome.runtime.sendMessage({ type: 'REPORT_DISCOVERY', domain: hostname });

  // Load DLP adapters (intercept input for policy checking).
  if (hostname === 'chatgpt.com' || hostname.endsWith('.chatgpt.com')) {
    import('./adapters/chatgpt.js').then(m => m.init());
  } else {
    import('./adapters/_generic.js').then(m => m.init());
  }

  // Listen for intercepted data from the main world.
  window.addEventListener('message', (e) => {
    if (!isTrustedFetchHookMessage(e, fetchHookNonce)) return;
    const d = e.data;
    chrome.runtime.sendMessage({
      type: 'REPORT_USAGE',
      domain: hostname,
      url: d.url || '',
      model: d.model || '',
      user_prompt: d.prompt || '',
      ai_response: d.response || '',
      input_tokens: d.tokens?.input || 0,
      output_tokens: d.tokens?.output || 0,
      status_code: d.status || 0,
      duration_ms: d.duration || 0,
      streaming: d.streaming || false,
    });
  });

  // Inject fetch interceptor into the main world to capture AI request/response bodies.
  injectFetchHook(fetchHookNonce);
}

// Inject the fetch hook from the packaged file via chrome.runtime.getURL so
// it is treated as an extension resource, not an inline script. This makes it
// compatible with pages that have a strict script-src CSP.
function injectFetchHook(nonce: string): void {
  const script = document.createElement('script');
  script.src = chrome.runtime.getURL('dist/content/fetch-hook.js');
  script.dataset.wcfNonce = nonce;
  script.onload = () => script.remove();
  document.documentElement.prepend(script);
}
