// bootstrap.ts — content script entry point.
// Injects a fetch interceptor into the main world to capture AI API
// request/response data (model, prompt, response, tokens, etc.).

import { AI_DOMAINS } from '../shared/constants.js';

const hostname = window.location.hostname.toLowerCase();

function matchesDomain(): boolean {
  return AI_DOMAINS.some(d => hostname === d || hostname.endsWith('.' + d));
}

if (matchesDomain()) {
  // Report discovery to background.
  chrome.runtime.sendMessage({ type: 'REPORT_DISCOVERY', domain: hostname });

  // Load DLP adapters (intercept input for policy checking).
  if (hostname === 'chatgpt.com' || hostname.endsWith('.chatgpt.com')) {
    import('./adapters/chatgpt.js').then(m => m.init());
  } else {
    import('./adapters/_generic.js').then(m => m.init());
  }

  // Inject fetch interceptor into the main world to capture AI request/response bodies.
  injectFetchHook();

  // Listen for intercepted data from the main world.
  window.addEventListener('message', (e) => {
    if (e.source !== window || e.data?.type !== 'WCF_AI_REQUEST') return;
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
}

// Inject the fetch hook from the packaged file via chrome.runtime.getURL so
// it is treated as an extension resource, not an inline script. This makes it
// compatible with pages that have a strict script-src CSP.
function injectFetchHook(): void {
  const script = document.createElement('script');
  script.src = chrome.runtime.getURL('dist/content/fetch-hook.js');
  script.onload = () => script.remove();
  document.documentElement.prepend(script);
}
