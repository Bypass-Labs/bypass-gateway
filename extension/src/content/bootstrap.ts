// bootstrap.ts — content script entry point. Checks URL, loads adapter.

import { AI_DOMAINS } from '../shared/constants.js';

const hostname = window.location.hostname.toLowerCase();

function matchesDomain(): boolean {
  return AI_DOMAINS.some(d => hostname === d || hostname.endsWith('.' + d));
}

if (matchesDomain()) {
  // Report discovery to background.
  chrome.runtime.sendMessage({ type: 'REPORT_DISCOVERY', domain: hostname });

  // Load site-specific adapter.
  if (hostname === 'chatgpt.com' || hostname.endsWith('.chatgpt.com')) {
    import('./adapters/chatgpt.js').then(m => m.init());
  } else {
    import('./adapters/_generic.js').then(m => m.init());
  }
}
