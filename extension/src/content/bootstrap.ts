// bootstrap.ts — content script entry point.
// Injects a fetch interceptor into the main world to capture AI API
// request/response data (model, prompt, response, tokens, etc.).

import { isTrustedFetchHookMessage } from './fetch-hook-message.js';
import { showOverlay } from './overlay.js';
import { humanizeTenant } from '../shared/tenant-name.js';
import type { GetApplicationDecisionResponse } from '../shared/types.js';
import { newContentScriptNonce } from './uuid.js';

const hostname = window.location.hostname.toLowerCase();

void initialize();

async function initialize(): Promise<void> {
  let policy: GetApplicationDecisionResponse;
  try {
    policy = await chrome.runtime.sendMessage({
      type: 'GET_APPLICATION_DECISION',
      domain: hostname,
    }) as GetApplicationDecisionResponse;
    if (!policy?.decision || !['allow', 'block', 'monitor'].includes(policy.decision.disposition)) {
      throw new Error('invalid application decision');
    }
  } catch {
    // Policy could not be loaded (fail-closed block). No request was recorded,
    // so there is no reference ID — show the company name if we have it.
    showOverlay(await storedCompanyName());
    return;
  }

  // A blocked navigation gets a reference ID that is reported with the decision,
  // so IT can find this exact event (and its details) in the activity log.
  const referenceId = policy.decision.disposition === 'block' ? newContentScriptNonce() : undefined;

  // Monitor-only navigation is recorded by the browser-level main-frame
  // observer, including unlisted hosts where no content script is registered.
  if (policy.decision.disposition !== 'monitor') {
    await chrome.runtime.sendMessage({
      type: 'REPORT_APPLICATION_DECISION',
      domain: hostname,
      decision: policy.decision,
      ...(referenceId ? { reference_id: referenceId } : {}),
    }).catch(() => undefined);
  }
  if (policy.decision.disposition === 'block') {
    showOverlay(policy.tenant_display_name, referenceId);
    return;
  }

  const fetchHookNonce = newContentScriptNonce();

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
      capture_protocol: d.capture_protocol || '',
      capture_request_status: d.capture_request_status || '',
      capture_response_status: d.capture_response_status || '',
    });
  });

  // Inject fetch interceptor into the main world to capture AI request/response bodies.
  injectFetchHook(fetchHookNonce);
}

// storedCompanyName reads the enrolled tenant's display name cached at sync
// time. Used only for the fail-closed overlay, where no live decision (and so
// no display name) is available. Empty string if unknown.
async function storedCompanyName(): Promise<string> {
  try {
    const { tenant_id } = await chrome.storage.local.get('tenant_id') as { tenant_id?: string };
    return humanizeTenant(tenant_id);
  } catch {
    return '';
  }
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
