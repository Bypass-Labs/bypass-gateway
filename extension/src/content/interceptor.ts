// interceptor.ts — intercept submit/paste/drop on AI input elements.

import type { CheckVerdictResponse } from '../shared/types.js';
import { showOverlay } from './overlay.js';

export function interceptElement(el: HTMLElement): void {
  // Intercept Enter key (capture phase) to check verdict before submit.
  el.addEventListener('keydown', async (e) => {
    const ke = e as KeyboardEvent;
    if (ke.key !== 'Enter' || ke.shiftKey) return;

    const text = (el as HTMLElement).innerText || (el as HTMLTextAreaElement).value || '';
    if (!text.trim()) return;

    // Ask background for verdict.
    const resp: CheckVerdictResponse = await chrome.runtime.sendMessage({
      type: 'CHECK_VERDICT',
      text,
      domain: window.location.hostname,
    });

    if (resp.verdict.action === 'block') {
      e.preventDefault();
      e.stopImmediatePropagation();
      showOverlay(resp.verdict.matched_rules);
      // Report the block to the server.
      chrome.runtime.sendMessage({
        type: 'REPORT_BLOCK',
        domain: window.location.hostname,
        rule_ids: resp.verdict.matched_rules,
      });
    }
  }, true); // capture phase

  // Intercept paste.
  el.addEventListener('paste', async (e) => {
    const clipText = (e as ClipboardEvent).clipboardData?.getData('text') ?? '';
    if (!clipText.trim()) return;

    const resp: CheckVerdictResponse = await chrome.runtime.sendMessage({
      type: 'CHECK_VERDICT',
      text: clipText,
      domain: window.location.hostname,
    });

    if (resp.verdict.action === 'block') {
      e.preventDefault();
      showOverlay(resp.verdict.matched_rules);
      chrome.runtime.sendMessage({
        type: 'REPORT_BLOCK',
        domain: window.location.hostname,
        rule_ids: resp.verdict.matched_rules,
      });
    }
  }, true);
}
