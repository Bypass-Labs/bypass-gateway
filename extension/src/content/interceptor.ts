// interceptor.ts — intercept submit/paste on AI input elements and enforce the
// DLP verdict SYNCHRONOUSLY, so a block actually prevents submission.
//
// The verdict check is async (it round-trips to the service worker), but DOM
// event dispatch is synchronous: calling preventDefault() AFTER an `await` is a
// no-op — the browser has already submitted. So we precompute the verdict as the
// user types and consult it synchronously on Enter. If a fresh verdict isn't
// available (fast typist) or the check errors, we fail CLOSED — block and
// re-check — rather than letting sensitive text leak to the provider.

import type { CheckVerdictResponse } from '../shared/types.js';
import { showOverlay } from './overlay.js';

export function interceptElement(el: HTMLElement): void {
  const getText = (): string =>
    (el as HTMLElement).innerText || (el as HTMLTextAreaElement).value || '';

  // Latest verdict for the exact current text, refreshed as the user types.
  let cache: { text: string; action: 'allow' | 'block'; rules: string[] } | null = null;
  let seq = 0;

  const refresh = async (text: string): Promise<void> => {
    const mySeq = ++seq;
    try {
      const resp: CheckVerdictResponse = await chrome.runtime.sendMessage({
        type: 'CHECK_VERDICT',
        text,
        domain: window.location.hostname,
      });
      if (mySeq === seq) {
        cache = { text, action: resp.verdict.action, rules: resp.verdict.matched_rules };
      }
    } catch {
      // Background unreachable (SW asleep / context invalidated): fail closed.
      if (mySeq === seq) {
        cache = { text, action: 'block', rules: ['verdict check unavailable'] };
      }
    }
  };

  const report = (rules: string[]): void => {
    showOverlay(rules);
    void chrome.runtime.sendMessage({
      type: 'REPORT_BLOCK',
      domain: window.location.hostname,
      rule_ids: rules,
    });
  };

  // Precompute the verdict on every edit so keydown can decide synchronously.
  el.addEventListener('input', () => {
    const text = getText();
    if (text.trim()) void refresh(text);
    else cache = null;
  });

  // Enter-to-submit: decide synchronously; fail closed if the verdict isn't ready.
  el.addEventListener(
    'keydown',
    (e) => {
      const ke = e as KeyboardEvent;
      if (ke.key !== 'Enter' || ke.shiftKey) return;
      const text = getText();
      if (!text.trim()) return;

      if (cache && cache.text === text) {
        if (cache.action === 'allow') return; // verified clean → let it submit
        e.preventDefault();
        e.stopImmediatePropagation();
        report(cache.rules);
        return;
      }
      // No fresh verdict for this exact text → fail closed: block and re-check.
      e.preventDefault();
      e.stopImmediatePropagation();
      void refresh(text);
    },
    true, // capture phase
  );

  // Paste: block synchronously, insert only after an allow verdict.
  el.addEventListener(
    'paste',
    async (e) => {
      const clip = (e as ClipboardEvent).clipboardData?.getData('text') ?? '';
      if (!clip.trim()) return;

      // Always prevent the native paste; re-insert manually only if allowed.
      e.preventDefault();
      e.stopImmediatePropagation();

      let resp: CheckVerdictResponse;
      try {
        resp = await chrome.runtime.sendMessage({
          type: 'CHECK_VERDICT',
          text: clip,
          domain: window.location.hostname,
        });
      } catch {
        report(['verdict check unavailable']); // fail closed
        return;
      }

      if (resp.verdict.action === 'block') {
        report(resp.verdict.matched_rules);
        return;
      }
      insertText(el, clip);
    },
    true,
  );
}

// insertText inserts text at the caret for textarea/input or contenteditable,
// firing an input event so the host framework (React, etc.) picks it up.
function insertText(el: HTMLElement, text: string): void {
  el.focus();
  // execCommand is deprecated but remains the most reliable cross-site way to
  // insert at the caret with native undo + input events.
  if (!document.execCommand('insertText', false, text)) {
    if (el instanceof HTMLTextAreaElement || el instanceof HTMLInputElement) {
      const start = el.selectionStart ?? el.value.length;
      const end = el.selectionEnd ?? el.value.length;
      el.value = el.value.slice(0, start) + text + el.value.slice(end);
      el.dispatchEvent(new Event('input', { bubbles: true }));
    }
  }
}
