// interceptor.ts — intercept submit/paste on AI input elements and enforce the
// DLP verdict SYNCHRONOUSLY, so a block actually prevents submission.
//
// The verdict check is async (it round-trips to the service worker), but DOM
// event dispatch is synchronous: calling preventDefault() AFTER an `await` is a
// no-op — the browser has already submitted. So we precompute the verdict as the
// user types and consult it synchronously on Enter. If a fresh verdict isn't
// available (fast typist) or the check errors, we fail CLOSED — block and
// re-check — rather than letting sensitive text leak to the provider.

import type { CheckVerdictResponse, RuleOutcome } from '../shared/types.js';
import { showOverlay } from './overlay.js';
import { humanizeTenant } from '../shared/tenant-name.js';
import { newContentScriptNonce } from './uuid.js';

// Enrolled tenant's display name for the block overlay, resolved once. Empty
// until storage responds (overlay falls back to "your organization").
let cachedCompanyName = '';
try {
  void chrome.storage?.local?.get('tenant_id')
    .then((r: { tenant_id?: string }) => { cachedCompanyName = humanizeTenant(r?.tenant_id); })
    .catch(() => undefined);
} catch { /* storage unavailable in this context */ }

type CachedVerdict = {
  text: string;
  action: 'allow' | 'block';
  rules: string[];
  outcomes: RuleOutcome[];
};

type PendingSubmission = {
  id: number;
  text: string;
  retry: () => void;
};

export function interceptElement(el: HTMLElement): void {
  const getText = (): string =>
    (el as HTMLElement).innerText || (el as HTMLTextAreaElement).value || '';

  // Latest verdict for the exact current text, refreshed as the user types.
  let cache: CachedVerdict | null = null;
  let lastFlaggedText: string | null = null;
  let inFlight: { text: string; promise: Promise<CachedVerdict | null> } | null = null;
  let pendingSubmission: PendingSubmission | null = null;
  let pendingID = 0;
  let seq = 0;

  const refresh = (text: string): Promise<CachedVerdict | null> => {
    if (inFlight?.text === text) return inFlight.promise;

    const mySeq = ++seq;
    const promise = (async (): Promise<CachedVerdict | null> => {
      let verdict: CachedVerdict;
      try {
        const resp: CheckVerdictResponse = await chrome.runtime.sendMessage({
          type: 'CHECK_VERDICT',
          text,
          domain: window.location.hostname,
        });
        verdict = {
          text,
          action: resp.verdict.action,
          rules: resp.verdict.matched_rules,
          outcomes: resp.verdict.rule_outcomes ?? [],
        };
      } catch {
        // Background unreachable (SW asleep / context invalidated): fail closed.
        verdict = { text, action: 'block', rules: ['verdict check unavailable'], outcomes: [] };
      }

      if (mySeq !== seq) return null;
      cache = verdict;
      return verdict;
    })();
    const request = { text, promise };
    inFlight = request;
    void promise.finally(() => {
      if (inFlight === request) inFlight = null;
    });
    return promise;
  };

  const report = (rules: string[], outcomes: RuleOutcome[] = []): void => {
    const referenceId = newContentScriptNonce();
    showOverlay(cachedCompanyName, referenceId);
    void chrome.runtime.sendMessage({
      type: 'REPORT_BLOCK',
      domain: window.location.hostname,
      rule_ids: rules,
      rule_outcomes: outcomes,
      reference_id: referenceId,
    });
  };

  const reportFlags = (text: string, rules: string[], outcomes: RuleOutcome[]): void => {
    if (rules.length === 0 || lastFlaggedText === text) return;
    lastFlaggedText = text;
    void chrome.runtime.sendMessage({
      type: 'REPORT_FLAG',
      domain: window.location.hostname,
      rule_ids: rules,
      rule_outcomes: outcomes,
    });
  };

  const queueSubmission = (text: string, retry: () => void): void => {
    // Browser activation can surface as more than one event. Keep one intent
    // while its exact text is being checked so an allow cannot double-send.
    if (pendingSubmission?.text === text) return;

    const pending: PendingSubmission = { id: ++pendingID, text, retry };
    pendingSubmission = pending;
    void refresh(text).then((verdict) => {
      if (pendingSubmission?.id !== pending.id) return;
      pendingSubmission = null;
      if (!verdict || getText() !== text) return;
      if (verdict.action === 'block') {
        report(verdict.rules, verdict.outcomes);
        return;
      }
      pending.retry();
    });
  };

  const enforceSubmission = (event: Event, retry: () => void): void => {
    const text = getText();
    if (!text.trim()) return;

    if (cache && cache.text === text) {
      if (cache.action === 'allow') {
        reportFlags(text, cache.rules, cache.outcomes);
        return;
      }
      event.preventDefault();
      event.stopImmediatePropagation();
      report(cache.rules, cache.outcomes);
      return;
    }

    // No fresh verdict for this exact text. Stop the send synchronously, then
    // replay this one intent after an allow so the user need not submit twice.
    event.preventDefault();
    event.stopImmediatePropagation();
    queueSubmission(text, retry);
  };

  // Precompute the verdict on every edit so keydown can decide synchronously.
  el.addEventListener('input', () => {
    const text = getText();
    if (pendingSubmission?.text !== text) pendingSubmission = null;
    if (lastFlaggedText !== text) lastFlaggedText = null;
    if (text.trim()) void refresh(text);
    else {
      seq++;
      inFlight = null;
      cache = null;
    }
  });

  const form = el.closest('form');

  // Enter-to-submit: decide synchronously; fail closed if the verdict isn't ready.
  el.addEventListener(
    'keydown',
    (e) => {
      const ke = e as KeyboardEvent;
      if (ke.key !== 'Enter' || ke.shiftKey) return;
      enforceSubmission(e, createKeyboardRetry(el, form, ke));
    },
    true, // capture phase
  );

  if (form) {
    form.addEventListener('submit', (event) => {
      enforceSubmission(event, createFormRetry(form, event));
    }, true);
  }

  // A number of AI composers use a contenteditable plus a sibling button and
  // no form at all. Observe click dispatch at the document boundary so those
  // custom sends cannot bypass the synchronous verdict gate.
  el.ownerDocument.addEventListener('click', (event) => {
    const target = event.target as Element | null;
    if (!target || typeof target.closest !== 'function') return;
    const control = target.closest('button, input[type="submit"], input[type="image"], [role="button"]');
    if (!control || !isSendControlFor(control, el, form)) return;
    enforceSubmission(event, createClickRetry(control));
  }, true);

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
        report(resp.verdict.matched_rules, resp.verdict.rule_outcomes ?? []);
        return;
      }
      reportFlags(clip, resp.verdict.matched_rules, resp.verdict.rule_outcomes ?? []);
      insertText(el, clip);
    },
    true,
  );
}

function isSendControlFor(control: Element, input: HTMLElement, inputForm: HTMLFormElement | null): boolean {
  const type = (control.getAttribute('type') || '').trim().toLowerCase();
  if (type === 'reset') return false;

  const nativeForm = (control as HTMLButtonElement | HTMLInputElement).form ?? control.closest('form');
  if (nativeForm && nativeForm !== inputForm) return false;

  const tagName = control.tagName.toUpperCase();
  const nativeSubmit = tagName === 'INPUT' && (type === 'submit' || type === 'image') ||
    tagName === 'BUTTON' && (type === '' || type === 'submit');
  if (inputForm && nativeForm === inputForm && nativeSubmit) return true;

  const descriptor = [
    control.getAttribute('aria-label'),
    control.getAttribute('title'),
    control.getAttribute('data-testid'),
    control.getAttribute('data-test'),
    control.getAttribute('id'),
    control.getAttribute('name'),
    control.getAttribute('value'),
    control.textContent,
  ].filter(Boolean).join(' ');
  const labelledSend = /(?:^|[\s_-])(send|submit|ask|prompt|senden|enviar|envoyer|invia|отправ\S*|送信|发送|傳送|보내\S*)(?:$|[\s_-])/iu.test(descriptor);

  const controlledID = control.getAttribute('aria-controls');
  const explicitlyControlsInput = Boolean(
    controlledID && input.id && controlledID.split(/\s+/).includes(input.id),
  );
  if (explicitlyControlsInput) return true;

  // Outside a form, HTML's default button type has no submit semantics. A
  // nearby toolbar button must name a send action before it can be intercepted.
  if (!labelledSend) return false;

  // Keep detached controls scoped to the same composer instead of treating an
  // unrelated page-level button as the send action for every hooked textarea.
  let ancestor: HTMLElement | null = input.parentElement;
  for (let depth = 0; ancestor && depth < 8; depth++, ancestor = ancestor.parentElement) {
    if (ancestor === input.ownerDocument.body || ancestor === input.ownerDocument.documentElement) break;
    if (ancestor.contains(control)) return true;
  }
  return false;
}

function createClickRetry(control: Element): () => void {
  return () => {
    if ((control as HTMLElement).isConnected === false) return;
    (control as HTMLElement).click();
  };
}

function createFormRetry(form: HTMLFormElement, event: Event): () => void {
  const submitter = (event as SubmitEvent).submitter;
  return () => {
    if (form.isConnected === false) return;
    if (submitter && (submitter as HTMLButtonElement | HTMLInputElement).form === form) {
      form.requestSubmit(submitter);
      return;
    }
    form.requestSubmit();
  };
}

function createKeyboardRetry(
  input: HTMLElement,
  form: HTMLFormElement | null,
  event: KeyboardEvent,
): () => void {
  if (form) {
    return () => {
      if (form.isConnected !== false) form.requestSubmit();
    };
  }

  const init: KeyboardEventInit = {
    key: event.key,
    code: event.code,
    location: event.location,
    ctrlKey: event.ctrlKey,
    shiftKey: event.shiftKey,
    altKey: event.altKey,
    metaKey: event.metaKey,
    repeat: false,
    isComposing: event.isComposing,
    bubbles: true,
    cancelable: true,
    composed: true,
  };
  return () => {
    if (input.isConnected === false) return;
    input.dispatchEvent(new KeyboardEvent('keydown', init));
  };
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
