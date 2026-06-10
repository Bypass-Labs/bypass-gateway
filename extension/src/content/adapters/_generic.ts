// _generic.ts — heuristic fallback adapter for unknown AI sites.
// Finds textareas and contenteditable elements and hooks them.

import { interceptElement } from '../interceptor.js';

export function init(): void {
  hookExisting();

  // Watch for dynamically added inputs.
  const observer = new MutationObserver(() => hookExisting());
  observer.observe(document.body, { childList: true, subtree: true });
}

const hooked = new WeakSet<Element>();

function hookExisting(): void {
  // Textareas.
  document.querySelectorAll('textarea').forEach(el => {
    if (!hooked.has(el)) {
      hooked.add(el);
      interceptElement(el);
    }
  });

  // Contenteditable elements.
  document.querySelectorAll('[contenteditable="true"]').forEach(el => {
    if (!hooked.has(el)) {
      hooked.add(el);
      interceptElement(el as HTMLElement);
    }
  });
}
