// chatgpt.ts — ChatGPT-specific adapter: hooks the composer textarea.

import { interceptElement } from '../interceptor.js';

export function init(): void {
  // ChatGPT uses a contenteditable div with id="prompt-textarea".
  // It may not exist on first load — observe for it.
  const existing = document.getElementById('prompt-textarea');
  if (existing) {
    interceptElement(existing);
    return;
  }

  const observer = new MutationObserver((_mutations, obs) => {
    const el = document.getElementById('prompt-textarea');
    if (el) {
      obs.disconnect();
      interceptElement(el);
    }
  });

  observer.observe(document.body, { childList: true, subtree: true });
}
