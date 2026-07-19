// overlay.ts — closed shadow DOM coaching banner.

let shadowHost: HTMLElement | null = null;
let shadowRoot: ShadowRoot | null = null;

function ensureShadow(): ShadowRoot {
  if (shadowRoot) return shadowRoot;
  shadowHost = document.createElement('div');
  shadowHost.id = 'wcf-sensor-overlay';
  shadowRoot = shadowHost.attachShadow({ mode: 'closed' });
  shadowRoot.innerHTML = `
    <style>
      :host { all: initial; }
      .wcf-banner {
        position: fixed;
        bottom: 24px;
        right: 24px;
        z-index: 2147483647;
        background: #ffffff;
        color: #0e1420;
        border: 1px solid rgba(14,20,32,0.10);
        border-top: 3px solid #d91440;
        border-radius: 14px;
        padding: 16px 18px;
        max-width: 380px;
        font-family: 'Instrument Sans', system-ui, -apple-system, sans-serif;
        font-size: 13px;
        line-height: 1.5;
        box-shadow: 0 10px 40px rgba(14,20,32,0.18);
        animation: wcf-slide-in 0.3s ease-out;
      }
      .wcf-head { display: flex; align-items: center; gap: 8px; margin: 0 0 8px; }
      .wcf-mark { width: 22px; height: 22px; border-radius: 6px; background: #d91440; display: grid; place-items: center; flex-shrink: 0; }
      .wcf-title { font-weight: 700; font-size: 13px; letter-spacing: -0.01em; color: #0e1420; }
      .wcf-badge { margin-left: auto; font-size: 10px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.06em; color: #d91440; background: rgba(217,20,64,0.10); padding: 2px 9px; border-radius: 999px; }
      .wcf-banner p { margin: 0; color: #5a6472; }
      .wcf-ref { margin-top: 10px; padding: 8px 10px; background: rgba(14,20,32,0.04); border: 1px solid rgba(14,20,32,0.08); border-radius: 8px; }
      .wcf-ref-label { font-size: 10px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.06em; color: #6a7482; margin: 0 0 3px; }
      .wcf-ref-id { font-size: 12px; color: #0e1420; font-family: 'IBM Plex Mono', ui-monospace, SFMono-Regular, Menlo, monospace; user-select: all; word-break: break-all; }
      .wcf-banner button {
        background: transparent;
        border: 1px solid rgba(14,20,32,0.16);
        color: #0e1420;
        border-radius: 8px;
        padding: 5px 14px;
        cursor: pointer;
        font-size: 12px;
        font-weight: 600;
        font-family: inherit;
        margin-top: 12px;
      }
      .wcf-banner button:hover { background: rgba(14,20,32,0.05); }
      @media (prefers-color-scheme: dark) {
        .wcf-banner { background: #161f2c; color: #e8edf4; border-color: rgba(255,255,255,0.10); }
        .wcf-title { color: #e8edf4; }
        .wcf-banner p { color: #9aa7b8; }
        .wcf-ref { background: rgba(255,255,255,0.05); border-color: rgba(255,255,255,0.10); }
        .wcf-ref-label { color: #8b97a8; }
        .wcf-ref-id { color: #e8edf4; }
        .wcf-banner button { border-color: rgba(255,255,255,0.16); color: #e8edf4; }
        .wcf-banner button:hover { background: rgba(255,255,255,0.06); }
      }
      @keyframes wcf-slide-in {
        from { transform: translateY(20px); opacity: 0; }
        to { transform: translateY(0); opacity: 1; }
      }
    </style>
    <div class="wcf-banner" style="display:none;">
      <div class="wcf-head">
        <span class="wcf-mark"><svg width="13" height="13" viewBox="0 0 24 24" fill="none"><path d="M12 3l7 3v6c0 4.4-3 7.6-7 9-4-1.4-7-4.6-7-9V6z" stroke="#ffffff" stroke-width="2" stroke-linejoin="round"/><path d="M9.5 12.5l1.8 1.8 3.4-3.6" stroke="#ffffff" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/></svg></span>
        <span class="wcf-title"></span>
        <span class="wcf-badge">Blocked</span>
      </div>
      <p></p>
      <div class="wcf-ref" style="display:none;">
        <p class="wcf-ref-label">Reference ID</p>
        <span class="wcf-ref-id"></span>
      </div>
      <button class="dismiss">Dismiss</button>
    </div>
  `;
  document.body.appendChild(shadowHost);

  const btn = shadowRoot.querySelector('.dismiss');
  btn?.addEventListener('click', () => hideOverlay());

  return shadowRoot;
}

// showOverlay renders the block coaching banner. companyName is the enrolled
// tenant's display name ("Meridian Bank"); referenceId is the per-block ID the
// admin can look up in the WebCook activity log. Both may be empty (e.g. when
// the policy could not be loaded) — the copy degrades gracefully.
export function showOverlay(companyName?: string, referenceId?: string): void {
  const root = ensureShadow();
  const banner = root.querySelector('.wcf-banner') as HTMLElement;
  const titleEl = root.querySelector('.wcf-title') as HTMLElement;
  const bodyEl = root.querySelector('.wcf-banner p') as HTMLElement;
  const refWrap = root.querySelector('.wcf-ref') as HTMLElement;
  const refIdEl = root.querySelector('.wcf-ref-id') as HTMLElement;

  const company = (companyName || '').trim();
  const owner = company || 'your organization';
  titleEl.textContent = company ? `Blocked by ${company} AI Policy` : "Blocked by your organization's AI policy";

  const id = (referenceId || '').trim();
  if (id) {
    bodyEl.textContent = `This request was blocked by ${owner}'s AI policy. If you believe this is a mistake, contact your IT department and share the reference ID below — they can look it up in the activity log to review this request and its full details.`;
    refIdEl.textContent = id;
    refWrap.style.display = 'block';
  } else {
    bodyEl.textContent = `This request was blocked by ${owner}'s AI policy. If you believe this is a mistake, contact your IT department to review it.`;
    refWrap.style.display = 'none';
  }
  banner.style.display = 'block';
}

export function hideOverlay(): void {
  if (!shadowRoot) return;
  const banner = shadowRoot.querySelector('.wcf-banner') as HTMLElement;
  if (banner) banner.style.display = 'none';
}
