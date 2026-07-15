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
      .wcf-mark { width: 20px; height: 20px; border-radius: 6px; background: #00b56a; display: grid; place-items: center; flex-shrink: 0; }
      .wcf-title { font-weight: 700; font-size: 13px; letter-spacing: -0.01em; }
      .wcf-title .o1 { color: #007a49; }
      .wcf-title .o2 { color: #d91440; }
      .wcf-badge { margin-left: auto; font-size: 10px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.06em; color: #d91440; background: rgba(217,20,64,0.10); padding: 2px 9px; border-radius: 999px; }
      .wcf-banner p { margin: 0; color: #5a6472; }
      .wcf-banner .rules { font-size: 11px; color: #5a6472; font-family: 'IBM Plex Mono', ui-monospace, SFMono-Regular, Menlo, monospace; margin-top: 8px; }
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
        .wcf-title .o1 { color: #12e993; }
        .wcf-banner p, .wcf-banner .rules { color: #9aa7b8; }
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
        <span class="wcf-mark"><svg width="12" height="12" viewBox="0 0 24 24" fill="none"><path d="M4 12.5l5 5 11-11" stroke="#04120b" stroke-width="3.2" stroke-linecap="round" stroke-linejoin="round"/></svg></span>
        <span class="wcf-title">webc<span class="o1">o</span><span class="o2">o</span>k</span>
        <span class="wcf-badge">Blocked</span>
      </div>
      <p>This request was blocked by your organization's AI security policy.</p>
      <div class="rules"></div>
      <button class="dismiss">Dismiss</button>
    </div>
  `;
  document.body.appendChild(shadowHost);

  const btn = shadowRoot.querySelector('.dismiss');
  btn?.addEventListener('click', () => hideOverlay());

  return shadowRoot;
}

export function showOverlay(ruleIds: string[]): void {
  const root = ensureShadow();
  const banner = root.querySelector('.wcf-banner') as HTMLElement;
  const rulesEl = root.querySelector('.rules') as HTMLElement;
  rulesEl.textContent = ruleIds.length ? `Matched rules: ${ruleIds.join(', ')}` : '';
  banner.style.display = 'block';
}

export function hideOverlay(): void {
  if (!shadowRoot) return;
  const banner = shadowRoot.querySelector('.wcf-banner') as HTMLElement;
  if (banner) banner.style.display = 'none';
}
