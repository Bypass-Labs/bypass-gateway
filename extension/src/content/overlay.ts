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
        color: #161311;
        border: 1px solid rgba(22,19,17,0.10);
        border-top: 3px solid #d91440;
        border-radius: 14px;
        padding: 16px 18px;
        max-width: 380px;
        font-family: 'Space Grotesk', system-ui, -apple-system, sans-serif;
        font-size: 13px;
        line-height: 1.5;
        box-shadow: 0 10px 40px rgba(22,19,17,0.18);
        animation: wcf-slide-in 0.3s ease-out;
      }
      .wcf-head { display: flex; align-items: center; gap: 8px; margin: 0 0 8px; }
      .wcf-mark { width: 22px; height: 22px; border-radius: 6px; background: #f5f4f0; display: grid; place-items: center; flex-shrink: 0; }
      .wcf-title { font-weight: 700; font-size: 13px; letter-spacing: -0.01em; color: #161311; }
      .wcf-badge { margin-left: auto; font-size: 10px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.06em; color: #d91440; background: rgba(217,20,64,0.10); padding: 2px 9px; border-radius: 999px; }
      .wcf-banner p { margin: 0; color: #756a64; }
      .wcf-ref { margin-top: 10px; padding: 8px 10px; background: rgba(22,19,17,0.04); border: 1px solid rgba(22,19,17,0.08); border-radius: 8px; }
      .wcf-ref-label { font-size: 10px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.06em; color: #827873; margin: 0 0 3px; }
      .wcf-ref-id { font-size: 12px; color: #161311; font-family: 'JetBrains Mono', ui-monospace, SFMono-Regular, Menlo, monospace; user-select: all; word-break: break-all; }
      .wcf-banner button {
        background: transparent;
        border: 1px solid rgba(22,19,17,0.16);
        color: #161311;
        border-radius: 8px;
        padding: 5px 14px;
        cursor: pointer;
        font-size: 12px;
        font-weight: 600;
        font-family: inherit;
        margin-top: 12px;
      }
      .wcf-banner button:hover { background: rgba(22,19,17,0.05); }
      @media (prefers-color-scheme: dark) {
        .wcf-banner { background: #211c19; color: #f5f4f0; border-color: rgba(255,255,255,0.10); }
        .wcf-title { color: #f5f4f0; }
        .wcf-badge { color: #ff8295; }
        .wcf-banner p { color: #b5a79e; }
        .wcf-ref { background: rgba(255,255,255,0.05); border-color: rgba(255,255,255,0.10); }
        .wcf-ref-label { color: #8b97a8; }
        .wcf-ref-id { color: #f5f4f0; }
        .wcf-banner button { border-color: rgba(255,255,255,0.16); color: #f5f4f0; }
        .wcf-banner button:hover { background: rgba(255,255,255,0.06); }
      }
      @keyframes wcf-slide-in {
        from { transform: translateY(20px); opacity: 0; }
        to { transform: translateY(0); opacity: 1; }
      }
    </style>
    <div class="wcf-banner" style="display:none;">
      <div class="wcf-head">
        <span class="wcf-mark"><svg xmlns="http://www.w3.org/2000/svg" viewBox="-8 -8 116 116" width="24" height="24" role="img" aria-label="Bypass Gateway"><rect x="-8" y="-8" width="116" height="116" rx="18" fill="#F5F4F0"/><defs><clipPath id="fa"><polygon points="0,0 40,0 80,100 0,100"/></clipPath><clipPath id="fb"><polygon points="40,0 100,0 100,100 80,100"/></clipPath></defs><g transform="translate(-4,0)"><path d="M20 0 H100 V80 A20 20 0 0 1 80 100 H0 V20 A20 20 0 0 1 20 0 Z" fill="#E8391F" clip-path="url(#fa)"/></g><g transform="translate(4,0)"><path d="M20 0 H100 V80 A20 20 0 0 1 80 100 H0 V20 A20 20 0 0 1 20 0 Z" fill="#161311" clip-path="url(#fb)"/></g></svg></span>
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
// admin can look up in the Bypass Gateway activity log. Both may be empty (e.g. when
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
    bodyEl.textContent = `This request was blocked by ${owner}'s AI policy. If you believe this is a mistake, contact your IT department and share the reference ID below.`;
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
