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
        background: #1e1e2e;
        color: #cdd6f4;
        border: 1px solid #f38ba8;
        border-radius: 12px;
        padding: 16px 20px;
        max-width: 380px;
        font-family: system-ui, -apple-system, sans-serif;
        font-size: 13px;
        line-height: 1.5;
        box-shadow: 0 8px 32px rgba(0,0,0,0.4);
        animation: wcf-slide-in 0.3s ease-out;
      }
      .wcf-banner h4 {
        margin: 0 0 8px;
        font-size: 14px;
        font-weight: 600;
        color: #f38ba8;
      }
      .wcf-banner p { margin: 0 0 8px; }
      .wcf-banner .rules {
        font-size: 11px;
        color: #a6adc8;
        margin-top: 6px;
      }
      .wcf-banner button {
        background: transparent;
        border: 1px solid #585b70;
        color: #cdd6f4;
        border-radius: 6px;
        padding: 4px 12px;
        cursor: pointer;
        font-size: 12px;
        margin-top: 8px;
      }
      .wcf-banner button:hover { background: #313244; }
      @keyframes wcf-slide-in {
        from { transform: translateY(20px); opacity: 0; }
        to { transform: translateY(0); opacity: 1; }
      }
    </style>
    <div class="wcf-banner" style="display:none;">
      <h4>⛔ Blocked by WCF Sensor</h4>
      <p>This content was blocked by your organization's AI security policy.</p>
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
