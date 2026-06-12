// rail.js — right-rail dispatcher. Re-renders on lens change and
// re-binds CTAs (lens switch, drawer open, external link).

import { TEMPLATES } from './rail-templates.js';
import { TENANT } from './api.js?v=2';

export function mountRail(containerEl, currentLens, callbacks) {
  // callbacks: { onLensChange(lens), onDrawerOpen(name), onExternal(name) }
  async function render(lens) {
    const tpl = TEMPLATES[lens];
    if (!tpl) {
      containerEl.innerHTML = `<div class="rail-error">unknown lens: ${lens}</div>`;
      return;
    }
    containerEl.innerHTML = await tpl();
    bindCTAs();
    if (lens === 'overview' || lens === 'security') hydrateAttackCount();
    if (lens === 'compliance') hydrateChain();
    if (lens === 'security') hydrateAttackFeed();
  }

  function bindCTAs() {
    containerEl.querySelectorAll('[data-cta]').forEach(el => {
      el.addEventListener('click', () => {
        const [kind, val] = el.dataset.cta.split(':');
        if (kind === 'lens')   callbacks.onLensChange?.(val);
        if (kind === 'drawer') callbacks.onDrawerOpen?.(val);
        if (kind === 'external') callbacks.onExternal?.(val);
      });
    });
  }

  async function hydrateAttackCount() {
    const el = containerEl.querySelector('#ov-attacks, #sec-attacks');
    if (!el) return;
    try {
      const today = new Date().toISOString().split('T')[0] + 'T00:00:00Z';
      const now = new Date().toISOString();
      const r = await fetch(`/api/dashboard/stats?tenant=${TENANT}&from=${today}&to=${now}`);
      const d = await r.json();
      el.textContent = (d.top_block_reasons?.find(x => x.code === 'content_blocked')?.count) ?? d.attack_attempts ?? 0;
    } catch (_) { el.textContent = '—'; }
  }

  async function hydrateChain() {
    const el = containerEl.querySelector('#comp-chain');
    if (!el) return;
    try {
      const r = await fetch(`/api/dashboard/chain/status?tenant=${TENANT}`);
      const d = await r.json();
      el.textContent = `Merkle root anchored · ${d.records_total ?? 0} records · last verified ${(d.last_verified_at || 'now').slice(11,16)} UTC`;
    } catch (_) { el.textContent = 'chain status unavailable'; }
  }

  async function hydrateAttackFeed() {
    const el = containerEl.querySelector('#sec-feed');
    if (!el) return;
    try {
      const today = new Date().toISOString().split('T')[0] + 'T00:00:00Z';
      const now = new Date().toISOString();
      const r = await fetch(`/api/dashboard/decisions?tenant=${TENANT}&from=${today}&to=${now}&page=1&size=5&verdict=block`);
      const d = await r.json();
      el.innerHTML = (d.records || []).slice(0,5).map(rec => `
        <div class="feed-item"><span class="feed-time">${(rec.ts||'').slice(11,16)}</span><span class="feed-tag block">${rec.verdict_reason_code}</span></div>
      `).join('') || '<div class="rail-loading">no recent attacks</div>';
    } catch (_) { el.innerHTML = '<div class="rail-loading">feed unavailable</div>'; }
  }

  render(currentLens);
  return { render };
}
