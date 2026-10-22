// rail.js — right-rail dispatcher. Re-renders on lens change and
// re-binds CTAs (lens switch, drawer open, internal navigation).

import { TEMPLATES } from './rail-templates.js';
import { TENANT } from './api.js?v=2';
import { t } from './i18n.js';
import { escapeHTML } from './safe-html.js';

export function mountRail(containerEl, currentLens, callbacks, { dashboardAvailable = true } = {}) {
  // callbacks: { onLensChange(lens), onDrawerOpen(name), onNavigate(name) }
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
        if (kind === 'navigate') callbacks.onNavigate?.(val);
      });
    });
  }

  async function hydrateAttackCount() {
    const el = containerEl.querySelector('#ov-attacks, #sec-attacks');
    if (!el) return;
    if (!dashboardAvailable) {
      el.textContent = t('rail_data_unavailable');
      el.dataset.state = 'unavailable';
      return;
    }
    try {
      const today = new Date().toISOString().split('T')[0] + 'T00:00:00Z';
      const now = new Date().toISOString();
      const r = await fetch(`/api/dashboard/stats?tenant=${TENANT}&from=${today}&to=${now}`);
      if (!r.ok) throw new Error(`statistics returned HTTP ${r.status}`);
      const d = await r.json();
      const count = (d.top_block_reasons?.find(x => x.code === 'content_blocked')?.count) ?? d.attack_attempts ?? 0;
      const numericCount = Number(count);
      if (!Number.isFinite(numericCount) || numericCount < 0) throw new Error('statistics returned an invalid attack count');
      el.textContent = numericCount.toLocaleString(document.documentElement.lang);
      el.dataset.state = numericCount > 0 ? 'available' : 'empty';
    } catch (_) {
      el.textContent = t('rail_data_unavailable');
      el.dataset.state = 'unavailable';
    }
  }

  async function hydrateChain() {
    const el = containerEl.querySelector('#comp-chain');
    const value = containerEl.querySelector('#comp-chain-value');
    if (!el || !value) return;
    if (!dashboardAvailable) {
      value.textContent = t('rail_comp_chain_unavailable');
      value.style.color = 'rgb(253,186,116)';
      el.textContent = t('rail_comp_chain_load_failed');
      return;
    }
    try {
      const r = await fetch(`/api/dashboard/chain/status?tenant=${TENANT}`);
      if (!r.ok) throw new Error(`chain status returned HTTP ${r.status}`);
      const d = await r.json();
      const verified = d?.verified === true;
      value.textContent = t(verified ? 'rail_comp_chain_verified' : 'rail_comp_chain_unverified');
      value.style.color = verified ? 'rgb(134,239,172)' : 'rgb(253,186,116)';
      el.textContent = typeof d?.message === 'string' && d.message.trim()
        ? d.message
        : t('rail_comp_chain_no_message');
    } catch (_) {
      value.textContent = t('rail_comp_chain_unavailable');
      value.style.color = 'rgb(253,186,116)';
      el.textContent = t('rail_comp_chain_load_failed');
    }
  }

  async function hydrateAttackFeed() {
    const el = containerEl.querySelector('#sec-feed');
    if (!el) return;
    if (!dashboardAvailable) {
      el.dataset.state = 'unavailable';
      el.innerHTML = `<div class="rail-loading">${escapeHTML(t('rail_sec_feed_unavailable'))}</div>`;
      return;
    }
    try {
      const today = new Date().toISOString().split('T')[0] + 'T00:00:00Z';
      const now = new Date().toISOString();
      const r = await fetch(`/api/dashboard/decisions?tenant=${TENANT}&from=${today}&to=${now}&page=1&size=5&verdict=block`);
      if (!r.ok) throw new Error(`decision feed returned HTTP ${r.status}`);
      const d = await r.json();
      if (d.records !== undefined && !Array.isArray(d.records)) throw new Error('decision feed returned invalid records');
      const records = Array.isArray(d.records) ? d.records.slice(0, 5) : [];
      el.dataset.state = records.length ? 'available' : 'empty';
      el.innerHTML = records.map(rec => `
        <div class="feed-item"><span class="feed-time">${escapeHTML(String(rec.ts || '').slice(11,16))}</span><span class="feed-tag block">${escapeHTML(rec.verdict_reason_code || 'block')}</span></div>
      `).join('') || `<div class="rail-loading">${escapeHTML(t('rail_sec_feed_empty'))}</div>`;
    } catch (_) {
      el.dataset.state = 'unavailable';
      el.innerHTML = `<div class="rail-loading">${escapeHTML(t('rail_sec_feed_unavailable'))}</div>`;
    }
  }

  render(currentLens);
  return { render };
}
