// rail-templates.js — one render function per lens.
// Each returns an HTML string. Async functions may fetch fresh data.

import { t } from './i18n.js';

const ILLUSTRATIVE_COST_PER_REQ = '$0.04';
const ILLUSTRATIVE_LATENCY_P95 = '24ms';

export async function renderOverview() {
  return `
    <div class="rail-header">${t('rail_overview_header')}</div>
    <div class="tile" data-cta="lens:security">
      <div class="tile-label">${t('rail_ov_sec_label')}</div>
      <div class="tile-value" id="ov-attacks">…</div>
      <div class="tile-sub">${t('rail_ov_sec_sub')}</div>
      <div class="tile-cta">${t('rail_ov_sec_cta')}</div>
    </div>
    <div class="tile" data-cta="lens:compliance">
      <div class="tile-label">${t('rail_ov_comp_label')}</div>
      <div class="tile-value" style="font-size:16px">${t('rail_ov_comp_value')}</div>
      <div class="tile-sub">${t('rail_ov_comp_sub')}</div>
      <div class="tile-cta">${t('rail_ov_comp_cta')}</div>
    </div>
    <div class="tile" data-cta="lens:engineering">
      <div class="tile-label">${t('rail_ov_eng_label')}</div>
      <div class="tile-value" style="font-size:16px">${t('rail_ov_eng_value')}</div>
      <div class="tile-sub">${t('rail_ov_eng_sub')}</div>
      <div class="tile-cta">${t('rail_ov_eng_cta')}</div>
    </div>
    <div class="tile" data-cta="lens:business">
      <div class="tile-label">${t('rail_ov_biz_label')}</div>
      <div class="tile-value">~${ILLUSTRATIVE_COST_PER_REQ}</div>
      <div class="tile-sub">${t('rail_ov_biz_sub')}</div>
      <div class="tile-cta">${t('rail_ov_biz_cta')}</div>
    </div>
  `;
}

export async function renderSecurity() {
  return `
    <div class="rail-header">${t('rail_sec_header')}</div>
    <div class="tile">
      <div class="tile-label">${t('rail_sec_tile_label')}</div>
      <div class="tile-value" id="sec-attacks">…</div>
      <div class="tile-sub">${t('rail_sec_tile_sub')}</div>
    </div>
    <div class="rail-section-title">${t('rail_sec_feed_title')}</div>
    <div id="sec-feed"><div class="rail-loading">${t('rail_loading')}</div></div>
  `;
}

export async function renderCompliance() {
  return `
    <div class="rail-header">${t('rail_comp_header')}</div>
    <div class="tile">
      <div class="tile-label">${t('rail_comp_chain_label')}</div>
      <div class="tile-value" id="comp-chain-value" style="font-size:14px">${t('rail_loading')}</div>
      <div class="tile-sub" id="comp-chain">…</div>
    </div>
    <div class="rail-section-title">${t('rail_comp_actions_title')}</div>
    <button class="rail-btn" data-cta="navigate:compliance-dashboard">${t('rail_comp_open_dashboard')}</button>
  `;
}

export async function renderEngineering() {
  return `
    <div class="rail-header">${t('rail_eng_header')}</div>
    <div class="tile">
      <div class="tile-label">${t('rail_eng_int_label')}</div>
      <div class="tile-value" style="font-size:14px">${t('rail_eng_int_value')}</div>
      <div class="tile-sub">${t('rail_eng_int_sub')}</div>
    </div>
    <pre class="rail-code">client = OpenAI(
  base_url="https://gateway.meridian.bank/v1",
  api_key=os.environ["AIFW_TOKEN"],
)</pre>
    <div class="rail-section-title">${t('rail_eng_latency_title')}</div>
    <div class="tile"><div class="tile-label">${t('rail_eng_p95_label')}</div><div class="tile-value" style="font-size:18px">${ILLUSTRATIVE_LATENCY_P95}</div><div class="tile-sub">${t('rail_eng_p95_sub')}</div></div>
  `;
}

export async function renderBusiness() {
  return `
    <div class="rail-header">${t('rail_biz_header')}</div>
    <div class="tile">
      <div class="tile-label">${t('rail_biz_cost_label')}</div>
      <div class="tile-value">~${ILLUSTRATIVE_COST_PER_REQ}</div>
      <div class="tile-sub">${t('rail_biz_cost_sub')}</div>
    </div>
    <div class="rail-section-title">${t('rail_biz_frameworks_title')}</div>
    <div class="rail-prose">${t('rail_biz_frameworks')}</div>
    <div class="rail-section-title">${t('rail_biz_next_title')}</div>
    <button class="rail-btn rail-btn-primary" data-cta="navigate:get-started">${t('rail_biz_book')}</button>
  `;
}

export const TEMPLATES = {
  overview: renderOverview,
  security: renderSecurity,
  compliance: renderCompliance,
  engineering: renderEngineering,
  business: renderBusiness,
};
