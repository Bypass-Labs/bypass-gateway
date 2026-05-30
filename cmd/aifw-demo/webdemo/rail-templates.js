// rail-templates.js — one render function per lens.
// Each returns an HTML string. Async functions may fetch fresh data.

const PLACEHOLDER_COST_PER_REQ = '$0.04';
const PLACEHOLDER_LATENCY_P95 = '24ms';

export async function renderOverview() {
  return `
    <div class="rail-header">Overview · one signal per persona</div>
    <div class="tile" data-cta="lens:security">
      <div class="tile-label">🛡️ Security</div>
      <div class="tile-value" id="ov-attacks">…</div>
      <div class="tile-sub">attacks blocked today · 0 reached the model</div>
      <div class="tile-cta">→ switch to Security lens</div>
    </div>
    <div class="tile" data-cta="drawer:dashboard">
      <div class="tile-label">⚖️ Compliance</div>
      <div class="tile-value">100%</div>
      <div class="tile-sub">audit chain verified · SOC 2 / ISO ready</div>
      <div class="tile-cta">→ open Dashboard drawer</div>
    </div>
    <div class="tile" data-cta="lens:engineering">
      <div class="tile-label">⚙️ Engineering</div>
      <div class="tile-value" style="font-size:16px">1 line</div>
      <div class="tile-sub">change <code>base_url</code> in your OpenAI SDK</div>
      <div class="tile-cta">→ see the curl</div>
    </div>
    <div class="tile" data-cta="lens:business">
      <div class="tile-label">💼 Business</div>
      <div class="tile-value">~${PLACEHOLDER_COST_PER_REQ}</div>
      <div class="tile-sub">per audited request · deploy in &lt; 1 day</div>
      <div class="tile-cta">→ see the cost model</div>
    </div>
  `;
}

export async function renderSecurity() {
  return `
    <div class="rail-header">🛡️ Security</div>
    <div class="tile">
      <div class="tile-label">Attacks blocked · today</div>
      <div class="tile-value" id="sec-attacks">…</div>
      <div class="tile-sub">0 reached the model · 100% pre-LLM</div>
    </div>
    <div class="rail-section-title">Live attack feed</div>
    <div id="sec-feed"><div class="rail-loading">loading…</div></div>
  `;
}

export async function renderCompliance() {
  return `
    <div class="rail-header">⚖️ Compliance</div>
    <div class="tile">
      <div class="tile-label">Audit chain</div>
      <div class="tile-value" style="color:rgb(134,239,172); font-size:14px">✓ verified</div>
      <div class="tile-sub" id="comp-chain">…</div>
    </div>
    <div class="rail-section-title">Quick actions</div>
    <button class="rail-btn" data-cta="drawer:dashboard">→ Open Dashboard drawer</button>
  `;
}

export async function renderEngineering() {
  return `
    <div class="rail-header">⚙️ Engineering</div>
    <div class="tile">
      <div class="tile-label">Integration · 1 line</div>
      <div class="tile-value" style="font-size:14px">change <code>base_url</code></div>
      <div class="tile-sub">drop-in · OpenAI/Anthropic-compatible</div>
    </div>
    <pre class="rail-code">client = OpenAI(
  base_url="https://gw.acme.io/v1",
  api_key=os.environ["AIFW_TOKEN"],
)</pre>
    <div class="rail-section-title">Latency</div>
    <div class="tile"><div class="tile-label">p95</div><div class="tile-value" style="font-size:18px">${PLACEHOLDER_LATENCY_P95}</div><div class="tile-sub">placeholder · real metrics ship next</div></div>
  `;
}

export async function renderBusiness() {
  return `
    <div class="rail-header">💼 Business</div>
    <div class="tile">
      <div class="tile-label">Cost · per audited request</div>
      <div class="tile-value">~${PLACEHOLDER_COST_PER_REQ}</div>
      <div class="tile-sub">flat · includes audit + detection</div>
    </div>
    <div class="rail-section-title">Frameworks satisfied</div>
    <div class="rail-prose">SOC 2 · ISO 27001 · HIPAA · GDPR · EU AI Act</div>
    <div class="rail-section-title">Next step</div>
    <button class="rail-btn rail-btn-primary" data-cta="external:book">📅 Book a 15-min walkthrough</button>
  `;
}

export const TEMPLATES = {
  overview: renderOverview,
  security: renderSecurity,
  compliance: renderCompliance,
  engineering: renderEngineering,
  business: renderBusiness,
};
