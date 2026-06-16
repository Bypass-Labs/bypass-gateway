// api.js — thin fetch wrapper for all WCF demo backend endpoints.
// Imported as an ES module by index.html, onboarding.html, and app.html.

// Read tenant from URL param, localStorage, or fall back to demo org.
const _qTenant = new URLSearchParams(window.location.search).get('tenant');
if (_qTenant) try { localStorage.setItem('wcf-tenant', _qTenant); } catch(_) {}
export const TENANT = _qTenant || (() => { try { return localStorage.getItem('wcf-tenant'); } catch(_) { return null; } })() || 'meridian';

function daysAgo(n) {
  const d = new Date();
  d.setDate(d.getDate() - n);
  return d.toISOString();
}

async function apiFetch(path, opts = {}) {
  const res = await fetch(path, { headers: { 'Content-Type': 'application/json' }, ...opts });
  if (!res.ok) {
    const text = await res.text().catch(() => '');
    throw Object.assign(new Error(text || res.statusText), { status: res.status });
  }
  return res;
}

// ── Health ──────────────────────────────────────────────────────────────────

export async function getHealth() {
  const res = await apiFetch('/healthz');
  return res.json();
}

// ── Dashboard ────────────────────────────────────────────────────────────────

export async function getDashboardStats({ from, to } = {}) {
  const f = from || daysAgo(30);
  const t = to   || new Date().toISOString();
  const res = await apiFetch(
    `/api/dashboard/stats?tenant=${TENANT}&from=${encodeURIComponent(f)}&to=${encodeURIComponent(t)}`
  );
  return res.json();
}

export async function getDashboardDecisions({ from, to, verdict, role, page = 1, size = 50 } = {}) {
  const f = from || daysAgo(30);
  const t = to   || new Date().toISOString();
  const params = new URLSearchParams({
    tenant: TENANT,
    from: f, to: t,
    page: String(page),
    size: String(size),
  });
  if (verdict) params.set('verdict', verdict);
  if (role)    params.set('role', role);
  const res = await apiFetch(`/api/dashboard/decisions?${params}`);
  return res.json();
}

export function openDashboardFeed() {
  return new EventSource(`/api/dashboard/feed?tenant=${TENANT}`);
}

export async function getDashboardCompliance(framework) {
  const res = await apiFetch(`/api/dashboard/compliance/${framework}?tenant=${TENANT}`);
  return res.json();
}

export async function getDashboardChainStatus() {
  const res = await apiFetch(`/api/dashboard/chain/status?tenant=${TENANT}`);
  return res.json();
}

export async function generateComplianceReport(framework, format = 'pdf') {
  const from = new Date(Date.now() - 30 * 86400 * 1000).toISOString();
  const to   = new Date().toISOString();
  const res = await apiFetch('/api/dashboard/report/generate', {
    method: 'POST',
    body: JSON.stringify({ tenant: TENANT, frameworks: [framework], format, from, to }),
  });
  return res.json();
}

export async function downloadReport(id) {
  const res = await apiFetch(`/api/dashboard/report/download/${id}`);
  return res.blob();
}

// ── Distill & deploy ─────────────────────────────────────────────────────────

export async function getDashboardPersonas({ from, to } = {}) {
  const f = from || daysAgo(30);
  const t = to   || new Date().toISOString();
  const res = await apiFetch(
    `/api/dashboard/personas?tenant=${TENANT}&from=${encodeURIComponent(f)}&to=${encodeURIComponent(t)}`
  );
  return res.json();
}

export async function exportTrainingData({ role, from, to } = {}) {
  const body = { tenant: TENANT };
  if (role) body.role = role;
  if (from) body.from = from;
  if (to)   body.to = to;
  const res = await apiFetch('/api/dashboard/export', {
    method: 'POST',
    body: JSON.stringify(body),
  });
  return res.blob();
}

export async function startDistill({ role, samples, baseModel } = {}) {
  const res = await apiFetch('/api/dashboard/distill', {
    method: 'POST',
    body: JSON.stringify({ role, samples, base_model: baseModel }),
  });
  return res.json();
}

export async function getDistillRuns() {
  const res = await apiFetch('/api/dashboard/distill');
  return res.json();
}

// ── Demo employees & scenarios ───────────────────────────────────────────────

export async function getEmployees() {
  const res = await apiFetch('/api/employees');
  return res.json();
}

export async function getScenarios() {
  const res = await apiFetch('/api/scenarios');
  return res.json();
}

export async function getRole(id) {
  const res = await apiFetch(`/api/role/${encodeURIComponent(id)}`);
  return res.json();
}

export async function runScenario({ employeeSlug, prompt, lang = 'en' }) {
  const res = await apiFetch('/api/run', {
    method: 'POST',
    body: JSON.stringify({ employee_slug: employeeSlug, prompt, lang }),
  });
  return res.json();
}

export async function resetDemo() {
  const res = await apiFetch('/api/reset', { method: 'POST', body: '{}' });
  return res.json();
}

export async function getUpstreamMode() {
  const res = await apiFetch('/api/upstream-mode');
  return res.json();
}

export async function setUpstreamMode(mode) {
  const res = await apiFetch('/api/upstream-mode', {
    method: 'POST',
    body: JSON.stringify({ mode }),
  });
  return res.json();
}

// ── Admin ────────────────────────────────────────────────────────────────────

export async function getAdminRoles() {
  const res = await apiFetch('/api/admin/roles?tenant_id=' + encodeURIComponent(TENANT));
  return res.json();
}

export async function updateAdminRole(name, roleDTO) {
  const res = await apiFetch(`/api/admin/roles/${encodeURIComponent(name)}?tenant_id=${encodeURIComponent(TENANT)}`, {
    method: 'PUT',
    body: JSON.stringify(roleDTO),
  });
  return res.json();
}

export async function validateToken(provider, key, baseURL) {
  const body = { provider, key };
  if (baseURL) body.base_url = baseURL;
  const res = await apiFetch('/api/validate-token', {
    method: 'POST',
    body: JSON.stringify(body),
  });
  return res.json();
}

export async function setUpstreamModeWithKey(mode, apiKey, baseURL, model) {
  const body = { mode };
  if (apiKey) body.api_key = apiKey;
  if (baseURL) body.base_url = baseURL;
  if (model) body.model = model;
  const res = await apiFetch('/api/upstream-mode', {
    method: 'POST',
    body: JSON.stringify(body),
  });
  return res.json();
}

export async function getAdminCatalog() {
  const res = await apiFetch('/api/admin/catalog');
  return res.json();
}

export async function getEnforcementMode() {
  const res = await apiFetch('/api/admin/enforcement-mode?tenant_id=' + encodeURIComponent(TENANT));
  return res.json();
}

export async function setEnforcementMode(mode) {
  const res = await apiFetch('/api/admin/enforcement-mode?tenant_id=' + encodeURIComponent(TENANT), {
    method: 'PUT',
    body: JSON.stringify({ mode }),
  });
  return res.json();
}

export async function getManagedRules() {
  const res = await apiFetch('/api/admin/managed-rules');
  return res.json();
}

export async function getOPAPolicy() {
  const res = await apiFetch('/api/admin/opa-policy');
  return res.json();
}

export async function aiSuggest(prompt) {
  // Backend expects {message, lang}, not {prompt}
  const res = await apiFetch('/api/admin/ai-suggest', {
    method: 'POST',
    body: JSON.stringify({ message: prompt, lang: 'en' }),
  });
  return res.json();
}

export async function generateOPAPolicy(prompt) {
  // /api/admin/opa-policy is GET-only (returns current template).
  // AI-generated policy suggestions go through aiSuggest instead.
  const data = await aiSuggest(prompt);
  return { policy: data.suggestion || data.error || '' };
}

export async function createAdminRole(roleDTO) {
  const res = await apiFetch('/api/admin/roles?tenant_id=' + encodeURIComponent(TENANT), {
    method: 'POST',
    body: JSON.stringify(roleDTO),
  });
  return res.json();
}

export async function deleteAdminRole(name) {
  const res = await apiFetch(`/api/admin/roles/${encodeURIComponent(name)}?tenant_id=${encodeURIComponent(TENANT)}`, {
    method: 'DELETE',
  });
  return res.json();
}

export async function resetAdminRoles() {
  const res = await apiFetch('/api/admin/reset?tenant_id=' + encodeURIComponent(TENANT), { method: 'POST', body: '{}' });
  return res.json();
}

export async function validateSetup(conversationId) {
  const res = await apiFetch(`/api/setup/validate/${encodeURIComponent(conversationId)}`, {
    method: 'POST', body: '{}',
  });
  return res.json();
}

export async function exportSetup(conversationId) {
  const res = await apiFetch(`/api/setup/export/${encodeURIComponent(conversationId)}`, {
    method: 'POST', body: '{}',
  });
  return res.json();
}

export async function applySetup(conversationId) {
  const res = await apiFetch(`/api/setup/apply/${encodeURIComponent(conversationId)}`, {
    method: 'POST', body: '{}',
  });
  return res.json();
}

// ── Setup wizard (Claude conversation) ──────────────────────────────────────

export async function startSetup(tenantId) {
  const res = await apiFetch('/api/setup/start', {
    method: 'POST',
    body: JSON.stringify({ tenant: tenantId }),
  });
  return res.json();
}

export async function sendSetupMessage(conversationId, message) {
  const res = await apiFetch('/api/setup/message', {
    method: 'POST',
    body: JSON.stringify({ conversation_id: conversationId, message }),
  });
  return res.json();
}

export async function getSetupConfig(conversationId) {
  const res = await apiFetch(`/api/setup/config/${encodeURIComponent(conversationId)}`);
  return res.json();
}
