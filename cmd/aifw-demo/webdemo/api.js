// api.js — thin fetch wrapper for all WCF demo backend endpoints.
// Imported as an ES module by index.html, onboarding.html, and app.html.

import {
  redirectAfterUnauthorized,
} from './auth-session.js';

// Read only canonical tenant IDs from the URL or browser state. Tenant scope is
// enforced again by the backend, but malformed values should never be persisted.
function normalizeTenantID(value) {
  const tenantID = String(value || '').trim();
  return /^[a-z0-9](?:[a-z0-9-]{0,62})$/.test(tenantID) ? tenantID : '';
}
const _qTenant = normalizeTenantID(new URLSearchParams(window.location.search).get('tenant'));
const _storedTenant = (() => {
  try { return normalizeTenantID(localStorage.getItem('wcf-tenant')); }
  catch (_) { return ''; }
})();
export let TENANT = _qTenant || _storedTenant || 'meridian';

// PUBLIC_DEMO is the no-account "View demo" mode: the dashboard is opened at
// /app?tenant=meridian&demo=1 with no session. Only the public meridian read
// endpoints (Overview / Compliance / Audit chain) work; every other call 401s.
// In this mode a 401 must NOT bounce to /login — the app gates non-public views
// to a "sign in for the full demo" panel instead.
export const PUBLIC_DEMO = (() => {
  try {
    const params = new URLSearchParams(window.location.search);
    return params.get('demo') === '1' && (normalizeTenantID(params.get('tenant')) === 'meridian' || TENANT === 'meridian');
  } catch (_) {
    return false;
  }
})();

export function setConfirmedTenant(value, persist = true) {
  const tenantID = normalizeTenantID(value);
  if (!tenantID) throw new Error('Invalid workspace context');
  TENANT = tenantID;
  if (persist) try { localStorage.setItem('wcf-tenant', tenantID); } catch (_) {}
  return tenantID;
}
const DEMO_SESSION_ID = (() => {
  try {
    let value = sessionStorage.getItem('wcf-demo-session');
    if (!value) {
      value = crypto.randomUUID();
      sessionStorage.setItem('wcf-demo-session', value);
    }
    return value;
  } catch (_) {
    return crypto.randomUUID();
  }
})();

function daysAgo(n) {
  const d = new Date();
  d.setDate(d.getDate() - n);
  return d.toISOString();
}

function storedBearer() {
  try { return localStorage.getItem('wcf-auth-token') || ''; } catch (_) { return ''; }
}

function apiHeaders(extra = {}, json = true) {
  const headers = new Headers(extra);
  if (json && !headers.has('Content-Type')) headers.set('Content-Type', 'application/json');
  const token = storedBearer();
  if (token && !headers.has('Authorization')) headers.set('Authorization', 'Bearer ' + token);
  return headers;
}

// Short-lived GET cache shared with app.html's adminFetch (same Map instance),
// so switching back to a recently visited dashboard tab renders instantly
// instead of refetching everything. Any non-GET through either fetch layer
// clears the whole cache, and entries expire after WCF_GET_CACHE_TTL_MS, so
// staleness is bounded. Only JSON responses are cached (never blobs/streams).
// Fresh per module instance (so test module resets start clean); registered
// globally so a mutation through EITHER fetch layer clears every layer's cache.
const WCF_GET_CACHE = new Map();
(globalThis.__wcfGetCaches ||= new Set()).add(WCF_GET_CACHE);
function wcfClearAllGetCaches() { for (const cache of globalThis.__wcfGetCaches) cache.clear(); }
const WCF_GET_CACHE_TTL_MS = 30000;

// Never cache auth/session state or enrollment secrets.
function wcfCacheable(path) {
  return !path.includes('/api/auth/') && !path.includes('/api/user/preferences') && !path.includes('enrollment-credentials');
}

function wcfCacheKey(path) {
  try {
    const url = new URL(path, window.location.origin);
    // Rolling from/to windows change every call; a <=30s-old window is
    // visually identical, so they are not part of the cache identity.
    url.searchParams.delete('from');
    url.searchParams.delete('to');
    return url.pathname + '?' + url.searchParams.toString();
  } catch (_) {
    return path;
  }
}

// After serving a cached body we always revalidate in the background; if the
// backend answer changed (or now fails), the current view re-renders so an
// explicit refresh or re-navigation is never stuck on stale data.
function wcfScheduleViewRefresh() {
  if (globalThis.__wcfViewRefreshTimer) return;
  globalThis.__wcfViewRefreshTimer = setTimeout(() => {
    globalThis.__wcfViewRefreshTimer = null;
    try { globalThis.refreshView?.(); } catch (_) {}
  }, 60);
}

function wcfRevalidate(cache, cacheKey, path, headers, servedBody) {
  const entry = cache.get(cacheKey);
  if (!entry) return;
  if (entry.inflight) {
    // A cache hit is still a demand for fresh data. Preserve the latest
    // request while another revalidation is active instead of silently
    // dropping it and leaving an explicit navigation on stale data.
    entry.queuedRevalidation = { path, headers };
    return;
  }
  entry.inflight = true;
  fetch(path, { headers }).then(async res => {
    const type = res.headers.get('Content-Type') || '';
    if (res.ok && type.includes('application/json')) {
      const body = await res.text();
      const changed = body !== servedBody;
      const previous = cache.get(cacheKey);
      // skipOnce: the repaint this change triggers consumes the fresh entry
      // without another revalidation, keeping explicit-refresh fetch counts
      // exact (one click -> one network load).
      cache.set(cacheKey, {
        t: Date.now(),
        body,
        type,
        skipOnce: changed || previous?.skipOnce === true,
      });
      if (changed) wcfScheduleViewRefresh();
    } else {
      cache.delete(cacheKey);
      wcfScheduleViewRefresh();
    }
  }).catch(() => {
    cache.delete(cacheKey);
    wcfScheduleViewRefresh();
  }).finally(() => {
    const queued = entry.queuedRevalidation;
    entry.queuedRevalidation = null;
    const current = cache.get(cacheKey);
    if (!current) return;
    current.inflight = false;
    if (queued) {
      wcfRevalidate(cache, cacheKey, queued.path, queued.headers, current.body);
    }
  });
}

async function apiFetch(path, opts = {}) {
  const method = String(opts.method || 'GET').toUpperCase();
  const cacheKey = method === 'GET' && wcfCacheable(path) ? wcfCacheKey(path) : '';
  if (cacheKey) {
    const hit = WCF_GET_CACHE.get(cacheKey);
    if (hit && Date.now() - hit.t < WCF_GET_CACHE_TTL_MS) {
      if (hit.skipOnce) {
        hit.skipOnce = false;
        return new Response(hit.body, { status: 200, headers: { 'Content-Type': hit.type } });
      }
      wcfRevalidate(WCF_GET_CACHE, cacheKey, path, apiHeaders(opts.headers || {}, false), hit.body);
      return new Response(hit.body, { status: 200, headers: { 'Content-Type': hit.type } });
    }
  }
  const headers = apiHeaders(opts.headers || {}, opts.body !== undefined);
  const res = await fetch(path, { ...opts, headers });
  if (method !== 'GET') wcfClearAllGetCaches();
  if (cacheKey && res.ok) {
    const type = res.headers.get('Content-Type') || '';
    if (type.includes('application/json')) {
      try { WCF_GET_CACHE.set(cacheKey, { t: Date.now(), body: await res.clone().text(), type }); } catch (_) {}
    }
  }
  // A response for a departed account must not clear a newer sign-in.
  const currentBearer = storedBearer();
  if (res.status === 401 && !PUBLIC_DEMO && headers.get('Authorization') === (currentBearer ? 'Bearer ' + currentBearer : null)) redirectAfterUnauthorized();
  if (!res.ok) {
    let detail = '';
    let errorBody = null;
    try {
      const body = await res.clone().json();
      errorBody = body;
      detail = typeof body?.error === 'string' ? body.error : (typeof body?.message === 'string' ? body.message : '');
    } catch (_) {
      detail = (await res.text().catch(() => '')).trim();
    }
    const status = 'HTTP ' + res.status;
    throw Object.assign(new Error(detail ? detail + ' (' + status + ')' : status), {
      status: res.status,
      code: typeof errorBody?.code === 'string' ? errorBody.code : '',
      correlationID: typeof errorBody?.correlation_id === 'string' ? errorBody.correlation_id : '',
      expectedRevision: Number.isInteger(errorBody?.expected_revision) ? errorBody.expected_revision : null,
      currentRevision: Number.isInteger(errorBody?.current_revision) ? errorBody.current_revision : null,
      manualAuthoringAvailable: errorBody?.manual_authoring_available === true,
    });
  }
  return res;
}

// The demo server emits this boot-time value before serving this module. Keep
// the legacy/default behavior when static assets are hosted outside the demo
// server (for example, focused browser fixtures), but never probe optional
// durable-dashboard routes when the server explicitly says they are absent.
export function dashboardAvailable() {
  return globalThis.__AIFW_DEMO_CAPABILITIES__?.dashboard !== false;
}

function dashboardUnavailableError() {
  return Object.assign(new Error('The durable dashboard is unavailable in this demo mode.'), {
    code: 'dashboard_unavailable',
  });
}

async function requireDashboard() {
  if (!dashboardAvailable()) throw dashboardUnavailableError();
}

const ADMIN_READ_TIMEOUT_MS = 10000;
const POLICY_AI_AUTHORING_TIMEOUT_MS = 25000;

async function apiJSONWithDeadline(path, opts = {}, timeoutMessage = 'The request timed out. Please try again.', timeoutMS = ADMIN_READ_TIMEOUT_MS) {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), timeoutMS);
  try {
    const res = await apiFetch(path, { ...opts, signal: controller.signal });
    return await res.json();
  } catch (error) {
    if (controller.signal.aborted || error?.name === 'AbortError') throw new Error(timeoutMessage);
    throw error;
  } finally {
    clearTimeout(timeout);
  }
}

export async function getUserPreferences() {
  return apiJSONWithDeadline('/api/user/preferences', { cache: 'no-store' });
}

export async function setUserPreferences(language) {
  return apiJSONWithDeadline('/api/user/preferences', {
    method: 'PUT', cache: 'no-store', body: JSON.stringify({ language }),
  });
}

export async function getAuthSession() {
  // The explicit no-account demo has no server session by design. Starting it
  // locally avoids a guaranteed 401 (and the corresponding browser-console
  // error) while preserving the same read-only workspace the fallback used.
  if (PUBLIC_DEMO) {
    return {
      tenant_id: 'meridian',
      demo: true,
      workspace_type: 'organization_admin',
      role: 'viewer',
      needs_onboarding: false,
      can_join_organization: false,
      token: '',
      public_demo: true,
    };
  }
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 5000);
  try {
    let res;
    try {
      res = await apiFetch('/api/auth/session', {
        headers: { Accept: 'application/json' },
        signal: controller.signal,
      });
    } catch (error) {
      // No-account demo: synthesize a read-only meridian workspace so the public
      // views (Overview / Compliance / Audit chain) render without a session.
      if (PUBLIC_DEMO && error?.status === 401) {
        return {
          tenant_id: 'meridian',
          demo: true,
          workspace_type: 'organization_admin',
          role: 'viewer',
          needs_onboarding: false,
          can_join_organization: false,
          token: '',
          public_demo: true,
        };
      }
      throw error;
    }
    const session = await res.json();
	const workspaceType = String(session?.workspace_type || '');
	if (!['pending', 'individual', 'organization_admin', 'organization_member'].includes(workspaceType)) {
	  throw new Error('Invalid workspace context');
	}
	if (workspaceType === 'pending') {
	  if (session?.needs_onboarding !== true || session?.tenant_id) throw new Error('Invalid workspace context');
	  return { workspace_type: workspaceType, needs_onboarding: true, tenant_id: '', role: '', demo: false };
	}
    const tenantID = normalizeTenantID(session?.tenant_id);
	const role = String(session?.role || '');
	const expectedDemo = tenantID === 'meridian';
	if (!tenantID || !['admin', 'member', 'viewer', 'individual'].includes(role) ||
	    typeof session?.demo !== 'boolean' || session.demo !== expectedDemo) {
      throw new Error('Invalid workspace context');
    }
	const replacementToken = typeof session?.token === 'string' ? session.token.trim() : '';
	return {
	  tenant_id: tenantID,
	  demo: session.demo,
	  workspace_type: workspaceType,
	  role,
	  needs_onboarding: false,
	  can_join_organization: session?.can_join_organization === true,
	  token: replacementToken,
	};
  } finally {
    clearTimeout(timeout);
  }
}

// ── Health ──────────────────────────────────────────────────────────────────

export async function getHealth() {
  const res = await apiFetch('/healthz');
  return res.json();
}

// ── Dashboard ────────────────────────────────────────────────────────────────

export async function getDashboardStats({ from, to } = {}) {
  await requireDashboard();
  const f = from || daysAgo(30);
  const t = to   || new Date().toISOString();
  const res = await apiFetch(
    `/api/dashboard/stats?tenant=${TENANT}&from=${encodeURIComponent(f)}&to=${encodeURIComponent(t)}`
  );
  return res.json();
}

export async function getDashboardDecisions({ from, to, verdict, role, search, page = 1, size = 50 } = {}) {
  await requireDashboard();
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
  if (search)  params.set('search', search);
  const res = await apiFetch(`/api/dashboard/decisions?${params}`);
  return res.json();
}

export function openDashboardFeed() {
  let closed = false;
  let controller = null;
  let retryTimer = null;
  const stream = {
    onopen: null,
    onerror: null,
    onmessage: null,
    close() {
      closed = true;
      if (retryTimer) clearTimeout(retryTimer);
      if (controller) controller.abort();
    },
  };

  if (!dashboardAvailable()) {
    queueMicrotask(() => stream.onerror?.(dashboardUnavailableError()));
    return stream;
  }

  const connect = async () => {
    controller = new AbortController();
    try {
      const res = await fetch(`/api/dashboard/feed?tenant=${encodeURIComponent(TENANT)}`, {
        headers: apiHeaders({ Accept: 'text/event-stream' }, false),
        signal: controller.signal,
      });
      if (res.status === 401) {
        closed = true;
        if (!PUBLIC_DEMO) redirectAfterUnauthorized();
        return;
      }
      if (!res.ok || !res.body) throw new Error('feed returned HTTP ' + res.status);
      if (stream.onopen) stream.onopen();

      const reader = res.body.getReader();
      const decoder = new TextDecoder();
      let pending = '';
      while (!closed) {
        const { value, done } = await reader.read();
        if (done) break;
        pending += decoder.decode(value, { stream: true }).replace(/\r\n/g, '\n');
        let boundary;
        while ((boundary = pending.indexOf('\n\n')) >= 0) {
          const event = pending.slice(0, boundary);
          pending = pending.slice(boundary + 2);
          const data = event.split('\n')
            .filter(line => line.startsWith('data:'))
            .map(line => line.slice(5).trimStart())
            .join('\n');
          if (data && stream.onmessage) stream.onmessage({ data });
        }
      }
      if (!closed) throw new Error('feed disconnected');
    } catch (err) {
      if (closed || err?.name === 'AbortError') return;
      if (stream.onerror) stream.onerror(err);
      retryTimer = setTimeout(connect, 1500);
    }
  };
  connect();
  return stream;
}

export async function getDashboardCompliance(framework) {
  await requireDashboard();
  const res = await apiFetch(`/api/dashboard/compliance/${framework}?tenant=${TENANT}`);
  return res.json();
}

export async function getDashboardChainStatus() {
  await requireDashboard();
  const res = await apiFetch(`/api/dashboard/chain/status?tenant=${TENANT}`);
  return res.json();
}

export async function generateComplianceReport(framework, format = 'pdf') {
  await requireDashboard();
  const from = new Date(Date.now() - 30 * 86400 * 1000).toISOString();
  const to   = new Date().toISOString();
  const res = await apiFetch('/api/dashboard/report/generate', {
    method: 'POST',
    body: JSON.stringify({ tenant: TENANT, frameworks: [framework], format, from, to }),
  });
  return res.json();
}

export async function downloadReport(id) {
  await requireDashboard();
  const res = await apiFetch(`/api/dashboard/report/download/${id}`);
  return res.blob();
}

// ── Role-level audit evidence ────────────────────────────────────────────────

export async function getDashboardRoleEvidence({ from, to } = {}) {
  await requireDashboard();
  const f = from || daysAgo(30);
  const t = to   || new Date().toISOString();
  const res = await apiFetch(
    `/api/dashboard/personas?tenant=${TENANT}&from=${encodeURIComponent(f)}&to=${encodeURIComponent(t)}`
  );
  return res.json();
}

export async function exportAuditMetadata({ role, from, to } = {}) {
  await requireDashboard();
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

// ── Demo employees & scenarios ───────────────────────────────────────────────

export async function getEmployees() {
  const res = await apiFetch('/api/employees');
  return res.json();
}

export async function getScenarios(lang = 'en') {
  const res = await apiFetch('/api/scenarios?lang=' + encodeURIComponent(lang));
  return res.json();
}

export async function getRole(id) {
  const res = await apiFetch(`/api/role/${encodeURIComponent(id)}`);
  return res.json();
}

export async function runScenario({ employeeSlug, prompt, lang = 'en', model = '' }) {
  const res = await apiFetch('/api/run', {
    method: 'POST',
    body: JSON.stringify({ employee_slug: employeeSlug, prompt, lang, session_id: DEMO_SESSION_ID, ...(model ? { model } : {}) }),
  });
  return res.json();
}

export async function resetDemo() {
  const res = await apiFetch('/api/reset', {
    method: 'POST',
    body: JSON.stringify({ session_id: DEMO_SESSION_ID }),
  });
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

// ── Unified tenant policy lifecycle ─────────────────────────────────────────

function policyURL(suffix = '', query = {}) {
  const params = new URLSearchParams({ tenant_id: TENANT });
  for (const [key, value] of Object.entries(query)) {
    if (value !== undefined && value !== null && String(value) !== '') params.set(key, String(value));
  }
  return '/api/admin/policy' + suffix + '?' + params;
}

function policyMutationHeaders(requestKey) {
  const key = String(requestKey || '').trim();
  if (!/^[A-Za-z0-9][A-Za-z0-9._:-]{7,127}$/.test(key)) throw new Error('A valid policy request identifier is required');
  return { 'Idempotency-Key': key };
}

async function policyJSON(suffix = '', { method = 'GET', body, query, requestKey, timeoutMS } = {}) {
  return apiJSONWithDeadline(policyURL(suffix, query), {
    method,
    headers: requestKey ? policyMutationHeaders(requestKey) : undefined,
    body: body === undefined ? undefined : JSON.stringify(body),
  }, requestKey
    ? 'The policy service timed out. The outcome is unknown; reload or retry the identical request.'
    : 'The policy service timed out. No policy change was submitted; please try again.', timeoutMS);
}

export function createPolicyRequestKey(cryptoObject = globalThis.crypto) {
  if (typeof cryptoObject?.randomUUID === 'function') return 'policy-' + cryptoObject.randomUUID();
  const bytes = new Uint8Array(16);
  cryptoObject?.getRandomValues?.(bytes);
  const value = Array.from(bytes, byte => byte.toString(16).padStart(2, '0')).join('');
  if (!value || /^0+$/.test(value)) throw new Error('Secure policy request identifiers are unavailable');
  return 'policy-' + value;
}

export const getTenantPolicy = () => policyJSON();
export const previewTenantApplicationPolicy = body => policyJSON('/preview', { method: 'POST', body });
export const publishTenantApplicationMode = (body, requestKey) => policyJSON('/application-mode', { method: 'PUT', body, requestKey });
export const publishTenantApplicationChanges = (body, requestKey) => policyJSON('/applications', { method: 'PUT', body, requestKey });
export const getTenantPolicyHistory = ({ limit = 50, target = '' } = {}) => policyJSON('/history', { query: { limit, target } });
export const getTenantPolicyVersion = revision => policyJSON('/version', { query: { revision } });
export const previewTenantPolicyRollback = body => policyJSON('/rollback/preview', { method: 'POST', body });
export const rollbackTenantPolicy = (body, requestKey) => policyJSON('/rollback', { method: 'POST', body, requestKey });

export const getTenantPolicyRules = (filters = {}) => policyJSON('/rules', { query: filters });
export const previewTenantRuleWrite = body => policyJSON('/rules/preview', { method: 'POST', body });
export const createTenantRule = (body, requestKey) => policyJSON('/rules', { method: 'POST', body, requestKey });
export const updateTenantRule = (ruleID, body, requestKey) => policyJSON('/rules/' + encodeURIComponent(ruleID), { method: 'PUT', body, requestKey });
export const validateTenantRule = (ruleID, body, requestKey) => policyJSON('/rules/' + encodeURIComponent(ruleID) + '/validate', { method: 'POST', body, requestKey });
export const previewTenantRuleTransition = (ruleID, body) => policyJSON('/rules/' + encodeURIComponent(ruleID) + '/preview', { method: 'POST', body });
export const transitionTenantRule = (ruleID, operation, body, requestKey) => policyJSON('/rules/' + encodeURIComponent(ruleID) + '/' + encodeURIComponent(operation), { method: 'POST', body, requestKey });
export const setTenantRulePriority = (body, requestKey) => policyJSON('/rule-priority', { method: 'POST', body, requestKey });
export const previewTenantRuleBulk = body => policyJSON('/rules/bulk-preview', { method: 'POST', body });
export const mutateTenantRuleBulk = (body, requestKey) => policyJSON('/rules/bulk', { method: 'POST', body, requestKey });
export const previewTenantRuleOverride = body => policyJSON('/override/preview', { method: 'POST', body });
export const setTenantRuleOverride = (body, requestKey) => policyJSON('/override', { method: body.action ? 'PUT' : 'DELETE', body, requestKey });
export const previewTenantAIInstructionRetention = body => policyJSON('/ai-instruction-retention/preview', { method: 'POST', body });
export const setTenantAIInstructionRetention = (body, requestKey) => policyJSON('/ai-instruction-retention', { method: 'PUT', body, requestKey });
export const previewTenantRoleScope = body => policyJSON('/role-scope/preview', { method: 'POST', body });
export const publishTenantRoleScope = (body, requestKey) => policyJSON('/role-scope', { method: 'PUT', body, requestKey });
export const testTenantRule = body => policyJSON('/test', { method: 'POST', body });
export const proposeTenantRulesWithAI = (body, requestKey) => policyJSON('/ai-propose', {
  method: 'POST', body, requestKey, timeoutMS: POLICY_AI_AUTHORING_TIMEOUT_MS,
});

function adminToolsURL(toolID = '') {
  const params = new URLSearchParams({ tenant_id: TENANT });
  if (toolID) params.set('id', toolID);
  return '/api/admin/tools?' + params;
}

export const getAdminTools = () => apiJSONWithDeadline(
  adminToolsURL(),
  { method: 'GET' },
  'AI service inventory request timed out. Please try again.',
);
export const createAdminTool = body => apiJSONWithDeadline(
  adminToolsURL(),
  { method: 'POST', body: JSON.stringify(body) },
  'Adding the AI service timed out. Reload the inventory before trying again.',
);
export const updateAdminTool = body => apiJSONWithDeadline(
  adminToolsURL(),
  { method: 'PUT', body: JSON.stringify(body) },
  'Updating the AI service timed out. Reload the inventory before trying again.',
);
export const deleteAdminTool = toolID => apiJSONWithDeadline(
  adminToolsURL(toolID),
  { method: 'DELETE' },
  'Removing the AI service timed out. Reload the inventory before trying again.',
);

// ── Admin ────────────────────────────────────────────────────────────────────

export async function getAdminEnrollmentCredentials() {
  const data = await apiJSONWithDeadline(
    '/api/admin/enrollment-credentials?tenant_id=' + encodeURIComponent(TENANT),
    { method: 'GET', headers: { Accept: 'application/json' } },
    'Enrollment credentials request timed out. Please try again.',
  );
  const tenantID = normalizeTenantID(data?.tenant_id);
  const appID = String(data?.app_id || '').trim();
  const rawAuthMethod = String(data?.auth_method || '').trim();
  const authMethod = ['none', 'entra', 'okta', 'google', 'generic'].includes(rawAuthMethod)
    ? rawAuthMethod
    : 'unknown';
  const rawTenantURL = String(data?.tenant_url || '').trim();
  if (tenantID !== TENANT || !/^[A-Za-z0-9][A-Za-z0-9._:-]{2,127}$/.test(appID)) {
    throw new Error('The enrollment credential response did not match this workspace.');
  }
  let tenantURL;
  try {
    const parsed = new URL(rawTenantURL);
    if (!['http:', 'https:'].includes(parsed.protocol) || parsed.username || parsed.password) throw new Error('invalid URL');
    tenantURL = parsed.origin;
  } catch (_) {
    throw new Error('The enrollment credential response contained an invalid Tenant URL.');
  }
  return Object.freeze({ tenant_id: tenantID, tenant_url: tenantURL, app_id: appID, auth_method: authMethod });
}

export async function getAdminRoles() {
  const res = await apiFetch('/api/admin/roles?tenant_id=' + encodeURIComponent(TENANT));
  return res.json();
}

export async function updateAdminRole(name, roleDTO) {
  const res = await apiFetch(`/api/admin/roles/${encodeURIComponent(name)}?tenant_id=${encodeURIComponent(TENANT)}`, {
    method: 'PATCH',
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
  return apiJSONWithDeadline(
    '/api/admin/enforcement-mode?tenant_id=' + encodeURIComponent(TENANT),
    {},
    'Enforcement mode request timed out. Please try again.',
  );
}

export async function setEnforcementMode(mode) {
  const res = await apiFetch('/api/admin/enforcement-mode?tenant_id=' + encodeURIComponent(TENANT), {
    method: 'PUT',
    body: JSON.stringify({ mode }),
  });
  return res.json();
}

export async function getDeviceConfig() {
  return apiJSONWithDeadline(
    '/api/admin/device-config?tenant_id=' + encodeURIComponent(TENANT),
    {},
    'Device config request timed out. Please try again.',
  );
}

export async function setDeviceConfig(failOpen) {
  const res = await apiFetch('/api/admin/device-config?tenant_id=' + encodeURIComponent(TENANT), {
    method: 'PUT',
    body: JSON.stringify({ fail_open: !!failOpen }),
  });
  return res.json();
}

export async function getOrgGroups() {
  return apiJSONWithDeadline(
    '/api/admin/groups?tenant_id=' + encodeURIComponent(TENANT),
    {},
    'Groups request timed out. Please try again.',
  );
}

export async function createOrgGroup(name, policy) {
  const res = await apiFetch('/api/admin/groups?tenant_id=' + encodeURIComponent(TENANT), {
    method: 'POST',
    body: JSON.stringify({ name, policy: policy || '' }),
  });
  return res.json();
}

export async function updateOrgGroup(id, name, policy) {
  const res = await apiFetch('/api/admin/groups?tenant_id=' + encodeURIComponent(TENANT) + '&id=' + encodeURIComponent(id), {
    method: 'PUT',
    body: JSON.stringify({ name, policy: policy || '' }),
  });
  return res.json();
}

export async function deleteOrgGroup(id) {
  const res = await apiFetch('/api/admin/groups?tenant_id=' + encodeURIComponent(TENANT) + '&id=' + encodeURIComponent(id), {
    method: 'DELETE',
  });
  return res.json();
}

export async function updateOrgGroupMembers(id, members) {
  const res = await apiFetch('/api/admin/groups/members?tenant_id=' + encodeURIComponent(TENANT) + '&id=' + encodeURIComponent(id), {
    method: 'PUT',
    body: JSON.stringify({ members: Array.isArray(members) ? members : [] }),
  });
  return res.json();
}

export async function updateOrgGroupDevices(id, deviceIds) {
  const res = await apiFetch('/api/admin/groups/devices?tenant_id=' + encodeURIComponent(TENANT) + '&id=' + encodeURIComponent(id), {
    method: 'PUT',
    body: JSON.stringify({ device_ids: Array.isArray(deviceIds) ? deviceIds : [] }),
  });
  return res.json();
}

export async function setDeviceTrafficMode(os, mode) {
  const res = await apiFetch('/api/admin/device-config?tenant_id=' + encodeURIComponent(TENANT), {
    method: 'PUT',
    body: JSON.stringify({ traffic_modes: { [os]: mode } }),
  });
  return res.json();
}

export async function setDeviceTrafficExclusions(os, exclusions) {
  const res = await apiFetch('/api/admin/device-config?tenant_id=' + encodeURIComponent(TENANT), {
    method: 'PUT',
    body: JSON.stringify({ traffic_exclusions: { [os]: exclusions } }),
  });
  return res.json();
}

export async function setDeviceAutoUpdate(on) {
  const res = await apiFetch('/api/admin/device-config?tenant_id=' + encodeURIComponent(TENANT), {
    method: 'PUT',
    body: JSON.stringify({ auto_update: !!on }),
  });
  return res.json();
}

export async function getManagedRules() {
  return apiJSONWithDeadline(
    '/api/admin/managed-rules',
    {},
    'Managed rule catalog request timed out. Please try again.',
  );
}

export async function getOPAPolicy() {
  const res = await apiFetch('/api/admin/opa-policy?tenant_id=' + encodeURIComponent(TENANT));
  return res.json();
}

export async function aiSuggest(prompt, lang = 'en') {
  // Backend expects {message, lang}, not {prompt}
  const res = await apiFetch('/api/admin/ai-suggest?tenant_id=' + encodeURIComponent(TENANT), {
    method: 'POST',
    body: JSON.stringify({ message: prompt, lang }),
  });
  return res.json();
}

export async function helpChat(payload) {
  // Onboarding help assistant: {message, step, lang, history} -> {reply} or {error}.
  const res = await apiFetch('/api/demo/help-chat', {
    method: 'POST',
    body: JSON.stringify({ ...payload }),
  });
  return res.json();
}

export async function onboardingPolicySuggest({ instruction, bindings = [], lang = 'en' }) {
  const res = await apiFetch('/api/onboarding/policy-suggest', {
    method: 'POST',
    body: JSON.stringify({ instruction, bindings, lang }),
  });
  return res.json();
}

export async function onboardingPolicyValidate({ rego, lang = 'en' }) {
  const res = await apiFetch('/api/onboarding/policy-validate', {
    method: 'POST',
    body: JSON.stringify({ rego, lang }),
  });
  return res.json();
}

export async function generateOPAPolicy(prompt, lang = 'en') {
  // /api/admin/opa-policy is GET-only (returns current template).
  // AI-generated policy suggestions go through aiSuggest instead.
  const data = await aiSuggest(prompt, lang);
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

export async function startSetup(tenantId, lang = 'en') {
  const res = await apiFetch('/api/setup/start', {
    method: 'POST',
    body: JSON.stringify({ tenant: tenantId, lang }),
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
