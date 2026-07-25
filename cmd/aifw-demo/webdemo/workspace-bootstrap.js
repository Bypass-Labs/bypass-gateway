// workspace-bootstrap.js — wires modules into the DOM.

import { resolveLens, persistLens } from './state.js';
import { mountLensBar } from './lens.js';
import { startSceneLoop, stagePresentation, verdictKind } from './scene-loop.js';
import { mountNarrator } from './narrator.js';
import { mountRail } from './rail.js';
import { mountDrawerHost } from './drawer.js';
import { mountConsole } from './console.js';
import { t, getLang, setLang, applyI18n, renderMarkdown } from './i18n.js';
import { escapeHTML } from './safe-html.js';

const $ = (id) => document.getElementById(id);

// Apply the URL-resolved locale before any asynchronous catalog request. The
// document language and static/accessibility chrome must remain correct even
// if the dynamic workspace later enters its recovery state.
document.documentElement.lang = getLang();
applyI18n(document);

// Map scene-script beat labels (English, from JSON) → catalog keys.
const BEAT_LABEL_KEY = {
  'Happy path':    'beat_happy',
  'Role contrast': 'beat_contrast',
  'Attack blocked':'beat_attack',
};
function beatLabel(label) {
  const key = BEAT_LABEL_KEY[label];
  return key ? t(key) : label;
}

const isEmbed = new URLSearchParams(window.location.search).has('embed');
// The server prepends this value to the bootstrap module. A false value means
// the optional Postgres-backed dashboard routes were never mounted.
const dashboardAvailable = globalThis.__AIFW_DEMO_CAPABILITIES__?.dashboard !== false;
if (isEmbed) {
  const topbar = document.querySelector('.ws-topbar');
  if (topbar) topbar.style.display = 'none';
  document.body.classList.add('embedded');
}

// Theme sync: the embedded workspace mirrors the parent shell's theme. The
// parent passes ?theme=dark|light on load and posts {type:'wcf-theme'} on toggle.
// Without an explicit theme the workspace defaults to LIGHT — the standalone
// /demo entry from the marketing site must not follow a dark OS preference.
(function initWorkspaceTheme() {
  const initial = new URLSearchParams(window.location.search).get('theme');
  document.documentElement.setAttribute('data-theme', initial === 'dark' || initial === 'light' ? initial : 'light');
  window.addEventListener('message', (event) => {
    const data = event && event.data;
    if (data && data.type === 'wcf-theme' && (data.theme === 'dark' || data.theme === 'light')) {
      document.documentElement.setAttribute('data-theme', data.theme);
    }
  });
})();

let lens = resolveLens(window.location.search, window.localStorage);
let employees = [];
let scenarios = [];
const demoSessionId = crypto.randomUUID();

async function fetchJSON(path, options = {}, label = 'request') {
  const response = await fetch(path, options);
  if (!response.ok) {
    throw Object.assign(new Error(`${label} failed with HTTP ${response.status}`), {
      status: response.status,
    });
  }
  try {
    return await response.json();
  } catch (error) {
    throw new Error(`${label} returned invalid JSON`, { cause: error });
  }
}

// The automatic loop caches each scenario result for this page session to
// bound provider traffic. Every result carries provenance so the stage can
// distinguish a fresh gateway response from a page-session replay.
const runCache = new Map();
async function cachedRunScenario(emp, prompt, { signal, model } = {}) {
  const key = emp.slug + '\0' + prompt + '\0' + (model || '');
  const hit = runCache.get(key);
  if (hit) return { response: hit, source: 'replay' };
  const response = await fetchJSON('/api/run', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ employee_slug: emp.slug, prompt, lang: getLang(), session_id: demoSessionId, ...(model ? { model } : {}) }),
    signal,
  }, 'scenario run');
  runCache.set(key, response);
  return { response, source: 'gateway' };
}

// The native console is user-driven, so each send makes a new gateway request.
function liveRunScenario(emp, prompt, { signal, model } = {}) {
  return fetchJSON('/api/run', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ employee_slug: emp.slug, prompt, lang: getLang(), session_id: demoSessionId, ...(model ? { model } : {}) }),
    signal,
  }, 'scenario run');
}

async function main() {
  const stageControlIds = ['btn-prev', 'btn-pause', 'btn-next', 'btn-explore', 'btn-reset'];
  for (const id of stageControlIds) $(id).disabled = true;
  document.querySelector('.scene-stage')?.setAttribute('aria-busy', 'true');

  // Push canonical URL on first load (in case URL was missing the alias).
  const url = new URL(window.location.href);
  persistLens(lens, url, window.localStorage);
  history.replaceState({}, '', url);

  // Translate static chrome + wire the language toggle.
  setupLangToggle();

  // Fetch catalog data.
  [employees, scenarios] = await Promise.all([
    fetchJSON('/api/employees', {}, 'employee catalog'),
    fetchJSON('/api/scenarios?lang=' + encodeURIComponent(getLang()), {}, 'scenario catalog'),
  ]);

  // Audit pulse (refreshes every 5s).
  startAuditPulse(dashboardAvailable);

  let resumeAfterIdentityDrawer = false;
  let loop;
  const setPauseControl = (isPaused) => {
    $('btn-pause').textContent = isPaused ? '▶' : '⏸';
    $('btn-pause').title = t(isPaused ? 'ctl_resume' : 'ctl_pause');
    $('btn-pause').setAttribute('aria-label', t(isPaused ? 'ctl_resume' : 'ctl_pause'));
  };

  // Mount the drawer before controls whose callbacks reference it. The scene
  // script is loaded later, so a fast user cannot hit an uninitialized binding.
  const drawerHost = mountDrawerHost($('drawer-host'), {
    onClose: () => {
      if (!resumeAfterIdentityDrawer) return;
      resumeAfterIdentityDrawer = false;
      const state = loop?.getState();
      if (state?.paused && !state.awaitingRetry && !state.stopped) {
        loop.resume();
        setPauseControl(false);
      }
    },
    getLens: () => lens,
    renderLocal: (name, bodyEl) => {
      if (name === 'employees') {
        mountConsole(bodyEl, { employees, scenarios, runScenario: liveRunScenario });
      }
    },
  });

  // Lens bar.
  const lensApi = mountLensBar($('lens-bar'), lens, (newLens) => {
    lens = newLens;
    rail.render(lens);
    drawerHost.setLens(lens);
    // React immediately: fire a fresh lens-biased beat instead of waiting
    // up to 8s for the next tick, so the scene visibly responds to the click.
    loop?.next();
  });

  // Right-rail.
  const rail = mountRail($('rail-mount'), lens, {
    onLensChange: (l) => { lens = l; lensApi.setLens(l); rail.render(l); drawerHost.setLens(l); persistLensInURL(l); loop?.next(); },
    onDrawerOpen: (name) => drawerHost.open(name),
    onNavigate: (name) => {
      if (name === 'get-started') window.location.assign('/get-started');
      if (name === 'compliance-dashboard') {
        window.location.assign('/app?tenant=meridian&demo=1&view=compliance');
      }
    },
  }, { dashboardAvailable });

  // Narrator + scene loop.
  const narrator = mountNarrator($('narrator-mount'));
  const script = await fetchJSON('/static/scene-script.json', {}, 'scene script');
  renderBeatDots(script.beats.length, 0);

  loop = startSceneLoop({
    script,
    getLens: () => lens,
    getEmployees: () => employees,
    getScenarios: () => scenarios,
    runScenario: cachedRunScenario,
    callbacks: {
      onBeatStart: ({ beatIdx, beat, scenario, employee }) => {
        setStageSource('stage_requesting');
        $('stage-beat-label').textContent = t('beat_label', { n: beatIdx + 1, label: beatLabel(beat.label) });
        renderBeatDots(script.beats.length, beatIdx);
        renderActor(employee);
        renderUserMessage(scenario.prompt);
        showTyping();
        $('scene-pipeline').innerHTML = '';
        narrator.hide();
      },
      onResponse: ({ response, employee, source }) => {
        setStageSource(source === 'replay' ? 'stage_replay' : 'stage_gateway');
        renderResponse(response);
        narrator.show({
          verdict: response.verdict,
          observed: verdictKind(response) === 'observed',
          reasonCode: response.reason_code,
          employee,
          roleName: response.role,
          lens,
        });
        // Spec error-handling row 3: upstream_error pauses the loop
        // and surfaces a topbar pill until the user resumes.
        if (response.reason_code === 'upstream_error') {
          loop.pause();
          resumeAfterIdentityDrawer = false;
          setPauseControl(true);
          showDegradedPill();
        } else {
          hideDegradedPill();
        }
      },
      onError: (err) => {
        clearTyping();
        loop?.pause();
        resumeAfterIdentityDrawer = false;
        setPauseControl(true);
        setStageSource(err?.kind === 'run_timeout' ? 'stage_timeout' : 'stage_failed');
        showSceneError(err, () => {
          loop?.resume();
          setPauseControl(false);
        });
        showDegradedPill();
        console.warn('[scene]', err);
      },
    },
  });

  // Drawer tabs.
  document.querySelectorAll('.drawer-tab').forEach(btn => {
    btn.addEventListener('click', () => drawerHost.open(btn.dataset.drawer));
  });

  // Stage controls (translate tooltips).
  $('btn-prev').title = t('ctl_prev');
  $('btn-next').title = t('ctl_next');
  setPauseControl(false);
  $('btn-pause').addEventListener('click', () => {
    const st = loop.getState();
    if (st.paused) { loop.resume(); setPauseControl(false); }
    else           { loop.pause();  setPauseControl(true); }
  });
  $('btn-next').addEventListener('click', () => loop.next());
  $('btn-prev').addEventListener('click', () => loop.prev());

  $('btn-explore').addEventListener('click', () => {
    const state = loop.getState();
    resumeAfterIdentityDrawer = !state.paused && !state.stopped;
    loop.pause();
    setPauseControl(true);
    drawerHost.open('employees');
  });

  $('btn-reset').addEventListener('click', async () => {
    const button = $('btn-reset');
    button.disabled = true;
    try {
      const response = await fetch('/api/reset', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ session_id: demoSessionId }),
      });
      if (!response.ok) throw new Error(`reset failed with status ${response.status}`);
      window.location.reload();
    } catch (_) {
      button.disabled = false;
      window.alert('Unable to reset the demo session.');
    }
  });

  // Browser back closes drawer.
  window.addEventListener('popstate', () => {
    if (drawerHost.getState().status !== 'closed') drawerHost.close();
  });

  for (const id of stageControlIds) $(id).disabled = false;
  document.querySelector('.scene-stage')?.setAttribute('aria-busy', 'false');
}

// Mark the active language and wire clicks. Switching reloads the page —
// the reliable way to re-render every translated module from scratch.
function setupLangToggle() {
  const wrap = $('lang-toggle');
  if (!wrap) return;
  const markLanguage = (lang) => {
    document.documentElement.lang = lang;
    applyI18n(document);
    wrap.title = t('lang_toggle_title');
    wrap.querySelectorAll('.ws-lang-btn').forEach((btn) => {
      const active = btn.dataset.lang === lang;
      btn.classList.toggle('active', active);
      btn.setAttribute('aria-pressed', String(active));
    });
  };

  const cur = getLang();
  markLanguage(cur);
  wrap.querySelectorAll('.ws-lang-btn').forEach((btn) => {
    const l = btn.dataset.lang;
    btn.addEventListener('click', () => {
      if (l === getLang()) return;
      setLang(l);
      // setLang updates the same-document URL synchronously. Apply that state to
      // the current DOM in the same event so the address bar can never report a
      // locale that html.lang and the visible static chrome have not adopted.
      // Reload still rebuilds dynamic personas, scenarios, and rail content.
      markLanguage(l);
      window.location.reload();
    });
  });
}

function persistLensInURL(l) {
  const url = new URL(window.location.href);
  persistLens(l, url, window.localStorage);
  history.pushState({}, '', url);
}

function renderBeatDots(n, current) {
  const el = $('beat-dots');
  el.innerHTML = '';
  for (let i = 0; i < n; i++) {
    const d = document.createElement('div');
    d.className = 'beat-dot' + (i < current ? ' done' : i === current ? ' now' : '');
    el.appendChild(d);
  }
}

function renderActor(emp) {
  const fullName = String(emp.full_name || '');
  const initials = fullName.split(/\s+/).map(s => s[0]).slice(0,2).join('');
  $('scene-actor').innerHTML = `
    <div class="actor-avatar">${escapeHTML(initials)}</div>
    <div><div class="actor-name">${escapeHTML(fullName)}</div><div class="actor-role">${escapeHTML(emp.title || emp.role)}</div></div>
  `;
}

function renderUserMessage(text) {
  $('scene-chat').innerHTML = `<div class="msg-user">${escapeHTML(text)}</div>`;
}

// Typing indicator shown while a fresh /api/run call is in flight. The scene
// loop owns the bounded timeout and abort controller for this request.
function showTyping() {
  const chat = $('scene-chat');
  if (!chat.querySelector('#scene-typing')) {
    chat.insertAdjacentHTML('beforeend',
      '<div class="msg-typing" id="scene-typing"><span></span><span></span><span></span></div>');
  }
}
function clearTyping() {
  $('scene-typing')?.remove();
}

function setStageSource(key) {
  const el = $('stage-source');
  if (el) el.textContent = t(key);
}

function showSceneError(err, onRetry) {
  const detail = err?.error?.message || err?.message || err?.kind || 'unknown error';
  const chat = $('scene-chat');
  if (!chat) return;
  const timedOut = err?.kind === 'run_timeout';
  const message = timedOut
    ? t('scene_request_timeout', { seconds: Math.ceil((err.timeoutMs || 30000) / 1000) })
    : t('scene_request_failed', { error: detail });
  chat.insertAdjacentHTML('beforeend',
    `<div class="msg-block scene-error">
      <span>${escapeHTML(message)}</span>
      <button class="scene-retry" type="button">${escapeHTML(t('scene_retry'))}</button>
    </div>`);
  chat.querySelector('.scene-retry:last-child')?.addEventListener('click', () => {
    hideDegradedPill();
    onRetry?.();
  });
}

function renderResponse(resp) {
  clearTyping();
  const chat = $('scene-chat');
  const kind = verdictKind(resp);
  let cls = 'msg-block';
  let html = escapeHTML(t('verdict_blocked', { reason: resp.reason_code }));
  if (kind === 'allow') {
    cls = 'msg-allow';
    html = renderMarkdown(resp.llm_response || t('verdict_allowed'));
  } else if (kind === 'restricted') {
    cls = 'msg-restricted';
    html = renderMarkdown(resp.llm_response || t('verdict_restricted')) +
      `<div class="verdict-note">${escapeHTML(t('verdict_restricted_note', { reason: resp.reason_code || 'policy' }))}</div>`;
  } else if (kind === 'observed') {
    cls = 'msg-observed';
    html = renderMarkdown(resp.llm_response || t('verdict_observed')) +
      `<div class="verdict-note">${escapeHTML(t('verdict_observed_note', { reason: resp.observed_reason || resp.reason_code || 'policy' }))}</div>`;
  }
  chat.insertAdjacentHTML('beforeend', `<div class="${cls}">${html}</div>`);
  $('scene-pipeline').innerHTML = (resp.stage_results || []).slice(0, 6).map(s => {
    const state = stagePresentation(s.status);
    const title = s.detail ? ` title="${escapeHTML(s.detail)}"` : '';
    return `<span class="pipe ${state.kind}" data-status="${state.kind}"${title}>${escapeHTML(s.stage)} ${state.glyph}</span>`;
  }).join('');
}

function showDegradedPill() {
  let pill = document.getElementById('degraded-pill');
  if (!pill) {
    pill = document.createElement('span');
    pill.id = 'degraded-pill';
    pill.className = 'ws-degraded';
    pill.textContent = t('degraded_pill');
    document.querySelector('.ws-actions').prepend(pill);
  }
}
function hideDegradedPill() {
  document.getElementById('degraded-pill')?.remove();
}

function startAuditPulse(dashboardAvailable) {
  const el = $('audit-count');
  if (!dashboardAvailable) {
    el.textContent = '—';
    return;
  }
  const tick = async () => {
    try {
      const today = new Date().toISOString().split('T')[0] + 'T00:00:00Z';
      const now = new Date().toISOString();
      const d = await fetchJSON(
        `/api/dashboard/stats?tenant=meridian&from=${today}&to=${now}`,
        {},
        'audit statistics',
      );
      el.textContent = (d.total_requests ?? 0).toLocaleString();
    } catch (_) { el.textContent = '—'; }
  };
  tick(); setInterval(tick, 5000);
}

const BOOT_RETRY_KEY = 'aifw-workspace-boot-retries';
const MAX_BOOT_RETRIES = 2;

function bootRetryCount() {
  const value = Number.parseInt(window.sessionStorage.getItem(BOOT_RETRY_KEY) || '0', 10);
  return Number.isFinite(value) && value >= 0 ? value : 0;
}

function showWorkspaceRecovery(err) {
  console.error('[workspace] fatal', err);
  const retries = bootRetryCount();
  const exhausted = retries >= MAX_BOOT_RETRIES;
  const recovery = document.createElement('main');
  recovery.className = 'workspace-recovery';
  recovery.innerHTML = `
    <section class="workspace-recovery-panel" role="alert">
      <h1>${escapeHTML(t('workspace_fatal_title'))}</h1>
      <p>${escapeHTML(t(exhausted ? 'workspace_fatal_exhausted' : 'workspace_fatal_body'))}</p>
      ${exhausted ? '' : `<button type="button" class="workspace-retry">${escapeHTML(t('workspace_retry'))}</button>`}
    </section>`;
  document.body.replaceChildren(recovery);
  recovery.querySelector('.workspace-retry')?.addEventListener('click', () => {
    window.sessionStorage.setItem(BOOT_RETRY_KEY, String(retries + 1));
    window.location.reload();
  });
}

main()
  .then(() => window.sessionStorage.removeItem(BOOT_RETRY_KEY))
  .catch(showWorkspaceRecovery);
