import { readFileSync } from 'node:fs';
import { describe, expect, test } from 'vitest';

const app = readFileSync(new URL('../app.html', import.meta.url), 'utf8');
const onboarding = readFileSync(new URL('../onboarding.html', import.meta.url), 'utf8');
const login = readFileSync(new URL('../login.html', import.meta.url), 'utf8');
const workspace = readFileSync(new URL('../workspace.html', import.meta.url), 'utf8');
const workspaceI18n = readFileSync(new URL('../i18n.js', import.meta.url), 'utf8');
const workspaceBootstrap = readFileSync(new URL('../workspace-bootstrap.js', import.meta.url), 'utf8');
const sceneLoop = readFileSync(new URL('../scene-loop.js', import.meta.url), 'utf8');
const rail = readFileSync(new URL('../rail.js', import.meta.url), 'utf8');
const api = readFileSync(new URL('../api.js', import.meta.url), 'utf8');
const landing = readFileSync(new URL('../index.html', import.meta.url), 'utf8');
const landingI18nKeys = [...landing.matchAll(/data-i18n="([^"]+)"/g)].map(match => match[1]);

describe('presentation control contracts', () => {
  test('the Russian landing catalog covers every visible translation key', () => {
    const catalogStart = landing.indexOf('ru: {', landing.indexOf('const i18n ='));
    const catalogEnd = landing.indexOf('\n  }\n};', catalogStart);
    const russianCatalog = landing.slice(catalogStart, catalogEnd);
    for (const key of new Set(landingI18nKeys)) {
      expect(russianCatalog, key).toContain(`'${key}':`);
    }
  });
  test('dashboard does not claim unsupported mutations', () => {
    for (const lie of [
      'Marked as false positive',
      'Rule promoted to block mode',
      'marked as sanctioned',
      'will be blocked',
      'New policy editor — would open',
      'All high-confidence rules promoted',
    ]) {
      expect(app).not.toContain(lie);
    }
    expect(app).toContain('DASH_RULE_DRAFTS_KEY');
    expect(app).toContain('saved locally (not enforced)');
    expect(app).toContain('Detector catalog status is read-only');
  });

  test('unsupported dashboard controls are absent or explicitly read-only', () => {
    expect(app).not.toMatch(/class="sg-switch[^"\n]*"[^\n]*onclick=/);
    expect(app).not.toContain('>+ New policy</button>');
    expect(app).toContain('Event disposition and false-positive workflows are not available');
    expect(app).toContain('This presentation record is read-only');
    expect(app).toContain('aria-label="Open notifications"');
  });

  test('admin tenant controls expose only backend-supported state', () => {
    expect(app).toContain('if (!res.ok)');
    expect(app).toContain("throw Object.assign(new Error(detail ? detail + ' (' + status + ')' : status)");
    expect(app).toContain("adminErrorMarkup('applications'");
    expect(app).toContain('const telemetryAvailable = false');
    expect(app).toContain('data-rule-telemetry-summary');
    expect(app).toContain('onchange="assignDeviceRole(this.dataset.deviceId,this.value,this)"');
    expect(app).toContain("await refreshCurrentView('devices');");
    expect(app).toContain("source !== 'builtin' && source !== 'msal'");
    expect(app).toContain('id="changePasswordMenuItem"');
    expect(app).toContain('data-app-id-value');
    expect(app).not.toContain("localStorage.getItem('wcf-app-id') || TENANT");
    expect(app).not.toContain('catch(_) { return TENANT; }');
    expect(api).toContain("normalizeTenantID(new URLSearchParams(window.location.search).get('tenant'))");
    expect(api).toContain("return /^[a-z0-9](?:[a-z0-9-]{0,62})$/.test(tenantID) ? tenantID : ''");
    expect(api).not.toContain("if (_qTenant) try { localStorage.setItem('wcf-tenant', _qTenant); }");
    expect(api).toContain('export function setConfirmedTenant(value, persist = true)');
    expect(api).toContain("apiFetch('/api/auth/session'");
  });

  test('demo chrome is hidden until the canonical demo tenant is confirmed', () => {
    expect(app).toContain('id="demoBanner" data-demo-only hidden');
    expect(app.match(/data-demo-only hidden/g)?.length).toBe(6);
    expect(app).toContain('[data-demo-only][hidden]{display:none!important;}');
    expect(app).toContain("document.querySelectorAll('[data-demo-only]').forEach(element => {");
    expect(app).toContain('element.hidden = isRealOrg;');
    expect(app).toContain('authenticatedWorkspace = await getAuthSession();');
    expect(app).toContain('setConfirmedTenant(authenticatedWorkspace.tenant_id);');
    expect(app).toContain("document.body.classList.add('workspace-context-blocked');");
    expect(app).toContain('await initializeAuthenticatedWorkspace(authenticatedWorkspace);');
    expect(app).not.toContain("setConfirmedTenant('workspace-unavailable'");
    expect(app).not.toContain("document.getElementById('demoBanner').style.display = 'none'");
    expect(app).not.toContain("cat.textContent.trim() === 'DEMO SCENARIOS'");
  });

  test('inventory mutation timeout covers response parsing as well as headers', () => {
    const mutationStart = app.indexOf('async function runToolMutation');
    const mutationEnd = app.indexOf('\nfunction toolEditButton', mutationStart);
    const mutation = app.slice(mutationStart, mutationEnd);
    expect(mutation).toContain('await adminFetch');
    expect(mutation).toContain('await response.json()');
    expect(mutation).toContain("state.controller.signal.aborted || error?.name === 'AbortError'");
    expect(mutation.indexOf('await response.json()')).toBeLessThan(mutation.indexOf('clearTimeout(timeout)'));
    expect(app).toContain('const { body:updated } = await runToolMutation');
  });

  test('managed rules expose safe details without invented telemetry or raw detector patterns', () => {
    expect(app).toContain('data-managed-rule-id="${esc(r.id)}"');
    expect(app).toContain('onclick="openManagedRuleDrawer(this.dataset.managedRuleId)"');
    expect(app).toContain('window.openManagedRuleDrawer = id =>');
    expect(app).toContain('Recent behavior and evidence');
    expect(app).toContain('managedRuleEffectiveAction(rule)');
    expect(app).not.toContain("desc: (r.pattern||'')");
    expect(app).not.toContain('sampleManagedRules');
    expect(app).not.toContain('% prec');
  });

  test('activity export paginates active filters and labels page-scoped summaries', () => {
    expect(app).toContain('const ACT_EXPORT_PAGE_SIZE = 500');
    expect(app).toContain('const ACT_EXPORT_MAX_RECORDS = 10000');
    expect(app).toContain('const filters = { ...actFilters }');
    expect(app).toContain('activityParams(ACT_EXPORT_PAGE_SIZE, offset, filters)');
    expect(app).toContain("adminFetch('/api/admin/activity?' + params)");
    expect(app).toContain('id="actExportBtn" onclick="actExportCSV(this)"');
    expect(app).toContain('data-summary-scope="process-buffer"');
    expect(app).toContain('buffered since this gateway started');
    expect(app.match(/data-summary-scope="current-page"/g)?.length).toBe(4);
    expect(app).not.toContain('actExportCSV(actLastEvents)');
    expect(app).not.toContain('let actLastEvents');
  });

  test('interaction evidence cannot start or manufacture model training', () => {
    expect(app).toContain('<h1>Interaction evidence</h1>');
    expect(app).toContain('does not provide a training dataset, and does not train or deploy models');
    expect(app).toContain('Export audit metadata (JSONL)');
    expect(app).toContain('wcf-audit-metadata-${safeRole}.jsonl');
    for (const unsupportedClaim of [
      'Distill & deploy',
      'Auto-distillation engine',
      'Projected monthly savings',
      'Training samples',
      'Ready to distill',
      'Already deployed',
      'Distillation metrics',
      'Start distillation',
      'Training in progress',
    ]) {
      expect(app).not.toContain(unsupportedClaim);
    }
    expect(app).not.toContain('handleStartDistill');
    expect(api).toContain('export async function exportAuditMetadata');
    expect(api).not.toContain('exportTrainingData');
    expect(api).not.toContain('startDistill');
    expect(api).not.toContain('getDistillRuns');
  });

  test('integration cards expose only the implemented Entra onboarding action', () => {
    expect(app).toContain("actionHref:'/onboarding'");
    expect(app).toContain('data-integration-action="${esc(actionKey)}" type="button" disabled');
    expect(app).toContain("'d.int.status.unavailable': 'Unavailable in this build'");
    expect(app).not.toContain("t('d.int.btn.connect')");
    expect(app).not.toContain("t('d.int.btn.configure')");
  });

  test('Microsoft sign-in never persists a raw Entra token as a dashboard session', () => {
    expect(login).toContain('id="entraSetupLink" href="/onboarding"');
    expect(login).toContain("if (!clientCallbackSupported)");
    expect(login).toContain('redirectToClient(callbackUrl, idToken, email)');
    expect(login).not.toContain("localStorage.setItem('wcf-auth-source', 'msal')");
  });

  test('mobile navigation is not trapped under the overlay stacking context', () => {
    expect(app).toContain('.layout{display:grid;grid-template-columns:240px 1fr;min-height:100vh;position:relative;}');
    expect(app).not.toContain('.layout{display:grid;grid-template-columns:240px 1fr;min-height:100vh;position:relative;z-index:1;}');
    expect(app).toContain('el.href = dashboardURLForView(el.dataset.view)');
    expect(app).toContain('.content .stat-row{grid-template-columns:repeat(2,1fr)!important;}');
    expect(app).toContain('.act-ev-payload{grid-template-columns:1fr;}');
    expect(app).toContain('class="integration-grid"');
  });

  test('dashboard navigation is validated, history-aware, and isolates stale render targets', () => {
    expect(app).toContain('const VIEW_RENDERERS = Object.freeze({');
    expect(app).toContain("const DEMO_ONLY_VIEWS = new Set(['playground', 'employees', 'demo', 'distill'])");
    expect(app).toContain('(!isRealOrg || !DEMO_ONLY_VIEWS.has(view))');
    expect(app).toContain("return isAvailableView(view) ? view : 'overview';");
    expect(app).toContain("history.pushState({ ...(history.state||{}), aifwView:view }, '', url)");
    expect(app).toContain("window.addEventListener('popstate'");
    expect(app).toContain('const target = replaceContentRenderTarget()');
    expect(app).toContain('current.replaceWith(next)');
    expect(app).toContain('if (!isActiveRenderTarget(c)) return;');
  });

  test('dashboard tenant handoff data never falls back to global onboarding keys', () => {
    for (const expression of [
      "localStorage.getItem('wcf-app-id')",
      "localStorage.getItem('wcf-onboarding')",
      "localStorage.getItem('wcf-ob-tenant-url')",
      "localStorage.getItem('wcf-ob-app-id')",
    ]) expect(app).not.toContain(expression);
    expect(app).toContain('appId: `wcf-app-id:${TENANT}`');
    expect(app).toContain('onboarding: `wcf-onboarding:${TENANT}`');
    expect(app).toContain('tenantUrl: `wcf-ob-tenant-url:${TENANT}`');
    expect(app).toContain('onboardingAppId: `wcf-ob-app-id:${TENANT}`');
    expect(app).toContain('owner: `wcf-ob-owner:${TENANT}`');
    expect(app).toContain('tenantHandoffOwnedByCurrentUser()');
    expect(app).toContain('readTenantHandoffValue(TENANT_STORAGE_KEYS.appId)');
    expect(app).toContain("fetch('/api/org/lookup?email=' + encodeURIComponent(email)");
    expect(app).toContain("data?.found !== true || String(data.tenant_id || '').trim() !== TENANT");
    expect(app).toContain('await migrateTenantHandoffOwner();');
    expect(app).toContain('<strong>Organization provisioned.</strong>');
    expect(app).toContain('Protection begins after a device enrolls and reports healthy traffic.');
    expect(app).not.toContain('Your firewall is live.');
  });

  test('dashboard collections and selection controls expose bounded, accessible state', () => {
    for (const key of ['employees', 'roles', 'policies', 'evidence']) {
      expect(app).toContain(`data-collection="${key}"`);
      expect(app).toContain(`data-collection-item="${key}"`);
    }
    expect(app).toContain("window.handleEnforcementKey = event =>");
    expect(app).toContain('role="radiogroup" aria-label="Enforcement mode"');
    expect(app).toContain('role="group" aria-label="Recent event category"');
    expect(app).toContain('title="WebCook Gateway live demo"');
    expect(app).toContain("'d.collection.previous': 'Назад'");
    expect(app).toContain("'d.collection.matches': '{first}-{last} из {total} совпадений'");
    expect(app).toContain("collectionToolbarMarkup('employees',t('d.collection.employees.label'),t('d.collection.employees.placeholder'))");
    expect(app).toContain("t(query ? 'd.collection.matches' : 'd.collection.range'");
    expect(app).toContain('id="crumbsSub" data-i18n="d.range.30d"');
    expect(app).toContain('if (sub) sub.textContent = dashboardRangeLabel();');
    expect(app).not.toContain('>Previous</button>');
    expect(app).not.toContain('No employees match this search.</div>');
  });

  test('backend identifiers are passed through data attributes instead of executable strings', () => {
    expect(app).toContain('data-role-name="${esc(rn)}" onclick="saveRoleEdit(Number(this.dataset.roleIndex),this.dataset.roleName)"');
    expect(app).toContain('data-tool-edit data-tool-id="${esc(mt.id)}"');
    expect(app).toContain('onclick="openToolEditor(this)"');
    expect(app).toContain('data-tool-id="${esc(tool.id)}"');
    expect(app).toContain('data-device-id="${esc(did)}"');
    expect(app).toContain('onchange="assignDeviceRole(this.dataset.deviceId,this.value,this)"');
    expect(app).toContain('data-provider="${esc(p)}"');
    expect(app).toContain('onclick="actFilters.provider=this.dataset.provider;actPage=0;renderActivity();"');
    expect(app).not.toContain("onclick=\"removeTool(\\''+mt.id+'\\')\"");
    expect(app).not.toContain('onclick="openToolEditor(\'${mt.id}\')"');
  });

  test('AI service inventory exposes real, guarded create and update operations', () => {
    expect(app).toContain("'d.apps.tools_title': 'AI Service Inventory'");
    expect(app).toContain('onsubmit="submitAddTool(event,this)"');
    expect(app).toContain("if (!isValidToolDomain(raw))");
    expect(app).toContain("if (!form || form.dataset.busy === 'true') return;");
    expect(app).toContain("method:'PUT', headers:{'Content-Type':'application/json'}, body:JSON.stringify(payload)");
    expect(app).toContain('if (domain !== form.dataset.originalDomain) payload.domain = domain;');
    expect(app).toContain('const TOOL_MUTATION_TIMEOUT_MS = 15000;');
    expect(app).toContain('activeToolMutation.controller.abort();');
    expect(app).toContain('window.restoreToolDefault = async () =>');
    expect(app).toContain('window.removeToolFromEditor = async () =>');
    expect(app).toContain("document.getElementById('toolEditForm')?.dataset.busy === 'true'");
  });

  test('scenario results preserve restricted, observed, would-block, and skipped semantics', () => {
    expect(app).toContain("verdict === 'allow_restricted'");
    expect(app).toContain("label:'Allowed with restrictions'");
    expect(app).toContain("label:'Allowed, observed only'");
    expect(app).toContain("label:'Allowed in monitor mode; would block in enforce mode'");
    expect(app).toContain("st === 'skip' || st === 'skipped' || st === 'n/a'");
    expect(app).toContain('data-stage-status="${esc(st || \'unknown\')}"');
  });

  test('empty roles retain creation controls and clients show the actual sync cadence', () => {
    expect(app).toContain("!roles.length ? `<div class=\"empty\">${t('d.ro.empty')}");
    expect(app).toContain('pendingNewRole=null;\n  const prompt=');
    expect(app).toContain('data-employee-slug="${esc(e.slug||e.id||\'\')}"');
    expect(app).toContain('pendingDemoEmployeeSlug');
    expect(app).toContain('sync policies every 15 seconds');
    expect(app).not.toContain('sync policies every 60 seconds');
  });

  test('onboarding saves drafts without rewriting role topic permissions', () => {
    expect(onboarding).toContain("status: 'draft-not-enforced'");
    expect(onboarding).toContain("'wcf-configuration-draft:' + tenantId");
    expect(onboarding).toContain("${['monitor','blocklist'].map");
    expect(onboarding).not.toContain('applyRulesToRoles');
    expect(onboarding).not.toContain('updateAdminRole');
    expect(onboarding).not.toContain("${['monitor','blocklist','allowlist'].map");
  });

  test('onboarding drafts support only real browser-preview rule methods', () => {
    expect(onboarding).toContain("method: ['regex','keyword'].includes(rule.method) ? rule.method : 'regex'");
    expect(onboarding).toContain("if (!['regex','keyword'].includes(draft.method))");
    expect(onboarding).not.toContain('data-method="semantic"');
    expect(onboarding).not.toContain("draft.method === 'semantic'");
    expect(onboarding).not.toContain('class="ob-stat-row"');
    expect(onboarding).not.toMatch(/precision: '\d+%'/);
    expect(onboarding).toContain("hit: 'sk-demo-redacted'");
  });

  test('onboarding only presents implemented SSO as selectable', () => {
    expect(onboarding).toContain("{id:'okta',color:'#007dc1',available:false}");
    expect(onboarding).toContain("{id:'entra',color:'#0078d4',available:true}");
    expect(onboarding).toContain("const connectedSSOProvider = state.ssoProvider === 'entra' && entraAccount ? 'entra' : 'none'");
    expect(onboarding).toContain("sso_provider: connectedSSOProvider");
  });

  test('setup assistant is exposed only when the backend capability exists', () => {
    expect(onboarding).toContain('config?.setupAssistant === true');
    expect(onboarding).toContain('id="claudeFab" onclick="openPanel()" style="display:none;"');
    expect(onboarding).toContain("if (!setupAssistantAvailable || !state.setupConversationId) return");
    expect(onboarding).toContain("t('claude.unavailable')");
    expect(onboarding).not.toContain("state.setupConversationId = 'demo'");
    expect(onboarding).not.toContain("state.setupConversationId || 'demo'");
  });

  test('empty Firebase configuration is an optional built-in-login deployment', () => {
    expect(login).not.toContain('Firebase API key is empty');
    expect(login.indexOf("fetch('/api/auth/config')")).toBeLessThan(login.indexOf("import('https://www.gstatic.com/firebasejs/11.8.1/firebase-app.js')"));
    expect(login).toContain("if (!firebaseReady)");
    expect(login).toContain('const AUTH_CONFIG_TIMEOUT_MS = 5000');
    expect(login).toContain('const FIREBASE_IMPORT_TIMEOUT_MS = 8000');
    expect(login).toContain("document.getElementById('btnGoogle').style.display = 'none'");
    expect(login).toContain("firebaseConfigured ? (firebaseInitError || 'Firebase authentication is temporarily unavailable') : 'Invalid email or password'");
    expect(login).toContain("if (!raw.startsWith('/') || raw.startsWith('//')) return ''");
    expect(login).toContain("location.replace(tenantDashboardTarget(tenantID));");
    expect(login).toContain("location.replace(tenantID ? tenantDashboardTarget(tenantID) : '/onboarding')");
    expect(login).toContain("return '/app?tenant=' + encodeURIComponent(tenantID)");
  });

  test('workspace chrome renders translations as text and makes no live-model claim', () => {
    expect(workspace).toContain('<span class="pulse-dot" aria-hidden="true"></span> <span data-i18n="stage_live" id="stage-source">');
    expect(workspaceI18n).toContain("'demo_strip': 'Watching: Meridian Regional Bank — a fictional demo company'");
    expect(workspaceI18n).toContain("'demo_take_control': 'Перейти к управлению →'");
    expect(workspaceI18n).not.toContain("'stage_live': '<span");
    expect(workspaceI18n).not.toContain("'stage_live': 'live · auto-playing'");
    expect(workspaceI18n).toContain("'stage_replay': 'cached gateway result · replay'");
    expect(workspace).not.toContain('Claude Sonnet 4.5');
    expect(workspaceI18n).not.toContain('Claude Sonnet 4.5');
    expect(workspaceBootstrap).not.toContain('cal.com/meridian-demo');
    expect(readFileSync(new URL('../rail-templates.js', import.meta.url), 'utf8')).toContain('data-cta="navigate:get-started"');
  });

  test('workspace checks scenario responses and the compliance rail uses backend status only', () => {
    const templates = readFileSync(new URL('../rail-templates.js', import.meta.url), 'utf8');
    expect(workspaceBootstrap).toContain('if (!response.ok)');
    expect(workspaceBootstrap).toContain("source: 'replay'");
    expect(rail).toContain('d?.verified === true');
    expect(rail).toContain("typeof d?.message === 'string'");
    expect(rail).not.toContain('Merkle root anchored');
    expect(rail).not.toContain('records_total');
    expect(rail).not.toContain('last_verified_at');
    expect(templates).toContain('data-cta="lens:compliance"');
    expect(templates).toContain('data-cta="navigate:compliance-dashboard"');
	expect(workspaceBootstrap).toContain("encodeURIComponent('/app?view=compliance')");
	});

  test('workspace recovery and rail states are bounded and evidence-based', () => {
    expect(sceneLoop).toContain('DEFAULT_SCENARIO_TIMEOUT_MS = 30000');
    expect(sceneLoop).toContain('new AbortController()');
    expect(sceneLoop).toContain("kind: timedOut ? 'run_timeout' : 'run_failed'");
    expect(workspaceBootstrap).toContain('MAX_BOOT_RETRIES = 2');
    expect(workspaceBootstrap).toContain('workspace-recovery-panel');
    expect(workspaceBootstrap).not.toContain('err.stack');
    expect(rail.match(/if \(!r\.ok\)/g)?.length).toBeGreaterThanOrEqual(3);
    expect(workspaceI18n).not.toMatch(/Live attack feed|0 reached the model|100% pre-LLM/);
    expect(workspaceI18n).toContain("'rail_sec_feed_unavailable': 'Decision feed unavailable.'");
    expect(workspaceI18n).toContain("'rail_sec_feed_empty': 'No recent blocked decisions.'");
  });

  test('event search targets only metadata retained by the audit record', () => {
    expect(app).toContain('Search reason, role, model, rule…');
    expect(app).toContain('search:evFilter.search');
    expect(app).toContain('<span>Reason / source</span>');
    expect(app).not.toContain('Search prompts, users…');
    expect(api).toContain("if (search)  params.set('search', search)");
  });

  test('reset controls send session-scoped requests and never claim a failed reset succeeded', () => {
    expect(api).toContain('JSON.stringify({ session_id: DEMO_SESSION_ID })');
    expect(workspaceBootstrap).toContain('JSON.stringify({ session_id: demoSessionId })');
    expect(workspaceBootstrap).toContain('if (!response.ok) throw new Error');
    expect(workspaceBootstrap).not.toContain('.finally(() => window.location.reload())');
    expect(app).toContain('Reset demo session');
    expect(app).not.toContain('Reset all demo data?');
  });

  test('landing hero and mobile navigation keep presentation typography in bounds', () => {
    expect(landing).toContain('font-weight:700;letter-spacing:0;word-spacing:.08em;');
    expect(landing).toContain('@media (max-width:480px)');
    expect(landing).toContain('.nav-sep,.nav-cta .lang{display:none}');
    expect(landing).not.toContain('.lt-hero h1{\n  font-family:var(--font-display);font-weight:700;letter-spacing:-');
  });

  test('landing conversion paths and proof copy match the scripted build', () => {
    expect(landing.match(/href="\/get-started"/g)?.length).toBeGreaterThanOrEqual(3);
    expect(landing).not.toContain('/login?signup=1');
    expect(landing).not.toMatch(/free (account|trial)/i);
    expect(landing).not.toMatch(/>\s*100%\s*<\/span>|permanent record|tamper-proof|less than 2 milliseconds|0\.002 s|no delay your customers|fraction of a second/i);
    expect(landing).toContain('linked, tamper-evident audit chain');
    expect(landing).toContain('each deployment can measure and tune the latency tradeoff');
  });
});
