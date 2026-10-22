import { readFileSync } from 'node:fs';
import { describe, expect, test } from 'vitest';

const appCopy = readFileSync(new URL('../locales/app.js', import.meta.url), 'utf8');
const app = readFileSync(new URL('../app.html', import.meta.url), 'utf8');
const onboarding = readFileSync(new URL('../onboarding.html', import.meta.url), 'utf8');
const join = readFileSync(new URL('../join.html', import.meta.url), 'utf8');
const login = readFileSync(new URL('../login.html', import.meta.url), 'utf8');
const workspace = readFileSync(new URL('../workspace.html', import.meta.url), 'utf8');
const workspaceI18n = readFileSync(new URL('../i18n.js', import.meta.url), 'utf8');
const workspaceBootstrap = readFileSync(new URL('../workspace-bootstrap.js', import.meta.url), 'utf8');
const sceneLoop = readFileSync(new URL('../scene-loop.js', import.meta.url), 'utf8');
const rail = readFileSync(new URL('../rail.js', import.meta.url), 'utf8');
const api = readFileSync(new URL('../api.js', import.meta.url), 'utf8');
const docs = readFileSync(new URL('../docs.html', import.meta.url), 'utf8');
const landing = readFileSync(new URL('../index.html', import.meta.url), 'utf8');
const desktopClientDashboard = readFileSync(new URL('../../../wcf-client/dashboard.html', import.meta.url), 'utf8');
const gatewayDashboard = readFileSync(new URL('../../../../web/dashboard/dashboard.js', import.meta.url), 'utf8');
const gatewayDashboardHTML = readFileSync(new URL('../../../../web/dashboard/index.html', import.meta.url), 'utf8');
const aiEthics = readFileSync(new URL('../../../../internal/compliance/mapping/aiethics.yaml', import.meta.url), 'utf8');
const fz243 = readFileSync(new URL('../../../../internal/compliance/mapping/243fz.yaml', import.meta.url), 'utf8');

test('application publication never invents a signed policy version', () => {
  expect(app).toContain("'d.sync.version_unknown'");
  expect(app).toContain("typeof next?.version === 'string' ? next.version.trim() : ''");
  expect(app).not.toContain('next?.version || `policy-v${P.revision+1}`');
});
const landingI18nKeys = [...landing.matchAll(/data-i18n="([^"]+)"/g)].map(match => match[1]);

describe('presentation control contracts', () => {
  test('console and every endpoint dashboard use the same three request outcomes', () => {
    expect(app).toContain("return {label:t('d.outcome.monitored'),cls:'Monitored'}");
    expect(desktopClientDashboard).toContain('function displayRequestOutcome(verdict)');
    expect(desktopClientDashboard).toContain("return { label: 'Monitored', className: 'badge-monitor' }");
    expect(desktopClientDashboard).not.toContain("esc(e.verdict) + '</span>'");
    expect(gatewayDashboard).toContain('function requestOutcome(verdict)');
    expect(gatewayDashboard).toContain("value === 'would_block' || value === 'wouldblock'");
    expect(gatewayDashboardHTML).toContain('<option value="monitor" data-i18n="filter_monitor">Monitored</option>');
    expect(gatewayDashboardHTML).not.toContain('filter_restricted');
  });

  test('individual onboarding keeps join and sign-out controls operable', () => {
    expect(app).toContain("window.toggleUserMenu = () => setLimitedUserMenuOpen(!userMenu.classList.contains('open'), true);");
    expect(app).toContain('window.doLogout = limitedWorkspaceLogout;');
    expect(app).toContain('href="/join?source=settings"');
		expect(join).toContain("await reviewOrganization('invitation_resume', '', { focus: false });");
		expect(join).toContain("location.replace(localizeAuthenticatedTarget('/login?return_to=' + encodeURIComponent(localizeAuthenticatedTarget('/join', lang)), lang));");
		expect(join).not.toContain("encodeURIComponent('/join' + location.search + location.hash)");
		expect(join).toContain("method: 'POST', credentials: 'same-origin'");
		expect(join).not.toContain("sessionStorage.setItem('wcf-pending-invitation'");
		expect(join).not.toContain('Merged when compatible');
		expect(join).toContain('if (clearResume) {');
		expect(join).toContain('await clearInvitationResume();');
		expect(join).toContain('clearAuthSession();\n  await clearInvitationResume();');
  });

  test('the Russian landing catalog covers every visible translation key', () => {
    const catalogStart = landing.indexOf('ru: {', landing.indexOf('const i18n ='));
    const catalogEnd = landing.indexOf('\n  }\n};', catalogStart);
    const russianCatalog = landing.slice(catalogStart, catalogEnd);
    for (const key of new Set(landingI18nKeys)) {
      expect(russianCatalog, key).toContain(`'${key}':`);
    }
  });
  test('dashboard policy mutations are server-backed and do not create local rule drafts', () => {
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
    expect(app).not.toContain('DASH_RULE_DRAFTS_KEY');
    expect(app).not.toContain('saved locally (not enforced)');
    expect(app).not.toContain('Custom rules in this workspace are local drafts');
    expect(app).not.toContain('Create draft rule');
    expect(app).toContain('previewTenantRuleWrite(request)');
    expect(app).toContain('createTenantRule(request,pendingPolicyCommit.requestKey)');
    expect(app).toContain('Save as draft');
    expect(app).toContain('Activate rule');
    expect(app).toContain('Publish active replacement');
    expect(app).toContain('Activation unavailable: this high-impact Block rule requires approval.');
    expect(app).not.toContain('Publication state');
  });

  test('rule editing preserves exception data types and validates editable JSON before preview', () => {
    expect(app).toContain('name="except_data_type"');
    expect(app).toContain("data_types:selectedExceptionTypes");
    expect(app).toContain("row(tr('d.rk.d.exdata'),chips(x.data_types,'allow'))"); // exceptions stay visible in the detail
    expect(app).toContain('<div class="drawer-k">${tr(\'d.rk.d.exdata\')}</div>');
    expect(app).toContain("'d.rk.d.exdata':'Except data types'");
    expect(app).toContain('JSON representation');
    expect(app).toContain('validatedPolicyRuleRepresentation(input.value)');
    expect(app).toContain("form.dataset.representationDirty === 'true'");
    expect(app).toContain('Apply the edited JSON representation before requesting validation.');
    expect(app).toContain('const preview = await previewTenantRuleWrite(request);');
  });

  test('unsupported dashboard controls are absent or explicitly read-only', () => {
    expect(app).not.toMatch(/class="sg-switch[^"\n]*"[^\n]*onclick=/);
    expect(app).not.toContain('>+ New policy</button>');
    expect(appCopy).toContain('Event disposition and false-positive workflows are not available');
    expect(appCopy).toContain('Your role can inspect effective policy and immutable history but cannot publish changes.');
    expect(app).toContain("policy.can_manage?'':'disabled'");
    expect(app).toContain('aria-label="Open notifications"');
  });

  test('client updates are described as notify-only until native installers support automatic installation', () => {
    expect(app).toContain('automatic fleet installation is not currently supported');
    expect(app).toContain("'d.dev.updates.notify':'Notify only'");
    expect(app).toContain("<span class=\"policy-state disabled\">${esc(t('d.dev.updates.notify'))}</span>");
    expect(app).not.toContain('setDeviceAutoUpdateToggle');
    expect(app).not.toContain('clients update to the latest signed release automatically');
    expect(docs).toContain('Installation is manual; automatic fleet installation is not currently supported.');
    expect(docs).not.toContain('whether managed clients install new signed agent releases automatically');
  });

  test('admin tenant controls expose only backend-supported state', () => {
    expect(app).toContain('if (!res.ok)');
    expect(app).toContain("throw Object.assign(new Error(detail ? detail + ' (' + status + ')' : status)");
    expect(app).toContain("adminErrorMarkup('applications-policy'");
    expect(app).toContain('const telemetry = rule.telemetry || {};');
    expect(app).toContain('Durable match telemetry unavailable');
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
    expect(app.match(/data-demo-only hidden/g)?.length).toBe(3);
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

  test('application mutations require preview-bound publication and safe retry', () => {
    expect(app).toContain('await previewTenantApplicationPolicy(body)');
    expect(app).toContain('preview_hash:preview.preview_hash');
    expect(app).toContain('createPolicyRequestKey()');
    expect(appCopy).toContain('Retry uses the identical request identifier');
    expect(app).toContain('policyMutationCanRetry(error)');
    expect(api).toContain("'Idempotency-Key': key");
    expect(api).toContain("policyJSON('/application-mode', { method: 'PUT', body, requestKey })");
    expect(api).toContain("policyJSON('/applications', { method: 'PUT', body, requestKey })");
  });

  test('application inventory keeps metadata editing separate from policy enforcement', () => {
    expect(app).toContain('getAdminTools, createAdminTool, updateAdminTool, deleteAdminTool');
    expect(appCopy).toContain('Classification is catalog metadata, not an enforcement command.');
    expect(app).toContain("if (domain !== form.dataset.originalDomain) payload.domain = domain;");
    expect(app).toContain("error?.code === 'application_referenced_by_policy'");
    expect(app).toContain('add a new service identity for the new domain');
    expect(api).toContain("export const updateAdminTool = body =>");
  });

  test('AI proposals preserve exact-retry identity and expose manual recovery', () => {
    expect(api).toContain('manualAuthoringAvailable: errorBody?.manual_authoring_available === true');
    expect(app).toContain("pendingPolicyCommit?.kind==='ai_proposal'");
    expect(app).toContain("input.readOnly=true");
    expect(app).toContain('Retry identical proposal');
    expect(app).toContain('Create manually');
  });

  test('AI instruction retention is explicit, preview-bound, and read-only without policy permission', () => {
    expect(api).toContain("policyJSON('/ai-instruction-retention/preview', { method: 'POST', body })");
    expect(api).toContain("policyJSON('/ai-instruction-retention', { method: 'PUT', body, requestKey })");
    expect(app).toContain('AI instruction audit retention');
    expect(app).toContain("policy?.ai_instruction_retention === 'hash_only'");
    expect(app).toContain('dev-policy-options retention');
    expect(app).toContain("['redacted', 'd.dev.behavior.retention.redacted']");
    expect(app).toContain("policy.can_manage?`<div class=\"rule-modebar dev-seg dev-policy-options retention\"");
    expect(app).toContain("kind:'ai_instruction_retention'");
    expect(app).toContain('preview_hash:preview.preview_hash,confirmed:true');
    expect(appCopy).toContain('Retry identical publication');
    expect(app).toContain("event.action === 'policy.ai_instruction_retention'");
    expect(app).toContain("<div class=\"drawer-k\">${t('d.ph.ai_instruction_retention')}</div>");
  });

  test('tenant-wide rule behavior is configured with device policy, not inside the Rules catalog', () => {
    expect(app).toContain('d.dev.behavior.rules.use_each');
    expect(app).toContain('dev-policy-options rule-actions');
    expect(app).not.toContain('id="ruleOverrideHeading"');
    expect(app).not.toContain('id="aiInstructionRetentionHeading"');
  });

  test('managed rules expose configured and effective behavior without raw detector patterns', () => {
    expect(app).toContain('data-rule-id="${esc(rule.id)}"');
    // Reskin cards open the detail dialog via a data attribute, never an interpolated id.
    expect(app).toContain("wcRuleRowClick(event,this.closest('.rlr').dataset.rule)");
    expect(app).toContain('window.openPolicyRuleDetails = (id, trigger, editMode) =>');
    // The detail shows the effective action inline: an editable Monitor|Block
    // segment (staged like the list) or a read-only action chip.
    expect(app).toContain('data-rdact=');
    expect(app).toMatch(/openPolicyRuleDetails[\s\S]*wcRuleSetAction\(rule\.id, button\.dataset\.rdact\)/);
    expect(app).toContain('act-${esc(effAction)}');
    expect(app).toContain('getManagedRules().then(value => Array.isArray(value) ? value : [])');
    expect(app).toContain('managed_details:managedDetails.get(rule.id) || null');
    // Managed-detail section headers are i18n-wrapped; assert each label is present (EN values).
    for (const heading of ['What it does', 'What it matches', 'Recent activity', 'Scope and exclusions', 'Traffic surfaces', 'Safe examples', 'Action and activation impact', 'Known limitations', 'Release notes']) {
      expect(app).toContain(`:'${heading}'`);
    }
    expect(app).toContain('details.exclusions');
    expect(app).toContain('details.surface_behavior');
    expect(app).toContain('details.activation_impact');
    expect(app).toContain('details.release_notes_notice');
    expect(app).not.toContain("desc: (r.pattern||'')");
    expect(app).not.toContain('sampleManagedRules');
    expect(app).not.toContain('% prec');
  });

  test('managed rule details preserve dialog keyboard behavior and fit mobile screens', () => {
    expect(app).toContain('<div class="drawer" id="drawer" role="dialog" aria-modal="true" aria-labelledby="drawerTitle" tabindex="-1">');
    // The rule name and detail affordance are native buttons; action/status
    // controls remain independent instead of being nested inside a fake button.
    expect(app).toContain('<button type="button" class="rname" aria-haspopup="dialog"');
    expect(app).toContain('<button type="button" class="go" aria-label="${esc(tr(\'d.fp.details\'))}"');
    expect(app).toContain("wcRuleRowClick(event,this.closest('.rlr').dataset.rule)");
    expect(app).toContain('trapModalFocus(event, modal);');
    expect(app).toContain("if (event.key === 'Escape')");
    // The target may be the replacement rule/event control after a list refresh.
    expect(app).toContain('let target = drawerReturnFocus;');
    expect(app).toContain('if (target?.isConnected) target.focus();');
    // #drawer restyled to the canonical wcSheet panel look (flex column, body scrolls).
    expect(app).toContain('.drawer-body{padding:18px 22px 24px;overflow-y:auto;overflow-wrap:anywhere;flex:1;}');
    expect(app).toContain('.drawer{width:100vw;}');
  });

  test('activity export paginates active filters and labels page-scoped summaries', () => {
    expect(app).toContain('const ACT_EXPORT_PAGE_SIZE = 500');
    expect(app).toContain('const ACT_EXPORT_MAX_RECORDS = 10000');
    expect(app).toContain("rule_outcome:'', search:'', evidence_rule_id:''");
    expect(app).toContain("params.set('rule_outcome', filters.rule_outcome)");
    expect(app).toContain('const filters = { ...actFilters }');
    expect(app).toContain('activityParams(ACT_EXPORT_PAGE_SIZE, offset, filters)');
    expect(app).toContain("filters.evidence_rule_id ? '/api/admin/policy/evidence?' : '/api/admin/activity?'");
    expect(app).toContain('id="actExportBtn" onclick="actExportCSV(this)"');
    expect(app).toContain("'Verdict','Rule Outcomes','Evidence Trust','Policy Version','Streaming'");
    expect(app).toContain("const isDurableActivity = data.history_scope === 'durable_tenant_history'");
    expect(app).toContain("isDurableActivity ? 'durable-tenant-history' : 'current-gateway-process'");
    expect(app).toContain('data-summary-scope="${activitySummaryScope}"');
    expect(app).toContain('retained for this tenant');
    expect(app.match(/data-summary-scope="current-page"/g)?.length).toBe(4);
    expect(app).not.toContain('actExportCSV(actLastEvents)');
    expect(app).not.toContain('let actLastEvents');
  });

  test('fleet activity workspace carries durable history scope through fetch and polling', () => {
    expect(app).toContain("A.historyScope=act.historyScope||''");
    expect(app).toContain("A.historyScope==='durable_tenant_history'");
    expect(app).toContain("t(A.bufferLimit?'d.fa.scope_durable_limit':'d.fa.scope_durable',{n:wcNum(A.bufferLimit)})");
    expect(app).toContain("Scope: durable tenant history · newest {n} requests retained for this tenant");
    expect(app).toContain("A.historyScope=act.historyScope||A.historyScope");
  });

  test('activity exposes versioned Monitor and Block rule outcomes', () => {
    expect(app).toContain('data-activity-filter="rule_outcome"');
    expect(app).toContain('aria-label="${esc(tr(\'d.accessibility.activity_outcome\'))}"');
    expect(app).toContain("actFilters.rule_outcome || actFilters.search");
    expect(app).toContain('ev.rule_outcomes?.length');
    expect(app).toContain('activityRuleOutcomesMarkup(ev)');
    expect(app).toContain('activityRuleIdentity(event, outcome.rule_id)');
    expect(app).toContain("esc(identity.id || '—')");
    expect(app).toContain('localizedStateMarkup(outcome.configured_action)');
    expect(app).toContain('localizedStateMarkup(outcome.effective_action)');
    expect(app).toContain('localizedStateMarkup(outcome.outcome)');
    expect(app).toContain('outcome.override_applied');
    expect(app).toContain("raw === 'client_reported_policy_verified'");
    expect(app).toContain("value:'server_evaluated'");
    expect(app).toContain('The gateway verified the referenced policy and action metadata, not whether the request content actually matched.');
    expect(app).toContain('activityEvidenceTrust(ev).value');
    expect(app).toContain("!ev.rule_outcomes?.length && ev.matched_rules?.length");
    expect(app).toContain("v==='would_block'||v==='wouldblock'||v==='monitor'||v==='monitored'||v==='observe'||v==='observed') return {label:t('d.outcome.monitored'),cls:'Monitored'}");
    expect(app).toContain("v==='redact'||v==='redacted'||v==='restricted'||v==='allow_restricted') return {label:t('d.outcome.allowed'),cls:'Allowed'}");
  });

  test('activity preserves source/provenance details and routes event-based rule authoring through the existing editor', () => {
    expect(app).toContain("'d.fa.source.extension':'Web Browser'");
    expect(app).toContain("'d.fa.source.extension':'Веб-браузер'");
    expect(app).toContain("catalog_version:e.catalog_version||''");
    expect(app).toContain("bundle_version:e.bundle_version||''");
    expect(app).toContain("current_policy_version:currentPolicyHead?.version||''");
    expect(app).toContain("captureProtocol:e.capture_protocol||''");
    expect(app).toContain("'d.fa.capture_protocol': 'Capture protocol'");
    expect(app).toContain("'d.fa.capture_protocol': 'Протокол захвата'");
    expect(app).toContain('captureStatusLabel(e.captureResponseStatus)');
    expect(app).toContain('tokenUsageEstimated:!!e.token_usage_estimated');
    expect(app).toContain("'d.fa.tokens_estimated': 'Estimated from captured text'");
    expect(app).toContain("'d.fa.tokens_estimated': 'Оценка по сохранённому тексту'");
    expect(app).toContain('activityPolicyComparisonMarkup(e)');
    expect(app).toContain("t('d.fa.app_policy_evidence')");
    expect(app).toContain('localizedStateLabel(intent)');
    expect(app).toContain('localizedStateLabel(disposition)');
    expect(app).toContain('policyEventPrefillFromEvent(e)');
    expect(app).toContain('window.openEventRuleEditor = id =>');
    expect(app).toContain("'d.fa.createrule.disabled':'Only policy managers can create a rule from this event.'");
    expect(app).not.toContain('<span class="pm" data-activity-source="${esc(e.source)}"><span class="dot" style="background:${wcProvColor(e.provider)}"></span>');
  });

  test('policy history and activity evidence route policy-version labels through EN/RU i18n', () => {
    expect(app).toContain('function localizedStateLabel(state)');
    expect(app).toContain("openPolicyHistory('applications',this)");
    expect(app).toContain("t('d.rk.vhist')");
    expect(app).toContain("'d.rk.vhist':'Version history'");
    expect(app).toContain("'d.rk.vhist':'История версий'");
    expect(app).toContain("'d.ph.app_history':'Application policy history'");
    expect(app).toContain("'d.ph.app_history':'История политики приложений'");
    expect(app).toContain("'d.ph.version_history':'Policy version history'");
    expect(app).toContain("'d.ph.version_history':'История версий политики'");
    expect(app).toContain("'d.fa.app_policy_evidence':'Application policy evidence'");
    expect(app).toContain("'d.fa.app_policy_evidence':'Сведения о политике приложений'");
    expect(app).toContain("title.textContent = t(scope === 'applications' ? 'd.ph.app_history' : scope === 'rules' ? 'd.ph.rule_history' : 'd.ph.version_history');");
    expect(app).toContain("title.textContent = t('d.ph.revision_title',{revision});");
  });

  test('interaction evidence cannot start or manufacture model training', () => {
    expect(app).toContain('<h1>Interaction evidence</h1>');
    expect(appCopy).toContain('does not provide a training dataset, and does not train or deploy models');
    expect(appCopy).toContain('Export audit metadata (JSONL)');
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
    expect(app).toContain("'d.int.status.unavailable': 'Coming soon'");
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
    expect(app).toContain('.layout{display:grid;grid-template-columns:212px 1fr;min-height:100vh;position:relative;}');
    expect(app).not.toContain('.layout{display:grid;grid-template-columns:212px 1fr;min-height:100vh;position:relative;z-index:1;}');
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
    expect(app).toContain('<strong><span data-i18n="d.shell.provisioned">Organization provisioned.</span></strong>');
    expect(app).toContain('Protection begins after a device enrolls and reports healthy traffic.');
    expect(app).not.toContain('Your firewall is live.');
  });

  test('dashboard collections and selection controls expose bounded, accessible state', () => {
    for (const key of ['employees', 'roles', 'evidence']) {
      expect(app).toContain(`data-collection="${key}"`);
      expect(app).toContain(`data-collection-item="${key}"`);
    }
    expect(app).toContain('role="group" aria-label="${esc(tr(\'d.policy.application.mode\'))}"');
    expect(app).toContain('aria-pressed="${value===mode}"');
    expect(app).toContain('aria-label="${esc(tr(\'d.accessibility.rules_all\'))}"');
    expect(app).toContain('data-policy-rule-check="${esc(rule.id)}"');
    expect(app).toContain("application:'', owner:'', updated_after:'', updated_before:''");
    // Reskin exposes all rule filters in an accessible Filters dialog (role="dialog" + titled),
    // each as a labelled data-policy-rule-filter control; update-date filters remain.
    expect(app).toContain('data-policy-rule-filter="${key}"');
    expect(app).toContain("setPolicyRuleDateFilter('updated_after',this.value)");
    expect(app).toContain("setPolicyRuleDateFilter('updated_before',this.value)");
    expect(app).toContain("refreshCurrentView('rules');");
    expect(app).toContain('role="group" aria-label="${esc(tr(\'d.accessibility.recent_category\'))}"');
    expect(app).toContain('title="${esc(tr(\'d.demo.live_title\'))}"');
    expect(app).toContain("'d.collection.previous': 'Назад'");
    expect(app).toContain("'d.collection.matches': '{first}-{last} из {total} совпадений'");
    expect(app).toContain("collectionToolbarMarkup('employees',t('d.collection.employees.label'),t('d.collection.employees.placeholder'))");
    expect(app).toContain("t(query ? 'd.collection.matches' : 'd.collection.range'");
    expect(app).toContain('id="crumbsSub" data-i18n="d.range.30d"');
    expect(app).toContain('if (sub) sub.textContent = dashboardRangeLabel();');
    expect(app).not.toContain('>Previous</button>');
    expect(app).not.toContain('No employees match this search.</div>');
  });

  test('policy bulk controls, recovery, and evidence navigation fail safely', () => {
    expect(app).toContain('data-policy-app-select-all aria-label="${esc(tr(\'d.accessibility.app_select_all\'))}" ${policy.can_manage?\'\':\'disabled\'}');
    expect(app).toContain('function syncPolicyApplicationSelectionControls()');
    expect(app).toContain("if (!currentPolicyHead?.can_manage) return;");
    // Reskin toolbar drives the select-all disabled state from syncPolicyRuleSelectionControls (JS), not an inline ternary.
    expect(app).toContain('data-policy-rule-select-all aria-label="${esc(tr(\'d.accessibility.rules_all\'))}"');
    expect(app).toContain('function ruleSupportsBulkOperation(rule, operation)');
    expect(app).toContain("return rule.source !== 'ai' && !rule.approval_required && !rule.ai;");
    expect(app).toContain('data-policy-rule-bulk="activate" aria-describedby="policyRuleSelectionCount" disabled');
    expect(appCopy).toContain('A bulk publication can include at most 100 rules.');
    expect(app).toContain('Selection unavailable with view-only access');
    expect(app).toContain('data-admin-retry');
    expect(app).toContain('window.retryCurrentAdminView = button =>');
    expect(appCopy).toContain('Retry preview');
    expect(app).toContain("document.getElementById('policyConfirmRuleBulk')?.focus();");
    expect(appCopy).toContain('Retry managed details');
    expect(app).toContain('View related activity');
    expect(app).toContain('actFilters = { ...EMPTY_ACTIVITY_FILTERS, search:ruleID, evidence_rule_id:ruleID };');
  });

  test('backend identifiers are passed through data attributes instead of executable strings', () => {
    expect(app).toContain('data-role-name="${esc(rn)}" onclick="saveRoleEdit(Number(this.dataset.roleIndex),this.dataset.roleName)"');
    expect(app).toContain('data-policy-app-action="${esc(app.id)}"');
    expect(app).toContain('previewApplicationAction(this.dataset.policyAppAction,this.value,this)');
    expect(app).toContain('data-rule-id="${esc(rule.id)}"');
    // Reskinned rule cards carry the id on data-rule and read it back via dataset —
    // no backend id is interpolated into an executable onclick/onkeydown string.
    expect(app).toContain('data-rule="${esc(rule.id)}"');
    expect(app).toContain("wcRuleRowClick(event,this.closest('.rlr').dataset.rule)");
    expect(app).toContain('data-device-id="${esc(did)}"');
    expect(app).toContain('onchange="assignDeviceRole(this.dataset.deviceId,this.value,this)"');
    expect(app).toContain('data-provider="${esc(p)}"');
    expect(app).toContain('onclick="actFilters.provider=this.dataset.provider;actPage=0;renderActivity();"');
    expect(app).not.toContain("onclick=\"removeTool(\\''+mt.id+'\\')\"");
    expect(app).not.toContain('onclick="openPolicyRuleDetails(\'${rule.id}\')"');
  });

  test('activity keeps endpoint and browser source attribution visible and exportable', () => {
    expect(app).toContain("params.set('source', filters.source)");
    expect(app).toContain('data-activity-filter="source"');
    expect(app).toContain('data-activity-source="${esc(e.source)}"');
    expect(app).toContain("'Source','Provider'");
    expect(app).toContain('id="wcActExport"');
    expect(app).toContain("windows:'Windows client'");
    expect(app).toContain("unknown:'Unknown / legacy'");
    expect(app).toContain('<span class="app" data-label="${esc(t(\'d.fa.application\'))}"');
    expect(app).toContain('<span class="model">${esc(wcSourceLabel(e.source))}</span>');
    expect(app).not.toContain('${esc(wcSourceLabel(e.source))} · ${esc(e.model)} · ${esc(wcAppName(e.provider))}');
    expect(app).not.toContain('<span class="meta"><span class="${e.status>=400');
  });

  test('activity search covers every displayed rule evidence field', () => {
    expect(app).toContain("e.detection,...(e.matched||[]),...(e.rule_outcomes||[]).map(outcome=>outcome.rule_id||'')");
    expect(app).toContain("e.source+' '+evidence");
  });

  test('application policy exposes three real modes and per-application lifecycle operations', () => {
    for (const mode of ['monitor_only', 'allowlist', 'denylist']) {
      expect(app).toContain(`${mode}: {`);
    }
    expect(app).toContain('app.effective_state');
    expect(app).toContain('app.available_actions');
    expect(app).toContain('policyApplicationSelection');
    expect(app).toContain('previewBulkApplicationAction(this.value,this)');
    expect(app).toContain("openPolicyHistory('applications',this)");
    expect(app).toContain('previewPolicyRollback(${Number(event.revision)||0},this)');
    expect(app).toContain('const changeNotes = Array.isArray(preview.changes) ? preview.changes : [];');
    expect(app).toContain('<strong>Policy changes</strong>');
  });

  test('scenario results preserve restricted, monitored, and skipped semantics', () => {
    expect(app).toContain("verdict === 'allow_restricted'");
    expect(app).toContain("label:'Allowed with restrictions'");
    expect(app).toContain("label:'Monitored'");
    expect(app.match(/label:'Monitored'/g)?.length).toBeGreaterThanOrEqual(2);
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
    // Default action offers Allow / Monitor / Block for unmatched requests,
    // matching the gateway model (blocklist=Allow, monitor=Monitor, allowlist=Block).
    expect(onboarding).toContain("${['blocklist','monitor','allowlist'].map");
    expect(onboarding).not.toContain('applyRulesToRoles');
    expect(onboarding).not.toContain('updateAdminRole');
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

  test('setup help keeps the backend assistant and has a truthful local fallback', () => {
    expect(onboarding).toContain('config?.setupAssistant === true');
    expect(onboarding).toContain('startSetup');
    expect(onboarding).toContain('sendSetupMessage');
    expect(onboarding).toContain('const helpTopics = {');
    expect(onboarding).toContain('helpTopics.global');
    expect(onboarding).toContain('/[Ѐ-ӿ]/.test(text)');
    expect(onboarding).toContain('id="obHelp"');
    expect(onboarding).not.toContain('id="claudeFab"');
    expect(onboarding).not.toContain('claude-fab');
    expect(onboarding).not.toContain("state.setupConversationId = 'demo'");
    expect(onboarding).not.toContain("state.setupConversationId || 'demo'");
  });

  test('setup help asks the gateway LLM first and falls back to the local KB on any failure', () => {
    // The api.js wrapper posts the free-text question to the demo help endpoint.
    expect(api).toContain("export async function helpChat(payload) {");
    expect(api).toContain("apiFetch('/api/demo/help-chat', {");
    // The panel imports it and sends message + current step + detected language
    // + capped history; the Cyrillic detection is shared with the KB fallback.
    expect(onboarding).toContain('startSetup, sendSetupMessage, helpChat');
    expect(onboarding).toContain("const L = /[Ѐ-ӿ]/.test(text) ? 'ru' : lang;");
    expect(onboarding).toContain('const data = await helpChat({');
    expect(onboarding).toContain('message: text,');
    expect(onboarding).toContain('step: steps()[currentStep],');
    expect(onboarding).toContain('lang: L,');
    expect(onboarding).toContain('history: helpHistory.slice(0, -1),');
    // History is capped at the last 6 messages.
    expect(onboarding).toContain('if (helpHistory.length > 6) helpHistory.splice(0, helpHistory.length - 6);');
    // Send is disabled while a request is in flight (and double-submit guarded).
    expect(onboarding).toContain('if (send.disabled) return;');
    expect(onboarding).toContain('send.disabled = true;');
    // An error field or an empty reply is a failure too — the local matcher
    // still answers (silently, no error surface in the panel).
    expect(onboarding).toContain("if (!data || data.error || !reply) throw new Error('help reply unavailable');");
    expect(onboarding).toContain('const topic = matchHelpTopic(text);');
    // Chips stay instant-local (no network on the suggested questions).
    expect(onboarding).toContain('appendAssistantMsg(tL(topic.a, lang));');
  });

  test('the help panel discloses that free text goes to the configured AI provider (EN+RU)', () => {
    expect(onboarding).toContain('id="cpPrivacy"');
    expect(onboarding).toContain('.cp-privacy {');
    expect(onboarding).toContain("document.getElementById('cpPrivacy').textContent = t('help.privacy');");
    expect(onboarding).toContain(`'help.privacy':"Free-text questions are sent to this gateway's configured AI provider. Don't paste secrets or personal data.",`);
    expect(onboarding).toContain("'help.privacy':'Свободные вопросы отправляются настроенному ИИ-провайдеру этого шлюза. Не вставляйте секреты и персональные данные.',");
  });

  test('the install diagram uses the product mark without changing routing paths', () => {
    // Both variants (demo + real) use the same product asset and routing label.
    expect(onboarding.split('class="gateway-flow-mark" href="/logo-shield.svg"').length - 1).toBe(2);
    expect(onboarding.split('<text x="330" y="120" text-anchor="middle" font-size="12" fill="var(--text)" font-weight="500">').length - 1).toBe(2);
    expect(onboarding).toContain("${t('s2.flow.gw')}");
    expect(onboarding).toContain("${t('s2r.flow.tenant')}");
    // The boxed gateway node, its sub-label and the scan animation are gone.
    expect(onboarding).not.toContain('sg-scan');
    expect(onboarding).not.toContain('s2.flow.gw.sub');
    expect(onboarding).not.toContain('s2r.flow.tenant.sub');
  });

  test('recovered onboarding UX keeps draft truth and bounded guidance', () => {
    expect(onboarding).toContain("'draft.notice':'Draft selections are saved in this browser.");
    expect(onboarding).toContain("'sec.pipe.1.title':'Layer 1: Detection rules'");
    expect(onboarding).toContain('<div class="ob-note">${t(\'draft.notice\')}</div>');
    expect(onboarding).toContain('--bg-2: #f1f4f3');
    expect(onboarding).toContain('class="ob-pill-tip" role="tooltip"');
    expect(onboarding).toContain("'comp.soc2.hint':");
    expect(onboarding).toContain("'s2.flow.gw':'Bypass Gateway'");
    expect(onboarding).toContain("'us_ssn:  \\\\d{3}[- ]\\\\d{2}[- ]\\\\d{4}'");
    expect(onboarding).not.toContain("fetch('/api/admin/roles/");
  });

  test('empty Firebase configuration is an optional built-in-login deployment', () => {
    expect(login).not.toContain('Firebase API key is empty');
    expect(login.indexOf("fetch('/api/auth/config')")).toBeLessThan(login.indexOf("import('https://www.gstatic.com/firebasejs/11.8.1/firebase-app.js')"));
    expect(login).toContain("if (!firebaseReady)");
    expect(login).toContain('const AUTH_CONFIG_TIMEOUT_MS = 5000');
    expect(login).toContain('const FIREBASE_IMPORT_TIMEOUT_MS = 8000');
    expect(login).toContain("document.getElementById('btnGoogle').style.display = 'none'");
    expect(login).toContain("firebaseConfigured ? (firebaseInitError || 'Sign-in is temporarily unavailable') : 'Invalid email or password'");
    expect(login).toContain("if (!raw.startsWith('/') || raw.startsWith('//')) return ''");
    expect(login).toContain("location.replace(tenantDashboardTarget(tenantID));");
    expect(login).toContain("'/api/onboarding/status'");
    expect(login).toContain("location.replace(tenantID ? tenantDashboardTarget(tenantID) : pendingWorkspaceTarget())");
    expect(login).toContain("return localizedAuthPath('/app?tenant=' + encodeURIComponent(tenantID))");
  });

  test('workspace chrome renders translations as text and makes no live-model claim', () => {
    expect(workspace).toContain('<span class="pulse-dot" aria-hidden="true"></span> <span data-i18n="stage_live" id="stage-source">');
    expect(workspace).toContain('class="demo-context-strip"');
    expect(workspace).toContain("document.documentElement.classList.add('workspace-embed')");
    expect(workspace.indexOf("document.documentElement.setAttribute(\n        'data-theme'"))
      .toBeLessThan(workspace.indexOf('<link rel="stylesheet" href="/static/workspace.css"'));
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

  test('onboarding uses the dashboard-width card system and unbranded contextual help', () => {
    expect(onboarding).toContain('.ob-wrap { max-width: 1180px;');
    expect(onboarding).toContain('.ob-enf-grid { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr));');
    expect(onboarding).toContain('.ob-dl-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr));');
    expect(onboarding).toContain('.ob-dl-title { display: block;');
    expect(onboarding).toContain('.ob-dl-grid { grid-template-columns: 1fr; }');
    expect(onboarding.match(/class="ob-dl-icon-wrap"/g)).toHaveLength(4);
    expect(onboarding).toContain('data-linux-recommended-download class="ob-dl-card"');
    expect(onboarding).toContain('class="ob-enf-head"');
    expect(onboarding).toContain("'claude.title':'Need Help?'");
    expect(onboarding).toContain("'claude.fab':'Need Help?'");
    expect(onboarding).toContain('<div class="cp-title" id="cpTitle">Need Help?</div>');
    expect(onboarding).not.toContain("'claude.fab':'Ask Claude'");
  });

  test('the fictional demo alert queue is populated from its seeded review fixtures', () => {
    expect(app).toContain("id:'demo-credential-review'");
    expect(app).toContain("id:'demo-shadow-apps'");
    expect(app).toContain("id:'demo-high-risk-identities'");
    expect(app).toContain("id:'demo-break-glass'");
    expect(app).toContain("sub:tr('d.remaining.alerts.demo_dataset')");
    expect(appCopy).toContain('30-day Meridian dataset');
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
	expect(workspaceBootstrap).toContain("window.location.assign(BypassLocale.localize('/app?tenant=meridian&demo=1&view=compliance', getLang()))");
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
    expect(appCopy).toContain('Search reason, role, model, rule…');
    expect(app).toContain('search:evFilter.search');
    expect(app).toContain("<span>${esc(tr('d.event.reason_source'))}</span>");
    expect(appCopy).toContain('"d.event.reason_source": "Reason / source"');
    expect(app).not.toContain('Search prompts, users…');
    expect(api).toContain("if (search)  params.set('search', search)");
  });

  test('reset controls send session-scoped requests and never claim a failed reset succeeded', () => {
    expect(api).toContain('JSON.stringify({ session_id: DEMO_SESSION_ID })');
    expect(workspaceBootstrap).toContain('JSON.stringify({ session_id: demoSessionId })');
    expect(workspaceBootstrap).toContain('if (!response.ok) throw new Error');
    expect(workspaceBootstrap).not.toContain('.finally(() => window.location.reload())');
    expect(app).toContain("confirm(tr('d.demo.reset.confirm'))");
    expect(appCopy).toContain('Reset demo session');
    expect(app).not.toContain('Reset all demo data?');
  });

  test('landing hero and mobile navigation keep presentation typography in bounds', () => {
    // Redesign landing uses the shared design system stylesheet + a mobile nav toggle.
    expect(landing).toContain('/assets/styles.css');
    expect(landing).toContain('class="nav-toggle"');
    expect(landing).not.toContain('.lt-hero h1{\n  font-family:var(--font-display);font-weight:700;letter-spacing:-');
  });

  test('landing conversion paths and proof copy match the scripted build', () => {
    expect(landing.match(/href="\/get-started"/g)?.length).toBeGreaterThanOrEqual(3);
    expect(landing).not.toContain('/login?signup=1');
    expect(landing).not.toMatch(/free (account|trial)/i);
    expect(landing).not.toMatch(/>\s*100%\s*<\/span>|permanent record|tamper-proof|less than 2 milliseconds|0\.002 s|no delay your customers|fraction of a second/i);
    expect(landing).toContain('tamper-evident audit chain');
    expect(landing).toContain('signed evidence of every decision');
  });
});

// Visual + structural consistency pass: one shared page-header component, one
// canonical side-panel family, and a 4-level button system applied everywhere.
// These are static structural contracts (the repo's presentation-coverage idiom)
// standing in for pixel snapshots — they fail the moment a screen or panel drifts
// off the shared components.
describe('page header / side panel / button consistency contracts', () => {
  test('the shared pageHead() helper exists with title, description, deep-link, meta, and actions slots', () => {
    expect(app).toContain("function pageHead({title, desc = '', deepLink = '', meta = '', actions = ''}) {");
    // Structure: title lives in an h1 inside .ph-main; actions and meta are optional rows.
    expect(app).toContain('<div class="page-head"><div class="ph-main"><h1>');
    expect(app).toContain('<div class="ph-actions">');
    expect(app).toContain('<div class="ph-meta">');
    // Header CSS anchors the shared type scale (h1 @ 24px) and the meta mono row.
    expect(app).toMatch(/\.page-head h1\{[^}]*font-size:24px/);
    expect(app).toMatch(/\.ph-meta\{[^}]*font-family:var\(--mono\)/);
  });

  test('every admin screen renders through pageHead() — no bespoke or missing headers', () => {
    // Each of the 14 admin views must route its header through the shared helper.
    for (const call of [
      "pageHead({title:t('d.crumb.overview')",   // overview
      "pageHead({title:t('d.crumb.alerts')",      // alerts
      "pageHead({title:t('d.crumb.activity')",    // activity
      "pageHead({title:t('d.crumb.compliance')",  // compliance
      "pageHead({title:t('d.crumb.chain')",       // audit chain
      "pageHead({title:t('d.side.apps')",         // applications (+ .ph-meta counts)
      "title:t('d.rk.title')",                    // rules (+ version/revision meta)
      "pageHead({title:tr('d.pol.hdr')",          // policies
      "pageHead({title:t('d.fd.title')",          // fleet devices
      "pageHead({title:t('d.dev.title')",         // device config (formerly policy lifecycle)
    ]) {
      expect(app, call).toContain(call);
    }
    expect(app).toContain('pageHead({title:t(\'d.guard'); // guardrails
    // Subtitle keys for the previously-headerless screens exist in EN and RU.
    for (const k of ['d.hd.overview.sub', 'd.hd.alerts.sub', 'd.hd.activity.sub', 'd.hd.compliance.sub', 'd.hd.chain.sub']) {
      expect(app.match(new RegExp(`'${k.replace(/\./g, '\\.')}':`, 'g'))?.length, k).toBeGreaterThanOrEqual(2);
    }
  });

  test('side panels share one wider 760px canonical family (wcSheet, #drawer, .dst-drawer) driven by --wc-sheet-w', () => {
    // All three panel primitives resolve their width from the same CSS variable.
    expect(app).toMatch(/\.drawer\{[^}]*width:var\(--wc-sheet-w,min\(760px,94vw\)\)/);
    expect(app).toMatch(/\.dst-drawer\{[^}]*width:var\(--wc-sheet-w,min\(760px,94vw\)\)/);
    expect(app).toMatch(/\.wc-sheet\{[^}]*width:var\(--wc-sheet-w,min\(760px,94vw\)\)/);
    // All three collapse to full width on mobile.
    expect(app).toMatch(/\.drawer\{width:100vw;\}/);
    expect(app).toContain('.dst-drawer{width:100vw;}');
  });

  test('the canonical sheet is resizable and remembers its width', () => {
    expect(app).toContain("wcAttachResizablePanel(document.getElementById('wcSheet'),'wc-sheet-resize')");
    expect(app).toContain("wcAttachResizablePanel(document.getElementById('drawer'),'drawer-resize')");
    expect(app).toContain("localStorage.setItem(storageKey,String(width))");
    expect(app).toContain("localStorage.getItem(storageKey)");
    expect(app).toMatch(/\.wc-sheet-resize\{[^}]*cursor:ew-resize/);
    expect(app).toContain("['ArrowLeft','ArrowRight','Home'].includes(e.key)");
  });

  test('panel accessibility (focus-trap, Esc-to-close, scrim, focus restore) is preserved on migration', () => {
    expect(app).toContain('function trapModalFocus(event, modal)');
    // #drawer closes on scrim click; the shared modal handler covers #wcSheet
    // alongside the other dialogs and restores the control that opened it.
    expect(app).toContain('id="drawerBg" onclick="closeDrawer()"');
    expect(app).toContain("const wcSheetDialog = document.getElementById('wcSheet')?.classList.contains('open')");
    expect(app).toContain('if (wcSheetDialog) wcCloseSheet();');
    expect(app).toContain('if(wcSheetReturnFocus?.isConnected) wcSheetReturnFocus.focus({preventScroll:true});');
    expect(app).toContain("Boolean(document.getElementById('wcSheet')?.classList.contains('open'))");
  });

  test('the named governed panels open through the shared family, not ad-hoc markup', () => {
    // Applications service sheet + merged in-sheet config (no second sub-panel).
    expect(app).toContain('function wcAppsSheet(id)');
    expect(app).toContain('<div id="wcAppCfgBox"></div>');
    expect(app).toContain("wcSheet({title:a.name||wcAppName(a.domain)");
    // Guardrails category cards + rule detail/editor ride #drawer's openDrawerShell.
    expect(app).toContain('function openDrawerShell(initialFocus = null)');
    expect(app).toContain('function wcGuardPaint()');
  });

  test('the 4-level button system (primary / secondary / tertiary / danger) uses 40px height and 9px radius', () => {
    expect(app).toContain('.btn{font-size:13px;font-weight:500;min-height:40px;padding:0 14px;border-radius:9px;');
    expect(app).toContain('.btn.sm{min-height:34px;');
    expect(app).toMatch(/\.btn\.primary,\.btn\.accent\{background:#e8391f/);
    expect(app).toMatch(/\.btn\.tertiary\{[^}]*background:transparent/);
    expect(app).toMatch(/\.btn\.danger\{color:var\(--danger-fg\)/);
    // Focus-visible outline for keyboard users.
    expect(app).toContain('.btn:focus-visible');
  });

  test('the Applications screen can add an application — the header button opens a real create form, not a stub toast', () => {
    // The "Add service" header button is wired to the real opener.
    expect(app).toContain("const addBtn=root.querySelector('#wcAddSvc'); if(addBtn) addBtn.onclick=wcAppsAddService;");
    // wcAppsAddService opens a governed create form in the canonical sheet and
    // persists through the real backend (createAdminTool), then reloads the list.
    expect(app).toContain('async function wcAppsAddService(){');
    // Category is derived from the Policy choice, not a separate control.
    expect(app).toContain("const category=S.intent==='allow'?'sanctioned':(S.intent==='block'?'blocked':'unsanctioned');");
    expect(app).toContain('createAdminTool({domain,name,category})');
    expect(app).not.toContain('id="wcAddCategory"');
    expect(app).toContain('wcSheet({title:t(\'d.apps.addsvc\'),body,foot:[cancel,add]})');
    // Creation asks only for identity and initial policy. Team-wide access,
    // model, and budget changes happen after the application exists.
    expect(app).toContain('<form id="wcAddForm" novalidate>');
    expect(app).toContain("t('d.apps.identity')");
    expect(app).toContain("t('d.apps.initial_policy')");
    expect(app).toContain('id="wcAddIntent"');
    expect(app).not.toContain('id="wcAddTeam"');
    expect(app).not.toContain('id="wcAddTok"');
    expect(app).not.toContain('id="wcAddEnd"');
    expect(app).toContain('id="wcAppCfgGrant"');
    expect(app).toContain('grant.checked?set.add(appTool):set.delete(appTool)');
    expect(app).toContain('tools_allow:w.tools_allow');
    // The action is labelled "Add application", not "Add service".
    expect(app).toContain("'d.apps.addsvc':'Add application'");
    expect(app).toContain("'d.apps.addsvc':'Добавить приложение'");
    // A non-default initial policy is staged into the review/publish bar.
    expect(app).toContain('normalizedToolDomain(a.domain)===domain');
    expect(app).toContain('wcAppsSet(policyApp.id,S.intent,false)');
    // Regression guard: the old dead stub toast must never come back.
    expect(app).not.toContain('real add flow lives in the policy editor');
    expect(app).not.toContain("showToast('Add a service from the Applications inventory (Rules & policies)')");
  });

  test('Russian compliance copy is complete and Russian frameworks use compact stable control IDs', () => {
    for (const key of ['d.comp.readiness','d.comp.controls','d.comp.col.id','d.comp.col.evidence','d.comp.status.satisfied','d.comp.drawer.sources']) {
      expect(app.match(new RegExp(`'${key.replace(/\./g, '\\.')}':`, 'g'))?.length, key).toBeGreaterThanOrEqual(2);
    }
    for (const id of ['AI-ETH-01','AI-ETH-02','AI-ETH-03','AI-ETH-04','AI-ETH-05']) expect(aiEthics).toContain(`id: ${id}`);
    for (const id of ['243-FZ-01','243-FZ-02','243-FZ-03','243-FZ-04','243-FZ-05']) expect(fz243).toContain(`id: ${id}`);
    expect(aiEthics).not.toContain('id: Прозрачность');
    expect(fz243).not.toContain('id: Прозрачность');
  });

  test('the public demo ships populated, clearly labelled compliance sample data without a database', () => {
    expect(app).toContain('const WC_DEMO_COMPLIANCE_BLUEPRINTS=Object.freeze({');
    for (const framework of ['soc2','hipaa','gdpr','pcidss','iso27001','152fz','243fz','aiethics']) {
      expect(app, framework).toMatch(new RegExp(`(?:^|\\n)  ['"]?${framework}['"]?:\\[`));
    }
    expect(app).toContain("if(!isRealOrg){\n    const data=wcDemoComplianceData();");
    expect(app).toContain('data-demo-compliance');
    expect(app).toContain("'d.comp.sample_badge':'Sample data'");
    expect(app).toContain("'d.comp.sample_source':'Generated examples for this demo workspace — not compliance evidence.'");
    expect(app).not.toContain('data-compliance-unavailable');
    expect(app).not.toContain('Compliance evidence needs the demo database');
  });

  test('Bypass sheets use a brand primary (not dark ink) and reserve the dark treatment for read-only Done', () => {
    // The primary inside .wc/.wc-sheet is the brand accent, not the near-black ink.
    expect(app).toContain('.wc .btn.primary,.wc-sheet .btn.primary,.wc .btn.accent,.wc-sheet .btn.accent{background:var(--accent);color:var(--accent-on);border-color:var(--accent);}');
    // The dark full-width treatment is reserved for the read-only close (.btn.done).
    expect(app).toContain('.btn.done,.wc .btn.done,.wc-sheet .btn.done{background:var(--ink);color:var(--surface);border-color:var(--ink);');
    // The Applications detail sheet closes with the dark Done button.
    expect(app).toContain("wcMkBtn('Done','done',wcCloseSheet)");
  });
});

// Guardrails refocus: owns safety OUTCOMES, does not reproduce Rules/Policies/
// Applications, and only exposes engine-backed capability (never faked).
describe('guardrails refocus contracts', () => {
  test('the screen is four outcome-focused sections, not the old accordion of duplicated tables', () => {
    for (const fn of ['function wcGuardPosture(', 'function wcGuardSensitive(', 'function wcGuardTopics(', 'function wcGuardCoverage(']) {
      expect(app, fn).toContain(fn);
    }
    // The 50-row managed-rules table and the fake PII label chips are gone.
    expect(app).not.toContain("GUARD_PII_TYPES=['email','phone','name','payment','account','govid']");
    expect(app).not.toContain('function wcGuardBody(');
    expect(app).not.toContain('mr.slice(0,50)');
    expect(app).not.toContain("g-mrow g-mhead");
    // The real built-in detectors are surfaced, not the six presentational labels.
    expect(app).toContain('const GUARD_PII_BUILTIN=');
    expect(app).toMatch(/GUARD_PII_BUILTIN[\s\S]*'d\.g2\.pii\.ssn'/);
  });

  test('protection coverage is derived from managed rules with one link to technical rules', () => {
    expect(app).toContain('const GUARD_OUTCOMES=');
    expect(app).toContain('function guardOutcomeStats(');
    // Five outcomes: prompt attacks, leakage, harmful, exfiltration, obfuscation.
    for (const cats of ["cats:['PI','PE','RP','RM']", "cats:['PII']", "cats:['JI']", "cats:['ED','COMBO']", "cats:['OM']"]) {
      expect(app, cats).toContain(cats);
    }
    expect(app).toContain("d.g2.cov.viewrules"); // the single "View technical rules" link
  });

  test('detector-level detail lives on the Rules screen, not duplicated into Guardrails coverage', () => {
    // Guardrails coverage stays a compact summary…
    expect(app).toContain('g2-covrow static');
    expect(app).not.toContain('data-gract=');
    expect(app).not.toContain('G.rstage');
    // …while every Rules group explains what it protects in plain language and
    // every rule row shows its description (no black box).
    expect(app).toContain('function ruleGroupDesc(c)');
    expect(app).toContain('<span class="gdesc">${esc(ruleGroupDesc(cat))}</span>');
    expect(app).toContain('<span class="rdesc">${esc(rule.description||rule.detection||\'\')}</span>');
    for (const k of ['d.rk.g.pi', 'd.rk.g.pii', 'd.rk.g.combo', 'd.rk.g.custom']) {
      expect(app.match(new RegExp(`'${k.replace(/\./g, '\\.')}':`, 'g'))?.length, k).toBeGreaterThanOrEqual(2);
    }
  });

  test('every rule detail exposes its signal decomposition (sub-rules), combos labeled as all-together', () => {
    expect(app).toContain('function ruleSignalsMarkup(rule)');
    expect(app).toContain("${ruleSignalsMarkup(rule)}");
    expect(app).toContain("tr(combo?'d.rk.m.sig.all':'d.rk.m.sig.any')");
    for (const k of ['d.rk.m.sig.any', 'd.rk.m.sig.all']) {
      expect(app.match(new RegExp(`'${k.replace(/\./g, '\\.')}':`, 'g'))?.length, k).toBeGreaterThanOrEqual(2);
    }
  });

  test('built-in card detection covers major brands, mirrored in the tester preview', () => {
    // Guardrails tester preview matches the gateway pack: Visa, Mastercard
    // (incl. 2-series), Amex, and Discover — not only Visa-like numbers.
    expect(app).toContain('credit_card:/\\b(?:4\\d{3}(?:[ -]?\\d{4}){3}|5[1-5]\\d{2}');
    expect(app).toContain("'d.g2.pii.card':'Payment card number'");
  });

  test('guardrails sections are collapsible; Sensitive data and Topics start collapsed', () => {
    expect(app).toContain('window.wcGuardSecToggle=');
    expect(app).toContain("secOpen:prev.secOpen||new Set(['post','cov'])");
    // Section header actions (New topic / New definition) do not toggle collapse.
    expect(app).toContain('onclick="event.stopPropagation()"');
  });

  test('custom topics + sensitive-data are real governed keyword detectors, assignable to many teams', () => {
    expect(app).toContain('window.wcGuardTopicEditor=');
    expect(app).toContain("window.wcGuardSensEditor=(ruleId)=>wcGuardTopicEditor(ruleId,'sens')");
    // Created through the governed Rules API (preview → create), with teams on
    // conditions.roles (one rule → many teams) — not per-team duplication.
    expect(app).toContain('previewTenantRuleWrite(req)');
    expect(app).toMatch(/wcGuardTopicSave[\s\S]*createTenantRule\(commit/);
    expect(app).toContain('roles:TE.teams.slice()');
    // Lifecycle: monitor activates; high-impact block is submitted for approval.
    expect(app).toContain("const needsApproval = TE.status==='enforce' && TE.action==='block';");
    expect(app).toContain("operation:'submit'");
    expect(app).toContain('window.wcGuardRuleTransition=');
    // Sensitive-data uses the four engine data types.
    expect(app).toContain('const GUARD_DATA_TYPES=');
  });

  test('every custom item has an inline tester matching the runtime; unsupported controls are labeled', () => {
    expect(app).toContain('function wcGuardTesterRun(');
    expect(app).toContain('const GUARD_DT_PATTERNS='); // data-type preview patterns
    // Never-fake: semantic/regex/threshold/redaction-format labeled unavailable.
    for (const k of ["'d.g2.f.unavail'", "'d.g2.f.sensunavail'", "'d.g2.semantic.managed'", "'d.g2.sens.unavail'"]) {
      expect(app, k).toContain(k);
    }
  });

  test('the Related-controls widget is gone; interventions come from stats', () => {
    // Guardrails no longer carries the link-only Related-controls widget.
    expect(app).not.toContain('wcGuardRelated');
    expect(app).not.toContain("'d.g2.rel'");
    // Safety posture reads recent interventions from the dashboard stats API.
    expect(app).toContain('getDashboardStats()');
    expect(app).toContain("d.g2.post.interv");
  });
});

// Bulk selection on the Rules screen is opt-in, never on by default.
describe('rules bulk-select mode contracts', () => {
  test('the Select-visible toolbar and checkboxes appear only in select mode', () => {
    expect(app).toContain('let policyRuleSelectMode = false;');
    expect(app).toContain('window.wcRuleSelectMode = (on) =>');
    expect(app).toContain('${policy.can_manage&&policyRuleSelectMode?`<div class="rl-selrow">');
    // Desktop reflows between a 7-column view grid and an 8-column select grid,
    // so hiding the checkbox never shifts the remaining cells.
    expect(app).toContain('.rsk-rules .rlr{grid-template-columns:minmax(280px,1fr) 156px 86px 70px 110px 156px 18px;');
    expect(app).toContain('.rsk-rules.selecting .rlr{grid-template-columns:28px minmax(280px,1fr) 156px 86px 70px 110px 156px 18px;}');
    expect(app).toContain('.rsk-rules.selecting .dt-head:not(.dt-pol){grid-template-columns:28px minmax(280px,1fr) 156px 86px 70px 110px 156px 18px;}');
    expect(app).toContain('.rsk-rules.selecting .rchk{display:grid;grid-area:auto;}');
    expect(app).toContain('if(!policyRuleSelectMode&&policyRuleSelection.size){ policyRuleSelectMode=true;');
    expect(app).toContain('if(policyRuleSelectMode||policyRuleSelection.size){ wcRuleSelToggle(id); return; }');
    // Leaving the screen exits select mode and clears the selection.
    expect(app).toContain("if (currentView === 'rules' && view !== 'rules') { policyRuleSelectMode = false; policyRuleSelection.clear(); }");
  });
});

// Policies expose scope (who they apply to) + inheritance — the create wizard
// builds an ABAC `when` predicate and the index shows it.
describe('policy scope + inheritance contracts', () => {
  test('the create wizard scopes a policy to directory groups and inheritance', () => {
    // Applies-to is group-based (inherits the real AD groups), not invented attrs.
    expect(app).toContain('function wcPolWhenFromGroups(sams)');
    expect(app).toContain('identity.attributes.group == "');
    expect(app).toContain('function wcPolGroupsFromWhen(when)');
    expect(app).toContain('const when=wcPolWhenFromGroups(NP.groups);');
    expect(app).toContain('createAdminRole({name:nm, extends:NP.extends, when,');
    // Group picker is populated from the AD_GROUPS directory.
    expect(app).toContain('const remaining=AD_GROUPS.filter(g=>!(NP.groups||[]).includes(g.sam));');
  });
  test('the Policies index shows applies-to scope + inherits-from per policy', () => {
    expect(app).toContain('function wcPolScopeSummary(when)');
    expect(app).toContain("wcPolScopeSummary(r.when)");
    expect(app).toContain('class="pbadge scope"');
    expect(app).toContain('class="pbadge base"');
    // wcNormRole carries extends + when through.
    expect(app).toContain("extends:a(r.extends), when:String(r.when||'')");
  });
});
