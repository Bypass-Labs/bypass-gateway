import { readFileSync } from 'node:fs';
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest';

const app = readFileSync(new URL('../app.html', import.meta.url), 'utf8');

// Extract a top-level `function name(...) {...}` definition from app.html (the
// helpers under test are not exported). Two flavours: multi-line bodies end at
// the first `\n}` (same convention as policy-scope.spec.js); the storage
// one-liners are matched to end-of-line instead.
function fnSource(name) {
  const re = new RegExp('function ' + name + '\\([^)]*\\)\\{[\\s\\S]*?\\n\\}');
  const m = re.exec(app);
  if (!m) throw new Error('function not found in app.html: ' + name);
  return m[0];
}
function lineFnSource(name) {
  const m = new RegExp('function ' + name + '\\([^\\n]*').exec(app);
  if (!m) throw new Error('single-line function not found in app.html: ' + name);
  return m[0];
}

function memoryStorage(entries = {}) {
  const values = new Map(Object.entries(entries));
  return {
    getItem: vi.fn(key => values.get(key) ?? null),
    setItem: vi.fn((key, value) => values.set(key, String(value))),
    removeItem: vi.fn(key => values.delete(key)),
  };
}

beforeEach(() => {
  vi.stubGlobal('localStorage', memoryStorage());
});

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe('demo-mode local writes gate (wcLocalWrites)', () => {
  // The gate needs BOTH a demo workspace (!isRealOrg) AND a view-only server
  // role — a real read-only role in a provisioned account keeps the old UX.
  const wcLocalWritesOf = isRealOrg => new Function('isRealOrg', 'return (' + lineFnSource('wcLocalWrites') + ')')(isRealOrg);

  test('true only in a demo workspace with a view-only role', () => {
    expect(wcLocalWritesOf(false)(false)).toBe(true);   // demo + view-only → local writes
    expect(wcLocalWritesOf(false)(true)).toBe(false);   // demo + manageable → server writes
    expect(wcLocalWritesOf(true)(false)).toBe(false);   // real read-only role → stays view-only
    expect(wcLocalWritesOf(true)(true)).toBe(false);    // real manageable → server writes
  });

  test('the gate expression is used at the apps/policies/guardrails/rules seams', () => {
    // Applications: read-only UI gate + staging/publish seam.
    expect(app).toContain('const demoLocal = wcLocalWrites(P.can_manage);');
    expect(app).toContain('if(P.can_manage===false&&!wcLocalWrites(P.can_manage)) return;');
    // Policies: create + save seams.
    expect(app).toContain('if(wcLocalWrites(wcState.pol&&wcState.pol.canManage)){');
    expect(app).toContain('if(wcLocalWrites(P.canManage)){');
    // Guardrails: topic editor + save seam.
    expect(app).toContain('if(!G||(!G.canManage&&!wcLocalWrites(G.canManage))) return;');
    // Rules: staging seam (view-only toast skipped in demo).
    expect(app).toContain("if(currentPolicyHead?.can_manage!==true && !wcLocalWrites(currentPolicyHead&&currentPolicyHead.can_manage===true)){ showToast(tr('d.rk.sel.viewonly')); return; }");
  });
});

describe('localStorage overlay stores', () => {
  test('all five per-tenant keys follow the wc-rulegroups naming pattern', () => {
    for (const key of ['wc-apps-staged-', 'wc-pol-added-', 'wc-pol-overrides-', 'wc-guard-rules-', 'wc-rules-staged-']) {
      expect(app).toContain(`'${key}'+(typeof TENANT!=='undefined'?TENANT:'')`);
    }
  });

  test('wcLocalRead/wcLocalWrite round-trip JSON and fall back safely', () => {
    const read = new Function('return (' + lineFnSource('wcLocalRead') + ')')();
    const write = new Function('return (' + lineFnSource('wcLocalWrite') + ')')();
    write('wc-apps-staged-meridian', { revision:7, staged:{ chatgpt:'block' }, added:[{ id:'x.ai' }] });
    expect(read('wc-apps-staged-meridian', null)).toEqual({ revision:7, staged:{ chatgpt:'block' }, added:[{ id:'x.ai' }] });
    expect(read('wc-missing', { fallback:true })).toEqual({ fallback:true });
    localStorage.setItem('wc-broken', '{not json');
    expect(read('wc-broken', 'fb')).toBe('fb');
  });
});

describe('Feature A — Applications local writes', () => {
  test('the overlay loads only when its revision matches the server revision', () => {
    expect(app).toContain('if(ov&&ov.revision===policy.revision){');
    expect(app).toContain('wcState.apps.staged=Object.assign({},ov.staged);');
    // Locally-added services merge into the application list before paint.
    expect(app).toContain('policy.applications=[...(policy.applications||[]),...extra];');
    // A revision change drops the stored overlay (same semantics as staged edits).
    expect(app).toContain('} else if(ov) wcLocalRemove(WC_APPS_STAGED_KEY);');
  });

  test('submitAdd skips createAdminTool in demo and appends a synthetic application', () => {
    const i = app.indexOf('async function submitAdd(event)');
    const j = app.indexOf('createAdminTool(', i);
    expect(i).toBeGreaterThan(-1);
    expect(j).toBeGreaterThan(i);
    const demoBranch = app.slice(i, j);
    // The demo branch sits BEFORE the API call and returns, so the mutating
    // API is never reached in a demo workspace.
    expect(demoBranch).toContain('if(P&&wcLocalWrites(P.can_manage)){');
    expect(demoBranch).toContain("const app={id:domain, domain, name, category, intent:'inherit', effective_state:'allow', aliases:[]};");
    expect(demoBranch).toContain('wcAppsLocalPersist();');
    expect(demoBranch).toContain("showToast(t('d.demo.saved'));");
    expect(demoBranch).toContain('return;');
  });

  test('publish in demo skips the preview/publish APIs and keeps the staged overlay', () => {
    const i = app.indexOf('async function wcAppsReview()');
    const j = app.indexOf('previewTenantApplicationPolicy(', i);
    expect(i).toBeGreaterThan(-1);
    expect(j).toBeGreaterThan(i);
    const seg = app.slice(i, j);
    expect(seg).toContain('if(wcLocalWrites(P.can_manage)){');
    expect(seg).toContain('wcAppsLocalPersist(); showToast(t(\'d.demo.saved\')); return;');
  });

  test('demo swaps the view-only banner for the local hint; real read-only keeps it', () => {
    expect(app).toContain("t(demoLocal?'d.demo.local':'d.apps.viewonly')");
    expect(app).toContain('id="wcAppsReadOnly"');
  });
});

describe('Feature B — Policies local writes', () => {
  test('wcPolNewSubmit skips createAdminRole in demo and stores a normalized role', () => {
    const i = app.indexOf('window.wcPolNewSubmit=');
    const j = app.indexOf('createAdminRole(', i);
    expect(i).toBeGreaterThan(-1);
    expect(j).toBeGreaterThan(i);
    const demoBranch = app.slice(i, j);
    expect(demoBranch).toContain('if(wcLocalWrites(wcState.pol&&wcState.pol.canManage)){');
    // Normalized exactly like a server DTO (same defaults as the create call).
    expect(demoBranch).toContain("wcNormRole({name:nm, extends:NP.extends, when, mode:'monitor', pii_policy:'redact'})");
    expect(demoBranch).toContain('wcPolAddedLoad().filter(r=>r.name!==nm)');
  });

  test('locally-added roles merge and local overrides re-apply after roles load', () => {
    expect(app).toContain('wcPolAddedLoad().forEach(a=>{ if(!roles.some(r=>r.name===a.name)) roles.push(a); });');
    expect(app).toContain('if(ov&&typeof ov===\'object\') roles.forEach((r,i)=>{ if(ov[r.name]) roles[i]=wcNormRole(ov[r.name]); });');
  });

  test('all four edit saves have a demo branch persisting via wcPolLocalPatch', () => {
    // guided save, scope save, rename, code apply — each skips the server write.
    expect(app).toContain('if(wcLocalWrites(wcState.pol.canManage)){ wcPolLocalPatch(W.name, {display_name:nm});');
    expect(app).toContain('if(wcLocalWrites(wcState.pol.canManage)){ wcPolLocalPatch(W.name, patch);');
    const save = app.slice(app.indexOf('async function wcPolSave()'), app.indexOf('async function wcPolScopeSave()'));
    expect(save).toContain('wcPolLocalPatch(W.name, W);');
    const scope = app.slice(app.indexOf('async function wcPolScopeSave()'), app.indexOf('function wcPolRename()'));
    expect(scope).toContain('wcPolLocalPatch(W.name, {when});');
  });

  test('the ＋ Policy action shows in demo (but stays hidden for real read-only roles)', () => {
    expect(app).toContain("actions:(P.canManage||wcLocalWrites(P.canManage))?`<button class=\"btn primary\" id=\"wcPolNew\">");
  });
});

describe('Feature C — Guardrails + Rules local writes', () => {
  test('wcGuardTopicSave skips preview/create/update APIs in demo', () => {
    const i = app.indexOf('window.wcGuardTopicSave=');
    const j = app.indexOf('previewTenantRuleWrite(', i);
    expect(i).toBeGreaterThan(-1);
    expect(j).toBeGreaterThan(i);
    const demoBranch = app.slice(i, j);
    expect(demoBranch).toContain('if(wcLocalWrites(G.canManage)){');
    expect(demoBranch).toContain("source:'manual'");
    expect(demoBranch).toContain('conditions:base.conditions');
    expect(demoBranch).toContain("status:TE.status==='enforce'?'active':'draft'");
    expect(demoBranch).toContain('wcLocalWrite(WC_GUARD_RULES_KEY, list);');
  });

  test('local guard rules merge into wcGuardCustomRules and shadow server rules by id', () => {
    expect(app).toContain('const shadow=new Set(local.map(r=>r.id)); return [...(G.rules||[]).filter(r=>!shadow.has(r.id)), ...local].filter(');
  });

  test('lifecycle transitions for local rules stay client-side', () => {
    const i = app.indexOf('window.wcGuardRuleTransition=');
    const j = app.indexOf('previewTenantRuleTransition(', i);
    const seg = app.slice(i, j);
    expect(seg).toContain("list.push({...rule, status:operation==='disable'?'disabled':'archived'});");
    expect(seg).toContain('wcLocalWrite(WC_GUARD_RULES_KEY, list);');
  });

  test('rule staging persists and reloads on view entry; publish skips the bulk APIs', () => {
    expect(app).toContain('function wcRulesLocalPersist(){ if(wcLocalWrites(currentPolicyHead&&currentPolicyHead.can_manage===true)) wcLocalWrite(WC_RULES_STAGED_KEY, Object.fromEntries(policyRuleStaged)); }');
    expect(app).toContain("policyRuleStaged=new Map(Object.entries(saved&&typeof saved==='object'?saved:{}).filter(([id])=>validIDs.has(id)));");
    const i = app.indexOf('window.wcRulePublishStaged=');
    const j = app.indexOf('previewTenantRuleBulk(', i);
    const seg = app.slice(i, j);
    expect(seg).toContain("if(wcLocalWrites(currentPolicyHead&&currentPolicyHead.can_manage===true)){ wcRulesLocalPersist(); showToast(t('d.demo.saved')); }");
  });

  test('rule creation stays server-gated in demo (out of scope)', () => {
    expect(app).toContain('if (!currentPolicyHead?.can_manage) return;');
  });
});

describe('"saved locally" copy exists in both i18n dicts', () => {
  test('toast + quiet hint keys appear exactly twice (EN and RU)', () => {
    // Counted keys (the count would collide with ternary usage for d.demo.local,
    // which is pinned by full entry strings below instead).
    for (const key of ["'d.demo.saved':"]) {
      expect(app.split(key).length - 1).toBe(2);
    }
    expect(app).toContain("'d.demo.saved':'Saved locally — demo changes stay in this browser'");
    expect(app).toContain("'d.demo.saved':'Сохранено локально — изменения демо остаются в этом браузере'");
    expect(app).toContain("'d.demo.local':'Demo workspace — changes are stored locally in this browser.'");
    expect(app).toContain("'d.demo.local':'Демо-режим — изменения сохраняются локально в этом браузере.'");
  });
});

describe('policy scope editor v2 (guided detail view)', () => {
  test('the "Applies to" strip has an Edit affordance and an inline editor', () => {
    expect(app).toContain('class="pol-scope"');
    expect(app).toContain('<button type="button" class="btn sm" id="wcPolScopeEdit"');
    // The editor expands inline under the strip: mode toggle, group/person
    // pickers, Except row, live preview, Save and Cancel.
    expect(app).toContain('id="wcPolScopeEditor"');
    expect(app).toContain('id="wcPolScopeMode"');
    expect(app).toContain('id="wcPolScopeGroupAdd"');
    expect(app).toContain('id="wcPolScopeSubAdd"');
    expect(app).toContain('id="wcPolScopeExceptAdd"');
    expect(app).toContain('id="wcPolScopeSave"');
    expect(app).toContain('id="wcPolScopeCancel"');
    // Chips come from the AD_GROUPS directory, preselected from the current `when`.
    expect(app).toContain('AD_GROUPS.filter(g=>!scope.groups.includes(g.sam))');
    expect(app).toContain("P.scope=wcPolScopeFromWhen(W.when)||{mode:'groups',groups:[],subs:[],exclude:[]};");
    // Cancel collapses the editor without persisting anything.
    expect(app).toContain('P.scopeEdit=false; P.scope=null; wcPolPaint();');
    // The live preview humanizes the predicate built from the editor state.
    expect(app).toContain('wcPolScopeSummary(wcPolWhenFromScope(scope))');
  });

  test('every new user-facing scope string exists in BOTH the EN and the RU dict', () => {
    for (const key of ['edit', 'hint', 'save', 'cancel', 'saved', 'savefail']) {
      expect(app.split(`'d.pol.scope.${key}':`).length - 1).toBe(2);
    }
    for (const key of ['mode.groups', 'mode.users', 'hintu', 'addperson', 'except', 'excepthint', 'agent', 'people']) {
      expect(app.split(`'d.pol.scope.${key}':`).length - 1).toBe(2);
    }
  });
});

describe('user/agent scope with exclusions (predicate builder)', () => {
  const wcPolWhenFromScope = new Function('return (' + fnSource('wcPolWhenFromScope') + ')')();
  const wcPolScopeFromWhen = new Function('return (' + fnSource('wcPolScopeFromWhen') + ')')();
  const wcPolAgentSlug = new Function('return (' + fnSource('wcPolAgentSlug') + ')')();

  test('wcPolWhenFromScope builds the documented predicate grammar', () => {
    // Groups-only stays byte-identical to the legacy wcPolWhenFromGroups format.
    expect(wcPolWhenFromScope({ mode:'groups', groups:['SG-AI-HR-PeopleOps','SG-AI-Finance'], subs:[], exclude:[] }))
      .toBe('identity.attributes.group == "SG-AI-HR-PeopleOps" || identity.attributes.group == "SG-AI-Finance"');
    // Subs-only: emails and agent slugs OR-join as identity.sub terms.
    expect(wcPolWhenFromScope({ mode:'users', groups:[], subs:['sarah.chen@corp.demo','fraud-triage-copilot'], exclude:[] }))
      .toBe('identity.sub == "sarah.chen@corp.demo" || identity.sub == "fraud-triage-copilot"');
    // Include + exclude: the include chain is parenthesized, exclusions &&-joined.
    expect(wcPolWhenFromScope({ mode:'users', groups:[], subs:['sarah.chen@corp.demo'], exclude:['d.kim@corp.demo'] }))
      .toBe('(identity.sub == "sarah.chen@corp.demo") && identity.sub != "d.kim@corp.demo"');
    expect(wcPolWhenFromScope({ mode:'groups', groups:['SG-AI-AllUsers'], subs:[], exclude:['d.kim@corp.demo','fraud-triage-copilot'] }))
      .toBe('(identity.attributes.group == "SG-AI-AllUsers") && identity.sub != "d.kim@corp.demo" && identity.sub != "fraud-triage-copilot"');
    // Exclude-only: no parens, just the &&-joined exclusion terms.
    expect(wcPolWhenFromScope({ mode:'groups', groups:[], subs:[], exclude:['d.kim@corp.demo'] }))
      .toBe('identity.sub != "d.kim@corp.demo"');
    // Empty include + empty exclude → "" (the backend clears the scope).
    expect(wcPolWhenFromScope({ mode:'groups', groups:[], subs:[], exclude:[] })).toBe('');
    expect(wcPolWhenFromScope(null)).toBe('');
  });

  test('wcPolScopeFromWhen round-trips every builder output', () => {
    const scopes = [
      { mode:'groups', groups:['SG-AI-HR-PeopleOps','SG-AI-Finance'], subs:[], exclude:[] },
      { mode:'users', groups:[], subs:['sarah.chen@corp.demo','fraud-triage-copilot'], exclude:[] },
      { mode:'users', groups:[], subs:['sarah.chen@corp.demo'], exclude:['d.kim@corp.demo'] },
      { mode:'groups', groups:['SG-AI-AllUsers'], subs:[], exclude:['d.kim@corp.demo','fraud-triage-copilot'] },
      { mode:'groups', groups:[], subs:[], exclude:['d.kim@corp.demo'] },
      { mode:'groups', groups:[], subs:[], exclude:[] },
      // The editor never mixes groups + subs, but a hand-written predicate can.
      { mode:'users', groups:['SG-AI-Support'], subs:['a.hassan@corp.demo'], exclude:['wire-review-bot'] },
    ];
    for (const scope of scopes) {
      expect(wcPolScopeFromWhen(wcPolWhenFromScope(scope))).toEqual(scope);
    }
  });

  test('foreign predicates parse as null; an empty `when` parses as an empty groups scope', () => {
    expect(wcPolScopeFromWhen('identity.attributes.department == "eng"')).toBeNull();
    // Mixed known + foreign terms are foreign too — nothing is silently dropped.
    expect(wcPolScopeFromWhen('identity.attributes.group == "SG-AI-Legal" && identity.attributes.department == "legal"')).toBeNull();
    expect(wcPolScopeFromWhen('')).toEqual({ mode:'groups', groups:[], subs:[], exclude:[] });
    expect(wcPolScopeFromWhen('   ')).toEqual({ mode:'groups', groups:[], subs:[], exclude:[] });
  });

  test('agent slugs are stable lowercase dash-separated identifiers', () => {
    expect(wcPolAgentSlug('Fraud Triage Copilot')).toBe('fraud-triage-copilot');
    expect(wcPolAgentSlug('SOC  Alert—Assistant!')).toBe('soc-alert-assistant');
    expect(wcPolAgentSlug('Wire Review Bot')).toBe('wire-review-bot');
  });
});

describe('governed scope save (preview → review → publish)', () => {
  test('the save builds `when` from the editor state and previews against the current revision', () => {
    const save = app.slice(app.indexOf('async function wcPolScopeSave()'), app.indexOf('function wcPolRename()'));
    expect(save).toContain('const when=wcPolWhenFromScope(P.scope);');
    // The preview binds the change to the console's current policy head.
    expect(save).toContain('const expectedRevision=Number(currentPolicyHead&&currentPolicyHead.revision)||0;');
    expect(save).toContain('prev=await previewTenantRoleScope({role:W.name, when, expected_revision:expectedRevision});');
    // The demo-local branch keeps the localStorage path and never previews.
    expect(save.indexOf('if(wcLocalWrites(P.canManage)){')).toBeLessThan(save.indexOf('previewTenantRoleScope('));
    expect(save).toContain('wcPolLocalPatch(W.name, {when});');
  });

  test('the review sheet humanizes before → after and the publish is preview-bound + idempotent', () => {
    const save = app.slice(app.indexOf('async function wcPolScopeSave()'), app.indexOf('function wcPolRename()'));
    expect(save).toContain('esc(wcPolScopeSummary(prev.before_when??W.when))');
    expect(save).toContain('esc(wcPolScopeSummary(prev.after_when??when))');
    expect(save).toContain('const key=createPolicyRequestKey();');
    expect(save).toContain('await publishTenantRoleScope({role:W.name, when, expected_revision:expectedRevision, preview_hash:prev.preview_hash, idempotency_key:key}, key);');
    // Success reloads the policies view; a 409 surfaces the console's conflict
    // idiom and reloads; other failures keep the sheet open with the toast idiom.
    expect(save).toContain("showToast(tr('d.pol.scope.saved')); wcPolicies();");
    expect(save).toContain("e.status===409");
    expect(save).toContain("tr('d.policy.scope.concurrent_change')");
    expect(save).toContain("showToast(tr('d.pol.scope.savefail')+' — '+(e&&e.message||tr('d.common.try_again')));");
  });

  test('the governed flow never direct-PATCHes the role with a when-only body', () => {
    expect(app).not.toContain('await updateAdminRole(W.name,{when})');
    // The Code view stays out of scope: `when` is not added to the JSON editor.
    expect(app).not.toContain('when:W.when');
  });

  test('api.js exposes the role-scope wrappers in the policyJSON idiom', () => {
    const api = readFileSync(new URL('../api.js', import.meta.url), 'utf8');
    expect(api).toContain("export const previewTenantRoleScope = body => policyJSON('/role-scope/preview', { method: 'POST', body });");
    expect(api).toContain("export const publishTenantRoleScope = (body, requestKey) => policyJSON('/role-scope', { method: 'PUT', body, requestKey });");
    // The console imports them next to the other policy wrappers.
    expect(app).toContain('previewTenantRoleScope, publishTenantRoleScope,');
  });
});

describe('RU compliance — real evidence-backed frameworks', () => {
  // The RU locale gets the Russian frameworks as first-class assessed checker
  // chips (computed by the compliance Reporter over the real audit chain) —
  // never as an informational list with fabricated readiness.
  test('RU frameworks join the checker list only in the RU locale', () => {
    const match = app.match(/function wcFrameworksForLanguage\(lang=currentLang\)\{\s*return (\[[^;]+\]);\s*\}/);
    expect(match).not.toBeNull();
    const frameworksFor = new Function('lang', `return ${match[1]};`);
    expect(frameworksFor('en')).toEqual(['soc2', 'hipaa', 'gdpr', 'pcidss', 'iso27001']);
    expect(frameworksFor('ru')).toEqual([
      'soc2', 'hipaa', 'gdpr', 'pcidss', 'iso27001', '152fz', '243fz', 'aiethics',
    ]);
    expect(app).toContain('const frameworks=wcFrameworksForLanguage();');
    expect(app).not.toContain("const WC_FRAMEWORKS=['soc2','hipaa','gdpr','pcidss','iso27001',...(currentLang==='ru'?");
  });

  test('FW_LABELS covers the three Russian frameworks (digit-prefixed keys quoted)', () => {
    expect(app).toContain("'152fz':'152-ФЗ'");
    expect(app).toContain("'243fz':'243-ФЗ'");
    expect(app).toContain("aiethics:'Кодекс этики ИИ'");
  });
});
