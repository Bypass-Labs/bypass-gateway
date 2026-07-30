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
    const i = app.indexOf('async function submitAdd()');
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
    // guided save, scope save, rename, code apply — each skips updateAdminRole.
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
    for (const key of ["'d.demo.saved':", "'d.comp.rf.title':", "'d.comp.rf.note':"]) {
      expect(app.split(key).length - 1).toBe(2);
    }
    expect(app).toContain("'d.demo.saved':'Saved locally — demo changes stay in this browser'");
    expect(app).toContain("'d.demo.saved':'Сохранено локально — изменения демо остаются в этом браузере'");
    expect(app).toContain("'d.demo.local':'Demo workspace — changes are stored locally in this browser.'");
    expect(app).toContain("'d.demo.local':'Демо-режим — изменения сохраняются локально в этом браузере.'");
  });
});

describe('Feature D — RU compliance frameworks section', () => {
  test('renders only in the RU locale, after the controls table', () => {
    expect(app).toContain("${currentLang==='ru'?wcCompRuFrameworks():''}");
    const paint = app.slice(app.indexOf('function wcCompPaint()'), app.indexOf('function wcCompCtrlSheet('));
    expect(paint.indexOf('<div class="ctrl-shell">')).toBeLessThan(paint.indexOf("wcCompRuFrameworks()"));
  });

  test('the widget lists all six frameworks, marked informational', () => {
    const esc = s => String(s);
    const t = k => ({ 'd.comp.rf.title':'Регулирование ИИ и данных в РФ', 'd.comp.rf.note':'Справочно — без оценки готовности' }[k] || k);
    const wcCompRuFrameworks = new Function('esc', 't', 'return (' + fnSource('wcCompRuFrameworks') + ')')(esc, t);
    const html = wcCompRuFrameworks();
    expect(html).toContain('Регулирование ИИ и данных в РФ');
    expect(html).toContain('Справочно — без оценки готовности');
    expect(html).toContain('152-ФЗ «О персональных данных»');
    expect(html).toContain('243-ФЗ «О поддержке развития технологий ИИ»');
    expect(html).toContain('149-ФЗ «Об информации, информационных технологиях и о защите информации»');
    expect(html).toContain('Указ Президента № 490');
    expect(html).toContain('258-ФЗ «Об экспериментальных правовых режимах»');
    expect(html).toContain('Кодекс этики в сфере ИИ (2021)');
    // Informational only: no fake evidence counts or readiness status.
    expect(html).not.toContain('matches');
    expect(html).not.toContain('Satisfied');
  });
});
