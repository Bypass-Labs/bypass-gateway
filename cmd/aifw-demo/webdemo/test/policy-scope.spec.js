import { readFileSync } from 'node:fs';
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest';

const app = readFileSync(new URL('../app.html', import.meta.url), 'utf8');

// Extract a top-level `function name(...) {...}` definition from app.html so the
// pure scope helpers can be exercised directly (they are not exported).
function extractFn(name) {
  const re = new RegExp('function ' + name + '\\([^)]*\\)\\{[\\s\\S]*?\\n\\}');
  const m = re.exec(app);
  if (!m) throw new Error('function not found in app.html: ' + name);
  return new Function('return (' + m[0] + ')')();
}

function memoryStorage(entries = {}) {
  const values = new Map(Object.entries(entries));
  return {
    getItem: vi.fn(key => values.get(key) ?? null),
    setItem: vi.fn((key, value) => values.set(key, String(value))),
    removeItem: vi.fn(key => values.delete(key)),
  };
}

function jsonResponse(body = {}, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type':'application/json' },
  });
}

beforeEach(() => {
  vi.resetModules();
  const location = { pathname:'/app', search:'?tenant=acme', hash:'', replace:vi.fn() };
  vi.stubGlobal('window', { location });
  vi.stubGlobal('location', location);
  vi.stubGlobal('localStorage', memoryStorage({ 'wcf-auth-token':'signed-token' }));
  vi.stubGlobal('sessionStorage', memoryStorage());
  vi.stubGlobal('crypto', { randomUUID:vi.fn(() => '00000000-0000-4000-8000-000000000042') });
});

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe('policy scope editing (guided detail view)', () => {
  test('an existing policy renders an edit affordance and an inline scope editor', () => {
    // The read-only "Applies to" strip stays, now with an Edit button.
    expect(app).toContain('class="pol-scope"');
    expect(app).toContain('<button type="button" class="btn sm" id="wcPolScopeEdit"');
    // The editor expands inline under the strip: group chips, add-group select,
    // Save and Cancel.
    expect(app).toContain('id="wcPolScopeEditor"');
    expect(app).toContain('id="wcPolScopeGroupAdd"');
    expect(app).toContain('id="wcPolScopeSave"');
    expect(app).toContain('id="wcPolScopeCancel"');
    // Chips come from the AD_GROUPS directory, preselected from the current `when`.
    // NOTE: the editor state migrated from `P.scopeGroups` (group sams only) to
    // `P.scope = {mode, groups, subs, exclude}` when the editor gained
    // user/agent scoping + exclusions — the pins below track the new shape.
    expect(app).toContain('AD_GROUPS.filter(g=>!scope.groups.includes(g.sam))');
    expect(app).toContain("P.scope=wcPolScopeFromWhen(W.when)||{mode:'groups',groups:[],subs:[],exclude:[]};");
    // Cancel collapses the editor without persisting anything.
    expect(app).toContain('P.scopeEdit=false; P.scope=null; wcPolPaint();');
  });

  test('the editor copy makes the empty selection mean "applies to everyone" (EN+RU)', () => {
    expect(app).toContain("'d.pol.scope.hint':'Choose the directory groups this policy applies to. With no groups selected it applies to all employees.'");
    expect(app).toContain("'d.pol.scope.hint':'Выберите группы каталога, к которым применяется политика. Если группы не выбраны, она применяется ко всем сотрудникам.'");
    // Every new user-facing string exists (each appears in both the EN and RU dicts).
    for (const key of ['edit', 'hint', 'save', 'cancel', 'saved', 'savefail']) {
      expect(app).toContain(`'d.pol.scope.${key}':`);
    }
    // The live preview humanizes the resulting predicate — an empty selection
    // renders the existing "All employees" state. The preview now builds the
    // predicate from the generalized `P.scope` state (groups/subs/exclude).
    expect(app).toContain('wcPolScopeSummary(wcPolWhenFromScope(scope))');
  });

  test('save sends a `when`-only patch built by wcPolWhenFromScope', () => {
    // The builder changed with the state shape (was wcPolWhenFromGroups(P.scopeGroups)).
    expect(app).toContain('const when=wcPolWhenFromScope(P.scope);');
    expect(app).toContain('await updateAdminRole(W.name,{when});');
    // Local state is updated so both the detail strip and the index list row
    // re-render with the new scope.
    expect(app).toContain('W.when=when;');
    // The Code view stays out of scope: `when` is not added to the JSON editor.
    expect(app).not.toContain('when:W.when');
  });

  test('an empty selection encodes as an empty `when` (everyone) and round-trips', () => {
    const wcPolWhenFromGroups = extractFn('wcPolWhenFromGroups');
    const wcPolGroupsFromWhen = extractFn('wcPolGroupsFromWhen');
    // Empty selection → empty string. The backend PATCH (adminRolePatchDTO.apply)
    // sets When = TrimSpace(*p.When) for any non-nil value, so an explicit ""
    // clears the scope and the policy applies to everyone.
    expect(wcPolWhenFromGroups([])).toBe('');
    expect(wcPolWhenFromGroups(null)).toBe('');
    expect(wcPolGroupsFromWhen('')).toBeNull();
    const when = wcPolWhenFromGroups(['SG-AI-HR-PeopleOps', 'SG-AI-Finance']);
    expect(when).toBe('identity.attributes.group == "SG-AI-HR-PeopleOps" || identity.attributes.group == "SG-AI-Finance"');
    expect(wcPolGroupsFromWhen(when)).toEqual(['SG-AI-HR-PeopleOps', 'SG-AI-Finance']);
  });

  test('the empty-selection save goes out as {when:""} on the tenant role PATCH', async () => {
    const fetchMock = vi.fn(async () => jsonResponse({ name:'sales', when:'' }));
    vi.stubGlobal('fetch', fetchMock);
    const api = await import('../api.js');

    await api.updateAdminRole('sales', { when:'' });

    expect(fetchMock.mock.calls[0][0]).toBe('/api/admin/roles/sales?tenant_id=acme');
    expect(fetchMock.mock.calls[0][1].method).toBe('PATCH');
    // The `when` key must be present, not omitted: the backend leaves a nil
    // (absent) `when` unchanged and only an explicit empty string clears scope.
    expect(JSON.parse(fetchMock.mock.calls[0][1].body)).toEqual({ when:'' });
  });
});

describe('user/agent scope with exclusions (guided scope editor)', () => {
  const wcPolWhenFromScope = extractFn('wcPolWhenFromScope');
  const wcPolScopeFromWhen = extractFn('wcPolScopeFromWhen');
  const wcPolAgentSlug = extractFn('wcPolAgentSlug');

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

  test('the editor renders the mode toggle, people/agent picker, except row and agent badge', () => {
    // Segmented "By group" | "By user or agent" toggle; switching modes resets
    // the include selection but keeps the exclusions.
    expect(app).toContain('id="wcPolScopeMode"');
    expect(app).toContain('P.scope={mode:b.dataset.m,groups:[],subs:[],exclude:P.scope.exclude||[]};');
    // Users/agents mode: one select listing people (value = email) and agents
    // (value = slug); agent chips carry an "agent" badge.
    expect(app).toContain('id="wcPolScopeSubAdd"');
    expect(app).toContain('data-scopesdel');
    expect(app).toContain('d.pol.scope.agent');
    // The Except row is available in both modes and adds `identity.sub !=` terms.
    expect(app).toContain('id="wcPolScopeExceptAdd"');
    expect(app).toContain('data-scopexdel');
    // Every new user-facing string exists in BOTH the EN and the RU dict.
    for (const key of ['mode.groups', 'mode.users', 'hintu', 'addperson', 'except', 'excepthint', 'agent', 'people']) {
      expect(app.split(`'d.pol.scope.${key}':`).length - 1).toBe(2);
    }
  });

  test('save still PATCHes {when} only, now built by wcPolWhenFromScope', () => {
    expect(app).toContain('const when=wcPolWhenFromScope(P.scope);');
    expect(app).toContain('await updateAdminRole(W.name,{when});');
    expect(app).toContain('W.when=when;');
    // No other role dimension is touched by the scope save.
    expect(app).not.toContain('when:W.when');
  });
});
