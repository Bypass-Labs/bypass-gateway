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
    expect(app).toContain('AD_GROUPS.filter(g=>!(P.scopeGroups||[]).includes(g.sam))');
    expect(app).toContain('P.scopeGroups=wcPolGroupsFromWhen(W.when)||[];');
    // Cancel collapses the editor without persisting anything.
    expect(app).toContain('P.scopeEdit=false; P.scopeGroups=null; wcPolPaint();');
  });

  test('the editor copy makes the empty selection mean "applies to everyone" (EN+RU)', () => {
    expect(app).toContain("'d.pol.scope.hint':'Choose the directory groups this policy applies to. With no groups selected it applies to all employees.'");
    expect(app).toContain("'d.pol.scope.hint':'Выберите группы каталога, к которым применяется политика. Если группы не выбраны, она применяется ко всем сотрудникам.'");
    // Every new user-facing string exists (each appears in both the EN and RU dicts).
    for (const key of ['edit', 'hint', 'save', 'cancel', 'saved', 'savefail']) {
      expect(app).toContain(`'d.pol.scope.${key}':`);
    }
    // The live preview humanizes the resulting predicate — an empty selection
    // renders the existing "All employees" state.
    expect(app).toContain('wcPolScopeSummary(wcPolWhenFromGroups(P.scopeGroups))');
  });

  test('save sends a `when`-only patch built by wcPolWhenFromGroups', () => {
    expect(app).toContain('const when=wcPolWhenFromGroups(P.scopeGroups);');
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
