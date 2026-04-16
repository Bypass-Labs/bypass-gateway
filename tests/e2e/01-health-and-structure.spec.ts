import { test, expect } from '@playwright/test';

test.describe('Health & Structure', () => {
  test('healthz returns 200', async ({ request }) => {
    const r = await request.get('/healthz');
    expect(r.status()).toBe(200);
    expect(await r.text()).toBe('ok');
  });

  test('GET /api/employees returns 39 employees', async ({ request }) => {
    const r = await request.get('/api/employees');
    expect(r.status()).toBe(200);
    const emps = await r.json();
    expect(emps.length).toBe(39);
    // Spot-check required fields.
    for (const e of emps) {
      expect(e.slug).toBeTruthy();
      expect(e.full_name).toBeTruthy();
      expect(e.role).toBeTruthy();
      expect(e.department).toBeTruthy();
    }
  });

  test('GET /api/scenarios returns 25 scenarios', async ({ request }) => {
    const r = await request.get('/api/scenarios');
    expect(r.status()).toBe(200);
    const scs = await r.json();
    expect(scs.length).toBe(25);
    for (const s of scs) {
      expect(s.id).toBeTruthy();
      expect(s.expected_verdict).toMatch(/^(allow|block)$/);
    }
  });

  test('GET /api/upstream-mode returns valid state', async ({ request }) => {
    const r = await request.get('/api/upstream-mode');
    expect(r.status()).toBe(200);
    const d = await r.json();
    expect(d.mode).toMatch(/^(scripted|live)$/);
    expect(typeof d.live_available).toBe('boolean');
  });

  test('admin page loads', async ({ request }) => {
    const r = await request.get('/admin');
    expect(r.status()).toBe(200);
    const html = await r.text();
    expect(html).toContain('Role Management');
  });

  test('GET /api/admin/roles returns 14 roles', async ({ request }) => {
    const r = await request.get('/api/admin/roles');
    expect(r.status()).toBe(200);
    const roles = await r.json();
    expect(roles.length).toBe(14);
    const names = roles.map((r: any) => r.name);
    expect(names).toContain('junior_dev');
    expect(names).toContain('senior_dev');
    expect(names).toContain('ceo');
  });

  test('GET /api/admin/catalog returns tools, scopes, topics', async ({ request }) => {
    const r = await request.get('/api/admin/catalog');
    expect(r.status()).toBe(200);
    const c = await r.json();
    expect(c.tools.length).toBeGreaterThan(10);
    expect(c.scopes.length).toBeGreaterThan(5);
    expect(c.topics.length).toBeGreaterThan(0);
    expect(c.models.length).toBeGreaterThan(0);
  });

  test('GET /api/admin/opa-policy returns Rego + data', async ({ request }) => {
    const r = await request.get('/api/admin/opa-policy');
    expect(r.status()).toBe(200);
    const d = await r.json();
    expect(d.engine).toBe('Open Policy Agent (OPA)');
    expect(d.rego_template).toContain('package aifw.authz');
    expect(d.role_count).toBe(14);
    expect(d.role_data).toBeTruthy();
    expect(d.role_data.junior_dev).toBeTruthy();
    expect(d.role_data.junior_dev.tools_deny).toContain('db.query');
  });
});
