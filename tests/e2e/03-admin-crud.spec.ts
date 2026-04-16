import { test, expect } from '@playwright/test';

test.describe('Admin Role CRUD', () => {
  const testRole = {
    name: 'e2e_test_contractor',
    sensitive: false,
    tools_allow: ['kb.search', 'ticket.read'],
    tools_deny: ['db.query', 'deploy.production', 'payroll.query'],
    scopes_allow: ['kb:*', 'tickets:own:*'],
    scopes_deny: ['db:prod:*', 'payroll:*'],
    topics_deny: ['compensation', 'legal_advice'],
    models_allow: ['gpt-4o-mini'],
    tokens_per_day: 20000,
    requests_per_minute: 15,
    pii_policy: 'redact',
    mode: 'block',
  };

  // Clean up before tests.
  test.beforeAll(async ({ request }) => {
    await request.delete('/api/admin/roles/e2e_test_contractor');
    await request.delete('/api/admin/roles/e2e_test_updated');
  });

  test('POST /api/admin/roles creates a role', async ({ request }) => {
    const r = await request.post('/api/admin/roles', { data: testRole });
    expect(r.status()).toBe(201);
    const d = await r.json();
    expect(d.name).toBe('e2e_test_contractor');
    expect(d.tools_allow).toContain('kb.search');
    expect(d.tools_deny).toContain('db.query');
  });

  test('GET /api/admin/roles/e2e_test_contractor returns the role', async ({ request }) => {
    const r = await request.get('/api/admin/roles/e2e_test_contractor');
    expect(r.status()).toBe(200);
    const d = await r.json();
    expect(d.name).toBe('e2e_test_contractor');
    expect(d.tokens_per_day).toBe(20000);
  });

  test('POST duplicate name returns 409', async ({ request }) => {
    const r = await request.post('/api/admin/roles', { data: testRole });
    expect(r.status()).toBe(409);
  });

  test('PUT /api/admin/roles/e2e_test_contractor updates it', async ({ request }) => {
    const updated = { ...testRole, tokens_per_day: 30000, tools_allow: ['kb.search'] };
    const r = await request.put('/api/admin/roles/e2e_test_contractor', { data: updated });
    expect(r.status()).toBe(200);
    const d = await r.json();
    expect(d.tokens_per_day).toBe(30000);
    expect(d.tools_allow).toEqual(['kb.search']);
  });

  test('role list increased by 1', async ({ request }) => {
    const r = await request.get('/api/admin/roles');
    const roles = await r.json();
    expect(roles.length).toBe(15); // 14 seed + 1 test
  });

  test('OPA policy data includes the new role', async ({ request }) => {
    const r = await request.get('/api/admin/opa-policy');
    const d = await r.json();
    expect(d.role_data.e2e_test_contractor).toBeTruthy();
    expect(d.role_data.e2e_test_contractor.tools_deny).toContain('db.query');
  });

  test('DELETE /api/admin/roles/e2e_test_contractor removes it', async ({ request }) => {
    const r = await request.delete('/api/admin/roles/e2e_test_contractor');
    expect(r.status()).toBe(200);
  });

  test('role list back to 14', async ({ request }) => {
    const r = await request.get('/api/admin/roles');
    const roles = await r.json();
    expect(roles.length).toBe(14);
  });

  test('DELETE nonexistent returns 404', async ({ request }) => {
    const r = await request.delete('/api/admin/roles/totally_fake');
    expect(r.status()).toBe(404);
  });

  test('POST with empty name returns 400', async ({ request }) => {
    const r = await request.post('/api/admin/roles', { data: { ...testRole, name: '' } });
    expect(r.status()).toBe(400);
  });

  test('POST /api/admin/reset restores seed defaults', async ({ request }) => {
    // Create a temp role.
    await request.post('/api/admin/roles', { data: { ...testRole, name: 'temp_role' } });
    let r = await request.get('/api/admin/roles');
    expect((await r.json()).length).toBe(15);

    // Reset.
    r = await request.post('/api/admin/reset');
    expect(r.status()).toBe(200);

    // Verify back to 14.
    r = await request.get('/api/admin/roles');
    expect((await r.json()).length).toBe(14);
  });
});
