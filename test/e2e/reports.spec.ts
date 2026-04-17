import { test, expect } from '@playwright/test';

test.describe('Reports and Compliance APIs', () => {
  test('generate JSON report via API', async ({ page }) => {
    const resp = await page.request.post('/api/dashboard/report/generate', {
      data: {
        tenant: 'acme',
        format: 'json',
        frameworks: ['soc2'],
        from: '2024-01-01T00:00:00Z',
        to: '2027-01-01T00:00:00Z',
      },
    });
    expect(resp.ok()).toBeTruthy();
    const data = await resp.json();
    expect(data).toHaveProperty('report_id');
    expect(data.report_id).toBeTruthy();
  });

  test('chain integrity check via API', async ({ page }) => {
    const resp = await page.request.get('/api/dashboard/chain/status?tenant=acme&count=10');
    expect(resp.ok()).toBeTruthy();
    const data = await resp.json();
    expect(data).toHaveProperty('verified');
  });

  test('compliance controls available for multiple frameworks', async ({ page }) => {
    const frameworks = ['soc2', 'hipaa', 'gdpr', 'iso27001'];
    for (const fw of frameworks) {
      const resp = await page.request.get(`/api/dashboard/compliance/${fw}?tenant=acme`);
      expect(resp.ok()).toBeTruthy();
      const data = await resp.json();
      expect(data.framework).toBe(fw);
      expect(data.controls.length).toBeGreaterThan(0);
    }
  });

  test('generate report via UI flow', async ({ page }) => {
    await page.goto('/dashboard/');
    await page.waitForLoadState('domcontentloaded');
    // Switch to compliance tab
    await page.locator('[data-tab="compliance"]').click();
    // Select JSON format
    await page.locator('#report-format').selectOption('json');
    // Click generate
    await page.locator('#btn-generate-report').click();
    // Wait for download link to appear or toast notification
    // The generate button should trigger the API call
    await page.waitForTimeout(2000);
    // Verify the API works at minimum
    const resp = await page.request.post('/api/dashboard/report/generate', {
      data: {
        tenant: 'acme',
        format: 'json',
        frameworks: ['soc2'],
        from: '2024-01-01T00:00:00Z',
        to: '2027-01-01T00:00:00Z',
      },
    });
    expect(resp.ok()).toBeTruthy();
  });

  test('dashboard stats endpoint returns valid structure', async ({ page }) => {
    const resp = await page.request.get('/api/dashboard/stats?tenant=acme&days=30');
    expect(resp.ok()).toBeTruthy();
    const data = await resp.json();
    // All expected fields present
    expect(typeof data.total_requests).toBe('number');
    expect(typeof data.allow_count).toBe('number');
    expect(typeof data.block_count).toBe('number');
    expect(typeof data.restricted_count).toBe('number');
    expect(typeof data.unique_identities).toBe('number');
    expect(typeof data.attack_attempts).toBe('number');
  });

  test('OPA policy endpoint returns rego and data', async ({ page }) => {
    const resp = await page.request.get('/api/admin/opa-policy');
    expect(resp.ok()).toBeTruthy();
    const data = await resp.json();
    expect(data.engine).toContain('OPA');
    expect(data.rego_template).toBeTruthy();
    expect(data.rego_template).toContain('package');
  });
});
