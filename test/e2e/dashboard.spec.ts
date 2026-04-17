import { test, expect } from '@playwright/test';

test.describe('Compliance Dashboard', () => {
  test('dashboard loads with 3 tabs', async ({ page }) => {
    await page.goto('/dashboard/');
    await page.waitForLoadState('domcontentloaded');
    // Header shows title
    await expect(page.locator('.header-title')).toContainText('Compliance Dashboard');
    // Three tabs exist
    const tabs = page.locator('.tab-btn');
    expect(await tabs.count()).toBe(3);
    // Live Feed tab is active by default
    await expect(page.locator('[data-tab="feed"]')).toHaveClass(/tab-active/);
  });

  test('live feed tab has table structure', async ({ page }) => {
    await page.goto('/dashboard/');
    await page.waitForLoadState('domcontentloaded');
    // Feed table should be visible
    await expect(page.locator('#feed-table')).toBeVisible();
    // Table should have headers
    await expect(page.locator('#feed-table thead')).toContainText('Verdict');
    await expect(page.locator('#feed-table thead')).toContainText('Identity');
    await expect(page.locator('#feed-table thead')).toContainText('Role');
  });

  test('analytics tab shows metric cards', async ({ page }) => {
    await page.goto('/dashboard/');
    await page.waitForLoadState('domcontentloaded');
    // Switch to Analytics tab
    await page.locator('[data-tab="analytics"]').click();
    await expect(page.locator('#analytics')).toBeVisible();
    // Metric cards exist
    await expect(page.locator('#stat-total')).toBeVisible();
    await expect(page.locator('#stat-block-rate')).toBeVisible();
    await expect(page.locator('#stat-identities')).toBeVisible();
    await expect(page.locator('#stat-attacks')).toBeVisible();
    // Date preset buttons exist
    const presets = page.locator('.date-preset');
    expect(await presets.count()).toBe(4);
  });

  test('analytics stats API returns data', async ({ page }) => {
    const resp = await page.request.get('/api/dashboard/stats?tenant=acme&days=7');
    expect(resp.ok()).toBeTruthy();
    const data = await resp.json();
    // Shape check — fields should exist
    expect(data).toHaveProperty('total_requests');
    expect(data).toHaveProperty('block_count');
    expect(data).toHaveProperty('unique_identities');
    expect(data).toHaveProperty('attack_attempts');
  });

  test('compliance tab shows framework controls', async ({ page }) => {
    await page.goto('/dashboard/');
    await page.waitForLoadState('domcontentloaded');
    // Switch to Compliance tab
    await page.locator('[data-tab="compliance"]').click();
    await expect(page.locator('#compliance')).toBeVisible();
    // Framework checkbox labels exist (inputs may be visually hidden but labels visible)
    await expect(page.locator('label.chip', { hasText: 'SOC 2' })).toBeVisible();
    await expect(page.locator('label.chip', { hasText: 'HIPAA' })).toBeVisible();
    await expect(page.locator('label.chip', { hasText: 'GDPR' })).toBeVisible();
    // Load Controls button
    await expect(page.locator('#btn-load-compliance')).toBeVisible();
  });

  test('load SOC2 controls populates table', async ({ page }) => {
    await page.goto('/dashboard/');
    await page.waitForLoadState('domcontentloaded');
    await page.locator('[data-tab="compliance"]').click();
    // SOC2 should be checked by default
    await expect(page.locator('input[value="soc2"]')).toBeChecked();
    // Click Load Controls
    await page.locator('#btn-load-compliance').click();
    // Wait for table to populate
    await expect(page.locator('#compliance-body')).not.toContainText('Select frameworks', { timeout: 10000 });
    // Table should have rows with SOC 2 data
    const rows = page.locator('#compliance-body tr');
    expect(await rows.count()).toBeGreaterThan(0);
  });

  test('compliance API returns SOC2 controls', async ({ page }) => {
    const resp = await page.request.get('/api/dashboard/compliance/soc2?tenant=acme');
    expect(resp.ok()).toBeTruthy();
    const data = await resp.json();
    expect(data.framework).toBe('soc2');
    expect(data.controls).toBeTruthy();
    expect(data.controls.length).toBeGreaterThan(0);
    // Each control should have expected fields
    const first = data.controls[0];
    expect(first).toHaveProperty('id');
    expect(first).toHaveProperty('title');
    expect(first).toHaveProperty('status');
  });

  test('generate report button exists in compliance tab', async ({ page }) => {
    await page.goto('/dashboard/');
    await page.waitForLoadState('domcontentloaded');
    await page.locator('[data-tab="compliance"]').click();
    await expect(page.locator('#btn-generate-report')).toBeVisible();
    await expect(page.locator('#report-format')).toBeVisible();
    // Format dropdown has options
    const options = page.locator('#report-format option');
    expect(await options.count()).toBe(3);
  });

  test('chain integrity verify button exists', async ({ page }) => {
    await page.goto('/dashboard/');
    await page.waitForLoadState('domcontentloaded');
    await page.locator('[data-tab="compliance"]').click();
    await expect(page.locator('#btn-check-chain')).toBeVisible();
    await expect(page.locator('#chain-status')).toContainText('Not checked');
  });

  test('GDPR erase section exists', async ({ page }) => {
    await page.goto('/dashboard/');
    await page.waitForLoadState('domcontentloaded');
    await page.locator('[data-tab="compliance"]').click();
    await expect(page.locator('#btn-gdpr-erase')).toBeVisible();
    await expect(page.locator('.gdpr-section')).toContainText('GDPR Data Erasure');
  });
});
