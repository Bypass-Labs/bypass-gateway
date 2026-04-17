import { test, expect } from '@playwright/test';

test.describe('Discovery — screenshot every page', () => {
  test('main chat page', async ({ page }) => {
    await page.goto('/');
    await page.waitForLoadState('networkidle');
    await page.screenshot({ path: '/tmp/pw-main-page.png', fullPage: true });
    // Verify the page loaded at all
    await expect(page.locator('h1')).toContainText('Meet Acme Fintech');
    // Log employee count chip text
    const countText = await page.locator('#employee-count').textContent();
    console.log('Employee count chip:', countText);
  });

  test('admin page', async ({ page }) => {
    await page.goto('/admin');
    await page.waitForLoadState('networkidle');
    await page.screenshot({ path: '/tmp/pw-admin-page.png', fullPage: true });
    await expect(page.locator('text=Role Management')).toBeVisible();
  });

  test('dashboard page', async ({ page }) => {
    await page.goto('/dashboard/');
    await page.waitForLoadState('domcontentloaded');
    await page.screenshot({ path: '/tmp/pw-dashboard-page.png', fullPage: true });
    await expect(page.locator('text=Compliance Dashboard')).toBeVisible();
  });

  test('setup page', async ({ page }) => {
    await page.goto('/setup/');
    await page.waitForLoadState('networkidle');
    await page.screenshot({ path: '/tmp/pw-setup-page.png', fullPage: true });
    await expect(page.locator('.split-panel')).toBeVisible();
  });
});
