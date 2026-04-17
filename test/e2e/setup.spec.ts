import { test, expect } from '@playwright/test';

test.describe('Setup Page', () => {
  test('setup page loads with split panel layout', async ({ page }) => {
    await page.goto('/setup/');
    await page.waitForLoadState('networkidle');
    // Split panel layout
    await expect(page.locator('.split-panel')).toBeVisible();
    // Chat panel on the left
    await expect(page.locator('.chat-panel')).toBeVisible();
    // Config panel on the right
    await expect(page.locator('.config-panel')).toBeVisible();
  });

  test('chat input and send button visible', async ({ page }) => {
    await page.goto('/setup/');
    await page.waitForLoadState('networkidle');
    await expect(page.locator('#userInput')).toBeVisible();
    await expect(page.locator('#sendBtn')).toBeVisible();
    // Placeholder text
    const placeholder = await page.locator('#userInput').getAttribute('placeholder');
    expect(placeholder).toContain('Describe your organization');
  });

  test('quick start chips are visible', async ({ page }) => {
    await page.goto('/setup/');
    await page.waitForLoadState('networkidle');
    await expect(page.locator('#quickStarts')).toBeVisible();
    const chips = page.locator('.qs-chip');
    expect(await chips.count()).toBe(3);
    // Check chip texts
    await expect(chips.nth(0)).toContainText('fintech');
    await expect(chips.nth(1)).toContainText('support team');
    await expect(chips.nth(2)).toContainText('HIPAA');
  });

  test('config panel has action buttons (disabled by default)', async ({ page }) => {
    await page.goto('/setup/');
    await page.waitForLoadState('networkidle');
    await expect(page.locator('#validateBtn')).toBeVisible();
    await expect(page.locator('#exportBtn')).toBeVisible();
    await expect(page.locator('#applyBtn')).toBeVisible();
    // Should be disabled initially
    await expect(page.locator('#validateBtn')).toBeDisabled();
    await expect(page.locator('#exportBtn')).toBeDisabled();
    await expect(page.locator('#applyBtn')).toBeDisabled();
  });

  test('config panel header shows Configuration', async ({ page }) => {
    await page.goto('/setup/');
    await page.waitForLoadState('networkidle');
    await expect(page.locator('.config-panel h2')).toContainText('Configuration');
  });

  test('header shows AI Gateway / Setup', async ({ page }) => {
    await page.goto('/setup/');
    await page.waitForLoadState('networkidle');
    await expect(page.locator('.logo-text')).toContainText('AI Gateway');
    await expect(page.locator('.header-title')).toContainText('Setup');
  });
});
