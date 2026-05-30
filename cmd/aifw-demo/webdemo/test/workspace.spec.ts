import { test, expect } from '@playwright/test';

test.describe('workspace · Phase 1 acceptance', () => {

  test('loads and renders core regions', async ({ page }) => {
    await page.goto('/workspace');
    await expect(page.locator('.ws-topbar')).toBeVisible();
    await expect(page.locator('.lens-bar')).toBeVisible();
    await expect(page.locator('.scene-stage')).toBeVisible();
    await expect(page.locator('.rail')).toBeVisible();
    await expect(page.locator('.drawer-strip')).toBeVisible();
  });

  test('lens bar has 5 chips, Overview is active by default', async ({ page }) => {
    await page.goto('/workspace');
    await expect(page.locator('.lens-chip')).toHaveCount(5);
    await expect(page.locator('.lens-chip[data-lens="overview"]')).toHaveClass(/active/);
  });

  test('?lens=ciso activates security lens', async ({ page }) => {
    await page.goto('/workspace?lens=ciso');
    await expect(page.locator('.lens-chip[data-lens="security"]')).toHaveClass(/active/);
    await expect(page.locator('.rail-header')).toContainText('Security');
  });

  test('clicking a lens chip swaps the rail', async ({ page }) => {
    await page.goto('/workspace');
    await page.locator('.lens-chip[data-lens="business"]').click();
    await expect(page.locator('.rail-header')).toContainText('Business');
    await expect(page.url()).toContain('lens=biz');
  });

  test('scene loop renders beat 1 within 8 seconds', async ({ page }) => {
    await page.goto('/workspace');
    await expect(page.locator('.msg-user')).toBeVisible({ timeout: 8000 });
    await expect(page.locator('#stage-beat-label')).toContainText('Beat 1 of 3');
  });

  test('audit pulse hydrates with a number', async ({ page }) => {
    await page.goto('/workspace');
    await expect(page.locator('#audit-count')).not.toHaveText('…', { timeout: 8000 });
  });

  test('drawer opens and shows backdrop', async ({ page }) => {
    await page.goto('/workspace');
    await page.locator('.drawer-tab[data-drawer="dashboard"]').click();
    await expect(page.locator('.drawer-panel[data-status="opening"], .drawer-panel[data-status="open"]')).toBeVisible();
  });

  test('Esc closes the drawer', async ({ page }) => {
    await page.goto('/workspace');
    await page.locator('.drawer-tab[data-drawer="employees"]').click();
    await expect(page.locator('.drawer-panel[data-status="open"]')).toBeVisible({ timeout: 2000 });
    await page.keyboard.press('Escape');
    await expect(page.locator('.drawer-panel[data-status="closed"]')).toBeVisible({ timeout: 1000 });
  });

  test('/ now serves the workspace shell (post-cutover)', async ({ page }) => {
    await page.goto('/');
    await expect(page.locator('.ws-topbar')).toBeVisible();
    await expect(page.locator('.lens-bar')).toBeVisible();
  });

  test('/classic is removed (returns 404)', async ({ page }) => {
    // The classic shell was deleted; the workspace is the only shell and
    // the native console replaced the old interactive surface.
    const resp = await page.goto('/classic');
    expect(resp?.status()).toBe(404);
  });

  test('Dashboard drawer iframe loads /dashboard?embed=1', async ({ page }) => {
    await page.goto('/workspace');
    await page.locator('.drawer-tab[data-drawer="dashboard"]').click();
    const iframe = page.locator('.drawer-body iframe');
    await expect(iframe).toBeVisible({ timeout: 3000 });
    await expect(iframe).toHaveAttribute('src', /\/dashboard\/?\?embed=1/);
  });

  test('Admin drawer iframe loads /admin?embed=1', async ({ page }) => {
    await page.goto('/workspace');
    await page.locator('.drawer-tab[data-drawer="admin"]').click();
    const iframe = page.locator('.drawer-body iframe');
    await expect(iframe).toBeVisible({ timeout: 3000 });
    await expect(iframe).toHaveAttribute('src', /\/admin\?(.*&)?embed=1/);
  });

  test('embedded dashboard hides its own header', async ({ page }) => {
    await page.goto('/dashboard/?embed=1');
    await expect(page.locator('html')).toHaveClass(/aifw-embed/);
    // The page's own header should be hidden by the .aifw-embed CSS rule
    const header = page.locator('body > header').first();
    if (await header.count() > 0) {
      await expect(header).toBeHidden();
    }
  });

  test('standalone /dashboard does NOT have embed class', async ({ page }) => {
    await page.goto('/dashboard/');
    await expect(page.locator('html')).not.toHaveClass(/aifw-embed/);
  });

  for (const { lens, alias } of [
    { lens: 'overview',    alias: '' },
    { lens: 'security',    alias: 'ciso' },
    { lens: 'compliance',  alias: 'grc' },
    { lens: 'engineering', alias: 'eng' },
    { lens: 'business',    alias: 'biz' },
  ]) {
    test(`visual: landing state — ${lens} lens`, async ({ page }) => {
      const url = alias ? `/?lens=${alias}` : '/';
      await page.goto(url);
      // Wait for first beat to render, then pause the loop so the captured
      // beat is deterministic (the loop otherwise advances every 8s).
      await page.locator('.msg-user').first().waitFor({ timeout: 8000 });
      await page.locator('#btn-pause').click();
      await page.waitForTimeout(500);
      // Mask the genuinely non-deterministic regions: the live audit count
      // (ticks every request) and the security/overview attack count + feed
      // (wall-clock timestamps). The shell, lens bar, rail structure and the
      // user message remain deterministic.
      await expect(page).toHaveScreenshot(`landing-${lens}.png`, {
        fullPage: false,
        mask: [
          page.locator('#audit-pulse'),
          page.locator('#sec-attacks'),
          page.locator('#ov-attacks'),
          page.locator('#sec-feed'),
        ],
      });
    });
  }
});
