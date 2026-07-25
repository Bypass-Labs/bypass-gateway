import { test, expect, type Page } from '@playwright/test';

const adminEmail = process.env.DEMO_ADMIN_EMAIL;
const adminPassword = process.env.DEMO_ADMIN_PASSWORD;
let dashboardToken = '';

async function authenticateDashboard(page: Page) {
  expect(adminEmail, 'DEMO_ADMIN_EMAIL is required for authenticated dashboard QA').toBeTruthy();
  expect(adminPassword, 'DEMO_ADMIN_PASSWORD is required for authenticated dashboard QA').toBeTruthy();
  if (!dashboardToken) {
    const response = await page.request.post('/api/auth/login', {
      data: { email: adminEmail, password: adminPassword },
    });
    expect(response.status()).toBe(200);
    dashboardToken = (await response.json()).token;
  }
  await page.addInitScript(token => {
    localStorage.setItem('wcf-auth-token', token);
    localStorage.setItem('wcf-auth-email', 'presentation-admin');
    localStorage.setItem('wcf-auth-source', 'builtin');
  }, dashboardToken);
}

const visualRunFixtures: Record<string, { role: string; tool: string }> = {
  'kevin-pham': { role: 'default_model_tier', tool: 'kb.search' },
  'henry-zhao': { role: 'privileged_secrets_block', tool: 'kb.search' },
  'evelyn-drake': { role: 'legal_hold_retention', tool: 'audit.query' },
  'ivan-petrov': { role: 'frontier_model_access', tool: 'data.query' },
  'alex-vasquez': { role: 'customer_data_boundary', tool: 'report.generate' },
};

async function installDeterministicVisualRun(page: Page) {
  await page.route('**/api/run', async route => {
    const request = route.request().postDataJSON() as { employee_slug?: string };
    const fixture = request.employee_slug ? visualRunFixtures[request.employee_slug] : undefined;
    if (!fixture) {
      throw new Error(`missing visual run fixture for employee ${request.employee_slug || '<unknown>'}`);
    }
    await route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify({
        verdict: 'allow',
        reason_code: 'allow',
        employee_slug: request.employee_slug,
        role: fixture.role,
        llm_response: `[scripted demo placeholder: ${fixture.tool} was not executed because no tool database is configured]`,
        stage_results: [
          { stage: 'request_guard', status: 'pass' },
          { stage: 'identity', status: 'pass' },
          { stage: 'rate_limit', status: 'skipped' },
          { stage: 'detection_normalize', status: 'pass' },
          { stage: 'detection_rules', status: 'pass' },
          { stage: 'policy_model', status: 'pass' },
        ],
      }),
    });
  });
}

test.describe('demo workspace', () => {
  test.beforeEach(async ({ page }) => {
    await page.addInitScript(() => {
      localStorage.setItem('wcf-visited', '1');
    });
  });

  test('/ serves the marketing site', async ({ page }) => {
    await page.goto('/');
    await expect(page.locator('h1')).toContainText('Deploy and scale AI');
    await expect(page.locator('a[href="/demo"]:visible').first()).toBeVisible();
    await expect(page.locator('.ws-topbar')).toHaveCount(0);
  });

  test('/demo loads and renders the workspace regions', async ({ page }) => {
    await page.goto('/demo');
    await expect(page.locator('.ws-topbar')).toBeVisible();
    await expect(page.locator('.lens-bar')).toBeVisible();
    await expect(page.locator('.scene-stage')).toBeVisible();
    await expect(page.locator('.rail')).toBeVisible();
    await expect(page.locator('.drawer-strip')).toBeVisible();
  });

  test('/workspace redirects to /demo and preserves its query', async ({ request }) => {
    const response = await request.get('/workspace?lens=ciso&lang=ru&embed=1', {
      maxRedirects: 0,
    });
    expect(response.status()).toBe(301);
    expect(response.headers().location).toBe('/demo?lens=ciso&lang=ru&embed=1');
  });

  test('lens bar has 5 chips and Overview is active by default', async ({ page }) => {
    await page.goto('/demo');
    await expect(page.locator('.lens-chip')).toHaveCount(5);
    await expect(page.locator('.lens-chip[data-lens="overview"]')).toHaveClass(/active/);
  });

  test('?lens=ciso activates the security lens', async ({ page }) => {
    await page.goto('/demo?lens=ciso');
    await expect(page.locator('.lens-chip[data-lens="security"]')).toHaveClass(/active/);
    await expect(page.locator('.rail-header')).toContainText('Security');
  });

  test('clicking a lens chip swaps the rail and updates the URL', async ({ page }) => {
    await page.goto('/demo');
    await page.locator('.lens-chip[data-lens="business"]').click();
    await expect(page.locator('.rail-header')).toContainText('Business');
    await expect(page).toHaveURL(/\/demo\?lens=biz/);
  });

  test('scene loop renders beat 1 within 8 seconds', async ({ page }) => {
    await page.goto('/demo');
    await expect(page.locator('.msg-user')).toBeVisible({ timeout: 8000 });
    await expect(page.locator('#stage-beat-label')).toContainText('Beat 1 of 3');
  });

  test('audit pulse hydrates with a number', async ({ page }) => {
    await page.goto('/demo');
    await expect(page.locator('#audit-count')).not.toHaveText('…', { timeout: 8000 });
  });

  test('only the Employees drawer is exposed in the footer', async ({ page }) => {
    await page.goto('/demo');
    const tabs = page.locator('.drawer-strip .drawer-tab');
    await expect(tabs).toHaveCount(1);
    await expect(tabs.first()).toHaveAttribute('data-drawer', 'employees');
    await expect(page.locator('.drawer-tab[data-drawer="dashboard"], .drawer-tab[data-drawer="admin"], .drawer-tab[data-drawer="setup"]')).toHaveCount(0);
  });

  test('Employees drawer opens and Escape closes it', async ({ page }) => {
    await page.goto('/demo');
    const trigger = page.locator('.drawer-tab[data-drawer="employees"]');
    await trigger.click();
    await expect(page.locator('.drawer-panel[data-status="open"]')).toBeVisible({ timeout: 2000 });
    await expect(page.locator('.drawer-panel')).toHaveAttribute('aria-modal', 'true');
    await expect(page.locator('.drawer-close')).toBeFocused();
    expect(await page.evaluate(() => [...document.body.children]
      .filter(element => element.id !== 'drawer-host')
      .every(element => (element as HTMLElement).inert))).toBe(true);
    await page.keyboard.press('Escape');
    await expect(page.locator('.drawer-panel[data-status="closed"]')).toBeVisible({ timeout: 1000 });
    await expect(trigger).toBeFocused();
    expect(await page.evaluate(() => [...document.body.children]
      .filter(element => element.id !== 'drawer-host')
      .every(element => !(element as HTMLElement).inert))).toBe(true);
  });

  test('drawer route switches discard stale frames without releasing page isolation', async ({ page }) => {
    await page.goto('/demo');
    const result = await page.evaluate(async () => {
      const { mountDrawerHost } = await import('/static/drawer.js');
      const trigger = document.createElement('button');
      trigger.textContent = 'Test drawer trigger';
      document.body.appendChild(trigger);
      const host = document.createElement('div');
      document.body.appendChild(host);
      const drawer = mountDrawerHost(host, {
        renderLocal(name: string, body: HTMLElement) {
          body.innerHTML = `<button type="button">${name}</button>`;
        },
      });
      trigger.focus();
      drawer.open('employees');
      await new Promise(resolve => setTimeout(resolve, 20));
      const employeeOpened = drawer.getState().status === 'open' && drawer.getState().name === 'employees';
      const isolatedInitially = [...document.body.children]
        .filter(element => element !== host)
        .every(element => element.inert);

      drawer.open('compliance');
      const frameWasMounted = Boolean(host.querySelector('iframe'));
      drawer.open('employees');
      await new Promise(resolve => setTimeout(resolve, 20));
      const switchedState = drawer.getState();
      const switchedToLocal = switchedState.status === 'open' && switchedState.name === 'employees' &&
        !host.querySelector('iframe') && host.querySelector('.drawer-body')?.textContent === 'employees';
      const isolatedAfterSwitch = [...document.body.children]
        .filter(element => element !== host)
        .every(element => element.inert);

      drawer.close();
      await new Promise(resolve => setTimeout(resolve, 250));
      const restored = !trigger.inert && document.activeElement === trigger && drawer.getState().status === 'closed';
      host.remove();
      trigger.remove();
      return { employeeOpened, isolatedInitially, frameWasMounted, switchedToLocal, isolatedAfterSwitch, restored };
    });

    expect(result).toEqual({
      employeeOpened: true,
      isolatedInitially: true,
      frameWasMounted: true,
      switchedToLocal: true,
      isolatedAfterSwitch: true,
      restored: true,
    });
  });

  test('scene controls are initialized and pause state has an accurate accessible name', async ({ page }) => {
    await page.goto('/demo');
    await expect(page.locator('.scene-stage')).toHaveAttribute('aria-busy', 'false');
    await expect(page.locator('#btn-pause')).toBeEnabled();
    await expect(page.locator('#btn-pause')).toHaveAttribute('aria-label', 'Pause');
    await page.locator('#btn-pause').click();
    await expect(page.locator('#btn-pause')).toHaveAttribute('aria-label', 'Resume');
  });

  test('compliance rail CTA opens the public consolidated compliance view', async ({ page }) => {
    await page.goto('/demo?lens=grc');
    const cta = page.locator('[data-cta="navigate:compliance-dashboard"]');
    await expect(cta).toBeVisible();
    await Promise.all([
      page.waitForURL(/\/app\?tenant=meridian&demo=1&view=compliance$/),
      cta.click(),
    ]);
  });

  test('embedded compliance app hides its own navigation chrome', async ({ page }) => {
    await authenticateDashboard(page);
    await page.goto('/app?view=compliance&embed=1');
    await expect(page.locator('html')).toHaveClass(/aifw-embed/);
    await expect(page.locator('.side')).toBeHidden();
    await expect(page.locator('.topbar')).toBeHidden();
  });

  test('standalone compliance app is not embedded', async ({ page }) => {
    await authenticateDashboard(page);
    await page.goto('/app?view=compliance');
    await expect(page.locator('html')).not.toHaveClass(/aifw-embed/);
  });

  test('consolidated app playground embeds the canonical /demo route', async ({ page }) => {
    await authenticateDashboard(page);
    await page.goto('/app?view=playground');
    const src = await page.locator('iframe.playground-frame').getAttribute('src');
    expect(src).toBeTruthy();
    const frameURL = new URL(src!, page.url());
    expect(frameURL.pathname).toBe('/demo');
    expect(frameURL.searchParams.get('embed')).toBe('1');
    expect(frameURL.searchParams.get('theme')).toBe('light');
  });

  test('/classic remains removed', async ({ page }) => {
    const response = await page.goto('/classic');
    expect(response?.status()).toBe(404);
  });

  for (const { lens, alias } of [
    { lens: 'overview',    alias: '' },
    { lens: 'security',    alias: 'ciso' },
    { lens: 'compliance',  alias: 'grc' },
    { lens: 'engineering', alias: 'eng' },
    { lens: 'business',    alias: 'biz' },
  ]) {
    test(`visual: demo state - ${lens} lens`, async ({ page }) => {
      const url = alias ? `/demo?lens=${alias}` : '/demo';
      await installDeterministicVisualRun(page);
      await page.goto(url);
      await page.locator('.msg-user').first().waitFor({ timeout: 8000 });
      await expect(page.locator('#scene-typing')).toHaveCount(0);
      await expect(page.locator(
        '#scene-chat :is(.msg-allow,.msg-block,.msg-restricted,.msg-observed)'
      )).toBeVisible();
      await page.locator('#btn-pause').click();
      // Keep the masked audit pill's bounds stable as the live count grows.
      await page.locator('#audit-count').evaluate(element => { element.textContent = '000'; });
      await expect(page).toHaveScreenshot(`landing-${lens}.png`, {
        fullPage: false,
        mask: [
          page.locator('#audit-pulse'),
          page.locator('#sec-attacks'),
          page.locator('#ov-attacks'),
          page.locator('#sec-feed'),
          page.locator('#comp-chain-value'),
          page.locator('#comp-chain'),
        ],
      });
    });
  }
});
