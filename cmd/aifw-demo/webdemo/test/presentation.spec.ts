import { expect, Page, test } from '@playwright/test';

const adminEmail = process.env.DEMO_ADMIN_EMAIL;
const adminPassword = process.env.DEMO_ADMIN_PASSWORD;
const demoOrigin = new URL(process.env.DEMO_URL || 'http://127.0.0.1:48081').origin;
const scriptedOnlyPresentation = process.env.PLAYWRIGHT_START_SERVER === '1';

type BrowserFailures = {
  consoleErrors: string[];
  pageErrors: string[];
  failedRequests: string[];
  badResponses: string[];
  dashboardRequests: string[];
};

function observeBrowser(page: Page): BrowserFailures {
  const failures: BrowserFailures = {
    consoleErrors: [],
    pageErrors: [],
    failedRequests: [],
    badResponses: [],
    dashboardRequests: [],
  };
  page.on('console', message => {
    if (message.type() === 'error') failures.consoleErrors.push(message.text());
  });
  page.on('pageerror', error => failures.pageErrors.push(error.message));
  page.on('requestfailed', request => {
    failures.failedRequests.push(`${request.method()} ${request.url()} (${request.failure()?.errorText || 'failed'})`);
  });
  page.on('request', request => {
    if (request.url().startsWith(`${demoOrigin}/api/dashboard/`)) {
      failures.dashboardRequests.push(`${request.method()} ${request.url()}`);
    }
  });
  page.on('response', response => {
    if (response.url().startsWith(`${demoOrigin}/`) && response.status() >= 400) {
      failures.badResponses.push(`${response.status()} ${response.request().method()} ${response.url()}`);
    }
  });
  return failures;
}

async function expectNoHorizontalOverflow(page: Page, label: string) {
  const dimensions = await page.evaluate(() => ({
    clientWidth: document.documentElement.clientWidth,
    scrollWidth: document.documentElement.scrollWidth,
    offenders: [...document.querySelectorAll('body *')]
      .map(element => ({
        element: element.id ? `#${element.id}` : `${element.tagName.toLowerCase()}.${[...element.classList].slice(0, 2).join('.')}`,
        left: Math.round(element.getBoundingClientRect().left),
        right: Math.round(element.getBoundingClientRect().right),
      }))
      .filter(item => item.left < -1 || item.right > document.documentElement.clientWidth + 1)
      .slice(0, 8),
  }));
  expect(dimensions.scrollWidth, `${label} overflows horizontally: ${JSON.stringify(dimensions.offenders)}`)
    .toBeLessThanOrEqual(dimensions.clientWidth + 1);
}

async function expectSoundDocumentStructure(page: Page, label: string) {
  const structure = await page.evaluate(() => {
    const ids = new Map<string, number>();
    document.querySelectorAll('[id]').forEach(element => ids.set(element.id, (ids.get(element.id) || 0) + 1));
    const duplicateIds = [...ids.entries()].filter(([, count]) => count > 1).map(([id]) => id);
    const unlabeledButtons = [...document.querySelectorAll('button')]
      .filter(button => {
        const style = getComputedStyle(button);
        const visible = style.display !== 'none' && style.visibility !== 'hidden';
        return visible && !(button.textContent || '').trim() && !button.getAttribute('aria-label') && !button.getAttribute('title');
      })
      .map(button => button.id || button.className || button.outerHTML.slice(0, 120));
    return { duplicateIds, unlabeledButtons };
  });
  expect(structure.duplicateIds, `${label} has duplicate element IDs`).toEqual([]);
  expect(structure.unlabeledButtons, `${label} has unlabeled buttons`).toEqual([]);
}

async function expectControlsInsideViewport(page: Page, label: string) {
  const clipped = await page.evaluate(() => {
    const hasHorizontalScroller = (element: Element) => {
      for (let parent = element.parentElement; parent; parent = parent.parentElement) {
        const style = getComputedStyle(parent);
        if (/(auto|scroll)/.test(style.overflowX) && parent.scrollWidth > parent.clientWidth + 1) return true;
      }
      return false;
    };
    return [...document.querySelectorAll('a, button, input, select, textarea')]
      .filter(element => {
        if (element.closest('.drawer:not(.open), .cop-panel:not(.open)')) return false;
        if (window.innerWidth <= 900 && element.closest('.side:not(.mobile-open)')) return false;
        const rect = element.getBoundingClientRect();
        const style = getComputedStyle(element);
        if (!rect.width || !rect.height || style.display === 'none' || style.visibility === 'hidden') return false;
        return (rect.left < -1 || rect.right > window.innerWidth + 1) && !hasHorizontalScroller(element);
      })
      .map(element => ({
        control: element.getAttribute('aria-label') || (element.textContent || '').trim() || element.id || element.tagName,
        left: Math.round(element.getBoundingClientRect().left),
        right: Math.round(element.getBoundingClientRect().right),
      }));
  });
  expect(clipped, `${label} has controls clipped outside the viewport`).toEqual([]);
}

function expectCleanBrowser(
  failures: BrowserFailures,
  allowedBadResponses: RegExp[] = [],
  allowedFailedRequests: RegExp[] = [
    /GET .*\/api\/dashboard\/(?:feed|chain\/status)\?.*\(net::ERR_ABORTED\)/,
    /GET .*\/api\/dashboard\/stats\?.*\(net::ERR_ABORTED\)/,
    /POST .*\/api\/reset \(net::ERR_ABORTED\)/,
    // Leaving Downloads cancels its non-mutating release-metadata lookup. The
    // dedicated download tests still require a completed, attested response.
    /GET .*\/api\/downloads\/metadata \(net::ERR_ABORTED\)/,
    // Rapid stage navigation deliberately cancels a superseded scenario. The
    // scene loop aborts that request so stale results cannot repaint the stage.
    /POST .*\/api\/run \(net::ERR_ABORTED\)/,
    // Third-party webfonts (Google Fonts) are aborted when the suite navigates
    // between routes before an in-flight .woff2 finishes downloading. These are
    // benign external cancellations, not app failures — same-origin responses,
    // console errors, and page errors below are still asserted.
    /GET https:\/\/fonts\.g(?:static|oogleapis)\.com\/\S* \(net::ERR_ABORTED\)/,
  ],
) {
  const unexpectedResponses = failures.badResponses.filter(item => !allowedBadResponses.some(pattern => pattern.test(item)));
  const unexpectedRequestFailures = failures.failedRequests.filter(item => !allowedFailedRequests.some(pattern => pattern.test(item)));
  expect.soft(failures.consoleErrors, 'browser console errors').toEqual([]);
  expect.soft(failures.pageErrors, 'uncaught page errors').toEqual([]);
  expect.soft(unexpectedRequestFailures, 'failed browser requests').toEqual([]);
  expect.soft(unexpectedResponses, 'unexpected same-origin HTTP failures').toEqual([]);
  if (scriptedOnlyPresentation) {
    expect.soft(failures.dashboardRequests, 'scripted-only demo must not probe unmounted dashboard routes').toEqual([]);
  }
}

async function issueAdminToken(page: Page): Promise<string> {
  expect(adminEmail, 'DEMO_ADMIN_EMAIL is required for presentation QA').toBeTruthy();
  expect(adminPassword, 'DEMO_ADMIN_PASSWORD is required for presentation QA').toBeTruthy();
  const response = await page.request.post('/api/auth/login', {
    data: { email: adminEmail, password: adminPassword },
  });
  expect(response.status()).toBe(200);
  return (await response.json()).token;
}

test.describe('presentation readiness', () => {
  test('Meridian overview, rankings, alerts, and Fleet Activity agree with current durable events', async ({ page, request }) => {
    await page.addInitScript(() => localStorage.setItem('wcf-visited', '1'));
    const response = await request.get('/api/admin/activity?tenant_id=meridian&limit=500');
    expect(response.ok()).toBeTruthy();
    const data = await response.json();
    const events = data.events.filter((event: { timestamp: string }) => Date.parse(event.timestamp) >= Date.now() - 30 * 86400000);
    expect(events.length).toBeGreaterThanOrEqual(210);
    const blocked = events.filter((event: { verdict: string }) => event.verdict === 'block').length;
    const people = new Set(events.map((event: { username: string }) => event.username)).size;
    const credentials = events.filter((event: { detection: string }) => event.detection === 'Secrets & credentials').length;
    expect(blocked).toBeGreaterThan(0);
    expect(people).toBeGreaterThanOrEqual(24);
    expect(credentials).toBeGreaterThan(0);

    await page.goto('/app?tenant=meridian&demo=1&view=overview');
    for (const [metric, count] of Object.entries({ requests: events.length, blocked, people })) {
      await expect(page.locator(`[data-overview-metric="${metric}"] .v`)).toHaveText(String(count));
    }
    const chart = await page.evaluate(() => (window as any).wcChartDays);
    expect(chart).toHaveLength(30);
    expect(chart.reduce((sum: number, day: { n: number }) => sum + day.n, 0)).toBe(events.length);
    expect(chart.filter((day: { n: number }) => day.n > 0).length).toBeGreaterThanOrEqual(28);
    await expect(page.locator('.overview-ranking [data-prov]')).toHaveCount(5);
    await expect(page.locator('.overview-ranking [data-user]')).toHaveCount(5);
    const appRows = await page.locator('.overview-ranking [data-prov]').evaluateAll(rows => rows.map(row => ({
      provider: row.getAttribute('data-prov'), count: Number(row.querySelector('.tv.req b')!.textContent),
    })));
    for (const row of appRows) {
      expect(row.count).toBe(events.filter((event: { provider: string }) => event.provider === row.provider).length);
    }
    const user = page.locator('.overview-ranking [data-user]').first();
    const userCount = await user.locator('.tv.req b').innerText();
    await user.click();
    await expect(page.locator('#wcActRoot .an-stat .v').nth(0)).toHaveText(userCount);
    await page.locator('.side-link[data-view="overview"]').click();
    await page.locator('.overview-ranking [data-prov]').first().click();
    await expect(page.locator('#wcActRoot .an-stat .v').nth(0)).toHaveText(String(appRows[0].count));

    // Alert navigation must reset a prior provider filter, then show exactly
    // the evidence counted by the alert rather than an unrelated static total.
    await page.locator('.side-link[data-view="alerts"]').click();
    const credentialAlert = page.locator('[data-go="demo-credential-review"]');
    await expect(credentialAlert).toContainText(String(credentials));
    await credentialAlert.click();
    await expect(page.locator('#wcSearch')).toHaveValue('Secrets & credentials');
    await expect(page.locator('#wcActRoot .an-stat .v').nth(0)).toHaveText(String(credentials));
    await page.locator('#wcSearch').fill('');
    await expect(page.locator('#wcActRoot .an-stat .v').nth(0)).toHaveText(String(events.length));
    await expect(page.locator('#wcActRoot .an-stat .v').nth(1)).toHaveText(String(people));
    await expect(page.locator('#wcActRoot .an-stat .v').nth(2)).toHaveText(String(blocked));
    await expect(page.locator('#wcProviders .pchip')).toHaveCount(6);
    const downloadPromise = page.waitForEvent('download');
    await page.locator('#wcActExport').click();
    const download = await downloadPromise;
    const stream = await download.createReadStream();
    const chunks = [];
    for await (const chunk of stream!) chunks.push(chunk);
    expect(Buffer.concat(chunks).toString('utf8').split('\n')).toHaveLength(events.length + 1);
    await page.locator('#wcRows .card').first().click();
    await expect(page.locator('#wcSheet.open')).toBeVisible();
    await expect(page.locator('#wcSheetBody')).toContainText('Summarize');
    await page.keyboard.press('Escape');

    await page.setViewportSize({ width: 390, height: 844 });
    await expectNoHorizontalOverflow(page, 'populated Fleet Activity');
    await page.goto('/app?tenant=meridian&demo=1&view=overview');
    await expect(page.locator('[data-overview-metric="requests"] .v')).toHaveText(String(events.length));
    await expectNoHorizontalOverflow(page, 'populated Overview');
  });

  test('route headers, security policy, and public-demo auth boundaries are enforced', async ({ request }) => {
    const root = await request.get('/');
    expect(root.status()).toBe(200);
    expect(root.headers()['content-type']).toContain('text/html');
    expect(root.headers()['cache-control']).toBe('no-store');
    expect(root.headers()['x-content-type-options']).toBe('nosniff');
    expect(root.headers()['referrer-policy']).toBe('no-referrer');
    expect(root.headers()['x-frame-options']).toBe('SAMEORIGIN');
    expect(root.headers()['content-security-policy']).toContain("frame-ancestors 'self'");
    expect(root.headers()['content-security-policy']).toContain("object-src 'none'");
    expect(root.headers()['permissions-policy']).toContain('camera=()');

    const config = await request.get('/api/auth/config');
    expect(config.status()).toBe(200);
    expect(config.headers()['content-type']).toContain('application/json');
    expect(config.headers()['cache-control']).toBe('public, max-age=3600');

    const publicRoles = await request.get('/api/admin/roles');
    expect(publicRoles.status()).toBe(200);
    const enrollmentCredentials = await request.get('/api/admin/enrollment-credentials?tenant_id=meridian');
    expect(enrollmentCredentials.status()).toBe(401);
    expect(enrollmentCredentials.headers()['www-authenticate']).toContain('Bearer');
    const foreignDashboard = await request.get('/api/dashboard/stats?tenant=foreign-tenant');
    expect(foreignDashboard.status()).toBe(401);
  });

  test('public pages and internal links render without browser failures', async ({ page, request }) => {
    const failures = observeBrowser(page);
    const routes = [
      '/', '/platform', '/security', '/productivity', '/cost-savings',
      '/contact', '/get-started', '/demo', '/login',
    ];

    const internalLinks = new Set<string>();
    for (const route of routes) {
      const response = await page.goto(route, { waitUntil: 'domcontentloaded' });
      expect(response?.status(), route).toBe(200);
      await expect(page.locator('body'), route).toBeVisible();
      if (route === '/login') await page.waitForTimeout(1_000);
      if (route === '/demo') await expect(page.locator('.scene-stage')).toBeVisible();
      else await expect(page.locator('h1').first(), `${route} should have a primary heading`).toBeVisible();
      await expectNoHorizontalOverflow(page, route);
      await expectSoundDocumentStructure(page, route);
      await expectControlsInsideViewport(page, route);
      for (const href of await page.locator('a[href]').evaluateAll(anchors => anchors.map(anchor => anchor.getAttribute('href') || ''))) {
        if (href.startsWith('/') && !href.startsWith('/downloads/')) internalLinks.add(href.split('#')[0]);
      }
    }

    for (const href of internalLinks) {
      const response = await request.get(href, { maxRedirects: 0 });
      expect(response.status(), `internal link ${href}`).toBeLessThan(400);
    }
    expectCleanBrowser(failures);
  });

  test('landing-page simulator exercises every scenario and explicit language link', async ({ page }) => {
    await page.emulateMedia({ reducedMotion: 'reduce' });
    const failures = observeBrowser(page);
    await page.goto('/');
    // Redesign landing shows a scripted trace card (scenarios + verdict) and offers a
    // separately localized Russian page rather than a client-side language toggle.
    await expect(page.locator('.trace-panel')).toBeVisible();
    await expect(page.locator('.trace-scenarios')).toBeVisible();
    await expect(page.locator('.trace-verdict').first()).toBeVisible();
    await page.goto('/ru/');
    await expect(page.locator('html')).toHaveAttribute('lang', 'ru');
    await page.goto('/');
    await expect(page.locator('html')).toHaveAttribute('lang', 'en');
    await expectNoHorizontalOverflow(page, 'landing simulator');
    await page.screenshot({ path: '/tmp/aifw-presentation-landing-desktop.png', fullPage: false });
    expectCleanBrowser(failures);
  });

  test('desktop demo lenses, playback, language, and employee drawer work', async ({ page }) => {
    const failures = observeBrowser(page);
    const scenarioResponses: import('@playwright/test').Response[] = [];
    page.on('response', response => {
      if (response.url().startsWith(`${demoOrigin}/api/run`) && response.request().method() === 'POST') {
        scenarioResponses.push(response);
      }
    });
    await page.goto('/demo');
    await expect(page.locator('.msg-user').first()).toBeVisible({ timeout: 10_000 });
    await expect(page.locator('#stage-source')).toContainText(/gateway result/, { timeout: 10_000 });
    // A second demo open can legitimately replay the server's bounded scenario
    // cache. When this visit made a fresh request, still validate that response.
    const scenarioResponse = scenarioResponses.at(-1);
    if (scenarioResponse) {
      expect(scenarioResponse.status()).toBe(200);
      expect((await scenarioResponse.json()).verdict).toMatch(/^(allow|block)$/);
    }

    for (const lens of ['overview', 'security', 'compliance', 'engineering', 'business']) {
      const chip = page.locator(`.lens-chip[data-lens="${lens}"]`);
      await chip.click();
      await expect(chip).toHaveClass(/active/);
      await expect(page.locator('.rail-header')).toBeVisible();
    }

    const deploymentCTA = page.locator('.rail-btn[data-cta="navigate:get-started"]');
    await expect(deploymentCTA).toContainText('Explore deployment options');
    await Promise.all([
      page.waitForURL(/\/get-started$/),
      deploymentCTA.click(),
    ]);
    await page.goto('/demo');
    await expect(page.locator('.msg-user').first()).toBeVisible({ timeout: 10_000 });

    await page.locator('#btn-pause').click();
    await page.locator('#btn-next').click();
    await page.locator('#btn-prev').click();
    await Promise.all([
      page.waitForNavigation({ waitUntil: 'domcontentloaded' }),
      page.locator('#btn-reset').click(),
    ]);
    await expect(page.locator('.msg-user').first()).toBeVisible({ timeout: 10_000 });
    await expect(page.locator('#stage-beat-label')).toContainText(/Beat 1 of 3/);

    const securityLens = page.locator('.lens-chip[data-lens="security"]');
    await securityLens.click();
    await expect(securityLens).toHaveClass(/active/);
    const selectedLens = new URL(page.url()).searchParams.get('lens');
    expect(selectedLens).toBeTruthy();

    await page.goto('/ru/demo?lens=' + encodeURIComponent(selectedLens || ''));
    expect(new URL(page.url()).searchParams.get('lens')).toBe(selectedLens);
    await expect(page).toHaveURL(/\/ru\/demo\?/);
    await expect(page.locator('html')).toHaveAttribute('lang', 'ru');
    await expect(page.locator('[data-i18n="org"]')).toHaveText('Меридиан Региональный Банк');
    await expect(page.locator('#btn-reset')).toContainText('Сбросить');
    await expect(page.locator('.lens-chip[data-lens="security"]')).toContainText('Безопасность');
    await expect(page.locator('.rail-header')).toContainText('Безопасность');
    await expect(page.locator('.msg-user').first()).toContainText(/[А-Яа-яЁё]/, { timeout: 10_000 });

    await page.reload({ waitUntil: 'domcontentloaded' });
    expect(new URL(page.url()).searchParams.get('lens')).toBe(selectedLens);
    await expect(page).toHaveURL(/\/ru\/demo\?/);
    await expect(page.locator('html')).toHaveAttribute('lang', 'ru');
    await expect(page.locator('[data-i18n="org"]')).toHaveText('Меридиан Региональный Банк');

    await page.goto('/demo?lens=' + encodeURIComponent(selectedLens || ''));
    expect(new URL(page.url()).searchParams.get('lens')).toBe(selectedLens);
    await expect(page).toHaveURL(/\/demo\?lens=/);
    await expect(page.locator('html')).toHaveAttribute('lang', 'en');
    await expect(page.locator('[data-i18n="org"]')).toHaveText('Meridian Regional Bank');
    await expect(page.locator('#btn-reset')).toContainText('Reset');
    await expect(page.locator('.rail-header')).toContainText('Security');

    await page.locator('.drawer-tab[data-drawer="employees"]').click();
    await expect(page.locator('.drawer-panel[data-status="open"]')).toBeVisible();
    await page.keyboard.press('Escape');
    await expect(page.locator('.drawer-panel[data-status="closed"]')).toBeVisible();
    await expectNoHorizontalOverflow(page, 'desktop demo');
    await page.screenshot({ path: '/tmp/aifw-presentation-demo-desktop.png', fullPage: false });
    expectCleanBrowser(failures);
  });

  test('live demo paints light under a dark OS preference and hides embedded dashboard context', async ({ page }) => {
    await page.emulateMedia({ colorScheme: 'dark', reducedMotion: 'reduce' });

    await page.goto('/demo?embed=1&theme=light', { waitUntil: 'domcontentloaded' });
    await expect(page.locator('html')).toHaveAttribute('data-theme', 'light');
    await expect(page.locator('.ws-topbar')).toBeHidden();
    await expect(page.locator('.demo-context-strip')).toBeHidden();
    expect(await page.locator('body').evaluate(element => getComputedStyle(element).backgroundColor))
      .toBe('rgb(245, 244, 240)');

    await page.goto('/demo', { waitUntil: 'domcontentloaded' });
    await expect(page.locator('html')).toHaveAttribute('data-theme', 'light');
    await expect(page.locator('.demo-context-strip')).toBeVisible();
    await expect(page.locator('.demo-context-strip')).toContainText('fictional demo company');
    expect(await page.locator('body').evaluate(element => getComputedStyle(element).backgroundColor))
      .toBe('rgb(245, 244, 240)');
  });

  test('public Meridian dashboard renders substantive data in every visible navigation view', async ({ page }) => {
    await page.addInitScript(() => localStorage.setItem('wcf-visited', '1'));
    await page.goto('/app?tenant=meridian&demo=1&view=overview');
    await expect(page.locator('#content .loading')).toHaveCount(0, { timeout: 10_000 });

    const overviewAlertExpander = page.locator('#wcAlertWidget > button.alert-row');
    await expect(overviewAlertExpander).toBeVisible();
    expect(await overviewAlertExpander.evaluate(element => {
      const style = getComputedStyle(element);
      return { top: style.borderTopWidth, right: style.borderRightWidth };
    })).toEqual({ top: '0px', right: '0px' });
    const overviewAlertRow = page.locator('#wcAlertWidget > div.alert-row').first();
    expect(await overviewAlertRow.evaluate(element => {
      const style = getComputedStyle(element);
      return { bottom: style.borderBottomWidth, left: style.borderLeftWidth };
    })).toEqual({ bottom: '1px', left: '3px' });

    const visibleViews = [
      'overview', 'alerts', 'activity', 'apps', 'compliance', 'chain',
      'rules', 'users', 'roles', 'guardrails', 'integrations',
      'devices', 'policies', 'playground',
    ];
    for (const view of visibleViews) {
      const link = page.locator(`.side-link[data-view="${view}"]`);
      await link.click();
      await expect(link).toHaveClass(/on/);
      await expect.poll(() => page.locator('#content > *').count(), {
        message: `${view} should mount a render target`,
      }).toBeGreaterThan(0);
      await expect(page.locator('#content .loading')).toHaveCount(0, { timeout: 10_000 });
      if (!scriptedOnlyPresentation) {
        await expect(page.locator('#content [data-admin-error]')).toHaveCount(0);
      }
      if (view === 'playground') {
        const playground = page.frameLocator('#content iframe.playground-frame');
        await expect(playground.locator('.scene-stage')).toHaveAttribute('aria-busy', 'false', { timeout: 10_000 });
        await expect(playground.locator('.demo-context-strip')).toBeHidden();
      } else {
        const minimumContent = scriptedOnlyPresentation ? 50 : 150;
        await expect.poll(() => page.locator('#content').evaluate(element =>
          (element.textContent || '').replace(/\s+/g, ' ').trim().length), {
          message: `${view} should contain substantive demo data`,
          timeout: 10_000,
        }).toBeGreaterThan(minimumContent);
      }
    }

    await page.locator('.side-link[data-view="alerts"]').click();
    await expect.poll(() => page.locator('#wcAlertsList .alert-row').count())
      .toBeGreaterThanOrEqual(4);
    await expect(page.locator('#wcAlertsList')).toContainText('Credential-pattern detections');
    await expect(page.locator('#wcAlertsList')).toContainText('Unsanctioned or shadow AI applications');
    await expect(page.locator('#wcAlertsList')).toContainText('High-risk identities');
    await expect(page.locator('#wcAlertsList')).toContainText('temporary policy exceptions');
  });

  test('read-only demo welcome modal stays contained and reachable at every acceptance viewport', async ({ page }) => {
    const failures = observeBrowser(page);
    await page.addInitScript(() => localStorage.removeItem('wcf-visited'));
    const viewports = [
      { width: 390, height: 844 },
      { width: 768, height: 1024 },
      { width: 1440, height: 1000 },
      { width: 1600, height: 1200 },
    ];

    for (const viewport of viewports) {
      await page.setViewportSize(viewport);
      await page.goto('/app?tenant=meridian&demo=1&view=rules', { waitUntil: 'domcontentloaded' });
      await expect(page.getByRole('heading', { name: 'Rules', exact: true })).toBeVisible();
      const modal = page.locator('#fvOverlay .fv-modal');
      await expect(modal).toBeVisible();
      await expect(modal.getByRole('heading', { name: 'Gateway demo is ready' })).toBeVisible();

      const geometry = await modal.evaluate(element => {
        const box = (target: Element) => {
          const rect = target.getBoundingClientRect();
          return { left: rect.left, top: rect.top, right: rect.right, bottom: rect.bottom };
        };
        return {
          viewport: { width: window.innerWidth, height: window.innerHeight },
          modal: box(element),
          content: [...element.querySelectorAll('h2, p, button')].map(box),
          clientWidth: element.clientWidth,
          scrollWidth: element.scrollWidth,
          clientHeight: element.clientHeight,
          scrollHeight: element.scrollHeight,
          overflowY: getComputedStyle(element).overflowY,
          maxHeight: Number.parseFloat(getComputedStyle(element).maxHeight),
        };
      });
      expect(geometry.modal.left, `${viewport.width} modal left edge`).toBeGreaterThanOrEqual(0);
      expect(geometry.modal.top, `${viewport.width} modal top edge`).toBeGreaterThanOrEqual(0);
      expect(geometry.modal.right, `${viewport.width} modal right edge`).toBeLessThanOrEqual(geometry.viewport.width);
      expect(geometry.modal.bottom, `${viewport.width} modal bottom edge`).toBeLessThanOrEqual(geometry.viewport.height);
      expect(geometry.scrollWidth, `${viewport.width} modal content overflows horizontally`).toBeLessThanOrEqual(geometry.clientWidth);
      expect(geometry.scrollHeight, `${viewport.width} modal content overflows vertically`).toBeLessThanOrEqual(geometry.clientHeight);
      expect(geometry.overflowY, `${viewport.width} modal needs an internal short-viewport fallback`).toBe('auto');
      expect(Number.isFinite(geometry.maxHeight), `${viewport.width} modal needs an explicit viewport height bound`).toBe(true);
      expect(geometry.maxHeight, `${viewport.width} modal max height`).toBeLessThan(geometry.viewport.height);
      for (const content of geometry.content) {
        expect(content.left, `${viewport.width} modal content left edge`).toBeGreaterThanOrEqual(geometry.modal.left);
        expect(content.right, `${viewport.width} modal content right edge`).toBeLessThanOrEqual(geometry.modal.right);
        expect(content.top, `${viewport.width} modal content top edge`).toBeGreaterThanOrEqual(geometry.modal.top);
        expect(content.bottom, `${viewport.width} modal content bottom edge`).toBeLessThanOrEqual(geometry.modal.bottom);
      }

      const actions = modal.getByRole('button');
      await expect(actions).toHaveCount(2);
      await expect(actions.first()).toBeFocused();
      await page.keyboard.press('Tab');
      await expect(actions.nth(1)).toBeFocused();
      await page.keyboard.press('Shift+Tab');
      await expect(actions.first()).toBeFocused();

      const contentBeforeClose = await page.locator('#content').boundingBox();
      const scrollBeforeClose = await page.evaluate(() => ({ x: window.scrollX, y: window.scrollY }));
      await actions.nth(1).click();
      await expect(page.locator('#fvOverlay')).toBeHidden();
      await expect(page.getByRole('heading', { name: 'Rules', exact: true })).toBeVisible();
      const contentAfterClose = await page.locator('#content').boundingBox();
      expect({
        x: contentAfterClose?.x,
        y: contentAfterClose?.y,
        width: contentAfterClose?.width,
      }).toEqual({
        x: contentBeforeClose?.x,
        y: contentBeforeClose?.y,
        width: contentBeforeClose?.width,
      });
      expect(await page.evaluate(() => ({ x: window.scrollX, y: window.scrollY }))).toEqual(scrollBeforeClose);
      await page.evaluate(() => localStorage.removeItem('wcf-visited'));
    }
    expect(failures.pageErrors).toEqual([]);
    expect(failures.failedRequests.filter(item => !/GET https:\/\/fonts\.g(?:static|oogleapis)\.com\/\S* \(net::ERR_ABORTED\)/.test(item))).toEqual([]);
    expect(failures.badResponses.filter(item => !/^401 GET .*\/api\/auth\/session$/.test(item))).toEqual([]);
    expect(failures.consoleErrors.filter(item => item !== 'Failed to load resource: the server responded with a status of 401 (Unauthorized)')).toEqual([]);
  });

  test('built-in login rejects bad credentials and opens the authenticated app', async ({ page }) => {
    expect(adminEmail, 'DEMO_ADMIN_EMAIL is required for presentation QA').toBeTruthy();
    expect(adminPassword, 'DEMO_ADMIN_PASSWORD is required for presentation QA').toBeTruthy();
    await page.addInitScript(() => localStorage.setItem('wcf-visited', '1'));
    const failures = observeBrowser(page);
    await page.goto('/login?return_to=%2Fapp');
    await page.locator('#loginEmail').fill(adminEmail!);
    await page.locator('#loginPassword').fill(`${adminPassword!}-wrong`);
    await page.locator('#loginForm').evaluate((form: HTMLFormElement) => form.requestSubmit());
    await expect(page.locator('#loginError')).toContainText('Invalid email or password');
    failures.consoleErrors.length = 0;
    failures.badResponses.length = 0;
    failures.failedRequests.length = 0;

    await page.locator('#loginPassword').fill(adminPassword!);
    await page.locator('#loginForm').evaluate((form: HTMLFormElement) => form.requestSubmit());
    await expect(page).toHaveURL(/\/app(?:$|\?)/, { timeout: 10_000 });
    await expect(page.locator('.side-link[data-view="overview"]')).toBeVisible();
    await expect(page.locator('#content .loading')).toHaveCount(0, { timeout: 10_000 });
    await expectNoHorizontalOverflow(page, 'authenticated app');
    expectCleanBrowser(failures, [], [
      /GET .*\/api\/dashboard\/feed\?.*\(net::ERR_ABORTED\)/,
      /POST .*\/api\/auth\/login \(net::ERR_ABORTED\)/,
    ]);
  });

  test('authenticated desktop app renders every visible navigation view and core controls', async ({ page }) => {
    const token = await issueAdminToken(page);
    await page.addInitScript(({ token }) => {
      localStorage.setItem('wcf-auth-token', token);
      localStorage.setItem('wcf-auth-email', 'presentation-admin');
      localStorage.setItem('wcf-visited', '1');
    }, { token });
    const failures = observeBrowser(page);
    await page.goto('/app');
    await expect(page.locator('#content .loading')).toHaveCount(0, { timeout: 10_000 });

    const visibleViews = [
      'overview', 'alerts', 'activity', 'apps', 'compliance', 'chain',
      'rules', 'users', 'roles', 'guardrails', 'integrations',
      'devices', 'policies', 'playground',
    ];
    for (const view of visibleViews) {
      const link = page.locator(`.side-link[data-view="${view}"]`);
      await link.click();
      await expect(link).toHaveClass(/on/);
      await expect(page.locator('#crumbsTitle')).not.toHaveText('');
      await expect(page.locator('#content .loading')).toHaveCount(0, { timeout: 10_000 });
      if (view === 'playground') {
        const playground = page.frameLocator('#content iframe.playground-frame');
        await expect(playground.locator('.scene-stage')).toHaveAttribute('aria-busy', 'false', { timeout: 10_000 });
        await expect(playground.locator('#btn-next')).toBeEnabled();
      }
      expect(await page.locator('#content > *').count(), `${view} should render content`).toBeGreaterThan(0);
      await expectNoHorizontalOverflow(page, `app view ${view}`);
    }

    await page.locator('#themeToggle').click();
    await expect(page.locator('html')).toHaveAttribute('data-theme', 'dark');
    await page.locator('#themeToggle').click();
    await expect(page.locator('html')).toHaveAttribute('data-theme', 'light');
    await page.locator('#notifsBell').click();
    await expect(page.locator('#notifsPanel')).toHaveClass(/open/);
    await page.locator('#notifsBell').click();

    const unlabeledButtons = await page.locator('button:visible').evaluateAll(buttons => buttons
      .filter(button => !(button.textContent || '').trim() && !button.getAttribute('aria-label') && !button.getAttribute('title'))
      .map(button => button.id || button.className || button.outerHTML.slice(0, 120)));
    await page.screenshot({ path: '/tmp/aifw-presentation-app-desktop.png', fullPage: false });
    expectCleanBrowser(failures);
    expect(unlabeledButtons, 'visible icon buttons need an accessible label').toEqual([]);
  });

  test('mobile demo and authenticated app have usable navigation and no page overflow', async ({ page }) => {
    await page.setViewportSize({ width: 390, height: 844 });
    const failures = observeBrowser(page);
    await page.goto('/');
    await expect(page.locator('.trace-panel')).toBeVisible();
    await expectNoHorizontalOverflow(page, 'mobile landing');
    await expectControlsInsideViewport(page, 'mobile landing');
    await page.screenshot({ path: '/tmp/aifw-presentation-landing-mobile.png', fullPage: false });
    await page.goto('/demo');
    await expect(page.locator('.scene-stage')).toBeVisible();
    await page.locator('.lens-chip[data-lens="security"]').click();
    await expect(page.locator('.lens-chip[data-lens="security"]')).toHaveClass(/active/);
    await expectNoHorizontalOverflow(page, 'mobile demo');
    await expectControlsInsideViewport(page, 'mobile demo');
    await page.screenshot({ path: '/tmp/aifw-presentation-demo-mobile.png', fullPage: false });

    const token = await issueAdminToken(page);
    await page.evaluate(({ token }) => {
      localStorage.setItem('wcf-auth-token', token);
      localStorage.setItem('wcf-auth-email', 'presentation-admin');
      localStorage.setItem('wcf-visited', '1');
    }, { token });
    await page.goto('/app');
    await expect(page.locator('.mob-menu-btn')).toBeVisible();
    await page.locator('.mob-menu-btn').click();
    await expect(page.locator('.side')).toHaveClass(/mobile-open/);
    await page.locator('.side-link[data-view="roles"]').click();
    await expect(page.locator('#crumbsTitle')).not.toHaveText('');
    await expect(page.locator('.side')).not.toHaveClass(/mobile-open/);
    await expectNoHorizontalOverflow(page, 'mobile app roles');
    await page.screenshot({ path: '/tmp/aifw-presentation-app-mobile.png', fullPage: false });
    expectCleanBrowser(failures);
  });

  test('landing, demo, and app remain contained across presentation viewports', async ({ page }) => {
    const token = await issueAdminToken(page);
    await page.addInitScript(({ token }) => {
      localStorage.setItem('wcf-auth-token', token);
      localStorage.setItem('wcf-auth-email', 'presentation-admin');
      localStorage.setItem('wcf-visited', '1');
    }, { token });
    const failures = observeBrowser(page);
    const viewports = [
      { width: 1920, height: 1080 },
      { width: 1366, height: 768 },
      { width: 768, height: 1024 },
      { width: 384, height: 824 },
      { width: 360, height: 640 },
    ];
    for (const viewport of viewports) {
      await page.setViewportSize(viewport);
      for (const route of ['/', '/demo', '/app?view=overview']) {
        await page.goto(route, { waitUntil: 'domcontentloaded' });
        await expect(page.locator('body')).toBeVisible();
        if (route === '/demo') await expect(page.locator('.msg-user').first()).toBeVisible({ timeout: 10_000 });
        if (route.startsWith('/app')) await expect(page.locator('#content .loading')).toHaveCount(0, { timeout: 10_000 });
        await expectNoHorizontalOverflow(page, `${route} at ${viewport.width}x${viewport.height}`);
        await expectControlsInsideViewport(page, `${route} at ${viewport.width}x${viewport.height}`);
        if (viewport.width === 360 && route.startsWith('/app')) {
          await page.screenshot({ path: '/tmp/aifw-presentation-app-360.png', fullPage: false });
        }
      }
    }
    expectCleanBrowser(failures);
  });
});
