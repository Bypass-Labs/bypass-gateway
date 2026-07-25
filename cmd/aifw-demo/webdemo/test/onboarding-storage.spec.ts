import { expect, test, type Page } from '@playwright/test';
import { join } from 'node:path';

const webdemoDir = join(process.cwd(), 'cmd/aifw-demo/webdemo');
const onboardingPath = join(webdemoDir, 'onboarding.html');
const apiPath = join(webdemoDir, 'api.js');

async function prepareOnboarding(page: Page) {
  await page.addInitScript(() => {
    if (location.pathname === '/onboarding') {
      localStorage.setItem('wcf-auth-token', 'onboarding-browser-test');
      localStorage.setItem('wcf-auth-email', 'admin@example.com');
    }
    if (!sessionStorage.getItem('onboarding-test-seeded')) {
      for (const key of ['wcf-app-id', 'wcf-onboarding', 'wcf-ob-tenant-url', 'wcf-ob-app-id']) {
        localStorage.setItem(key, 'other-tenant-value');
      }
      sessionStorage.setItem('onboarding-test-seeded', '1');
    }
    Object.defineProperty(navigator, 'clipboard', {
      configurable: true,
      value: {
        writeText: async (value: string) => {
          const target = window as typeof window & { __copiedValues?: string[] };
          (target.__copiedValues ||= []).push(value);
        },
      },
    });
  });

  await page.route('**/onboarding', route => route.fulfill({
    status: 200,
    contentType: 'text/html',
    path: onboardingPath,
  }));
  await page.route('**/static/api.js*', route => route.fulfill({
    status: 200,
    contentType: 'text/javascript',
    path: apiPath,
  }));
  await page.route('**/app**', route => route.fulfill({
    status: 200,
    contentType: 'text/html',
    body: '<!doctype html><title>Dashboard</title>',
  }));
  await page.route('**/api/**', async route => {
    const path = new URL(route.request().url()).pathname;
    const value = path === '/api/org/provision'
      ? {
          ok: true,
          tenant_id: 'presentation-org',
          tenant_url: 'https://presentation.example',
          app_id: 'wcf_presentation_secret',
          email: 'admin@example.com',
        }
      : path === '/api/org/lookup'
        ? { found: false }
      : path === '/api/admin/catalog' || path === '/api/admin/roles'
        ? []
        : {};
    await route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(value) });
  });
}

test.describe('onboarding tenant storage and copy controls', () => {
  test.beforeEach(async ({ page }) => prepareOnboarding(page));

  test('copy feedback follows a successful non-empty clipboard write', async ({ page }) => {
    await page.goto('/onboarding');
    await page.evaluate(() => {
      const source = document.createElement('div');
      source.id = 'copyFixture';
      source.append('tenant enrollment value');
      const button = document.createElement('button');
      button.textContent = 'Copy';
      button.dataset.copyControl = '';
      button.addEventListener('click', () => {
        void (window as typeof window & {
          copyField: (control: HTMLButtonElement, sourceId: string) => Promise<boolean>;
        }).copyField(button, source.id);
      });
      source.append(button);
      document.body.append(source);
    });

    const copyButton = page.locator('#copyFixture button');
    await copyButton.click();
    await expect(copyButton).toHaveText('Copied');
    const copied = await page.evaluate(() => (window as typeof window & { __copiedValues?: string[] }).__copiedValues || []);
    expect(copied).toHaveLength(1);
    expect(copied[0].trim()).not.toBe('');

    const blankResult = await page.evaluate(async () => {
      const source = document.getElementById('copyFixture')!;
      for (const node of Array.from(source.childNodes)) {
        if (node.nodeType === Node.TEXT_NODE) node.textContent = '';
      }
      const button = source.querySelector('button') as HTMLButtonElement;
      button.textContent = 'Copy';
      return await (window as typeof window & {
        copyCode: (control: HTMLButtonElement, sourceId: string) => Promise<boolean>;
      }).copyCode(button, 'copyFixture');
    });
    expect(blankResult).toBe(false);
    await expect(copyButton).toBeDisabled();
    await expect(copyButton).toHaveText('Copy');
    expect(await page.evaluate(() => (window as typeof window & { __copiedValues?: string[] }).__copiedValues || []))
      .toHaveLength(1);
  });

  test('successful provisioning replaces unsafe global state with tenant-scoped values', async ({ page }) => {
    await page.goto('/onboarding');
    await page.locator('#obNext').click();
    await page.locator('.ob-uc-card').first().click();
    await page.locator('#obNext').click();
    await page.locator('#obNext').click();
    await page.locator('#obNext').click();
    await page.locator('#obNext').click();
    await page.waitForURL(/\/app\?tenant=presentation-org&new=1&view=tasks/);

    const stored = await page.evaluate(() => ({
      currentTenant: localStorage.getItem('wcf-tenant'),
      appId: localStorage.getItem('wcf-app-id:presentation-org'),
      tenantUrl: localStorage.getItem('wcf-ob-tenant-url:presentation-org'),
      enrollmentAppId: localStorage.getItem('wcf-ob-app-id:presentation-org'),
      owner: localStorage.getItem('wcf-ob-owner:presentation-org'),
      tasks: JSON.parse(localStorage.getItem('wcf-onboarding:presentation-org') || '[]'),
      legacy: ['wcf-app-id', 'wcf-onboarding', 'wcf-ob-tenant-url', 'wcf-ob-app-id']
        .map(key => localStorage.getItem(key)),
    }));

    expect(stored.currentTenant).toBe('presentation-org');
    expect(stored.appId).toBe('wcf_presentation_secret');
    expect(stored.tenantUrl).toBe('https://presentation.example');
    expect(stored.enrollmentAppId).toBe('wcf_presentation_secret');
    expect(stored.owner).toBe('admin@example.com');
    expect(stored.legacy).toEqual([null, null, null, null]);
    expect(stored.tasks).toHaveLength(3);
    expect(stored.tasks).toEqual(expect.arrayContaining([
      expect.objectContaining({ completion_scope: 'local_setup_progress', evidence: false }),
    ]));
  });

  test('an unprovisioned user uses anonymous public enrichment and finishes setup', async ({ page }) => {
    let orgLookups = 0;
    let adminRequests = 0;
    const adminAuthorizations: string[] = [];
    let provisionAuthorization = '';
    await page.route('**/api/org/lookup*', route => {
      orgLookups++;
      return route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({ found: false }),
      });
    });
    await page.route(/\/api\/admin\/(?:catalog|roles)(?:\?.*)?$/, route => {
      adminRequests++;
      adminAuthorizations.push(route.request().headers().authorization || '');
      return route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify([]),
      });
    });
    await page.route('**/api/org/provision', route => {
      provisionAuthorization = route.request().headers().authorization || '';
      return route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          ok: true,
          tenant_id: 'google-team',
          tenant_url: 'https://google-team.example',
          app_id: 'wcf_google_team_secret',
          email: 'admin@example.com',
        }),
      });
    });

    await page.goto('/onboarding');
    await page.evaluate(() => localStorage.setItem('wcf-auth-source', 'google'));
    await page.locator('.ob-choice').nth(1).click();
    await page.locator('#orgName').fill('Google Team');
    await page.locator('#obNext').click();
    await page.locator('.ob-uc-card').first().click();
    await page.locator('#obNext').click();
    await page.locator('#obNext').click();

    await expect.poll(() => adminRequests).toBe(2);
    await expect(page).toHaveURL(/\/onboarding$/);
    expect(await page.evaluate(() => ({
      token: localStorage.getItem('wcf-auth-token'),
      email: localStorage.getItem('wcf-auth-email'),
      source: localStorage.getItem('wcf-auth-source'),
    }))).toEqual({
      token: 'onboarding-browser-test',
      email: 'admin@example.com',
      source: 'google',
    });

    await page.locator('#obNext').click();
    await expect.poll(() => adminRequests).toBe(3);
    expect(adminAuthorizations).toEqual(['', '', '']);
    await page.locator('#obNext').click();
    await expect(page).toHaveURL(/\/onboarding$/);
    expect(orgLookups).toBe(1);
    expect(await page.evaluate(() => localStorage.getItem('wcf-auth-token')))
      .toBe('onboarding-browser-test');

    await page.locator('#obNext').click();
    await page.waitForURL(/\/app\?tenant=google-team&new=1&view=tasks/);
    expect(provisionAuthorization).toBe('Bearer onboarding-browser-test');
  });

  test('an already-provisioned Google user keeps strict admin 401 handling', async ({ page }) => {
    let adminRequests = 0;
    await page.addInitScript(() => {
      localStorage.setItem('wcf-tenant', 'presentation-org');
      localStorage.setItem('wcf-auth-source', 'google');
    });
    await page.route('**/api/org/lookup*', route => route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify({ found: true, tenant_id: 'presentation-org' }),
    }));
    await page.route(/\/api\/admin\/(?:catalog|roles)(?:\?.*)?$/, route => {
      adminRequests++;
      return route.fulfill({
        status: 401,
        contentType: 'application/json',
        body: JSON.stringify({ error: 'session revoked' }),
      });
    });
    await page.route('**/login**', route => route.fulfill({
      status: 200,
      contentType: 'text/html',
      body: '<!doctype html><title>Login</title>',
    }));

    await page.goto('/onboarding');
    await page.locator('#obNext').click();
    await page.locator('.ob-uc-card').first().click();
    await page.locator('#obNext').click();
    await page.locator('#obNext').click();

    await expect(page).toHaveURL(/\/login\?logout=1&nonce=[^&]+&return_to=/);
    expect(adminRequests).toBeGreaterThan(0);
    expect(await page.evaluate(() => ({
      token: localStorage.getItem('wcf-auth-token'),
      email: localStorage.getItem('wcf-auth-email'),
      tenant: localStorage.getItem('wcf-tenant'),
    }))).toEqual({ token: null, email: null, tenant: 'presentation-org' });
  });

  test('a revoked provider session preserves the draft and starts a verified logout', async ({ page }) => {
    await page.route('**/api/org/provision', route => route.fulfill({
      status: 401,
      contentType: 'application/json',
      body: JSON.stringify({ error: 'session revoked' }),
    }));
    await page.route('**/login**', route => route.fulfill({
      status: 200,
      contentType: 'text/html',
      body: '<!doctype html><title>Login</title>',
    }));
    await page.goto('/onboarding');
    await page.evaluate(() => localStorage.setItem('wcf-auth-source', 'google'));
    await page.locator('#obNext').click();
    await page.locator('.ob-uc-card').first().click();
    for (let step = 0; step < 4; step++) await page.locator('#obNext').click();

    await expect(page).toHaveURL(/\/login\?logout=1&nonce=[^&]+&return_to=/);
    const state = await page.evaluate(() => ({
      token: localStorage.getItem('wcf-auth-token'),
      email: localStorage.getItem('wcf-auth-email'),
      tenant: localStorage.getItem('wcf-tenant'),
      draft: Object.keys(localStorage).some(key => key.startsWith('wcf-onboarding-config-draft:')),
      intent: JSON.parse(sessionStorage.getItem('wcf-provider-logout-intent') || 'null'),
    }));
    expect(state).toMatchObject({ token: null, email: null, tenant: null, draft: true });
    expect(state.intent?.nonce).toBeTruthy();
  });
});
