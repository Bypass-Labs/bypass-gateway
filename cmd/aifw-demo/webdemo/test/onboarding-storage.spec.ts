import { expect, test, type Page } from '@playwright/test';
import { execFile, spawn } from 'node:child_process';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { promisify } from 'node:util';
import { randomUUID } from 'node:crypto';
import { join } from 'node:path';

const webdemoDir = join(process.cwd(), 'cmd/aifw-demo/webdemo');
const onboardingPath = join(webdemoDir, 'onboarding.html');
const apiPath = join(webdemoDir, 'api.js');
const authSessionPath = join(webdemoDir, 'auth-session.js');
const goBinary = process.env.AIFW_GO_BINARY || 'go';

type DemoServerHandle = {
  origin: string;
  close: () => Promise<void>;
};

async function startRealDemoServer(): Promise<DemoServerHandle> {
  const port = 49100 + Math.floor(Math.random() * 500);
  const origin = `http://127.0.0.1:${port}`;
  const buildDir = mkdtempSync(join(tmpdir(), 'walter-onboarding-'));
  const binary = join(buildDir, process.platform === 'win32' ? 'aifw-demo.exe' : 'aifw-demo');
  try {
    await promisify(execFile)(goBinary, ['build', '-o', binary, './cmd/aifw-demo'], {
      cwd: process.cwd(),
      timeout: 240_000,
    });
  } catch (error) {
    rmSync(buildDir, { recursive: true, force: true });
    throw error;
  }

  let child: ReturnType<typeof spawn>;
  try {
    child = spawn(binary, ['-addr', `127.0.0.1:${port}`, '-configs', 'configs/demo'], {
      cwd: process.cwd(),
      env: {
        ...process.env,
        AIFW_DEMO_IGNORE_ENV_FILE: '1',
        AIFW_DEMO_SCRIPTED_ONLY: '1',
        AIFW_DEMO_ALLOW_UNVERIFIED_NATIVE_SIGNUP: '1',
        DEMO_ADMIN_EMAIL: '',
        DEMO_ADMIN_PASSWORD: '',
      },
      stdio: ['ignore', 'pipe', 'pipe'],
    });
  } catch (error) {
    rmSync(buildDir, { recursive: true, force: true });
    throw error;
  }
  const logs: string[] = [];
  child.stdout?.on('data', chunk => logs.push(String(chunk)));
  child.stderr?.on('data', chunk => logs.push(String(chunk)));
  let spawnError: Error | undefined;
  child.once('error', error => { spawnError = error; });
  const closed = new Promise<void>(resolve => child.once('close', () => resolve()));
  const close = async () => {
    if (child.pid && child.exitCode === null && child.signalCode === null) child.kill('SIGTERM');
    const killTimer = setTimeout(() => child.kill('SIGKILL'), 10_000);
    let stopTimer: ReturnType<typeof setTimeout>;
    try {
      await Promise.race([
        closed,
        new Promise<never>((_, reject) => {
          stopTimer = setTimeout(() => reject(new Error(`demo server ${child.pid} did not stop; retained ${buildDir}`)), 20_000);
        }),
      ]);
    } finally {
      clearTimeout(killTimer);
      clearTimeout(stopTimer!);
    }
    rmSync(buildDir, { recursive: true, force: true });
  };

  try {
    const deadline = Date.now() + 240_000;
    while (Date.now() < deadline) {
      if (spawnError) throw spawnError;
      if (child.exitCode !== null || child.signalCode !== null) {
        throw new Error(`demo server exited early (${child.exitCode ?? child.signalCode}): ${logs.join('')}`);
      }
      try {
        const response = await fetch(`${origin}/readyz`);
        if (response.ok) return { origin, close };
      } catch {}
      await new Promise(resolve => setTimeout(resolve, 500));
    }
    throw new Error(`demo server did not become ready: ${logs.join('')}`);
  } catch (error) {
    await close();
    throw error;
  }
}

async function signUpAccount(page: Page, origin: string, email: string, password: string, organizationName: string) {
  await page.goto(`${origin}/login?signup=1`);
  await expect(page.locator('#loginTitle')).toHaveText('Create your account');
  await page.locator('#loginEmail').fill(email);
  await page.locator('#loginPassword').fill(password);
  await page.locator('#loginOrganization').fill(organizationName);
  const registerResponse = page.waitForResponse(response => (
    new URL(response.url()).pathname === '/api/auth/register' &&
    response.request().method() === 'POST'
  ));
  const onboardingResponse = page.waitForResponse(response => (
    new URL(response.url()).pathname === '/onboarding' &&
    response.request().resourceType() === 'document'
  ));
  await page.locator('#loginForm').evaluate((form: HTMLFormElement) => form.requestSubmit());
  const register = await registerResponse;
  const onboarding = await onboardingResponse;
  await page.waitForURL(/\/onboarding$/, { timeout: 20_000 });
  await page.waitForLoadState('domcontentloaded');
  return {
    register,
    onboarding,
  };
}

async function completeOnboarding(page: Page) {
  await expect(page.locator('.ob-title')).toBeVisible();
  await page.locator('#obNext').click();
  await expect(page.locator('.ob-uc-card').first()).toBeVisible();
  await page.locator('.ob-uc-card').first().click();
  await page.locator('#obNext').click();
  for (let i = 0; i < 3; i++) {
    await page.locator('#obNext').click();
  }
  const provisionResponse = page.waitForResponse(response => (
    new URL(response.url()).pathname === '/api/org/provision' &&
    response.request().method() === 'POST'
  ));
  const dashboardResponse = page.waitForResponse(response => (
    new URL(response.url()).pathname === '/app' &&
    response.request().resourceType() === 'document'
  ));
  await page.locator('#obNext').click();
  const provision = await provisionResponse;
  const dashboard = await dashboardResponse;
  await page.waitForURL(/\/app\?tenant=[^&]+/, { timeout: 20_000 });
  await page.waitForLoadState('domcontentloaded');
  return {
    provision,
    dashboard,
    tenantID: new URL(page.url()).searchParams.get('tenant') || '',
  };
}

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
  await page.route('**/static/auth-session.js*', route => route.fulfill({
    status: 200,
    contentType: 'text/javascript',
    path: authSessionPath,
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

  test('onboarding pins Windows and macOS downloads and disables unverified links', async ({ page }) => {
    let available = true;
    await page.route('**/api/downloads/metadata', route => route.fulfill({
      status: 200, contentType: 'application/json', body: JSON.stringify({ artifacts: available ? [
        { filename: 'wcf-client-windows-amd64.msi', download_url: '/downloads/wcf-client.msi?version=1.2.3' },
        { filename: 'wcf-client-macos-universal.pkg', download_url: '/downloads/wcf-client-macos?version=1.2.3' },
      ] : [
        { filename: 'wcf-client-windows-amd64.msi', download_url: 'https://foreign.invalid/client.msi?version=1.2.3' },
      ] }),
    }));
    await page.goto('/onboarding');
    await page.locator('#obNext').click();
    if (await page.locator('.ob-uc-card').first().getAttribute('aria-checked') !== 'true') await page.locator('.ob-uc-card').first().click();
    await page.locator('#obNext').click();
    const windows = page.locator('.ob-dl-card').filter({ hasText: 'Windows' });
    const mac = page.locator('.ob-dl-card').filter({ hasText: 'macOS' });
    await expect(windows).toHaveAttribute('href', '/downloads/wcf-client.msi?version=1.2.3');
    await expect(mac).toHaveAttribute('href', '/downloads/wcf-client-macos?version=1.2.3');
    available = false;
    await page.reload();
    await page.locator('#obNext').click();
    if (await page.locator('.ob-uc-card').first().getAttribute('aria-checked') !== 'true') await page.locator('.ob-uc-card').first().click();
    await page.locator('#obNext').click();
    await expect(windows).not.toHaveAttribute('href');
    await expect(windows).toHaveAttribute('aria-disabled', 'true');
  });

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

  test('storage handoff failures stay on onboarding and retry the same provisioned tenant safely', async ({ page }) => {
    let provisionCalls = 0;
    await page.route('**/api/org/provision', route => {
      if (route.request().method() === 'POST') provisionCalls++;
      return route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          ok: true,
          tenant_id: 'presentation-org',
          tenant_url: 'https://presentation.example',
          app_id: 'wcf_presentation_secret',
          email: 'admin@example.com',
        }),
      });
    });

    await page.goto('/onboarding');
    await page.evaluate(() => {
      const original = Storage.prototype.setItem;
      const target = window as typeof window & { __breakProvisionStorage?: boolean };
      target.__breakProvisionStorage = true;
      Storage.prototype.setItem = function(key: string, value: string) {
        if (target.__breakProvisionStorage && key !== 'wcf-auth-token' && key !== 'wcf-auth-email') {
          throw new Error('simulated storage failure');
        }
        return original.call(this, key, value);
      };
    });
    await page.locator('#obNext').click();
    await page.locator('.ob-uc-card').first().click();
    for (let step = 0; step < 4; step++) await page.locator('#obNext').click();

    const firstProvision = page.waitForResponse(response => (
      new URL(response.url()).pathname === '/api/org/provision' &&
      response.request().method() === 'POST'
    ));
    await page.locator('#obNext').click();
    expect((await firstProvision).status()).toBe(200);
    await expect(page).toHaveURL(/\/onboarding$/);
    await expect(page.locator('#obBody')).toContainText('presentation-org');
    await expect(page.locator('#obNext')).toHaveText('Retry');

    await page.evaluate(() => {
      (window as typeof window & { __breakProvisionStorage?: boolean }).__breakProvisionStorage = false;
    });
    await page.locator('#obNext').click();
    await page.waitForURL(/\/app\?tenant=presentation-org&new=1&view=tasks/);
    expect(provisionCalls).toBeGreaterThanOrEqual(2);
  });
});

test.describe.serial('real server signup collision recovery', () => {
  let demo: DemoServerHandle;

  test.beforeAll(async () => {
    demo = await startRealDemoServer();
  });

  test.afterAll(async () => {
    await demo?.close();
  });

  test('two independent accounts using the same organization name receive distinct tenant IDs and remain isolated', async ({ browser, request }) => {
    const organizationName = `Collision Real Estate ${randomUUID().slice(0, 8)}`;
    const firstContext = await browser.newContext();
    const secondContext = await browser.newContext();
    const firstPage = await firstContext.newPage();
    const secondPage = await secondContext.newPage();

    try {
      const firstEmail = `collision-${randomUUID()}@example.test`;
      const secondEmail = `collision-${randomUUID()}@example.test`;
      const password = `Qa-${randomUUID()}-A9!`;

      const firstSignup = await signUpAccount(firstPage, demo.origin, firstEmail, password, organizationName);
      expect(firstSignup.register.status()).toBe(201);
      expect(firstSignup.onboarding.status()).toBe(200);
      const first = await completeOnboarding(firstPage);
      expect(first.provision.status()).toBe(200);
      expect(first.dashboard.status()).toBe(200);
      const firstTenantID = first.tenantID;
      const firstToken = await firstPage.evaluate(() => localStorage.getItem('wcf-auth-token') || '');

      const secondSignup = await signUpAccount(secondPage, demo.origin, secondEmail, password, organizationName);
      expect(secondSignup.register.status()).toBe(201);
      expect(secondSignup.onboarding.status()).toBe(200);
      const second = await completeOnboarding(secondPage);
      expect(second.provision.status()).toBe(200);
      expect(second.dashboard.status()).toBe(200);
      const secondTenantID = second.tenantID;
      const secondToken = await secondPage.evaluate(() => localStorage.getItem('wcf-auth-token') || '');

      expect(firstTenantID).not.toBe('');
      expect(secondTenantID).not.toBe('');
      expect(secondTenantID).not.toBe(firstTenantID);
      await expect(firstPage).toHaveURL(new RegExp(`/app\\?tenant=${firstTenantID}(&|$)`));
      await expect(secondPage).toHaveURL(new RegExp(`/app\\?tenant=${secondTenantID}(&|$)`));

      const firstOwn = await request.get(`${demo.origin}/api/admin/roles?tenant_id=${encodeURIComponent(firstTenantID)}`, {
        headers: { Authorization: `Bearer ${firstToken}` },
      });
      const firstCross = await request.get(`${demo.origin}/api/admin/roles?tenant_id=${encodeURIComponent(secondTenantID)}`, {
        headers: { Authorization: `Bearer ${firstToken}` },
      });
      const secondOwn = await request.get(`${demo.origin}/api/admin/roles?tenant_id=${encodeURIComponent(secondTenantID)}`, {
        headers: { Authorization: `Bearer ${secondToken}` },
      });
      const secondCross = await request.get(`${demo.origin}/api/admin/roles?tenant_id=${encodeURIComponent(firstTenantID)}`, {
        headers: { Authorization: `Bearer ${secondToken}` },
      });

      expect(firstOwn.status()).toBe(200);
      expect(secondOwn.status()).toBe(200);
      expect(firstCross.status()).toBe(403);
      expect(secondCross.status()).toBe(403);
    } finally {
      await firstContext.close();
      await secondContext.close();
    }
  });

  test('a signup retry with the same credentials and a fresh login reuse the existing organization', async ({ browser }) => {
    const firstContext = await browser.newContext();
    const retryContext = await browser.newContext();
    const loginContext = await browser.newContext();
    const page = await firstContext.newPage();
    const retryPage = await retryContext.newPage();
    const loginPage = await loginContext.newPage();
    const email = `recovery-${randomUUID()}@example.test`;
    const password = `Qa-${randomUUID()}-A9!`;
    const organizationName = `Recovery Collision ${randomUUID().slice(0, 8)}`;

    try {
      const firstSignup = await signUpAccount(page, demo.origin, email, password, organizationName);
      expect(firstSignup.register.status()).toBe(201);
      expect(firstSignup.onboarding.status()).toBe(200);
      const first = await completeOnboarding(page);
      expect(first.provision.status()).toBe(200);
      const firstTenantID = first.tenantID;
      expect(firstTenantID).not.toBe('');

      await retryPage.goto(`${demo.origin}/login?signup=1`);
      await retryPage.locator('#loginEmail').fill(email);
      await retryPage.locator('#loginPassword').fill(password);
      await retryPage.locator('#loginOrganization').fill(organizationName);
      const retryRegister = retryPage.waitForResponse(response => (
        new URL(response.url()).pathname === '/api/auth/register' &&
        response.request().method() === 'POST'
      ));
      const retryDashboard = retryPage.waitForResponse(response => (
        new URL(response.url()).pathname === '/app' &&
        response.request().resourceType() === 'document'
      ));
      await retryPage.locator('#loginForm').evaluate((form: HTMLFormElement) => form.requestSubmit());
      expect((await retryRegister).status()).toBe(200);
      expect((await retryDashboard).status()).toBe(200);
      await retryPage.waitForURL(new RegExp(`/app\\?tenant=${firstTenantID}(?:&|$)`));

      const setupRequests: string[] = [];
      loginPage.on('request', request => {
        const path = new URL(request.url()).pathname;
        if (request.method() === 'POST' && ['/api/auth/register', '/api/org/provision'].includes(path)) {
          setupRequests.push(path);
        }
      });
      await loginPage.goto(`${demo.origin}/login`);
      await expect(loginPage.locator('#loginTitle')).toHaveText('Sign in to your account');
      await loginPage.locator('#loginEmail').fill(email);
      await loginPage.locator('#loginPassword').fill(password);
      const loginResponse = loginPage.waitForResponse(response => (
        new URL(response.url()).pathname === '/api/auth/login' &&
        response.request().method() === 'POST'
      ));
      const loginDashboard = loginPage.waitForResponse(response => (
        new URL(response.url()).pathname === '/app' &&
        response.request().resourceType() === 'document'
      ));
      const [response] = await Promise.all([loginResponse, loginPage.locator('#btnSubmit').click()]);
      expect(response.status()).toBe(200);
      expect((await loginDashboard).status()).toBe(200);
      await expect(loginPage).toHaveURL(new RegExp(`/app\\?tenant=${firstTenantID}(?:&|$)`));
      await expect(loginPage.locator('.side-link[data-view="overview"]')).toBeVisible();
      const sessionToken = await loginPage.evaluate(() => localStorage.getItem('wcf-auth-token') || '');
      const sessionResponse = await loginPage.request.get(`${demo.origin}/api/auth/session`, {
        headers: { Authorization: `Bearer ${sessionToken}` },
      });
      expect(sessionResponse.status()).toBe(200);
      const session = await sessionResponse.json();
      expect({ tenantID: session.tenant_id, needsOnboarding: session.needs_onboarding, workspace: session.workspace_type })
        .toEqual({ tenantID: firstTenantID, needsOnboarding: false, workspace: 'organization_admin' });
      expect(await loginPage.evaluate(() => ({
        email: localStorage.getItem('wcf-auth-email'),
        tenantID: localStorage.getItem('wcf-tenant'),
      }))).toEqual({ email, tenantID: firstTenantID });
      expect(setupRequests).toEqual([]);
    } finally {
      await firstContext.close().catch(() => {});
      await retryContext.close().catch(() => {});
      await loginContext.close().catch(() => {});
    }
  });
});
