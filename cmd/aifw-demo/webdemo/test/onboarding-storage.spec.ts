import { expect, test, type Page } from '@playwright/test';
import { join } from 'node:path';

const webdemoDir = join(process.cwd(), 'cmd/aifw-demo/webdemo');
const onboardingPath = join(webdemoDir, 'onboarding.html');
const apiPath = join(webdemoDir, 'api.js');

async function prepareOnboarding(page: Page) {
  await page.addInitScript(() => {
    localStorage.setItem('wcf-auth-token', 'onboarding-browser-test');
    localStorage.setItem('wcf-auth-email', 'admin@example.com');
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
      tasks: JSON.parse(localStorage.getItem('wcf-onboarding:presentation-org') || '[]'),
      legacy: ['wcf-app-id', 'wcf-onboarding', 'wcf-ob-tenant-url', 'wcf-ob-app-id']
        .map(key => localStorage.getItem(key)),
    }));

    expect(stored.currentTenant).toBe('presentation-org');
    expect(stored.appId).toBe('wcf_presentation_secret');
    expect(stored.tenantUrl).toBe('https://presentation.example');
    expect(stored.enrollmentAppId).toBe('wcf_presentation_secret');
    expect(stored.legacy).toEqual([null, null, null, null]);
    expect(stored.tasks).toHaveLength(3);
    expect(stored.tasks).toEqual(expect.arrayContaining([
      expect.objectContaining({ completion_scope: 'local_setup_progress', evidence: false }),
    ]));
  });
});
