import { expect, test } from '@playwright/test';

const publicPages = [
  { path: '/', title: /^Bypass Gateway$/i },
  { path: '/platform', title: /Platform/i },
  { path: '/security', title: /Security/i },
  { path: '/productivity', title: /Productivity/i },
  { path: '/cost-savings', title: /Cost/i },
  { path: '/contact', title: /Contact/i },
  { path: '/docs', title: /Documentation/i },
  { path: '/get-started', title: /^Downloads and setup — Bypass Gateway$/i },
  { path: '/login', title: /Sign in/i },
  { path: '/demo', title: /Demo|WebCook/i },
];

for (const publicPage of publicPages) {
  test(`${publicPage.path} loads without a server or browser failure`, async ({ page }) => {
    const severeConsoleMessages: string[] = [];
    const pageErrors: string[] = [];

    page.on('console', message => {
      if (message.type() === 'error') severeConsoleMessages.push(message.text());
    });
    page.on('pageerror', error => pageErrors.push(error.message));

    const response = await page.goto(publicPage.path, { waitUntil: 'domcontentloaded' });
    expect(response, 'navigation should return an HTTP response').not.toBeNull();
    expect(response!.status(), 'public page should not return an error').toBeLessThan(400);
    await expect(page).toHaveTitle(publicPage.title);
    await expect(page.locator('body')).not.toBeEmpty();

    expect(pageErrors, `uncaught errors on ${publicPage.path}`).toEqual([]);
    expect(severeConsoleMessages, `console errors on ${publicPage.path}`).toEqual([]);
  });
}

test('login exposes the required authentication and recovery controls', async ({ page }) => {
  await page.goto('/login');
  await expect(page.getByLabel(/email/i)).toBeVisible();
  await expect(page.getByLabel(/password/i)).toBeVisible();
  await expect(page.getByRole('button', { name: /sign in/i })).toBeVisible();
  await expect(page.getByRole('button', { name: /reset password/i })).toBeVisible();
});
test('download links return non-empty Windows and browser artifacts', async ({ request }) => {
  for (const path of ['/downloads/wcf-client.msi', '/downloads/wcf-sensor-chrome.zip']) {
    const response = await request.get(path);
    expect(response.ok(), `${path} should be downloadable`).toBeTruthy();
    expect((await response.body()).byteLength, `${path} should not be empty`).toBeGreaterThan(1024);
  }
});
