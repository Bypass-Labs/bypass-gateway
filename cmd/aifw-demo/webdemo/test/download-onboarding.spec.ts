import { expect, test, type BrowserContext, type Page, type Route } from '@playwright/test';
import { join } from 'node:path';

const getStartedPath = join(process.cwd(), 'cmd/aifw-demo/webdemo/get-started.html');

async function serveDownloadPage(page: Page) {
  await page.route('**/get-started', route => route.fulfill({
    status: 200,
    contentType: 'text/html',
    path: getStartedPath,
  }));
  await page.route('**/join?source=download', route => route.fulfill({
    status: 200,
    contentType: 'text/html',
    body: '<!doctype html><title>Join</title><h1>Join an organization</h1>',
  }));
  await page.route('**/api/downloads/metadata', route => route.fulfill({
    status: 200,
    contentType: 'application/json',
    body: JSON.stringify({
      version: '1.2.3',
      release_date: '2026-07-13',
      channel: 'evaluation',
      artifacts: [
        'wcf-client-windows-amd64.msi',
        'wcf-client-macos-universal',
        'wcf-sensor-chrome.zip',
      ].map(filename => ({
        filename,
        sha256: 'a'.repeat(64),
        signing_state: filename.endsWith('.msi') ? 'authenticode_verified' : 'unsigned',
        native_validation_state: filename.endsWith('.msi') ? 'install_smoke_passed' : 'not_run',
      })),
    }),
  }));
}

async function closeAuxiliaryPages(context: BrowserContext, primary: Page) {
  await Promise.all(context.pages().filter(page => page !== primary).map(page => page.close().catch(() => {})));
}

test.describe('download-to-organization handoff', () => {
  test('a rejected artifact request remains on Downloads with an announced retry state', async ({ page, context }) => {
    await serveDownloadPage(page);
    let headRequests = 0;
    await context.route('**/downloads/wcf-client.msi', async route => {
      if (route.request().method() === 'HEAD') headRequests++;
      await route.fulfill({
        status: 503,
        contentType: 'application/json',
        body: JSON.stringify({ error: 'downloads are unavailable' }),
      });
    });

    await page.goto('/get-started');
    const link = page.getByRole('link', { name: 'Download for Windows' });
    await link.click();

    await expect.poll(() => headRequests).toBe(1);
    await expect(page).toHaveURL(/\/get-started$/);
    await expect(page.locator('#downloadInitiationStatus')).toHaveAttribute('role', 'alert');
    await expect(page.locator('#downloadInitiationStatus')).toContainText('could not be started');
    await expect(link).toBeFocused();
    await closeAuxiliaryPages(context, page);
  });

  test('a generic successful HTML response is not mistaken for an artifact', async ({ page, context }) => {
    await serveDownloadPage(page);
    await context.route('**/downloads/wcf-client.msi', route => route.fulfill({
      status: 200,
      contentType: 'text/html',
      body: '<!doctype html><title>Upstream error</title>',
    }));

    await page.goto('/get-started');
    const link = page.getByRole('link', { name: 'Download for Windows' });
    await link.click();

    await expect(page).toHaveURL(/\/get-started$/);
    await expect(page.locator('#downloadInitiationStatus')).toContainText('could not be started');
    await expect(link).toBeFocused();
    await closeAuxiliaryPages(context, page);
  });

  test('only an accepted artifact redirect advances to organization setup', async ({ page, context }) => {
    await serveDownloadPage(page);
    let headRequests = 0;
    let artifactRequests = 0;
    await context.route('**/downloads/wcf-client.msi', async route => {
      if (route.request().method() === 'HEAD') {
        headRequests++;
        return route.fulfill({ status: 302, headers: { Location: '/test-artifact.msi' } });
      }
      artifactRequests++;
      return route.fulfill({ status: 302, headers: { Location: '/test-artifact.msi' } });
    });
    await context.route('**/test-artifact.msi', route => route.fulfill({
      status: 204,
      contentType: 'application/octet-stream',
      body: '',
    }));

    await page.goto('/get-started');
    await page.getByRole('link', { name: 'Download for Windows' }).click();

    await expect(page).toHaveURL(/\/join\?source=download$/);
    await expect(page.getByRole('heading', { name: 'Join an organization' })).toBeVisible();
    expect(headRequests).toBe(1);
    await expect.poll(() => artifactRequests).toBe(1);
    await closeAuxiliaryPages(context, page);
  });
});
