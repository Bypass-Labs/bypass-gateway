import { defineConfig } from '@playwright/test';

const baseURL = process.env.QA_BASE_URL;
if (!baseURL) {
  throw new Error('QA_BASE_URL is required');
}

export default defineConfig({
  testDir: '.',
  testMatch: /public-web\.spec\.ts/,
  timeout: 30_000,
  workers: 1,
  retries: 1,
  reporter: [
    ['line'],
    ['html', { outputFolder: '../../playwright-report', open: 'never' }],
  ],
  use: {
    baseURL,
    browserName: 'chromium',
    viewport: { width: 1440, height: 900 },
    screenshot: 'only-on-failure',
    trace: 'retain-on-failure',
    video: 'retain-on-failure',
    ignoreHTTPSErrors: false,
  },
});
