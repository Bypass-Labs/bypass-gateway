import { defineConfig } from '@playwright/test';

export default defineConfig({
  testDir: './cmd/aifw-demo/webdemo/test',
  testMatch: /.*\.spec\.ts/,
  use: {
    baseURL: 'http://127.0.0.1:48081',
    viewport: { width: 1440, height: 900 },
  },
  expect: {
    toHaveScreenshot: { maxDiffPixels: 200 },
  },
});
