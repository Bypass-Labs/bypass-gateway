import { defineConfig } from '@playwright/test';

const startServer = process.env.PLAYWRIGHT_START_SERVER === '1';
const managedServerURL = 'http://127.0.0.1:48082';
const baseURL = process.env.DEMO_URL || (startServer ? managedServerURL : 'http://127.0.0.1:48081');
const goBinary = JSON.stringify(process.env.AIFW_GO_BINARY || 'go');
const activityE2E = process.env.AIFW_ACTIVITY_E2E === '1';
const linuxProductE2E = process.env.AIFW_LINUX_PRODUCT_E2E === '1';
const activityServerEnv = activityE2E || linuxProductE2E
  ? ' AIFW_DEMO_ALLOW_UNVERIFIED_NATIVE_SIGNUP=1'
  : '';

const managedServerAddress = (() => {
  if (!startServer) {
    return '';
  }
  const url = new URL(baseURL);
  if (
    url.protocol !== 'http:' ||
    url.hostname !== '127.0.0.1' ||
    !url.port ||
    url.pathname !== '/' ||
    url.search ||
    url.hash
  ) {
    throw new Error('PLAYWRIGHT_START_SERVER requires a loopback DEMO_URL with an explicit port');
  }
  return JSON.stringify(`${url.hostname}:${url.port}`);
})();

export default defineConfig({
  testDir: './cmd/aifw-demo/webdemo/test',
  testMatch: /.*\.spec\.ts/,
  // The browser suites mutate one shared scripted demo server; serialize files
  // so screenshots and reset/run flows cannot race each other.
  workers: 1,
  use: {
    baseURL,
    viewport: { width: 1440, height: 900 },
  },
  expect: {
    toHaveScreenshot: { maxDiffPixels: 200 },
  },
  webServer: startServer ? {
    command: `AIFW_DEMO_IGNORE_ENV_FILE=1 AIFW_DEMO_SCRIPTED_ONLY=1${activityServerEnv} ${goBinary} run ./cmd/aifw-demo -addr ${managedServerAddress} -configs configs/demo`,
    url: `${baseURL}/readyz`,
    timeout: 240_000,
    reuseExistingServer: false,
  } : undefined,
});
