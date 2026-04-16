import { defineConfig } from '@playwright/test';

const BASE_URL = process.env.DEMO_URL || 'http://127.0.0.1:48081';
const AUTH_USER = process.env.AUTH_USER || '';
const AUTH_PASS = process.env.AUTH_PASS || '';

export default defineConfig({
  testDir: '.',
  timeout: 120_000,
  retries: 0,
  workers: 1, // serial — shared server state
  reporter: [['list'], ['json', { outputFile: 'test-results.json' }]],
  use: {
    baseURL: BASE_URL,
    httpCredentials: AUTH_USER ? { username: AUTH_USER, password: AUTH_PASS } : undefined,
    extraHTTPHeaders: AUTH_USER ? {
      'Authorization': 'Basic ' + Buffer.from(`${AUTH_USER}:${AUTH_PASS}`).toString('base64'),
    } : {},
  },
});
