import { expect, test, type Page } from '@playwright/test';
import { join } from 'node:path';

const webdemoDir = join(process.cwd(), 'cmd/aifw-demo/webdemo');

async function serveLogin(page: Page) {
  await page.route(/\/(?:login|app|onboarding)(?:\?.*)?$/, route => {
    const url = new URL(route.request().url());
    if (url.pathname === '/login') {
      return route.fulfill({ status: 200, contentType: 'text/html', path: join(webdemoDir, 'login.html') });
    }
    return route.fulfill({
      status: 200,
      contentType: 'text/html',
      body: `<!doctype html><title>${url.pathname}</title><main>${url.pathname}</main>`,
    });
  });
  for (const name of ['auth-callback.js', 'auth-session.js']) {
    await page.route(`**/static/${name}*`, route => route.fulfill({
      status: 200,
      contentType: 'text/javascript',
      path: join(webdemoDir, name),
    }));
  }
}

async function mockFirebase(page: Page) {
  await page.route('https://www.gstatic.com/firebasejs/11.8.1/firebase-app.js', route => route.fulfill({
    status: 200,
    contentType: 'text/javascript',
    headers: { 'Access-Control-Allow-Origin': '*' },
    body: 'export function initializeApp(config) { return { config }; }',
  }));
  await page.route('https://www.gstatic.com/firebasejs/11.8.1/firebase-auth.js', route => route.fulfill({
    status: 200,
    contentType: 'text/javascript',
    headers: { 'Access-Control-Allow-Origin': '*' },
    body: `
      const record = value => {
        const values = JSON.parse(sessionStorage.getItem('auth-flow-events') || '[]');
        values.push(value);
        sessionStorage.setItem('auth-flow-events', JSON.stringify(values));
      };
      const user = {
        email: 'admin@example.com',
        providerData: [{ providerId: 'google.com' }],
        getIdToken: async () => 'provider-token',
      };
      export class GoogleAuthProvider {}
      export function getAuth() { return { currentUser: sessionStorage.getItem('provider-session') === '1' ? user : null }; }
      export function onAuthStateChanged(auth, callback) { queueMicrotask(() => callback(auth.currentUser)); return () => {}; }
      export async function signOut(auth) { record('signOut'); sessionStorage.setItem('provider-session', '0'); auth.currentUser = null; }
      export async function signInWithPopup(auth) { auth.currentUser = user; return { user }; }
      export async function signInWithEmailAndPassword(auth) { auth.currentUser = user; return { user }; }
      export async function createUserWithEmailAndPassword(auth) { auth.currentUser = user; return { user }; }
      export async function sendPasswordResetEmail() {}
    `,
  }));
  await page.route('**/api/auth/config', route => route.fulfill({
    status: 200,
    contentType: 'application/json',
    body: JSON.stringify({ apiKey: 'test-key', projectId: 'test-project' }),
  }));
}

async function mockMsal(page: Page) {
  await page.route('https://cdn.jsdelivr.net/npm/@azure/msal-browser@4.12.0/lib/msal-browser.min.js', route => route.fulfill({
    status: 200,
    contentType: 'text/javascript',
    headers: { 'Access-Control-Allow-Origin': '*' },
    body: `
      window.msal = {
        PublicClientApplication: class {
          async initialize() {}
          async loginPopup() {
            return {
              account: { username: 'entra-admin@example.com' },
              idToken: 'verified-by-gateway-after-callback',
            };
          }
        },
      };
    `,
  }));
}

test.describe('login failure and redirect boundaries', () => {
  test.beforeEach(async ({ page }) => serveLogin(page));

  test('a rejected persisted Google session is signed out and does not loop', async ({ page }) => {
    await mockFirebase(page);
    await page.addInitScript(() => sessionStorage.setItem('provider-session', '1'));
    await page.route('**/api/org/lookup*', route => route.fulfill({
      status: 401,
      contentType: 'application/json',
      body: JSON.stringify({ error: 'revoked' }),
    }));

    await page.goto('/login');
    await expect(page.locator('#loginError')).toContainText('could not be verified');
    await expect(page).toHaveURL(/\/login$/);
    await expect.poll(() => page.evaluate(() => sessionStorage.getItem('provider-session'))).toBe('0');
    expect(await page.evaluate(() => JSON.parse(sessionStorage.getItem('auth-flow-events') || '[]'))).toEqual(['signOut']);
    expect(await page.evaluate(() => localStorage.getItem('wcf-auth-token'))).toBeNull();
  });

  test('organization lookup outages stay on login instead of starting onboarding', async ({ page }) => {
    await mockFirebase(page);
    await page.addInitScript(() => sessionStorage.setItem('provider-session', '1'));
    await page.route('**/api/org/lookup*', route => route.fulfill({
      status: 503,
      contentType: 'application/json',
      body: JSON.stringify({ error: 'unavailable' }),
    }));

    await page.goto('/login');
    await expect(page.locator('#loginError')).toContainText('temporarily unavailable (HTTP 503)');
    await expect(page).toHaveURL(/\/login$/);
    await expect(page.locator('#loginForm')).toBeVisible();
  });

  test('provider login honors only same-tenant local return paths', async ({ page }) => {
    await mockFirebase(page);
    await page.addInitScript(() => sessionStorage.setItem('provider-session', '1'));
    await page.route('**/api/org/lookup*', route => route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify({ found: true, tenant_id: 'acme' }),
    }));

    await page.goto('/login?return_to=%2Fapp%3Ftenant%3Dacme%26view%3Droles%23editor');
    await expect(page).toHaveURL(/\/app\?tenant=acme&view=roles#editor$/);

    await page.goto('/login?return_to=%2Fapp%3Ftenant%3Dother%26view%3Droles');
    await expect(page).toHaveURL(/\/app\?tenant=acme$/);

    await page.goto('/login?return_to=%2Fonboarding');
    await expect(page).toHaveURL(/\/app\?tenant=acme$/);
  });

  test('built-in auth service failures are not presented as bad credentials', async ({ page }) => {
    await page.route('**/api/auth/config', route => route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: '{}',
    }));
    await page.route('**/api/auth/login', route => route.fulfill({
      status: 503,
      contentType: 'application/json',
      body: JSON.stringify({ error: 'unavailable' }),
    }));

    await page.goto('/login');
    await page.locator('#loginEmail').fill('admin@example.com');
    await page.locator('#loginPassword').fill('correct-password');
    await page.locator('#btnSubmit').click();
    await expect(page.locator('#loginError')).toContainText('temporarily unavailable (HTTP 503)');
    await expect(page.locator('#loginError')).not.toContainText('Invalid email or password');
  });

  test('an incomplete built-in login response persists no partial identity', async ({ page }) => {
    await page.route('**/api/auth/config', route => route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: '{}',
    }));
    await page.route('**/api/auth/login', route => route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify({ token: 'partial-token', email: 'admin@example.com' }),
    }));

    await page.goto('/login');
    await page.locator('#loginEmail').fill('admin@example.com');
    await page.locator('#loginPassword').fill('correct-password');
    await page.locator('#btnSubmit').click();

    await expect(page.locator('#loginError')).toContainText('temporarily unavailable');
    expect(await page.evaluate(() => ({
      token: localStorage.getItem('wcf-auth-token'),
      email: localStorage.getItem('wcf-auth-email'),
      source: localStorage.getItem('wcf-auth-source'),
    }))).toEqual({ token: null, email: null, source: null });
  });

  test('failed organization auth discovery does not expose the wrong sign-in form', async ({ page }) => {
    await page.route('**/api/auth/config', route => route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: '{}',
    }));
    await page.route('**/api/org/auth-method*', route => route.fulfill({
      status: 503,
      contentType: 'application/json',
      body: JSON.stringify({ error: 'unavailable' }),
    }));

    await page.goto('/login?app_id=tenant-app');
    await expect(page.locator('#loginError')).toContainText('sign-in method is temporarily unavailable');
    await expect(page.locator('#msalSection')).toBeVisible();
    await expect(page.locator('#btnMsal')).toBeDisabled();
    await expect(page.locator('#firebaseSection')).toBeHidden();
  });

  test('callback-less Entra discovery offers guided setup without loading a false dashboard login', async ({ page }) => {
    let msalLoads = 0;
    await page.route('**/api/auth/config', route => route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: '{}',
    }));
    await page.route('**/api/org/auth-method*', route => route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify({
        method: 'entra',
        entra_client_id: 'client-id',
        entra_tenant_id: 'tenant-id',
      }),
    }));
    await page.route('https://cdn.jsdelivr.net/npm/@azure/msal-browser@4.12.0/lib/msal-browser.min.js', route => {
      msalLoads += 1;
      return route.abort();
    });

    await page.goto('/login?app_id=tenant-app');
    await expect(page.locator('#msalOrgInfo')).toContainText('guided organization setup');
    await expect(page.locator('#btnMsal')).toBeHidden();
    await expect(page.locator('#entraSetupLink')).toBeVisible();
    expect(msalLoads).toBe(0);
    expect(await page.evaluate(() => ({
      config: Boolean((window as typeof window & { _msalConfig?: unknown })._msalConfig),
      token: localStorage.getItem('wcf-auth-token'),
      source: localStorage.getItem('wcf-auth-source'),
    }))).toEqual({ config: false, token: null, source: null });

    await page.locator('#entraSetupLink').click();
    await expect(page).toHaveURL(/\/onboarding$/);
  });

  test('an unsafe desktop callback is rejected before identity-provider discovery', async ({ page }) => {
    let discoveryRequests = 0;
    let msalLoads = 0;
    await page.route('**/api/auth/config', route => route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: '{}',
    }));
    await page.route('**/api/org/auth-method*', route => {
      discoveryRequests += 1;
      return route.abort();
    });
    await page.route('https://cdn.jsdelivr.net/npm/@azure/msal-browser@4.12.0/lib/msal-browser.min.js', route => {
      msalLoads += 1;
      return route.abort();
    });

    await page.goto('/login?app_id=tenant-app&callback=' + encodeURIComponent('https://attacker.example/auth/callback'));
    await expect(page.locator('#loginError')).toContainText('desktop sign-in link is invalid');
    await expect(page.locator('#btnMsal')).toBeDisabled();
    await expect(page.locator('#entraSetupLink')).toBeHidden();
    expect(discoveryRequests).toBe(0);
    expect(msalLoads).toBe(0);
    expect(await page.evaluate(() => localStorage.getItem('wcf-auth-token'))).toBeNull();
  });

  test('successful Entra login returns only to a validated desktop callback', async ({ page }) => {
    await mockMsal(page);
    await page.route('**/api/auth/config', route => route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: '{}',
    }));
    await page.route('**/api/org/auth-method*', route => route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify({
        method: 'entra',
        entra_client_id: 'client-id',
        entra_tenant_id: 'tenant-id',
      }),
    }));
    await page.route('http://127.0.0.1:39999/auth/callback**', route => route.fulfill({
      status: 200,
      contentType: 'text/html',
      body: '<!doctype html><title>Desktop callback</title>',
    }));
    const callback = 'http://127.0.0.1:39999/auth/callback?state=one-time-state';
    await page.goto('/login?app_id=tenant-app&callback=' + encodeURIComponent(callback));
    const loginOrigin = new URL(page.url()).origin;
    await expect(page.locator('#btnMsal')).toBeEnabled();

    await page.locator('#btnMsal').click();
    await expect(page).toHaveURL(/127\.0\.0\.1:39999\/auth\/callback/);
    const returned = new URL(page.url());
    expect(returned.searchParams.get('state')).toBe('one-time-state');
    expect(returned.searchParams.get('token')).toBe('verified-by-gateway-after-callback');
    expect(returned.searchParams.get('email')).toBe('entra-admin@example.com');

    const loginStorage = (await page.context().storageState()).origins.find(origin => origin.origin === loginOrigin);
    expect(loginStorage?.localStorage.find(item => item.name === 'wcf-auth-token')).toBeUndefined();
    expect(loginStorage?.localStorage.find(item => item.name === 'wcf-auth-source')).toBeUndefined();
  });
});
