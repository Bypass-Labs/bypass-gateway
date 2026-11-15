import { expect, test, type Page } from '@playwright/test';
import { createServer, type ServerResponse } from 'node:http';
import { join } from 'node:path';

const webdemoDir = join(process.cwd(), 'cmd/aifw-demo/webdemo');
const onboardingPath = join(webdemoDir, 'onboarding.html');
const apiPath = join(webdemoDir, 'api.js');

async function serveLogin(page: Page) {
  await page.route(/\/(?:login|app|join|onboarding)(?:\?.*)?$/, route => {
    const url = new URL(route.request().url());
    const path = url.pathname.replace(/^\/(ru|es|ar)(?=\/)/, '');
    if (path === '/login') {
      return route.fulfill({ status: 200, contentType: 'text/html', path: join(webdemoDir, 'login.html') });
    }
    if (path === '/app' || path === '/join' || path === '/onboarding') {
      return route.fulfill({
        status: 200,
        contentType: 'text/html',
        body: `<!doctype html><title>${url.pathname}</title><main>${url.pathname}</main>`,
      });
    }
    return route.fallback();
  });
  for (const name of ['auth-callback.js', 'auth-session.js']) {
    await page.route(`**/static/${name}*`, route => route.fulfill({
      status: 200,
      contentType: 'text/javascript',
      path: join(webdemoDir, name),
    }));
  }
  for (const path of ['assets/locale.js', 'locales/login.js', 'locales/onboarding.js', 'locales/join.js']) {
    await page.route(`**/${path}`, route => route.fulfill({
      status: 200, contentType: 'text/javascript', path: join(webdemoDir, path),
    }));
  }
  // The stalled-JSON origin deliberately never finishes unhandled responses.
  // Serve real presentation assets so only the intended API response stalls.
  await page.route('**/assets/brand.css*', route => route.fulfill({
    status: 200,
    contentType: 'text/css',
    path: join(webdemoDir, 'assets/brand.css'),
  }));
  for (const family of ['space-grotesk', 'jetbrains-mono']) {
    await page.route(`**/assets/fonts/${family}-latin.woff2`, route => route.fulfill({
      status: 200,
      contentType: 'font/woff2',
      path: join(webdemoDir, 'assets/fonts', `${family}-latin.woff2`),
    }));
  }
  await page.route('**/assets/fonts/noto-sans-arabic.ttf', route => route.fulfill({
    status: 200, contentType: 'font/ttf', path: join(webdemoDir, 'assets/fonts/noto-sans-arabic.ttf'),
  }));
}

async function serveRealOnboarding(page: Page) {
  await page.route(/\/onboarding(?:\?.*)?$/, route => route.fulfill({
    status: 200,
    contentType: 'text/html',
    path: onboardingPath,
  }));
  await page.route('**/static/api.js*', route => route.fulfill({
    status: 200,
    contentType: 'text/javascript',
    path: apiPath,
  }));
}

async function mockFirebase(page: Page, authConfig: Record<string, unknown> = {
  apiKey: 'test-key',
  projectId: 'test-project',
}) {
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
        emailVerified: true,
        providerData: [{ providerId: 'google.com' }],
        getIdToken: async () => 'provider-token',
      };
      const emailUser = {
        email: 'admin@example.com',
        emailVerified: false,
        providerData: [{ providerId: 'password' }],
        getIdToken: async () => 'unverified-provider-token',
      };
      export class GoogleAuthProvider {}
      export function getAuth() { return { currentUser: sessionStorage.getItem('provider-session') === '1' ? user : null }; }
      export function onAuthStateChanged(auth, callback) { queueMicrotask(() => callback(auth.currentUser)); return () => {}; }
      const stallWhenRequested = async key => {
        if (sessionStorage.getItem(key) === '1') await new Promise(() => {});
      };
      export async function signOut(auth) {
        record('signOut');
        await stallWhenRequested('stall-sign-out');
        sessionStorage.setItem('provider-session', '0');
        auth.currentUser = null;
      }
      const maybeReject = () => {
        if (sessionStorage.getItem('reject-auth-methods') === '1') throw { code: 'auth/invalid-credential' };
      };
      export async function signInWithPopup(auth) { record('signInWithPopup'); maybeReject(); await stallWhenRequested('stall-google-auth'); auth.currentUser = user; return { user }; }
      export async function signInWithEmailAndPassword(auth) { record('signInWithEmailAndPassword'); maybeReject(); await stallWhenRequested('stall-email-auth'); auth.currentUser = emailUser; return { user: emailUser }; }
      export async function createUserWithEmailAndPassword(auth) { record('createUserWithEmailAndPassword'); maybeReject(); await stallWhenRequested('stall-create-auth'); auth.currentUser = emailUser; return { user: emailUser }; }
      export async function sendEmailVerification() {
        record('sendEmailVerification');
        await stallWhenRequested('stall-email-verification');
      }
      export async function sendPasswordResetEmail() {
        record('sendPasswordResetEmail');
        if (sessionStorage.getItem('stall-password-reset') === '1') {
          await new Promise(() => {});
        }
      }
    `,
  }));
  await page.route('**/api/auth/config', route => route.fulfill({
    status: 200,
    contentType: 'application/json',
    body: JSON.stringify(authConfig),
  }));
}

async function startStalledJSONServer() {
  let markRequested: () => void = () => {};
  const requested = new Promise<void>(resolve => { markRequested = resolve; });
  const activeResponses = new Set<ServerResponse>();
  const server = createServer((_request, response) => {
    markRequested();
    activeResponses.add(response);
    response.once('close', () => activeResponses.delete(response));
    response.writeHead(200, {
      'Content-Type': 'application/json',
    });
    response.write('{"apiKey":');
  });
  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', resolve);
  });
  const address = server.address();
  if (!address || typeof address === 'string') throw new Error('stalled JSON server did not bind');
  return {
    requested,
    origin: `http://127.0.0.1:${address.port}`,
    async close() {
      activeResponses.forEach(response => response.destroy());
      await new Promise<void>(resolve => {
        server.close(() => resolve());
        server.closeAllConnections();
      });
    },
  };
}

async function mockMsal(page: Page) {
  await page.route('https://cdn.jsdelivr.net/npm/@azure/msal-browser@4.12.0/lib/msal-browser.min.js', route => route.fulfill({
    status: 200,
    contentType: 'text/javascript',
    headers: { 'Access-Control-Allow-Origin': '*' },
    body: `
      const record = value => {
        const values = JSON.parse(sessionStorage.getItem('msal-flow-events') || '[]');
        values.push(value);
        sessionStorage.setItem('msal-flow-events', JSON.stringify(values));
      };
      window.msal = {
        PublicClientApplication: class {
          async initialize() {
            record('initialize');
            if (sessionStorage.getItem('reject-msal-initialize') === '1') throw new Error('initialization rejected');
            if (sessionStorage.getItem('stall-msal-initialize') === '1') await new Promise(() => {});
          }
          async loginPopup() {
            record('loginPopup');
            if (sessionStorage.getItem('stall-msal-login') === '1') await new Promise(() => {});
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
    await page.route('**/api/onboarding/status*', route => route.fulfill({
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

  test('workspace lookup outages stay on login instead of starting onboarding', async ({ page }) => {
    await mockFirebase(page);
    await page.addInitScript(() => sessionStorage.setItem('provider-session', '1'));
    await page.route('**/api/onboarding/status*', route => route.fulfill({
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
    await page.route('**/api/onboarding/status*', route => route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify({ workspace_type: 'organization_admin', tenant_id: 'acme', role: 'admin' }),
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

  test('stalled auth configuration keeps controls responsive and times out through the response body', async ({ page }) => {
    const stalled = await startStalledJSONServer();
    try {
      await page.route('**/api/auth/login', route => route.fulfill({
        status: 503,
        contentType: 'application/json',
        body: JSON.stringify({ error: 'unavailable' }),
      }));

      await page.goto(stalled.origin + '/login', { waitUntil: 'commit' });
      await stalled.requested;
      await page.locator('#loginEmail').waitFor({ state: 'visible' });
      await page.locator('#loginEmail').fill('admin@example.com');
      await page.locator('#loginPassword').fill('correct-password');
      await page.locator('#btnSubmit').click();
      await expect(page.locator('#loginError')).toContainText('Sign-in is still loading');

      await expect(page.locator('#loginError')).toContainText('Authentication setup timed out', { timeout: 8000 });
      await expect(page.locator('#btnSubmit')).toBeEnabled();
      await page.locator('#btnSubmit').click();
      await expect(page.locator('#loginError')).toContainText('temporarily unavailable (HTTP 503)');
    } finally {
      await stalled.close();
    }
  });

  test('a native login whose response body never completes times out and unlocks every control', async ({ page }) => {
    test.slow();
    const stalled = await startStalledJSONServer();
    try {
      await page.route('**/api/auth/config', route => route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: '{}',
      }));

      await page.goto(stalled.origin + '/login');
      await page.locator('#loginEmail').fill('admin@example.com');
      await page.locator('#loginPassword').fill('correct-password');
      await page.locator('#btnSubmit').click();
      await stalled.requested;

      await expect(page.locator('#loginForm')).toHaveAttribute('aria-busy', 'true');
      await expect(page.locator('#btnSubmit')).toBeDisabled();
      await expect(page.locator('#loginToggleLink')).toBeDisabled();
      await expect(page.locator('#loginError')).toContainText('Sign-in timed out', { timeout: 15_000 });
      await expect(page.locator('#loginForm')).toHaveAttribute('aria-busy', 'false');
      await expect(page.locator('#btnSubmit')).toBeEnabled();
      await expect(page.locator('#loginEmail')).toBeEnabled();
      await expect(page.locator('#loginPassword')).toBeEnabled();
      await expect(page.locator('#loginToggleLink')).toBeEnabled();
    } finally {
      await stalled.close();
    }
  });

  test('a stalled organization lookup recovers the provider login form', async ({ page }) => {
    test.slow();
    const stalled = await startStalledJSONServer();
    try {
      await mockFirebase(page);
      await page.addInitScript(() => sessionStorage.setItem('provider-session', '1'));

      await page.goto(stalled.origin + '/login');
      await stalled.requested;

      await expect(page.locator('#loginForm')).toHaveAttribute('aria-busy', 'true');
      await expect(page.locator('#loginError')).toContainText('Workspace lookup timed out', { timeout: 15_000 });
      await expect(page.locator('#loginForm')).toHaveAttribute('aria-busy', 'false');
      await expect(page.locator('#btnSubmit')).toBeEnabled();
      await expect(page.locator('#loginEmail')).toBeEnabled();
      await expect(page).toHaveURL(/\/login$/);
    } finally {
      await stalled.close();
    }
  });

  test('a pending login locks the mode and uses the submitted sign-in action', async ({ page }) => {
    await mockFirebase(page);
    await page.addInitScript(() => sessionStorage.setItem('reject-auth-methods', '1'));
    let releaseLogin: () => void = () => {};
    const loginReleased = new Promise<void>(resolve => { releaseLogin = resolve; });
    let markLoginStarted: () => void = () => {};
    const loginStarted = new Promise<void>(resolve => { markLoginStarted = resolve; });
    await page.route('**/api/auth/login', async route => {
      markLoginStarted();
      await loginReleased;
      return route.fulfill({
        status: 401,
        contentType: 'application/json',
        body: JSON.stringify({ error: 'invalid credentials' }),
      });
    });

    await page.goto('/login');
    await page.locator('#loginEmail').fill('admin@example.com');
    await page.locator('#loginPassword').fill('correct-password');
    await page.locator('#btnSubmit').click();
    await loginStarted;

    await expect(page.locator('#loginForm')).toHaveAttribute('aria-busy', 'true');
    await expect(page.locator('#btnSubmit')).toHaveAttribute('aria-label', 'Signing in...');
    await expect(page.locator('#loginEmail')).toBeDisabled();
    await expect(page.locator('#loginPassword')).toBeDisabled();
    await expect(page.locator('#btnGoogle')).toBeDisabled();
    await expect(page.locator('#loginToggleLink')).toBeDisabled();
    await expect(page.locator('#forgotLink button')).toBeDisabled();

    // Even a direct programmatic call cannot mutate the submitted operation.
    await page.evaluate(() => (window as typeof window & { toggleMode: () => void }).toggleMode());
    await expect(page.locator('#loginTitle')).toHaveText('Sign in to your account');
    releaseLogin();

    await expect(page.locator('#loginError')).toContainText('Invalid email or password');
    expect(await page.evaluate(() => JSON.parse(sessionStorage.getItem('auth-flow-events') || '[]'))).toEqual([
      'signInWithEmailAndPassword',
    ]);
    await expect(page.locator('#loginForm')).toHaveAttribute('aria-busy', 'false');
    await expect(page.locator('#loginEmail')).toBeEnabled();
    await expect(page.locator('#loginToggleLink')).toBeEnabled();
    await expect(page.locator('#btnSubmit')).not.toHaveAttribute('aria-label', /.+/);
  });

  test('stalled Firebase email sign-in and account creation recover without duplicate SDK calls', async ({ page }) => {
    await page.clock.install();
    await mockFirebase(page);
    await page.route('**/api/auth/login', route => route.fulfill({
      status: 401,
      contentType: 'application/json',
      body: JSON.stringify({ error: 'invalid credentials' }),
    }));
    await page.addInitScript(() => sessionStorage.setItem('stall-email-auth', '1'));

    await page.goto('/login');
    await page.locator('#loginEmail').fill('admin@example.com');
    await page.locator('#loginPassword').fill('correct-password');
    await page.locator('#btnSubmit').click();
    await expect.poll(() => page.evaluate(() => JSON.parse(sessionStorage.getItem('auth-flow-events') || '[]'))).toEqual([
      'signInWithEmailAndPassword',
    ]);
    await page.evaluate(() => {
      void (window as typeof window & { handleEmailAuth: (event: { preventDefault: () => void }) => Promise<void> })
        .handleEmailAuth({ preventDefault() {} });
    });
    expect(await page.evaluate(() => JSON.parse(sessionStorage.getItem('auth-flow-events') || '[]'))).toEqual([
      'signInWithEmailAndPassword',
    ]);

    await page.clock.fastForward(30_001);
    await expect(page.locator('#loginError')).toContainText('Sign-in timed out');
    await expect(page.locator('#loginForm')).toHaveAttribute('aria-busy', 'false');
    await expect(page.locator('#btnSubmit')).toBeEnabled();

    await page.evaluate(() => {
      sessionStorage.removeItem('stall-email-auth');
      sessionStorage.setItem('stall-create-auth', '1');
    });
    await page.locator('#loginToggleLink').click();
    await page.locator('#btnSubmit').click();
    await expect.poll(() => page.evaluate(() => JSON.parse(sessionStorage.getItem('auth-flow-events') || '[]'))).toEqual([
      'signInWithEmailAndPassword',
      'createUserWithEmailAndPassword',
    ]);
    await page.clock.fastForward(30_001);
    await expect(page.locator('#loginError')).toContainText('Account creation timed out');
    await expect(page.locator('#loginForm')).toHaveAttribute('aria-busy', 'false');
    await expect(page.locator('#btnSubmit')).toBeEnabled();
  });

  test('Firebase email signup verifies before onboarding and unverified sign-in resends the link', async ({ page }) => {
    await mockFirebase(page);
    let lookupRequests = 0;
    await page.route('**/api/onboarding/status*', route => {
      lookupRequests += 1;
      return route.abort();
    });
    await page.route('**/api/auth/login', route => route.fulfill({
      status: 401,
      contentType: 'application/json',
      body: JSON.stringify({ error: 'invalid credentials' }),
    }));

    await page.goto('/login?signup=1');
    await page.locator('#loginEmail').fill('admin@example.com');
    await page.locator('#loginPassword').fill('correct-password');
    await page.locator('#btnSubmit').click();

    await expect(page.locator('#resetMsg')).toContainText('Verification email sent');
    await expect(page.locator('#loginTitle')).toHaveText('Sign in to your account');
    expect(await page.evaluate(() => JSON.parse(sessionStorage.getItem('auth-flow-events') || '[]'))).toEqual([
      'createUserWithEmailAndPassword',
      'sendEmailVerification',
      'signOut',
    ]);
    expect(lookupRequests).toBe(0);
    expect(await page.evaluate(() => localStorage.getItem('wcf-auth-token'))).toBeNull();

    await page.locator('#btnSubmit').click();
    await expect(page.locator('#resetMsg')).toContainText('not verified');
    expect(await page.evaluate(() => JSON.parse(sessionStorage.getItem('auth-flow-events') || '[]'))).toEqual([
      'createUserWithEmailAndPassword',
      'sendEmailVerification',
      'signOut',
      'signInWithEmailAndPassword',
      'sendEmailVerification',
      'signOut',
    ]);
    expect(lookupRequests).toBe(0);
  });

  test('a stalled Google popup is bounded and restores every login control', async ({ page }) => {
    await page.clock.install();
    await mockFirebase(page);
    await page.addInitScript(() => sessionStorage.setItem('stall-google-auth', '1'));

    await page.goto('/login');
    await page.locator('#btnGoogle').click();
    await expect.poll(() => page.evaluate(() => JSON.parse(sessionStorage.getItem('auth-flow-events') || '[]'))).toEqual([
      'signInWithPopup',
    ]);
    await page.evaluate(() => {
      void (window as typeof window & { signInWithGoogle: () => Promise<void> }).signInWithGoogle();
    });
    expect(await page.evaluate(() => JSON.parse(sessionStorage.getItem('auth-flow-events') || '[]'))).toEqual([
      'signInWithPopup',
    ]);

    await page.clock.fastForward(120_001);
    await expect(page.locator('#loginError')).toContainText('Google sign-in timed out');
    await expect(page.locator('#loginForm')).toHaveAttribute('aria-busy', 'false');
    await expect(page.locator('#btnGoogle')).toBeEnabled();
    await expect(page.locator('#btnSubmit')).toBeEnabled();
    await expect(page.locator('#loginToggleLink')).toBeEnabled();
  });

  test('stalled provider sign-out cannot trap rejected-session recovery', async ({ page }) => {
    await page.clock.install();
    await mockFirebase(page);
    await page.addInitScript(() => {
      sessionStorage.setItem('provider-session', '1');
      sessionStorage.setItem('stall-sign-out', '1');
    });
    await page.route('**/api/onboarding/status*', route => route.fulfill({
      status: 401,
      contentType: 'application/json',
      body: JSON.stringify({ error: 'revoked' }),
    }));

    await page.goto('/login');
    await expect.poll(() => page.evaluate(() => JSON.parse(sessionStorage.getItem('auth-flow-events') || '[]'))).toEqual([
      'signOut',
    ]);
    await page.clock.fastForward(10_001);
    await expect(page.locator('#loginError')).toContainText('provider sign-out failed');
    await expect(page.locator('#loginForm')).toHaveAttribute('aria-busy', 'false');
    await expect(page.locator('#btnSubmit')).toBeEnabled();
    expect(await page.evaluate(() => localStorage.getItem('wcf-auth-token'))).toBeNull();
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

  test('stalled organization auth discovery times out through the response body', async ({ page }) => {
    test.slow();
    const stalled = await startStalledJSONServer();
    try {
      await page.route('**/api/auth/config', route => route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: '{}',
      }));

      await page.goto(stalled.origin + '/login?app_id=tenant-app');
      await stalled.requested;

      await expect(page.locator('#msalSection')).toBeVisible();
      await expect(page.locator('#firebaseSection')).toBeHidden();
      await expect(page.locator('#btnMsal')).toBeDisabled();
      await expect(page.locator('#loginError')).toContainText('sign-in method timed out', { timeout: 15_000 });
      await expect(page.locator('#msalOrgInfo')).toContainText('Checking your organization sign-in method');
    } finally {
      await stalled.close();
    }
  });

  test('a Microsoft SDK load that never settles reports a timeout and stays disabled', async ({ page }) => {
    test.slow();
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
    await page.addInitScript(() => {
      const appendChild = Node.prototype.appendChild;
      Node.prototype.appendChild = function(child) {
        if (child instanceof HTMLScriptElement && child.src.includes('/@azure/msal-browser@')) {
          sessionStorage.setItem('msal-script-stalled', '1');
          return child;
        }
        return appendChild.call(this, child);
      };
    });

    const callback = 'http://127.0.0.1:39999/auth/callback?state=one-time-state';
    await page.goto('/login?app_id=tenant-app&callback=' + encodeURIComponent(callback));
    await expect.poll(() => page.evaluate(() => sessionStorage.getItem('msal-script-stalled'))).toBe('1');
    await expect(page.locator('#btnMsal')).toBeDisabled();
    await expect(page.locator('#loginError')).toContainText('Microsoft sign-in took too long to load', { timeout: 15_000 });
    await expect(page.locator('#btnMsal')).toBeDisabled();
    expect(await page.evaluate(() => Boolean((window as typeof window & { _msalConfig?: unknown })._msalConfig))).toBe(false);
  });

  test('Microsoft initialization timeout and rejection restore the control and suppress duplicates', async ({ page }) => {
    await page.clock.install();
    await mockMsal(page);
    await page.route('**/api/auth/config', route => route.fulfill({
      status: 200, contentType: 'application/json', body: '{}',
    }));
    await page.route('**/api/org/auth-method*', route => route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify({ method: 'entra', entra_client_id: 'client-id', entra_tenant_id: 'tenant-id' }),
    }));
    await page.addInitScript(() => sessionStorage.setItem('stall-msal-initialize', '1'));
    const callback = 'http://127.0.0.1:39999/auth/callback?state=one-time-state';

    await page.goto('/login?app_id=tenant-app&callback=' + encodeURIComponent(callback));
    const button = page.locator('#btnMsal');
    await expect(button).toBeEnabled();
    await button.click();
    await expect(button).toHaveAttribute('aria-busy', 'true');
    await page.evaluate(() => {
      void (window as typeof window & { signInWithMsal: () => Promise<void> }).signInWithMsal();
    });
    expect(await page.evaluate(() => JSON.parse(sessionStorage.getItem('msal-flow-events') || '[]'))).toEqual(['initialize']);

    await page.clock.fastForward(10_001);
    await expect(page.locator('#loginError')).toContainText('initialization timed out');
    await expect(button).toBeEnabled();
    await expect(button).not.toHaveAttribute('aria-busy', /.+/);

    await page.evaluate(() => {
      sessionStorage.removeItem('stall-msal-initialize');
      sessionStorage.setItem('reject-msal-initialize', '1');
    });
    await button.click();
    await expect(page.locator('#loginError')).toContainText('initialization rejected');
    await expect(button).toBeEnabled();
    await expect(button).not.toHaveAttribute('aria-busy', /.+/);
    expect(await page.evaluate(() => JSON.parse(sessionStorage.getItem('msal-flow-events') || '[]'))).toEqual([
      'initialize', 'initialize',
    ]);
  });

  test('a stalled Microsoft popup is bounded and cannot be started twice', async ({ page }) => {
    await page.clock.install();
    await mockMsal(page);
    await page.route('**/api/auth/config', route => route.fulfill({
      status: 200, contentType: 'application/json', body: '{}',
    }));
    await page.route('**/api/org/auth-method*', route => route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify({ method: 'entra', entra_client_id: 'client-id', entra_tenant_id: 'tenant-id' }),
    }));
    await page.addInitScript(() => sessionStorage.setItem('stall-msal-login', '1'));
    const callback = 'http://127.0.0.1:39999/auth/callback?state=one-time-state';

    await page.goto('/login?app_id=tenant-app&callback=' + encodeURIComponent(callback));
    const button = page.locator('#btnMsal');
    await expect(button).toBeEnabled();
    await button.click();
    await expect.poll(() => page.evaluate(() => JSON.parse(sessionStorage.getItem('msal-flow-events') || '[]'))).toEqual([
      'initialize', 'loginPopup',
    ]);
    await page.evaluate(() => {
      void (window as typeof window & { signInWithMsal: () => Promise<void> }).signInWithMsal();
    });
    expect(await page.evaluate(() => JSON.parse(sessionStorage.getItem('msal-flow-events') || '[]'))).toEqual([
      'initialize', 'loginPopup',
    ]);

    await page.clock.fastForward(120_001);
    await expect(page.locator('#loginError')).toContainText('Microsoft sign-in timed out');
    await expect(button).toBeEnabled();
    await expect(button).not.toHaveAttribute('aria-busy', /.+/);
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

test.describe('native (non-Firebase) signup', () => {
  test.beforeEach(async ({ page }) => serveLogin(page));

  test('a native signup whose response body never completes times out and unlocks the form', async ({ page }) => {
    test.slow();
    const stalled = await startStalledJSONServer();
    try {
      await page.route('**/api/auth/config', route => route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({ nativeSignup: true }),
      }));

      await page.goto(stalled.origin + '/login?signup=1');
      await page.locator('#loginEmail').fill('new@acme.io');
      await page.locator('#loginPassword').fill('hunter2hunter');
      await page.locator('#loginOrganization').fill('Timeout Labs');
      await page.locator('#btnSubmit').click();
      await stalled.requested;

      await expect(page.locator('#loginForm')).toHaveAttribute('aria-busy', 'true');
      await expect(page.locator('#btnSubmit')).toHaveAttribute('aria-label', 'Creating account...');
      await expect(page.locator('#loginError')).toContainText('Signup timed out', { timeout: 15_000 });
      await expect(page.locator('#loginForm')).toHaveAttribute('aria-busy', 'false');
      await expect(page.locator('#btnSubmit')).toBeEnabled();
      await expect(page.locator('#loginEmail')).toBeEnabled();
      await expect(page.locator('#loginPassword')).toBeEnabled();
      await expect(page.locator('#loginToggleLink')).toBeEnabled();
    } finally {
      await stalled.close();
    }
  });

  test('pre-onboarding native login ignores a desktop callback and clears a stale tenant', async ({ page }) => {
    await page.route('**/api/auth/config', route => route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify({ nativeSignup: true }),
    }));
    let loginPayload: Record<string, unknown> | null = null;
    await page.route('**/api/auth/login', async route => {
      loginPayload = route.request().postDataJSON();
      return route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          token: 'native-session-token',
          email: 'new@acme.io',
          tenant_id: '',
          needs_onboarding: true,
        }),
      });
    });
    let callbackRequests = 0;
    await page.route('http://127.0.0.1:39998/auth/callback**', route => {
      callbackRequests += 1;
      return route.fulfill({ status: 200, contentType: 'text/html', body: '<!doctype html><title>Callback</title>' });
    });
    await page.addInitScript(() => {
      if (sessionStorage.getItem('seeded-stale-tenant')) return;
      sessionStorage.setItem('seeded-stale-tenant', '1');
      localStorage.setItem('wcf-tenant', 'stale-tenant');
    });

    const callback = 'http://127.0.0.1:39998/auth/callback?state=one-time-state';
    await page.goto('/login?callback=' + encodeURIComponent(callback));
    await page.fill('#loginEmail', 'new@acme.io');
    await page.fill('#loginPassword', 'hunter2hunter');
    await page.click('#btnSubmit');

    await expect(page).toHaveURL(/\/onboarding$/);
    expect(loginPayload).toEqual({
      email: 'new@acme.io',
      password: 'hunter2hunter',
      purpose: 'client_exchange',
    });
    expect(callbackRequests).toBe(0);
    expect(await page.evaluate(() => localStorage.getItem('wcf-tenant'))).toBeNull();
    expect(await page.evaluate(() => localStorage.getItem('wcf-auth-token'))).toBe('native-session-token');
  });

  test('native login with a pending invitation returns to the join flow', async ({ page }) => {
    // A user who arrived via an invitation link carries return_to=/join; unlike a
    // plain signup (which creates an org via /onboarding), they must land back on
    // the join flow to accept the invitation.
    await page.route('**/api/auth/config', route => route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify({ nativeSignup: true }),
    }));
    await page.route('**/api/auth/login', route => route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify({ token: 'native-session-token', email: 'invitee@acme.io', tenant_id: '', needs_onboarding: true }),
    }));

    await page.goto('/login?return_to=%2Fjoin');
    await page.fill('#loginEmail', 'invitee@acme.io');
    await page.fill('#loginPassword', 'hunter2hunter');
    await page.click('#btnSubmit');

    await expect(page).toHaveURL(/\/join$/);
  });

  test('a signed-in web user with no organization adopts the pending gateway token and is routed to create one', async ({ page }) => {
    // Regression guard: a fresh web sign-in (e.g. Google) whose account has no org
    // yet must land on /onboarding to CREATE an organization — not the /join flow,
    // which only accepts an invitation to an existing org.
    await page.route('**/api/auth/config', route => route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify({}),
    }));
    await page.route('**/api/onboarding/status*', route => route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify({
        workspace_type: 'pending',
        tenant_id: '',
        needs_onboarding: true,
        token: 'pending-gateway-token',
      }),
    }));
    await page.addInitScript(() => {
      if (sessionStorage.getItem('seeded-pending-web-session')) return;
      sessionStorage.setItem('seeded-pending-web-session', '1');
      localStorage.setItem('wcf-auth-token', 'signed-in-no-org');
      localStorage.setItem('wcf-auth-email', 'founder@newco.io');
      localStorage.setItem('wcf-auth-source', 'firebase');
      localStorage.removeItem('wcf-tenant');
    });

    await page.goto('/login');

    await expect(page).toHaveURL(/\/onboarding$/);
    expect(await page.evaluate(() => localStorage.getItem('wcf-auth-token'))).toBe('pending-gateway-token');
  });

  test('persisted native session without a tenant resumes onboarding', async ({ page }) => {
    await page.route('**/api/auth/config', route => route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify({ nativeSignup: true }),
    }));
    let lookupRequests = 0;
    await page.route('**/api/onboarding/status*', route => {
      lookupRequests += 1;
      return route.abort();
    });
    await page.addInitScript(() => {
      localStorage.setItem('wcf-auth-token', 'persisted-native-session');
      localStorage.setItem('wcf-auth-email', 'new@acme.io');
      localStorage.setItem('wcf-auth-source', 'builtin');
      localStorage.removeItem('wcf-tenant');
    });

    await page.goto('/login');

    await expect(page).toHaveURL(/\/onboarding$/);
    expect(lookupRequests).toBe(0);
  });

  test('Firebase recovery remains available with native signup and signup passwords are constrained to 8-72 characters', async ({ page }) => {
    await mockFirebase(page, {
      apiKey: 'test-key',
      projectId: 'test-project',
      nativeSignup: true,
    });
    let registerRequests = 0;
    await page.route('**/api/auth/register', route => {
      registerRequests += 1;
      return route.fulfill({ status: 500, contentType: 'application/json', body: '{}' });
    });

    await page.goto('/login');
    await expect(page.locator('#forgotLink')).toBeVisible();
    await expect(page.locator('#forgotLink button')).toHaveText('Reset password');
    await expect(page.locator('#resetMsg')).toHaveAttribute('role', 'status');
    await expect(page.locator('#resetMsg')).toHaveAttribute('aria-live', 'polite');
    await page.locator('#loginToggleLink').focus();
    await page.keyboard.press('Enter');
    await expect(page.locator('#loginToggleLink')).toBeFocused();

    const password = page.locator('#loginPassword');
    await expect(page.locator('#forgotLink')).toBeHidden();
    await expect(password).toHaveAttribute('minlength', '8');
    await expect(password).toHaveAttribute('maxlength', '72');
    await page.fill('#loginEmail', 'new@acme.io');
    await page.fill('#loginOrganization', 'Password Labs');
    await password.fill('1234567');
    await page.locator('#btnSubmit').click();
    expect(registerRequests).toBe(0);
    expect(await password.evaluate(input => (input as HTMLInputElement).checkValidity())).toBe(false);

    await password.fill('x'.repeat(72));
    expect(await password.evaluate(input => (input as HTMLInputElement).checkValidity())).toBe(true);

    await page.locator('#loginToggleLink').click();
    await expect(password).toHaveAttribute('minlength', '6');
    await expect(password).not.toHaveAttribute('maxlength', /.+/);
    await expect(page.locator('#forgotLink')).toBeVisible();
  });

  test('a stalled Firebase password reset suppresses duplicates and restores the login form after timeout', async ({ page }) => {
    test.slow();
    await mockFirebase(page);
    await page.addInitScript(() => sessionStorage.setItem('stall-password-reset', '1'));

    await page.goto('/login');
    await page.locator('#loginEmail').fill('admin@example.com');
    const resetButton = page.locator('#forgotLink button');
    await resetButton.click();

    await expect(resetButton).toBeDisabled();
    await expect(resetButton).toHaveAttribute('aria-busy', 'true');
    await expect(page.locator('#loginForm')).toHaveAttribute('aria-busy', 'true');
    await expect(page.locator('#btnSubmit')).toBeDisabled();
    await expect(page.locator('#loginEmail')).toBeDisabled();
    await page.evaluate(() => {
      void (window as typeof window & { handleForgotPassword: () => Promise<void> }).handleForgotPassword();
    });
    expect(await page.evaluate(() => JSON.parse(sessionStorage.getItem('auth-flow-events') || '[]'))).toEqual([
      'sendPasswordResetEmail',
    ]);

    await expect(page.locator('#resetMsg')).toContainText('Password reset timed out', { timeout: 15_000 });
    await expect(resetButton).toBeEnabled();
    await expect(resetButton).not.toHaveAttribute('aria-busy', /.+/);
    await expect(page.locator('#loginForm')).toHaveAttribute('aria-busy', 'false');
    await expect(page.locator('#btnSubmit')).toBeEnabled();
    await expect(page.locator('#loginEmail')).toBeEnabled();
    await expect(page.locator('#loginToggleLink')).toBeEnabled();
  });

  test('signup is available without Firebase and resumes onboarding with a saved draft', async ({ page }) => {
    // Firebase off, native accounts on.
    await page.route('**/api/auth/config', route => route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify({ nativeSignup: true }),
    }));
    let registered: Record<string, unknown> | null = null;
    await page.route('**/api/auth/register', async route => {
      registered = route.request().postDataJSON();
      return route.fulfill({
        status: 201,
        contentType: 'application/json',
        body: JSON.stringify({
          ok: true,
          token: 'native-token',
          email: 'new@acme.io',
          auth_source: 'native',
          tenant_id: '',
          needs_onboarding: true,
        }),
      });
    });

    await page.addInitScript(() => {
      if (sessionStorage.getItem('seeded-stale-tenant')) return;
      sessionStorage.setItem('seeded-stale-tenant', '1');
      localStorage.setItem('wcf-tenant', 'stale-tenant');
    });

    // ?signup=1 auto-opens the sign-up form even with Firebase disabled.
    await page.goto('/login?signup=1');
    await expect(page.locator('#loginToggle')).toBeVisible();
    await expect(page.locator('#btnSubmitText')).toHaveText(/create account/i);

    await page.fill('#loginEmail', 'new@acme.io');
    await page.fill('#loginPassword', 'hunter2hunter');
    await page.fill('#loginOrganization', 'New Acme');
    await page.click('#btnSubmit');

    await expect(page).toHaveURL(/\/onboarding$/);
    expect(registered).toEqual({
      email: 'new@acme.io',
      password: 'hunter2hunter',
      organization_name: 'New Acme',
    });
    expect(await page.evaluate(() => localStorage.getItem('wcf-auth-token'))).toBe('native-token');
    expect(await page.evaluate(() => localStorage.getItem('wcf-auth-source'))).toBe('native');
    expect(await page.evaluate(() => localStorage.getItem('wcf-tenant'))).toBeNull();
    expect(await page.evaluate(() => localStorage.getItem('wcf-app-id:new-acme'))).toBeNull();
    expect(await page.evaluate(() => localStorage.getItem('wcf-onboarding-config-draft:new%40acme.io'))).toContain('"orgName":"New Acme"');
  });

  for (const scenario of [
    { name: 'desktop', viewport: { width: 1280, height: 900 } },
    { name: 'mobile', viewport: { width: 390, height: 844 } },
  ] as const) {
    test(`native signup lands on localized Russian onboarding on ${scenario.name}`, async ({ page }) => {
      await serveRealOnboarding(page);
      await page.setViewportSize(scenario.viewport);
      await page.route('**/api/auth/config', route => route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({ nativeSignup: true }),
      }));
      await page.route('**/api/auth/register', route => route.fulfill({
        status: 201,
        contentType: 'application/json',
        body: JSON.stringify({
          ok: true,
          token: 'native-ru-token',
          email: 'new@acme.io',
          auth_source: 'native',
          tenant_id: '',
          needs_onboarding: true,
        }),
      }));
      await page.route('**/api/org/lookup*', route => route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({ found: false }),
      }));
      await page.route('**/api/admin/catalog*', route => route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: '[]',
      }));
      await page.route('**/api/admin/roles*', route => route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: '[]',
      }));

      await page.goto('/login?signup=1&lang=ru');
      await page.fill('#loginEmail', 'new@acme.io');
      await page.fill('#loginPassword', 'hunter2hunter');
      await page.fill('#loginOrganization', 'Новая Компания');
      await page.click('#btnSubmit');

      await expect(page).toHaveURL(/\/ru\/onboarding$/);
      await expect(page.locator('html')).toHaveAttribute('lang', 'ru');
      await expect(page.locator('.ob-title')).toHaveText('Добро пожаловать в Bypass Gateway');
      await expect(page.locator('#orgName')).toHaveValue('Новая Компания');
      await expect(page.locator('#orgEmail')).toHaveValue('new@acme.io');
    });
  }

  test('duplicate native signup surfaces a clear message and stays on login', async ({ page }) => {
    await page.route('**/api/auth/config', route => route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify({ nativeSignup: true }),
    }));
    await page.route('**/api/auth/register', route => route.fulfill({
      status: 409,
      contentType: 'application/json',
      body: JSON.stringify({ error: 'account already exists' }),
    }));

    await page.goto('/login?signup=1');
    await page.fill('#loginEmail', 'taken@acme.io');
    await page.fill('#loginPassword', 'hunter2hunter');
    await page.fill('#loginOrganization', 'Taken Co');
    await page.click('#btnSubmit');

    await expect(page.locator('#loginError')).toContainText('already exists');
    await expect(page).toHaveURL(/\/login/);
  });
});

test.describe('invitation authentication handoff', () => {
  test.beforeEach(async ({ page }) => {
    await serveLogin(page);
    await page.route(/\/join(?:\?.*)?$/, route => route.fulfill({
      status: 200,
      contentType: 'text/html',
      path: join(webdemoDir, 'join.html'),
    }));
    await page.route('**/static/join-flow.js*', route => route.fulfill({
      status: 200,
      contentType: 'text/javascript',
      path: join(webdemoDir, 'join-flow.js'),
    }));
  });

  for (const locale of [{ prefix: '', restored: 'Invitation restored securely' }, { prefix: '/ru', restored: 'Приглашение безопасно восстановлено' }, { prefix: '/es', restored: 'Invitación recuperada de forma segura' }, { prefix: '/ar', restored: 'استُعيدت الدعوة بأمان' }]) {
  test(`never leaks an invitation and resumes after stale-session login (${locale.prefix || 'en'})`, async ({ page, context }) => {
    const invitation = 'wci_' + 'Q'.repeat(43);
    const requestedURLs: string[] = [];
    const previewBodies: Array<Record<string, unknown>> = [];
    page.on('request', request => requestedURLs.push(request.url()));
    await page.route('**/api/onboarding/invitation/resume', route => {
      if (route.request().method() === 'DELETE') {
        return route.fulfill({
          status: 204,
          headers: { 'Set-Cookie': 'wcf_join_resume=; Path=/api/onboarding; HttpOnly; SameSite=Strict; Max-Age=0' },
        });
      }
      expect(route.request().postDataJSON()).toEqual({ invitation });
      return route.fulfill({
        status: 204,
        headers: { 'Set-Cookie': 'wcf_join_resume=sealed-auth-test; Path=/api/onboarding; HttpOnly; SameSite=Strict; Max-Age=1800' },
      });
    });
    await page.route('**/api/auth/config', route => route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: '{}',
    }));
    const statusAuthorizations: string[] = [];
    await page.route('**/api/onboarding/status*', route => {
      const authorization = route.request().headers().authorization || '';
      statusAuthorizations.push(authorization);
      if (authorization === 'Bearer stale-session') {
        return route.fulfill({
          status: 401,
          contentType: 'application/json',
          body: JSON.stringify({ code: 'authentication_required', error: 'Sign in is required.' }),
        });
      }
      expect(authorization).toBe('Bearer fresh-session');
      return route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          workspace_type: 'pending', tenant_id: '', role: '', revision: 0,
          needs_onboarding: true, can_join_organization: true, invitation_resume_available: true,
        }),
      });
    });
    await page.route('**/api/onboarding/join/preview', route => {
      previewBodies.push(route.request().postDataJSON() as Record<string, unknown>);
      return route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          organization:{ tenant_id:'acme', role:'viewer', expires_at:'2026-07-15T10:00:00Z' },
          expected_revision:0,
          configuration_transition:{ preserved:[], not_transferred:[], organization_managed:[] },
        }),
      });
    });

    await page.goto(locale.prefix + '/join#invite=' + invitation);
    await expect(page).toHaveURL(new RegExp(locale.prefix + '/login\\?return_to=' + encodeURIComponent(locale.prefix + '/join') + '$'));
    await page.waitForLoadState('load');
    expect(page.url()).not.toContain(invitation);
    expect(await page.evaluate(() => sessionStorage.getItem('wcf-pending-invitation'))).toBeNull();
    expect(statusAuthorizations).toEqual([]);
    expect((await context.cookies()).find(cookie => cookie.name === 'wcf_join_resume')).toMatchObject({
      httpOnly:true, sameSite:'Strict', path:'/api/onboarding',
    });

    // Login initializes asynchronously after load. Let its initial session
    // redirect check finish before this fixture installs a different token.
    await page.waitForFunction(() => typeof (window as any).toggleMode === 'function');

    await page.evaluate(() => {
      localStorage.setItem('wcf-auth-token', 'stale-session');
      localStorage.setItem('wcf-auth-email', 'invitee@example.com');
      localStorage.setItem('wcf-auth-source', 'builtin');
    });
    await page.goto(locale.prefix + '/join');
    await expect(page).toHaveURL(new RegExp(locale.prefix + '/login\\?return_to=' + encodeURIComponent(locale.prefix + '/join') + '$'));
    await page.waitForLoadState('load');
    expect(await page.evaluate(() => sessionStorage.getItem('wcf-pending-invitation'))).toBeNull();
    expect(statusAuthorizations).toEqual(['Bearer stale-session']);
    await page.waitForFunction(() => typeof (window as any).toggleMode === 'function');

    await page.evaluate(() => {
      localStorage.setItem('wcf-auth-token', 'fresh-session');
      localStorage.setItem('wcf-auth-email', 'invitee@example.com');
      localStorage.setItem('wcf-auth-source', 'builtin');
    });
    await page.goto(locale.prefix + '/join');
    await expect(page.locator('#credentialInput')).toHaveValue('');
    await expect(page.locator('#credentialInput')).toHaveAttribute('placeholder', locale.restored);
    await expect(page.locator('#modeInvitation')).toHaveAttribute('aria-pressed', 'true');
    await expect(page.locator('#previewTenant')).toHaveText('acme');
    await expect(page).toHaveURL(new RegExp(locale.prefix + '/join$'));
    expect(requestedURLs.some(url => url.includes(invitation))).toBe(false);
    expect(previewBodies).toContainEqual({ kind:'invitation_resume' });
    expect(JSON.stringify(previewBodies)).not.toContain(invitation);
    expect(statusAuthorizations).toEqual(['Bearer stale-session', 'Bearer fresh-session']);
  });
  }
});

for (const locale of [
  { lang: 'en', prefix: '', title: 'Sign in to your account', error: 'Invalid email or password', join: 'Organization details', empty: 'Enter an App ID or invitation.' },
  { lang: 'ru', prefix: '/ru', title: 'Войти в аккаунт', error: 'Неверная почта или пароль', join: 'Данные организации', empty: 'Введите App ID или приглашение.' },
  { lang: 'es', prefix: '/es', title: 'Iniciar sesión en su cuenta', error: 'Correo o contraseña incorrectos', join: 'Datos de la organización', empty: 'Introduzca un App ID o una invitación.' },
  { lang: 'ar', prefix: '/ar', title: 'تسجيل الدخول إلى حسابك', error: 'البريد الإلكتروني أو كلمة المرور غير صحيحين', join: 'تفاصيل المؤسسة', empty: 'أدخل معرّف تطبيق أو دعوة.' },
]) {
  for (const width of [1440, 390]) {
    test(`auth locale journey ${locale.lang} at ${width}: errors, invitation return and form direction`, async ({ page }) => {
      await page.setViewportSize({ width, height: 900 });
      await serveLogin(page);
      await page.route(/\/join(?:\?.*)?$/, route => route.fulfill({ status: 200, contentType: 'text/html', path: join(webdemoDir, 'join.html') }));
      await page.route('**/static/join-flow.js*', route => route.fulfill({ status: 200, contentType: 'text/javascript', path: join(webdemoDir, 'join-flow.js') }));
      await page.route('**/api/auth/config', route => route.fulfill({ status: 200, contentType: 'application/json', body: '{"nativeSignup":true}' }));
      let accepted = false;
      await page.route('**/api/auth/login', route => route.fulfill({
        status: accepted ? 200 : 401, contentType: 'application/json',
        body: accepted ? JSON.stringify({ token: 'locale-fixture-session', email: 'locale@example.com', needs_onboarding: true }) : '{}',
      }));
      await page.route('**/api/onboarding/status*', route => route.fulfill({ status: 200, contentType: 'application/json', body: '{"workspace_type":"pending","needs_onboarding":true}' }));
      await page.route('**/api/onboarding/invitation/resume', route => route.fulfill({ status: 204 }));
      await page.addInitScript(() => localStorage.setItem('wcf-lang', 'ru'));
      const returnTo = locale.prefix + '/join';
      await page.goto(locale.prefix + '/login?return_to=' + encodeURIComponent(returnTo));
      await expect(page.locator('html')).toHaveAttribute('lang', locale.lang);
      await expect(page.locator('html')).toHaveAttribute('dir', locale.lang === 'ar' ? 'rtl' : 'ltr');
      await expect(page.locator('#loginTitle')).toHaveText(locale.title);
      await expect(page.locator('.login-lang')).toHaveCount(0);
      await expect(page.locator('.login-demo-btn')).toHaveAttribute('href', locale.prefix + '/app?tenant=meridian&demo=1');
      await expect(page.locator('#loginToggleLink')).toBeVisible();
      await page.locator('#loginEmail').fill('locale@example.com');
      await page.locator('#loginPassword').fill('fixture-password');
      await page.locator('#btnSubmit').focus();
      await page.keyboard.press('Enter');
      await expect(page.locator('#loginError')).toHaveText(locale.error);
      accepted = true;
      await page.locator('#btnSubmit').click();
      await expect(page).toHaveURL(new RegExp(locale.prefix + '/join$'));
      await expect(page.locator('#joinHeading')).toHaveText(locale.join);
      await expect(page.locator('html')).toHaveAttribute('lang', locale.lang);
      await page.locator('#previewButton').click();
      await expect(page.locator('#messageTitle')).toHaveText(locale.empty);
      await expect(page.locator('#credentialInput')).toBeFocused();
      expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
      expect(await page.evaluate(() => localStorage.getItem('wcf-lang'))).toBe('ru');
      if (locale.lang === 'ar') await expect(page.locator('#credentialInput')).toHaveCSS('direction', 'ltr');
    });
  }
}

for (const locale of [
  { lang: 'es', title: 'Empiece con Bypass Gateway', required: 'Se requiere el nombre de la organización', close: 'Cerrar' },
  { lang: 'ar', title: 'ابدأ باستخدام Bypass Gateway', required: 'يلزم اسم المؤسسة', close: 'إغلاق' },
]) {
  for (const width of [1440, 390]) {
    test(`onboarding locale journey ${locale.lang} at ${width} keeps drafts, links and keyboard usable`, async ({ page }) => {
      await page.setViewportSize({ width, height: 900 });
      await serveLogin(page);
      await serveRealOnboarding(page);
      await page.route('**/api/auth/config', route => route.fulfill({ status: 200, contentType: 'application/json', body: '{"setupAssistant":true}' }));
      const setupStarts: Record<string, unknown>[] = [];
      const greeting = locale.lang === 'ar' ? 'لنبدأ إعداد مؤسستك.' : 'Empecemos a configurar su organización.';
      await page.route('**/api/setup/start', route => {
        setupStarts.push(route.request().postDataJSON());
        return route.fulfill({ json: { conversation_id: 'locale-fixture', greeting } });
      });
      await page.route('**/api/org/lookup*', route => route.fulfill({ status: 200, contentType: 'application/json', body: '{"found":false}' }));
      await page.route('**/api/admin/catalog*', route => route.fulfill({ status: 200, contentType: 'application/json', body: '[]' }));
      await page.route('**/api/admin/roles*', route => route.fulfill({ status: 200, contentType: 'application/json', body: '[]' }));
      await page.route('**/api/downloads/metadata', route => route.fulfill({ status: 200, contentType: 'application/json', body: '{"artifacts":[]}' }));
      await page.addInitScript(() => {
        localStorage.setItem('wcf-auth-token', 'onboarding-locale-fixture');
        localStorage.setItem('wcf-auth-email', 'locale@example.com');
        localStorage.setItem('wcf-lang', 'ru');
      });
      await page.goto('/' + locale.lang + '/onboarding');
      await expect(page.locator('.ob-title')).toHaveText(locale.title);
      await expect(page.locator('html')).toHaveAttribute('dir', locale.lang === 'ar' ? 'rtl' : 'ltr');
      const headerBounds = await page.locator('#exitLink').evaluate(link => {
        const rect = link.getBoundingClientRect();
        const frame = document.querySelector('.ob-frame')!.getBoundingClientRect();
        return { left: rect.left, right: rect.right, frameLeft: frame.left, frameRight: frame.right };
      });
      expect(headerBounds.left).toBeGreaterThanOrEqual(headerBounds.frameLeft);
      expect(headerBounds.right).toBeLessThanOrEqual(headerBounds.frameRight);
      await page.locator('[onclick="setAccountType(\'org\')"]').click();
      await page.locator('#obNext').click();
      await expect(page.locator('.ob-field-err-msg')).toHaveText(locale.required);
      await page.locator('#orgName').fill('Locale Fixture');
      await page.locator('#orgEmail').fill('locale@example.com');
      // Page language is an explicit URL choice; it must not write the old browser-global preference.
      await page.getByRole('button', { name: 'English', exact: true }).click();
      await expect(page).toHaveURL(/\/onboarding\?lang=en$/);
      await expect(page.locator('#orgName')).toHaveValue('Locale Fixture');
      await page.getByRole('button', { name: locale.lang === 'ar' ? 'العربية الفصحى' : 'Español', exact: true }).click();
      await expect(page).toHaveURL(new RegExp('/' + locale.lang + '/onboarding$'));
      expect(await page.evaluate(() => localStorage.getItem('wcf-lang'))).toBe('ru');
      await page.locator('#obNext').click();
      await page.locator('.ob-uc-card').first().click();
      await page.locator('#obNext').click();
      await expect(page.locator('a[href="/' + locale.lang + '/get-started#downloads"]').first()).toBeVisible();
      expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
      await page.locator('#obNext').click();
      await page.locator('.ob-rule-row').first().click();
      await expect(page.locator('#obDrawer')).toHaveAttribute('aria-hidden', 'false');
      await expect(page.locator('.ob-drawer-close')).toHaveAttribute('aria-label', locale.close);
      await page.keyboard.press('Escape');
      await expect(page.locator('#obDrawer')).toHaveAttribute('aria-hidden', 'true');
      expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
      await page.locator('#obHelp').click();
      await expect(page.locator('#cpMsgs')).toContainText(greeting);
      expect(setupStarts).toEqual([{ tenant: 'Locale Fixture', lang: locale.lang }]);
    });
  }
}

for (const scenario of [
  { name: 'explicit English login', login: '/login?lang=en', target: '/app?tenant=acme&lang=en' },
  { name: 'explicit English with return query and fragment', login: '/login?lang=en&return_to=' + encodeURIComponent('/app?tenant=acme&view=roles#editor'), target: '/app?tenant=acme&view=roles&lang=en#editor' },
  { name: 'explicit English return target', login: '/login?return_to=' + encodeURIComponent('/app?tenant=acme&lang=en#editor'), target: '/app?tenant=acme&lang=en#editor' },
  { name: 'ordinary implicit English login', login: '/login', target: '/app?tenant=acme' },
  { name: 'explicit path beats English query', login: '/es/login?lang=en', target: '/es/app?tenant=acme' },
]) {
  test(`authenticated locale handoff preserves ${scenario.name}`, async ({ page }) => {
    await serveLogin(page);
    await page.route('**/api/auth/config', route => route.fulfill({ json: { nativeSignup: true } }));
    await page.route('**/api/auth/login', route => route.fulfill({ json: { token: 'auth-locale-fixture', email: 'locale@example.com', tenant_id: 'acme' } }));
    await page.goto(scenario.login);
    // Public links remain canonical and never turn an implicit visit into a saved preference override.
    await expect(page.locator('.login-demo-btn')).toHaveAttribute('href', scenario.login.startsWith('/es/') ? '/es/app?tenant=meridian&demo=1' : '/app?tenant=meridian&demo=1');
    await page.locator('#loginEmail').fill('locale@example.com');
    await page.locator('#loginPassword').fill('fixture-password');
    await page.locator('#btnSubmit').click();
    await expect(page).toHaveURL(new URL(scenario.target, page.url()).href);
  });
}

for (const pending of [false, true]) {
  test(`onboarding language change resets ${pending ? 'pending' : 'existing'} setup conversation without losing the draft`, async ({ page }) => {
    await page.setViewportSize({ width: 390, height: 900 });
    await serveLogin(page);
    await serveRealOnboarding(page);
    await page.route('**/api/auth/config', route => route.fulfill({ json: { setupAssistant: true } }));
    await page.route('**/api/org/lookup*', route => route.fulfill({ json: { found: false } }));
    await page.route('**/api/admin/catalog*', route => route.fulfill({ json: [] }));
    await page.route('**/api/admin/roles*', route => route.fulfill({ json: [] }));
    let releaseFirst = () => {};
    const firstGate = new Promise<void>(resolve => { releaseFirst = resolve; });
    const starts: Record<string, unknown>[] = [];
    await page.route('**/api/setup/start', async route => {
      const body = route.request().postDataJSON();
      starts.push(body);
      if (pending && starts.length === 1) await firstGate;
      return route.fulfill({ json: { conversation_id: 'fixture-' + body.lang, greeting: body.lang === 'es' ? 'Bienvenido a la ayuda remota.' : 'Welcome to remote setup help.' } });
    });
    const messages: Record<string, unknown>[] = [];
    await page.route('**/api/demo/help-chat', route => route.fulfill({ status: 503, json: { error: 'fixture unavailable' } }));
    await page.route('**/api/setup/message', route => {
      messages.push(route.request().postDataJSON());
      return route.fulfill({ json: { response: 'Your English setup conversation is active.' } });
    });
    await page.addInitScript(() => {
      localStorage.setItem('wcf-auth-token', 'onboarding-locale-fixture');
      localStorage.setItem('wcf-auth-email', 'locale@example.com');
    });
    await page.goto('/es/onboarding');
    await page.locator('[onclick="setAccountType(\'org\')"]').click();
    await page.locator('#orgName').fill('Preserved Draft');
    await page.locator('#obHelp').click();
    await expect.poll(() => starts.length).toBe(1);
    if (!pending) await expect(page.locator('#cpMsgs')).toContainText('Bienvenido a la ayuda remota.');
    await page.locator('.cp-close').click();
    await page.getByRole('button', { name: 'English', exact: true }).click();
    await expect(page.locator('#orgName')).toHaveValue('Preserved Draft');
    await page.locator('#obHelp').click();
    await expect(page.locator('#cpMsgs')).toContainText('Welcome to remote setup help.');
    expect(starts.map(start => start.lang)).toEqual(['es', 'en']);
    if (pending) {
      const oldResponse = page.waitForResponse(response => response.url().endsWith('/api/setup/start') && response.request().postDataJSON().lang === 'es');
      releaseFirst();
      await (await oldResponse).finished();
      await expect(page.locator('#cpMsgs')).not.toContainText('Bienvenido a la ayuda remota.');
    } else {
      await expect(page.locator('#cpMsgs')).toContainText('Bienvenido a la ayuda remota.');
    }
    await page.locator('#cpInput').fill('Continue the setup');
    await page.locator('#cpSend').click();
    await expect(page.locator('#cpMsgs')).toContainText('Your English setup conversation is active.');
    expect(messages).toEqual([{ conversation_id: 'fixture-en', message: 'Continue the setup' }]);
  });
}

for (const screen of ['join', 'onboarding']) {
  for (const scenario of [
    { name: 'explicit English', prefix: '', query: '?lang=en', language: 'en' },
    { name: 'implicit English', prefix: '', query: '', language: '' },
    { name: 'Arabic path before English query', prefix: '/ar', query: '?lang=en', language: 'ar' },
  ]) {
    test(`${screen} app handoff retains ${scenario.name}`, async ({ page }) => {
      await serveLogin(page);
      await serveRealOnboarding(page);
      await page.route(/\/join(?:\?.*)?$/, route => route.fulfill({ contentType: 'text/html', path: join(webdemoDir, 'join.html') }));
      await page.route('**/static/join-flow.js*', route => route.fulfill({ contentType: 'text/javascript', path: join(webdemoDir, 'join-flow.js') }));
      await page.route('**/api/auth/config', route => route.fulfill({ json: {} }));
      await page.route('**/api/org/lookup*', route => route.fulfill({ json: { found: false } }));
      await page.route('**/api/admin/**', route => route.fulfill({ json: [] }));
      await page.route('**/api/downloads/metadata', route => route.fulfill({ json: { artifacts: [] } }));
      await page.route('**/api/onboarding/invitation/resume', route => route.fulfill({ status: 204 }));
      await page.route('**/api/onboarding/status*', route => route.fulfill({ json: { workspace_type: 'organization_admin', tenant_id: 'acme' } }));
      await page.route('**/api/org/provision', route => route.fulfill({ json: { ok: true, tenant_id: 'acme', tenant_url: 'https://acme.example', app_id: 'fixture-only', email: 'locale@example.com' } }));
      await page.addInitScript(() => {
        localStorage.setItem('wcf-auth-token', 'handoff-fixture');
        localStorage.setItem('wcf-auth-email', 'locale@example.com');
      });
      await page.goto(scenario.prefix + '/' + screen + scenario.query);
      if (screen === 'onboarding') {
        await page.locator('[onclick="setAccountType(\'org\')"]').click();
        await page.locator('#orgName').fill('Acme');
        await page.locator('#obNext').click();
        await page.locator('.ob-uc-card').first().click();
        await page.locator('#obNext').click();
        for (let step = 0; step < 4; step++) await page.locator('#obNext').click();
      }
      await expect(page).toHaveURL(/\/app\?/);
      const target = new URL(page.url());
      expect(target.pathname).toBe(scenario.prefix + '/app');
      expect(target.searchParams.get('tenant')).toBe('acme');
      expect(target.searchParams.get('lang')).toBe(scenario.language === 'en' ? 'en' : null);
    });
  }
}

for (const entry of ['invitation', 'pending-onboarding', 'unauthenticated-onboarding']) {
  test(`explicit English survives the complete ${entry} auth chain`, async ({ page }) => {
    await serveLogin(page);
    await serveRealOnboarding(page);
    await page.route(/\/join(?:\?.*)?$/, route => route.fulfill({ contentType: 'text/html', path: join(webdemoDir, 'join.html') }));
    await page.route('**/static/join-flow.js*', route => route.fulfill({ contentType: 'text/javascript', path: join(webdemoDir, 'join-flow.js') }));
    await page.route('**/api/auth/config', route => route.fulfill({ json: { nativeSignup: true } }));
    await page.route('**/api/auth/login', route => route.fulfill({ json: { token: 'chain-fixture', email: 'locale@example.com', needs_onboarding: true } }));
    await page.route('**/api/org/lookup*', route => route.fulfill({ json: { found: false } }));
    await page.route('**/api/admin/**', route => route.fulfill({ json: [] }));
    await page.route('**/api/downloads/metadata', route => route.fulfill({ json: { artifacts: [] } }));
    await page.route('**/api/onboarding/status*', route => route.fulfill({ json: { workspace_type: 'organization_admin', tenant_id: 'acme' } }));
    await page.route('**/api/org/provision', route => route.fulfill({ json: { ok: true, tenant_id: 'acme', tenant_url: 'https://acme.example', app_id: 'fixture-only', email: 'locale@example.com' } }));
    const invitation = 'wci_' + 'E'.repeat(43);
    const captured: unknown[] = [];
    const requestedURLs: string[] = [];
    page.on('request', request => requestedURLs.push(request.url()));
    await page.route('**/api/onboarding/invitation/resume', route => {
      if (route.request().method() === 'POST') captured.push(route.request().postDataJSON());
      return route.fulfill({ status: 204 });
    });
    await page.goto(entry === 'invitation' ? '/join?lang=en#invite=' + invitation : entry === 'unauthenticated-onboarding' ? '/onboarding?lang=en' : '/login?lang=en');
    await expect(page).toHaveURL(/\/login\?/);
    expect(new URL(page.url()).searchParams.get('lang')).toBe('en');
    await page.locator('#loginEmail').fill('locale@example.com');
    await page.locator('#loginPassword').fill('fixture-password');
    await page.locator('#btnSubmit').click();
    if (entry !== 'invitation') {
      await expect(page).toHaveURL(/\/onboarding\?lang=en$/);
      await page.locator('[onclick="setAccountType(\'org\')"]').click();
      await page.locator('#orgName').fill('Acme');
      await page.locator('#obNext').click();
      await page.locator('.ob-uc-card').first().click();
      await page.locator('#obNext').click();
      for (let step = 0; step < 4; step++) await page.locator('#obNext').click();
    }
    await expect(page).toHaveURL(/\/app\?/);
    expect(new URL(page.url()).searchParams.get('lang')).toBe('en');
    expect(requestedURLs.some(url => url.includes(invitation))).toBe(false);
    expect(await page.evaluate(() => JSON.stringify({ ...localStorage, ...sessionStorage }))).not.toContain(invitation);
    if (entry === 'invitation') {
      expect(captured).toEqual([{ invitation }]);
      expect(requestedURLs.some(url => new URL(url).pathname === '/join' && new URL(url).searchParams.get('lang') === 'en')).toBe(true);
    }
  });
}
