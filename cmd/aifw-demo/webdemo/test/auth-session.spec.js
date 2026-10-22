import { expect, test, vi } from 'vitest';
import {
  clearAuthCredentials,
  clearAuthSession,
  createProviderLogoutPath,
  finishLogoutRequest,
  getLogoutRequestSource,
  isLogoutRequest,
  redirectAfterUnauthorized,
} from '../auth-session.js';

function memoryStorage(entries = {}) {
  const values = new Map(Object.entries(entries));
  return {
    get length() { return values.size; },
    key(index) { return [...values.keys()][index] ?? null; },
    getItem(key) { return values.get(key) ?? null; },
    setItem(key, value) { values.set(key, String(value)); },
    removeItem(key) { values.delete(key); },
  };
}

test('credential cleanup preserves tenant work during a 401 redirect', () => {
  const storage = memoryStorage({
    'wcf-auth-token': 'expired',
    'wcf-auth-email': 'admin@example.com',
    'wcf-auth-source': 'google',
    'wcf-tenant': 'acme',
    'wcf-dashboard-rule-drafts:acme': '[{"name":"keep"}]',
    'wcf-theme': 'dark',
  });

  clearAuthCredentials(storage);

  expect(storage.getItem('wcf-auth-token')).toBeNull();
  expect(storage.getItem('wcf-auth-email')).toBeNull();
  expect(storage.getItem('wcf-auth-source')).toBeNull();
  expect(storage.getItem('wcf-tenant')).toBe('acme');
  expect(storage.getItem('wcf-dashboard-rule-drafts:acme')).toContain('keep');
  expect(storage.getItem('wcf-theme')).toBe('dark');
});

test('explicit logout clears active identity and tenant enrollment secrets while retaining drafts', () => {
  const storage = memoryStorage({
    'wcf-auth-token': 'signed',
    'wcf-auth-email': 'admin@example.com',
    'wcf-auth-source': 'google',
    'wcf-tenant': 'acme',
    'wcf-app-id': 'legacy-global-app-id',
    'wcf-ob-app-id': 'legacy-global-onboarding-app-id',
    'wcf-ob-tenant-url': 'https://legacy-gateway.example',
    'wcf-ob-owner': 'former-admin@example.com',
    'wcf-onboarding': JSON.stringify([{ id: 'share-creds', done: false, appId: 'legacy-secret' }]),
    'wcf-app-id:acme': 'secret-app-id',
    'wcf-ob-app-id:acme': 'secret-onboarding-app-id',
    'wcf-ob-tenant-url:acme': 'https://gateway.example/acme',
    'wcf-ob-owner:acme': 'admin@example.com',
    'wcf-onboarding:acme': JSON.stringify([
      { id: 'install-extension', done: true },
      {
        id: 'share-creds',
        done: false,
        completion_scope: 'local_setup_progress',
        evidence: false,
        tenantUrl: 'https://gateway.example/acme',
        appId: 'duplicated-secret-app-id',
        futureCredential: 'must-not-survive',
      },
      'malformed-task',
    ]),
    'wcf-onboarding-config-draft:admin%40example.com': '{"org":"Acme"}',
    'wcf-configuration-draft:acme': '{"rules":[]}',
    'wcf-dashboard-rule-drafts:acme': '[]',
    'wcf-dismissed-notifications:acme': '[1]',
    'wcf-theme': 'dark',
    'wcf-lang': 'ru',
    'wcf-visited': '1',
  });

  clearAuthSession(storage);

  for (const key of [
    'wcf-auth-token', 'wcf-auth-email', 'wcf-auth-source', 'wcf-tenant',
    'wcf-app-id', 'wcf-ob-app-id', 'wcf-ob-tenant-url', 'wcf-ob-owner', 'wcf-onboarding',
  ]) {
    expect(storage.getItem(key), key).toBeNull();
  }
  expect(storage.getItem('wcf-app-id:acme')).toBeNull();
  expect(storage.getItem('wcf-ob-app-id:acme')).toBeNull();
  expect(storage.getItem('wcf-ob-tenant-url:acme')).toBeNull();
  expect(storage.getItem('wcf-ob-owner:acme')).toBeNull();
  expect(JSON.parse(storage.getItem('wcf-onboarding:acme'))).toEqual([
    { id: 'install-extension', done: true },
    {
      id: 'share-creds',
      done: false,
      completion_scope: 'local_setup_progress',
      evidence: false,
    },
  ]);
  expect(storage.getItem('wcf-onboarding-config-draft:admin%40example.com')).toContain('Acme');
  expect(storage.getItem('wcf-configuration-draft:acme')).toContain('rules');
  expect(storage.getItem('wcf-dashboard-rule-drafts:acme')).toBe('[]');
  expect(storage.getItem('wcf-dismissed-notifications:acme')).toBe('[1]');
  expect(storage.getItem('wcf-theme')).toBe('dark');
  expect(storage.getItem('wcf-lang')).toBe('ru');
  expect(storage.getItem('wcf-visited')).toBe('1');
});

test('explicit logout discards malformed onboarding records instead of retaining unknown data', () => {
  const storage = memoryStorage({
    'wcf-onboarding:acme': '{not-json',
    'wcf-theme': 'light',
  });

  clearAuthSession(storage);

  expect(storage.getItem('wcf-onboarding:acme')).toBeNull();
  expect(storage.getItem('wcf-theme')).toBe('light');
});

test('provider logout requires a matching tab-scoped browser intent', () => {
  const storage = memoryStorage();
  const cryptoObject = { randomUUID: () => '11111111-1111-4111-8111-111111111111' };
  const path = createProviderLogoutPath(storage, cryptoObject, 1_000, '', 'google');

  expect(path).toBe('/login?logout=1&nonce=11111111-1111-4111-8111-111111111111');
  const search = new URL(path, 'https://gateway.example').search;
  expect(isLogoutRequest(search, storage, 2_000)).toBe(true);
  expect(getLogoutRequestSource(search, storage, 2_000)).toBe('google');
  expect(isLogoutRequest('?logout=1&nonce=forged', storage, 2_000)).toBe(false);

  const freshPath = createProviderLogoutPath(storage, cryptoObject, 5_000);
  const freshSearch = new URL(freshPath, 'https://gateway.example').search;
  expect(isLogoutRequest(freshSearch, storage, 5_000 + 10 * 60 * 1000)).toBe(true);
  expect(isLogoutRequest(freshSearch, storage, 5_000 + 10 * 60 * 1000 + 1)).toBe(false);

  const historyObject = { replaceState: vi.fn() };
  createProviderLogoutPath(storage, cryptoObject, 6_000);
  const target = finishLogoutRequest({ href: 'https://gateway.example' + path }, historyObject, storage);
  expect(target).toBe('/login');
  expect(historyObject.replaceState).toHaveBeenCalledWith(null, '', '/login');
  expect(isLogoutRequest(search, storage, 2_000)).toBe(false);
});

test('provider logout creation reuses a valid in-flight nonce and preserves its source', () => {
  const storage = memoryStorage();
  const cryptoObject = { randomUUID: vi.fn(() => '22222222-2222-4222-8222-222222222222') };

  const first = createProviderLogoutPath(storage, cryptoObject, 1_000, '/app', 'google');
  const second = createProviderLogoutPath(storage, cryptoObject, 2_000, '/app', '');

  expect(second).toBe(first);
  expect(cryptoObject.randomUUID).toHaveBeenCalledTimes(1);
  expect(JSON.parse(storage.getItem('wcf-provider-logout-intent'))).toEqual({
    nonce: '22222222-2222-4222-8222-222222222222',
    createdAt: 1_000,
    source: 'google',
  });
});

test('concurrent unauthorized handlers keep the first provider-aware redirect', () => {
  const credentialStorage = memoryStorage({
    'wcf-auth-token': 'expired',
    'wcf-auth-source': 'google',
  });
  const intentStorage = memoryStorage();
  const cryptoObject = { randomUUID: vi.fn(() => '33333333-3333-4333-8333-333333333333') };
  const locationObject = {
    pathname: '/app',
    search: '?tenant=acme',
    hash: '#roles',
    replace: vi.fn(),
  };
  const stateObject = {};
  const options = {
    credentialStorage,
    intentStorage,
    cryptoObject,
    locationObject,
    stateObject,
    now: 1_000,
  };

  const first = redirectAfterUnauthorized(options);
  const second = redirectAfterUnauthorized(options);

  expect(second).toBe(first);
  expect(first).toContain('/login?logout=1&nonce=33333333-3333-4333-8333-333333333333');
  expect(locationObject.replace).toHaveBeenCalledTimes(1);
  expect(cryptoObject.randomUUID).toHaveBeenCalledTimes(1);
  expect(getLogoutRequestSource(new URL(first, 'https://gateway.example').search, intentStorage, 1_000)).toBe('google');
});

test.each(['ru', 'es', 'ar'])('unauthorized %s navigation preserves locale and the full return destination', language => {
  const locationObject = { pathname: `/${language}/app`, search: '?tenant=acme', hash: '#activity', replace: vi.fn() };
  const target = redirectAfterUnauthorized({
    credentialStorage: memoryStorage({ 'wcf-auth-token': 'expired', 'wcf-auth-source': 'builtin' }),
    intentStorage: memoryStorage(), locationObject, stateObject: {},
  });
  const url = new URL(target, 'https://gateway.example');
  expect(url.pathname).toBe(`/${language}/login`);
  expect(url.searchParams.get('return_to')).toBe(`/${language}/app?tenant=acme#activity`);
  expect(locationObject.replace).toHaveBeenCalledWith(target);
});

test('unauthorized handling does not loop on a localized login page', () => {
  const locationObject = { pathname: '/ar/login', search: '', hash: '', replace: vi.fn() };
  redirectAfterUnauthorized({ credentialStorage: memoryStorage(), intentStorage: memoryStorage(), locationObject, stateObject: {} });
  expect(locationObject.replace).not.toHaveBeenCalled();
});

test('unauthorized explicit English keeps its intent through an intermediate auth page', () => {
  const locationObject = { pathname: '/onboarding', search: '?lang=en', hash: '', replace: vi.fn() };
  const target = redirectAfterUnauthorized({ credentialStorage: memoryStorage(), intentStorage: memoryStorage(), locationObject, stateObject: {} });
  const url = new URL(target, 'https://gateway.example');
  expect(url.pathname).toBe('/login');
  expect(url.searchParams.get('lang')).toBe('en');
  expect(url.searchParams.get('return_to')).toBe('/onboarding?lang=en');
});
