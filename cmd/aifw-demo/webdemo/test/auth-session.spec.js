import { expect, test, vi } from 'vitest';
import {
  clearAuthCredentials,
  clearAuthSession,
  createProviderLogoutPath,
  finishLogoutRequest,
  isLogoutRequest,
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

test('explicit logout clears active identity while retaining tenant-scoped browser work', () => {
  const storage = memoryStorage({
    'wcf-auth-token': 'signed',
    'wcf-auth-email': 'admin@example.com',
    'wcf-auth-source': 'google',
    'wcf-tenant': 'acme',
    'wcf-app-id:acme': 'secret-app-id',
    'wcf-onboarding-config-draft:admin%40example.com': '{"org":"Acme"}',
    'wcf-configuration-draft:acme': '{"rules":[]}',
    'wcf-dashboard-rule-drafts:acme': '[]',
    'wcf-dismissed-notifications:acme': '[1]',
    'wcf-theme': 'dark',
    'wcf-lang': 'ru',
    'wcf-visited': '1',
  });

  clearAuthSession(storage);

  for (const key of ['wcf-auth-token', 'wcf-auth-email', 'wcf-auth-source', 'wcf-tenant']) {
    expect(storage.getItem(key), key).toBeNull();
  }
  expect(storage.getItem('wcf-app-id:acme')).toBe('secret-app-id');
  expect(storage.getItem('wcf-onboarding-config-draft:admin%40example.com')).toContain('Acme');
  expect(storage.getItem('wcf-configuration-draft:acme')).toContain('rules');
  expect(storage.getItem('wcf-dashboard-rule-drafts:acme')).toBe('[]');
  expect(storage.getItem('wcf-dismissed-notifications:acme')).toBe('[1]');
  expect(storage.getItem('wcf-theme')).toBe('dark');
  expect(storage.getItem('wcf-lang')).toBe('ru');
  expect(storage.getItem('wcf-visited')).toBe('1');
});

test('provider logout requires a matching tab-scoped browser intent', () => {
  const storage = memoryStorage();
  const cryptoObject = { randomUUID: () => '11111111-1111-4111-8111-111111111111' };
  const path = createProviderLogoutPath(storage, cryptoObject, 1_000);

  expect(path).toBe('/login?logout=1&nonce=11111111-1111-4111-8111-111111111111');
  const search = new URL(path, 'https://gateway.example').search;
  expect(isLogoutRequest(search, storage, 2_000)).toBe(true);
  expect(isLogoutRequest('?logout=1&nonce=forged', storage, 2_000)).toBe(false);
  expect(isLogoutRequest(search, storage, 1_000 + 16 * 60 * 1000)).toBe(true);

  const historyObject = { replaceState: vi.fn() };
  const target = finishLogoutRequest({ href: 'https://gateway.example' + path }, historyObject, storage);
  expect(target).toBe('/login');
  expect(historyObject.replaceState).toHaveBeenCalledWith(null, '', '/login');
  expect(isLogoutRequest(search, storage, 2_000)).toBe(false);
});
