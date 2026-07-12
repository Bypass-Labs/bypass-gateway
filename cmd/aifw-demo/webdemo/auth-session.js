const CREDENTIAL_KEYS = Object.freeze([
  'wcf-auth-token',
  'wcf-auth-email',
  'wcf-auth-source',
]);

const ACCOUNT_KEYS = Object.freeze([
  'wcf-tenant',
]);

const LOGOUT_INTENT_KEY = 'wcf-provider-logout-intent';

export function getAuthSource(storage = globalThis.localStorage) {
  try { return (storage.getItem('wcf-auth-source') || '').toLowerCase(); }
  catch (_) { return ''; }
}

export function clearAuthCredentials(storage = globalThis.localStorage) {
  if (!storage) return;

  for (const key of CREDENTIAL_KEYS) {
    try { storage.removeItem(key); } catch (_) {}
  }
}

export function clearAuthSession(storage = globalThis.localStorage) {
  if (!storage) return;

  clearAuthCredentials(storage);

  for (const key of ACCOUNT_KEYS) {
    try { storage.removeItem(key); } catch (_) {}
  }
}

export function needsProviderSignOut(source) {
  return source === 'firebase' || source === 'google';
}

export function createProviderLogoutPath(
  storage = globalThis.sessionStorage,
  cryptoObject = globalThis.crypto,
  now = Date.now(),
  returnTo = '',
) {
  const nonce = cryptoObject.randomUUID();
  storage.setItem(LOGOUT_INTENT_KEY, JSON.stringify({ nonce, createdAt: now }));
  const params = new URLSearchParams({ logout: '1', nonce });
  if (returnTo.startsWith('/') && !returnTo.startsWith('//')) params.set('return_to', returnTo);
  return '/login?' + params.toString();
}

export function isLogoutRequest(
  search = globalThis.location?.search || '',
  storage = globalThis.sessionStorage,
) {
  try {
    const params = new URLSearchParams(search);
    if (params.get('logout') !== '1') return false;
    const nonce = params.get('nonce');
    const intent = JSON.parse(storage.getItem(LOGOUT_INTENT_KEY) || 'null');
    return Boolean(nonce && intent?.nonce === nonce && Number.isFinite(intent.createdAt));
  } catch (_) { return false; }
}

export function finishLogoutRequest(
  locationObject = globalThis.location,
  historyObject = globalThis.history,
  storage = globalThis.sessionStorage,
) {
  if (!locationObject || !historyObject) return '/login';
  try {
    storage.removeItem(LOGOUT_INTENT_KEY);
    const url = new URL(locationObject.href);
    url.searchParams.delete('logout');
    url.searchParams.delete('nonce');
    const target = url.pathname + url.search + url.hash;
    historyObject.replaceState(null, '', target);
    return target;
  } catch (_) { return '/login'; }
}
