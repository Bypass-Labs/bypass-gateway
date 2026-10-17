const CREDENTIAL_KEYS = Object.freeze([
  'wcf-auth-token',
  'wcf-auth-email',
  'wcf-auth-source',
]);

const ACCOUNT_KEYS = Object.freeze([
  'wcf-tenant',
  // Pre-tenant-scoping builds stored enrollment handoff data globally. These
  // values cannot be attributed safely after an account boundary changes.
  'wcf-app-id',
  'wcf-ob-app-id',
  'wcf-ob-tenant-url',
  'wcf-ob-owner',
  'wcf-onboarding',
]);

const SENSITIVE_ACCOUNT_KEY_PREFIXES = Object.freeze([
  'wcf-app-id:',
  'wcf-ob-app-id:',
  'wcf-ob-tenant-url:',
  'wcf-ob-owner:',
]);

const LOGOUT_INTENT_KEY = 'wcf-provider-logout-intent';
const LOGOUT_INTENT_TTL_MS = 10 * 60 * 1000;
const AUTH_REDIRECT_STATE = Symbol.for('bypass.authRedirectState');

export function localizeAuthenticatedTarget(path, language = globalThis.BypassLocale.resolve()) {
  const locale = globalThis.BypassLocale;
  const localized = locale.localize(path, language);
  // Carry explicit English through auth-only steps until the app can apply it.
  // Public links and ordinary unprefixed auth visits remain implicit English.
  if (language !== 'en' || !/^\/(?:app|join|onboarding|login)(?:[?#]|$)/.test(localized) ||
      (locale.explicit() !== 'en' && locale.explicit(path) !== 'en')) return localized;
  const target = new URL(localized, globalThis.location.origin);
  if (target.pathname === '/login' && (target.searchParams.has('code') || target.searchParams.has('state') ||
      new URLSearchParams(target.hash.slice(1)).has('code') || new URLSearchParams(target.hash.slice(1)).has('state'))) return localized;
  target.searchParams.set('lang', 'en');
  return target.pathname + target.search + target.hash;
}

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

  try {
    const keys = [];
    for (let index = 0; index < storage.length; index++) {
      const key = storage.key(index);
      if (key && SENSITIVE_ACCOUNT_KEY_PREFIXES.some(prefix => key.startsWith(prefix))) keys.push(key);
    }
    for (const key of keys) storage.removeItem(key);
  } catch (_) {}

  // Older onboarding builds duplicated enrollment credentials inside the
  // checklist record. Preserve progress flags, but never preserve secrets.
  try {
    const keys = [];
    for (let index = 0; index < storage.length; index++) {
      const key = storage.key(index);
      if (key?.startsWith('wcf-onboarding:')) keys.push(key);
    }
    for (const key of keys) {
      try {
        const tasks = JSON.parse(storage.getItem(key) || 'null');
        if (!Array.isArray(tasks)) throw new Error('invalid checklist');
        const sanitized = tasks.flatMap(task => {
          if (!task || typeof task !== 'object' || Array.isArray(task) || typeof task.id !== 'string') return [];
          const safeTask = { id: task.id, done: task.done === true };
          if (task.completion_scope === 'local_setup_progress') safeTask.completion_scope = task.completion_scope;
          if (typeof task.evidence === 'boolean') safeTask.evidence = task.evidence;
          return [safeTask];
        });
        storage.setItem(key, JSON.stringify(sanitized));
      } catch (_) {
        storage.removeItem(key);
      }
    }
  } catch (_) {}
}

export function needsProviderSignOut(source) {
  return source === 'firebase' || source === 'google';
}

export function createProviderLogoutPath(
  storage = globalThis.sessionStorage,
  cryptoObject = globalThis.crypto,
  now = Date.now(),
  returnTo = '',
  source = '',
) {
  const normalizedSource = String(source || '').toLowerCase();
  let intent = readStoredLogoutIntent(storage, now);
  if (!intent) {
    intent = { nonce: cryptoObject.randomUUID(), createdAt: now };
  }
  if (needsProviderSignOut(normalizedSource) && !needsProviderSignOut(String(intent.source || '').toLowerCase())) {
    intent.source = normalizedSource;
  }
  storage.setItem(LOGOUT_INTENT_KEY, JSON.stringify(intent));
  const params = new URLSearchParams({ logout: '1', nonce: intent.nonce });
  if (returnTo.startsWith('/') && !returnTo.startsWith('//')) params.set('return_to', returnTo);
  return '/login?' + params.toString();
}

export function redirectAfterUnauthorized({
  credentialStorage = globalThis.localStorage,
  intentStorage = globalThis.sessionStorage,
  cryptoObject = globalThis.crypto,
  locationObject = globalThis.location,
  stateObject = globalThis,
  now = Date.now(),
} = {}) {
  const activeRedirect = stateObject?.[AUTH_REDIRECT_STATE];
  if (activeRedirect?.locationObject === locationObject) return activeRedirect.target;

  const source = getAuthSource(credentialStorage);
  const returnTo = (locationObject?.pathname || '/') +
    (locationObject?.search || '') + (locationObject?.hash || '');
  let target = '/login?return_to=' + encodeURIComponent(returnTo);
  if (needsProviderSignOut(source)) {
    try {
      target = createProviderLogoutPath(intentStorage, cryptoObject, now, returnTo, source);
    } catch (_) {}
  }

  const pathLocale = locationObject?.pathname?.match(/^\/(ru|es|ar)(?:\/|$)/)?.[1];
  const queryLocale = new URLSearchParams(locationObject?.search || '').get('lang');
  const locale = pathLocale || (['en', 'ru', 'es', 'ar'].includes(queryLocale) ? queryLocale : '');
  if (locale === 'en') target += '&lang=en';
  else if (locale) target = target.replace(/^\/login(?=\?)/, '/' + locale + '/login');

  try { stateObject[AUTH_REDIRECT_STATE] = { locationObject, target }; } catch (_) {}
  clearAuthCredentials(credentialStorage);
  if (!/^\/(?:ru\/|es\/|ar\/)?login$/.test(locationObject?.pathname || '')) locationObject?.replace?.(target);
  return target;
}

export function isLogoutRequest(
  search = globalThis.location?.search || '',
  storage = globalThis.sessionStorage,
  now = Date.now(),
) {
  return Boolean(readLogoutIntent(search, storage, now));
}

export function getLogoutRequestSource(
  search = globalThis.location?.search || '',
  storage = globalThis.sessionStorage,
  now = Date.now(),
) {
  const source = String(readLogoutIntent(search, storage, now)?.source || '').toLowerCase();
  return needsProviderSignOut(source) ? source : '';
}

function readLogoutIntent(search, storage, now) {
  try {
    const params = new URLSearchParams(search);
    if (params.get('logout') !== '1') return false;
    const nonce = params.get('nonce');
    const intent = readStoredLogoutIntent(storage, now);
    if (!nonce || intent?.nonce !== nonce) {
      storage.removeItem(LOGOUT_INTENT_KEY);
      return null;
    }
    return intent;
  } catch (_) { return null; }
}

function readStoredLogoutIntent(storage, now) {
  try {
    const intent = JSON.parse(storage.getItem(LOGOUT_INTENT_KEY) || 'null');
    const age = now - intent?.createdAt;
    const valid = Boolean(
      typeof intent?.nonce === 'string' && intent.nonce && Number.isFinite(intent.createdAt) &&
      Number.isFinite(age) && age >= 0 && age <= LOGOUT_INTENT_TTL_MS
    );
    if (!valid) storage.removeItem(LOGOUT_INTENT_KEY);
    return valid ? intent : null;
  } catch (_) {
    try { storage.removeItem(LOGOUT_INTENT_KEY); } catch (_) {}
    return null;
  }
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
