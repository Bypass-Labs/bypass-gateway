import { afterEach, beforeEach, expect, test, vi } from 'vitest';

function memoryStorage(entries = {}) {
  const values = new Map(Object.entries(entries));
  return {
    getItem: vi.fn(key => values.get(key) ?? null),
    setItem: vi.fn((key, value) => values.set(key, String(value))),
    removeItem: vi.fn(key => values.delete(key)),
  };
}

beforeEach(() => {
  vi.resetModules();
  vi.stubGlobal('sessionStorage', memoryStorage());
  vi.stubGlobal('crypto', { randomUUID: vi.fn(() => '00000000-0000-4000-8000-000000000001') });
});

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

test('API calls attach the stored bearer token', async () => {
  const storage = memoryStorage({ 'wcf-auth-token': 'signed-token' });
  const location = { pathname: '/app', search: '?tenant=acme', hash: '', replace: vi.fn() };
  const fetchMock = vi.fn(async () => new Response('{}', {
    status: 200,
    headers: { 'Content-Type': 'application/json' },
  }));
  vi.stubGlobal('window', { location });
  vi.stubGlobal('location', location);
  vi.stubGlobal('localStorage', storage);
  vi.stubGlobal('fetch', fetchMock);

  const api = await import('../api.js');
  await api.getAdminRoles();

  const [, options] = fetchMock.mock.calls[0];
  expect(options.headers.get('Authorization')).toBe('Bearer signed-token');
});

test('scenario API preserves the default request and forwards an explicit scenario model', async () => {
  const location = { pathname: '/demo', search: '?tenant=meridian', hash: '', replace: vi.fn() };
  const fetchMock = vi.fn(async () => new Response('{}', {
    status: 200,
    headers: { 'Content-Type': 'application/json' },
  }));
  vi.stubGlobal('window', { location });
  vi.stubGlobal('location', location);
  vi.stubGlobal('localStorage', memoryStorage());
  vi.stubGlobal('fetch', fetchMock);

  const api = await import('../api.js');
  await api.runScenario({ employeeSlug: 'kevin-pham', prompt: 'Search the knowledge base for payment procedures' });
  await api.runScenario({
    employeeSlug: 'samantha-webb',
    prompt: 'Search the knowledge base for payment procedures',
    model: 'claude-haiku-4-5',
  });

  const defaultBody = JSON.parse(fetchMock.mock.calls[0][1].body);
  expect(defaultBody).toMatchObject({
    employee_slug: 'kevin-pham', prompt: 'Search the knowledge base for payment procedures', lang: 'en',
  });
  expect(defaultBody).not.toHaveProperty('model');
  const modelBody = JSON.parse(fetchMock.mock.calls[1][1].body);
  expect(modelBody).toMatchObject({ employee_slug: 'samantha-webb', model: 'claude-haiku-4-5' });
});

test('a server-emitted disabled dashboard capability prevents optional dashboard requests', async () => {
  const location = { pathname: '/app', search: '?tenant=meridian', hash: '', replace: vi.fn() };
  const fetchMock = vi.fn();
  vi.stubGlobal('window', { location });
  vi.stubGlobal('location', location);
  vi.stubGlobal('localStorage', memoryStorage());
  vi.stubGlobal('__AIFW_DEMO_CAPABILITIES__', Object.freeze({ dashboard: false }));
  vi.stubGlobal('fetch', fetchMock);

  const api = await import('../api.js');
  await expect(api.getDashboardStats()).rejects.toMatchObject({ code: 'dashboard_unavailable' });
  expect(fetchMock).not.toHaveBeenCalled();
});

test('an enabled server-emitted dashboard capability preserves dashboard requests', async () => {
  const location = { pathname: '/app', search: '?tenant=meridian', hash: '', replace: vi.fn() };
  const fetchMock = vi.fn(async () => new Response(JSON.stringify({ total_requests: 3 }), {
    status: 200,
    headers: { 'Content-Type': 'application/json' },
  }));
  vi.stubGlobal('window', { location });
  vi.stubGlobal('location', location);
  vi.stubGlobal('localStorage', memoryStorage());
  vi.stubGlobal('__AIFW_DEMO_CAPABILITIES__', Object.freeze({ dashboard: true }));
  vi.stubGlobal('fetch', fetchMock);

  const api = await import('../api.js');
  await expect(api.getDashboardStats()).resolves.toEqual({ total_requests: 3 });
  expect(fetchMock).toHaveBeenCalledTimes(1);
  expect(fetchMock.mock.calls[0][0]).toMatch(/^\/api\/dashboard\/stats\?tenant=meridian&/);
});

test('public demo starts its read-only workspace without a guaranteed auth 401', async () => {
  const location = { pathname: '/app', search: '?tenant=meridian&demo=1', hash: '', replace: vi.fn() };
  const fetchMock = vi.fn();
  vi.stubGlobal('window', { location });
  vi.stubGlobal('location', location);
  vi.stubGlobal('localStorage', memoryStorage());
  vi.stubGlobal('fetch', fetchMock);

  const api = await import('../api.js');
  await expect(api.getAuthSession()).resolves.toMatchObject({
    tenant_id:'meridian', demo:true, workspace_type:'organization_admin', role:'viewer', public_demo:true,
  });
  expect(fetchMock).not.toHaveBeenCalled();
});

test('enrollment credentials are tenant-bound and never persisted by the API client', async () => {
  const storage = memoryStorage({ 'wcf-auth-token': 'signed-token' });
  const location = { pathname: '/app', search: '?tenant=acme', hash: '', replace: vi.fn() };
  const fetchMock = vi.fn(async () => new Response(JSON.stringify({
    tenant_id: 'acme', tenant_url: 'https://gateway.bypasslabs.ai', app_id: 'wcf_recoveredSecret123', auth_method: 'none',
  }), {
    status: 200,
    headers: { 'Content-Type': 'application/json' },
  }));
  vi.stubGlobal('window', { location });
  vi.stubGlobal('location', location);
  vi.stubGlobal('localStorage', storage);
  vi.stubGlobal('fetch', fetchMock);

  const api = await import('../api.js');
  await expect(api.getAdminEnrollmentCredentials()).resolves.toEqual({
    tenant_id: 'acme', tenant_url: 'https://gateway.bypasslabs.ai', app_id: 'wcf_recoveredSecret123', auth_method: 'none',
  });

  expect(fetchMock).toHaveBeenCalledTimes(1);
  expect(fetchMock.mock.calls[0][0]).toBe('/api/admin/enrollment-credentials?tenant_id=acme');
  expect(fetchMock.mock.calls[0][1].method).toBe('GET');
  expect(fetchMock.mock.calls[0][1].headers.get('Authorization')).toBe('Bearer signed-token');
  expect(storage.setItem).not.toHaveBeenCalled();
});

test('enrollment credentials reject a cross-tenant response', async () => {
  const storage = memoryStorage({ 'wcf-auth-token': 'signed-token' });
  const location = { pathname: '/app', search: '?tenant=acme', hash: '', replace: vi.fn() };
  vi.stubGlobal('window', { location });
  vi.stubGlobal('location', location);
  vi.stubGlobal('localStorage', storage);
  vi.stubGlobal('fetch', vi.fn(async () => new Response(JSON.stringify({
    tenant_id: 'other', tenant_url: 'https://gateway.bypasslabs.ai', app_id: 'wcf_otherSecret123', auth_method: 'none',
  }), { status: 200, headers: { 'Content-Type': 'application/json' } })));

  const api = await import('../api.js');
  await expect(api.getAdminEnrollmentCredentials()).rejects.toThrow('did not match this workspace');
  expect(storage.setItem).not.toHaveBeenCalled();
});

test('legacy organization auth metadata does not hide a valid enrollment credential', async () => {
  const storage = memoryStorage({ 'wcf-auth-token': 'signed-token' });
  const location = { pathname: '/app', search: '?tenant=acme', hash: '', replace: vi.fn() };
  vi.stubGlobal('window', { location });
  vi.stubGlobal('location', location);
  vi.stubGlobal('localStorage', storage);
  vi.stubGlobal('fetch', vi.fn(async () => new Response(JSON.stringify({
    tenant_id: 'acme', tenant_url: 'https://gateway.bypasslabs.ai', app_id: 'wcf_legacySecret123', auth_method: 'google',
  }), { status: 200, headers: { 'Content-Type': 'application/json' } })));

  const api = await import('../api.js');
  await expect(api.getAdminEnrollmentCredentials()).resolves.toEqual({
    tenant_id: 'acme', tenant_url: 'https://gateway.bypasslabs.ai', app_id: 'wcf_legacySecret123', auth_method: 'google',
  });
  expect(storage.setItem).not.toHaveBeenCalled();
});

test('a 401 clears the stale session and redirects to login', async () => {
  const storage = memoryStorage({
    'wcf-auth-token': 'expired-token',
    'wcf-auth-email': 'admin@example.com',
  });
  const location = { pathname: '/app', search: '?tenant=acme', hash: '#roles', replace: vi.fn() };
  vi.stubGlobal('window', { location });
  vi.stubGlobal('location', location);
  vi.stubGlobal('localStorage', storage);
  vi.stubGlobal('fetch', vi.fn(async () => new Response('expired', { status: 401 })));

  const api = await import('../api.js');
  await expect(api.getAdminRoles()).rejects.toMatchObject({ status: 401 });

  expect(storage.removeItem).toHaveBeenCalledWith('wcf-auth-token');
  expect(storage.removeItem).toHaveBeenCalledWith('wcf-auth-email');
  expect(location.replace).toHaveBeenCalledWith(
    '/login?return_to=' + encodeURIComponent('/app?tenant=acme#roles'),
  );
});

test('a Firebase-backed 401 carries a validated provider logout intent', async () => {
  const storage = memoryStorage({
    'wcf-auth-token': 'revoked-token',
    'wcf-auth-email': 'admin@example.com',
    'wcf-auth-source': 'google',
  });
  const location = { pathname: '/app', search: '?tenant=acme', hash: '#roles', replace: vi.fn() };
  vi.stubGlobal('window', { location });
  vi.stubGlobal('location', location);
  vi.stubGlobal('localStorage', storage);
  vi.stubGlobal('fetch', vi.fn(async () => new Response('expired', { status: 401 })));

  const api = await import('../api.js');
  await expect(api.getAdminRoles()).rejects.toMatchObject({ status: 401 });

  expect(location.replace).toHaveBeenCalledWith(
    '/login?logout=1&nonce=00000000-0000-4000-8000-000000000001&return_to=' +
      encodeURIComponent('/app?tenant=acme#roles'),
  );
  expect(storage.getItem('wcf-auth-token')).toBeNull();
  expect(storage.getItem('wcf-auth-source')).toBeNull();
});

test('concurrent Firebase-backed 401s issue one provider logout redirect', async () => {
  const storage = memoryStorage({
    'wcf-auth-token': 'revoked-token',
    'wcf-auth-email': 'admin@example.com',
    'wcf-auth-source': 'google',
  });
  const intentStorage = memoryStorage();
  const location = { pathname: '/app', search: '?tenant=acme', hash: '#roles', replace: vi.fn() };
  vi.stubGlobal('window', { location });
  vi.stubGlobal('location', location);
  vi.stubGlobal('localStorage', storage);
  vi.stubGlobal('sessionStorage', intentStorage);
  vi.stubGlobal('fetch', vi.fn(async () => new Response('expired', { status: 401 })));

  const api = await import('../api.js');
  const uuidCallsBeforeRequests = crypto.randomUUID.mock.calls.length;
  const results = await Promise.allSettled([api.getAdminRoles(), api.getAdminRoles()]);

  expect(results.map(result => result.status)).toEqual(['rejected', 'rejected']);
  expect(location.replace).toHaveBeenCalledTimes(1);
  expect(location.replace).toHaveBeenCalledWith(
    '/login?logout=1&nonce=00000000-0000-4000-8000-000000000001&return_to=' +
      encodeURIComponent('/app?tenant=acme#roles'),
  );
  expect(JSON.parse(intentStorage.getItem('wcf-provider-logout-intent'))).toMatchObject({
    nonce: '00000000-0000-4000-8000-000000000001',
    source: 'google',
  });
  expect(crypto.randomUUID).toHaveBeenCalledTimes(uuidCallsBeforeRequests + 1);
});

test('admin OPA and AI calls carry the authorized tenant', async () => {
  const storage = memoryStorage({ 'wcf-auth-token': 'signed-token' });
  const location = { pathname: '/app', search: '?tenant=acme-west', hash: '', replace: vi.fn() };
  const fetchMock = vi.fn(async () => new Response('{}', {
    status: 200,
    headers: { 'Content-Type': 'application/json' },
  }));
  vi.stubGlobal('window', { location });
  vi.stubGlobal('location', location);
  vi.stubGlobal('localStorage', storage);
  vi.stubGlobal('fetch', fetchMock);

  const api = await import('../api.js');
  await api.getOPAPolicy();
  await api.aiSuggest('Draft a policy');

  expect(fetchMock.mock.calls[0][0]).toBe('/api/admin/opa-policy?tenant_id=acme-west');
  expect(fetchMock.mock.calls[1][0]).toBe('/api/admin/ai-suggest?tenant_id=acme-west');
});

test('personal language requests use the authenticated account and never reuse a GET cache', async () => {
  const storage = memoryStorage({ 'wcf-auth-token': 'first-account' });
  const location = { origin: 'https://gateway.bypasslabs.ai', pathname: '/app', search: '?tenant=acme', hash: '', replace: vi.fn() };
  const fetchMock = vi.fn(async (_path, options) => new Response(JSON.stringify({ language: options.headers.get('Authorization') === 'Bearer first-account' ? 'ar' : 'en' }), {
    status: 200, headers: { 'Content-Type': 'application/json' },
  }));
  vi.stubGlobal('window', { location });
  vi.stubGlobal('location', location);
  vi.stubGlobal('localStorage', storage);
  vi.stubGlobal('fetch', fetchMock);
  const api = await import('../api.js');
  await expect(api.getUserPreferences()).resolves.toEqual({ language: 'ar' });
  storage.setItem('wcf-auth-token', 'second-account');
  await expect(api.getUserPreferences()).resolves.toEqual({ language: 'en' });
  expect(fetchMock).toHaveBeenCalledTimes(2);
  await api.setUserPreferences('es');
  const [path, options] = fetchMock.mock.calls[2];
  expect(path).toBe('/api/user/preferences');
  expect(options.method).toBe('PUT');
  expect(JSON.parse(options.body)).toEqual({ language: 'es' });
  expect(options.headers.get('Authorization')).toBe('Bearer second-account');
  expect(options.cache).toBe('no-store');
  expect(storage.setItem.mock.calls.some(([key]) => ['wcf-lang', 'aifw_lang'].includes(key))).toBe(false);
});

test('personal language storage errors are rejected, not reported as saved', async () => {
  const location = { origin: 'https://gateway.bypasslabs.ai', pathname: '/app', search: '', hash: '', replace: vi.fn() };
  vi.stubGlobal('window', { location });
  vi.stubGlobal('location', location);
  vi.stubGlobal('localStorage', memoryStorage({ 'wcf-auth-token': 'account' }));
  vi.stubGlobal('fetch', vi.fn(async () => new Response('{"error":"preferences unavailable"}', { status: 503, headers: { 'Content-Type': 'application/json' } })));
  const api = await import('../api.js');
  await expect(api.setUserPreferences('ar')).rejects.toMatchObject({ status: 503 });
});

test('a stale preference 401 cannot sign out a replacement account', async () => {
  const storage=memoryStorage({'wcf-auth-token':'account-a'});
  const location={origin:'https://gateway.bypasslabs.ai',pathname:'/app',search:'',hash:'',replace:vi.fn()};
  vi.stubGlobal('window',{location});vi.stubGlobal('location',location);vi.stubGlobal('localStorage',storage);
  vi.stubGlobal('fetch',vi.fn(async()=>{
    storage.setItem('wcf-auth-token','account-b');
    return new Response('{"error":"expired"}',{status:401,headers:{'Content-Type':'application/json'}});
  }));
  const api=await import('../api.js');
  await expect(api.getUserPreferences()).rejects.toMatchObject({status:401});
  expect(storage.getItem('wcf-auth-token')).toBe('account-b');
  expect(location.replace).not.toHaveBeenCalled();
});

test('AI suggestions and scenario catalogs carry an explicit supported interface language', async () => {
  const location = { origin:'https://gateway.bypasslabs.ai', pathname:'/app', search:'?tenant=acme', hash:'', replace:vi.fn() };
  const fetchMock = vi.fn(async () => new Response('{}',{status:200,headers:{'Content-Type':'application/json'}}));
  vi.stubGlobal('window',{location});vi.stubGlobal('location',location);
  vi.stubGlobal('localStorage',memoryStorage({'wcf-auth-token':'account'}));vi.stubGlobal('fetch',fetchMock);
  const api=await import('../api.js');
  await api.aiSuggest('Describe the policy','ar');
  expect(JSON.parse(fetchMock.mock.calls[0][1].body)).toEqual({message:'Describe the policy',lang:'ar'});
  await api.getScenarios('es');
  expect(fetchMock.mock.calls[1][0]).toBe('/api/scenarios?lang=es');
  await api.generateOPAPolicy('Draft a policy','ru');
  expect(JSON.parse(fetchMock.mock.calls[2][1].body).lang).toBe('ru');
  await api.startSetup('acme','ar');
  expect(JSON.parse(fetchMock.mock.calls[3][1].body)).toEqual({tenant:'acme',lang:'ar'});
});
