import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest';

function memoryStorage(entries = {}) {
  const values = new Map(Object.entries(entries));
  return {
    getItem: vi.fn(key => values.get(key) ?? null),
    setItem: vi.fn((key, value) => values.set(key, String(value))),
    removeItem: vi.fn(key => values.delete(key)),
  };
}

function jsonResponse(body = {}, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type':'application/json' },
  });
}

beforeEach(() => {
  vi.resetModules();
  const location = { pathname:'/app', search:'?tenant=acme', hash:'', replace:vi.fn() };
  vi.stubGlobal('window', { location });
  vi.stubGlobal('location', location);
  vi.stubGlobal('localStorage', memoryStorage({ 'wcf-auth-token':'signed-token' }));
  vi.stubGlobal('sessionStorage', memoryStorage());
  vi.stubGlobal('crypto', { randomUUID:vi.fn(() => '00000000-0000-4000-8000-000000000042') });
});

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe('tenant policy API contracts', () => {
	test('demo tenant identity is consistent for organization members and administrators', async () => {
		vi.stubGlobal('fetch', vi.fn(async () => jsonResponse({
			workspace_type:'organization_member', tenant_id:'meridian', role:'member',
			demo:true, needs_onboarding:false, can_join_organization:false,
		})));
		const api = await import('../api.js');
		await expect(api.getAuthSession()).resolves.toMatchObject({
			workspace_type:'organization_member', tenant_id:'meridian', role:'member', demo:true,
		});
	});

  test('application mode publication is preview-bound but does not invent a confirmed field', async () => {
    const fetchMock = vi.fn()
      .mockResolvedValueOnce(jsonResponse({ expected_revision:7, preview_hash:'preview-7' }))
      .mockResolvedValueOnce(jsonResponse({ revision:8, version:'v8' }));
    vi.stubGlobal('fetch', fetchMock);
    const api = await import('../api.js');
    const previewRequest = { expected_revision:7, mode:'allowlist' };

    const preview = await api.previewTenantApplicationPolicy(previewRequest);
    const publishRequest = { ...previewRequest, preview_hash:preview.preview_hash, summary:'Enable full web allowlist' };
    await api.publishTenantApplicationMode(publishRequest, 'policy-request-0001');

    expect(fetchMock.mock.calls[0][0]).toBe('/api/admin/policy/preview?tenant_id=acme');
    expect(fetchMock.mock.calls[0][1].method).toBe('POST');
    expect(fetchMock.mock.calls[0][1].headers.has('Idempotency-Key')).toBe(false);
    expect(JSON.parse(fetchMock.mock.calls[0][1].body)).toEqual(previewRequest);
    expect(fetchMock.mock.calls[1][0]).toBe('/api/admin/policy/application-mode?tenant_id=acme');
    expect(fetchMock.mock.calls[1][1].method).toBe('PUT');
    expect(fetchMock.mock.calls[1][1].headers.get('Idempotency-Key')).toBe('policy-request-0001');
    expect(JSON.parse(fetchMock.mock.calls[1][1].body)).toEqual(publishRequest);
    expect(JSON.parse(fetchMock.mock.calls[1][1].body)).not.toHaveProperty('confirmed');
  });

  test('rule transition, bulk mutation, override, and rollback preserve confirmed requests and idempotency keys', async () => {
    const fetchMock = vi.fn(async () => jsonResponse({ revision:9, version:'v9' }));
    vi.stubGlobal('fetch', fetchMock);
    const api = await import('../api.js');
    const transition = { expected_revision:8, preview_hash:'transition-hash', confirmed:true, acknowledge_warnings:true };
    const bulk = { expected_revision:8, rule_ids:['rule-a','rule-b'], operation:'disable', preview_hash:'bulk-hash', confirmed:true };
    const override = { expected_revision:8, action:'block', preview_hash:'override-hash', confirmed:true };
    const rollback = { expected_revision:8, target_revision:3, preview_hash:'rollback-hash', confirmed:true };

    await api.transitionTenantRule('rule/a', 'activate', transition, 'policy-transition-0001');
    await api.mutateTenantRuleBulk(bulk, 'policy-bulk-0001');
    await api.setTenantRuleOverride(override, 'policy-override-0001');
    await api.rollbackTenantPolicy(rollback, 'policy-rollback-0001');

    expect(fetchMock.mock.calls.map(call => [call[0], call[1].method])).toEqual([
      ['/api/admin/policy/rules/rule%2Fa/activate?tenant_id=acme','POST'],
      ['/api/admin/policy/rules/bulk?tenant_id=acme','POST'],
      ['/api/admin/policy/override?tenant_id=acme','PUT'],
      ['/api/admin/policy/rollback?tenant_id=acme','POST'],
    ]);
    expect(fetchMock.mock.calls.map(call => call[1].headers.get('Idempotency-Key'))).toEqual([
      'policy-transition-0001', 'policy-bulk-0001', 'policy-override-0001', 'policy-rollback-0001',
    ]);
    expect(fetchMock.mock.calls.map(call => JSON.parse(call[1].body))).toEqual([transition,bulk,override,rollback]);
  });

  test('AI instruction retention publication is preview-bound and idempotent', async () => {
    const fetchMock = vi.fn()
      .mockResolvedValueOnce(jsonResponse({ expected_revision:8, preview_hash:'retention-hash' }))
      .mockResolvedValueOnce(jsonResponse({ revision:9, ai_instruction_retention:'hash_only' }));
    vi.stubGlobal('fetch', fetchMock);
    const api = await import('../api.js');
    const previewRequest = { expected_revision:8, mode:'hash_only' };

    const preview = await api.previewTenantAIInstructionRetention(previewRequest);
    const publishRequest = { ...previewRequest, preview_hash:preview.preview_hash, confirmed:true };
    await api.setTenantAIInstructionRetention(publishRequest, 'policy-retention-0001');

    expect(fetchMock.mock.calls.map(call => [call[0],call[1].method])).toEqual([
      ['/api/admin/policy/ai-instruction-retention/preview?tenant_id=acme','POST'],
      ['/api/admin/policy/ai-instruction-retention?tenant_id=acme','PUT'],
    ]);
    expect(fetchMock.mock.calls[0][1].headers.has('Idempotency-Key')).toBe(false);
    expect(fetchMock.mock.calls[1][1].headers.get('Idempotency-Key')).toBe('policy-retention-0001');
    expect(JSON.parse(fetchMock.mock.calls[0][1].body)).toEqual(previewRequest);
    expect(JSON.parse(fetchMock.mock.calls[1][1].body)).toEqual(publishRequest);
  });

  test('removing a tenant override uses DELETE with the preview-bound request body', async () => {
    const fetchMock = vi.fn(async () => jsonResponse({ revision:10, version:'v10' }));
    vi.stubGlobal('fetch', fetchMock);
    const api = await import('../api.js');
    const request = { expected_revision:9, action:'', preview_hash:'remove-hash', confirmed:true };

    await api.setTenantRuleOverride(request, 'policy-override-remove-0001');

    expect(fetchMock.mock.calls[0][1].method).toBe('DELETE');
    expect(JSON.parse(fetchMock.mock.calls[0][1].body)).toEqual(request);
  });

  test('policy conflicts preserve structured recovery metadata', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => jsonResponse({
      error:'The policy changed in another session.',
      code:'policy_version_conflict',
      correlation_id:'corr-123',
      expected_revision:4,
      current_revision:5,
    }, 409)));
    const api = await import('../api.js');

    await expect(api.getTenantPolicy()).rejects.toMatchObject({
      status:409,
      code:'policy_version_conflict',
      correlationID:'corr-123',
      expectedRevision:4,
      currentRevision:5,
    });
  });

  test('AI unavailability preserves the manual-authoring recovery signal', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => jsonResponse({
      error:'AI authoring is unavailable.',
      code:'policy_ai_authoring_unavailable',
      manual_authoring_available:true,
    }, 503)));
    const api = await import('../api.js');

    await expect(api.proposeTenantRulesWithAI({ expected_revision:4, instruction:'Monitor secrets' },'policy-ai-0001')).rejects.toMatchObject({
      status:503,
      code:'policy_ai_authoring_unavailable',
      manualAuthoringAvailable:true,
    });
  });

  test('AI authoring outlives the backend model deadline while ordinary reads keep a short deadline', async () => {
    vi.useFakeTimers();
    const fetchMock = vi.fn((url, { signal }) => new Promise((resolve, reject) => {
      const responseDelay = String(url).includes('/ai-propose') ? 20500 : 60000;
      const responseTimer = setTimeout(() => resolve(jsonResponse({ rules:[] })), responseDelay);
      signal.addEventListener('abort', () => {
        clearTimeout(responseTimer);
        reject(Object.assign(new Error('aborted'), { name:'AbortError' }));
      }, { once:true });
    }));
    vi.stubGlobal('fetch', fetchMock);
    const api = await import('../api.js');

    const ordinaryRead = expect(api.getTenantPolicy()).rejects.toThrow('No policy change was submitted');
    await vi.advanceTimersByTimeAsync(10000);
    await ordinaryRead;

    const aiProposal = api.proposeTenantRulesWithAI(
      { expected_revision:4, instruction:'Monitor secrets' },
      'policy-ai-slow-0001',
    );
    await vi.advanceTimersByTimeAsync(10001);
    expect(fetchMock.mock.calls.at(-1)[1].signal.aborted).toBe(false);
    await vi.advanceTimersByTimeAsync(10499);
    await expect(aiProposal).resolves.toEqual({ rules:[] });
    expect(fetchMock.mock.calls.at(-1)[1].signal.aborted).toBe(false);
  });

  test('service inventory APIs use tenant-scoped routes and preserve partial updates', async () => {
    const fetchMock = vi.fn(async () => jsonResponse({ id:'custom-ai', domain:'ai.example', name:'Example AI', category:'blocked' }));
    vi.stubGlobal('fetch',fetchMock);
    const api = await import('../api.js');

    await api.getAdminTools();
    await api.createAdminTool({ domain:'ai.example', name:'Example AI', category:'unsanctioned' });
    await api.updateAdminTool({ id:'custom-ai', category:'blocked' });
    await api.deleteAdminTool('custom-ai');

    expect(fetchMock.mock.calls.map(call=>[call[0],call[1].method])).toEqual([
      ['/api/admin/tools?tenant_id=acme','GET'],
      ['/api/admin/tools?tenant_id=acme','POST'],
      ['/api/admin/tools?tenant_id=acme','PUT'],
      ['/api/admin/tools?tenant_id=acme&id=custom-ai','DELETE'],
    ]);
    expect(JSON.parse(fetchMock.mock.calls[2][1].body)).toEqual({ id:'custom-ai', category:'blocked' });
    expect(JSON.parse(fetchMock.mock.calls[2][1].body)).not.toHaveProperty('domain');
  });

  test('server-side rule filters are encoded without sending empty values', async () => {
    const fetchMock = vi.fn(async () => jsonResponse({ revision:1, rules:[] }));
    vi.stubGlobal('fetch', fetchMock);
    const api = await import('../api.js');

    await api.getTenantPolicyRules({
      q:'api key', source:'managed', status:'', action:'block', application:'chatgpt',
      owner:'security', updated_after:'2026-07-01T00:00:00.000Z', updated_before:'2026-07-14T23:59:59.999Z',
    });

    const requestURL = fetchMock.mock.calls[0][0];
    expect(requestURL).toContain('/api/admin/policy/rules?tenant_id=acme&q=api+key&source=managed&action=block');
    expect(requestURL).toContain('&application=chatgpt&owner=security');
    expect(requestURL).toContain('&updated_after=2026-07-01T00%3A00%3A00.000Z');
    expect(requestURL).toContain('&updated_before=2026-07-14T23%3A59%3A59.999Z');
  });
});
