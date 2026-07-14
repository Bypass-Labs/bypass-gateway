import { expect, test, vi } from 'vitest';
import {
  JoinRequestError,
  captureInvitationResume,
  clearInvitationResume,
  clearSensitiveFragment,
  createJoinRequestKey,
  credentialKind,
  joinAPI,
  parseInvitationFragment,
  persistWorkspaceSession,
  validInvitation,
} from '../join-flow.js';

function memoryStorage() {
  const values = new Map();
  return {
    getItem: key => values.get(key) ?? null,
    setItem: (key, value) => values.set(key, String(value)),
    removeItem: key => values.delete(key),
  };
}

test('invitation fragments are validated and removed without sending the secret', () => {
  const invitation = 'wci_' + 'A'.repeat(43);
  expect(parseInvitationFragment('#invite=' + invitation)).toBe(invitation);
  expect(parseInvitationFragment('#invite=not-valid')).toBe('');
  expect(parseInvitationFragment('#unrelated=' + invitation)).toBe('');

  const history = { replaceState: vi.fn() };
  clearSensitiveFragment({ pathname: '/join', search: '?source=download', hash: '#invite=' + invitation }, history);
  expect(history.replaceState).toHaveBeenCalledWith(null, '', '/join?source=download');
  expect(history.replaceState.mock.calls[0][2]).not.toContain(invitation);
});

test('invitation credentials are exchanged for an HttpOnly resume cookie without browser storage', async () => {
  const invitation = 'wci_' + 'C'.repeat(43);
  const fetchImpl = vi.fn(async (path, options) => {
    expect(path).toBe('/api/onboarding/invitation/resume');
    expect(options.method).toBe('POST');
    expect(options.credentials).toBe('same-origin');
    expect(JSON.parse(options.body)).toEqual({ invitation });
    return new Response(null, { status: 204 });
  });
  expect(validInvitation(invitation)).toBe(invitation);
  await expect(captureInvitationResume(invitation, { fetchImpl })).resolves.toBe(true);
  await expect(captureInvitationResume('wci_invalid', { fetchImpl })).rejects.toMatchObject({ code: 'invitation_invalid' });
  expect(fetchImpl).toHaveBeenCalledTimes(1);

  const clearFetch = vi.fn(async (_path, options) => {
    expect(options.method).toBe('DELETE');
    expect(options.credentials).toBe('same-origin');
    return new Response(null, { status: 204 });
  });
  await expect(clearInvitationResume({ fetchImpl: clearFetch })).resolves.toBe(true);
});

test('resumed preview and join requests never contain the raw invitation', async () => {
  const bodies = [];
  const fetchImpl = vi.fn(async (_path, options) => {
    bodies.push(JSON.parse(options.body));
    return new Response(JSON.stringify({ ok: true }), { status: 200, headers: { 'Content-Type': 'application/json' } });
  });
  await joinAPI('/api/onboarding/join/preview', {
    method: 'POST', token: 'signed', body: { kind: 'invitation_resume' }, fetchImpl,
  });
  await joinAPI('/api/onboarding/join', {
    method: 'POST', token: 'signed', idempotencyKey: 'join-resume-1',
    body: { kind: 'invitation_resume', expected_revision: 0 }, fetchImpl,
  });
  expect(bodies).toEqual([
    { kind: 'invitation_resume' },
    { kind: 'invitation_resume', expected_revision: 0 },
  ]);
  expect(JSON.stringify(bodies)).not.toContain('wci_');
});

test('credential mode and retry identifiers are deterministic at the boundary', () => {
  expect(credentialKind(' app-acme ')).toBe('app_id');
  expect(credentialKind('wci_' + 'B'.repeat(43))).toBe('invitation');
  expect(createJoinRequestKey({ randomUUID: () => '00000000-0000-4000-8000-000000000123' }))
    .toBe('join-00000000-0000-4000-8000-000000000123');
});

test('workspace session persistence validates the complete response first', () => {
  const storage = memoryStorage();
  expect(() => persistWorkspaceSession({ token: '', tenant_id: 'acme' }, storage)).toThrow('incomplete');
  expect(storage.getItem('wcf-auth-token')).toBeNull();

  expect(persistWorkspaceSession({ token: 'signed', tenant_id: 'personal-1234567890abcdef1234' }, storage))
    .toBe('personal-1234567890abcdef1234');
  expect(storage.getItem('wcf-auth-token')).toBe('signed');
  expect(storage.getItem('wcf-tenant')).toBe('personal-1234567890abcdef1234');
});

test('join requests attach auth and idempotency and preserve structured recovery', async () => {
  const fetchImpl = vi.fn(async (_path, options) => {
    expect(options.headers.get('Authorization')).toBe('Bearer signed');
    expect(options.headers.get('Idempotency-Key')).toBe('join-request-1');
    expect(JSON.parse(options.body)).toEqual({ kind: 'app_id', credential: 'app-acme' });
    return new Response(JSON.stringify({
      code: 'revision_conflict',
      error: 'Your workspace changed in another session.',
      recovery: 'Refresh the preview.',
      correlation_id: 'de305d54-75b4-431b-adb2-eb6b9e546014',
    }), { status: 409, headers: { 'Content-Type': 'application/json' } });
  });

  await expect(joinAPI('/api/onboarding/join', {
    method: 'POST', token: 'signed', idempotencyKey: 'join-request-1',
    body: { kind: 'app_id', credential: 'app-acme' }, fetchImpl,
  })).rejects.toMatchObject({
    name: 'JoinRequestError', status: 409, code: 'revision_conflict', recovery: 'Refresh the preview.',
    correlationID: 'de305d54-75b4-431b-adb2-eb6b9e546014',
  });
});

test('invalid and timed-out responses fail closed', async () => {
  await expect(joinAPI('/api/onboarding/status', {
    fetchImpl: async () => new Response('<html>not json</html>', { status: 502 }),
  })).rejects.toEqual(expect.objectContaining({ code: 'invalid_response', status: 502 }));

  await expect(joinAPI('/api/onboarding/status', {
    timeoutMs: 5,
    fetchImpl: async (_path, options) => new Promise((_, reject) => {
      options.signal.addEventListener('abort', () => reject(new DOMException('aborted', 'AbortError')));
    }),
  })).rejects.toEqual(expect.objectContaining({ code: 'request_timeout' }));
});

test('JoinRequestError exposes only safe presentation fields', () => {
  const error = new JoinRequestError('Invitation expired.', {
    status: 410, code: 'invitation_expired', recovery: 'Ask for a new invitation.',
  });
  expect(error).toMatchObject({
    message: 'Invitation expired.', status: 410, code: 'invitation_expired', recovery: 'Ask for a new invitation.',
  });
});
