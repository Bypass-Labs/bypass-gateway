export class JoinRequestError extends Error {
  constructor(message, { status = 0, code = 'request_failed', recovery = '', correlationID = '' } = {}) {
    super(message);
    this.name = 'JoinRequestError';
    this.status = status;
    this.code = code;
    this.recovery = recovery;
    this.correlationID = correlationID;
  }
}

export function validInvitation(value) {
  const invitation = String(value || '').trim();
  return /^wci_[A-Za-z0-9_-]{43}$/.test(invitation) ? invitation : '';
}

export async function captureInvitationResume(value, {
  fetchImpl = globalThis.fetch, timeoutMs = 10000,
} = {}) {
  const invitation = validInvitation(value);
  if (!invitation) {
    throw new JoinRequestError('The invitation link is invalid.', {
      status: 400, code: 'invitation_invalid',
      recovery: 'Ask an organization administrator for a new invitation.',
    });
  }
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const response = await fetchImpl('/api/onboarding/invitation/resume', {
      method: 'POST', credentials: 'same-origin',
      headers: { Accept: 'application/json', 'Content-Type': 'application/json' },
      body: JSON.stringify({ invitation }), signal: controller.signal,
    });
    if (!response.ok) {
      let payload = null;
      try { payload = await response.json(); } catch (_) {}
      throw new JoinRequestError(
        typeof payload?.error === 'string' ? payload.error : 'The invitation could not be saved for sign-in.',
        {
          status: response.status,
          code: typeof payload?.code === 'string' ? payload.code : 'invitation_resume_unavailable',
          recovery: typeof payload?.recovery === 'string' ? payload.recovery : 'Open the invitation link again.',
          correlationID: typeof payload?.correlation_id === 'string' ? payload.correlation_id : '',
        },
      );
    }
    return true;
  } catch (error) {
    if (error instanceof JoinRequestError) throw error;
    if (controller.signal.aborted || error?.name === 'AbortError') {
      throw new JoinRequestError('The invitation exchange timed out.', {
        code: 'request_timeout', recovery: 'Check your connection and open the invitation link again.',
      });
    }
    throw new JoinRequestError('The invitation could not be saved for sign-in.', {
      code: 'network_error', recovery: 'Check your connection and open the invitation link again.',
    });
  } finally {
    clearTimeout(timeout);
  }
}

export async function clearInvitationResume({ fetchImpl = globalThis.fetch, timeoutMs = 5000 } = {}) {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const response = await fetchImpl('/api/onboarding/invitation/resume', {
      method: 'DELETE', credentials: 'same-origin', headers: { Accept: 'application/json' }, signal: controller.signal,
    });
    return response.ok;
  } catch (_) {
    return false;
  } finally {
    clearTimeout(timeout);
  }
}

export function parseInvitationFragment(hash) {
  const raw = String(hash || '').replace(/^#/, '');
  if (!raw) return '';
  try {
    const value = new URLSearchParams(raw).get('invite') || '';
    return validInvitation(value);
  } catch (_) {
    return '';
  }
}

export function clearSensitiveFragment(locationObject = globalThis.location, historyObject = globalThis.history) {
  if (!locationObject || !historyObject || !locationObject.hash) return;
  historyObject.replaceState(null, '', (locationObject.pathname || '/join') + (locationObject.search || ''));
}

export function credentialKind(value) {
  return String(value || '').trim().startsWith('wci_') ? 'invitation' : 'app_id';
}

export function createJoinRequestKey(cryptoObject = globalThis.crypto) {
  if (typeof cryptoObject?.randomUUID === 'function') return 'join-' + cryptoObject.randomUUID();
  const bytes = new Uint8Array(16);
  cryptoObject?.getRandomValues?.(bytes);
  const fallback = Array.from(bytes, value => value.toString(16).padStart(2, '0')).join('');
  if (!fallback || /^0+$/.test(fallback)) throw new Error('Secure request identifiers are unavailable');
  return 'join-' + fallback;
}

export function persistWorkspaceSession(payload, storage = globalThis.localStorage) {
  const token = typeof payload?.token === 'string' ? payload.token.trim() : '';
  const tenantID = typeof payload?.tenant_id === 'string' ? payload.tenant_id.trim() : '';
  if (!token || !/^[a-z0-9](?:[a-z0-9-]{0,127})$/.test(tenantID)) {
    throw new Error('The server returned an incomplete workspace session');
  }
  storage.setItem('wcf-auth-token', token);
  storage.setItem('wcf-tenant', tenantID);
  return tenantID;
}

export async function joinAPI(path, {
  method = 'GET', body, token = '', idempotencyKey = '', fetchImpl = globalThis.fetch,
  timeoutMs = 10000,
} = {}) {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), timeoutMs);
  const headers = new Headers({ Accept: 'application/json' });
  if (token) headers.set('Authorization', 'Bearer ' + token);
  if (body !== undefined) headers.set('Content-Type', 'application/json');
  if (idempotencyKey) headers.set('Idempotency-Key', idempotencyKey);
  try {
    const response = await fetchImpl(path, {
      method,
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
      credentials: 'same-origin',
      signal: controller.signal,
    });
    let payload = null;
    try { payload = await response.json(); }
    catch (_) {
      throw new JoinRequestError('The server returned an invalid response.', {
        status: response.status,
        code: 'invalid_response',
        recovery: 'Try again. No workspace changes were assumed.',
      });
    }
    if (!response.ok) {
	  const responseCorrelationID = typeof payload?.correlation_id === 'string'
	    ? payload.correlation_id
	    : response.headers.get('X-Correlation-ID') || '';
      throw new JoinRequestError(
        typeof payload?.error === 'string' ? payload.error : 'The request could not be completed.',
        {
          status: response.status,
          code: typeof payload?.code === 'string' ? payload.code : 'request_failed',
          recovery: typeof payload?.recovery === 'string' ? payload.recovery : '',
		  correlationID: /^[A-Za-z0-9-]{1,128}$/.test(responseCorrelationID) ? responseCorrelationID : '',
        },
      );
    }
    return payload;
  } catch (error) {
    if (error instanceof JoinRequestError) throw error;
    if (controller.signal.aborted || error?.name === 'AbortError') {
      throw new JoinRequestError('The request timed out.', {
        code: 'request_timeout', recovery: 'Check your connection and try again.',
      });
    }
    throw new JoinRequestError('The onboarding service could not be reached.', {
      code: 'network_error', recovery: 'Check your connection and try again.',
    });
  } finally {
    clearTimeout(timeout);
  }
}
