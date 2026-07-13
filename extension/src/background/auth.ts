// auth.ts — enrollment and token refresh via /api/client/enroll + /api/client/refresh.
//
// Storage strategy:
//   chrome.storage.session → access_token (short-lived, OK to lose on restart)
//   chrome.storage.local   → refresh_token, app_id, tenant_id, gateway_url (must survive restart)

import { API_PATHS } from '../shared/constants.js';
import {
  sameEnrollmentIdentity,
  toEnrollmentIdentity,
} from '../shared/enrollment-identity.js';
import type { EnrollmentIdentity } from '../shared/enrollment-identity.js';
import { normalizeGatewayURL } from '../shared/gateway-url.js';
import { gatewayRequestSignal } from '../shared/network-timeout.js';

interface EnrollResponse {
  auth_token: string;
  refresh_token: string;
  tenant_id?: string;
  project_id?: string;
}

interface RefreshResponse {
  auth_token: string;
  refresh_token: string;
}

export interface EnrollResult extends EnrollResponse {
  tenant_id: string;
}

let refreshInFlight: Promise<string> | null = null;

export async function getEnrollmentIdentity(): Promise<EnrollmentIdentity | null> {
  const { app_id, gateway_url } = await chrome.storage.local.get([
    'app_id', 'gateway_url',
  ]) as { app_id?: string; gateway_url?: string };
  return toEnrollmentIdentity(app_id, gateway_url);
}

export { sameEnrollmentIdentity };
export type { EnrollmentIdentity };

export async function getGatewayURL(): Promise<string | null> {
  const { gateway_url } = await chrome.storage.local.get('gateway_url') as { gateway_url?: string };
  if (!gateway_url) return null;
  try { return normalizeGatewayURL(gateway_url); } catch { return null; }
}

export async function enroll(gatewayURL: string, appID: string): Promise<EnrollResult> {
  const gateway = normalizeGatewayURL(gatewayURL);
  let { wcf_device_id } = await chrome.storage.local.get('wcf_device_id') as { wcf_device_id?: string };
  if (!wcf_device_id) {
    wcf_device_id = `ext-${crypto.randomUUID()}`;
    await chrome.storage.local.set({ wcf_device_id });
  }
  const resp = await fetch(`${gateway}${API_PATHS.ENROLL}`, {
    method: 'POST',
    redirect: 'error',
    signal: gatewayRequestSignal(),
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      app_id: appID,
      device_id: wcf_device_id,
      device: {
        hostname: 'browser-extension',
        os: navigator.userAgent,
      },
    }),
  });
  if (!resp.ok) {
    const body = await resp.text().catch(() => '');
    throw new Error(`enroll failed: ${resp.status} ${body}`);
  }
  const data = await resp.json() as Partial<EnrollResponse>;
  const tenantID = data.tenant_id || data.project_id;
  if (!data.auth_token || !data.refresh_token || !tenantID) {
    throw new Error('enroll failed: invalid response');
  }
  // Short-lived access token in session; persistent credentials in local.
  await chrome.storage.session.set({
    access_token: data.auth_token,
  });
  await chrome.storage.local.set({
    gateway_url: gateway,
    refresh_token: data.refresh_token,
    tenant_id: tenantID,
    app_id: appID,
  });
  return { ...data, auth_token: data.auth_token, refresh_token: data.refresh_token, tenant_id: tenantID };
}

export async function getAccessToken(): Promise<string | null> {
  const { access_token } = await chrome.storage.session.get('access_token') as { access_token?: string };
  return access_token ?? null;
}

export async function refreshToken(signal?: AbortSignal): Promise<string> {
  if (!refreshInFlight) {
    refreshInFlight = performRefresh(signal).finally(() => {
      refreshInFlight = null;
    });
  }
  return signal ? waitForAbortable(refreshInFlight, signal) : refreshInFlight;
}

function waitForAbortable<T>(promise: Promise<T>, signal: AbortSignal): Promise<T> {
  if (signal.aborted) return Promise.reject(signal.reason);
  return new Promise<T>((resolve, reject) => {
    const abort = (): void => reject(signal.reason);
    signal.addEventListener('abort', abort, { once: true });
    promise.then(
      value => {
        signal.removeEventListener('abort', abort);
        resolve(value);
      },
      error => {
        signal.removeEventListener('abort', abort);
        reject(error);
      },
    );
  });
}

async function performRefresh(signal?: AbortSignal): Promise<string> {
  const gw = await getGatewayURL();
  // refresh_token and app_id are in local storage (persistent).
  const { refresh_token, app_id, wcf_device_id } = await chrome.storage.local.get(['refresh_token', 'app_id', 'wcf_device_id']) as { refresh_token?: string; app_id?: string; wcf_device_id?: string };
  if (!gw || !refresh_token || !app_id || !wcf_device_id) throw new Error('not enrolled');

  const resp = await fetch(`${gw}${API_PATHS.REFRESH}`, {
    method: 'POST',
    redirect: 'error',
    signal,
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ app_id, refresh_token, device_id: wcf_device_id }),
  });
  if (!resp.ok) throw new Error(`refresh failed: ${resp.status}`);
  const data = await resp.json() as Partial<RefreshResponse>;
  if (!data.auth_token || !data.refresh_token) {
    throw new Error('refresh failed: invalid response');
  }
  // New access token in session, new refresh token in local.
  await chrome.storage.session.set({
    access_token: data.auth_token,
  });
  await chrome.storage.local.set({
    refresh_token: data.refresh_token,
  });
  return data.auth_token;
}

// Adds the current access token and retries exactly once after a 401. Callers
// still own handling of the final response so endpoint-specific failures are
// never mistaken for success.
export async function authenticatedFetch(url: string, init: RequestInit = {}): Promise<Response> {
  let token = await getAccessToken();
  if (!token) token = await refreshToken(init.signal ?? undefined);

  let resp = await fetchWithToken(url, init, token);
  if (resp.status !== 401) return resp;

  // Another request may already have rotated the token while this request was
  // in flight. Reuse it instead of consuming the refresh token a second time.
  const currentToken = await getAccessToken();
  token = currentToken && currentToken !== token ? currentToken : await refreshToken(init.signal ?? undefined);
  resp = await fetchWithToken(url, init, token);
  return resp;
}

function fetchWithToken(url: string, init: RequestInit, token: string): Promise<Response> {
  const headers = new Headers(init.headers);
  headers.set('Authorization', `Bearer ${token}`);
  return fetch(url, { ...init, headers, redirect: 'error' });
}

export async function isEnrolled(): Promise<boolean> {
  // Check persistent storage — even if access_token expired, we can refresh.
  const { app_id, refresh_token } = await chrome.storage.local.get(['app_id', 'refresh_token']) as { app_id?: string; refresh_token?: string };
  return !!(app_id && refresh_token);
}
