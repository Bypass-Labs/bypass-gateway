// auth.ts — enrollment and token refresh via /api/client/enroll + /api/client/refresh.

import { API_PATHS } from '../shared/constants.js';

interface EnrollResult {
  access_token: string;
  refresh_token: string;
  tenant_id: string;
  app_id: string;
}

export async function getGatewayURL(): Promise<string | null> {
  const { gateway_url } = await chrome.storage.local.get('gateway_url');
  return gateway_url ?? null;
}

export async function enroll(gatewayURL: string, appID: string): Promise<EnrollResult> {
  const resp = await fetch(`${gatewayURL}${API_PATHS.ENROLL}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      app_id: appID,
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
  const data = await resp.json();
  // Server returns auth_token/project_id — map to our field names.
  await chrome.storage.session.set({
    access_token: data.auth_token,
    refresh_token: data.refresh_token,
    tenant_id: data.project_id,
    app_id: appID,
  });
  await chrome.storage.local.set({ gateway_url: gatewayURL });
  return data;
}

export async function getAccessToken(): Promise<string | null> {
  const { access_token } = await chrome.storage.session.get('access_token');
  return access_token ?? null;
}

export async function refreshToken(): Promise<string> {
  const gw = await getGatewayURL();
  const { refresh_token, app_id } = await chrome.storage.session.get(['refresh_token', 'app_id']);
  if (!gw || !refresh_token) throw new Error('not enrolled');

  const resp = await fetch(`${gw}${API_PATHS.REFRESH}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ app_id, refresh_token }),
  });
  if (!resp.ok) throw new Error(`refresh failed: ${resp.status}`);
  const data = await resp.json();
  // Server returns auth_token — map to our field name.
  await chrome.storage.session.set({
    access_token: data.auth_token,
    refresh_token: data.refresh_token,
  });
  return data.auth_token;
}

export async function isEnrolled(): Promise<boolean> {
  const tok = await getAccessToken();
  return tok !== null;
}
