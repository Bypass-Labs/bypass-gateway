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
  if (!resp.ok) throw new Error(`enroll failed: ${resp.status}`);
  const data = await resp.json();
  // Persist tokens in session storage (cleared on browser restart).
  await chrome.storage.session.set({
    access_token: data.access_token,
    refresh_token: data.refresh_token,
    tenant_id: data.tenant_id,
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
  const { refresh_token } = await chrome.storage.session.get('refresh_token');
  if (!gw || !refresh_token) throw new Error('not enrolled');

  const resp = await fetch(`${gw}${API_PATHS.REFRESH}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ refresh_token }),
  });
  if (!resp.ok) throw new Error(`refresh failed: ${resp.status}`);
  const data = await resp.json();
  await chrome.storage.session.set({
    access_token: data.access_token,
    refresh_token: data.refresh_token,
  });
  return data.access_token;
}

export async function isEnrolled(): Promise<boolean> {
  const tok = await getAccessToken();
  return tok !== null;
}
