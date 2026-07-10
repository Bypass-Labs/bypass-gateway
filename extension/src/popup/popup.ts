// popup.ts — status display and enrollment form.

import type { GetStatusResponse } from '../shared/types.js';
import { normalizeGatewayURL } from '../shared/gateway-url.js';

const $ = (id: string) => document.getElementById(id)!;

// Get the Chrome profile email (signed-in Google account).
async function getChromeUserEmail(): Promise<string> {
  try {
    const info = await chrome.identity.getProfileUserInfo({ accountStatus: 'ANY' as chrome.identity.AccountStatus });
    if (info.email) return info.email;
  } catch { /* identity API may not be available */ }
  return '';
}

async function render(): Promise<void> {
  const resp: GetStatusResponse = await chrome.runtime.sendMessage({ type: 'GET_STATUS' });

  if (resp.enrolled) {
    $('status-view').style.display = 'block';
    $('enroll-view').style.display = 'none';
    $('status-badge').innerHTML = '<span class="badge ok">Connected</span>';
    $('last-sync').textContent = resp.last_sync
      ? new Date(resp.last_sync).toLocaleTimeString()
      : '—';
    $('bundle-version').textContent = resp.version;
  } else {
    $('status-view').style.display = 'block';
    $('enroll-view').style.display = 'block';
    $('status-badge').innerHTML = '<span class="badge off">Not enrolled</span>';
  }
}

// Pre-fill email field from Chrome identity on popup open.
getChromeUserEmail().then(email => {
  if (email) ($('user-email') as HTMLInputElement).value = email;
});

$('btn-enroll').addEventListener('click', async () => {
  const gwURL = ($('gw-url') as HTMLInputElement).value.trim();
  const appID = ($('app-id') as HTMLInputElement).value.trim();
  const userEmail = ($('user-email') as HTMLInputElement).value.trim();
  const errEl = $('error-msg');
  errEl.style.display = 'none';

  if (!gwURL || !appID) {
    errEl.textContent = 'Gateway URL and App ID are required.';
    errEl.style.display = 'block';
    return;
  }

  try {
    const gatewayURL = normalizeGatewayURL(gwURL);
    // Generate a persistent device ID so each extension instance is unique.
    let { wcf_device_id } = await chrome.storage.local.get('wcf_device_id');
    if (!wcf_device_id) {
      wcf_device_id = 'ext-' + crypto.randomUUID();
      await chrome.storage.local.set({ wcf_device_id });
    }

    // Use provided email if available, else Chrome identity, else device ID.
    const email = userEmail || await getChromeUserEmail();
    const username = email || wcf_device_id;
    const hostname = (email ? email.split('@')[0] : 'chrome') + '-extension';

    const resp = await fetch(`${gatewayURL}/api/client/enroll`, {
      method: 'POST',
      redirect: 'error',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        app_id: appID,
        device_id: wcf_device_id,
        device: {
          hostname,
          os: navigator.platform || 'browser',
          os_version: navigator.userAgent,
          username,
        },
      }),
    });

    if (!resp.ok) {
      const body = await resp.json().catch(() => ({ error: `HTTP ${resp.status}` }));
      throw new Error(body.error || `HTTP ${resp.status}`);
    }

    const data = await resp.json();
    const tenantID = data.tenant_id || data.project_id;
    if (!data.auth_token || !data.refresh_token || !tenantID) {
      throw new Error('Gateway returned an invalid enrollment response.');
    }
    // Short-lived access token in session; persistent credentials in local.
    await chrome.storage.session.set({
      access_token: data.auth_token,
    });
    await chrome.storage.local.set({
      gateway_url: gatewayURL,
      refresh_token: data.refresh_token,
      tenant_id: tenantID,
      app_id: appID,
      wcf_username: username,
      wcf_hostname: hostname,
    });

    render();
  } catch (err) {
    errEl.textContent = `Enrollment failed: ${(err as Error).message}`;
    errEl.style.display = 'block';
  }
});

render();
