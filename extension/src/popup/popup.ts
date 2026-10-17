// popup.ts — status display and enrollment form.

import type {
  ActivateEnrollmentResponse,
  GetStatusResponse,
  SyncBundleResponse,
} from '../shared/types.js';
import { toEnrollmentIdentity } from '../shared/enrollment-identity.js';
import type { EnrollmentIdentity } from '../shared/enrollment-identity.js';
import { planEnrollmentTransition } from '../shared/enrollment-transition.js';
import { normalizeGatewayURL } from '../shared/gateway-url.js';
import { gatewayErrorMessage, gatewayRequestSignal } from '../shared/network-timeout.js';
import { buildPopupStatusView } from './status-model.js';
import {
  ensureGatewayPermission,
  ensureQuarantinePermission,
  removeGatewayPermission,
  rollbackGatewayPermission,
  rollbackQuarantinePermission,
} from './gateway-permission.js';
import type {
  GatewayPermissionGrant,
  QuarantinePermissionGrant,
} from './gateway-permission.js';

const $ = (id: string) => document.getElementById(id)!;
let missingApplicationOrigins: string[] = [];

// Managed default gateway, pre-filled in the enrollment form. Users can still
// edit it before enrolling (e.g. for a self-hosted gateway).
const DEFAULT_GATEWAY_URL = 'https://gateway.bypasslabs.ai';

// Get the Chrome profile email (signed-in Google account).
async function getChromeUserEmail(): Promise<string> {
  try {
    const info = await chrome.identity.getProfileUserInfo({ accountStatus: 'ANY' as chrome.identity.AccountStatus });
    if (info.email) return info.email;
  } catch { /* identity API may not be available */ }
  return '';
}

async function render(): Promise<void> {
  const raw = await chrome.runtime.sendMessage({ type: 'GET_STATUS' }) as Partial<GetStatusResponse> & { error?: string };
  if (typeof raw.enrolled !== 'boolean' || typeof raw.enforcement_ready !== 'boolean') {
    throw new Error(raw.error || 'Invalid status response.');
  }
  const resp = raw as GetStatusResponse;
  const view = buildPopupStatusView(resp);
  const syncButton = $('btn-sync');
  const disconnectButton = $('btn-disconnect');
  const applicationAccessButton = $('btn-app-access');
  const publishedPolicyRow = $('published-policy-row');
  const statusNote = $('status-note');

  if (resp.enrolled) {
    $('status-view').style.display = 'block';
    $('enroll-view').style.display = 'none';
    $('status-badge').innerHTML = `<span class="badge ${view.badgeTone}">${view.badgeLabel}</span>`;
    syncButton.style.display = view.showSyncButton ? 'block' : 'none';
    disconnectButton.style.display = 'block';
    missingApplicationOrigins = [...(resp.missing_application_origins ?? [])];
    applicationAccessButton.style.display = view.showAppAccessButton ? 'block' : 'none';
    applicationAccessButton.textContent = view.appAccessButtonLabel;
    $('last-sync').textContent = resp.last_sync
      ? new Date(resp.last_sync).toLocaleTimeString()
      : '—';
    $('active-policy').textContent = view.activePolicyLabel;
    publishedPolicyRow.style.display = view.publishedPolicyLabel ? 'flex' : 'none';
    $('published-policy').textContent = view.publishedPolicyLabel ?? '—';
    statusNote.hidden = view.note === null;
    statusNote.textContent = view.note ?? '';
  } else {
    $('status-view').style.display = 'block';
    $('enroll-view').style.display = 'block';
    $('status-badge').innerHTML = `<span class="badge ${view.badgeTone}">${view.badgeLabel}</span>`;
    syncButton.style.display = 'none';
    disconnectButton.style.display = 'none';
    applicationAccessButton.style.display = 'none';
    publishedPolicyRow.style.display = 'none';
    statusNote.hidden = true;
    statusNote.textContent = '';
    missingApplicationOrigins = [];
    $('last-sync').textContent = '—';
    $('active-policy').textContent = view.activePolicyLabel;
    $('published-policy').textContent = '—';
  }
}

async function syncPolicy(): Promise<void> {
  const result: SyncBundleResponse = await chrome.runtime.sendMessage({ type: 'SYNC_BUNDLE' });
  if (!result.ok) throw new Error(result.error || 'Policy sync failed.');
}

function isCoverageError(error: unknown): boolean {
  const message = error instanceof Error ? error.message : String(error);
  return message.startsWith('application coverage permission is missing for ');
}

// Pre-fill email field from Chrome identity on popup open.
getChromeUserEmail().then(email => {
  if (email) ($('user-email') as HTMLInputElement).value = email;
});

// Pre-fill the gateway URL: the previously used gateway when re-enrolling,
// otherwise the managed default. Left editable so a custom gateway still works.
chrome.storage.local.get('gateway_url').then(({ gateway_url }) => {
  const input = $('gw-url') as HTMLInputElement;
  if (input.value) return;
  input.value = (typeof gateway_url === 'string' && gateway_url.trim()) || DEFAULT_GATEWAY_URL;
});

$('btn-enroll').addEventListener('click', async () => {
  const enrollButton = $('btn-enroll') as HTMLButtonElement;
  const gwURL = ($('gw-url') as HTMLInputElement).value.trim();
  const appID = ($('app-id') as HTMLInputElement).value.trim();
  const userEmail = ($('user-email') as HTMLInputElement).value.trim();
  const errEl = $('error-msg');
  let enrollmentSaved = false;
  let transitionProtectionActive = false;
  let gatewayPermission: GatewayPermissionGrant | null = null;
  let quarantinePermission: QuarantinePermissionGrant | null = null;
  let previousIdentity: EnrollmentIdentity | null = null;
  let previousOwnedGatewayOrigin: string | undefined;
  errEl.style.display = 'none';

  if (!gwURL || !appID) {
    errEl.textContent = 'Gateway URL and App ID are required.';
    errEl.style.display = 'block';
    return;
  }

  try {
    enrollButton.disabled = true;
    enrollButton.textContent = 'Enrolling...';
    const gatewayURL = normalizeGatewayURL(gwURL);
    const nextIdentity = { appID, gatewayURL };
    const previous = await chrome.storage.local.get([
      'app_id', 'gateway_url', 'gateway_permission_origin',
    ]) as { app_id?: string; gateway_url?: string; gateway_permission_origin?: string };
    previousIdentity = toEnrollmentIdentity(previous.app_id, previous.gateway_url);
    previousOwnedGatewayOrigin = previous.gateway_permission_origin;
    if (!previousIdentity || previousIdentity.appID !== nextIdentity.appID ||
        previousIdentity.gatewayURL !== nextIdentity.gatewayURL) {
      quarantinePermission = await ensureQuarantinePermission();
    }
    gatewayPermission = await ensureGatewayPermission(gatewayURL);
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
      signal: gatewayRequestSignal(),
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
    const transition = planEnrollmentTransition(
      previousIdentity,
      nextIdentity,
      previousOwnedGatewayOrigin,
      gatewayPermission.originPattern,
      gatewayPermission.newlyGranted,
    );
    const activation = await chrome.runtime.sendMessage({
      type: 'ACTIVATE_ENROLLMENT',
      app_id: appID,
      gateway_url: gatewayURL,
      access_token: data.auth_token,
      refresh_token: data.refresh_token,
      tenant_id: tenantID,
      username,
      hostname,
      gateway_permission_origin: transition.ownedGatewayOrigin,
      newly_granted_application_origins: quarantinePermission?.newlyGrantedOrigins ?? [],
    }) as Partial<ActivateEnrollmentResponse> & { error?: string };
    enrollmentSaved = activation.enrollment_saved === true;
    transitionProtectionActive = activation.protection_active === true;
    if (!enrollmentSaved) throw new Error(activation.error || 'Enrollment activation failed.');

    if (transition.staleOwnedGatewayOrigin) {
      await removeGatewayPermission(transition.staleOwnedGatewayOrigin)
        .catch(() => console.warn('[wcf-sensor] old gateway permission cleanup failed'));
    }

    if (!activation.ok) throw new Error(activation.error || 'Policy sync failed.');
    await render();
  } catch (err) {
    if (!enrollmentSaved && !transitionProtectionActive && gatewayPermission) {
      await rollbackGatewayPermission(gatewayPermission).catch(() => undefined);
    }
    if (!enrollmentSaved && !transitionProtectionActive && quarantinePermission) {
      await rollbackQuarantinePermission(quarantinePermission).catch(() => undefined);
    }
    if (enrollmentSaved && isCoverageError(err)) {
      await render().catch(() => undefined);
      return;
    }
    errEl.textContent = enrollmentSaved
      ? `Enrollment saved, but policy sync failed: ${gatewayErrorMessage(err)}`
      : `Enrollment failed: ${gatewayErrorMessage(err)}`;
    errEl.style.display = 'block';
    if (enrollmentSaved) await render().catch(() => undefined);
  } finally {
    enrollButton.disabled = false;
    enrollButton.textContent = 'Enroll';
  }
});

$('btn-sync').addEventListener('click', async () => {
  const button = $('btn-sync') as HTMLButtonElement;
  const errEl = $('error-msg');
  try {
    button.disabled = true;
    errEl.style.display = 'none';
    await syncPolicy();
    await render();
  } catch (err) {
    errEl.textContent = `Policy sync failed: ${(err as Error).message}`;
    errEl.style.display = 'block';
  } finally {
    button.disabled = false;
  }
});

$('btn-app-access').addEventListener('click', async () => {
  const button = $('btn-app-access') as HTMLButtonElement;
  const errEl = $('error-msg');
  try {
    button.disabled = true;
    errEl.style.display = 'none';
    const origins = [...missingApplicationOrigins];
    if (origins.length === 0) return;
    if (!await chrome.permissions.request({ origins })) {
      throw new Error('Application access permission was not granted.');
    }
    const { application_permission_origins } = await chrome.storage.local.get(
      'application_permission_origins',
    ) as { application_permission_origins?: string[] };
    await chrome.storage.local.set({
      application_permission_origins: [...new Set([...(application_permission_origins ?? []), ...origins])],
    });
    await syncPolicy();
    await render();
  } catch (err) {
    errEl.textContent = `Application protection failed: ${(err as Error).message}`;
    errEl.style.display = 'block';
  } finally {
    button.disabled = false;
  }
});

$('btn-disconnect').addEventListener('click', async () => {
  if (!window.confirm('Disconnect this browser from its organization and remove cached policy?')) return;
  const button = $('btn-disconnect') as HTMLButtonElement;
  const errEl = $('error-msg');
  try {
    button.disabled = true;
    errEl.style.display = 'none';
    const result = await chrome.runtime.sendMessage({ type: 'UNENROLL' }) as { ok?: boolean; error?: string };
    if (!result?.ok) throw new Error(result?.error || 'Disconnect failed.');
    await render();
  } catch (err) {
    errEl.textContent = `Disconnect failed: ${(err as Error).message}`;
    errEl.style.display = 'block';
  } finally {
    button.disabled = false;
  }
});

render().catch(err => {
  $('status-badge').innerHTML = '<span class="badge warn">Status unavailable</span>';
  $('error-msg').textContent = `Could not load extension status: ${(err as Error).message}`;
  $('error-msg').style.display = 'block';
});
