import { readFileSync } from 'node:fs';
import { expect, test } from 'vitest';

const page = readFileSync(new URL('../super-admin.html', import.meta.url), 'utf8');

test('super-admin uses the isolated cookie and CSRF API without browser credential storage', () => {
  expect(page).toContain("api('/api/super-admin/session')");
  expect(page).toContain("api('/api/super-admin/login'");
  expect(page).toContain("'X-CSRF-Token':state.csrf");
  expect(page).toContain('/api/super-admin/tenants/${encodeURIComponent(tenant.tenant_id)}/lifecycle/${action}');
  expect(page).not.toContain('localStorage');
  expect(page).not.toContain('sessionStorage');
  expect(page).not.toContain('Authorization');
});

test('portfolio flight board includes safe rendering, cost provenance, funnel and recovery controls', () => {
  expect(page).toContain("const h = value => String(value ?? '').replace");
  expect(page).toContain('Tenant flight board');
  expect(page).toContain('Configurable recovery');
  expect(page).not.toContain('30-day recovery');
  expect(page).toContain('Activation rail');
  expect(page).toContain('Status rationale');
  expect(page).not.toContain('Why it needs action');
  expect(page).toContain('priced_token_coverage_percent');
  expect(page).toContain('cost_breakdown');
  expect(page).toContain('funnel_evidence');
  expect(page).toContain('active_platforms');
  expect(page).toContain('historical_platforms');
  expect(page).toContain('totals stay global');
  expect(page).toContain('no provider invoices');
  expect(page).toContain('Recovery queue');
  expect(page).toContain('permanent purge remains unsupported');
  expect(page).toContain('configured recovery window');
  expect(page).toContain("recoveryExpired=pending&&t.recovery_expires_at");
  expect(page).toContain('Recovery expired. Restore is no longer available');
  expect(page).toContain("if(action==='restore'&&body.tenant?.app_id)");
});

test('restored App ID remains ephemeral and old credentials are described as dead', () => {
  expect(page).toContain("state.credential=''");
  expect(page).toContain('It is not saved in browser storage');
  expect(page).toContain('Old sessions, invitations, refresh tokens, and device credentials stay dead.');
  expect(page).not.toContain('window.localStorage');
});

test('sensitive dialogs clear credentials on every close and failed logout stays explicit', () => {
  expect(page).toContain("$('lifecycleDialog').addEventListener('close',resetLifecycleInputs)");
  expect(page).toContain("$('credentialDialog').addEventListener('close',clearCredential)");
  expect(page).toContain("$('currentPassword').value=''");
  expect(page).toContain("$('password').value=''; submit.disabled=false");
  expect(page).toContain('Sign-out failed; this session may still be active.');
  expect(page).toContain("if (error.status===401) { showLogin('Your operator session expired.");
});

test('page template carries only nonce-authorized script and style blocks', () => {
  expect(page).toContain('<style nonce="{{SUPER_ADMIN_NONCE}}">');
  expect(page).toContain('<script nonce="{{SUPER_ADMIN_NONCE}}">');
  expect(page).not.toContain('<script>');
});

test('phone masthead releases desktop brand width and keeps actions unwrapped', () => {
  expect(page).toContain('.topbar .brand{min-width:0;flex:1}');
  expect(page).toContain('.topbar .button{white-space:nowrap}');
});
