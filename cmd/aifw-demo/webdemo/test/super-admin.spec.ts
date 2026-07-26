import { expect, test } from '@playwright/test';

const completeCost = {
  estimated: true,
  estimated_usd: 1.25,
  priced_input_tokens: 1000,
  priced_output_tokens: 500,
  unpriced_input_tokens: 0,
  unpriced_output_tokens: 0,
  unpriced_models: [],
  coverage_status: 'complete',
  coverage_complete: true,
  priced_token_coverage_percent: 100,
  catalog_version: 'browser-test',
};

test('super-admin clears lifecycle secrets and does not claim a failed logout', async ({ page }) => {
  await page.route('**/api/super-admin/**', async route => {
    const url = route.request().url();
    if (url.endsWith('/session')) {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          authenticated: true,
          operator: 'owner@example.test',
          csrf_token: 'browser-csrf',
          expires_at: '2026-07-25T19:30:00Z',
        }),
      });
      return;
    }
    if (url.includes('/overview')) {
      const tenant = {
        tenant_id: 'tenant-a',
        admin_email: 'admin@example.test',
        sso_provider: 'none',
        lifecycle_state: 'active',
        lifecycle_revision: 1,
        device_count: 1,
        active_device_count: 1,
        device_last_seen_at: '2026-07-25T18:55:00Z',
        last_activity_at: '2026-07-25T18:50:00Z',
        versions: ['1.0.239'],
        activity_events: 1,
        input_tokens: 1000,
        output_tokens: 500,
        cost: completeCost,
        cost_breakdown: [],
        features: {
          historical_platforms: { windows: 1 },
          active_platforms: { windows: 1 },
          activity_sources: { windows: 1 },
          custom_tools: 0,
          routing_configs: 0,
          policy_managed: true,
          members: 1,
        },
        funnel_stage: 'recent',
        funnel_reached: ['provisioned', 'enrolled', 'policy', 'first_activity', 'recent'],
        funnel_evidence: {
          cohort: 'active_dynamic_tenants',
          cohort_denominator: 1,
          created_at: '2026-07-01T00:00:00Z',
          first_enrolled_at: '2026-07-02T00:00:00Z',
          policy_timestamp_status: 'recorded',
          policy_configured_at: '2026-07-03T00:00:00Z',
          first_activity_at: '2026-07-04T00:00:00Z',
          last_activity_at: '2026-07-25T18:50:00Z',
        },
        risk: 'healthy',
        risk_reason: 'Enrollment, policy, recent activity, and exact-price coverage are present.',
      };
      const expiredRecovery = {
        ...tenant,
        tenant_id: 'expired-tenant',
        lifecycle_state: 'deletion_pending',
        lifecycle_revision: 2,
        deleted_at: '2026-05-01T00:00:00Z',
        recovery_expires_at: '2026-06-01T00:00:00Z',
        delete_reason: 'Retained for platform-owner review',
        risk: 'recovery',
        risk_reason: 'Access is revoked; the recovery deadline has expired.',
      };
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          summary: {
            total_tenants: 2,
            active_tenants: 1,
            recovery_queue: 1,
            needs_attention: 1,
            cost: completeCost,
          },
          funnel: [
            { key: 'provisioned', label: 'Provisioned', count: 1, dropoff: 0, cohort_denominator: 1 },
            { key: 'enrolled', label: 'Enrolled', count: 1, dropoff: 0, cohort_denominator: 1 },
            { key: 'policy', label: 'Policy', count: 1, dropoff: 0, cohort_denominator: 1 },
            { key: 'first_activity', label: 'First activity', count: 1, dropoff: 0, cohort_denominator: 1 },
            { key: 'recent', label: 'Recent', count: 1, dropoff: 0, cohort_denominator: 1 },
          ],
          tenants: [tenant],
          recovery_queue: [expiredRecovery],
        }),
      });
      return;
    }
    if (url.endsWith('/logout')) {
      await route.fulfill({
        status: 503,
        contentType: 'application/json',
        body: JSON.stringify({ error: 'logout storage unavailable' }),
      });
      return;
    }
    await route.fulfill({ status: 404, body: '{}' });
  });

  await page.goto('/super-admin');
  await expect(page.getByText('Tenant flight board')).toBeVisible();
  await page.getByRole('button', { name: 'Schedule deletion' }).click();
  await page.getByLabel('Type the tenant ID to confirm').fill('tenant-a');
  await page.getByLabel('Reason for the audit trail').fill('Customer requested lifecycle hold');
  await page.getByLabel('Re-enter your operator password').fill('sensitive-reauth-value');
  await page.getByRole('button', { name: 'Cancel' }).click();
  await expect(page.locator('#lifecycleDialog')).not.toHaveAttribute('open', '');
  await expect(page.locator('#confirmTenant')).toHaveValue('');
  await expect(page.locator('#reason')).toHaveValue('');
  await expect(page.locator('#currentPassword')).toHaveValue('');

  await page.getByRole('button', { name: 'Schedule deletion' }).click();
  await page.getByLabel('Re-enter your operator password').fill('escape-secret');
  await page.keyboard.press('Escape');
  await expect(page.locator('#currentPassword')).toHaveValue('');

  await page.locator('[data-recovery="expired-tenant"]').click();
  await expect(page.getByText('Recovery expired. Restore is no longer available')).toBeVisible();
  await expect(page.getByRole('button', { name: 'Restore tenant' })).toHaveCount(0);

  await page.getByRole('button', { name: 'Sign out' }).click();
  await expect(page.locator('#appShell')).toBeVisible();
  await expect(page.locator('#loadError')).toContainText('Sign-out failed; this session may still be active.');

  await page.setViewportSize({ width: 390, height: 844 });
  const mobile = await page.evaluate(() => {
    const signOut = document.querySelector<HTMLButtonElement>('#logoutButton')!.getBoundingClientRect();
    return {
      viewport: window.innerWidth,
      rootWidth: document.documentElement.scrollWidth,
      bodyWidth: document.body.scrollWidth,
      signOutRight: signOut.right,
    };
  });
  expect(mobile.rootWidth).toBeLessThanOrEqual(mobile.viewport);
  expect(mobile.bodyWidth).toBeLessThanOrEqual(mobile.viewport);
  expect(mobile.signOutRight).toBeLessThanOrEqual(mobile.viewport);
});
