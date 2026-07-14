import {
  expect,
  test,
  type APIRequestContext,
  type APIResponse,
  type Page,
} from '@playwright/test';

const adminEmail = process.env.DEMO_ADMIN_EMAIL;
const adminPassword = process.env.DEMO_ADMIN_PASSWORD;
const demoOrigin = new URL(process.env.DEMO_URL || (
  process.env.PLAYWRIGHT_START_SERVER === '1'
    ? 'http://127.0.0.1:48082'
    : 'http://127.0.0.1:48081'
)).origin;

type ApplicationMode = 'monitor_only' | 'allowlist' | 'denylist';

type PolicyApplication = {
  id: string;
  name: string;
  domain: string;
  intent: 'inherit' | 'allow' | 'block';
  effective_state: string;
  available_actions: string[];
};

type PolicyRule = {
  id: string;
  version: string;
  name: string;
  source: string;
  status: string;
  configured_action: string;
  effective_action: string;
  override_applied: boolean;
  severity: string;
};

type PolicyHead = {
  tenant_id: string;
  revision: number;
  version: string;
  application_mode: ApplicationMode;
  applications: PolicyApplication[];
  rules: PolicyRule[];
  rule_action_override?: string;
  ai_instruction_retention: string;
  can_manage: boolean;
};

type RuleMutation = {
  revision: number;
  version: string;
  rule: PolicyRule;
};

type PolicyPreview = {
  expected_revision: number;
  preview_hash: string;
  summary: string;
};

type PolicyHistory = {
  events: Array<{
    revision: number;
    action: string;
    version: string;
    summary: string;
  }>;
};

type BrowserFailures = {
  consoleErrors: string[];
  pageErrors: string[];
  badAPIResponses: string[];
};

function observeBrowser(page: Page): BrowserFailures {
  const failures: BrowserFailures = {
    consoleErrors: [],
    pageErrors: [],
    badAPIResponses: [],
  };
  page.on('console', message => {
    if (message.type() === 'error') failures.consoleErrors.push(message.text());
  });
  page.on('pageerror', error => failures.pageErrors.push(error.message));
  page.on('response', response => {
    if (response.url().startsWith(`${demoOrigin}/api/`) && response.status() >= 400) {
      failures.badAPIResponses.push(
        `${response.status()} ${response.request().method()} ${response.url()}`,
      );
    }
  });
  return failures;
}

async function requireJSON<T>(response: APIResponse, operation: string): Promise<T> {
  if (!response.ok()) {
    throw new Error(`${operation} returned HTTP ${response.status()}: ${await response.text()}`);
  }
  return response.json() as Promise<T>;
}

async function policyJSON<T>(
  request: APIRequestContext,
  token: string,
  tenantID: string,
  suffix = '',
  options: {
    method?: string;
    data?: unknown;
    requestKey?: string;
    query?: Record<string, string | number>;
  } = {},
): Promise<T> {
  const query = new URLSearchParams({ tenant_id: tenantID });
  for (const [key, value] of Object.entries(options.query || {})) query.set(key, String(value));
  const headers: Record<string, string> = {
    Authorization: `Bearer ${token}`,
    Accept: 'application/json',
  };
  if (options.requestKey) headers['Idempotency-Key'] = options.requestKey;
  const response = await request.fetch(`/api/admin/policy${suffix}?${query}`, {
    method: options.method || 'GET',
    headers,
    data: options.data,
  });
  return requireJSON<T>(response, `${options.method || 'GET'} policy${suffix || ' head'}`);
}

function policyRequestKey(label: string): string {
  const random = Math.random().toString(36).slice(2, 12);
  return `qa-${label}-${Date.now().toString(36)}-${random}`;
}

async function restorePolicyRevision(
  request: APIRequestContext,
  token: string,
  tenantID: string,
  targetRevision: number,
): Promise<PolicyHead> {
  const current = await policyJSON<PolicyHead>(request, token, tenantID);
  if (current.revision === targetRevision) return current;
  const previewRequest = {
    expected_revision: current.revision,
    target_revision: targetRevision,
  };
  const preview = await policyJSON<PolicyPreview>(request, token, tenantID, '/rollback/preview', {
    method: 'POST',
    data: previewRequest,
  });
  return policyJSON<PolicyHead>(request, token, tenantID, '/rollback', {
    method: 'POST',
    requestKey: policyRequestKey('cleanup-rollback'),
    data: {
      ...previewRequest,
      preview_hash: preview.preview_hash,
      confirmed: true,
    },
  });
}

function policyResponse(page: Page, method: string, pathname: string): Promise<APIResponse> {
  return page.waitForResponse(response => {
    const url = new URL(response.url());
    return url.origin === demoOrigin && url.pathname === pathname &&
      response.request().method() === method;
  });
}

function applicationIntentForAction(action: string): PolicyApplication['intent'] {
  if (action === 'add_to_allowlist' || action === 'prepare_allow') return 'allow';
  if (action === 'add_to_denylist' || action === 'prepare_block') return 'block';
  return 'inherit';
}

function semanticPolicy(policy: PolicyHead) {
  return {
    applicationMode: policy.application_mode,
    applications: [...policy.applications]
      .map(application => ({
        id: application.id,
        intent: application.intent,
        effectiveState: application.effective_state,
      }))
      .sort((left, right) => left.id.localeCompare(right.id)),
    ruleActionOverride: policy.rule_action_override || '',
    aiInstructionRetention: policy.ai_instruction_retention,
    rules: [...policy.rules]
      .map(rule => ({
        id: rule.id,
        version: rule.version,
        source: rule.source,
        status: rule.status,
        configuredAction: rule.configured_action,
        effectiveAction: rule.effective_action,
        severity: rule.severity,
      }))
      .sort((left, right) => left.id.localeCompare(right.id)),
  };
}

function exactRevision(revision: number): RegExp {
  return new RegExp(`^r${revision}$`);
}

test.describe('real tenant policy lifecycle', () => {
  test('admin previews, publishes, versions, and restores the complete policy', async ({ page, request }) => {
    test.setTimeout(120_000);
    expect(adminEmail, 'DEMO_ADMIN_EMAIL is required for real policy lifecycle QA').toBeTruthy();
    expect(adminPassword, 'DEMO_ADMIN_PASSWORD is required for real policy lifecycle QA').toBeTruthy();

    const anonymousPolicy = await request.get('/api/admin/policy?tenant_id=meridian', {
      maxRedirects: 0,
    });
    expect(anonymousPolicy.status(), 'tenant policy must reject an anonymous caller').toBe(401);

    const failures = observeBrowser(page);
    await page.addInitScript(() => localStorage.setItem('wcf-visited', '1'));
    await page.goto('/login?return_to=%2Fapp%3Fview%3Dapps');
    await page.locator('#loginEmail').fill(adminEmail!);
    await page.locator('#loginPassword').fill(adminPassword!);
    await page.locator('#loginForm').evaluate((form: HTMLFormElement) => form.requestSubmit());
    await expect(page).toHaveURL(/\/app(?:\?|$)/, { timeout: 10_000 });
    await expect(page.getByRole('heading', { name: 'Application policy', exact: true })).toBeVisible({
      timeout: 15_000,
    });

    const token = await page.evaluate(() => localStorage.getItem('wcf-auth-token') || '');
    expect(token, 'built-in login should persist the issued bearer token').not.toBe('');
    const sessionResponse = await request.get('/api/auth/session', {
      headers: { Authorization: `Bearer ${token}`, Accept: 'application/json' },
    });
    const session = await requireJSON<{ tenant_id: string; role: string; workspace_type: string }>(
      sessionResponse,
      'authenticated session',
    );
    expect(session).toMatchObject({ role: 'admin', workspace_type: 'organization_admin' });

    const tenantID = session.tenant_id;
    const initialPolicy = await policyJSON<PolicyHead>(request, token, tenantID);
    expect(initialPolicy.can_manage).toBe(true);
    expect(initialPolicy.applications.length).toBeGreaterThan(0);

    let finalPolicy: PolicyHead;
    try {
      const targetMode: ApplicationMode = initialPolicy.application_mode === 'monitor_only'
        ? 'denylist'
        : 'monitor_only';
      const targetModeLabel = targetMode === 'monitor_only' ? 'Monitor-only' : 'Denylist';

      const modePreviewResponse = policyResponse(page, 'POST', '/api/admin/policy/preview');
      await page.getByRole('button', { name: new RegExp(`^${targetModeLabel}\\b`) }).click();
      expect((await modePreviewResponse).status()).toBe(200);
      await expect(page.locator('#drawerTitle')).toHaveText('Review application policy');
      await expect(page.locator('#drawerBody')).toContainText('Effective impact');
      await expect(page.locator('#drawerBody')).toContainText(`revision ${initialPolicy.revision}`);

      const modePublishResponse = policyResponse(page, 'PUT', '/api/admin/policy/application-mode');
      await page.getByRole('button', { name: 'Publish new version', exact: true }).click();
      const modePolicy = await requireJSON<PolicyHead>(await modePublishResponse, 'publish application mode');
      expect(modePolicy.revision).toBe(initialPolicy.revision + 1);
      expect(modePolicy.application_mode).toBe(targetMode);
      const modeRevision = modePolicy.revision;
      await expect(page.locator(`[data-policy-mode="${targetMode}"]`)).toHaveAttribute(
        'aria-pressed',
        'true',
      );

      const application = modePolicy.applications.find(item => item.available_actions.length > 0);
      expect(application, 'published policy should expose an application action').toBeTruthy();
      const applicationAction = application!.available_actions[0];
      const expectedIntent = applicationIntentForAction(applicationAction);
      const applicationPreviewResponse = policyResponse(page, 'POST', '/api/admin/policy/preview');
      await page.getByRole('combobox', {
        name: `Change policy for ${application!.name}`,
        exact: true,
      }).selectOption(applicationAction);
      expect((await applicationPreviewResponse).status()).toBe(200);
      await expect(page.locator('#drawerBody')).toContainText(application!.name);
      await expect(page.locator('#drawerSubtitle')).toHaveText(
        'No traffic behavior changes until you publish',
      );

      const applicationPublishResponse = policyResponse(page, 'PUT', '/api/admin/policy/applications');
      await page.getByRole('button', { name: 'Publish new version', exact: true }).click();
      const applicationPolicy = await requireJSON<PolicyHead>(
        await applicationPublishResponse,
        'publish application decision',
      );
      expect(applicationPolicy.revision).toBe(modeRevision + 1);
      expect(applicationPolicy.applications.find(item => item.id === application!.id)?.intent)
        .toBe(expectedIntent);

      await page.locator('.side-link[data-view="rules"]').click();
      await expect(page).toHaveURL(/[?&]view=rules/);
      await expect(page.getByRole('heading', { name: 'Rules', exact: true })).toBeVisible({
        timeout: 15_000,
      });
      await expect(page.getByRole('heading', { name: 'Tenant action override', exact: true }))
        .toBeVisible();

      const uniqueSuffix = `${Date.now().toString(36)}-${test.info().workerIndex}`;
      const ruleName = `Board QA lifecycle ${uniqueSuffix}`;
      await page.getByRole('button', { name: 'Create manual rule', exact: true }).click();
      await page.locator('#policyRuleName').fill(ruleName);
      await page.locator('#policyRuleDescription').fill('Initial production-like lifecycle verification.');
      await page.locator('#policyRuleApps').fill(application!.id);
      await page.locator('#policyRuleKeywords').fill(`board-qa-${uniqueSuffix}`);
      await expect(page.getByRole('button', { name: 'Review draft', exact: true })).toBeEnabled();

      const draftPreviewResponse = policyResponse(page, 'POST', '/api/admin/policy/rules/preview');
      await page.getByRole('button', { name: 'Review draft', exact: true }).click();
      expect((await draftPreviewResponse).status()).toBe(200);
      await expect(page.locator('#drawerTitle')).toHaveText('Review rule publication');
      await expect(page.locator('#drawerBody')).toContainText('Validation passed');
      await expect(page.locator('#drawerBody')).toContainText(ruleName);

      const draftCreateResponse = policyResponse(page, 'POST', '/api/admin/policy/rules');
      await page.getByRole('button', { name: 'Save as draft', exact: true }).click();
      const created = await requireJSON<RuleMutation>(await draftCreateResponse, 'create rule draft');
      expect(created.rule).toMatchObject({ name: ruleName, status: 'draft', configured_action: 'monitor' });

      let ruleRow = page.locator('tbody tr').filter({ hasText: ruleName });
      await expect(ruleRow).toBeVisible({ timeout: 15_000 });
      await expect(ruleRow).toContainText(/draft/i);
      await ruleRow.getByRole('button', { name: 'Edit', exact: true }).click();
      await page.locator('#policyRuleDescription').fill(
        'Edited and revalidated before activation in the production-like browser journey.',
      );

      const editPreviewResponse = policyResponse(page, 'POST', '/api/admin/policy/rules/preview');
      await page.getByRole('button', { name: 'Review draft', exact: true }).click();
      expect((await editPreviewResponse).status()).toBe(200);
      const editResponse = policyResponse(page, 'PUT', `/api/admin/policy/rules/${created.rule.id}`);
      await page.getByRole('button', { name: 'Save as draft', exact: true }).click();
      const edited = await requireJSON<RuleMutation>(await editResponse, 'edit rule draft');
      expect(edited.rule.version).not.toBe(created.rule.version);
      expect(edited.rule.status).toBe('draft');

      ruleRow = page.locator('tbody tr').filter({ hasText: ruleName });
      await expect(ruleRow).toBeVisible({ timeout: 15_000 });
      const activationPreviewResponse = policyResponse(
        page,
        'POST',
        `/api/admin/policy/rules/${created.rule.id}/preview`,
      );
      await ruleRow.getByRole('button', { name: 'Activate', exact: true }).click();
      expect((await activationPreviewResponse).status()).toBe(200);
      await expect(page.locator('#drawerTitle')).toHaveText('Activate rule');
      await expect(page.locator('#drawerBody')).toContainText('Validation passed');

      const activationResponse = policyResponse(
        page,
        'POST',
        `/api/admin/policy/rules/${created.rule.id}/activate`,
      );
      await page.locator('#policyConfirmRuleTransition').click();
      const activated = await requireJSON<RuleMutation>(await activationResponse, 'activate rule');
      expect(activated.rule.status).toBe('active');
      ruleRow = page.locator('tbody tr').filter({ hasText: ruleName });
      await expect(ruleRow).toContainText(/active/i, { timeout: 15_000 });

      const beforeOverride = await policyJSON<PolicyHead>(request, token, tenantID);
      const overrideAction = beforeOverride.rule_action_override === 'block' ? 'monitor' : 'block';
      const overrideLabel = overrideAction === 'block' ? 'Override Block' : 'Override Monitor';
      const overridePreviewResponse = policyResponse(page, 'POST', '/api/admin/policy/override/preview');
      await page.getByRole('button', { name: overrideLabel, exact: true }).click();
      expect((await overridePreviewResponse).status()).toBe(200);
      await expect(page.locator('#drawerBody')).toContainText('Tenant-wide override');
      const overridePublishResponse = policyResponse(page, 'PUT', '/api/admin/policy/override');
      await page.getByRole('button', { name: 'Publish override', exact: true }).click();
      const overridden = await requireJSON<PolicyHead>(await overridePublishResponse, 'publish rule override');
      expect(overridden.rule_action_override).toBe(overrideAction);

      await expect(page.getByRole('button', { name: 'Remove override', exact: true })).toBeVisible({
        timeout: 15_000,
      });
      const removePreviewResponse = policyResponse(page, 'POST', '/api/admin/policy/override/preview');
      await page.getByRole('button', { name: 'Remove override', exact: true }).click();
      expect((await removePreviewResponse).status()).toBe(200);
      await expect(page.locator('#drawerBody')).toContainText('Restore configured actions');
      const removePublishResponse = policyResponse(page, 'DELETE', '/api/admin/policy/override');
      await page.locator('#policyConfirmRuleOverride').click();
      const overrideRemoved = await requireJSON<PolicyHead>(
        await removePublishResponse,
        'remove rule override',
      );
      expect(overrideRemoved.rule_action_override || '').toBe('');

      const activeRules = await policyJSON<{ revision: number; rules: PolicyRule[] }>(
        request,
        token,
        tenantID,
        '/rules',
      );
      expect(activeRules.revision).toBe(overrideRemoved.revision);
      expect(activeRules.rules.find(rule => rule.id === created.rule.id)).toMatchObject({
        status: 'active',
        configured_action: 'monitor',
        effective_action: 'monitor',
        override_applied: false,
      });

      await page.locator('.side-link[data-view="apps"]').click();
      await expect(page.getByRole('heading', { name: 'Application policy', exact: true })).toBeVisible({
        timeout: 15_000,
      });
      const historyResponse = policyResponse(page, 'GET', '/api/admin/policy/history');
      await page.getByRole('button', { name: 'History and undo', exact: true }).click();
      expect((await historyResponse).status()).toBe(200);
      await expect(page.locator('#drawerTitle')).toHaveText('Application policy history');

      const modeHistoryRow = page.locator('#drawerBody .policy-history-row').filter({
        has: page.locator('strong').filter({ hasText: exactRevision(modeRevision) }),
      });
      await expect(modeHistoryRow).toHaveCount(1);
      await expect(modeHistoryRow).toContainText(/application mode/i);

      const versionResponse = policyResponse(page, 'GET', '/api/admin/policy/version');
      await modeHistoryRow.getByRole('button', { name: 'Inspect', exact: true }).click();
      expect((await versionResponse).status()).toBe(200);
      await expect(page.locator('#drawerTitle')).toHaveText(`Policy revision ${modeRevision}`);
      await expect(page.locator('#drawerBody')).toContainText('Compared with active revision');

      const rollbackPreviewResponse = policyResponse(page, 'POST', '/api/admin/policy/rollback/preview');
      await page.getByRole('button', { name: 'Preview restore', exact: true }).click();
      expect((await rollbackPreviewResponse).status()).toBe(200);
      await expect(page.locator('#drawerTitle')).toHaveText(`Review restore of revision ${modeRevision}`);
      await expect(page.locator('#drawerSubtitle')).toContainText('history is never rewritten');

      const rollbackResponse = policyResponse(page, 'POST', '/api/admin/policy/rollback');
      await page.getByRole('button', { name: 'Restore as new version', exact: true }).click();
      const rolledBack = await requireJSON<PolicyHead>(await rollbackResponse, 'restore policy version');
      expect(rolledBack.revision).toBeGreaterThan(overrideRemoved.revision);
      expect(rolledBack.application_mode).toBe(modePolicy.application_mode);
      expect(rolledBack.rules.some(rule => rule.id === created.rule.id)).toBe(false);
      expect(semanticPolicy(rolledBack).applications).toEqual(semanticPolicy(modePolicy).applications);

      const history = await policyJSON<PolicyHistory>(request, token, tenantID, '/history', {
        query: { limit: 20 },
      });
      expect(history.events[0]).toMatchObject({
        revision: rolledBack.revision,
        action: 'policy.rollback',
      });
    } finally {
      finalPolicy = await restorePolicyRevision(
        request,
        token,
        tenantID,
        initialPolicy.revision,
      );
    }

    expect(semanticPolicy(finalPolicy)).toEqual(semanticPolicy(initialPolicy));
    expect(failures.consoleErrors, 'browser console errors').toEqual([]);
    expect(failures.pageErrors, 'uncaught page errors').toEqual([]);
    expect(failures.badAPIResponses, 'unexpected same-origin API failures').toEqual([]);
  });
});
