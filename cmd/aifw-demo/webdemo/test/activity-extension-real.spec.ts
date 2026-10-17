import { expect, test, type APIResponse, type Page } from '@playwright/test';
import { randomUUID } from 'node:crypto';
import { mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

const demoOrigin = new URL(process.env.DEMO_URL || (
  process.env.PLAYWRIGHT_START_SERVER === '1'
    ? 'http://127.0.0.1:48082'
    : 'http://127.0.0.1:48081'
)).origin;

type RuleAction = 'monitor' | 'block';

type PolicyHead = {
  revision: number;
  application_mode: 'monitor_only' | 'allowlist' | 'denylist';
  applications: Array<{
    id: string;
    name: string;
    intent: 'inherit' | 'allow' | 'block';
    effective_state: 'allow' | 'monitor' | 'block';
  }>;
};

type RuleMutation = {
  revision: number;
  rule: {
    id: string;
    version: string;
    status: string;
    configured_action: RuleAction;
    effective_action: RuleAction;
  };
};

type RuntimeRule = {
  id: string;
  version: string | number;
  status: string;
  configured_action: RuleAction;
  effective_action: RuleAction;
};

type SensorBundle = {
  bundle_version: string;
  policy_version: string;
  evidence_proof: { version: string; key_id: string; signature: string };
  managed_rules: RuntimeRule[];
  custom_rules: RuntimeRule[];
  application_policy: {
    version: string;
    mode: 'monitor_only' | 'allowlist' | 'denylist';
    services: Array<{
      id: string;
      domain: string;
      intent: 'inherit' | 'allow' | 'block';
    }>;
  };
};

type ActivityEvent = {
  request_id: string;
  device_id: string;
  source: string;
  verdict: string;
  matched_rules?: string[];
  rule_outcomes?: Array<{ rule_id: string; outcome: string }>;
  bundle_version?: string;
  application_policy_version?: string;
  application_id?: string;
  application_intent?: string;
  application_disposition?: string;
  application_reason?: string;
  evidence_trust?: string;
};

function observeBrowser(page: Page) {
  const consoleErrors: string[] = [];
  const pageErrors: string[] = [];
  const badAPIResponses: string[] = [];
  const badResourceResponses: string[] = [];
  page.on('console', message => {
    if (message.type() === 'error') {
      consoleErrors.push(`${message.text()} @ ${message.location().url || 'unknown'}`);
    }
  });
  page.on('pageerror', error => pageErrors.push(error.message));
  page.on('response', response => {
    if (response.status() >= 400) {
      badResourceResponses.push(`${response.status()} ${response.request().method()} ${response.url()}`);
    }
    if (response.url().startsWith(`${demoOrigin}/api/`) && response.status() >= 400) {
      badAPIResponses.push(`${response.status()} ${response.request().method()} ${response.url()}`);
    }
  });
  return { consoleErrors, pageErrors, badAPIResponses, badResourceResponses };
}

async function requireJSON<T>(response: APIResponse, operation: string): Promise<T> {
  if (!response.ok()) {
    throw new Error(`${operation} returned HTTP ${response.status()}: ${await response.text()}`);
  }
  return response.json() as Promise<T>;
}

function policyResponse(page: Page, method: string, pathname: string): Promise<APIResponse> {
  return page.waitForResponse(response => {
    const url = new URL(response.url());
    return url.origin === demoOrigin && url.pathname === pathname &&
      response.request().method() === method;
  });
}

function ruleOutcome(rule: RuntimeRule) {
  return {
    rule_id: rule.id,
    rule_version: String(rule.version),
    configured_action: rule.configured_action,
    effective_action: rule.effective_action,
    outcome: rule.effective_action,
    override_applied: rule.configured_action !== rule.effective_action,
  };
}

test.describe('real extension Activity qualification', () => {
  test.skip(process.env.AIFW_ACTIVITY_E2E !== '1',
    'set AIFW_ACTIVITY_E2E=1 to enable disposable native-account and organization creation');

  test('a new organization sees exact allowed, managed, custom, and application evidence', async ({ page, request }, testInfo) => {
    test.setTimeout(240_000);
    const suffix = randomUUID();
    const email = `activity-${suffix}@example.test`;
    const password = `Qa-${suffix}-A9!`;
    const organizationName = `Activity QA ${suffix}`;
    const deviceID = `ext-${randomUUID()}`;
    const failures = observeBrowser(page);

    await page.goto('/login?signup=1');
    await expect(page.locator('#loginTitle')).toHaveText('Create your account');
    await page.locator('#loginEmail').fill(email);
    await page.locator('#loginPassword').fill(password);
    await page.locator('#loginOrganization').fill(organizationName);
    const registerResponse = page.waitForResponse(response => (
      new URL(response.url()).pathname === '/api/auth/register' &&
      response.request().method() === 'POST'
    ));
    const onboardingResponse = page.waitForResponse(response => (
      new URL(response.url()).pathname === '/onboarding' &&
      response.request().resourceType() === 'document'
    ));
    await page.locator('#loginForm').evaluate((form: HTMLFormElement) => form.requestSubmit());
    expect((await registerResponse).status()).toBe(201);
    expect((await onboardingResponse).status()).toBe(200);
    await expect(page).toHaveURL(/\/onboarding$/, { timeout: 20_000 });
    await expect(page.locator('.ob-title')).toBeVisible();
    await page.locator('#obNext').click();
    await expect(page.locator('.ob-uc-card').first()).toBeVisible();
    await page.locator('.ob-uc-card').first().click();
    await page.locator('#obNext').click();
    for (let step = 0; step < 3; step++) {
      await page.locator('#obNext').click();
    }
    const provisionResponse = page.waitForResponse(response => (
      new URL(response.url()).pathname === '/api/org/provision' &&
      response.request().method() === 'POST'
    ));
    const dashboardResponse = page.waitForResponse(response => (
      new URL(response.url()).pathname === '/app' &&
      response.request().resourceType() === 'document'
    ));
    await page.locator('#obNext').click();
    expect((await provisionResponse).status()).toBe(200);
    expect((await dashboardResponse).status()).toBe(200);
    await expect(page).toHaveURL(/\/app\?.*\btenant=[^&]+/, { timeout: 20_000 });

    const tenantID = new URL(page.url()).searchParams.get('tenant') || '';
    expect(tenantID).not.toBe('');
    const credentials = await page.evaluate(tenant => ({
      token: localStorage.getItem('wcf-auth-token') || '',
      appID: localStorage.getItem(`wcf-app-id:${tenant}`) || '',
    }), tenantID);
    expect(credentials.token).not.toBe('');
    expect(credentials.appID).not.toBe('');

    await page.goto(`/app?tenant=${encodeURIComponent(tenantID)}&view=apps`);
    await expect(page.getByRole('heading', { name: 'Applications', exact: true })).toBeVisible({
      timeout: 20_000,
    });
    const initialPolicy = await requireJSON<PolicyHead>(await request.get(
      `/api/admin/policy?tenant_id=${encodeURIComponent(tenantID)}`,
      { headers: { Authorization: `Bearer ${credentials.token}` } },
    ), 'initial tenant policy');
    expect(initialPolicy.application_mode).toBe('monitor_only');

    const modePreview = policyResponse(page, 'POST', '/api/admin/policy/preview');
    await page.locator('#wcBulk').getByRole('button', { name: 'Allow', exact: true }).click();
    await page.locator('#wcPublish').click();
    expect((await modePreview).status()).toBe(200);
    const modePublish = policyResponse(page, 'PUT', '/api/admin/policy/application-mode');
    await page.locator('#wcSheet').getByRole('button', {
      name: `Publish r${initialPolicy.revision + 1}`,
      exact: true,
    }).click();
    const denylistPolicy = await requireJSON<PolicyHead>(await modePublish, 'publish denylist mode');
    expect(denylistPolicy.application_mode).toBe('denylist');
    const allowedApplications = denylistPolicy.applications.filter(application => (
      application.effective_state === 'allow'
    ));
    expect(allowedApplications.length).toBeGreaterThan(1);
    const blockedApplication = allowedApplications[0];
    const allowedApplication = allowedApplications[1];

    const applicationPreview = policyResponse(page, 'POST', '/api/admin/policy/preview');
    await page.locator(`.aseg[data-app="${blockedApplication.id}"]`).getByRole('button', {
      name: 'Block',
      exact: true,
    }).click();
    await page.locator('#wcPublish').click();
    expect((await applicationPreview).status()).toBe(200);
    const applicationPublish = policyResponse(page, 'PUT', '/api/admin/policy/applications');
    await page.locator('#wcSheet').getByRole('button', {
      name: `Publish r${denylistPolicy.revision + 1}`,
      exact: true,
    }).click();
    const applicationPolicy = await requireJSON<PolicyHead>(
      await applicationPublish,
      'publish blocked application',
    );
    expect(applicationPolicy.applications.find(application => (
      application.id === blockedApplication.id
    ))?.effective_state).toBe('block');

    await page.locator('.side-link[data-view="rules"]').click();
    await expect(page.getByRole('heading', { name: 'Rules', exact: true })).toBeVisible({
      timeout: 20_000,
    });
    const customRuleName = `Extension Activity block ${suffix}`;
    await page.getByRole('button', { name: 'Create rule', exact: true }).click();
    await page.locator('#policyRuleName').fill(customRuleName);
    await page.locator('#policyRuleDescription').fill(
      'Blocks the synthetic extension Activity qualification marker.',
    );
    await page.locator('#policyRuleAction').selectOption('block');
    await page.locator('#policyRuleSeverity').selectOption('medium');
    await page.locator('#policyRuleApps').fill(allowedApplication.id);
    await page.locator('#policyRuleKeywords').fill(`extension-activity-${suffix}`);
    await expect(page.locator('#policyReviewActivation')).toBeEnabled();
    const customPreview = policyResponse(page, 'POST', '/api/admin/policy/rules/preview');
    await page.locator('#policyReviewActivation').click();
    expect((await customPreview).status()).toBe(200);
    const customPublish = policyResponse(page, 'POST', '/api/admin/policy/rules');
    await page.locator('#policyConfirmRuleWrite').click();
    const customMutation = await requireJSON<RuleMutation>(await customPublish, 'activate custom rule');
    expect(customMutation.rule).toMatchObject({
      status: 'active',
      configured_action: 'block',
      effective_action: 'block',
    });

    const enroll = await requireJSON<{
      auth_token: string;
      refresh_token: string;
      project_id: string;
    }>(await request.post('/api/client/enroll', {
      data: {
        app_id: credentials.appID,
        device_id: deviceID,
        device: {
          hostname: 'browser-extension',
          os: 'Chrome extension qualification',
          username: email,
        },
      },
    }), 'extension-compatible enrollment');
    expect(enroll.project_id).toBe(tenantID);
    expect(enroll.auth_token).not.toBe('');
    expect(enroll.refresh_token).not.toBe('');

    const signedBundle = await requireJSON<{ signed_payload: string }>(await request.get(
      `/v1/sensor/bundle?app_id=${encodeURIComponent(credentials.appID)}`,
      { headers: { Authorization: `Bearer ${enroll.auth_token}` } },
    ), 'signed sensor bundle');
    const bundle = JSON.parse(Buffer.from(signedBundle.signed_payload, 'base64').toString('utf8')) as SensorBundle;
    expect(bundle.managed_rules).toHaveLength(51);
    expect(bundle.custom_rules).toHaveLength(1);
    const managedRule = bundle.managed_rules.find(rule => (
      rule.status === 'active' && rule.effective_action === 'monitor'
    ));
    expect(managedRule, 'signed bundle needs an active managed Monitor rule').toBeTruthy();
    const customRule = bundle.custom_rules.find(rule => rule.id === customMutation.rule.id);
    expect(customRule).toMatchObject({ status: 'active', effective_action: 'block' });
    expect(bundle.application_policy.mode).toBe('denylist');
    const blockedService = bundle.application_policy.services.find(service => (
      service.id === blockedApplication.id
    ));
    const allowedService = bundle.application_policy.services.find(service => (
      service.id === allowedApplication.id
    ));
    expect(blockedService).toMatchObject({ intent: 'block' });
    expect(allowedService).toMatchObject({ intent: 'inherit' });

    const allowedRequestID = randomUUID();
    const managedRequestID = randomUUID();
    const customRequestID = randomUUID();
    const applicationRequestID = randomUUID();
    const common = {
      usage_schema_version: 2,
      device_id: deviceID,
      hostname: 'browser-extension',
      username: email,
      app_id: credentials.appID,
      source: 'extension',
      version: '0.2.0',
      model: 'activity-e2e',
      path: '/extension-e2e/v1/chat/completions',
      duration_ms: 37,
      input_tokens: 11,
      output_tokens: 7,
      total_tokens: 18,
      policy_version: bundle.policy_version,
      bundle_version: bundle.bundle_version,
      evidence_proof: bundle.evidence_proof,
    };
    const reports = [
      {
        ...common,
        request_id: allowedRequestID,
        provider: 'Gemini',
        host: allowedService!.domain,
        model: 'gemini-2.5-flash',
        path: '/_/BardChatUi/data/assistant.lamda.BardFrontendService/StreamGenerate',
        user_prompt: 'Synthetic credential-free Gemini StreamGenerate traffic',
        ai_response: 'GEMINI-SYNTHETIC-OK',
        status_code: 200,
        verdict: 'allow',
        matched_rules: [],
        rule_outcomes: [],
        application_policy_version: bundle.application_policy.version,
        application_id: allowedService!.id,
        application_intent: allowedService!.intent,
        application_disposition: 'allow',
        application_reason: 'application_not_denylisted',
      },
      {
        ...common,
        request_id: managedRequestID,
        provider: 'Qualification Managed',
        host: allowedService!.domain,
        user_prompt: 'Synthetic managed-rule extension traffic',
        ai_response: 'Synthetic monitored response',
        status_code: 200,
        verdict: 'monitor',
        detection: `managed rule ${managedRule!.id}`,
        matched_rules: [managedRule!.id],
        rule_outcomes: [ruleOutcome(managedRule!)],
      },
      {
        ...common,
        request_id: customRequestID,
        provider: 'Qualification Custom',
        host: allowedService!.domain,
        user_prompt: `Synthetic custom-rule marker extension-activity-${suffix}`,
        ai_response: '',
        status_code: 403,
        verdict: 'block',
        detection: `custom rule ${customRule!.id}`,
        matched_rules: [customRule!.id],
        rule_outcomes: [ruleOutcome(customRule!)],
      },
      {
        ...common,
        request_id: applicationRequestID,
        provider: 'Qualification Application',
        host: blockedService!.domain,
        user_prompt: 'Synthetic application-policy blocked extension traffic',
        ai_response: '',
        status_code: 403,
        verdict: 'block',
        detection: 'application_denylisted',
        matched_rules: ['application-policy'],
        rule_outcomes: [],
        application_policy_version: bundle.application_policy.version,
        application_id: blockedService!.id,
        application_intent: blockedService!.intent,
        application_disposition: 'block',
        application_reason: 'application_denylisted',
      },
    ];
    for (const report of reports) {
      const response = await request.post('/api/client/usage', {
        headers: { Authorization: `Bearer ${enroll.auth_token}` },
        data: report,
      });
      const accepted = await requireJSON<{ ok: boolean; request_id: string; audit_persisted: boolean }>(
        response,
        `post ${report.verdict} extension usage`,
      );
      expect(accepted).toMatchObject({
        ok: true,
        request_id: report.request_id,
      });
      expect(typeof accepted.audit_persisted).toBe('boolean');
      if (process.env.AIFW_DEMO_DATABASE_URL) expect(accepted.audit_persisted).toBe(true);
    }
    const duplicateGemini = await requireJSON<{
      ok: boolean;
      request_id: string;
      audit_persisted: boolean;
    }>(await request.post('/api/client/usage', {
      headers: { Authorization: `Bearer ${enroll.auth_token}` },
      data: reports[0],
    }), 'retry identical Gemini StreamGenerate usage');
    expect(duplicateGemini).toMatchObject({
      ok: true,
      request_id: allowedRequestID,
    });
    if (process.env.AIFW_DEMO_DATABASE_URL) expect(duplicateGemini.audit_persisted).toBe(true);

    const activity = await requireJSON<{ events: ActivityEvent[]; matched_total: number }>(
      await request.get(`/api/admin/activity?tenant_id=${encodeURIComponent(tenantID)}&limit=50`, {
        headers: { Authorization: `Bearer ${credentials.token}` },
      }),
      'admin Activity API',
    );
    expect(activity.matched_total).toBe(4);
    expect(activity.events.map(event => event.request_id).sort()).toEqual(
      [allowedRequestID, managedRequestID, customRequestID, applicationRequestID].sort(),
    );
    expect(activity.events.every(event => (
      event.source === 'extension' && event.device_id === deviceID
    ))).toBe(true);
    const allowedEvent = activity.events.find(event => event.request_id === allowedRequestID)!;
    expect(allowedEvent).toMatchObject({
      verdict: 'allow',
      bundle_version: bundle.bundle_version,
      application_policy_version: bundle.application_policy.version,
      application_id: allowedService!.id,
      application_intent: 'inherit',
      application_disposition: 'allow',
      application_reason: 'application_not_denylisted',
      evidence_trust: 'client_reported_policy_verified',
    });
    expect(allowedEvent.matched_rules ?? []).toEqual([]);
    expect(allowedEvent.rule_outcomes ?? []).toEqual([]);
    const managedEvent = activity.events.find(event => event.request_id === managedRequestID)!;
    expect(managedEvent).toMatchObject({
      verdict: 'monitor',
      matched_rules: [managedRule!.id],
      evidence_trust: 'client_reported_policy_verified',
    });
    expect(managedEvent.rule_outcomes).toEqual([
      expect.objectContaining({ rule_id: managedRule!.id, outcome: 'monitor' }),
    ]);
    const customEvent = activity.events.find(event => event.request_id === customRequestID)!;
    expect(customEvent).toMatchObject({
      verdict: 'block',
      matched_rules: [customRule!.id],
      evidence_trust: 'client_reported_policy_verified',
    });
    expect(customEvent.rule_outcomes).toEqual([
      expect.objectContaining({ rule_id: customRule!.id, outcome: 'block' }),
    ]);
    expect(customEvent.application_policy_version).toBeFalsy();
    const applicationEvent = activity.events.find(event => event.request_id === applicationRequestID)!;
    expect(applicationEvent).toMatchObject({
      verdict: 'block',
      matched_rules: ['application-policy'],
      bundle_version: bundle.bundle_version,
      application_policy_version: bundle.application_policy.version,
      application_id: blockedService!.id,
      application_disposition: 'block',
      application_reason: 'application_denylisted',
      evidence_trust: 'client_reported_policy_verified',
    });
    expect(applicationEvent.rule_outcomes ?? []).toEqual([]);

    await page.goto(`/app?tenant=${encodeURIComponent(tenantID)}&view=activity`);
    await expect(page.getByRole('heading', { name: 'Fleet Activity', exact: true })).toBeVisible({
      timeout: 20_000,
    });
    await expect(page.locator('#wcRows .card')).toHaveCount(4);
    await expect(page.locator(`[data-id="${allowedRequestID}"]`)).toContainText('Allowed');
    await expect(page.locator(`[data-id="${allowedRequestID}"]`)).toContainText('Gemini');
    await expect(page.locator(`[data-id="${managedRequestID}"]`)).toContainText('Monitored');
    await expect(page.locator(`[data-id="${customRequestID}"]`)).toContainText('Blocked');
    await expect(page.locator(`[data-id="${applicationRequestID}"]`)).toContainText('Blocked');
    for (const requestID of [
      allowedRequestID, managedRequestID, customRequestID, applicationRequestID,
    ]) {
      await expect(page.locator(`[data-id="${requestID}"]`)).toContainText('Web Browser');
    }

    const evidenceDir = process.env.AIFW_ACTIVITY_EVIDENCE_DIR || testInfo.outputDir;
    mkdirSync(evidenceDir, { recursive: true });
    const listScreenshot = join(evidenceDir, 'activity-extension-list.png');
    const detailScreenshot = join(evidenceDir, 'activity-extension-block-detail.png');
    await page.screenshot({ path: listScreenshot, fullPage: true });

    await page.locator(`[data-id="${customRequestID}"]`).click();
    await expect(page.locator('#wcSheet')).toHaveClass(/open/);
    let detail = page.locator('#wcSheetBody');
    let technical = detail.locator('[data-activity-technical]');
    await expect(technical).not.toHaveAttribute('open', '');
    await technical.locator('summary').click();
    await expect(page.locator('[data-activity-device-id]')).toHaveText(deviceID);
    await expect(detail).toContainText('Web Browser');
    const customOutcome = detail.locator('.act-rule-outcome').filter({
      hasText: customRule!.id,
    });
    await expect(customOutcome).toContainText('block');
    await expect(detail.locator('[data-activity-application-evidence]')).toHaveCount(0);

    await page.locator('#wcSheetFoot').getByRole('button', { name: 'Close', exact: true }).click();
    await page.locator(`[data-id="${applicationRequestID}"]`).click();
    detail = page.locator('#wcSheetBody');
    technical = detail.locator('[data-activity-technical]');
    await expect(detail.locator('[data-activity-primary]'))
      .toContainText('This request was blocked because the application is on the denylist.');
    await expect(technical).not.toHaveAttribute('open', '');
    await expect(detail.locator('[data-activity-device-id]')).not.toBeVisible();
    await technical.locator('summary').click();
    await expect(detail).toContainText('Web Browser');
    await expect(page.locator('[data-activity-device-id]')).toHaveText(deviceID);
    await expect(detail).toContainText('application-policy');
    await expect(detail.locator('.act-rule-outcome')).toHaveCount(0);
    await expect(detail.locator('[data-activity-bundle-version]')).toHaveText(bundle.bundle_version);
    const applicationEvidence = detail.locator('[data-activity-application-evidence]');
    await expect(applicationEvidence).toContainText(bundle.application_policy.version);
    await expect(applicationEvidence).toContainText(blockedService!.id);
    await expect(applicationEvidence).toContainText('block');
    await expect(applicationEvidence).toContainText('application_denylisted');
    await page.setViewportSize({ width: 1440, height: 1400 });
    await page.locator('#wcSheet').screenshot({ path: detailScreenshot });

    await page.locator('#wcSheetFoot').getByRole('button', { name: 'Close', exact: true }).click();
    await page.locator(`[data-id="${managedRequestID}"]`).click();
    detail = page.locator('#wcSheetBody');
    technical = detail.locator('[data-activity-technical]');
    await expect(technical).not.toHaveAttribute('open', '');
    await technical.locator('summary').click();
    await expect(detail).toContainText('Web Browser');
    await expect(page.locator('[data-activity-device-id]')).toHaveText(deviceID);
    const managedOutcome = detail.locator('.act-rule-outcome').filter({
      hasText: managedRule!.id,
    });
    await expect(managedOutcome).toContainText('monitor');
    await expect(detail).toContainText('client_reported_policy_verified');

    await page.locator('#wcSheetFoot').getByRole('button', { name: 'Close', exact: true }).click();
    await page.locator(`[data-id="${allowedRequestID}"]`).click();
    detail = page.locator('#wcSheetBody');
    technical = detail.locator('[data-activity-technical]');
    await expect(detail.locator('.activity-context-grid')).toContainText('gemini-2.5-flash');
    await expect(detail.locator('[data-activity-primary]'))
      .toContainText('This request was allowed because the application is not on the denylist.');
    if (!['0', 'false', 'off', 'disabled'].includes(
      String(process.env.AIFW_DEMO_CAPTURE_CONTENT || '').trim().toLowerCase(),
    )) {
      await expect(detail.locator('[data-activity-primary]')).toContainText('GEMINI-SYNTHETIC-OK');
    } else {
      await expect(detail.locator('[data-activity-primary]')).not.toContainText('GEMINI-SYNTHETIC-OK');
    }
    await expect(technical).not.toHaveAttribute('open', '');
    const allowedEvidence = detail.locator('[data-activity-application-evidence]');
    await expect(allowedEvidence).not.toBeVisible();
    await technical.locator('summary').click();
    await expect(detail).toContainText(/no content or security rule match was recorded/i);
    await expect(detail.locator('[data-activity-bundle-version]')).toHaveText(bundle.bundle_version);
    await expect(allowedEvidence).toContainText(allowedService!.id);
    await expect(allowedEvidence).toContainText('inherit');
    await expect(allowedEvidence).toContainText('application_not_denylisted');

    await page.locator('#wcSheetFoot').getByRole('button', { name: 'Close', exact: true }).click();
    const russianTarget = await page.evaluate(() => (window as any).BypassLocale.localize(location.href, 'ru'));
    await page.goto(russianTarget);
    await expect(page.locator('html')).toHaveAttribute('lang', 'ru');
    await expect(page.locator(`[data-id="${allowedRequestID}"]`)).toBeVisible();
    await page.locator(`[data-id="${allowedRequestID}"]`).click();
    detail = page.locator('#wcSheetBody');
    technical = detail.locator('[data-activity-technical]');
    await expect(detail.locator('[data-activity-primary]'))
      .toContainText('Запрос разрешён, потому что приложения нет в списке запрещённых.');
    await expect(technical).not.toHaveAttribute('open', '');
    await technical.locator('summary').click();
    const allowedEvidenceRU = detail.locator('[data-activity-application-evidence]');
    await expect(allowedEvidenceRU).toContainText('наследовать');
    await expect(allowedEvidenceRU).toContainText('application_not_denylisted');

    const evidenceReport = {
      schema_version: 1,
      tenant_id: tenantID,
      device_id: deviceID,
      journey: {
        account_registration: 'real_ui',
        organization_provisioning: 'real_ui',
        application_policy_publication: 'real_ui',
        custom_rule_publication: 'real_ui',
        device_enrollment_schema: 0,
        usage_ingestion: 'authenticated_public_api',
        activity_verification: 'real_admin_ui',
      },
      signed_bundle_counts: {
        managed_rules: bundle.managed_rules.length,
        custom_rules: bundle.custom_rules.length,
      },
      activity_counts: { total: 4, allowed: 1, monitored: 1, blocked: 2 },
      source: 'extension',
      managed_rule_id: managedRule!.id,
      custom_rule_id: customRule!.id,
      application_id: blockedService!.id,
      application_disposition: 'block',
      evidence_trust: 'client_reported_policy_verified',
      screenshots: [listScreenshot, detailScreenshot].map(path => path.split('/').pop()),
      credentials_recorded: false,
    };
    writeFileSync(join(evidenceDir, 'activity-extension-report.json'), `${JSON.stringify(evidenceReport, null, 2)}\n`, {
      mode: 0o600,
    });

    expect(failures.consoleErrors).toEqual([]);
    expect(failures.pageErrors).toEqual([]);
    expect(failures.badAPIResponses).toEqual([]);
    expect(failures.badResourceResponses).toEqual([]);
  });
});
