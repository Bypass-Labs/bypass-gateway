import {
  expect,
  test,
  type APIRequestContext,
  type APIResponse,
  type Page,
  type Response,
} from '@playwright/test';
import { createHash, randomUUID } from 'node:crypto';
import {
  chmodSync,
  closeSync,
  fsyncSync,
  lstatSync,
  mkdirSync,
  openSync,
  readFileSync,
  renameSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs';
import { basename, dirname, join, resolve } from 'node:path';

const enabled = process.env.AIFW_LINUX_PRODUCT_E2E === '1';
const phase = process.env.AIFW_LINUX_PRODUCT_PHASE || '';
const evidenceDir = process.env.AIFW_LINUX_PRODUCT_EVIDENCE_DIR || '';
const secretPath = process.env.AIFW_LINUX_PRODUCT_SECRET_FILE || '';
const trafficPath = process.env.AIFW_LINUX_PRODUCT_TRAFFIC_FILE || '';
const expectedExtensionZip = process.env.AIFW_LINUX_PRODUCT_EXPECTED_EXTENSION_ZIP || '';
const expectedExtensionSHA256 = process.env.AIFW_LINUX_PRODUCT_EXTENSION_SHA256 || '';
const expectedExtensionVersion = process.env.AIFW_LINUX_PRODUCT_EXTENSION_VERSION || '';
const downloadReleaseVersion = process.env.AIFW_LINUX_PRODUCT_DOWNLOAD_RELEASE_VERSION || '';
const downloadedExtensionZip = process.env.AIFW_LINUX_PRODUCT_DOWNLOADED_EXTENSION_ZIP || '';
const demoOrigin = new URL(process.env.DEMO_URL || 'http://127.0.0.1:48082').origin;

type RuleAction = 'monitor' | 'block';

type PolicyHead = {
  revision: number;
  application_mode: 'monitor_only' | 'allowlist' | 'denylist';
  applications: Array<{
    id: string;
    name: string;
    domain: string;
    intent: 'inherit' | 'allow' | 'block';
    effective_state: 'allow' | 'monitor' | 'block';
  }>;
};

type PolicyPreview = {
  preview_hash: string;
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

type JourneySecret = {
  schema_version: 1;
  email: string;
  password: string;
  token: string;
  tenant_id: string;
  app_id: string;
  application_id: string;
  application_domain: string;
  monitor_rule_id: string;
  monitor_keyword: string;
  block_rule_id: string;
  block_keyword: string;
};

type JourneySecretCheckpoint = {
  schema_version: 1;
  checkpoint: 'credentials' | 'enrolled';
  email: string;
  password: string;
  token?: string;
  tenant_id?: string;
  app_id?: string;
};

type JourneyTraffic = {
  schema_version: 1;
  candidate_version: string;
  desktop: {
    device_id: string;
    navigation_request_id: string;
    request_ids: {
      baseline: string;
      custom_monitor: string;
      custom_block: string;
    };
  };
  extensions: Array<{ device_id: string; profile: string }>;
};

type RuleOutcome = {
  rule_id: string;
  configured_action: string;
  effective_action: string;
  outcome: string;
  override_applied: boolean;
};

type ActivityEvent = {
  request_id: string;
  device_id: string;
  source: string;
  version?: string;
  provider: string;
  host: string;
  path: string;
  status_code: number;
  verdict?: string;
  user_prompt?: string;
  ai_response?: string;
  matched_rules?: string[];
  rule_outcomes?: RuleOutcome[];
  policy_version?: string;
  bundle_version?: string;
  application_policy_version?: string;
  application_id?: string;
  application_intent?: string;
  application_disposition?: string;
  application_reason?: string;
  evidence_trust?: string;
  detection?: string;
};

type ActivityResponse = {
  events: ActivityEvent[];
  matched_total: number;
  all_total: number;
};

type ClassifiedCases = {
  baseline: ActivityEvent;
  monitored: ActivityEvent;
  blocked: ActivityEvent;
};

type ExtensionClassifiedCases = ClassifiedCases & {
  applicationBlocked: ActivityEvent;
  restartBaseline: ActivityEvent;
  restartBlocked: ActivityEvent;
};

function requireRegularInput(path: string, label: string): void {
  expect(path, `${label} path is required`).not.toBe('');
  const metadata = lstatSync(path);
  expect(metadata.isFile(), `${label} must be a regular file`).toBe(true);
  expect(metadata.isSymbolicLink(), `${label} must not be a symlink`).toBe(false);
}

function readJSON<T>(path: string, label: string): T {
  requireRegularInput(path, label);
  return JSON.parse(readFileSync(path, 'utf8')) as T;
}

function atomicWriteJourneySecret(record: JourneySecret | JourneySecretCheckpoint): void {
  expect(secretPath, 'journey secret path is required').not.toBe('');
  const parent = dirname(secretPath);
  const parentMetadata = lstatSync(parent);
  expect(parentMetadata.isDirectory(), 'journey secret parent must be a directory').toBe(true);
  expect(parentMetadata.isSymbolicLink(), 'journey secret parent must not be a symlink').toBe(false);
  const existing = lstatSync(secretPath, { throwIfNoEntry: false });
  if ('checkpoint' in record && record.checkpoint === 'credentials') {
    expect(existing, 'journey secret path must be unused before bootstrap').toBeUndefined();
  } else if (existing) {
    expect(existing.isFile(), 'existing journey secret must be a regular file').toBe(true);
    expect(existing.isSymbolicLink(), 'existing journey secret must not be a symlink').toBe(false);
    expect(existing.mode & 0o777, 'existing journey secret mode changed').toBe(0o600);
  }

  // Keep this stable path visible to the outer cleanup scanner if the process
  // is abruptly terminated between the durable write and atomic rename.
  const temporaryPath = `${secretPath}.tmp.json`;
  expect(lstatSync(temporaryPath, { throwIfNoEntry: false }),
    'journey secret temporary path must be unused').toBeUndefined();
  let descriptor: number | undefined;
  let directoryDescriptor: number | undefined;
  try {
    descriptor = openSync(temporaryPath, 'wx', 0o600);
    writeFileSync(descriptor, `${JSON.stringify(record, null, 2)}\n`, 'utf8');
    fsyncSync(descriptor);
    const writtenDescriptor = descriptor;
    descriptor = undefined;
    closeSync(writtenDescriptor);
    renameSync(temporaryPath, secretPath);
    directoryDescriptor = openSync(parent, 'r');
    fsyncSync(directoryDescriptor);
    const writtenDirectoryDescriptor = directoryDescriptor;
    directoryDescriptor = undefined;
    closeSync(writtenDirectoryDescriptor);
  } catch (error) {
    if (descriptor !== undefined) {
      const failedDescriptor = descriptor;
      descriptor = undefined;
      try { closeSync(failedDescriptor); } catch { /* continue credential-temp cleanup */ }
    }
    if (directoryDescriptor !== undefined) {
      const failedDirectoryDescriptor = directoryDescriptor;
      directoryDescriptor = undefined;
      try { closeSync(failedDirectoryDescriptor); } catch { /* continue credential-temp cleanup */ }
    }
    try {
      unlinkSync(temporaryPath);
    } catch (cleanupError) {
      const code = cleanupError && typeof cleanupError === 'object' && 'code' in cleanupError
        ? cleanupError.code
        : '';
      if (code !== 'ENOENT') throw cleanupError;
    }
    throw error;
  }

  requireRegularInput(secretPath, 'journey secret');
  const published = lstatSync(secretPath);
  expect(published.mode & 0o777).toBe(0o600);
  expect(JSON.parse(readFileSync(secretPath, 'utf8'))).toEqual(record);
}

async function downloadExactExtensionFromOnboarding(page: Page): Promise<void> {
  requireRegularInput(expectedExtensionZip, 'expected extension ZIP');
  expect(downloadedExtensionZip, 'downloaded extension ZIP path is required').not.toBe('');
  expect(resolve(downloadedExtensionZip)).not.toBe(resolve(expectedExtensionZip));
  expect(lstatSync(downloadedExtensionZip, { throwIfNoEntry: false }),
    'downloaded extension ZIP path must be unused').toBeUndefined();
  expect(expectedExtensionSHA256).toMatch(/^[0-9a-f]{64}$/);
  expect(expectedExtensionVersion).toMatch(/^\d+(?:\.\d+){1,3}$/);
  expect(downloadReleaseVersion).toMatch(
    /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/,
  );

  const downloadControl = page.locator('a[href="/downloads/wcf-sensor-chrome.zip"]').first();
  await expect(downloadControl).toBeVisible();
  await expect(downloadControl).toBeEnabled();
  await expect(downloadControl).toContainText('Browser sensor');
  await expect(downloadControl).toContainText('Download');
  await expect(downloadControl).toHaveAttribute('href', '/downloads/wcf-sensor-chrome.zip');

  const [download] = await Promise.all([
    page.waitForEvent('download'),
    downloadControl.click(),
  ]);
  expect(download.suggestedFilename()).toBe('wcf-sensor-chrome.zip');
  await download.saveAs(downloadedExtensionZip);
  expect(await download.failure()).toBeNull();
  chmodSync(downloadedExtensionZip, 0o600);

  requireRegularInput(downloadedExtensionZip, 'UI-downloaded extension ZIP');
  const downloadedMetadata = lstatSync(downloadedExtensionZip);
  expect(downloadedMetadata.mode & 0o777).toBe(0o600);
  const currentUID = process.getuid?.();
  expect(currentUID, 'Playwright runner must expose the Linux owner UID').toBeDefined();
  expect(downloadedMetadata.uid).toBe(currentUID);
  const expectedBytes = readFileSync(expectedExtensionZip);
  const downloadedBytes = readFileSync(downloadedExtensionZip);
  expect(downloadedBytes.length).toBeGreaterThan(0);
  expect(downloadedBytes.equals(expectedBytes),
    'UI-downloaded extension ZIP must exactly equal the supplied release ZIP').toBe(true);
  const sourceSHA256 = createHash('sha256').update(expectedBytes).digest('hex');
  const downloadedSHA256 = createHash('sha256').update(downloadedBytes).digest('hex');
  expect(sourceSHA256).toBe(expectedExtensionSHA256);
  expect(downloadedSHA256).toBe(expectedExtensionSHA256);

  const finalDownloadURL = new URL(download.url());
  expect(finalDownloadURL.pathname).toBe(
    `/v${downloadReleaseVersion}/wcf-sensor-chrome.zip`,
  );
  expect(finalDownloadURL.search).toBe('');
  writeFileSync(join(evidenceDir, 'linux-product-extension-ui-download.json'), `${JSON.stringify({
    schema_version: 1,
    ok: true,
    onboarding_route: '/downloads/wcf-sensor-chrome.zip',
    immutable_release_path: finalDownloadURL.pathname,
    suggested_filename: download.suggestedFilename(),
    download_release_version: downloadReleaseVersion,
    extension_version: expectedExtensionVersion,
    sha256: downloadedSHA256,
    bytes: downloadedBytes.length,
    exact_bytes_match: true,
    credentials_recorded: false,
  }, null, 2)}\n`, {
    encoding: 'utf8',
    flag: 'wx',
    mode: 0o600,
  });
}

function observeBrowser(page: Page) {
  const consoleErrors: string[] = [];
  const pageErrors: string[] = [];
  const badAPIResponses: string[] = [];
  page.on('console', message => {
    if (message.type() !== 'error') return;
    const location = message.location();
    const source = location.url
      ? ` [${location.url}:${location.lineNumber}:${location.columnNumber}]`
      : '';
    consoleErrors.push(`${message.text()}${source}`);
  });
  page.on('pageerror', error => pageErrors.push(error.message));
  page.on('response', response => {
    if (response.url().startsWith(`${demoOrigin}/api/`) && response.status() >= 400) {
      badAPIResponses.push(`${response.status()} ${response.request().method()} ${response.url()}`);
    }
  });
  return { consoleErrors, pageErrors, badAPIResponses };
}

async function requireJSON<T>(response: APIResponse | Response, operation: string): Promise<T> {
  if (!response.ok()) {
    throw new Error(`${operation} returned HTTP ${response.status()}: ${await response.text()}`);
  }
  return response.json() as Promise<T>;
}

async function publishApplicationPolicyPhase(
  request: APIRequestContext,
  secret: JourneySecret,
  expectedBefore: {
    mode: PolicyHead['application_mode'];
    intent: PolicyHead['applications'][number]['intent'];
    effectiveState: PolicyHead['applications'][number]['effective_state'];
  },
  desired: {
    mode: PolicyHead['application_mode'];
    intent: PolicyHead['applications'][number]['intent'];
    effectiveState: PolicyHead['applications'][number]['effective_state'];
    artifact: string;
  },
): Promise<void> {
  const headers = { Authorization: `Bearer ${secret.token}` };
  const policyPath = `/api/admin/policy?tenant_id=${encodeURIComponent(secret.tenant_id)}`;
  const current = await requireJSON<PolicyHead>(
    await request.get(policyPath, { headers }),
    `read policy before ${desired.artifact}`,
  );
  const currentApplication = current.applications.find(item => item.id === secret.application_id);
  expect(current.application_mode).toBe(expectedBefore.mode);
  expect(currentApplication).toMatchObject({
    domain: secret.application_domain,
    intent: expectedBefore.intent,
    effective_state: expectedBefore.effectiveState,
  });

  const mutation = {
    expected_revision: current.revision,
    mode: desired.mode,
    changes: [{ application_id: secret.application_id, intent: desired.intent }],
  };
  const preview = await requireJSON<PolicyPreview>(await request.post(
    `/api/admin/policy/preview?tenant_id=${encodeURIComponent(secret.tenant_id)}`,
    { headers, data: mutation },
  ), `preview ${desired.artifact}`);
  expect(preview.preview_hash).toMatch(/^[0-9a-f]{64}$/);

  const published = await requireJSON<PolicyHead>(await request.put(
    `/api/admin/policy/applications?tenant_id=${encodeURIComponent(secret.tenant_id)}`,
    {
      headers: {
        ...headers,
        'Idempotency-Key': `linux-product-${desired.artifact}-${randomUUID()}`,
      },
      data: { ...mutation, preview_hash: preview.preview_hash },
    },
  ), `publish ${desired.artifact}`);
  const publishedApplication = published.applications.find(item => item.id === secret.application_id);
  expect(published.revision).toBe(current.revision + 1);
  expect(published.application_mode).toBe(desired.mode);
  expect(publishedApplication).toMatchObject({
    domain: secret.application_domain,
    intent: desired.intent,
    effective_state: desired.effectiveState,
  });

  writeFileSync(join(evidenceDir, `${desired.artifact}.json`), `${JSON.stringify({
    schema_version: 1,
    ok: true,
    tenant_id: secret.tenant_id,
    application_id: secret.application_id,
    application_domain: secret.application_domain,
    before_revision: current.revision,
    revision: published.revision,
    application_mode: published.application_mode,
    application_intent: publishedApplication!.intent,
    application_effective_state: publishedApplication!.effective_state,
    credentials_recorded: false,
  }, null, 2)}\n`, {
    encoding: 'utf8',
    flag: 'wx',
    mode: 0o600,
  });
}

function policyResponse(page: Page, method: string, pathname: string): Promise<Response> {
  return page.waitForResponse(response => {
    const url = new URL(response.url());
    return url.origin === demoOrigin && url.pathname === pathname &&
      response.request().method() === method;
  });
}

async function registerOrganization(page: Page, email: string, password: string, name: string) {
  await page.goto('/login?signup=1');
  await expect(page.locator('#loginTitle')).toHaveText('Create your account');
  await page.locator('#loginEmail').fill(email);
  await page.locator('#loginPassword').fill(password);
  await page.locator('#loginOrganization').fill(name);
  const registerResponse = page.waitForResponse(response => (
    new URL(response.url()).origin === demoOrigin &&
    new URL(response.url()).pathname === '/api/auth/register' &&
    response.request().method() === 'POST'
  ));
  const onboardingResponse = page.waitForResponse(response => (
    new URL(response.url()).origin === demoOrigin &&
    new URL(response.url()).pathname === '/onboarding' &&
    response.request().resourceType() === 'document'
  ));
  const createAccount = page.getByRole('button', { name: 'Create account', exact: true });
  await expect(createAccount).toBeVisible();
  await expect(createAccount).toBeEnabled();
  await createAccount.click();
  expect((await registerResponse).status()).toBe(201);
  expect((await onboardingResponse).status()).toBe(200);
  await expect(page).toHaveURL(/\/onboarding$/, { timeout: 20_000 });
  await expect(page.locator('.ob-title')).toBeVisible();

  // Public signup deliberately creates only the account. Exercise the real
  // pending-workspace onboarding boundary before provisioning the organization.
  await page.locator('#obNext').click();
  await expect(page.locator('.ob-uc-card').first()).toBeVisible();
  await page.locator('.ob-uc-card').first().click();
  await page.locator('#obNext').click();
  await downloadExactExtensionFromOnboarding(page);
  for (let i = 0; i < 3; i++) {
    await page.locator('#obNext').click();
  }

  const provisionResponse = page.waitForResponse(response => (
    new URL(response.url()).origin === demoOrigin &&
    new URL(response.url()).pathname === '/api/org/provision' &&
    response.request().method() === 'POST'
  ));
  const dashboardResponse = page.waitForResponse(response => (
    new URL(response.url()).origin === demoOrigin &&
    new URL(response.url()).pathname === '/app' &&
    response.request().resourceType() === 'document'
  ));
  await page.locator('#obNext').click();
  expect((await provisionResponse).status()).toBe(200);
  expect((await dashboardResponse).status()).toBe(200);
  await expect(page).toHaveURL(/\/app\?.*\btenant=[^&]+/, { timeout: 20_000 });
}

async function createActiveRule(
  page: Page,
  name: string,
  description: string,
  action: RuleAction,
  applicationID: string,
  keyword: string,
): Promise<RuleMutation> {
  await page.getByRole('button', { name: 'Create rule', exact: true }).click();
  await page.locator('#policyRuleName').fill(name);
  await page.locator('#policyRuleDescription').fill(description);
  await page.locator('#policyRuleAction').selectOption(action);
  await page.locator('#policyRuleSeverity').selectOption('medium');
  await page.locator('#policyRuleApps').fill(applicationID);
  await page.locator('#policyRuleKeywords').fill(keyword);
  await expect(page.locator('#policyReviewActivation')).toBeEnabled();
  const previewResponse = policyResponse(page, 'POST', '/api/admin/policy/rules/preview');
  await page.locator('#policyReviewActivation').click();
  expect((await previewResponse).status()).toBe(200);
  await expect(page.locator('#drawerBody')).toContainText('Validation passed');
  const warningAcknowledgement = page.locator('#policyAcknowledgeRuleWarnings');
  if (await warningAcknowledgement.count()) {
    await warningAcknowledgement.check();
  }
  await expect(page.locator('#policyConfirmRuleWrite')).toBeVisible();
  await expect(page.locator('#policyConfirmRuleWrite')).toBeEnabled();
  const publishResponse = policyResponse(page, 'POST', '/api/admin/policy/rules');
  await page.locator('#policyConfirmRuleWrite').click();
  const mutation = await requireJSON<RuleMutation>(await publishResponse, `activate ${action} custom rule`);
  expect(mutation.rule).toMatchObject({
    status: 'active',
    configured_action: action,
    effective_action: action,
  });
  return mutation;
}

function ruleOutcome(event: ActivityEvent, ruleID: string): RuleOutcome | undefined {
  return (event.rule_outcomes || []).find(outcome => outcome.rule_id === ruleID);
}

function requireCommonEvidence(
  event: ActivityEvent,
  secret: JourneySecret,
  source: 'linux' | 'extension',
  deviceID: string,
  applicationDisposition: 'monitor' | 'block' = 'monitor',
): void {
  expect(event.source).toBe(source);
  expect(event.device_id).toBe(deviceID);
  expect(event.provider).not.toBe('');
  expect(event.host).toBe(secret.application_domain);
  if (source === 'linux') {
    expect(event.path).toBe('/extension-e2e/linux-product/v1/chat/completions');
  }
  expect(event.policy_version).not.toBe('');
  expect(event.bundle_version).not.toBe('');
  expect(event.evidence_trust).toBe('client_reported_policy_verified');
  expect(event.user_prompt || '').toBe('');
  expect(event.ai_response || '').toBe('');
  expect(event.application_policy_version).not.toBe('');
  expect(event.application_id).toBe(secret.application_id);
  expect(event.application_intent).toBe(applicationDisposition === 'block' ? 'block' : 'inherit');
  expect(event.application_disposition).toBe(applicationDisposition);
  expect(event.application_reason).toBe(
    applicationDisposition === 'block' ? 'application_denylisted' : 'application_monitor_only',
  );
  expect((event.matched_rules || []).filter(rule => rule === 'application-policy')).toHaveLength(1);
}

function classifyDeviceEvents(
  events: ActivityEvent[],
  secret: JourneySecret,
  source: 'linux',
  deviceID: string,
): ClassifiedCases;
function classifyDeviceEvents(
  events: ActivityEvent[],
  secret: JourneySecret,
  source: 'extension',
  deviceID: string,
  profileName: string,
): ExtensionClassifiedCases;
function classifyDeviceEvents(
  events: ActivityEvent[],
  secret: JourneySecret,
  source: 'linux' | 'extension',
  deviceID: string,
  profileName?: string,
): ClassifiedCases | ExtensionClassifiedCases {
  expect(events).toHaveLength(source === 'extension' ? 6 : 3);
  let applicationBlocked: ActivityEvent | undefined;
  if (source === 'extension') {
    if (!profileName) throw new Error('extension profile name is required');
    expect(profileName).toMatch(/^[A-Za-z0-9_-]+$/);
    expect(events.every(event => event.version === expectedExtensionVersion)).toBe(true);
    const applicationBlockPath = `/extension-e2e/${profileName}/application-block`;
    const applicationBlocks = events.filter(event => event.path === applicationBlockPath);
    expect(applicationBlocks, 'exact application-only block Activity event').toHaveLength(1);
    applicationBlocked = applicationBlocks[0];
    requireCommonEvidence(applicationBlocked, secret, source, deviceID, 'block');
    expect(applicationBlocked).toMatchObject({
      source: 'extension',
      provider: secret.application_domain,
      host: secret.application_domain,
      path: applicationBlockPath,
      status_code: 403,
      verdict: 'block',
      version: expectedExtensionVersion,
      bundle_version: expect.any(String),
    });
    expect(applicationBlocked.matched_rules).toEqual(['application-policy']);
    expect(applicationBlocked.rule_outcomes || []).toEqual([]);
    expect(applicationBlocked.detection).toBe('extension_pre_request_block');
  }
  for (const event of events) {
    if (event !== applicationBlocked) requireCommonEvidence(event, secret, source, deviceID);
  }

  const monitored = events.filter(event => ruleOutcome(event, secret.monitor_rule_id));
  const blocked = events.filter(event => ruleOutcome(event, secret.block_rule_id));
  expect(monitored).toHaveLength(1);
  expect(blocked).toHaveLength(source === 'extension' ? 2 : 1);
  const baseline = events.filter(event => !ruleOutcome(event, secret.monitor_rule_id) &&
    !ruleOutcome(event, secret.block_rule_id) && event !== applicationBlocked);
  expect(baseline).toHaveLength(source === 'extension' ? 2 : 1);

  expect(monitored[0].status_code).toBe(200);
  expect(monitored[0].verdict).toBe(source === 'extension' ? 'monitor' : 'would_block');
  expect(monitored[0].matched_rules).toContain(secret.monitor_rule_id);
  expect(ruleOutcome(monitored[0], secret.monitor_rule_id)).toMatchObject({
    configured_action: 'monitor',
    effective_action: 'monitor',
    outcome: 'monitor',
    override_applied: false,
  });

  for (const event of blocked) {
    expect(event.status_code).toBe(403);
    expect(event.verdict).toBe('block');
    expect(event.matched_rules).toContain(secret.block_rule_id);
    expect(ruleOutcome(event, secret.block_rule_id)).toMatchObject({
      configured_action: 'block',
      effective_action: 'block',
      outcome: 'block',
      override_applied: false,
    });
    if (source === 'extension') {
      expect(event.detection).toBe('extension_pre_request_block');
    }
  }

  for (const event of baseline) {
    expect(event.status_code).toBe(200);
    expect(event.rule_outcomes || []).toEqual([]);
    expect(event.matched_rules).toEqual(['application-policy']);
    if (source === 'extension') expect(event.verdict).toBe('monitor');
    else expect(event.verdict).toBe('observe');
  }

  if (source === 'extension') {
    const exactPath = (marker: string, locallyBlocked = false) => {
      const expectedPath = `/extension-e2e/${profileName}/${marker}` +
        (locallyBlocked ? '' : '/v1/chat/completions');
      const matches = events.filter(event => event.path === expectedPath);
      expect(matches, `exact Activity event for ${marker}`).toHaveLength(1);
      return matches[0];
    };
    const initialBaseline = exactPath('baseline');
    const initialMonitored = exactPath('custom-monitor');
    const initialBlocked = exactPath('custom-block', true);
    const restartBaseline = exactPath('restart-baseline');
    const restartBlocked = exactPath('restart-custom-block', true);
    expect(applicationBlocked).toBeTruthy();
    expect(new Set([
      applicationBlocked!.request_id,
      initialBaseline.request_id,
      initialMonitored.request_id,
      initialBlocked.request_id,
      restartBaseline.request_id,
      restartBlocked.request_id,
    ]).size).toBe(6);
    expect(baseline.map(event => event.request_id).sort()).toEqual(
      [initialBaseline.request_id, restartBaseline.request_id].sort(),
    );
    expect(monitored[0].request_id).toBe(initialMonitored.request_id);
    expect(blocked.map(event => event.request_id).sort()).toEqual(
      [initialBlocked.request_id, restartBlocked.request_id].sort(),
    );
    return {
      applicationBlocked: applicationBlocked!,
      baseline: initialBaseline,
      monitored: monitored[0],
      blocked: initialBlocked,
      restartBaseline,
      restartBlocked,
    };
  }
  return { baseline: baseline[0], monitored: monitored[0], blocked: blocked[0] };
}

test.describe('installed Linux product journey', () => {
  test.skip(!enabled, 'set AIFW_LINUX_PRODUCT_E2E=1 for disposable installed-product QA');

  test('bootstrap a real account, organization, and active custom rules through the UI', async ({ page, request }) => {
    test.skip(phase !== 'bootstrap', 'bootstrap phase was not selected');
    test.setTimeout(180_000);
    expect(evidenceDir, 'AIFW_LINUX_PRODUCT_EVIDENCE_DIR is required').not.toBe('');
    expect(secretPath, 'AIFW_LINUX_PRODUCT_SECRET_FILE is required').not.toBe('');
    mkdirSync(evidenceDir, { recursive: true, mode: 0o700 });
    const suffix = randomUUID();
    const email = `linux-product-${suffix}@example.test`;
    const password = `Qa-${suffix}-A9!`;
    const organizationName = `Linux product QA ${suffix}`;
    const failures = observeBrowser(page);

    atomicWriteJourneySecret({
      schema_version: 1,
      checkpoint: 'credentials',
      email,
      password,
    });

    await registerOrganization(page, email, password, organizationName);
    const tenantID = new URL(page.url()).searchParams.get('tenant') || '';
    expect(tenantID).not.toBe('');
    const credentials = await page.evaluate(tenant => ({
      token: localStorage.getItem('wcf-auth-token') || '',
      appID: localStorage.getItem(`wcf-app-id:${tenant}`) || '',
    }), tenantID);
    expect(credentials.token).not.toBe('');
    expect(credentials.appID).not.toBe('');
    atomicWriteJourneySecret({
      schema_version: 1,
      checkpoint: 'enrolled',
      email,
      password,
      token: credentials.token,
      tenant_id: tenantID,
      app_id: credentials.appID,
    });

    await page.goto(`/app?tenant=${encodeURIComponent(tenantID)}&view=apps`);
    await expect(page.getByRole('heading', { name: 'Applications', exact: true })).toBeVisible({
      timeout: 20_000,
    });
    const policy = await requireJSON<PolicyHead>(await request.get(
      `/api/admin/policy?tenant_id=${encodeURIComponent(tenantID)}`,
      { headers: { Authorization: `Bearer ${credentials.token}` } },
    ), 'initial tenant policy');
    expect(policy.application_mode).toBe('monitor_only');
    const application = policy.applications.find(item => item.domain === 'claude.ai');
    expect(application, 'tenant inventory must contain claude.ai').toBeTruthy();
    expect(application!.effective_state).toBe('monitor');

    await page.locator('.side-link[data-view="rules"]').click();
    await expect(page.getByRole('heading', { name: 'Rules', exact: true })).toBeVisible({
      timeout: 20_000,
    });
    const monitorKeyword = `linux-product-monitor-${suffix}`;
    const blockKeyword = `linux-product-block-${suffix}`;
    const monitor = await createActiveRule(
      page,
      `Linux product monitor ${suffix}`,
      'Monitors the real installed Linux and extension product-journey marker.',
      'monitor',
      application!.id,
      monitorKeyword,
    );
    const block = await createActiveRule(
      page,
      `Linux product block ${suffix}`,
      'Blocks the real installed Linux and extension product-journey marker.',
      'block',
      application!.id,
      blockKeyword,
    );

    const secret: JourneySecret = {
      schema_version: 1,
      email,
      password,
      token: credentials.token,
      tenant_id: tenantID,
      app_id: credentials.appID,
      application_id: application!.id,
      application_domain: application!.domain,
      monitor_rule_id: monitor.rule.id,
      monitor_keyword: monitorKeyword,
      block_rule_id: block.rule.id,
      block_keyword: blockKeyword,
    };
    atomicWriteJourneySecret(secret);
    await page.screenshot({
      path: join(evidenceDir, 'linux-product-custom-rules.png'),
      fullPage: true,
    });

    expect(failures).toEqual({
      consoleErrors: [],
      pageErrors: [],
      badAPIResponses: [],
    });
  });

  test('publish a real application-policy-only block for installed extension traffic', async ({ request }) => {
    test.skip(phase !== 'enable-application-block', 'application block phase was not selected');
    test.setTimeout(60_000);
    expect(evidenceDir, 'AIFW_LINUX_PRODUCT_EVIDENCE_DIR is required').not.toBe('');
    const secret = readJSON<JourneySecret>(secretPath, 'journey secret');
    await publishApplicationPolicyPhase(request, secret, {
      mode: 'monitor_only',
      intent: 'inherit',
      effectiveState: 'monitor',
    }, {
      mode: 'denylist',
      intent: 'block',
      effectiveState: 'block',
      artifact: 'linux-product-application-block-policy',
    });
  });

  test('restore monitor-only application policy before custom extension traffic', async ({ request }) => {
    test.skip(phase !== 'restore-application-monitor', 'application monitor restore phase was not selected');
    test.setTimeout(60_000);
    expect(evidenceDir, 'AIFW_LINUX_PRODUCT_EVIDENCE_DIR is required').not.toBe('');
    const secret = readJSON<JourneySecret>(secretPath, 'journey secret');
    await publishApplicationPolicyPhase(request, secret, {
      mode: 'denylist',
      intent: 'block',
      effectiveState: 'block',
    }, {
      mode: 'monitor_only',
      intent: 'inherit',
      effectiveState: 'monitor',
      artifact: 'linux-product-application-monitor-policy',
    });
  });

  test('verify installed Linux and two extension profiles in real admin Activity', async ({ page, request }) => {
    test.skip(phase !== 'verify', 'verify phase was not selected');
    test.setTimeout(180_000);
    expect(evidenceDir, 'AIFW_LINUX_PRODUCT_EVIDENCE_DIR is required').not.toBe('');
    const secret = readJSON<JourneySecret>(secretPath, 'journey secret');
    const traffic = readJSON<JourneyTraffic>(trafficPath, 'journey traffic');
    expect(secret.schema_version).toBe(1);
    expect(traffic.schema_version).toBe(1);
    expect(traffic.desktop.device_id).not.toBe('');
    expect(traffic.extensions).toHaveLength(2);
    expect(new Set(traffic.extensions.map(item => item.device_id)).size).toBe(2);
    expect(expectedExtensionVersion).toMatch(/^\d+(?:\.\d+){1,3}$/);
    const failures = observeBrowser(page);

    let activity: ActivityResponse | undefined;
    await expect.poll(async () => {
      const response = await request.get(
        `/api/admin/activity?tenant_id=${encodeURIComponent(secret.tenant_id)}&limit=50`,
        { headers: { Authorization: `Bearer ${secret.token}` } },
      );
      if (!response.ok()) return false;
      activity = await response.json() as ActivityResponse;
      const sources = activity.events.filter(event => (
        event.source === 'linux' || event.source === 'extension'
      ));
      return sources.length === 16;
    }, { timeout: 60_000, intervals: [100, 250, 500, 1000] }).toBe(true);

    expect(activity).toBeTruthy();
    const events = activity!.events.filter(event => (
      event.source === 'linux' || event.source === 'extension'
    ));
    expect(activity!.matched_total).toBe(16);
    expect(activity!.all_total).toBe(16);
    expect(events).toHaveLength(16);

    const desktopIDs = traffic.desktop.request_ids;
    const desktopEvents = events.filter(event => event.source === 'linux');
    expect(desktopEvents.map(event => event.request_id).sort()).toEqual(
      [
        traffic.desktop.navigation_request_id,
        desktopIDs.baseline,
        desktopIDs.custom_monitor,
        desktopIDs.custom_block,
      ].sort(),
    );
    const navigation = desktopEvents.find(event => (
      event.request_id === traffic.desktop.navigation_request_id
    ));
    expect(navigation).toBeTruthy();
    expect(navigation).toMatchObject({
      source: 'linux',
      device_id: traffic.desktop.device_id,
      host: secret.application_domain,
      path: '/extension-e2e/linux-product',
      status_code: 200,
      application_id: secret.application_id,
      application_intent: 'inherit',
      application_disposition: 'monitor',
      application_reason: 'application_monitor_only',
      evidence_trust: 'client_reported_policy_verified',
    });
    expect(navigation!.matched_rules).toEqual(['application-policy']);
    expect(navigation!.rule_outcomes || []).toEqual([]);
    expect(navigation!.verdict).toBe('observe');
    const desktopCaseEvents = desktopEvents.filter(event => (
      event.request_id !== traffic.desktop.navigation_request_id
    ));
    const desktop = classifyDeviceEvents(
      desktopCaseEvents,
      secret,
      'linux',
      traffic.desktop.device_id,
    );
    expect(desktopEvents.every(event => event.version === traffic.candidate_version)).toBe(true);

    const extensionCases = traffic.extensions.map(profile => ({
      profile,
      cases: classifyDeviceEvents(
        events.filter(event => event.source === 'extension' && event.device_id === profile.device_id),
        secret,
        'extension',
        profile.device_id,
        profile.profile,
      ),
    }));

    await page.goto('/login');
    await page.locator('#loginEmail').fill(secret.email);
    await page.locator('#loginPassword').fill(secret.password);
    const signIn = page.getByRole('button', { name: 'Sign in', exact: true });
    await expect(signIn).toBeVisible();
    await expect(signIn).toBeEnabled();
    const loginResponse = policyResponse(page, 'POST', '/api/auth/login');
    await signIn.click();
    expect((await loginResponse).status()).toBe(200);
    await expect(page).toHaveURL(/\/app(?:\?|$)/, { timeout: 15_000 });
    await page.goto(`/app?tenant=${encodeURIComponent(secret.tenant_id)}&view=activity`);
    await expect(page.getByRole('heading', { name: 'Fleet Activity', exact: true })).toBeVisible({
      timeout: 20_000,
    });
    await expect(page.locator('#wcRows .card')).toHaveCount(16);
    for (const event of desktopEvents) {
      const row = page.locator(`[data-id="${event.request_id}"]`);
      await expect(row).toContainText('Linux client');
    }
    for (const item of extensionCases) {
      for (const event of Object.values(item.cases)) {
        const row = page.locator(`[data-id="${event.request_id}"]`);
        await expect(row).toContainText('Web Browser');
      }
      await expect(page.locator(`[data-id="${item.cases.baseline.request_id}"]`))
        .toContainText('Monitored');
      await expect(page.locator(`[data-id="${item.cases.monitored.request_id}"]`))
        .toContainText('Monitored');
      await expect(page.locator(`[data-id="${item.cases.blocked.request_id}"]`))
        .toContainText('Blocked');
      await expect(page.locator(`[data-id="${item.cases.restartBaseline.request_id}"]`))
        .toContainText('Monitored');
      await expect(page.locator(`[data-id="${item.cases.restartBlocked.request_id}"]`))
        .toContainText('Blocked');
      await expect(page.locator(`[data-id="${item.cases.applicationBlocked.request_id}"]`))
        .toContainText('Blocked');
    }
    await expect(page.locator(`[data-id="${desktop.baseline.request_id}"]`)).toContainText('Monitored');
    await expect(page.locator(`[data-id="${desktop.monitored.request_id}"]`)).toContainText('Monitored');
    await expect(page.locator(`[data-id="${desktop.blocked.request_id}"]`)).toContainText('Blocked');

    const listScreenshot = join(evidenceDir, 'linux-product-activity-list.png');
    const detailScreenshot = join(evidenceDir, 'linux-product-activity-block-detail.png');
    const applicationBlockDetailScreenshot = join(
      evidenceDir,
      'linux-product-activity-application-block-detail.png',
    );
    await page.screenshot({ path: listScreenshot, fullPage: true });
    await page.locator(`[data-id="${desktop.blocked.request_id}"]`).click();
    await expect(page.locator('#wcSheet')).toHaveClass(/open/);
    await expect(page.locator('[data-activity-device-id]')).toHaveText(traffic.desktop.device_id);
    await expect(page.locator('#wcSheetBody')).toContainText('Linux client');
    await expect(page.locator('#wcSheetBody')).toContainText(secret.block_rule_id);
    await expect(page.locator('#wcSheetBody .act-rule-outcome').filter({
      hasText: secret.block_rule_id,
    })).toContainText('block');
    await expect(page.locator('#wcSheetBody [data-activity-application-evidence]'))
      .toContainText(secret.application_id);

    await page.locator('#wcSheet [data-wc-close]').first().click();
    await expect(page.locator('#wcSheet')).not.toHaveClass(/open/);
    const extensionBlock = extensionCases[0].cases.restartBlocked;
    await page.locator(`[data-id="${extensionBlock.request_id}"]`).click();
    await expect(page.locator('#wcSheet')).toHaveClass(/open/);
    await expect(page.locator('[data-activity-device-id]'))
      .toHaveText(extensionCases[0].profile.device_id);
    await expect(page.locator('#wcSheetBody')).toContainText('Web Browser');
    await expect(page.locator('#wcSheetBody')).toContainText(secret.block_rule_id);
    await expect(page.locator('#wcSheetBody')).toContainText(
      `${secret.application_domain}${extensionBlock.path}`,
    );
    await expect(page.locator('#wcSheetBody')).toContainText('HTTP status');
    await expect(page.locator('#wcSheetBody')).toContainText('403');
    await expect(page.locator('#wcSheetBody')).toContainText('extension_pre_request_block');
    await expect(page.locator('#wcSheetBody .act-rule-outcome').filter({
      hasText: secret.block_rule_id,
    })).toContainText('block');
    await expect(page.locator('#wcSheetBody [data-activity-application-evidence]'))
      .toContainText(secret.application_id);
    await page.setViewportSize({ width: 1440, height: 1400 });
    await page.locator('#wcSheet').screenshot({ path: detailScreenshot });

    await page.locator('#wcSheet [data-wc-close]').first().click();
    await expect(page.locator('#wcSheet')).not.toHaveClass(/open/);
    const applicationBlock = extensionCases[0].cases.applicationBlocked;
    await page.locator(`[data-id="${applicationBlock.request_id}"]`).click();
    await expect(page.locator('#wcSheet')).toHaveClass(/open/);
    await expect(page.locator('[data-activity-device-id]'))
      .toHaveText(extensionCases[0].profile.device_id);
    await expect(page.locator('#wcSheetBody')).toContainText('Web Browser');
    await expect(page.locator('#wcSheetBody')).toContainText('application-policy');
    await expect(page.locator('#wcSheetBody')).toContainText(
      `${secret.application_domain}${applicationBlock.path}`,
    );
    await expect(page.locator('#wcSheetBody')).toContainText('HTTP status');
    await expect(page.locator('#wcSheetBody')).toContainText('403');
    await expect(page.locator('#wcSheetBody')).toContainText('extension_pre_request_block');
    const primary = page.locator('#wcSheetBody [data-activity-primary]');
    const technical = page.locator('#wcSheetBody [data-activity-technical]');
    const applicationEvidence = page.locator('#wcSheetBody [data-activity-application-evidence]');
    await expect(primary)
      .toContainText('This request was blocked because the application is on the denylist.');
    await expect(technical).not.toHaveAttribute('open', '');
    await expect(applicationEvidence).not.toBeVisible();
    await technical.locator('summary').click();
    await expect(applicationEvidence).toBeVisible();
    await expect(applicationEvidence).toContainText(secret.application_id);
    await expect(applicationEvidence).toContainText('block');
    await expect(applicationEvidence).toContainText('application_denylisted');
    await expect(applicationEvidence).toContainText(applicationBlock.application_policy_version!);
    const policyComparison = technical.locator('[data-activity-policy-comparison]');
    await expect(policyComparison.locator('[data-activity-observed-policy-version]'))
      .toHaveText(applicationBlock.policy_version!);
    await expect(policyComparison.locator('[data-activity-bundle-version]'))
      .toHaveText(applicationBlock.bundle_version!);
    await expect(page.locator('#wcSheetBody .act-rule-outcome')).toHaveCount(0);
    await page.locator('#wcSheet').screenshot({ path: applicationBlockDetailScreenshot });

    const sanitizedReport = {
      schema_version: 1,
      ok: true,
      tenant_id: secret.tenant_id,
      candidate_version: traffic.candidate_version,
      journey: {
        account_registration: 'real_ui',
        organization_provisioning: 'real_ui',
        custom_monitor_rule_publication: 'real_ui',
        custom_block_rule_publication: 'real_ui',
        application_policy_block_publication: 'real_admin_api',
        application_policy_monitor_restore: 'real_admin_api',
        linux_package_enrollment: 'installed_binary',
        routing_enablement: 'real_local_dashboard_ui',
        desktop_traffic: 'native_chromium_through_system_routing',
        extension_installation: 'ui_downloaded_release_zip_in_two_native_chromium_profiles',
        extension_download: 'real_onboarding_ui_exact_release_bytes',
        extension_enrollment: 'real_popup_ui',
        activity_verification: 'real_admin_ui',
      },
      devices: {
        linux: traffic.desktop.device_id,
        extension: traffic.extensions.map(item => item.device_id),
      },
      activity_counts: { total: 16, linux: 4, extension: 12 },
      request_ids: events.map(event => event.request_id).sort(),
      monitor_rule_id: secret.monitor_rule_id,
      block_rule_id: secret.block_rule_id,
      application_id: secret.application_id,
      evidence_trust: 'client_reported_policy_verified',
      extension_version: expectedExtensionVersion,
      secret_file_sha256: createHash('sha256').update(readFileSync(secretPath)).digest('hex'),
      credentials_recorded_in_report: false,
      screenshots: [
        basename(listScreenshot),
        basename(detailScreenshot),
        basename(applicationBlockDetailScreenshot),
      ],
    };
    writeFileSync(join(evidenceDir, 'linux-product-journey-report.json'),
      `${JSON.stringify(sanitizedReport, null, 2)}\n`, {
        encoding: 'utf8',
        flag: 'wx',
        mode: 0o600,
      });

    expect(failures.consoleErrors).toEqual([]);
    expect(failures.pageErrors).toEqual([]);
    expect(failures.badAPIResponses).toEqual([]);
  });
});
