// sw.ts — MV3 service worker: lifecycle, alarms, message router.
//
// IMPORTANT: All event listeners (webRequest, alarms, messages) must be
// registered synchronously in the top-level module scope. Chrome will NOT
// wake the SW for events whose listeners were registered asynchronously.

import { API_PATHS, BUNDLE_SYNC_INTERVAL_MIN } from '../shared/constants.js';
import { syncBundle, getCachedBundle } from './bundle-sync.js';
import { validateSensorBundle } from './bundle-policy.js';
import { clearRules, detect, isRulesReady, loadRules } from './detector.js';
import { clearEventQueue, enqueueEvent, eventQueueLength, startFlushTimer, flush } from './event-queue.js';
import {
  authenticatedFetch,
  getEnrollmentIdentity,
  isEnrolled,
} from './auth.js';
import {
  sameEnrollmentIdentity,
  toEnrollmentIdentity,
} from '../shared/enrollment-identity.js';
import { detectAccountContext } from './inventory.js';
import { humanizeTenant } from '../shared/tenant-name.js';
import { buildUsagePayload, usageRequestTarget } from './usage-payload.js';
import {
  blockActivityContext,
  blockActivityPageContext,
  blockActivitySenderURL,
} from './block-activity.js';
import { TelemetryBarrier, TelemetryBarrierError } from './telemetry-barrier.js';
import {
  effectiveCompiledRules,
  evaluateApplication,
  FULL_APPLICATION_COVERAGE_ORIGINS,
  managedRuleMatches,
  matchingCustomRuleMatches,
  orderRuntimeRuleMatches,
  resolveRuntimeRuleAction,
} from './runtime-policy.js';
import {
  ApplicationCoverageError,
  clearContentRegistration,
  installEnrollmentQuarantine,
  reconcileContentRegistration,
} from './content-registration.js';
import { clearPublishedPolicyStateBestEffort } from './published-policy-state.js';
import { publishedPolicyStatus } from './published-policy-status.js';
import { activateEnrollment } from './enrollment-activation.js';
// Importing web-request registers the webRequest listener at module scope.
import {
  setMainFrameRequestObserver,
  startWebRequestObserver,
} from './web-request.js';
import type { MainFrameRequestContext } from './web-request.js';
import type { EnrollmentIdentity } from '../shared/enrollment-identity.js';
import type {
  ApplicationDecision,
  ActivateEnrollmentRequest,
  ActivateEnrollmentResponse,
  SensorBundle,
  SensorEvent,
  SensorMessage,
  CheckVerdictResponse,
  GetApplicationDecisionResponse,
  GetStatusResponse,
  QATelemetryBarrierResponse,
  RuleOutcome,
  SyncBundleResponse,
} from '../shared/types.js';

console.log('[wcf-sensor] service worker starting');

// Access tokens are only needed by extension pages and the service worker.
chrome.storage.session.setAccessLevel({ accessLevel: 'TRUSTED_CONTEXTS' });

// ---------- lifecycle ----------

chrome.runtime.onInstalled.addListener(() => {
  chrome.alarms.create('bundle-sync', { periodInMinutes: BUNDLE_SYNC_INTERVAL_MIN });
  console.log('[wcf-sensor] installed, bundle-sync alarm set');
});

chrome.alarms.onAlarm.addListener(async (alarm) => {
  if (alarm.name === 'bundle-sync') {
    await doSync();
  }
  // Note: 'wcf-event-flush' alarm is handled in event-queue.ts
});

// Start flush timer (uses chrome.alarms, not setInterval).
startFlushTimer();

// Log that the observer is active.
startWebRequestObserver();

// Restore the last validated policy before attempting a network refresh.
const rulesInitialization = initializeRules();

// Also flush any queued events on SW startup.
flush().catch(e => console.warn('[wcf-sensor] startup flush error:', e));

// ---------- bundle sync ----------

const bundleSyncsInFlight = new Map<string, Promise<SyncBundleResponse>>();
let activePolicyIdentity: EnrollmentIdentity | null = null;
let activeBundle: SensorBundle | null = null;
let missingApplicationOrigins: string[] = [];
let pendingPolicyIdentity: EnrollmentIdentity | null = null;
let runtimeTransitionBlocked = false;
let publishedStateSupersededByActivePolicy = false;
let policyMutationTail: Promise<void> = Promise.resolve();
let enrollmentActivationTail: Promise<void> = Promise.resolve();
const telemetryBarrier = new TelemetryBarrier();
const TELEMETRY_BARRIER_TIMEOUT_MS = 30_000;
const PUBLISHED_POLICY_STATUS_KEYS = [
  'published_policy_version',
  'published_missing_application_origins',
] as const;

setMainFrameRequestObserver(request => {
  const operation = recordMainFrameApplicationDecision(request);
  telemetryBarrier.track('sensor', operation);
  void operation.catch(() => {
    console.warn('[wcf-sensor] main-frame policy evidence could not be queued');
  });
});

const ENROLLMENT_LOCAL_KEYS = [
  'event_queue', 'sensor_bundle', 'bundle_jwks', 'bundle_etag', 'bundle_app_id',
  'bundle_gateway_url', 'last_sync', 'gateway_url', 'refresh_token', 'tenant_id',
  'app_id', 'wcf_username', 'wcf_hostname', 'gateway_permission_origin',
  'application_permission_origins', ...PUBLISHED_POLICY_STATUS_KEYS,
];
const ENROLLMENT_SESSION_KEYS = ['access_token'];

async function initializeRules(): Promise<void> {
  let identity: EnrollmentIdentity | null = null;
  try {
    identity = await getEnrollmentIdentity();
    const cached = identity ? await getCachedBundle(identity) : null;
    if (cached) {
      const validated = validateSensorBundle(cached);
      if (!identity || validated.app_id !== identity.appID) {
        throw new Error('cached policy belongs to another enrollment');
      }
      await applyBundle(validated, identity);
      console.log('[wcf-sensor] restored cached policy bundle', cached.version);
    } else if (identity) {
      await enterEnrollmentQuarantine(identity);
    }
  } catch (err) {
    clearRules();
    activePolicyIdentity = null;
    activeBundle = null;
    missingApplicationOrigins = [];
    if (identity) {
      try {
        await enterEnrollmentQuarantine(identity);
      } catch (quarantineError) {
        missingApplicationOrigins = [...FULL_APPLICATION_COVERAGE_ORIGINS];
        console.warn('[wcf-sensor] enrollment quarantine unavailable:', quarantineError);
      }
    }
    console.warn('[wcf-sensor] cached policy rejected:', err);
  }
  try {
    if (await isEnrolled()) await doSync();
  } catch (err) {
    console.warn('[wcf-sensor] initial policy sync failed:', err);
  }
}

async function applyBundle(
  bundle: SensorBundle,
  identity: EnrollmentIdentity,
  options: { clearPublishedState?: boolean } = {},
): Promise<void> {
  await withPolicyMutation(async () => {
    const currentIdentity = await getEnrollmentIdentity();
    if (!sameEnrollmentIdentity(currentIdentity, identity)) {
      throw new Error('enrollment changed before policy activation');
    }
    if (pendingPolicyIdentity && !sameEnrollmentIdentity(pendingPolicyIdentity, identity)) {
      throw new Error('policy activation superseded by an enrollment change');
    }
    if (bundle.app_id !== identity.appID) {
      throw new Error('policy bundle belongs to another enrollment');
    }
    const previousBundle = activeBundle;
    const previousPolicyIdentity = activePolicyIdentity;
    const previousPendingIdentity = pendingPolicyIdentity;
    const previousTransitionBlocked = runtimeTransitionBlocked;
    const previousMissingOrigins = [...missingApplicationOrigins];
    const previousPublishedStateSuperseded = publishedStateSupersededByActivePolicy;
    const effective = effectiveCompiledRules(bundle);
    let nextMissingOrigins: string[] = [];
    // Content registration and detector state are distinct browser surfaces.
    // Keep message handling fail-closed while they and the durable presentation
    // marker cross the activation boundary.
    runtimeTransitionBlocked = true;
    try {
      const registration = await reconcileContentRegistration(bundle);
      nextMissingOrigins = registration.missingOrigins;
      loadRules(effective.regex, effective.combos, bundle.normalizer);
      if (!isRulesReady()) throw new Error('bundle did not contain any usable regex rules');
      if (options.clearPublishedState === true) {
        await clearPublishedPolicyPending(bundle.policy_version);
      }
    } catch (error) {
      try {
        await restoreActivePolicyRuntime(previousBundle, previousPolicyIdentity, identity);
        activeBundle = previousBundle;
        activePolicyIdentity = previousPolicyIdentity;
        pendingPolicyIdentity = previousPendingIdentity;
        runtimeTransitionBlocked = previousTransitionBlocked;
        missingApplicationOrigins = previousMissingOrigins;
        publishedStateSupersededByActivePolicy = previousPublishedStateSuperseded;
      } catch (rollbackError) {
        clearRules();
        activeBundle = null;
        activePolicyIdentity = null;
        pendingPolicyIdentity = identity;
        runtimeTransitionBlocked = true;
        missingApplicationOrigins = [...FULL_APPLICATION_COVERAGE_ORIGINS];
        publishedStateSupersededByActivePolicy = false;
        throw new AggregateError(
          [error, rollbackError],
          `policy activation failed and runtime rollback failed: ${
            rollbackError instanceof Error ? rollbackError.message : String(rollbackError)
          }`,
        );
      }
      throw error;
    }
    activeBundle = bundle;
    activePolicyIdentity = identity;
    pendingPolicyIdentity = null;
    missingApplicationOrigins = nextMissingOrigins;
    runtimeTransitionBlocked = false;
    if (options.clearPublishedState === true) {
      publishedStateSupersededByActivePolicy = true;
    }
  });
}

async function restoreActivePolicyRuntime(
  previousBundle: SensorBundle | null,
  previousIdentity: EnrollmentIdentity | null,
  currentIdentity: EnrollmentIdentity,
): Promise<void> {
  if (previousBundle && previousIdentity) {
    await reconcileContentRegistration(previousBundle);
    const effective = effectiveCompiledRules(previousBundle);
    loadRules(effective.regex, effective.combos, previousBundle.normalizer);
    if (!isRulesReady()) throw new Error('previous policy rules could not be restored');
    return;
  }
  clearRules();
  await installEnrollmentQuarantine(currentIdentity.gatewayURL);
}

async function withPolicyMutation<T>(operation: () => Promise<T>): Promise<T> {
  const previous = policyMutationTail;
  let release: () => void = () => undefined;
  policyMutationTail = new Promise<void>(resolve => { release = resolve; });
  await previous;
  try {
    return await operation();
  } finally {
    release();
  }
}

async function enterEnrollmentQuarantine(identity: EnrollmentIdentity): Promise<void> {
  await withPolicyMutation(async () => {
    const previouslyBlocked = runtimeTransitionBlocked;
    pendingPolicyIdentity = identity;
    runtimeTransitionBlocked = true;
    try {
      await installEnrollmentQuarantine(identity.gatewayURL);
    } catch (error) {
      pendingPolicyIdentity = null;
      runtimeTransitionBlocked = previouslyBlocked;
      throw error;
    }
  });
}

async function doSync(): Promise<SyncBundleResponse> {
  const identity = await getEnrollmentIdentity();
  if (!identity) return { ok: false, error: 'Extension is not enrolled.' };
  const key = JSON.stringify([identity.appID, identity.gatewayURL]);
  const existing = bundleSyncsInFlight.get(key);
  if (existing) return existing;
  const sync = performSync(identity).finally(() => {
    if (bundleSyncsInFlight.get(key) === sync) bundleSyncsInFlight.delete(key);
  });
  bundleSyncsInFlight.set(key, sync);
  return sync;
}

async function performSync(identity: EnrollmentIdentity): Promise<SyncBundleResponse> {
  const cacheKeys = [
    'sensor_bundle', 'bundle_jwks', 'bundle_etag', 'bundle_app_id',
    'bundle_gateway_url', 'last_sync',
  ];
  const previousCache = await chrome.storage.local.get(cacheKeys) as Record<string, unknown>;
  try {
    const bundle = await syncBundle(identity);
    if (bundle) {
      const currentIdentity = await getEnrollmentIdentity();
      if (!sameEnrollmentIdentity(currentIdentity, identity)) {
        throw new Error('enrollment changed during policy sync');
      }
      try {
        await applyBundle(bundle, identity, { clearPublishedState: true });
      } catch (error) {
        await restoreBundleCache(cacheKeys, previousCache);
        if (error instanceof ApplicationCoverageError) {
          await recordPublishedPolicyPending(bundle.policy_version, error.missingOrigins);
        }
        throw error;
      }
      console.log('[wcf-sensor] bundle synced, loaded', bundle.compiled_rules.regex.length, 'regex rules and', bundle.compiled_rules.combos.length, 'combos');
      return { ok: true };
    }
    return { ok: false, error: 'Extension is not enrolled.' };
  } catch (err) {
    console.warn('[wcf-sensor] sync error:', err);
    return { ok: false, error: err instanceof Error ? err.message : String(err) };
  }
}

async function restoreBundleCache(keys: string[], snapshot: Record<string, unknown>): Promise<void> {
  await chrome.storage.local.remove(keys);
  const existing = Object.fromEntries(Object.entries(snapshot).filter(([, value]) => value !== undefined));
  if (Object.keys(existing).length > 0) await chrome.storage.local.set(existing);
}

async function clearPublishedPolicyPending(activePolicyVersion: string): Promise<void> {
  const cleared = await clearPublishedPolicyStateBestEffort(
    keys => chrome.storage.local.remove(keys),
    [...PUBLISHED_POLICY_STATUS_KEYS],
    () => chrome.storage.local.set({
      published_policy_version: activePolicyVersion,
      published_missing_application_origins: [],
    }),
  );
  if (!cleared) console.warn('[wcf-sensor] active policy state repaired');
}

async function recordPublishedPolicyPending(
  policyVersion: string,
  missingOrigins: string[],
): Promise<void> {
  publishedStateSupersededByActivePolicy = false;
  await chrome.storage.local.set({
    published_policy_version: policyVersion,
    published_missing_application_origins: [...missingOrigins],
  });
}

async function handleEnrollmentActivation(
  request: ActivateEnrollmentRequest,
): Promise<ActivateEnrollmentResponse> {
  let identity: EnrollmentIdentity;
  try {
    identity = validateEnrollmentActivation(request);
  } catch (error) {
    return {
      ok: false,
      enrollment_saved: false,
      identity_changed: false,
      error: error instanceof Error ? error.message : 'Enrollment activation is invalid.',
    };
  }
  let previousEnrollmentIdentity: EnrollmentIdentity | null = null;
  try {
    return await withEnrollmentActivation(async () => {
      await rulesInitialization;
      previousEnrollmentIdentity = await getEnrollmentIdentity();
      const localSnapshot = await chrome.storage.local.get(
        ENROLLMENT_LOCAL_KEYS,
      ) as Record<string, unknown>;
      const sessionSnapshot = await chrome.storage.session.get(
        ENROLLMENT_SESSION_KEYS,
      ) as Record<string, unknown>;
      const previousBundle = activeBundle;
      const previousPolicyIdentity = activePolicyIdentity;
      const previousPendingIdentity = pendingPolicyIdentity;
      const previousTransitionBlocked = runtimeTransitionBlocked;
      const previousMissingOrigins = [...missingApplicationOrigins];
      const existingOwnedOrigins = Array.isArray(localSnapshot.application_permission_origins)
        ? localSnapshot.application_permission_origins.filter(
            (origin): origin is string => typeof origin === 'string',
          )
        : [];
      const ownedApplicationOrigins = [...new Set([
        ...existingOwnedOrigins,
        ...request.newly_granted_application_origins,
      ])];

      return activateEnrollment(identity, {
        currentIdentity: getEnrollmentIdentity,
        enterQuarantine: enterEnrollmentQuarantine,
        commitIdentity: async identityChanged => {
          if (identityChanged) await clearEventQueue();
          await chrome.storage.local.set({
            ...(identityChanged ? {
              event_queue: [],
              sensor_bundle: null,
              bundle_jwks: null,
              bundle_etag: '',
              bundle_app_id: '',
              bundle_gateway_url: '',
              last_sync: null,
              published_policy_version: null,
              published_missing_application_origins: [],
            } : {}),
            gateway_url: identity.gatewayURL,
            refresh_token: request.refresh_token,
            tenant_id: request.tenant_id,
            app_id: identity.appID,
            wcf_username: request.username,
            wcf_hostname: request.hostname,
            gateway_permission_origin: request.gateway_permission_origin,
            application_permission_origins: ownedApplicationOrigins,
          });
          await chrome.storage.session.set({ access_token: request.access_token });
        },
        rollbackCommit: async () => {
          await restoreStorageSnapshot(chrome.storage.local, ENROLLMENT_LOCAL_KEYS, localSnapshot);
          await restoreStorageSnapshot(chrome.storage.session, ENROLLMENT_SESSION_KEYS, sessionSnapshot);
          await withPolicyMutation(async () => {
            if (previousBundle && previousPolicyIdentity) {
              await reconcileContentRegistration(previousBundle);
            } else if (previousEnrollmentIdentity) {
              await installEnrollmentQuarantine(previousEnrollmentIdentity.gatewayURL);
            } else {
              await clearContentRegistration();
            }
            pendingPolicyIdentity = previousPendingIdentity;
            runtimeTransitionBlocked = previousTransitionBlocked;
            missingApplicationOrigins = previousMissingOrigins;
          });
        },
        deactivatePreviousPolicy: () => {
          clearRules();
          activePolicyIdentity = null;
          activeBundle = null;
          missingApplicationOrigins = [];
        },
        syncPolicy: async expectedIdentity => {
          const current = await getEnrollmentIdentity();
          if (!sameEnrollmentIdentity(current, expectedIdentity)) {
            return { ok: false, error: 'Enrollment changed before policy sync.' };
          }
          return doSync();
        },
      });
    });
  } catch (error) {
    return {
      ok: false,
      enrollment_saved: false,
      identity_changed: !sameEnrollmentIdentity(previousEnrollmentIdentity, identity),
      protection_active: runtimeTransitionBlocked,
      error: error instanceof Error ? error.message : 'Enrollment activation failed.',
    };
  }
}

function validateEnrollmentActivation(request: ActivateEnrollmentRequest): EnrollmentIdentity {
  const appID = boundedEnrollmentField(request.app_id, 'App ID', 256);
  const gatewayURL = boundedEnrollmentField(request.gateway_url, 'Gateway URL', 2_048);
  const identity = toEnrollmentIdentity(appID, gatewayURL);
  if (!identity || identity.appID !== appID || identity.gatewayURL !== gatewayURL) {
    throw new Error('Enrollment identity is invalid.');
  }
  boundedEnrollmentField(request.access_token, 'Access token', 16_384);
  boundedEnrollmentField(request.refresh_token, 'Refresh token', 16_384);
  boundedEnrollmentField(request.tenant_id, 'Tenant ID', 256);
  boundedEnrollmentField(request.username, 'Username', 512);
  boundedEnrollmentField(request.hostname, 'Hostname', 512);
  const expectedGatewayOrigin = `${identity.gatewayURL}/*`;
  if (request.gateway_permission_origin !== '' &&
      request.gateway_permission_origin !== expectedGatewayOrigin) {
    throw new Error('Gateway permission ownership is invalid.');
  }
  if (!Array.isArray(request.newly_granted_application_origins) ||
      new Set(request.newly_granted_application_origins).size !==
        request.newly_granted_application_origins.length ||
      request.newly_granted_application_origins.some(origin =>
        !(FULL_APPLICATION_COVERAGE_ORIGINS as readonly string[]).includes(origin))) {
    throw new Error('Application permission ownership is invalid.');
  }
  return identity;
}

function boundedEnrollmentField(value: unknown, label: string, maxLength: number): string {
  if (typeof value !== 'string' || value.length === 0 || value.length > maxLength ||
      value.trim() !== value || /[\u0000-\u001f\u007f]/.test(value)) {
    throw new Error(`${label} is invalid.`);
  }
  return value;
}

async function restoreStorageSnapshot(
  area: chrome.storage.StorageArea,
  keys: string[],
  snapshot: Record<string, unknown>,
): Promise<void> {
  await area.remove(keys);
  const existing = Object.fromEntries(
    Object.entries(snapshot).filter(([, value]) => value !== undefined),
  );
  if (Object.keys(existing).length > 0) await area.set(existing);
}

async function withEnrollmentActivation<T>(operation: () => Promise<T>): Promise<T> {
  const previous = enrollmentActivationTail;
  let release: () => void = () => undefined;
  enrollmentActivationTail = new Promise<void>(resolve => { release = resolve; });
  await previous;
  try {
    return await operation();
  } finally {
    release();
  }
}

// ---------- message router ----------

chrome.runtime.onMessage.addListener(
  (msg: SensorMessage, sender, sendResponse: (resp: unknown) => void) => {
    // Always send a response, even on rejection — otherwise the message port
    // closes with no reply and the content script's awaited verdict resolves to
    // undefined and throws (and, for block-critical checks, fails open).
    const operation = handleMessage(msg, sender);
    const kind = trackedTelemetryKind(msg.type);
    if (kind) telemetryBarrier.track(kind, operation, acceptedTelemetryResponse);
    operation
      .then(sendResponse)
      .catch((err) => sendResponse({ error: String(err) }));
    return true; // async response
  },
);

async function handleMessage(msg: SensorMessage, sender: chrome.runtime.MessageSender): Promise<unknown> {
  switch (msg.type) {
    case 'CHECK_VERDICT': {
      await rulesInitialization;
      const identity = await getEnrollmentIdentity();
      const enrolled = await isEnrolled();
      if (!enrolled) {
        const resp: CheckVerdictResponse = {
          verdict: { action: 'allow', matched_rules: [], redactions: [] },
        };
        return resp;
      }
      if (!isRuntimePolicyReady(identity)) return {
        verdict: { action: 'block', matched_rules: ['policy-unavailable'], redactions: [] },
      } satisfies CheckVerdictResponse;
      const bundle = activeBundle!;
      let decision: ApplicationDecision;
      try {
        decision = evaluateApplication(bundle.application_policy, msg.domain);
      } catch {
        return {
          verdict: { action: 'block', matched_rules: ['application-policy-invalid'], redactions: [] },
        } satisfies CheckVerdictResponse;
      }
      if (decision.disposition === 'block') {
        return {
          verdict: {
            action: 'block',
            matched_rules: ['application-policy'],
            redactions: [],
            rule_outcomes: [],
            application_decision: decision,
            policy_version: bundle.policy_version,
            bundle_version: bundle.bundle_version,
          },
        } satisfies CheckVerdictResponse;
      }
      const managedVerdict = detect(msg.text);
      if (managedVerdict.matched_rules.includes('normalization-unavailable')) {
        return {
          verdict: {
            action: 'block',
            matched_rules: managedVerdict.matched_rules,
            redactions: [],
            rule_outcomes: [],
            application_decision: decision,
            policy_version: bundle.policy_version,
            bundle_version: bundle.bundle_version,
          },
        } satisfies CheckVerdictResponse;
      }
      const matches = orderRuntimeRuleMatches(
        managedRuleMatches(bundle, managedVerdict.matched_rules),
        matchingCustomRuleMatches(
          bundle.custom_rules,
          msg.text,
          decision.service_id,
          bundle.assigned_role,
        ),
      );
      const outcomes = matches.map(match => match.outcome);
      const resolvedAction = resolveRuntimeRuleAction(matches);
      const matchedRules = outcomes.map(outcome => outcome.rule_id);
      const resp: CheckVerdictResponse = { verdict: {
        action: resolvedAction === 'block' ? 'block' : 'allow',
        matched_rules: matchedRules,
        redactions: managedVerdict.redactions,
        rule_outcomes: outcomes,
        application_decision: decision,
        policy_version: bundle.policy_version,
        bundle_version: bundle.bundle_version,
      } };
      return resp;
    }

    case 'GET_APPLICATION_DECISION': {
      await rulesInitialization;
      const identity = await getEnrollmentIdentity();
      if (!isRuntimePolicyReady(identity)) throw new Error('policy unavailable');
      const bundle = activeBundle!;
      const { tenant_id: gTenant } = await chrome.storage.local.get('tenant_id') as { tenant_id?: string };
      const response: GetApplicationDecisionResponse = {
        decision: evaluateApplication(bundle.application_policy, msg.domain),
        policy_version: bundle.policy_version,
        bundle_version: bundle.bundle_version,
        tenant_display_name: humanizeTenant(gTenant),
      };
      return response;
    }

    case 'REPORT_APPLICATION_DECISION': {
      const identity = await getEnrollmentIdentity();
      if (!isRuntimePolicyReady(identity)) throw new Error('policy unavailable');
      const bundle = activeBundle!;
      const decision = evaluateApplication(bundle.application_policy, msg.domain);
      const eventType = decision.disposition === 'block' ? 'block' : 'allow';
      const activityContext = decision.disposition === 'block'
        ? blockActivityContext(
            blockActivitySenderURL(sender),
            msg.domain,
            chrome.runtime.getManifest().version,
          )
        : undefined;
      await enqueuePolicyEvent(
        eventType,
        msg.domain,
        [],
        [],
        decision,
        msg.reference_id,
        activityContext,
      );
      return { ok: true };
    }

    case 'REPORT_DISCOVERY': {
      await rulesInitialization;
      const reportingIdentity = await getEnrollmentIdentity();
      if (!isRuntimePolicyReady(reportingIdentity)) {
        return { ok: false, error: 'policy unavailable' };
      }
      const acct = detectAccountContext(msg.domain);
      const { tenant_id: dTenant, wcf_device_id: dDevId } = await chrome.storage.local.get(['tenant_id', 'wcf_device_id']) as { tenant_id?: string; wcf_device_id?: string };
      await enqueueEvent({
        type: 'discovery',
        domain: msg.domain,
        timestamp: new Date().toISOString(),
        tenant: dTenant || '',
        device_id: dDevId || '',
        verdict: 'allow',
      });
      return { ok: true, account_type: acct };
    }

    case 'REPORT_BLOCK': {
      await rulesInitialization;
      if (!isRuntimePolicyReady(await getEnrollmentIdentity())) {
        return { ok: false, error: 'policy unavailable' };
      }
      const activityContext = blockActivityContext(
        blockActivitySenderURL(sender),
        msg.domain,
        chrome.runtime.getManifest().version,
      );
      await enqueuePolicyEvent(
        'block',
        msg.domain,
        msg.rule_ids ?? [],
        msg.rule_outcomes ?? [],
        undefined,
        msg.reference_id,
        activityContext,
      );
      return { ok: true };
    }

    case 'REPORT_FLAG': {
      await rulesInitialization;
      if (!isRuntimePolicyReady(await getEnrollmentIdentity())) {
        return { ok: false, error: 'policy unavailable' };
      }
      await enqueuePolicyEvent('allow', msg.domain, msg.rule_ids ?? [], msg.rule_outcomes ?? []);
      return { ok: true };
    }

    case 'REPORT_USAGE': {
      await rulesInitialization;
      if (!isRuntimePolicyReady(await getEnrollmentIdentity())) {
        return { ok: false, error: 'policy unavailable' };
      }
      const { app_id, wcf_device_id, gateway_url, wcf_username, wcf_hostname, capture_content } = await chrome.storage.local.get(['app_id', 'wcf_device_id', 'gateway_url', 'wcf_username', 'wcf_hostname', 'capture_content']) as { app_id?: string; wcf_device_id?: string; gateway_url?: string; wcf_username?: string; wcf_hostname?: string; capture_content?: boolean };
      if (!app_id || !gateway_url) return { ok: false, error: 'not enrolled' };

      const usageTarget = usageRequestTarget(msg);
      const payload = buildUsagePayload(msg, {
        appID: app_id,
        deviceID: wcf_device_id || '',
        hostname: wcf_hostname || '',
        username: wcf_username || '',
        extensionVersion: chrome.runtime.getManifest().version,
        captureContent: capture_content !== false,
        policyEvidence: runtimeUsageEvidence(usageTarget.host, msg.user_prompt),
      });

      const usageResp = await authenticatedFetch(`${gateway_url}${API_PATHS.USAGE}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      });
      if (!usageResp.ok) {
        const responseBody = await usageResp.text().catch(() => '');
        const detail = responseBody ? ` ${responseBody.slice(0, 200)}` : '';
        throw new Error(`usage POST failed: ${usageResp.status}${detail}`);
      }

      return { ok: true };
    }

    case 'GET_STATUS': {
      await rulesInitialization;
      const enrolled = await isEnrolled();
      const {
        last_sync,
        published_policy_version,
        published_missing_application_origins,
      } = await chrome.storage.local.get([
        'last_sync',
        'published_policy_version',
        'published_missing_application_origins',
      ]) as {
        last_sync?: string;
        published_policy_version?: string | null;
        published_missing_application_origins?: string[];
      };
      const identity = await getEnrollmentIdentity();
      const bundle = identity ? await getCachedBundle(identity) : null;
      const published = publishedPolicyStatus(
        activeBundle?.policy_version,
        missingApplicationOrigins,
        { published_policy_version, published_missing_application_origins },
        publishedStateSupersededByActivePolicy,
      );
      const publishedPolicyVersion = published.policyVersion;
      const missingOrigins = published.missingOrigins;
      const resp: GetStatusResponse = {
        enrolled,
        enforcement_ready: isRuntimePolicyReady(identity) &&
          missingOrigins.length === 0 &&
          publishedPolicyVersion === (activeBundle?.policy_version ?? 'none'),
        last_sync: bundle ? last_sync ?? null : null,
        version: bundle?.version ?? 'none',
        policy_version: activeBundle?.policy_version ?? 'none',
        published_policy_version: publishedPolicyVersion,
        missing_application_origins: missingOrigins,
      };
      return resp;
    }

    case 'ACTIVATE_ENROLLMENT':
      if (!isTrustedExtensionPage(sender)) {
        return {
          ok: false,
          enrollment_saved: false,
          identity_changed: false,
          error: 'Enrollment activation is only available to extension pages.',
        } satisfies ActivateEnrollmentResponse;
      }
      return handleEnrollmentActivation(msg);

    case 'SYNC_BUNDLE':
      if (!isTrustedExtensionPage(sender)) {
        return { ok: false, error: 'Policy sync is only available to extension pages.' };
      }
      return doSync();

    case 'QA_TELEMETRY_BARRIER': {
      if (!isTrustedExtensionPage(sender)) {
        return {
          ok: false,
          pending_usage_posts: -1,
          queued_sensor_events: -1,
          sensor_flushes: 0,
          error: 'Telemetry completion is only available to extension pages.',
        } satisfies QATelemetryBarrierResponse;
      }
      try {
        const result = await telemetryBarrier.waitForCompletion({
          flushSensorEvents: flush,
          queuedSensorEvents: eventQueueLength,
          timeoutMs: TELEMETRY_BARRIER_TIMEOUT_MS,
        });
        return { ok: true, ...result } satisfies QATelemetryBarrierResponse;
      } catch (error) {
        const code = error instanceof TelemetryBarrierError
          ? error.code
          : 'telemetry_barrier_failed';
        console.warn('[wcf-sensor] telemetry completion failed:', code);
        return {
          ok: false,
          pending_usage_posts: telemetryBarrier.pendingUsagePosts,
          queued_sensor_events: await eventQueueLength().catch(() => -1),
          sensor_flushes: 0,
          error: code,
        } satisfies QATelemetryBarrierResponse;
      }
    }

    case 'UNENROLL': {
      if (!isTrustedExtensionPage(sender)) {
        return { ok: false, error: 'Disconnect is only available to extension pages.' };
      }
      const cleanup = await withPolicyMutation(async () => {
        const identity = await getEnrollmentIdentity();
        const stored = await chrome.storage.local.get([
          'gateway_permission_origin', 'application_permission_origins',
        ]) as {
          gateway_permission_origin?: string;
          application_permission_origins?: string[];
        };
        const ownedGatewayOrigin = identity &&
          stored.gateway_permission_origin === `${identity.gatewayURL}/*`
          ? stored.gateway_permission_origin
          : null;
        const previousBundle = activeBundle;
        const previousTransitionBlocked = runtimeTransitionBlocked;
        runtimeTransitionBlocked = true;
        await clearContentRegistration();
        try {
          await clearEventQueue();
          await chrome.storage.session.remove('access_token');
          await chrome.storage.local.remove([
            'gateway_url', 'refresh_token', 'tenant_id', 'app_id',
            'sensor_bundle', 'bundle_jwks', 'bundle_etag', 'bundle_app_id',
            'bundle_gateway_url', 'last_sync',
            'event_queue', 'wcf_username', 'wcf_hostname', 'capture_content',
            'gateway_permission_origin', 'application_permission_origins',
            ...PUBLISHED_POLICY_STATUS_KEYS,
          ]);
        } catch (error) {
          if (previousBundle) await reconcileContentRegistration(previousBundle);
          else if (identity) await installEnrollmentQuarantine(identity.gatewayURL);
          runtimeTransitionBlocked = previousTransitionBlocked;
          throw error;
        }
        clearRules();
        activePolicyIdentity = null;
        activeBundle = null;
        pendingPolicyIdentity = null;
        missingApplicationOrigins = [];
        runtimeTransitionBlocked = false;
        return {
          ownedGatewayOrigin,
          applicationPermissionOrigins: stored.application_permission_origins ?? [],
        };
      });
      const application_permission_origins = cleanup.applicationPermissionOrigins;
      if (application_permission_origins?.length) {
        await chrome.permissions.remove({ origins: application_permission_origins }).catch(() => false);
      }
      if (cleanup.ownedGatewayOrigin) {
        try {
          await chrome.permissions.remove({ origins: [cleanup.ownedGatewayOrigin] });
        } catch (_) {}
      }
      return { ok: true };
    }

    default:
      return { error: 'unknown message type' };
  }
}

function isRuntimePolicyReady(identity: EnrollmentIdentity | null): boolean {
  return !runtimeTransitionBlocked && activeBundle !== null && isRulesReady() &&
    sameEnrollmentIdentity(activePolicyIdentity, identity);
}

function isTrustedExtensionPage(sender: chrome.runtime.MessageSender): boolean {
  if (sender.id !== chrome.runtime.id) return false;
  const source = sender.url ?? sender.origin ?? '';
  return source.startsWith(chrome.runtime.getURL(''));
}

function trackedTelemetryKind(type: SensorMessage['type']): 'usage' | 'sensor' | null {
  if (type === 'REPORT_USAGE') return 'usage';
  if (type === 'REPORT_DISCOVERY' || type === 'REPORT_APPLICATION_DECISION' ||
      type === 'REPORT_BLOCK' || type === 'REPORT_FLAG') return 'sensor';
  return null;
}

function acceptedTelemetryResponse(value: unknown): boolean {
  return typeof value === 'object' && value !== null &&
    (value as { ok?: unknown }).ok === true;
}

async function recordMainFrameApplicationDecision(request: MainFrameRequestContext): Promise<void> {
  await rulesInitialization;
  const identity = await getEnrollmentIdentity();
  if (!isRuntimePolicyReady(identity)) return;
  const observedHost = request.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  const gatewayHost = identity
    ? new URL(identity.gatewayURL).hostname.toLowerCase().replace(/^\[|\]$/g, '')
    : '';
  if (observedHost === gatewayHost || observedHost === 'localhost' ||
      observedHost === '127.0.0.1' || observedHost === '::1') return;
  const bundle = activeBundle!;
  let decision: ApplicationDecision;
  try {
    decision = evaluateApplication(bundle.application_policy, observedHost);
  } catch {
    return;
  }
  if (decision.disposition === 'allow') return;
  const activityContext = decision.disposition === 'block'
    ? blockActivityPageContext(
        request.hostname,
        request.path,
        observedHost,
        chrome.runtime.getManifest().version,
      )
    : undefined;
  await enqueuePolicyEvent(
    decision.disposition === 'block' ? 'block' : 'allow',
    observedHost,
    [],
    [],
    decision,
    undefined,
    activityContext,
  );
}

async function enqueuePolicyEvent(
  type: 'allow' | 'block',
  domain: string,
  ruleIDs: string[],
  outcomes: RuleOutcome[],
  suppliedDecision?: ApplicationDecision,
  referenceId?: string,
  activityContext?: ReturnType<typeof blockActivityContext>,
): Promise<void> {
  const { tenant_id, wcf_device_id } = await chrome.storage.local.get([
    'tenant_id', 'wcf_device_id',
  ]) as { tenant_id?: string; wcf_device_id?: string };
  const bundle = activeBundle;
  let decision = suppliedDecision;
  if (!decision && bundle) {
    try { decision = evaluateApplication(bundle.application_policy, domain); } catch { /* omit invalid evidence */ }
  }
  const event: SensorEvent = {
    // Reference ID shown to the user in the block overlay, so IT can find this
    // exact event in the activity log.
    ...(referenceId ? { id: referenceId } : {}),
    type,
    domain,
    timestamp: new Date().toISOString(),
    tenant: tenant_id || '',
    device_id: wcf_device_id || '',
    verdict: type,
    rule_ids: ruleIDs,
    rule_outcomes: outcomes,
    ...activityContext,
    ...(bundle ? {
      policy_version: bundle.policy_version,
      bundle_version: bundle.bundle_version,
      application_policy_version: bundle.application_policy.version,
      evidence_proof: bundle.evidence_proof,
    } : {}),
    ...(decision ? {
      application_id: decision.service_id,
      application_intent: decision.intent,
      application_disposition: decision.disposition,
      application_reason: decision.reason_code,
    } : {}),
  };
  await enqueueEvent(event);
}

function runtimeUsageEvidence(domain: string, text: string): {
  policyVersion: string;
  bundleVersion: string;
  matchedRules: string[];
  ruleOutcomes: RuleOutcome[];
  verdict: string;
  detection: string;
  evidenceProof: SensorBundle['evidence_proof'];
  applicationDecision: ApplicationDecision;
} | undefined {
  const bundle = activeBundle;
  if (!bundle) return undefined;
  try {
    const decision = evaluateApplication(bundle.application_policy, domain);
    if (decision.disposition === 'block') return {
      policyVersion: bundle.policy_version,
      bundleVersion: bundle.bundle_version,
      matchedRules: ['application-policy'],
      ruleOutcomes: [],
      verdict: 'block',
      detection: decision.reason_code,
      evidenceProof: bundle.evidence_proof,
      applicationDecision: decision,
    };
    const managedVerdict = detect(text);
    if (managedVerdict.matched_rules.includes('normalization-unavailable')) return {
      policyVersion: bundle.policy_version,
      bundleVersion: bundle.bundle_version,
      matchedRules: decision.disposition === 'allow' ? [] : ['application-policy'],
      ruleOutcomes: [],
      verdict: 'block',
      detection: 'normalization unavailable',
      evidenceProof: bundle.evidence_proof,
      applicationDecision: decision,
    };
    const matches = orderRuntimeRuleMatches(
      managedRuleMatches(bundle, managedVerdict.matched_rules),
      matchingCustomRuleMatches(bundle.custom_rules, text, decision.service_id, bundle.assigned_role),
    );
    const outcomes = matches.map(match => match.outcome);
    const resolvedAction = resolveRuntimeRuleAction(matches);
    const applicationRules = decision.disposition === 'allow' ? [] : ['application-policy'];
    return {
      policyVersion: bundle.policy_version,
      bundleVersion: bundle.bundle_version,
      matchedRules: [...applicationRules, ...outcomes.map(outcome => outcome.rule_id)],
      ruleOutcomes: outcomes,
      verdict: resolvedAction === 'block' ? 'block' : resolvedAction === 'monitor' ? 'monitor' :
        decision.disposition === 'monitor' ? 'monitor' : 'allow',
      detection: decision.reason_code,
      evidenceProof: bundle.evidence_proof,
      applicationDecision: decision,
    };
  } catch {
    // A validated active bundle and a normal web hostname make this path
    // unreachable in healthy operation.  Do not attach unverifiable signed
    // evidence to the best-effort usage observation if either invariant fails.
    return undefined;
  }
}
