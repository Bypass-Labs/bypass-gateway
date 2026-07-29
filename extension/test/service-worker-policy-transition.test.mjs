import assert from 'node:assert/strict';
import { Buffer } from 'node:buffer';
import { webcrypto } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import test from 'node:test';
import { build } from 'esbuild';
import { withRuntimePolicy } from './policy-fixture.mjs';

if (typeof globalThis.crypto === 'undefined') {
  Object.defineProperty(globalThis, 'crypto', { value: webcrypto, configurable: true });
}

const identity = {
  appID: 'app-current',
  gatewayURL: 'https://gateway.example',
};
const oldBundle = runtimeBundle('old', '1');
const newBundle = runtimeBundle('new', '2');

function runtimeBundle(name, revision) {
  const hex = revision.repeat(32);
  return withRuntimePolicy({
    app_id: identity.appID,
    version: `v-${name}`,
    rules: 'eA==',
    compiled_rules: {
      regex: [{
        id: `rule-${name}`,
        pattern: `${name} secret`,
        severity: 'high',
        action: 'block',
      }],
      combos: [],
    },
    roles: [],
    normalizer: { lowercase: true, confusables: { '\u0410': 'A' } },
  }, {
    policy_version: `pv_${revision}_${hex.slice(0, 16)}`,
    bundle_version: `sb_${hex}`,
    application_policy: {
      version: `pv_${revision}_${hex.slice(0, 16)}.apps_${hex.slice(0, 12)}`,
      mode: 'denylist',
      services: [{
        id: 'chatgpt',
        domain: 'chatgpt.com',
        aliases: [],
        dependencies: [],
        intent: 'inherit',
      }],
    },
  });
}

function storageArea(initial = {}) {
  const values = structuredClone(initial);
  return {
    values,
    failPublishedRemove: false,
    failPublishedRepair: false,
    async get(keys) {
      if (keys === null || keys === undefined) return structuredClone(values);
      const names = Array.isArray(keys) ? keys : [keys];
      return Object.fromEntries(names.map(key => [key, structuredClone(values[key])]));
    },
    async set(update) {
      if (this.failPublishedRepair &&
          Object.hasOwn(update, 'published_policy_version') &&
          !Object.hasOwn(update, 'sensor_bundle')) {
        throw new Error('published state repair unavailable');
      }
      Object.assign(values, structuredClone(update));
    },
    async remove(keys) {
      const names = Array.isArray(keys) ? keys : [keys];
      if (this.failPublishedRemove &&
          names.includes('published_policy_version') &&
          names.includes('published_missing_application_origins')) {
        throw new Error('published state removal unavailable');
      }
      for (const key of names) delete values[key];
    },
    async clear() {
      for (const key of Object.keys(values)) delete values[key];
    },
    setAccessLevel() {},
  };
}

function chromeRuntime(local, session) {
  const messageListeners = [];
  return {
    messageListeners,
    chrome: {
      storage: { local, session },
      runtime: {
        id: 'extension-id',
        onInstalled: { addListener() {} },
        onMessage: {
          addListener(listener) {
            messageListeners.push(listener);
          },
        },
        getManifest: () => ({ version: '0.1.0' }),
        getURL: path => `chrome-extension://extension-id/${path}`,
      },
      alarms: {
        create() {},
        onAlarm: { addListener() {} },
      },
      permissions: {
        async remove() {
          return true;
        },
      },
    },
  };
}

function serviceWorkerPlugin() {
  const modules = {
    './bundle-sync.js': `
      export async function getCachedBundle() {
        return structuredClone(globalThis.__wcfHarness.local.values.sensor_bundle ?? null);
      }
      export async function syncBundle() {
        const harness = globalThis.__wcfHarness;
        if (harness.syncError) throw new Error(harness.syncError);
        const bundle = structuredClone(harness.nextBundle);
        if (!bundle) return null;
        await harness.local.set({
          sensor_bundle: bundle,
          bundle_jwks: { keys: [] },
          bundle_etag: '"new"',
          bundle_app_id: harness.identity.appID,
          bundle_gateway_url: harness.identity.gatewayURL,
          last_sync: '2026-07-29T00:00:00Z',
        });
        return bundle;
      }
    `,
    './content-registration.js': `
      export class ApplicationCoverageError extends Error {
        constructor(missingOrigins) {
          super('application coverage unavailable');
          this.missingOrigins = missingOrigins;
        }
      }
      export async function reconcileContentRegistration(bundle) {
        globalThis.__wcfHarness.registeredPolicyVersion = bundle.policy_version;
        return { permittedOrigins: [], missingOrigins: [], dynamicMatches: [] };
      }
      export async function installEnrollmentQuarantine() {
        globalThis.__wcfHarness.registeredPolicyVersion = 'quarantine';
      }
      export async function clearContentRegistration() {
        globalThis.__wcfHarness.registeredPolicyVersion = null;
      }
    `,
    './event-queue.js': `
      export async function clearEventQueue() {}
      export async function enqueueEvent() {}
      export async function eventQueueLength() { return 0; }
      export function startFlushTimer() {}
      export async function flush() {}
    `,
    './web-request.js': `
      export function setMainFrameRequestObserver(observer) {
        globalThis.__wcfHarness.mainFrameObserver = observer;
      }
      export function startWebRequestObserver() {}
    `,
  };
  return {
    name: 'service-worker-test-runtime',
    setup(build) {
      build.onResolve({ filter: /^\.\/(bundle-sync|content-registration|event-queue|web-request)\.js$/ },
        args => ({ path: args.path, namespace: 'service-worker-test-runtime' }));
      build.onLoad({ filter: /.*/, namespace: 'service-worker-test-runtime' },
        args => ({ contents: modules[args.path], loader: 'js' }));
    },
  };
}

async function startWorker(local, { nextBundle = null, syncError = '' } = {}) {
  const session = storageArea({ access_token: 'access-token' });
  const runtime = chromeRuntime(local, session);
  const harness = {
    local,
    identity,
    nextBundle,
    syncError,
    registeredPolicyVersion: null,
  };
  globalThis.chrome = runtime.chrome;
  globalThis.__wcfHarness = harness;
  const result = await build({
    entryPoints: [fileURLToPath(new URL('../src/background/sw.ts', import.meta.url))],
    bundle: true,
    format: 'esm',
    platform: 'browser',
    write: false,
    plugins: [serviceWorkerPlugin()],
  });
  const unique = `${result.outputFiles[0].text}\n// fresh worker ${crypto.randomUUID()}`;
  await import(`data:text/javascript;base64,${Buffer.from(unique).toString('base64')}`);
  assert.equal(runtime.messageListeners.length, 1);
  return { ...runtime, harness };
}

async function send(runtime, message) {
  const sender = {
    id: 'extension-id',
    url: 'chrome-extension://extension-id/dist/popup/popup.html',
  };
  return new Promise((resolve, reject) => {
    const timeout = setTimeout(() => reject(new Error(`message timed out: ${message.type}`)), 5_000);
    const keepAlive = runtime.messageListeners[0](message, sender, response => {
      clearTimeout(timeout);
      resolve(response);
    });
    assert.equal(keepAlive, true);
  });
}

test('actual REPORT_USAGE derives allow/inherit evidence from the active policy', async t => {
  const originalFetch = globalThis.fetch;
  let posted;
  globalThis.fetch = async (url, init) => {
    posted = {
      url,
      headers: Object.fromEntries(new Headers(init.headers)),
      body: JSON.parse(init.body),
    };
    return Response.json({ ok: true });
  };
  t.after(() => {
    globalThis.fetch = originalFetch;
  });
  const local = storageArea({
    app_id: identity.appID,
    gateway_url: identity.gatewayURL,
    wcf_device_id: 'device-123',
    wcf_username: 'user@example.com',
    wcf_hostname: 'browser-extension',
    sensor_bundle: oldBundle,
    bundle_jwks: { keys: [] },
    bundle_etag: '"old"',
    bundle_app_id: identity.appID,
    bundle_gateway_url: identity.gatewayURL,
    last_sync: '2026-07-28T00:00:00Z',
    published_policy_version: oldBundle.policy_version,
    published_missing_application_origins: [],
  });
  const worker = await startWorker(local);
  assert.deepEqual(await send(worker, {
    type: 'REPORT_USAGE',
    domain: 'chatgpt.com',
    url: 'https://chatgpt.com/backend-api/conversation',
    model: 'gpt-test',
    user_prompt: 'ordinary customer request',
    ai_response: 'ordinary response',
    input_tokens: 3,
    output_tokens: 5,
    status_code: 200,
    duration_ms: 17,
    streaming: false,
  }), { ok: true });

  assert.equal(posted.url, 'https://gateway.example/api/client/usage');
  assert.equal(posted.headers.authorization, 'Bearer access-token');
  assert.equal(posted.body.policy_version, oldBundle.policy_version);
  assert.equal(posted.body.bundle_version, oldBundle.bundle_version);
  assert.deepEqual(posted.body.evidence_proof, oldBundle.evidence_proof);
  assert.equal(posted.body.verdict, 'allow');
  assert.deepEqual(posted.body.matched_rules, []);
  assert.deepEqual(posted.body.rule_outcomes, []);
  assert.equal(posted.body.application_policy_version, oldBundle.application_policy.version);
  assert.equal(posted.body.application_id, 'chatgpt');
  assert.equal(posted.body.application_intent, 'inherit');
  assert.equal(posted.body.application_disposition, 'allow');
  assert.equal(posted.body.application_reason, 'application_not_denylisted');
});

test('double storage failure rolls the actual worker back and an offline restart restores the same policy', async t => {
  const originalWarn = console.warn;
  const warnings = [];
  console.warn = (...args) => warnings.push(args);
  t.after(() => {
    console.warn = originalWarn;
  });
  const local = storageArea({
    app_id: identity.appID,
    gateway_url: identity.gatewayURL,
    sensor_bundle: oldBundle,
    bundle_jwks: { keys: [] },
    bundle_etag: '"old"',
    bundle_app_id: identity.appID,
    bundle_gateway_url: identity.gatewayURL,
    last_sync: '2026-07-28T00:00:00Z',
    published_policy_version: oldBundle.policy_version,
    published_missing_application_origins: [],
  });
  const firstWorker = await startWorker(local, { nextBundle: newBundle });
  assert.equal((await send(firstWorker, { type: 'GET_STATUS' })).policy_version,
    oldBundle.policy_version);

  local.values.refresh_token = 'refresh-token';
  local.failPublishedRemove = true;
  local.failPublishedRepair = true;
  const sync = await send(firstWorker, { type: 'SYNC_BUNDLE' });
  assert.deepEqual(sync, { ok: false, error: 'published state repair unavailable' });

  const oldVerdict = await send(firstWorker, {
    type: 'CHECK_VERDICT',
    domain: 'chatgpt.com',
    text: 'old secret',
  });
  const newVerdict = await send(firstWorker, {
    type: 'CHECK_VERDICT',
    domain: 'chatgpt.com',
    text: 'new secret',
  });
  assert.equal(oldVerdict.verdict.action, 'block');
  assert.deepEqual(oldVerdict.verdict.matched_rules, ['rule-old']);
  assert.equal(newVerdict.verdict.action, 'allow');
  assert.equal(firstWorker.harness.registeredPolicyVersion, oldBundle.policy_version);
  assert.equal(local.values.sensor_bundle.policy_version, oldBundle.policy_version);
  assert.equal(local.values.bundle_etag, '"old"');
  assert.deepEqual(await send(firstWorker, { type: 'GET_STATUS' }), {
    enrolled: true,
    enforcement_ready: true,
    last_sync: '2026-07-28T00:00:00Z',
    version: oldBundle.version,
    policy_version: oldBundle.policy_version,
    published_policy_version: oldBundle.policy_version,
    missing_application_origins: [],
  });

  local.failPublishedRemove = false;
  local.failPublishedRepair = false;
  const restartedWorker = await startWorker(local, { syncError: 'network unavailable' });
  const restartedStatus = await send(restartedWorker, { type: 'GET_STATUS' });
  assert.equal(restartedStatus.enforcement_ready, true);
  assert.equal(restartedStatus.policy_version, oldBundle.policy_version);
  assert.equal(restartedStatus.published_policy_version, oldBundle.policy_version);
  const restartedVerdict = await send(restartedWorker, {
    type: 'CHECK_VERDICT',
    domain: 'chatgpt.com',
    text: 'old secret',
  });
  assert.equal(restartedVerdict.verdict.action, 'block');
  assert.deepEqual(restartedVerdict.verdict.matched_rules, ['rule-old']);
  assert.ok(warnings.some(([message]) =>
    message === '[wcf-sensor] active policy state cleanup failed:'));
  assert.ok(warnings.some(([message]) =>
    message === '[wcf-sensor] sync error:'));
});
