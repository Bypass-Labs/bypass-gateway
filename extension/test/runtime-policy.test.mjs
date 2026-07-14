import assert from 'node:assert/strict';
import { Buffer } from 'node:buffer';
import { fileURLToPath } from 'node:url';
import test from 'node:test';
import { build } from 'esbuild';
import { withRuntimePolicy } from './policy-fixture.mjs';

async function buildModule(path) {
  const result = await build({
    entryPoints: [fileURLToPath(new URL(path, import.meta.url))],
    bundle: true,
    format: 'esm',
    platform: 'browser',
    write: false,
  });
  return import(`data:text/javascript;base64,${Buffer.from(result.outputFiles[0].text).toString('base64')}`);
}

const runtime = await buildModule('../src/background/runtime-policy.ts');
const bundlePolicy = await buildModule('../src/background/bundle-policy.ts');

const applicationPolicy = (mode, intents = {}) => ({
  version: 'pv_1_0123456789abcdef.apps_0123456789ab',
  mode,
  services: [
    {
      id: 'chatgpt', domain: 'chatgpt.com', aliases: [],
      dependencies: [
        {
          domain: 'api.openai.com',
          capabilities: ['ping', 'websocket', 'webtransport', 'xmlhttprequest'],
        },
        { domain: 'auth.openai.com', capabilities: ['main_frame', 'script', 'xmlhttprequest'] },
        { domain: 'oaistatic.com', capabilities: ['font', 'image', 'script', 'stylesheet'] },
      ],
      intent: intents.chatgpt ?? 'inherit',
    },
    {
      id: 'claude', domain: 'claude.ai', aliases: ['api.anthropic.com'], dependencies: [],
      intent: intents.claude ?? 'inherit',
    },
    {
      id: 'custom', domain: 'ai.example.com', aliases: ['team.ai.example.com'], dependencies: [],
      intent: intents.custom ?? 'inherit',
    },
  ],
});

test('enforces allowlist, denylist, monitor-only, and longest-suffix application semantics', () => {
  assert.equal(runtime.evaluateApplication(applicationPolicy('allowlist'), 'chatgpt.com').disposition, 'block');
  assert.equal(runtime.evaluateApplication(
    applicationPolicy('allowlist', { chatgpt: 'allow' }),
    'api.openai.com',
  ).disposition, 'allow');
  const dependency = runtime.evaluateApplication(
    applicationPolicy('allowlist', { chatgpt: 'allow' }),
    'assets.oaistatic.com',
  );
  assert.equal(dependency.disposition, 'allow');
  assert.equal(dependency.service_id, 'chatgpt');
  assert.equal(dependency.service_domain, 'oaistatic.com');
  assert.equal(dependency.dependency, true);
  assert.equal(runtime.evaluateApplication(
    applicationPolicy('allowlist', { chatgpt: 'allow' }),
    'api.anthropic.com',
  ).disposition, 'block');
  assert.equal(runtime.evaluateApplication(
    applicationPolicy('denylist', { custom: 'block' }),
    'sub.team.ai.example.com',
  ).service_domain, 'team.ai.example.com');
  assert.equal(runtime.evaluateApplication(
    applicationPolicy('denylist', { custom: 'block' }),
    'sub.team.ai.example.com',
  ).disposition, 'block');
  const monitored = runtime.evaluateApplication(
    applicationPolicy('monitor_only', { custom: 'block' }),
    'ai.example.com',
  );
  assert.equal(monitored.disposition, 'monitor');
  assert.equal(monitored.intent, 'block');
  const confused = runtime.evaluateApplication(applicationPolicy('allowlist'), 'chatgpt.com.evil.test');
  assert.equal(confused.matched, false);
  assert.equal(confused.disposition, 'block');

  const denylistDependency = runtime.evaluateApplication(
    applicationPolicy('denylist', { chatgpt: 'block' }),
    'auth.openai.com',
  );
  assert.equal(denylistDependency.disposition, 'allow');
  assert.equal(denylistDependency.matched, false);
  assert.equal(denylistDependency.service_id, '');
  assert.equal(denylistDependency.dependency, false);
});

test('applies managed controls and preserves block over monitor', () => {
  const bundle = {
    compiled_rules: {
      regex: [
        { id: 'locked', pattern: 'secret', severity: 'critical', action: 'block' },
        { id: 'configurable', pattern: 'keyword', severity: 'medium', action: 'flag' },
      ],
      combos: [{ id: 'disabled', all: ['a', 'b'], severity: 'low', action: 'flag' }],
    },
    managed_rules: [
      { id: 'locked', version: 'pack', status: 'active', configured_action: 'block', effective_action: 'block', override_locked: true },
      { id: 'configurable', version: 'pack', status: 'active', configured_action: 'monitor', effective_action: 'block', override_locked: false },
      { id: 'disabled', version: 'pack', status: 'disabled', configured_action: 'monitor', effective_action: 'monitor', override_locked: false },
    ],
  };
  const effective = runtime.effectiveCompiledRules(bundle);
  assert.deepEqual(effective.regex.map(rule => [rule.id, rule.action]), [
    ['locked', 'block'], ['configurable', 'block'],
  ]);
  assert.equal(effective.combos.length, 0);
  assert.equal(runtime.managedOutcomes(bundle, ['locked', 'configurable'])
    .some(outcome => outcome.effective_action === 'block'), true);
});

test('matches constrained custom rules with scope, data, keywords, roles, and exceptions', () => {
  const rules = [{
    id: 'custom-1', version: 3, status: 'active', configured_action: 'monitor', effective_action: 'block',
    conditions: {
      applications: ['chatgpt'], roles: ['finance'], data_types: ['api_key'], keywords: ['production'],
    },
    exceptions: { applications: [], roles: [], data_types: [], keywords: ['approved exception'] },
  }];
  const matched = runtime.matchingCustomOutcomes(
    rules,
    'production api_key=abcdefghijklmnop',
    'chatgpt',
    'finance',
  );
  assert.equal(matched.length, 1);
  assert.equal(matched[0].effective_action, 'block');
  assert.equal(matched[0].override_applied, true);
  assert.deepEqual(runtime.matchingCustomOutcomes(
    rules,
    'production api_key=abcdefghijklmnop approved exception',
    'chatgpt',
    'finance',
  ), []);
});

test('registers only permitted custom inventory domains and never duplicates packaged scripts', () => {
  const policy = applicationPolicy('monitor_only');
  const matches = runtime.dynamicApplicationMatches(policy, ['https://*.ai.example.com/*', 'https://*.team.ai.example.com/*']);
  assert.deepEqual(matches, [
    'https://*.ai.example.com/*',
    'https://*.team.ai.example.com/*',
    'https://ai.example.com/*',
    'https://team.ai.example.com/*',
  ]);
  assert.equal(matches.some(match => match.includes('chatgpt.com')), false);
});

test('requires browser-wide optional coverage for monitor-only navigation evidence', () => {
  assert.deepEqual(
    runtime.requiredApplicationOrigins(applicationPolicy('monitor_only')),
    ['http://*/*', 'https://*/*'],
  );
  assert.deepEqual(
    runtime.dynamicApplicationMatches(
      applicationPolicy('monitor_only'),
      ['http://*/*', 'https://*/*'],
    ),
    ['http://*/*', 'https://*/*'],
  );
});

test('strict bundle validation rejects weakened fail-closed and mismatched inventory contracts', () => {
  const base = {
    app_id: 'app-a', version: 'v1', rules: 'eA==',
    compiled_rules: {
      regex: [{ id: 'locked', pattern: 'secret', severity: 'critical', action: 'block' }],
      combos: [],
    },
    roles: [], normalizer: { lowercase: true, confusables: { '\u0410': 'A' } },
  };
  const valid = withRuntimePolicy(base, {
    application_policy: applicationPolicy('monitor_only'),
  });
  assert.equal(bundlePolicy.validateSensorBundle(valid).managed_rules.length, 1);
  assert.throws(() => bundlePolicy.validateSensorBundle({
    ...valid,
    managed_rules: [{ ...valid.managed_rules[0], effective_action: 'monitor' }],
  }), /weakened/);
  assert.throws(() => bundlePolicy.validateSensorBundle({
    ...valid,
    adapters: { ai_domains: ['chatgpt.com'] },
  }), /do not match/);
  const duplicateDependency = structuredClone(valid);
  duplicateDependency.application_policy.services[1].dependencies = [{
    domain: 'auth.openai.com', capabilities: ['script'],
  }];
  assert.throws(
    () => bundlePolicy.validateSensorBundle(duplicateDependency),
    /invalid domain inventory/,
  );
  const nonCanonicalCapability = structuredClone(valid);
  nonCanonicalCapability.application_policy.services[0].dependencies = [{
    domain: 'auth.openai.com', capabilities: ['xmlhttprequest', 'script'],
  }];
  assert.throws(
    () => bundlePolicy.validateSensorBundle(nonCanonicalCapability),
    /capabilities are not canonical/,
  );
});
