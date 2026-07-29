import assert from 'node:assert/strict';
import { Buffer } from 'node:buffer';
import { fileURLToPath } from 'node:url';
import test from 'node:test';
import { build } from 'esbuild';

const registrations = new Map();
let dynamicRules = [];
const granted = new Set([
  'http://*.chatgpt.com/*',
  'http://*.ai.example.com/*',
  'https://*.ai.example.com/*',
]);
const stored = {
  application_permission_origins: [...granted],
  gateway_url: 'https://gateway.example',
};
const updates = [];
let failNextScriptUpdate = false;

globalThis.chrome = {
  runtime: {
    getManifest() {
      return { content_scripts: [{
        matches: ['https://chatgpt.com/*', 'https://*.chatgpt.com/*'],
      }] };
    },
  },
  permissions: {
    async contains({ origins }) {
      return origins.every(origin => granted.has(origin) ||
        origin.startsWith('http://') && granted.has('http://*/*') ||
        origin.startsWith('https://') && granted.has('https://*/*'));
    },
    async remove({ origins }) { origins.forEach(origin => granted.delete(origin)); return true; },
  },
  storage: { local: {
    async get(key) { return { [key]: stored[key] }; },
    async set(update) { Object.assign(stored, update); },
  } },
  scripting: {
    async getRegisteredContentScripts({ ids }) { return ids.flatMap(id => registrations.has(id) ? [registrations.get(id)] : []); },
    async registerContentScripts(items) { items.forEach(item => registrations.set(item.id, item)); },
    async updateContentScripts(items) {
      if (failNextScriptUpdate) {
        failNextScriptUpdate = false;
        throw new Error('script update failed');
      }
      items.forEach(item => registrations.set(item.id, item));
    },
    async unregisterContentScripts({ ids }) { ids.forEach(id => registrations.delete(id)); },
  },
  declarativeNetRequest: {
    ResourceType: {
			MAIN_FRAME: 'main_frame', SUB_FRAME: 'sub_frame', STYLESHEET: 'stylesheet',
			SCRIPT: 'script', IMAGE: 'image', FONT: 'font', OBJECT: 'object',
			XMLHTTPREQUEST: 'xmlhttprequest', PING: 'ping', CSP_REPORT: 'csp_report',
			MEDIA: 'media', WEBSOCKET: 'websocket', WEBTRANSPORT: 'webtransport',
			WEBBUNDLE: 'webbundle', OTHER: 'other',
    },
		RuleActionType: { BLOCK: 'block', REDIRECT: 'redirect', ALLOW: 'allow' },
    async getDynamicRules() { return dynamicRules; },
    async updateDynamicRules(update) {
      updates.push(update);
      const removed = new Set(update.removeRuleIds ?? []);
      dynamicRules = dynamicRules.filter(rule => !removed.has(rule.id));
      dynamicRules.push(...(update.addRules ?? []));
    },
  },
};

const result = await build({
  entryPoints: [fileURLToPath(new URL('../src/background/content-registration.ts', import.meta.url))],
  bundle: true,
  format: 'esm',
  platform: 'browser',
  write: false,
});
const registration = await import(
  `data:text/javascript;base64,${Buffer.from(result.outputFiles[0].text).toString('base64')}`
);

function bundle(mode = 'denylist') {
  return { application_policy: {
    mode,
    services: [
      {
        id: 'chatgpt', domain: 'chatgpt.com', aliases: [],
        dependencies: [
          {
            domain: 'auth.openai.com',
            capabilities: ['main_frame', 'script', 'websocket', 'xmlhttprequest'],
          },
          {
            domain: 'oaistatic.com',
            capabilities: ['font', 'image', 'media', 'script', 'stylesheet'],
          },
        ],
        intent: 'inherit',
      },
      { id: 'custom', domain: 'ai.example.com', aliases: [], dependencies: [], intent: 'block' },
    ],
  } };
}

function claudeBundle(mode = 'denylist') {
  return { application_policy: {
    mode,
    services: [
      {
        id: 'claude',
        domain: 'claude.ai',
        aliases: ['api.anthropic.com', 'bridge.claudeusercontent.com', 'platform.claude.com'],
        dependencies: [],
        intent: mode === 'allowlist' ? 'allow' : 'block',
      },
    ],
  } };
}

function grantSpecificCoverage() {
  for (const origin of [
    'http://*.chatgpt.com/*',
    'http://*.ai.example.com/*',
    'https://*.ai.example.com/*',
  ]) {
    granted.add(origin);
    if (!stored.application_permission_origins.includes(origin)) {
      stored.application_permission_origins.push(origin);
    }
  }
}

function grantClaudePackagedHTTPOrigins() {
  for (const origin of [
    'http://*.claude.ai/*',
    'http://*.api.anthropic.com/*',
    'http://*.bridge.claudeusercontent.com/*',
    'http://*.platform.claude.com/*',
  ]) {
    granted.add(origin);
    if (!stored.application_permission_origins.includes(origin)) {
      stored.application_permission_origins.push(origin);
    }
  }
}

function winningNetworkRule({ url, initiator, resourceType }) {
  const requestHost = new URL(url).hostname;
  const initiatorHost = initiator ? new URL(initiator).hostname : '';
  const domainMatches = (host, domain) => host === domain || host.endsWith(`.${domain}`);
  return dynamicRules
    .filter(rule => {
      const condition = rule.condition;
      if (!condition.resourceTypes.includes(resourceType)) return false;
      if (condition.regexFilter && !new RegExp(condition.regexFilter).test(url)) return false;
      if (condition.requestDomains &&
          !condition.requestDomains.some(domain => domainMatches(requestHost, domain))) return false;
      if (condition.initiatorDomains &&
          !condition.initiatorDomains.some(domain => domainMatches(initiatorHost, domain))) return false;
      return true;
    })
    .sort((left, right) => right.priority - left.priority)[0];
}

test('atomically registers permitted custom scripts and network blocks from one policy', async () => {
  const result = await registration.reconcileContentRegistration(bundle());
  assert.deepEqual(result.missingOrigins, []);
  assert.deepEqual(result.dynamicMatches, [
    'http://*.ai.example.com/*',
    'http://*.chatgpt.com/*',
    'http://ai.example.com/*',
    'http://chatgpt.com/*',
    'https://*.ai.example.com/*',
    'https://ai.example.com/*',
  ]);
  assert.equal(registrations.size, 1);
  const blocked = dynamicRules.filter(rule => rule.action.type === 'block');
  assert.equal(blocked.length, 1);
  assert.deepEqual(blocked[0].condition.requestDomains, ['ai.example.com']);
	assert.deepEqual(new Set(blocked[0].condition.resourceTypes), new Set([
		'sub_frame', 'stylesheet', 'script', 'image', 'font', 'object', 'xmlhttprequest',
		'ping', 'csp_report', 'media', 'websocket', 'webtransport', 'webbundle', 'other',
	]));
	const redirect = dynamicRules.find(rule => rule.action.type === 'redirect');
	assert.deepEqual(redirect.condition.resourceTypes, ['main_frame']);
	assert.equal(redirect.action.redirect.extensionPath, '/dist/blocked/blocked.html');
  assert.ok(dynamicRules.some(rule => rule.action.type === 'allow' &&
    rule.condition.requestDomains.includes('gateway.example')));
});

test('monitor-only removes network blocks while preserving observation coverage', async () => {
  for (const origin of ['http://*/*', 'https://*/*']) {
    granted.add(origin);
    if (!stored.application_permission_origins.includes(origin)) {
      stored.application_permission_origins.push(origin);
    }
  }
  await registration.reconcileContentRegistration(bundle('monitor_only'));
  assert.equal(registrations.size, 1);
  assert.equal(dynamicRules.length, 0);
  const script = registrations.get('wcf-tenant-application-policy');
  assert.deepEqual(script.matches, ['http://*/*', 'https://*/*']);
  assert.deepEqual(script.excludeMatches, [
    'https://*.chatgpt.com/*', 'https://chatgpt.com/*',
  ]);
  assert.ok(updates.at(-1).removeRuleIds.length > 0);
  assert.deepEqual(updates.at(-1).addRules, []);
});

test('allowlist requires full HTTP and HTTPS coverage and blocks unknown services', async () => {
  granted.add('http://*/*');
  granted.add('https://*/*');
  stored.application_permission_origins.push('http://*/*', 'https://*/*');
  const allowlist = bundle('allowlist');
  allowlist.application_policy.services[0].intent = 'allow';
  await registration.reconcileContentRegistration(allowlist);

	const globalBlock = dynamicRules.find(rule =>
		rule.action.type === 'block' && rule.condition.regexFilter === '^(http|https|ws|wss)://');
  assert.equal(globalBlock.action.type, 'block');
	assert.ok(globalBlock.condition.resourceTypes.includes('image'));
	assert.ok(globalBlock.condition.resourceTypes.includes('script'));
	assert.ok(globalBlock.condition.resourceTypes.includes('stylesheet'));
	const mainFrameRedirect = dynamicRules.find(rule =>
		rule.action.type === 'redirect' && rule.condition.regexFilter === '^https?://');
	assert.deepEqual(mainFrameRedirect.condition.resourceTypes, ['main_frame']);
	assert.equal(mainFrameRedirect.action.redirect.extensionPath, '/dist/blocked/blocked.html');
  assert.ok(dynamicRules.some(rule => rule.action.type === 'allow' &&
    rule.condition.requestDomains?.includes('chatgpt.com')));
  const approvedDependencies = dynamicRules.find(rule =>
    rule.action.type === 'allow' && rule.priority === 20 &&
    rule.condition.requestDomains?.includes('auth.openai.com'));
  assert.ok(approvedDependencies);
  assert.deepEqual(approvedDependencies.condition.requestDomains, ['auth.openai.com']);
  assert.ok(approvedDependencies.condition.initiatorDomains.includes('chatgpt.com'));
  assert.ok(approvedDependencies.condition.initiatorDomains.includes('oaistatic.com'));
  assert.deepEqual(new Set(approvedDependencies.condition.resourceTypes), new Set([
    'main_frame', 'script', 'xmlhttprequest', 'websocket',
  ]));
  assert.ok(!dynamicRules.some(rule =>
    rule.priority === 20 && rule.condition.initiatorDomains?.includes('unknown.example')));
  assert.ok(dynamicRules.some(rule => rule.action.type === 'allow' &&
    rule.condition.requestDomains?.includes('gateway.example')));
	const infrastructure = dynamicRules.find(rule => rule.priority === 100 &&
		rule.condition.requestDomains?.includes('gateway.example'));
	assert.equal(infrastructure.action.type, 'allow');
	assert.ok(dynamicRules.some(rule => rule.priority === 100 &&
		rule.condition.regexFilter?.includes('ws|wss')));
});

test('approved apps load only signed dependency capabilities inside their request chain', async () => {
  granted.add('http://*/*');
  granted.add('https://*/*');
  stored.application_permission_origins.push('http://*/*', 'https://*/*');
  const allowlist = bundle('allowlist');
  allowlist.application_policy.services[0].intent = 'allow';
  await registration.reconcileContentRegistration(allowlist);

  const passiveDependency = winningNetworkRule({
    url: 'https://cdn.oaistatic.com/assets/product-font.woff2',
    initiator: 'https://chatgpt.com/conversation',
    resourceType: 'font',
  });
  assert.equal(passiveDependency.action.type, 'allow');
  assert.equal(passiveDependency.priority, 20);

  const authRedirect = winningNetworkRule({
    url: 'https://auth.openai.com/authorize',
    initiator: 'https://chatgpt.com/conversation',
    resourceType: 'main_frame',
  });
  assert.equal(authRedirect.action.type, 'allow');
  assert.equal(authRedirect.priority, 20);

  const redirectChain = winningNetworkRule({
    url: 'https://auth.openai.com/callback',
    initiator: 'https://oaistatic.com/redirect-step',
    resourceType: 'main_frame',
  });
  assert.equal(redirectChain.action.type, 'allow');
  assert.equal(redirectChain.priority, 20);

  const directDependencyNavigation = winningNetworkRule({
    url: 'https://auth.openai.com/authorize',
    initiator: '',
    resourceType: 'main_frame',
  });
  assert.equal(directDependencyNavigation.action.type, 'redirect');
  assert.equal(directDependencyNavigation.priority, 1);

  const foreignInitiator = winningNetworkRule({
    url: 'https://auth.openai.com/client.js',
    initiator: 'https://unrelated.example/page',
    resourceType: 'script',
  });
  assert.equal(foreignInitiator.action.type, 'block');
  assert.equal(foreignInitiator.priority, 1);

  const unknownPassiveDependency = winningNetworkRule({
    url: 'https://cdn.unlisted.example/assets/product-font.woff2',
    initiator: 'https://chatgpt.com/conversation',
    resourceType: 'font',
  });
  assert.equal(unknownPassiveDependency.action.type, 'block');
  assert.equal(unknownPassiveDependency.priority, 1);

  const dependencyXHR = winningNetworkRule({
    url: 'https://auth.openai.com/oauth/token',
    initiator: 'https://chatgpt.com/conversation',
    resourceType: 'xmlhttprequest',
  });
  assert.equal(dependencyXHR.action.type, 'allow');
  assert.equal(dependencyXHR.priority, 20);

  const dependencyScript = winningNetworkRule({
    url: 'https://cdn.oaistatic.com/runtime.js',
    initiator: 'https://chatgpt.com/conversation',
    resourceType: 'script',
  });
  assert.equal(dependencyScript.action.type, 'allow');
  assert.equal(dependencyScript.priority, 20);

  const undeclaredCapability = winningNetworkRule({
    url: 'https://cdn.oaistatic.com/internal-api',
    initiator: 'https://chatgpt.com/conversation',
    resourceType: 'xmlhttprequest',
  });
  assert.equal(undeclaredCapability.action.type, 'block');
  assert.equal(undeclaredCapability.priority, 1);

  const dependencyWebSocket = winningNetworkRule({
    url: 'wss://auth.openai.com/socket',
    initiator: 'https://chatgpt.com/conversation',
    resourceType: 'websocket',
  });
  assert.equal(dependencyWebSocket.action.type, 'allow');
  assert.equal(dependencyWebSocket.priority, 20);

  const explicitlyBlockedWebSocket = winningNetworkRule({
    url: 'wss://ai.example.com/socket',
    initiator: 'https://chatgpt.com/conversation',
    resourceType: 'websocket',
  });
  assert.equal(explicitlyBlockedWebSocket.action.type, 'block');
  assert.equal(explicitlyBlockedWebSocket.priority, 1);

  const sharedDependencyScript = winningNetworkRule({
    url: 'https://js.stripe.com/runtime.js',
    initiator: 'https://chatgpt.com/conversation',
    resourceType: 'script',
  });
  assert.equal(sharedDependencyScript.action.type, 'block');
  assert.equal(sharedDependencyScript.priority, 1);
});

test('chunks large Allowlist and Denylist domain sets without coverage gaps', async () => {
	granted.add('http://*/*');
	granted.add('https://*/*');
	const services = (count, intent) => Array.from({ length: count }, (_, index) => ({
		id: `service-${index}`,
		domain: `service-${String(index).padStart(4, '0')}.example`,
		aliases: [],
		dependencies: [{
			domain: `dependency-${String(index).padStart(4, '0')}.example`,
			capabilities: ['font', 'image', 'media', 'stylesheet'],
		}],
		intent,
	}));

	await registration.reconcileContentRegistration({
		application_policy: { mode: 'allowlist', services: services(1_201, 'allow') },
	});
	const allowChunks = dynamicRules.filter(rule => rule.priority === 10 && rule.action.type === 'allow');
	assert.equal(allowChunks.length, 3);
	assert.ok(allowChunks.every(rule => rule.condition.requestDomains.length <= 500));
	assert.equal(new Set(allowChunks.flatMap(rule => rule.condition.requestDomains)).size, 1_201);
	const dependencyChunks = dynamicRules.filter(rule =>
		rule.priority === 20 && rule.action.type === 'allow');
	assert.equal(dependencyChunks.length, 1_201);
	assert.ok(dependencyChunks.every(rule => rule.condition.initiatorDomains.length <= 500));
	assert.equal(
		new Set(dependencyChunks.flatMap(rule => rule.condition.requestDomains)).size,
		1_201,
	);
	assert.ok(dependencyChunks.every(rule =>
		new Set(rule.condition.resourceTypes).size === 4 &&
		rule.condition.resourceTypes.every(type =>
			['stylesheet', 'image', 'font', 'media'].includes(type))));

	await registration.reconcileContentRegistration({
		application_policy: { mode: 'denylist', services: services(1_001, 'block') },
	});
	const blockChunks = dynamicRules.filter(rule => rule.priority === 1 && rule.action.type === 'block');
	const redirectChunks = dynamicRules.filter(rule => rule.priority === 1 && rule.action.type === 'redirect');
	assert.equal(blockChunks.length, 3);
	assert.equal(redirectChunks.length, 3);
	assert.ok([...blockChunks, ...redirectChunks].every(rule => rule.condition.requestDomains.length <= 500));
	assert.equal(new Set(blockChunks.flatMap(rule => rule.condition.requestDomains)).size, 1_001);
	assert.deepEqual(
		new Set(redirectChunks.flatMap(rule => rule.condition.requestDomains)),
		new Set(blockChunks.flatMap(rule => rule.condition.requestDomains)),
	);
	assert.ok(!blockChunks.some(rule =>
		rule.condition.requestDomains.some(domain => domain.startsWith('dependency-'))));
	assert.ok(redirectChunks.every(rule =>
		rule.action.redirect.extensionPath === '/dist/blocked/blocked.html'));
});

test('missing allowlist coverage retains the last installed browser controls', async () => {
  granted.delete('http://*/*');
  granted.delete('https://*/*');
  const before = structuredClone(dynamicRules);
  await assert.rejects(
    registration.reconcileContentRegistration(bundle('allowlist')),
    /coverage permission is missing/,
  );
  assert.deepEqual(dynamicRules, before);
});

test('content-script activation failure rolls network controls back atomically', async () => {
  grantSpecificCoverage();
  const before = structuredClone(dynamicRules);
  failNextScriptUpdate = true;
  await assert.rejects(
    registration.reconcileContentRegistration(bundle('denylist')),
    /script update failed/,
  );
  assert.deepEqual(dynamicRules, before);
});

test('denylist Claude aliases activate with packaged HTTPS coverage and no optional wildcard grant', async () => {
  grantClaudePackagedHTTPOrigins();
  const result = await registration.reconcileContentRegistration(claudeBundle('denylist'));
  assert.deepEqual(result.missingOrigins, []);
  assert.deepEqual(result.dynamicMatches, [
    'http://*.api.anthropic.com/*',
    'http://*.bridge.claudeusercontent.com/*',
    'http://*.claude.ai/*',
    'http://*.platform.claude.com/*',
    'http://api.anthropic.com/*',
    'http://bridge.claudeusercontent.com/*',
    'http://claude.ai/*',
    'http://platform.claude.com/*',
  ]);
  const blockedDomains = new Set(dynamicRules
    .filter(rule => rule.priority === 1)
    .flatMap(rule => rule.condition.requestDomains ?? []));
  assert.deepEqual(blockedDomains, new Set([
    'api.anthropic.com',
    'bridge.claudeusercontent.com',
    'claude.ai',
    'platform.claude.com',
  ]));
});

test('first-sync quarantine refuses partial host coverage without replacing the last controls', async () => {
  granted.delete('http://*/*');
  granted.add('https://*/*');
  const before = structuredClone(dynamicRules);
  await assert.rejects(
    registration.installEnrollmentQuarantine('https://gateway-new.example'),
    /coverage permission is missing for http:\/\/\*\/\*/,
  );
  assert.deepEqual(dynamicRules, before);
});

test('enrollment quarantine blocks every HTTP surface except loopback and the current gateway', async () => {
  granted.add('http://*/*');
  granted.add('https://*/*');
  stored.gateway_url = 'https://gateway-old.example';
  grantSpecificCoverage();
  await registration.reconcileContentRegistration(bundle('denylist'));
  await registration.installEnrollmentQuarantine('https://gateway-new.example');

  assert.equal(registrations.size, 0);
  const mainFrame = dynamicRules.find(rule =>
    rule.action.type === 'redirect' && rule.condition.regexFilter === '^https?://');
  const subresources = dynamicRules.find(rule =>
    rule.action.type === 'block' && rule.condition.regexFilter === '^(http|https|ws|wss)://');
  assert.deepEqual(mainFrame.condition.resourceTypes, ['main_frame']);
  assert.ok(subresources.condition.resourceTypes.includes('xmlhttprequest'));
  assert.ok(subresources.condition.resourceTypes.includes('websocket'));

  const recovery = dynamicRules.find(rule =>
    rule.action.type === 'allow' && rule.condition.requestDomains?.includes('gateway-new.example'));
  assert.ok(recovery);
  assert.ok(recovery.condition.requestDomains.includes('localhost'));
  assert.ok(recovery.condition.requestDomains.includes('127.0.0.1'));
  assert.ok(!recovery.condition.requestDomains.includes('gateway-old.example'));
  assert.ok(!dynamicRules.some(rule =>
    rule.action.type === 'allow' && rule.condition.requestDomains?.includes('unknown.example')));
  assert.ok(dynamicRules.some(rule =>
    rule.action.type === 'allow' && rule.condition.regexFilter?.includes('::1')));
});

test('a successfully activated bundle atomically replaces enrollment quarantine', async () => {
  stored.gateway_url = 'https://gateway-new.example';
  await registration.reconcileContentRegistration(bundle('denylist'));

  assert.ok(!dynamicRules.some(rule =>
    rule.condition.regexFilter === '^(http|https|ws|wss)://'));
  assert.ok(dynamicRules.some(rule =>
    rule.action.type === 'block' && rule.condition.requestDomains?.includes('ai.example.com')));
  assert.equal(registrations.size, 1);
});

test('quarantine preserves an HTTPS IPv6 gateway as a recovery endpoint', async () => {
  await registration.installEnrollmentQuarantine('https://[2001:db8::1]:8443');
  const gateway = dynamicRules.find(rule =>
    rule.action.type === 'allow' && rule.condition.regexFilter?.includes('2001:db8::1'));
  assert.ok(gateway);
  assert.equal(gateway.priority, 100);
  assert.match(gateway.condition.regexFilter, /^\^https:\/\//);
});

test('unenrollment clears persistent scripts and owned policy rules', async () => {
  grantSpecificCoverage();
  await registration.reconcileContentRegistration(bundle());
  await registration.clearContentRegistration();
  assert.equal(registrations.size, 0);
  assert.equal(dynamicRules.length, 0);
});

test('monitor-only never fails closed when browser-wide coverage is missing', async () => {
  granted.delete('http://*/*');
  granted.delete('https://*/*');
  // Broad http://*/* + https://*/* are NOT granted in the mock. Monitor-only
  // must degrade gracefully (packaged apps stay monitored via static content
  // scripts) instead of throwing — which would strand the whole policy and make
  // every AI page fail-closed to a block despite monitor-only never denying.
  const monitorBundle = { application_policy: {
    mode: 'monitor_only',
    services: [{ id: 'grok', domain: 'grok.com', aliases: [], dependencies: [], intent: 'inherit' }],
  } };
  const result = await registration.reconcileContentRegistration(monitorBundle);
  assert.deepEqual([...result.missingOrigins].sort(), ['http://*/*', 'https://*/*']);
});

test('allowlist still fails closed when browser-wide coverage is missing', async () => {
  granted.delete('http://*/*');
  granted.delete('https://*/*');
  const enforceBundle = { application_policy: {
    mode: 'allowlist',
    services: [{ id: 'grok', domain: 'grok.com', aliases: [], dependencies: [], intent: 'allow' }],
  } };
  await assert.rejects(() => registration.reconcileContentRegistration(enforceBundle),
    err => err.constructor.name === 'ApplicationCoverageError');
});
