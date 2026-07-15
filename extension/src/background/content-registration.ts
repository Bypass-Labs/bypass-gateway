import type { SensorBundle } from '../shared/types.js';
import { PACKAGED_APPLICATION_DOMAINS } from '../shared/constants.js';
import {
  dynamicApplicationMatches,
  FULL_APPLICATION_COVERAGE_ORIGINS,
  requiredApplicationOrigins,
} from './runtime-policy.js';

const DYNAMIC_CONTENT_SCRIPT_ID = 'wcf-tenant-application-policy';
const APPLICATION_RULE_ID_MIN = 20_000;
const APPLICATION_RULE_ID_MAX = 24_999;
const DOMAINS_PER_DNR_RULE = 500;
const BLOCKED_PAGE_PATH = '/dist/blocked/blocked.html';
const HTTP_URL_FILTER = '^https?://';
const PROXIED_URL_FILTER = '^(http|https|ws|wss)://';

export interface ContentRegistrationResult {
  permittedOrigins: string[];
  missingOrigins: string[];
  dynamicMatches: string[];
}

export class ApplicationCoverageError extends Error {
  constructor(readonly missingOrigins: string[]) {
    super(`application coverage permission is missing for ${missingOrigins.join(', ')}`);
    this.name = 'ApplicationCoverageError';
  }
}

type RegistrationSnapshot = {
  script: chrome.scripting.RegisteredContentScript | null;
  rules: chrome.declarativeNetRequest.Rule[];
};

export async function reconcileContentRegistration(bundle: SensorBundle): Promise<ContentRegistrationResult> {
  const requiredOrigins = requiredApplicationOrigins(bundle.application_policy);
  const permittedOrigins: string[] = [];
  const missingOrigins: string[] = [];
  for (const origin of requiredOrigins) {
    if (isPackagedHTTPSOrigin(origin) || await chrome.permissions.contains({ origins: [origin] })) {
      permittedOrigins.push(origin);
    } else {
      missingOrigins.push(origin);
    }
  }
  // Monitor-only never denies traffic, so missing browser-wide coverage must not
  // fail closed. It only narrows shadow-AI discovery to the packaged applications
  // (still covered by static content scripts) and is surfaced as a soft nudge via
  // missingOrigins. Enforcing modes (allowlist/denylist) still fail closed so an
  // uncovered destination cannot silently bypass policy.
  if (missingOrigins.length > 0 && bundle.application_policy.mode !== 'monitor_only') {
    throw new ApplicationCoverageError(missingOrigins);
  }

  const dynamicMatches = dynamicApplicationMatches(bundle.application_policy, permittedOrigins);
  const desiredScript: chrome.scripting.RegisteredContentScript | null = dynamicMatches.length === 0
    ? null
    : {
        id: DYNAMIC_CONTENT_SCRIPT_ID,
        matches: dynamicMatches,
        excludeMatches: bundle.application_policy.mode === 'monitor_only'
          ? staticContentScriptMatches()
          : [],
        js: ['dist/content/bootstrap.js'],
        runAt: 'document_idle',
        persistAcrossSessions: true,
      };
  const desiredRules = await applicationNetworkRules(bundle);
  await replaceRegistrationAtomically(desiredScript, desiredRules);

  await removeStaleOwnedOrigins(new Set(requiredOrigins));
  return { permittedOrigins, missingOrigins, dynamicMatches };
}

export async function clearContentRegistration(): Promise<void> {
  await replaceRegistrationAtomically(null, []);
}

export async function installEnrollmentQuarantine(gatewayURL: string): Promise<void> {
  const missingOrigins: string[] = [];
  for (const origin of FULL_APPLICATION_COVERAGE_ORIGINS) {
    if (!await chrome.permissions.contains({ origins: [origin] })) missingOrigins.push(origin);
  }
  if (missingOrigins.length > 0) throw new ApplicationCoverageError(missingOrigins);
  await replaceRegistrationAtomically(null, quarantineNetworkRules(gatewayURL));
}

async function applicationNetworkRules(bundle: SensorBundle): Promise<chrome.declarativeNetRequest.Rule[]> {
  const resourceTypes = applicationResourceTypes();
  const subresourceTypes = resourceTypes.filter(
    type => type !== chrome.declarativeNetRequest.ResourceType.MAIN_FRAME,
  );
  const infrastructure = await trustedInfrastructure();
  const rules: chrome.declarativeNetRequest.Rule[] = [];
  let nextID = APPLICATION_RULE_ID_MIN;

  if (bundle.application_policy.mode === 'allowlist') {
    rules.push({
      id: nextID++,
      priority: 1,
      action: {
        type: chrome.declarativeNetRequest.RuleActionType.REDIRECT,
        redirect: { extensionPath: BLOCKED_PAGE_PATH },
      },
      condition: {
        regexFilter: HTTP_URL_FILTER,
        resourceTypes: [chrome.declarativeNetRequest.ResourceType.MAIN_FRAME],
      },
    });
    rules.push({
      id: nextID++,
      priority: 1,
      action: { type: chrome.declarativeNetRequest.RuleActionType.BLOCK },
      condition: { regexFilter: PROXIED_URL_FILTER, resourceTypes: subresourceTypes },
    });
    if (infrastructure.domains.length > 0) {
      rules.push({
        id: nextID++,
        priority: 100,
        action: { type: chrome.declarativeNetRequest.RuleActionType.ALLOW },
        condition: { requestDomains: infrastructure.domains, resourceTypes },
      });
    }
    rules.push(ipv6LoopbackAllowRule(nextID++, resourceTypes));
    if (infrastructure.ipv6GatewayOrigin) {
      rules.push(ipv6GatewayAllowRule(nextID++, infrastructure.ipv6GatewayOrigin, resourceTypes));
    }
    const allowedDomains = new Set<string>();
    for (const service of bundle.application_policy.services) {
      if (service.intent !== 'allow') continue;
      allowedDomains.add(service.domain);
      for (const alias of service.aliases) allowedDomains.add(alias);
    }
    if (allowedDomains.size > 0) {
      for (const domains of domainChunks(allowedDomains)) {
        rules.push({
          id: nextID++,
          priority: 10,
          action: { type: chrome.declarativeNetRequest.RuleActionType.ALLOW },
          condition: { requestDomains: domains, resourceTypes },
        });
      }
    }
    for (const service of bundle.application_policy.services) {
      if (service.intent !== 'allow' || (service.dependencies ?? []).length === 0) continue;
      const initiatorDomains = [
        service.domain,
        ...service.aliases,
        ...service.dependencies.map(dependency => dependency.domain),
      ];
      for (const dependency of service.dependencies) {
        rules.push({
          id: nextID++,
          priority: 20,
          action: { type: chrome.declarativeNetRequest.RuleActionType.ALLOW },
          condition: {
            requestDomains: [dependency.domain],
            initiatorDomains,
            resourceTypes: dependencyResourceTypes(dependency.capabilities),
          },
        });
      }
    }
  } else if (bundle.application_policy.mode === 'denylist') {
    const blockedDomains = new Set<string>();
    for (const service of bundle.application_policy.services) {
      if (service.intent !== 'block') continue;
      blockedDomains.add(service.domain);
      for (const alias of service.aliases) blockedDomains.add(alias);
    }
    if (blockedDomains.size > 0) {
      for (const domains of domainChunks(blockedDomains)) {
        rules.push({
          id: nextID++,
          priority: 1,
          action: {
            type: chrome.declarativeNetRequest.RuleActionType.REDIRECT,
            redirect: { extensionPath: BLOCKED_PAGE_PATH },
          },
          condition: {
            requestDomains: domains,
            resourceTypes: [chrome.declarativeNetRequest.ResourceType.MAIN_FRAME],
          },
        });
        rules.push({
          id: nextID++,
          priority: 1,
          action: { type: chrome.declarativeNetRequest.RuleActionType.BLOCK },
          condition: { requestDomains: domains, resourceTypes: subresourceTypes },
        });
      }
    }
    if (rules.length > 0 && infrastructure.domains.length > 0) {
      rules.push({
        id: nextID++,
        priority: 100,
        action: { type: chrome.declarativeNetRequest.RuleActionType.ALLOW },
        condition: { requestDomains: infrastructure.domains, resourceTypes },
      });
    }
    if (rules.some(rule => rule.action.type === chrome.declarativeNetRequest.RuleActionType.BLOCK)) {
      rules.push(ipv6LoopbackAllowRule(nextID++, resourceTypes));
      if (infrastructure.ipv6GatewayOrigin) {
        rules.push(ipv6GatewayAllowRule(nextID++, infrastructure.ipv6GatewayOrigin, resourceTypes));
      }
    }
  }

  if (nextID - 1 > APPLICATION_RULE_ID_MAX) {
    throw new Error('application policy exceeds browser network-rule capacity');
  }
  return rules;
}

function quarantineNetworkRules(gatewayURL: string): chrome.declarativeNetRequest.Rule[] {
  const resourceTypes = applicationResourceTypes();
  const subresourceTypes = resourceTypes.filter(
    type => type !== chrome.declarativeNetRequest.ResourceType.MAIN_FRAME,
  );
  const infrastructure = infrastructureForGateway(gatewayURL);
  const rules: chrome.declarativeNetRequest.Rule[] = [
    {
      id: APPLICATION_RULE_ID_MIN,
      priority: 1,
      action: {
        type: chrome.declarativeNetRequest.RuleActionType.REDIRECT,
        redirect: { extensionPath: BLOCKED_PAGE_PATH },
      },
      condition: {
        regexFilter: HTTP_URL_FILTER,
        resourceTypes: [chrome.declarativeNetRequest.ResourceType.MAIN_FRAME],
      },
    },
    {
      id: APPLICATION_RULE_ID_MIN + 1,
      priority: 1,
      action: { type: chrome.declarativeNetRequest.RuleActionType.BLOCK },
      condition: { regexFilter: PROXIED_URL_FILTER, resourceTypes: subresourceTypes },
    },
    {
      id: APPLICATION_RULE_ID_MIN + 2,
      priority: 100,
      action: { type: chrome.declarativeNetRequest.RuleActionType.ALLOW },
      condition: { requestDomains: infrastructure.domains, resourceTypes },
    },
    ipv6LoopbackAllowRule(APPLICATION_RULE_ID_MIN + 3, resourceTypes),
  ];
  if (infrastructure.ipv6GatewayOrigin) {
    rules.push(ipv6GatewayAllowRule(
      APPLICATION_RULE_ID_MIN + 4,
      infrastructure.ipv6GatewayOrigin,
      resourceTypes,
    ));
  }
  return rules;
}

function domainChunks(domains: Set<string>): string[][] {
  const sorted = [...domains].sort();
  const chunks: string[][] = [];
  for (let offset = 0; offset < sorted.length; offset += DOMAINS_PER_DNR_RULE) {
    chunks.push(sorted.slice(offset, offset + DOMAINS_PER_DNR_RULE));
  }
  return chunks;
}

function ipv6LoopbackAllowRule(
  id: number,
  resourceTypes: chrome.declarativeNetRequest.ResourceType[],
): chrome.declarativeNetRequest.Rule {
  return {
    id,
    priority: 100,
    action: { type: chrome.declarativeNetRequest.RuleActionType.ALLOW },
    condition: {
      regexFilter: '^(http|https|ws|wss)://\\[::1\\](?::[0-9]+)?/',
      resourceTypes,
    },
  };
}

function ipv6GatewayAllowRule(
  id: number,
  gatewayOrigin: string,
  resourceTypes: chrome.declarativeNetRequest.ResourceType[],
): chrome.declarativeNetRequest.Rule {
  const escapedOrigin = gatewayOrigin.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  return {
    id,
    priority: 100,
    action: { type: chrome.declarativeNetRequest.RuleActionType.ALLOW },
    condition: { regexFilter: `^${escapedOrigin}/`, resourceTypes },
  };
}

function applicationResourceTypes(): chrome.declarativeNetRequest.ResourceType[] {
  return [
    chrome.declarativeNetRequest.ResourceType.MAIN_FRAME,
    chrome.declarativeNetRequest.ResourceType.SUB_FRAME,
    chrome.declarativeNetRequest.ResourceType.STYLESHEET,
    chrome.declarativeNetRequest.ResourceType.SCRIPT,
    chrome.declarativeNetRequest.ResourceType.IMAGE,
    chrome.declarativeNetRequest.ResourceType.FONT,
    chrome.declarativeNetRequest.ResourceType.OBJECT,
    chrome.declarativeNetRequest.ResourceType.XMLHTTPREQUEST,
    chrome.declarativeNetRequest.ResourceType.PING,
    chrome.declarativeNetRequest.ResourceType.CSP_REPORT,
    chrome.declarativeNetRequest.ResourceType.MEDIA,
    chrome.declarativeNetRequest.ResourceType.WEBSOCKET,
    chrome.declarativeNetRequest.ResourceType.WEBTRANSPORT,
    chrome.declarativeNetRequest.ResourceType.WEBBUNDLE,
    chrome.declarativeNetRequest.ResourceType.OTHER,
  ];
}

function dependencyResourceTypes(
  capabilities: SensorBundle['application_policy']['services'][number]['dependencies'][number]['capabilities'],
): chrome.declarativeNetRequest.ResourceType[] {
  const resourceType = chrome.declarativeNetRequest.ResourceType;
  const mappings: Record<typeof capabilities[number], chrome.declarativeNetRequest.ResourceType> = {
    main_frame: resourceType.MAIN_FRAME,
    sub_frame: resourceType.SUB_FRAME,
    stylesheet: resourceType.STYLESHEET,
    script: resourceType.SCRIPT,
    image: resourceType.IMAGE,
    font: resourceType.FONT,
    xmlhttprequest: resourceType.XMLHTTPREQUEST,
    ping: resourceType.PING,
    media: resourceType.MEDIA,
    websocket: resourceType.WEBSOCKET,
    webtransport: resourceType.WEBTRANSPORT,
  };
  return capabilities.map(capability => mappings[capability]);
}

type InfrastructureTargets = { domains: string[]; ipv6GatewayOrigin: string };

async function trustedInfrastructure(): Promise<InfrastructureTargets> {
  const { gateway_url } = await chrome.storage.local.get('gateway_url') as { gateway_url?: string };
  return infrastructureForGateway(gateway_url ?? '');
}

function infrastructureForGateway(gatewayURL: string): InfrastructureTargets {
  const domains = new Set(['localhost', '127.0.0.1']);
  let ipv6GatewayOrigin = '';
  if (gatewayURL) {
    try {
      const parsed = new URL(gatewayURL);
      const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
      if (host.includes(':')) ipv6GatewayOrigin = parsed.origin;
      else if (host) domains.add(host);
    } catch {
      // Enrollment validation owns malformed gateway errors. Do not weaken DNR.
    }
  }
  return { domains: [...domains].sort(), ipv6GatewayOrigin };
}

async function registrationSnapshot(): Promise<RegistrationSnapshot> {
  const registered = await chrome.scripting.getRegisteredContentScripts({ ids: [DYNAMIC_CONTENT_SCRIPT_ID] });
  const rules = (await chrome.declarativeNetRequest.getDynamicRules()).filter(isApplicationRule);
  return { script: registered[0] ?? null, rules };
}

async function restoreRegistration(snapshot: RegistrationSnapshot): Promise<void> {
  await replaceNetworkRules(snapshot.rules);
  await replaceDynamicScript(snapshot.script);
}

async function replaceRegistrationAtomically(
  script: chrome.scripting.RegisteredContentScript | null,
  rules: chrome.declarativeNetRequest.Rule[],
): Promise<void> {
  const previous = await registrationSnapshot();
  try {
    await replaceNetworkRules(rules);
    await replaceDynamicScript(script);
  } catch (error) {
    await restoreRegistration(previous).catch(rollbackError => {
      console.error('[wcf-sensor] application policy rollback failed:', rollbackError);
    });
    throw error;
  }
}

async function replaceDynamicScript(definition: chrome.scripting.RegisteredContentScript | null): Promise<void> {
  const registered = await chrome.scripting.getRegisteredContentScripts({ ids: [DYNAMIC_CONTENT_SCRIPT_ID] });
  if (!definition) {
    if (registered.length > 0) {
      await chrome.scripting.unregisterContentScripts({ ids: [DYNAMIC_CONTENT_SCRIPT_ID] });
    }
    return;
  }
  if (registered.length > 0) await chrome.scripting.updateContentScripts([definition]);
  else await chrome.scripting.registerContentScripts([definition]);
}

async function replaceNetworkRules(addRules: chrome.declarativeNetRequest.Rule[]): Promise<void> {
  const existing = await chrome.declarativeNetRequest.getDynamicRules();
  const removeRuleIds = existing.filter(isApplicationRule).map(rule => rule.id);
  await chrome.declarativeNetRequest.updateDynamicRules({ removeRuleIds, addRules });
}

function isApplicationRule(rule: chrome.declarativeNetRequest.Rule): boolean {
  return rule.id >= APPLICATION_RULE_ID_MIN && rule.id <= APPLICATION_RULE_ID_MAX;
}

async function removeStaleOwnedOrigins(required: Set<string>): Promise<void> {
  const { application_permission_origins } = await chrome.storage.local.get(
    'application_permission_origins',
  ) as { application_permission_origins?: string[] };
  const owned = application_permission_origins ?? [];
  const retainBroadCoverage = required.size > 0;
  const stale = owned.filter(origin => !required.has(origin) && !(
    retainBroadCoverage && FULL_APPLICATION_COVERAGE_ORIGINS.includes(
      origin as typeof FULL_APPLICATION_COVERAGE_ORIGINS[number],
    )
  ));
  if (stale.length === 0) return;
  if (!await chrome.permissions.remove({ origins: stale })) return;
  await chrome.storage.local.set({
    application_permission_origins: owned.filter(origin => !stale.includes(origin)),
  });
}

function isPackagedHTTPSOrigin(origin: string): boolean {
  const match = /^https:\/\/\*\.([^/]+)\/\*$/.exec(origin);
  return Boolean(match && (PACKAGED_APPLICATION_DOMAINS as readonly string[]).includes(match[1]));
}

function staticContentScriptMatches(): string[] {
  const scripts = chrome.runtime.getManifest().content_scripts ?? [];
  return [...new Set(scripts.flatMap(script => script.matches ?? []))].sort();
}
