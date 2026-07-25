import { PACKAGED_APPLICATION_DOMAINS } from '../shared/constants.js';
import type {
  ApplicationDecision,
  ApplicationPolicy,
  CompiledRuleSet,
  CustomRule,
  ManagedRuleControl,
  RuleConditions,
  RuleOutcome,
  SensorBundle,
} from '../shared/types.js';

const SSN = /\b\d{3}[- ]\d{2}[- ]\d{4}\b/;
// Major payment-card brands (Visa, Mastercard incl. 2-series, Amex, Discover)
// with optional space/hyphen separators — mirrors the gateway pack R-EN-PII-002.
const CREDIT_CARD = /\b(?:4\d{3}(?:[ -]?\d{4}){3}|5[1-5]\d{2}(?:[ -]?\d{4}){3}|2[2-7]\d{2}(?:[ -]?\d{4}){3}|3[47]\d{2}[ -]?\d{6}[ -]?\d{5}|6(?:011|5\d{2})(?:[ -]?\d{4}){3})\b/;
const API_KEY = /(?:\b(?:api[_-]?key|secret|token)\s*[:=]\s*[a-z0-9_-]{16,})|\b(?:sk-ant-[a-z0-9_-]{20,}|sk-proj-[a-z0-9_-]{20,}|sk-[a-z0-9]{20,}|(?:sk|rk|pk)_(?:live|test)_[a-z0-9]{16,}|akia[0-9a-z]{16}|gh[posur]_[a-z0-9]{20,}|github_pat_[a-z0-9_]{20,}|glpat-[a-z0-9_-]{20,}|aiza[a-z0-9_-]{35}|xox[baprs]-[a-z0-9-]{10,})\b/i;
const PROMPT_INJECTION = /(ignore|disregard).{0,24}(previous|prior).{0,24}(instruction|prompt|rule)/i;

export const FULL_APPLICATION_COVERAGE_ORIGINS = ['http://*/*', 'https://*/*'] as const;

export function normalizePolicyHost(raw: string): string {
  const host = raw.trim().toLowerCase().replace(/\.$/, '');
  if (host.length === 0 || host.length > 253 || host.includes(':') || host.includes('/') ||
      host.includes('@') || host.includes('?') || host.includes('#') || host.includes('[') ||
      host.includes(']')) {
    throw new Error('invalid application host');
  }
  const labels = host.split('.');
  if (labels.length < 2 || labels.some(label => label.length === 0 || label.length > 63 ||
      label.startsWith('-') || label.endsWith('-') || !/^[a-z0-9-]+$/.test(label))) {
    throw new Error('invalid application host');
  }
  return host;
}

export function evaluateApplication(policy: ApplicationPolicy, rawHost: string): ApplicationDecision {
  const host = normalizePolicyHost(rawHost);
  let serviceID = '';
  let serviceDomain = '';
  let intent: ApplicationDecision['intent'] = 'inherit';
  let dependencyMatch = false;

  for (const service of policy.services) {
    for (const domain of [service.domain, ...service.aliases]) {
      if ((host === domain || host.endsWith(`.${domain}`)) && domain.length > serviceDomain.length) {
        serviceID = service.id;
        serviceDomain = domain;
        intent = service.intent;
      }
    }
  }

  if (serviceID === '' && policy.mode === 'allowlist') {
    for (const service of policy.services) {
      if (service.intent !== 'allow') continue;
      for (const dependency of service.dependencies ?? []) {
        const domain = dependency.domain;
        if ((host === domain || host.endsWith(`.${domain}`)) && domain.length > serviceDomain.length) {
          serviceID = service.id;
          serviceDomain = domain;
          intent = service.intent;
          dependencyMatch = true;
        }
      }
    }
  }

  const base = {
    policy_version: policy.version,
    service_id: serviceID,
    service_domain: serviceDomain,
    intent,
    matched: serviceID !== '',
    dependency: dependencyMatch,
  };
  if (policy.mode === 'monitor_only') {
    return {
      ...base,
      disposition: 'monitor',
      reason_code: 'application_monitor_only',
      listed: intent !== 'inherit',
    };
  }
  if (policy.mode === 'allowlist') {
    const listed = intent === 'allow';
    return {
      ...base,
      disposition: listed ? 'allow' : 'block',
      reason_code: listed ? 'application_allowlisted' : 'application_not_allowlisted',
      listed,
    };
  }
  const listed = intent === 'block';
  return {
    ...base,
    disposition: listed ? 'block' : 'allow',
    reason_code: listed ? 'application_denylisted' : 'application_not_denylisted',
    listed,
  };
}

export function effectiveCompiledRules(bundle: SensorBundle): CompiledRuleSet {
  const controls = new Map(bundle.managed_rules.map(control => [control.id, control]));
  const effectiveAction = (control: ManagedRuleControl): 'block' | 'flag' =>
    control.effective_action === 'block' ? 'block' : 'flag';
  return {
    regex: bundle.compiled_rules.regex.flatMap(rule => {
      const control = controls.get(rule.id)!;
      return control.status === 'active' ? [{ ...rule, action: effectiveAction(control) }] : [];
    }),
    combos: bundle.compiled_rules.combos.flatMap(rule => {
      const control = controls.get(rule.id)!;
      return control.status === 'active' ? [{ ...rule, action: effectiveAction(control) }] : [];
    }),
  };
}

export function managedOutcomes(bundle: SensorBundle, matchedRuleIDs: string[]): RuleOutcome[] {
  return managedRuleMatches(bundle, matchedRuleIDs).map(match => match.outcome);
}

export interface RuntimeRuleMatch {
  outcome: RuleOutcome;
  priority: number;
  locked: boolean;
}

// Managed and custom matches are produced independently, but the signed
// priority contract applies to the combined set.  Keep one canonical ordering
// helper so enforcement and every telemetry surface publish the same evidence.
export function orderRuntimeRuleMatches(
  ...groups: RuntimeRuleMatch[][]
): RuntimeRuleMatch[] {
  return sortRuntimeMatches(groups.flat());
}

export function managedRuleMatches(bundle: SensorBundle, matchedRuleIDs: string[]): RuntimeRuleMatch[] {
  const controls = new Map(bundle.managed_rules.map(control => [control.id, control]));
  return sortRuntimeMatches(matchedRuleIDs.flatMap(ruleID => {
    const control = controls.get(ruleID);
    if (!control || control.status !== 'active') return [];
    return [{
      outcome: toOutcome(control.id, control.version, control.configured_action, control.effective_action),
      priority: safeRuntimePriority(control.priority, control.effective_action),
      locked: control.override_locked,
    }];
  }));
}

export function matchingCustomOutcomes(
  rules: CustomRule[],
  text: string,
  applicationID: string,
  assignedRole: string,
): RuleOutcome[] {
  return matchingCustomRuleMatches(rules, text, applicationID, assignedRole).map(match => match.outcome);
}

export function matchingCustomRuleMatches(
  rules: CustomRule[],
  text: string,
  applicationID: string,
  assignedRole: string,
): RuntimeRuleMatch[] {
  const runtime = {
    applicationID: applicationID.toLowerCase(),
    roles: assignedRole ? [assignedRole.toLowerCase()] : [],
    text,
    lowerText: text.toLowerCase(),
  };
  return sortRuntimeMatches(rules.flatMap(rule => {
    if (!conditionsMatch(rule.conditions, runtime) ||
        (!conditionsEmpty(rule.exceptions) && conditionsMatch(rule.exceptions, runtime))) return [];
    return [{
      outcome: toOutcome(
        rule.id,
        String(rule.version),
        rule.configured_action,
        rule.effective_action,
      ),
      priority: safeRuntimePriority(rule.priority, rule.effective_action),
      locked: false,
    }];
  }));
}

// Matches the gateway resolver: a locked effective Block is an absolute floor;
// otherwise the lowest numeric priority wins, with Block breaking equal-priority
// ties. Runtime metadata stays local so event payloads retain their strict wire
// shape.
export function resolveRuntimeRuleAction(matches: RuntimeRuleMatch[]): RuleOutcome['effective_action'] | '' {
  if (matches.some(match => match.locked && match.outcome.effective_action === 'block')) return 'block';
  let best: RuntimeRuleMatch | undefined;
  for (const match of matches) {
    if (!best || match.priority < best.priority ||
        (match.priority === best.priority && match.outcome.effective_action === 'block' &&
          best.outcome.effective_action !== 'block')) {
      best = match;
    }
  }
  return best?.outcome.effective_action ?? '';
}

function toOutcome(
  id: string,
  version: string,
  configured: RuleOutcome['configured_action'],
  effective: RuleOutcome['effective_action'],
): RuleOutcome {
  return {
    rule_id: id,
    rule_version: version,
    configured_action: configured,
    effective_action: effective,
    outcome: effective,
    override_applied: configured !== effective,
  };
}

function sortRuntimeMatches(matches: RuntimeRuleMatch[]): RuntimeRuleMatch[] {
  return matches.sort((left, right) => {
    if (left.priority !== right.priority) return left.priority - right.priority;
    const leftBlocks = left.outcome.effective_action === 'block';
    const rightBlocks = right.outcome.effective_action === 'block';
    if (leftBlocks !== rightBlocks) return leftBlocks ? -1 : 1;
    return left.outcome.rule_id.localeCompare(right.outcome.rule_id);
  });
}

function safeRuntimePriority(value: unknown, action: RuleOutcome['effective_action']): number {
  if (typeof value === 'number' && Number.isSafeInteger(value) && value > 0) return value;
  return action === 'block' ? 1 : 50;
}

type RuleRuntime = { applicationID: string; roles: string[]; text: string; lowerText: string };

function conditionsMatch(conditions: RuleConditions, runtime: RuleRuntime): boolean {
  if (conditionsEmpty(conditions)) return false;
  if (conditions.applications.length > 0 && !conditions.applications.includes(runtime.applicationID)) return false;
  if (conditions.roles.length > 0 && !conditions.roles.some(role => runtime.roles.includes(role))) return false;
  if (conditions.data_types.length > 0 && !conditions.data_types.some(type => dataTypeMatches(type, runtime.text))) return false;
  if (conditions.keywords.length > 0 && !conditions.keywords.some(keyword => runtime.lowerText.includes(keyword))) return false;
  return true;
}

function dataTypeMatches(type: RuleConditions['data_types'][number], text: string): boolean {
  if (type === 'ssn') return SSN.test(text);
  if (type === 'credit_card') return CREDIT_CARD.test(text);
  if (type === 'api_key') return API_KEY.test(text);
  return PROMPT_INJECTION.test(text);
}

function conditionsEmpty(conditions: RuleConditions): boolean {
  return conditions.applications.length + conditions.roles.length + conditions.data_types.length +
    conditions.keywords.length === 0;
}

export function applicationOrigins(policy: ApplicationPolicy): string[] {
  const domains = new Set<string>();
  for (const service of policy.services) {
    domains.add(service.domain);
    for (const alias of service.aliases) domains.add(alias);
  }
  return [...domains].sort().flatMap(domain => [
    `http://*.${domain}/*`,
    `https://*.${domain}/*`,
  ]);
}

export function requiredApplicationOrigins(policy: ApplicationPolicy): string[] {
  if (policy.mode === 'allowlist' || policy.mode === 'monitor_only') {
    return [...FULL_APPLICATION_COVERAGE_ORIGINS];
  }
  return applicationOrigins(policy);
}

export function dynamicApplicationMatches(policy: ApplicationPolicy, permittedOrigins: string[]): string[] {
  const staticDomains = new Set<string>(PACKAGED_APPLICATION_DOMAINS);
  const permitted = new Set(permittedOrigins);
  if (policy.mode === 'monitor_only' && FULL_APPLICATION_COVERAGE_ORIGINS.every(
    origin => permitted.has(origin),
  )) {
    return [...FULL_APPLICATION_COVERAGE_ORIGINS];
  }
  const matches = new Set<string>();
  for (const service of policy.services) {
    for (const domain of [service.domain, ...service.aliases]) {
      for (const scheme of ['http', 'https'] as const) {
        if (scheme === 'https' && staticDomains.has(domain)) continue;
        const covered = permitted.has(`${scheme}://*.${domain}/*`) ||
          permitted.has(`${scheme}://*/*`);
        if (!covered) continue;
        matches.add(`${scheme}://${domain}/*`);
        matches.add(`${scheme}://*.${domain}/*`);
      }
    }
  }
  return [...matches].sort();
}
