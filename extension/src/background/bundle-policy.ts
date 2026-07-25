import type {
  ApplicationPolicy,
  ApplicationDependency,
  ApplicationDependencyCapability,
  ApplicationService,
  ComboRule,
  CompiledRuleSet,
  CustomRule,
  EvidenceProof,
  ManagedRuleControl,
  NormalizerPolicy,
  PolicyRuleAction,
  Rule,
  RuleConditions,
  SensorBundle,
  SensorRole,
} from '../shared/types.js';
import { compileBrowserRule } from './browser-regex.js';
import { normalizePolicyHost } from './runtime-policy.js';

const VALID_ACTIONS = new Set(['block', 'flag']);
const VALID_POLICY_ACTIONS = new Set(['monitor', 'block']);
const VALID_DATA_TYPES = new Set(['api_key', 'ssn', 'credit_card', 'prompt_injection']);
const VALID_DEPENDENCY_CAPABILITIES = new Set<ApplicationDependencyCapability>([
  'main_frame', 'sub_frame', 'stylesheet', 'script', 'image', 'font',
  'xmlhttprequest', 'ping', 'media', 'websocket', 'webtransport',
]);

export function validateSensorBundle(value: unknown): SensorBundle {
  if (!isRecord(value)) throw new Error('bundle must be an object');
  const appID = requiredString(value.app_id, 'bundle App ID is missing');
  const version = requiredString(value.version, 'bundle version is missing');
  const bundleVersion = requiredString(value.bundle_version, 'runtime bundle version is missing');
  if (!/^sb_[0-9a-f]{32}$/.test(bundleVersion)) throw new Error('runtime bundle version is invalid');
  const policyVersion = requiredString(value.policy_version, 'policy version is missing');
  if (!/^pv_[1-9][0-9]*_[0-9a-f]{16}$/.test(policyVersion)) throw new Error('policy version is invalid');
  const assignedRole = optionalString(value.assigned_role, 'assigned role is invalid');
  const rules = requiredString(value.rules, 'legacy rule payload is missing');
  if (!isRecord(value.compiled_rules)) throw new Error('compiled rule policy is missing');

  const regex = value.compiled_rules.regex;
  const combos = value.compiled_rules.combos;
  if (!Array.isArray(regex) || regex.length === 0) throw new Error('compiled regex rules are empty');
  if (!Array.isArray(combos)) throw new Error('compiled combo rules are missing');

  const compiled: CompiledRuleSet = {
    regex: regex.map(validateRule),
    combos: combos.map(validateCombo),
  };
  const compiledIDs = new Set<string>();
  for (const rule of [...compiled.regex, ...compiled.combos]) {
    if (compiledIDs.has(rule.id)) throw new Error(`duplicate compiled rule ${rule.id}`);
    compiledIDs.add(rule.id);
  }

  if (!Array.isArray(value.roles)) throw new Error('bundle roles are invalid');
  const roles = value.roles.map(validateRole);
  if (new Set(roles.map(role => role.name)).size !== roles.length) throw new Error('bundle roles contain duplicates');
  if (assignedRole !== '' && !roles.some(role => role.name === assignedRole)) {
    throw new Error('assigned role is absent from bundle roles');
  }
  if (!isRecord(value.adapters) || !Array.isArray(value.adapters.ai_domains) ||
      !value.adapters.ai_domains.every(nonEmptyString)) {
    throw new Error('bundle adapter domains are invalid');
  }
  const normalizer = validateNormalizer(value.normalizer);
  const applicationPolicy = validateApplicationPolicy(value.application_policy, policyVersion);
  const expectedDomains = new Set(applicationPolicy.services.flatMap(service => [service.domain, ...service.aliases]));
  const adapterDomains = value.adapters.ai_domains.map((domain, index) =>
    canonicalDomain(domain, `adapter domain ${index}`));
  if (new Set(adapterDomains).size !== adapterDomains.length || adapterDomains.length !== expectedDomains.size ||
      adapterDomains.some(domain => !expectedDomains.has(domain))) {
    throw new Error('bundle adapter domains do not match application policy');
  }
  const managedRulePackVersion = requiredString(
    value.managed_rule_pack_version,
    'managed rule pack version is missing',
  );
  if (!Array.isArray(value.managed_rules)) throw new Error('managed rule controls are missing');
  const managedRules = value.managed_rules.map((control, index) =>
    validateManagedRule(control, index, managedRulePackVersion, compiled));
  if (managedRules.length !== compiledIDs.size ||
      new Set(managedRules.map(control => control.id)).size !== managedRules.length ||
      managedRules.some(control => !compiledIDs.has(control.id))) {
    throw new Error('managed rule controls do not match compiled rule pack');
  }
  if (!Array.isArray(value.custom_rules) || value.custom_rules.length > 1_000) {
    throw new Error('custom rules are invalid');
  }
  const customRules = value.custom_rules.map(validateCustomRule);
  if (new Set(customRules.map(rule => rule.id)).size !== customRules.length ||
      customRules.some(rule => compiledIDs.has(rule.id))) {
    throw new Error('custom rule identities are invalid');
  }
  const evidenceProof = validateEvidenceProof(value.evidence_proof);

  return {
    app_id: appID,
    version,
    bundle_version: bundleVersion,
    policy_version: policyVersion,
    assigned_role: assignedRole,
    rules,
    compiled_rules: compiled,
    roles,
    adapters: { ai_domains: adapterDomains },
    normalizer,
    application_policy: applicationPolicy,
    managed_rule_pack_version: managedRulePackVersion,
    managed_rules: managedRules,
    custom_rules: customRules,
    evidence_proof: evidenceProof,
  };
}

function validateEvidenceProof(value: unknown): EvidenceProof {
  if (!isRecord(value) || value.version !== '1' ||
      !nonEmptyString(value.key_id) || value.key_id.length > 128 ||
      !/^[A-Za-z0-9._-]+$/.test(value.key_id) ||
      typeof value.signature !== 'string' || !/^[A-Za-z0-9_-]{86}$/.test(value.signature)) {
    throw new Error('bundle evidence proof is invalid');
  }
  return { version: '1', key_id: value.key_id, signature: value.signature };
}

function validateRule(value: unknown, index: number): Rule {
  if (!isRecord(value) || !nonEmptyString(value.id) || !nonEmptyString(value.pattern) ||
      !nonEmptyString(value.severity) || !validAction(value.action)) {
    throw new Error(`compiled regex rule ${index} is invalid`);
  }
  const rule: Rule = {
    id: value.id,
    pattern: value.pattern,
    severity: value.severity,
    action: value.action,
  };
  // Compile during signed-payload validation so an incompatible policy can
  // never replace the durable cache before the service worker applies it.
  compileBrowserRule(rule);
  return rule;
}

function validateNormalizer(value: unknown): NormalizerPolicy {
  if (!isRecord(value) || Array.isArray(value) || typeof value.lowercase !== 'boolean' ||
      !isRecord(value.confusables) || Array.isArray(value.confusables)) {
    throw new Error('bundle normalizer is invalid');
  }

  const entries = Object.entries(value.confusables);
  if (entries.length === 0 || entries.length > 2_000) {
    throw new Error('bundle normalizer confusables are invalid');
  }
  const confusables: Record<string, string> = {};
  for (const [source, replacement] of entries) {
    const codePoints = Array.from(source);
    const sourceCodePoint = source.codePointAt(0);
    if (codePoints.length !== 1 || sourceCodePoint === undefined || sourceCodePoint < 0x80 ||
        (sourceCodePoint >= 0xd800 && sourceCodePoint <= 0xdfff) ||
        typeof replacement !== 'string' || replacement.length === 0 || replacement.length > 16 ||
        !/^[\x00-\x7f]+$/.test(replacement)) {
      throw new Error(`bundle normalizer confusable ${JSON.stringify(source)} is invalid`);
    }
    confusables[source] = replacement;
  }
  return { lowercase: value.lowercase, confusables };
}

function validateCombo(value: unknown, index: number): ComboRule {
  if (!isRecord(value) || !nonEmptyString(value.id) || !nonEmptyString(value.severity) ||
      !validAction(value.action) || !Array.isArray(value.all) || value.all.length === 0 ||
      !value.all.every(nonEmptyString)) {
    throw new Error(`compiled combo rule ${index} is invalid`);
  }
  return {
    id: value.id,
    all: [...value.all],
    severity: value.severity,
    action: value.action,
  };
}

function validateRole(value: unknown, index: number): SensorRole {
  if (!isRecord(value) || !nonEmptyString(value.name) || typeof value.sensitive !== 'boolean' ||
      (value.when !== undefined && typeof value.when !== 'string')) {
    throw new Error(`bundle role ${index} is invalid`);
  }
  return {
    name: value.name,
    sensitive: value.sensitive,
    ...(value.when !== undefined ? { when: value.when } : {}),
  };
}

function validateApplicationPolicy(value: unknown, policyVersion: string): ApplicationPolicy {
  if (!isRecord(value) || !nonEmptyString(value.version) ||
      !['allowlist', 'denylist', 'monitor_only'].includes(String(value.mode)) ||
      !Array.isArray(value.services) || value.services.length > 4_096) {
    throw new Error('application policy is invalid');
  }
  if (!value.version.startsWith(`${policyVersion}.apps_`) ||
      !/^[0-9a-f]{12}$/.test(value.version.slice(`${policyVersion}.apps_`.length))) {
    throw new Error('application policy version is not bound to lifecycle policy');
  }
  const services = value.services.map(validateApplicationService);
  if (new Set(services.map(service => service.id)).size !== services.length) {
    throw new Error('application policy contains duplicate services');
  }
  const identityDomains = services.flatMap(service => [service.domain, ...service.aliases]);
  const dependencyDomains = services.flatMap(service =>
    service.dependencies.map(dependency => dependency.domain));
  const domains = [...identityDomains, ...dependencyDomains];
  if (domains.length > 4_000 || new Set(identityDomains).size !== identityDomains.length ||
      new Set(dependencyDomains).size !== dependencyDomains.length ||
      dependencyDomains.some(dependency =>
        identityDomains.some(identity => domainsOverlap(dependency, identity)))) {
    throw new Error('application policy contains invalid domain inventory');
  }
  return {
    version: value.version,
    mode: value.mode as ApplicationPolicy['mode'],
    services,
  };
}

function domainsOverlap(left: string, right: string): boolean {
  return left === right || left.endsWith(`.${right}`) || right.endsWith(`.${left}`);
}

function validateApplicationService(value: unknown, index: number): ApplicationService {
  if (!isRecord(value) || !validIdentifier(value.id) ||
      !['inherit', 'allow', 'block'].includes(String(value.intent)) ||
      (value.aliases !== undefined && !Array.isArray(value.aliases)) ||
      (value.dependencies !== undefined && !Array.isArray(value.dependencies))) {
    throw new Error(`application service ${index} is invalid`);
  }
  const domain = canonicalDomain(value.domain, `application service ${index} domain`);
  const rawAliases = value.aliases === undefined ? [] : value.aliases;
  if (rawAliases.length > 32) throw new Error(`application service ${index} has too many aliases`);
  const aliases = rawAliases.map((alias, aliasIndex) =>
    canonicalDomain(alias, `application service ${index} alias ${aliasIndex}`));
  if (new Set(aliases).size !== aliases.length || aliases.includes(domain)) {
    throw new Error(`application service ${index} aliases are invalid`);
  }
  const rawDependencies = value.dependencies === undefined ? [] : value.dependencies;
  if (rawDependencies.length > 64) {
    throw new Error(`application service ${index} has too many dependencies`);
  }
  const dependencies = rawDependencies.map((dependency, dependencyIndex) =>
    validateApplicationDependency(dependency, index, dependencyIndex));
  const dependencyDomains = dependencies.map(dependency => dependency.domain);
  if (new Set(dependencyDomains).size !== dependencies.length || dependencyDomains.includes(domain) ||
      dependencyDomains.some(dependency => aliases.includes(dependency)) ||
      dependencyDomains.some((dependency, dependencyIndex) =>
        dependencyIndex > 0 && dependency <= dependencyDomains[dependencyIndex - 1])) {
    throw new Error(`application service ${index} dependencies are invalid`);
  }
  return {
    id: value.id,
    domain,
    aliases,
    dependencies,
    intent: value.intent as ApplicationService['intent'],
  };
}

function validateApplicationDependency(
  value: unknown,
  serviceIndex: number,
  dependencyIndex: number,
): ApplicationDependency {
  const label = `application service ${serviceIndex} dependency ${dependencyIndex}`;
  if (!isRecord(value) || !Array.isArray(value.capabilities) ||
      value.capabilities.length === 0 || value.capabilities.length > 16 ||
      !value.capabilities.every(capability =>
        typeof capability === 'string' &&
        VALID_DEPENDENCY_CAPABILITIES.has(capability as ApplicationDependencyCapability))) {
    throw new Error(`${label} is invalid`);
  }
  const capabilities = value.capabilities as ApplicationDependencyCapability[];
  if (new Set(capabilities).size !== capabilities.length || capabilities.some(
    (capability, index) => index > 0 && capability <= capabilities[index - 1],
  )) {
    throw new Error(`${label} capabilities are not canonical`);
  }
  return {
    domain: canonicalDomain(value.domain, `${label} domain`),
    capabilities: [...capabilities],
  };
}

function validateManagedRule(
  value: unknown,
  index: number,
  packVersion: string,
  compiled: CompiledRuleSet,
): ManagedRuleControl {
  if (!isRecord(value) || !validIdentifier(value.id) || value.version !== packVersion ||
      !['active', 'disabled'].includes(String(value.status)) ||
      !validPolicyAction(value.configured_action) || !validPolicyAction(value.effective_action) ||
      typeof value.override_locked !== 'boolean') {
    throw new Error(`managed rule control ${index} is invalid`);
  }
  const compiledRule = [...compiled.regex, ...compiled.combos].find(rule => rule.id === value.id);
  if (!compiledRule) throw new Error(`managed rule control ${index} is unknown`);
  // The pack's lock denotes the non-bypassable global-override floor; it does
  // not prevent an administrator from changing this rule's lifecycle state.
  // The signed server control is authoritative for active/disabled and
  // monitor/block configuration, while the static pack fixes lock identity.
  if (value.override_locked !== (compiledRule.action === 'block')) {
    throw new Error(`managed rule ${value.id} lock does not match compiled pack`);
  }
  return {
    id: value.id,
    version: value.version,
    status: value.status as ManagedRuleControl['status'],
    configured_action: value.configured_action,
    effective_action: value.effective_action,
    override_locked: value.override_locked,
    priority: validPriority(value.priority, priorityForSeverity(compiledRule.severity),
      `managed rule control ${index} priority`),
  };
}

function validateCustomRule(value: unknown, index: number): CustomRule {
  if (!isRecord(value) || !validIdentifier(value.id) || !Number.isSafeInteger(value.version) ||
      Number(value.version) < 1 || value.status !== 'active' ||
      !validPolicyAction(value.configured_action) || !validPolicyAction(value.effective_action)) {
    throw new Error(`custom rule ${index} is invalid`);
  }
  return {
    id: value.id,
    version: value.version as number,
    status: 'active',
    configured_action: value.configured_action,
    effective_action: value.effective_action,
    // Old cached bundles predate priority. Prefer an existing Block over an
    // unknown legacy Monitor until the next signed sync can supply the exact
    // server priority; new bundles always carry an explicit value.
    priority: validPriority(value.priority, value.effective_action === 'block' ? 1 : 50,
      `custom rule ${index} priority`),
    conditions: validateConditions(value.conditions, false, `custom rule ${index} conditions`),
    exceptions: validateConditions(value.exceptions, true, `custom rule ${index} exceptions`),
  };
}

function validateConditions(value: unknown, allowEmpty: boolean, label: string): RuleConditions {
  if (!isRecord(value) || !Array.isArray(value.applications) || !Array.isArray(value.roles) ||
      !Array.isArray(value.data_types) || !Array.isArray(value.keywords)) throw new Error(`${label} are invalid`);
  const applications = conditionValues(value.applications, 128, label);
  const roles = conditionValues(value.roles, 128, label);
  const dataTypes = conditionValues(value.data_types, 16, label);
  if (dataTypes.some(type => !VALID_DATA_TYPES.has(type))) throw new Error(`${label} contain an invalid data type`);
  const keywords = conditionValues(value.keywords, 20, label);
  if (keywords.some(keyword => keyword.length < 2)) throw new Error(`${label} contain a short keyword`);
  if (!allowEmpty && applications.length + roles.length + dataTypes.length + keywords.length === 0) {
    throw new Error(`${label} are empty`);
  }
  return {
    applications,
    roles,
    data_types: dataTypes as RuleConditions['data_types'],
    keywords,
  };
}

function conditionValues(value: unknown[], maxItems: number, label: string): string[] {
  if (value.length > maxItems || !value.every(item => typeof item === 'string' && item.length > 0 &&
      item.length <= 128 && item === item.trim().toLowerCase() && !hasControl(item))) {
    throw new Error(`${label} contain invalid values`);
  }
  if (new Set(value).size !== value.length) throw new Error(`${label} contain duplicate values`);
  return [...value] as string[];
}

function canonicalDomain(value: unknown, label: string): string {
  if (typeof value !== 'string') throw new Error(`${label} is invalid`);
  const normalized = normalizePolicyHost(value);
  if (normalized !== value) throw new Error(`${label} is not canonical`);
  return normalized;
}

function validIdentifier(value: unknown): value is string {
  return typeof value === 'string' && value.length > 0 && value.length <= 128 && value === value.trim() &&
    !hasControl(value);
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null;
}

function nonEmptyString(value: unknown): value is string {
  return typeof value === 'string' && value.trim().length > 0;
}

function requiredString(value: unknown, message: string): string {
  if (!nonEmptyString(value)) throw new Error(message);
  return value;
}

function optionalString(value: unknown, message: string): string {
  if (typeof value !== 'string' || value.length > 128 || hasControl(value) || value !== value.trim()) {
    throw new Error(message);
  }
  return value;
}

function validAction(value: unknown): value is 'block' | 'flag' {
  return typeof value === 'string' && VALID_ACTIONS.has(value);
}

function validPolicyAction(value: unknown): value is PolicyRuleAction {
  return typeof value === 'string' && VALID_POLICY_ACTIONS.has(value);
}

function validPriority(value: unknown, fallback: number, label: string): number {
  if (value === undefined) return fallback;
  if (!Number.isSafeInteger(value) || (value as number) <= 0) throw new Error(`${label} is invalid`);
  return value as number;
}

function priorityForSeverity(severity: string): number {
  switch (severity.toLowerCase()) {
    case 'critical': return 10;
    case 'high': return 20;
    case 'medium': return 30;
    case 'low': return 40;
    default: return 50;
  }
}

function hasControl(value: string): boolean {
  return /[\x00-\x1f\x7f]/.test(value);
}
