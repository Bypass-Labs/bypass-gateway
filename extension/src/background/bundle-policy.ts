import type { ComboRule, CompiledRuleSet, NormalizerPolicy, Rule, SensorBundle, SensorRole } from '../shared/types.js';
import { compileBrowserRule } from './browser-regex.js';

const VALID_ACTIONS = new Set(['block', 'flag']);

export function validateSensorBundle(value: unknown): SensorBundle {
  if (!isRecord(value)) throw new Error('bundle must be an object');
  const appID = requiredString(value.app_id, 'bundle App ID is missing');
  const version = requiredString(value.version, 'bundle version is missing');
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

  if (!Array.isArray(value.roles)) throw new Error('bundle roles are invalid');
  const roles = value.roles.map(validateRole);
  if (!isRecord(value.adapters) || !Array.isArray(value.adapters.ai_domains) ||
      !value.adapters.ai_domains.every(nonEmptyString)) {
    throw new Error('bundle adapter domains are invalid');
  }
  const normalizer = validateNormalizer(value.normalizer);

  return {
    app_id: appID,
    version,
    rules,
    compiled_rules: compiled,
    roles,
    adapters: { ai_domains: [...value.adapters.ai_domains] },
    normalizer,
  };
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

function validAction(value: unknown): value is 'block' | 'flag' {
  return typeof value === 'string' && VALID_ACTIONS.has(value);
}
