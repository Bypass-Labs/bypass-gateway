// detector.ts — Phase 0: compile rules as RegExp, normalize, match.
// Phase 1 will upgrade to re2-wasm for full RE2 compatibility.

import type { ComboRule, DetectionVerdict, NormalizerPolicy, Rule, Redaction } from '../shared/types.js';
import { compileBrowserRule } from './browser-regex.js';

let compiledRules: { rule: Rule; re: RegExp }[] = [];
let comboRules: ComboRule[] = [];
let normalizerPolicy: NormalizerPolicy | null = null;
let ready = false;

export function loadRules(rules: Rule[], combos: ComboRule[], normalizer: NormalizerPolicy): void {
  const nextRules: { rule: Rule; re: RegExp }[] = [];
  for (const rule of rules) {
    nextRules.push({ rule, re: compileBrowserRule(rule) });
  }
  if (nextRules.length === 0) throw new Error('policy contains no regex rules');
  const nextNormalizer: NormalizerPolicy = {
    lowercase: normalizer.lowercase,
    confusables: { ...normalizer.confusables },
  };
  compiledRules = nextRules;
  comboRules = combos.map(combo => ({ ...combo, all: [...combo.all] }));
  normalizerPolicy = nextNormalizer;
  ready = true;
}

export function clearRules(): void {
  compiledRules = [];
  comboRules = [];
  normalizerPolicy = null;
  ready = false;
}

export function isRulesReady(): boolean {
  return ready;
}

function normalize(text: string, policy: NormalizerPolicy): string {
  let folded = '';
  for (const character of text) {
    const codePoint = character.codePointAt(0)!;
    if (isInvisible(codePoint)) continue;
    folded += policy.confusables[character] ?? character;
  }
  return policy.lowercase ? folded.toLowerCase() : folded;
}

function isInvisible(codePoint: number): boolean {
  return codePoint === 0x200b || codePoint === 0x200c || codePoint === 0x200d ||
    codePoint === 0x2060 || codePoint === 0xfeff || codePoint === 0x202a ||
    codePoint === 0x202b || codePoint === 0x202c || codePoint === 0x202d ||
    codePoint === 0x202e || codePoint === 0x2066 || codePoint === 0x2067 ||
    codePoint === 0x2068 || codePoint === 0x2069 || codePoint === 0x200e ||
    codePoint === 0x200f || codePoint === 0x00ad ||
    (codePoint >= 0xfe00 && codePoint <= 0xfe0f) ||
    (codePoint >= 0xe0000 && codePoint <= 0xe007f);
}

export function detect(text: string): DetectionVerdict {
  if (!ready || !normalizerPolicy) {
    return {
      action: 'block',
      matched_rules: ['policy-unavailable'],
      redactions: [],
    };
  }

  const norm = normalize(text, normalizerPolicy);
  const matched: string[] = [];
  const redactions: Redaction[] = [];

  for (const { rule, re } of compiledRules) {
    re.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = re.exec(norm)) !== null) {
      if (!matched.includes(rule.id)) matched.push(rule.id);
      redactions.push({ start: m.index, end: m.index + m[0].length, rule_id: rule.id });
      // Avoid infinite loop on zero-length matches.
      if (m[0].length === 0) { re.lastIndex++; }
    }
  }

  for (const combo of comboRules) {
    if (combo.all.every(member => norm.includes(normalize(member, normalizerPolicy!)))) {
      if (!matched.includes(combo.id)) matched.push(combo.id);
    }
  }

  const hasBlock = matched.some(id =>
    compiledRules.find(c => c.rule.id === id)?.rule.action === 'block' ||
    comboRules.find(combo => combo.id === id)?.action === 'block',
  );

  return {
    action: hasBlock ? 'block' : 'allow',
    matched_rules: matched,
    redactions,
  };
}
