// detector.ts — Phase 0: compile rules as RegExp, normalize, match.
// Phase 1 will upgrade to re2-wasm for full RE2 compatibility.

import type { DetectionVerdict, Rule, Redaction } from '../shared/types.js';

let compiledRules: { rule: Rule; re: RegExp }[] = [];

export function loadRules(rules: Rule[]): void {
  compiledRules = [];
  for (const rule of rules) {
    // Strip (?i) inline flag — JS doesn't support it; the 'i' flag covers it.
    const pattern = rule.pattern.replace(/\(\?[imsx]+\)/g, '');
    // Use 'u' flag when pattern uses Unicode property escapes (\p{...}).
    const flags = pattern.includes('\\p{') ? 'giu' : 'gi';
    try {
      compiledRules.push({ rule, re: new RegExp(pattern, flags) });
    } catch (_) {
      // Skip rules with syntax JS can't handle (e.g. RE2-only features).
    }
  }
}

function normalize(text: string, lowercase: boolean): string {
  // Phase 0: lowercase only. Phase 1 adds homoglyph normalization + decode.
  return lowercase ? text.toLowerCase() : text;
}

export function detect(text: string, lowercase: boolean = true): DetectionVerdict {
  const norm = normalize(text, lowercase);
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

  const hasBlock = matched.some(id => compiledRules.find(c => c.rule.id === id)?.rule.action === 'block');

  return {
    action: hasBlock ? 'block' : 'allow',
    matched_rules: matched,
    redactions,
  };
}
