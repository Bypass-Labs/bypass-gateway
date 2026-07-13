import type { Rule } from '../shared/types.js';

export function compileBrowserRule(rule: Pick<Rule, 'id' | 'pattern'>): RegExp {
  // Go's RE2 accepts leading inline flags while JavaScript requires flags in
  // the RegExp constructor. Bundled rules are case-insensitive today.
  let pattern = rule.pattern;
  const enabledFlags = new Set(['g', 'i']);
  let leadingFlags: RegExpMatchArray | null;
  while ((leadingFlags = pattern.match(/^\(\?([ims]+)\)/)) !== null) {
    for (const flag of leadingFlags[1]) enabledFlags.add(flag);
    pattern = pattern.slice(leadingFlags[0].length);
  }
  try {
    if (/\(\?[a-zA-Z-]+(?:\)|:)/.test(pattern)) {
      throw new Error('unsupported inline flags');
    }
    if (/\\[pP]\{/.test(pattern)) enabledFlags.add('u');
    return new RegExp(pattern, [...enabledFlags].join(''));
  } catch (error) {
    throw new Error(`rule ${rule.id} is not browser-compatible: ${String(error)}`);
  }
}
