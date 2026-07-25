// detector.ts — Phase 0: compile rules as RegExp, normalize, match.
// Phase 1 will upgrade to re2-wasm for full RE2 compatibility.

import type { ComboRule, DetectionVerdict, NormalizerPolicy, Rule, Redaction } from '../shared/types.js';
import { compileBrowserRule } from './browser-regex.js';

let compiledRules: { rule: Rule; re: RegExp }[] = [];
let comboRules: ComboRule[] = [];
let normalizerPolicy: NormalizerPolicy | null = null;
let ready = false;

const MAX_INPUT_BYTES = 64 * 1024;
const DECODE_MAX_PASSES = 3;
const DECODE_MIN_BYTES = 256;
const HEX_ESCAPE_MARKER = 'hex-escape-signal';
const BASE64_TOKEN = /[A-Za-z0-9+/]{16,}={0,2}/g;
const URL_ENCODED_TOKEN = /(?:%[0-9A-Fa-f]{2}){3,}/g;
const HEX_ESCAPE_TOKEN = /(?:\\x[0-9A-Fa-f]{2}){3,}/g;
const UNICODE_ESCAPE_TOKEN = /(?:\\u[0-9A-Fa-f]{4}){4,}/g;
const HTML_ENTITY_TOKEN = /&(?:#[0-9]{1,6}|#x[0-9A-Fa-f]{1,6}|[A-Za-z][A-Za-z0-9]{1,10});/g;
const LEET: Record<string, string> = {
  '0': 'o', '1': 'i', '3': 'e', '4': 'a', '5': 's', '7': 't', '@': 'a', '$': 's', '!': 'i',
};
const HTML_ENTITIES: Record<string, string> = {
  amp: '&', apos: "'", copy: '©', gt: '>', hellip: '…', lt: '<', nbsp: '\u00a0',
  quot: '"', reg: '®', trade: '™', newline: '\n', tab: '\t',
};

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

// This mirrors the gateway's fixed Tier-1 pipeline: invisibles → homoglyph →
// decode → deobfuscate → markup → lowercase. The signed policy carries the
// tenant-specific confusable table; the remaining bounded transforms are part
// of the versioned extension/gateway enforcement contract.
export function normalizeForDetection(text: string, policy: NormalizerPolicy): string {
  if (utf8Length(text) > MAX_INPUT_BYTES) throw new Error('input exceeds normalizer limit');
  let folded = '';
  for (const character of text) {
    const codePoint = character.codePointAt(0)!;
    if (isInvisible(codePoint)) continue;
    folded += policy.confusables[character] ?? character;
  }
  const decoded = decode(folded);
  const deobfuscated = collapseRepeated(collapseSeparated(applyLeetspeak(decoded)));
  const unmarked = stripMarkup(deobfuscated);
  return policy.lowercase ? unmarked.toLowerCase() : unmarked;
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

function decode(input: string): string {
  const limit = Math.max(DECODE_MIN_BYTES, utf8Length(input) * 4);
  let current = input;
  let produced = 0;
  for (let pass = 0; pass < DECODE_MAX_PASSES; pass++) {
    const result = decodeOnePass(current);
    produced += result.produced;
    if (produced > limit) throw new Error('encoded input exceeds normalizer limit');
    if (!result.changed) return current;
    current = result.value;
  }
  if (decodeOnePass(current).changed) throw new Error('encoded input exceeds normalizer depth');
  return current;
}

function decodeOnePass(input: string): { value: string; produced: number; changed: boolean } {
  let output = input;
  let produced = 0;
  let changed = false;

  const base64 = replaceDecoded(output, BASE64_TOKEN, token => {
    const decoded = decodeBase64(token);
    return decoded === null ? null : ` ${decoded} `;
  });
  output = base64.value;
  produced += base64.produced;
  changed ||= base64.changed;

  const url = replaceDecoded(output, URL_ENCODED_TOKEN, token => {
    try {
      return decodeURIComponent(token.replace(/\+/g, ' '));
    } catch {
      return null;
    }
  });
  output = url.value;
  produced += url.produced;
  changed ||= url.changed;

  const hex = replaceDecoded(output, HEX_ESCAPE_TOKEN, token =>
    ` ${HEX_ESCAPE_MARKER} ${token.replace(/\\x([0-9a-f]{2})/gi, (_whole, digits: string) =>
      String.fromCharCode(Number.parseInt(digits, 16)))} `,
  );
  output = hex.value;
  produced += hex.produced;
  changed ||= hex.changed;

  // Keep the same provenance contract as the gateway normalizer: repeated
  // Unicode escapes are decoded, but only ASCII/control-bearing runs receive
  // the obfuscation marker. JSON serializers commonly escape benign CJK and
  // emoji, which must not become security signals.
  const unicode = replaceDecoded(output, UNICODE_ESCAPE_TOKEN, token => {
    const decoded = decodeUnicodeEscapes(token);
    const suspicious = Array.from(decoded).some(character => character.codePointAt(0)! <= 0x7f);
    return ` ${suspicious ? `${HEX_ESCAPE_MARKER} ` : ''}${decoded} `;
  });
  output = unicode.value;
  produced += unicode.produced;
  changed ||= unicode.changed;

  const html = decodeHtmlEntities(output);
  output = html.value;
  produced += html.produced;
  changed ||= html.changed;

  return { value: output, produced, changed };
}

function decodeUnicodeEscapes(token: string): string {
  let decoded = '';
  for (const match of token.matchAll(/\\u([0-9A-Fa-f]{4})/g)) {
    decoded += String.fromCharCode(Number.parseInt(match[1], 16));
  }
  return decoded;
}

function replaceDecoded(
  input: string,
  pattern: RegExp,
  decodeToken: (token: string) => string | null,
): { value: string; produced: number; changed: boolean } {
  let previous = 0;
  let output = '';
  let produced = 0;
  let changed = false;
  for (const match of input.matchAll(pattern)) {
    const token = match[0];
    const replacement = decodeToken(token);
    if (replacement === null || match.index === undefined) continue;
    output += input.slice(previous, match.index);
    output += replacement;
    previous = match.index + token.length;
    produced += utf8Length(replacement);
    changed = true;
  }
  return changed ? { value: output + input.slice(previous), produced, changed } : {
    value: input, produced: 0, changed: false,
  };
}

function decodeBase64(token: string): string | null {
  try {
    const padded = token.length % 4 === 0 ? token : `${token}${'='.repeat(4 - token.length % 4)}`;
    const bytes = atob(padded);
    if (!mostlyPrintable(bytes)) return null;
    return bytes;
  } catch {
    return null;
  }
}

function mostlyPrintable(value: string): boolean {
  if (value.length === 0) return false;
  let printable = 0;
  for (let index = 0; index < value.length; index++) {
    const code = value.charCodeAt(index);
    if (code === 0x09 || code === 0x0a || code === 0x0d || (code >= 0x20 && code <= 0x7e)) printable++;
  }
  return printable * 5 >= value.length * 4;
}

function decodeHtmlEntities(input: string): { value: string; produced: number; changed: boolean } {
  let changed = false;
  const value = input.replace(HTML_ENTITY_TOKEN, entity => {
    const decoded = decodeHtmlEntity(entity);
    if (decoded === null) return entity;
    changed = true;
    return decoded;
  });
  return { value, produced: Math.max(0, utf8Length(value) - utf8Length(input)), changed };
}

function decodeHtmlEntity(entity: string): string | null {
  const body = entity.slice(1, -1);
  if (body.startsWith('#x') || body.startsWith('#X')) return codePointEntity(body.slice(2), 16);
  if (body.startsWith('#')) return codePointEntity(body.slice(1), 10);
  return HTML_ENTITIES[body.toLowerCase()] ?? null;
}

function codePointEntity(digits: string, radix: number): string | null {
  const codePoint = Number.parseInt(digits, radix);
  if (!Number.isSafeInteger(codePoint) || codePoint < 0 || codePoint > 0x10ffff ||
      (codePoint >= 0xd800 && codePoint <= 0xdfff)) return null;
  return String.fromCodePoint(codePoint);
}

function applyLeetspeak(input: string): string {
  const characters = Array.from(input);
  return characters.map((character, index) => {
    const replacement = LEET[character];
    if (!replacement) return character;
    return isASCIILetter(characters[index - 1] ?? '') || isASCIILetter(characters[index + 1] ?? '') ?
      replacement : character;
  }).join('');
}

function collapseSeparated(input: string): string {
  const characters = Array.from(input);
  const output: string[] = [];
  let index = 0;
  while (index < characters.length) {
    if (isASCIILetter(characters[index])) {
      let end = index;
      let count = 1;
      let separator = '';
      while (end + 2 < characters.length && isASCIILetter(characters[end + 2]) &&
          (characters[end + 1] === '.' || characters[end + 1] === ' ')) {
        if (count === 1) separator = characters[end + 1];
        else if (characters[end + 1] !== separator) break;
        end += 2;
        count++;
      }
      while (count >= 2 && end + 1 < characters.length && isASCIILetter(characters[end + 1])) {
        end -= 2;
        count--;
      }
      if (count >= 4) {
        for (let member = index; member <= end; member += 2) output.push(characters[member]);
        index = end + 1;
        continue;
      }
    }
    output.push(characters[index]);
    index++;
  }
  return output.join('');
}

function collapseRepeated(input: string): string {
  const characters = Array.from(input);
  const output: string[] = [];
  for (let index = 0; index < characters.length;) {
    const character = characters[index];
    if (!isASCIILetter(character)) {
      output.push(character);
      index++;
      continue;
    }
    let end = index + 1;
    while (end < characters.length && characters[end] === character) end++;
    if (end - index >= 3) output.push(character);
    else output.push(...characters.slice(index, end));
    index = end;
  }
  return output.join('');
}

function stripMarkup(input: string): string {
  return input
    .replace(/<[^>]{0,200}>/g, ' ')
    .replace(/!\[([^\]]{0,200})\]\(([^)\s]{0,500})\)/g, '$1')
    .replace(/\[([^\]]{0,200})\]\(([^)\s]{0,500})\)/g, '$1')
    .replace(/(\*\*|__|\*|_|`)/g, '');
}

function isASCIILetter(value: string): boolean {
  return value.length === 1 && ((value >= 'a' && value <= 'z') || (value >= 'A' && value <= 'Z'));
}

function utf8Length(value: string): number {
  return new TextEncoder().encode(value).byteLength;
}

export function detect(text: string): DetectionVerdict {
  if (!ready || !normalizerPolicy) {
    return {
      action: 'block',
      matched_rules: ['policy-unavailable'],
      redactions: [],
    };
  }

  let norm: string;
  try {
    norm = normalizeForDetection(text, normalizerPolicy);
  } catch {
    return { action: 'block', matched_rules: ['normalization-unavailable'], redactions: [] };
  }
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
    if (combo.all.every(member => norm.includes(normalizeForDetection(member, normalizerPolicy!)))) {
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
