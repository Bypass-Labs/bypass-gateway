import { readFileSync } from 'node:fs';
import { describe, expect, test } from 'vitest';

const onboarding = readFileSync(new URL('../onboarding.html', import.meta.url), 'utf8');

function extractFunction(source, name) {
  const start = source.indexOf(`function ${name}(`);
  if (start === -1) throw new Error(`could not find ${name}`);
  const brace = source.indexOf('{', start);
  let depth = 0;
  let end = brace;
  for (; end < source.length; end += 1) {
    const char = source[end];
    if (char === '{') depth += 1;
    if (char === '}') {
      depth -= 1;
      if (depth === 0) {
        end += 1;
        break;
      }
    }
  }
  const definition = source.slice(start, end);
  return new Function(`${definition}; return ${name};`)();
}

function decodeEntities(value) {
  return value
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'")
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&amp;/g, '&');
}

function renderedSource(markup) {
  return decodeEntities(String(markup).replace(/<\/?span[^>]*>/g, ''));
}

const highlightRego = extractFunction(onboarding, 'highlightRego');

describe('onboarding browser-state boundaries', () => {
  test('provisioned credentials and checklist state are tenant-scoped', () => {
    for (const key of ['wcf-app-id', 'wcf-onboarding', 'wcf-ob-tenant-url', 'wcf-ob-app-id', 'wcf-ob-owner']) {
      expect(onboarding).toContain(`provisionStorageKey('${key}', tenantId)`);
      expect(onboarding).not.toContain(`localStorage.setItem('${key}',`);
    }
    expect(onboarding).toContain("String(data?.email || localStorage.getItem('wcf-auth-email') || '').trim().toLowerCase()");
    expect(onboarding).toContain("localStorage.setItem('wcf-tenant', tenantId)");
    expect(onboarding).toContain('for (const key of legacyProvisionStorageKeys) localStorage.removeItem(key)');
  });

  test('manual checklist state is explicitly local progress, not evidence', () => {
    expect(onboarding).toContain("completion_scope: 'local_setup_progress', evidence: false");
    expect(onboarding).toContain('Setup checklist completion is local progress only');
    expect(onboarding).toContain('not evidence of protection or compliance');
  });

  test('copy controls reject blank sources and report success only after clipboard success', () => {
    expect(onboarding).toContain('if (!text) {');
    expect(onboarding).toContain("btn.setAttribute('aria-disabled', 'true')");
    expect(onboarding).toContain('await navigator.clipboard.writeText(text)');
    expect(onboarding).not.toContain('navigator.clipboard.writeText(text).catch');
    expect(onboarding.indexOf('await navigator.clipboard.writeText(text)'))
      .toBeLessThan(onboarding.indexOf("btn.textContent = t('s2.copied')"));
  });

  test('highlightRego preserves readable source text and does not nest token markup', () => {
    const fixture = [
      'package walter',
      'allow if input.note == "class=\\"cm\\"># literal <tag> & more"',
      '# trailing comment',
    ].join('\n');
    const highlighted = highlightRego(fixture);

    expect(renderedSource(highlighted)).toBe(fixture);
    expect((highlighted.match(/<span class="str">/g) || []).length).toBe(1);
    expect((highlighted.match(/<span class="cm">/g) || []).length).toBe(1);
    expect((highlighted.match(/<span class="kw">/g) || []).length).toBeGreaterThan(0);
    expect(highlighted).not.toContain('<span class="str"><span');
    expect(highlighted).not.toContain('<span class="cm"><span');
  });

  test('highlightRego keeps class-like text inside strings instead of corrupting it into comment markup', () => {
    const fixture = 'allow if input.note == "class=\\"cm\\"># literal marker"';
    const highlighted = highlightRego(fixture);

    expect(renderedSource(highlighted)).toBe(fixture);
    expect(highlighted).toMatch(/<span class="str">[\s\S]*# literal marker[\s\S]*<\/span>/);
    expect(highlighted).not.toContain('<span class="cm">');
  });

  test('default policy drawer stays truthful about local draft state and uses a drawer-only Rego viewport', () => {
    expect(onboarding).toContain('.ob-rego-display--drawer');
    expect(onboarding).toContain('class="ob-rego-display ob-rego-display--drawer"');
    expect(onboarding).toContain('pol.default.state.draft');
    expect(onboarding).toContain('pol.default.state.not_enforced');
    expect(onboarding).toContain('pol.default.state.no_evidence');
  });
});
