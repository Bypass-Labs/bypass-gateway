import { readFileSync } from 'node:fs';
import { describe, expect, test } from 'vitest';

const onboarding = readFileSync(new URL('../onboarding.html', import.meta.url), 'utf8');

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
});
