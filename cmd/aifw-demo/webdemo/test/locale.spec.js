import { readFileSync } from 'node:fs';
import vm from 'node:vm';
import { describe, expect, test } from 'vitest';

function localeAt(href, stored = 'ar') {
  const location = new URL(href, 'https://gateway.bypasslabs.ai');
  const context = vm.createContext({ URL, URLSearchParams, location, localStorage: { getItem: () => stored }, navigator: { language: 'ar-SA' } });
  vm.runInContext(readFileSync(new URL('../assets/locale.js', import.meta.url), 'utf8'), context);
  return context.BypassLocale;
}

describe('explicit language links and personal defaults', () => {
  test('unprefixed public pages stay English despite browser language and old global preferences', () => {
    for (const path of ['/', '/login', '/docs', '/get-started']) {
      expect(localeAt(path).resolve()).toBe('en');
    }
  });

  test.each(['ru', 'es', 'ar'])('%s prefix wins over query and account preference', language => {
    const locale = localeAt(`/${language}/app?tenant=acme&lang=en`);
    expect(locale.explicit()).toBe(language);
    expect(locale.resolve('ru')).toBe(language);
    expect(localeAt(`/${language}`).resolve()).toBe(language);
  });

  test('legacy explicit links still work without reading or writing stored preferences', () => {
    expect(localeAt('/app?lang=es').resolve('ar')).toBe('es');
    expect(localeAt('/app?lang=invalid').resolve('ar')).toBe('ar');
    expect(localeAt('/app').resolve('es')).toBe('es');
    expect(localeAt('/app').resolve('invalid')).toBe('en');
  });

  test('language is a complete path segment, never a guessed country or browser locale', () => {
    expect(localeAt('/arabic').explicit()).toBe('');
    expect(localeAt('/arbitrary/docs').explicit()).toBe('');
    expect(localeAt('/es-MX/docs').explicit()).toBe('');
    expect(localeAt('/ruled').resolve()).toBe('en');
  });

  test('locale links retain tenant, view, query values and private fragments', () => {
    const locale = localeAt('/ar');
    expect(locale.localize('/app?tenant=acme&view=rules&lang=ru#rule-123', 'es'))
      .toBe('/es/app?tenant=acme&view=rules#rule-123');
    expect(locale.localize('/ru/join?source=settings#invite=opaque', 'ar'))
      .toBe('/ar/join?source=settings#invite=opaque');
    expect(locale.localize('/ar/docs#policies', 'en')).toBe('/docs#policies');
    expect(locale.localize('/', 'es')).toBe('/es/');
    expect(locale.localize('/ru/', 'en')).toBe('/');
  });

  test('does not rewrite registered OAuth callbacks, external links, APIs or artifact paths', () => {
    const locale = localeAt('/ar');
    for (const path of [
      'https://accounts.google.com/login', 'http://localhost:8401', 'mailto:info@bypasslabs.ai',
      '/api/auth/session', '/downloads/wcf-client.msi', '/assets/brand.css', '/static/api.js',
      '/super-admin', '/unknown', '#section',
    ]) expect(locale.localize(path, 'ar')).toBe(path);
    expect(locale.localize('/login?code=provider-code&state=provider-state', 'ar'))
      .toBe('/login?code=provider-code&state=provider-state');
    expect(locale.localize('/login#code=provider-code&state=provider-state', 'es'))
      .toBe('/login#code=provider-code&state=provider-state');
  });

  test('rejects unknown output languages instead of creating misleading links', () => {
    expect(() => localeAt('/').localize('/app', 'xx')).toThrow();
    expect(localeAt('/').valid('ar')).toBe(true);
    expect(localeAt('/').valid('ar-SA')).toBe(false);
  });
});
