import { readFileSync } from 'node:fs';
import vm from 'node:vm';
import { expect, test } from 'vitest';

const root = new URL('../', import.meta.url);
function load(name) {
  const context = { window:{} };
  vm.runInNewContext(readFileSync(new URL(`locales/${name}.js`, root),'utf8'),context);
  return context.window.BypassLocaleCatalogs[name];
}
const placeholders = value => [...String(value).matchAll(/\{(\w+)\}/g)].map(match=>match[1]).sort();
const tags = value => [...String(value).matchAll(/<\/?([a-z][a-z0-9]*)\b[^>]*>/gi)].map(match=>match[0].replace(/\s+[^>]*/,'>'));

test('every dashboard key has Spanish and Modern Standard Arabic copy with exact placeholders and markup',()=>{
  const html=readFileSync(new URL('app.html',root),'utf8');
  const start=html.indexOf('const i18n = {');
  const end=html.indexOf('for (const [language, catalog] of Object.entries(window.BypassLocaleCatalogs.app))',start);
  const context={};vm.runInNewContext(html.slice(start,end)+';globalThis.catalog=i18n;',context);
  const extra=load('app');
  const catalogs=Object.fromEntries(['en','ru','es','ar'].map(language=>[language,{...context.catalog[language],...extra[language]}]));
  for(const [key,english] of Object.entries(catalogs.en)){
    for(const language of ['ru','es','ar']){
      const translated=catalogs[language][key];
      expect(typeof translated,`${language}:${key}`).toBe('string');
      expect(translated?.trim(),`${language}:${key}`).toBeTruthy();
      expect(placeholders(translated),`${language}:${key}`).toEqual(placeholders(english));
      expect(tags(translated),`${language}:${key}`).toEqual(tags(english));
    }
  }
});

test('public translations are complete and preserve dynamic variables',()=>{
  const catalog=JSON.parse(readFileSync(new URL('locales/public.json',root),'utf8'));
  for(const [english,translations] of Object.entries(catalog))for(const language of ['es','ar']){
    expect(translations[language]?.trim(),`${language}:${english}`).toBeTruthy();
    expect(placeholders(translations[language]),`${language}:${english}`).toEqual(placeholders(english));
  }
});

test('workspace preserves every English UI key and variable in Spanish and Arabic',()=>{
  const source=readFileSync(new URL('i18n.js',root),'utf8');
  const start=source.indexOf('export const CATALOG = {');
  const end=source.indexOf('// --- minimal, safe markdown renderer',start);
  const context={};
  vm.runInNewContext(source.slice(start,end).replace('export const','const')+';globalThis.catalog=CATALOG;',context);
  const extra=load('workspace');
  for(const [key,english] of Object.entries(context.catalog.en))for(const language of ['es','ar']){
    expect(extra[language][key]?.trim(),`${language}:${key}`).toBeTruthy();
    expect(placeholders(extra[language][key]),`${language}:${key}`).toEqual(placeholders(english));
    expect(tags(extra[language][key]),`${language}:${key}`).toEqual(tags(english));
  }
});

for(const name of ['workspace','login','onboarding','get-started','join']){
  test(`${name} catalogs have matching Spanish/Arabic keys and placeholders`,()=>{
    const catalog=load(name);
    expect(Object.keys(catalog.es).sort()).toEqual(Object.keys(catalog.ar).sort());
    for(const key of Object.keys(catalog.es)){
      expect(catalog.es[key]?.trim(),`es:${key}`).toBeTruthy();
      expect(catalog.ar[key]?.trim(),`ar:${key}`).toBeTruthy();
      expect(placeholders(catalog.es[key]),key).toEqual(placeholders(catalog.ar[key]));
      expect(tags(catalog.es[key]),key).toEqual(tags(catalog.ar[key]));
    }
  });
}

for (const name of ['login', 'onboarding', 'get-started', 'join']) {
  test(`${name} preserves every English UI key, placeholder and markup in Spanish and Arabic`, () => {
    const extra = load(name);
    let catalogs = extra;
    if (name !== 'join') {
      const html = readFileSync(new URL(`${name}.html`, root), 'utf8');
      const variable = name === 'onboarding' ? 'T' : 'i18n';
      const start = html.indexOf(`${name === 'get-started' ? 'var' : 'const'} ${variable} = {`);
      const marker = name === 'login' ? 'function authMessage(' : name === 'onboarding' ? 'function resolveOnboardingLang(' : 'function getLang(';
      const end = html.indexOf(marker, start);
      expect(start).toBeGreaterThanOrEqual(0);
      expect(end).toBeGreaterThan(start);
      const context = { window: { BypassLocaleCatalogs: { [name]: extra } } };
      vm.runInNewContext(html.slice(start, end) + `;globalThis.catalog=${variable};`, context);
      catalogs = context.catalog;
    }
    for (const [key, english] of Object.entries(catalogs.en)) {
      for (const language of ['es', 'ar']) {
        const translated = catalogs[language][key];
        expect(typeof translated, `${name}:${language}:${key}`).toBe('string');
        expect(translated?.trim(), `${name}:${language}:${key}`).toBeTruthy();
        expect(placeholders(translated), `${name}:${language}:${key}`).toEqual(placeholders(english));
        expect(tags(translated), `${name}:${language}:${key}`).toEqual(tags(english));
      }
    }
  });
}

test('all release signing, validation and recovery states retain arguments in Spanish and Arabic', () => {
  const html = readFileSync(new URL('get-started.html', root), 'utf8');
  const start = html.indexOf('var releaseMessages = {');
  const end = html.indexOf('var releaseMetadataRequest =', start);
  const context = { i18n: load('get-started') };
  vm.runInNewContext(html.slice(start, end) + ';globalThis.catalog=releaseMessages;', context);
  function flatten(object, prefix = '') {
    return Object.fromEntries(Object.entries(object).flatMap(([key, value]) => {
      const path = prefix + key;
      if (typeof value === 'object') return Object.entries(flatten(value, path + '.'));
      return [[path, typeof value === 'function' ? value('{0}', '{1}', '{2}') : value]];
    }));
  }
  const english = flatten(context.catalog.en);
  for (const language of ['es', 'ar']) {
    const translated = flatten(context.catalog[language]);
    expect(Object.keys(translated).sort()).toEqual(Object.keys(english).sort());
    for (const [key, value] of Object.entries(english)) {
      expect(translated[key]?.trim(), `${language}:${key}`).toBeTruthy();
      expect(placeholders(translated[key]), `${language}:${key}`).toEqual(placeholders(value));
      expect(tags(translated[key]), `${language}:${key}`).toEqual(tags(value));
    }
  }
});
