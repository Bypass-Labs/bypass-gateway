/* Explicit page languages and authenticated account preferences. No browser-global default. */
(function (global) {
  'use strict';
  const languages = Object.freeze({ en: 'English', ru: 'Русский', es: 'Español', ar: 'العربية الفصحى' });
  const routes = new Set(['/', '/platform', '/security', '/productivity', '/cost-savings', '/contact', '/docs', '/get-started', '/login', '/onboarding', '/join', '/app', '/demo', '/workspace']);
  const prefix = /^\/(ru|es|ar)(?=\/|$)/;

  function valid(language) {
    return typeof language === 'string' && Object.hasOwn(languages, language);
  }

  function explicit(href = global.location.href) {
    const url = new URL(href, global.location.origin);
    const pathLanguage = url.pathname.match(prefix)?.[1];
    if (pathLanguage) return pathLanguage;
    const queryLanguage = url.searchParams.get('lang');
    return valid(queryLanguage) ? queryLanguage : '';
  }

  function resolve(preference = '') {
    return explicit() || (valid(preference) ? preference : 'en');
  }

  function localize(href, language = resolve()) {
    if (!valid(language)) throw new TypeError('Unsupported interface language');
    if (!href || href.startsWith('#')) return href;
    const url = new URL(href, global.location.origin);
    if (url.origin !== global.location.origin || url.username || url.password) return href;
    const path = url.pathname.replace(prefix, '') || '/';
    if (!routes.has(path)) return href;
    // Provider redirect registrations remain at /login. Never rewrite callback payloads.
    if (path === '/login' && (url.searchParams.has('code') || url.searchParams.has('state') ||
        new URLSearchParams(url.hash.slice(1)).has('code') || new URLSearchParams(url.hash.slice(1)).has('state'))) return href;
    url.pathname = language === 'en' ? path : '/' + language + path;
    url.searchParams.delete('lang');
    return url.pathname + url.search + url.hash;
  }

  function apply(language, root = global.document) {
    if (!valid(language)) throw new TypeError('Unsupported interface language');
    const document = root.ownerDocument || root;
    document.documentElement.lang = language;
    document.documentElement.dir = language === 'ar' ? 'rtl' : 'ltr';
    root.querySelectorAll('a[href]:not([data-locale-fixed])').forEach(link => {
      link.setAttribute('href', localize(link.getAttribute('href'), language));
    });
    root.querySelectorAll('pre, code, kbd, samp, input[type=email], input[type=url], input[type=password], input[type=number], [data-ltr]').forEach(element => {
      element.setAttribute('dir', 'ltr');
    });
    root.querySelectorAll('textarea:not([dir]), input[type=text]:not([dir]), [data-user-content]:not([dir])').forEach(element => {
      element.setAttribute('dir', 'auto');
    });
  }

  global.BypassLocale = Object.freeze({ languages, valid, explicit, resolve, localize, apply });
  if (global.document) {
    global.document.documentElement.lang = resolve();
    global.document.documentElement.dir = resolve() === 'ar' ? 'rtl' : 'ltr';
  }
})(globalThis);
