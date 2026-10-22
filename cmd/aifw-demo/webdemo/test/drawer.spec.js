import { afterEach, test, expect, describe, vi } from 'vitest';
import { drawerRoute, drawerTransition, embedURL, mountDrawerHost } from '../drawer.js';

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

describe('drawerTransition', () => {
  test('closed → opening on open(name)', () => {
    expect(drawerTransition({ status: 'closed' }, { type: 'open', name: 'compliance' }))
      .toEqual({ status: 'opening', name: 'compliance' });
  });

  test('opening → open on loaded', () => {
    expect(drawerTransition({ status: 'opening', name: 'compliance' }, { type: 'loaded' }))
      .toEqual({ status: 'open', name: 'compliance' });
  });

  test('open → closing on close', () => {
    expect(drawerTransition({ status: 'open', name: 'admin' }, { type: 'close' }))
      .toEqual({ status: 'closing', name: 'admin' });
  });

  test('closing → closed on transitionend', () => {
    expect(drawerTransition({ status: 'closing', name: 'admin' }, { type: 'transitionend' }))
      .toEqual({ status: 'closed' });
  });

  test('open → opening on switch to a different drawer', () => {
    expect(drawerTransition({ status: 'open', name: 'compliance' }, { type: 'open', name: 'employees' }))
      .toEqual({ status: 'opening', name: 'employees' });
  });

  test('open(same name) on already-open is a no-op', () => {
    const s = { status: 'open', name: 'compliance' };
    expect(drawerTransition(s, { type: 'open', name: 'compliance' })).toBe(s);
  });
});

describe('embedURL', () => {
  test('appends ?embed=1 to a path with no query', () => {
    expect(embedURL('/demo')).toBe('/demo?embed=1');
  });

  test('appends &embed=1 to a path with existing query', () => {
    expect(embedURL('/app?view=compliance')).toBe('/app?view=compliance&embed=1');
  });

  test('does not double-add embed', () => {
    expect(embedURL('/app?view=compliance&embed=1')).toBe('/app?view=compliance&embed=1');
  });
});

describe('drawer routes', () => {
  test('compliance retains the explicit locale in embedded and standalone links', () => {
    vi.stubGlobal('BypassLocale', { resolve: () => 'ar', localize: (path, language) => `/${language}${path}` });
    const route = drawerRoute('compliance');
    expect(route.url).toBe('/ar/app?view=compliance');
    expect(embedURL(route.url)).toBe('/ar/app?view=compliance&embed=1');
  });

  test('compliance uses the consolidated app view', () => {
    expect(drawerRoute('compliance')).toMatchObject({ url: '/app?view=compliance' });
  });

  test('retired dashboard route is not exposed', () => {
    expect(drawerRoute('dashboard')).toBeNull();
  });
});

function fakeDrawerDOM() {
  const windowListeners = {};
  const documentListeners = {};
  const iframeListeners = {};
  const contentWindow = { postMessage: vi.fn() };
  const iframe = {
    contentWindow,
    setAttribute: vi.fn(),
    addEventListener(type, fn) { iframeListeners[type] = fn; },
    dispatch(type) { iframeListeners[type]?.(); },
  };
  const panel = { dataset: {}, setAttribute: vi.fn() };
  const title = {};
  const link = { style: {} };
  const body = {
    innerHTML: '',
    child: null,
    appendChild(child) { this.child = child; },
  };
  const host = {
    innerHTML: '',
    addEventListener: vi.fn(),
    querySelector(selector) {
      return {
        '.drawer-panel': panel,
        '.drawer-title': title,
        '.drawer-link': link,
        '.drawer-body': body,
      }[selector];
    },
  };
  const fakeWindow = {
    location: { origin: 'https://demo.test', search: '' },
    localStorage: { getItem: () => null },
    addEventListener(type, fn) { windowListeners[type] = fn; },
  };
  const fakeDocument = {
    createElement: () => iframe,
    addEventListener(type, fn) { documentListeners[type] = fn; },
  };
  vi.stubGlobal('window', fakeWindow);
  vi.stubGlobal('document', fakeDocument);
  return { host, body, iframe, contentWindow, windowListeners };
}

describe('iframe readiness', () => {
  test('a load event without ready still reaches the fallback', () => {
    vi.useFakeTimers();
    const dom = fakeDrawerDOM();
    const drawer = mountDrawerHost(dom.host);

    drawer.open('compliance');
    dom.iframe.dispatch('load');
    vi.advanceTimersByTime(5000);

    expect(drawer.getState()).toEqual({ status: 'open', name: 'compliance' });
    expect(dom.body.innerHTML).toContain("Couldn't load Compliance dashboard");
  });

  test('only the active iframe ready message cancels the fallback', () => {
    vi.useFakeTimers();
    const dom = fakeDrawerDOM();
    const drawer = mountDrawerHost(dom.host);

    drawer.open('compliance');
    dom.windowListeners.message({
      origin: 'https://demo.test',
      source: {},
      data: { type: 'ready' },
    });
    expect(drawer.getState().status).toBe('opening');

    dom.windowListeners.message({
      origin: 'https://demo.test',
      source: dom.contentWindow,
      data: { type: 'ready' },
    });
    vi.advanceTimersByTime(5000);

    expect(drawer.getState()).toEqual({ status: 'open', name: 'compliance' });
    expect(dom.body.child).toBe(dom.iframe);
    expect(dom.body.innerHTML).not.toContain('drawer-error');
  });
});
