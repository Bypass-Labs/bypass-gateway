import { test, expect, describe, beforeEach } from 'vitest';
import { resolveLens, persistLens, VALID_LENSES } from '../state.js';

const fakeStorage = () => {
  const store = new Map();
  return {
    getItem: (k) => store.get(k) ?? null,
    setItem: (k, v) => store.set(k, v),
    removeItem: (k) => store.delete(k),
  };
};

describe('resolveLens', () => {
  test('URL ?lens= wins over localStorage', () => {
    const ls = fakeStorage();
    ls.setItem('aifw_lens', 'business');
    expect(resolveLens('?lens=ciso', ls)).toBe('security');
  });

  test('alias map: ciso → security, grc → compliance, eng → engineering, biz → business', () => {
    const ls = fakeStorage();
    expect(resolveLens('?lens=ciso', ls)).toBe('security');
    expect(resolveLens('?lens=grc', ls)).toBe('compliance');
    expect(resolveLens('?lens=eng', ls)).toBe('engineering');
    expect(resolveLens('?lens=biz', ls)).toBe('business');
  });

  test('falls back to localStorage when URL has no lens', () => {
    const ls = fakeStorage();
    ls.setItem('aifw_lens', 'compliance');
    expect(resolveLens('', ls)).toBe('compliance');
  });

  test('falls back to overview when neither URL nor storage has a lens', () => {
    expect(resolveLens('', fakeStorage())).toBe('overview');
  });

  test('invalid lens values fall through to next source', () => {
    const ls = fakeStorage();
    ls.setItem('aifw_lens', 'not-a-real-lens');
    expect(resolveLens('?lens=garbage', ls)).toBe('overview');
  });

  test('VALID_LENSES contains exactly the 5 expected values', () => {
    expect([...VALID_LENSES].sort()).toEqual(
      ['business', 'compliance', 'engineering', 'overview', 'security']
    );
  });
});

describe('persistLens', () => {
  test('writes to localStorage and updates URL search', () => {
    const ls = fakeStorage();
    const url = new URL('http://x/?lens=biz&other=1');
    persistLens('security', url, ls);
    expect(ls.getItem('aifw_lens')).toBe('security');
    expect(url.searchParams.get('lens')).toBe('ciso');
    expect(url.searchParams.get('other')).toBe('1');
  });

  test('uses canonical short alias when writing URL', () => {
    const url = new URL('http://x/');
    persistLens('compliance', url, fakeStorage());
    expect(url.searchParams.get('lens')).toBe('grc');
  });
});
