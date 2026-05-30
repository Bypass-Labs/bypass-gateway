import { test, expect, describe } from 'vitest';
import { drawerTransition, embedURL } from '../drawer.js';

describe('drawerTransition', () => {
  test('closed → opening on open(name)', () => {
    expect(drawerTransition({ status: 'closed' }, { type: 'open', name: 'dashboard' }))
      .toEqual({ status: 'opening', name: 'dashboard' });
  });

  test('opening → open on loaded', () => {
    expect(drawerTransition({ status: 'opening', name: 'dashboard' }, { type: 'loaded' }))
      .toEqual({ status: 'open', name: 'dashboard' });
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
    expect(drawerTransition({ status: 'open', name: 'dashboard' }, { type: 'open', name: 'admin' }))
      .toEqual({ status: 'opening', name: 'admin' });
  });

  test('open(same name) on already-open is a no-op', () => {
    const s = { status: 'open', name: 'dashboard' };
    expect(drawerTransition(s, { type: 'open', name: 'dashboard' })).toBe(s);
  });
});

describe('embedURL', () => {
  test('appends ?embed=1 to a path with no query', () => {
    expect(embedURL('/dashboard')).toBe('/dashboard?embed=1');
  });

  test('appends &embed=1 to a path with existing query', () => {
    expect(embedURL('/admin?mode=ai')).toBe('/admin?mode=ai&embed=1');
  });

  test('does not double-add embed', () => {
    expect(embedURL('/dashboard?embed=1')).toBe('/dashboard?embed=1');
  });
});
