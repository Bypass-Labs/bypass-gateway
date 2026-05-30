import { test, expect, describe, vi } from 'vitest';
import { transitionLens, lensAccentColor } from '../lens.js';

describe('transitionLens', () => {
  test('any → any is allowed', () => {
    const all = ['overview','security','compliance','engineering','business'];
    for (const from of all) {
      for (const to of all) {
        expect(transitionLens(from, to)).toBe(to);
      }
    }
  });

  test('rejects unknown target', () => {
    expect(() => transitionLens('overview', 'not-a-lens')).toThrow();
  });
});

describe('lensAccentColor', () => {
  test('returns the spec-defined color for each lens', () => {
    expect(lensAccentColor('overview')).toBe('#6366f1');
    expect(lensAccentColor('security')).toBe('#f87171');
    expect(lensAccentColor('compliance')).toBe('#22c55e');
    expect(lensAccentColor('engineering')).toBe('#0ea5e9');
    expect(lensAccentColor('business')).toBe('#a855f7');
  });
});
