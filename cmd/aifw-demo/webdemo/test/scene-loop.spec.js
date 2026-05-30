import { test, expect, describe } from 'vitest';
import { advanceBeat, scenarioForBeat } from '../scene-loop.js';

const script = {
  beats: [
    { id: 'b1', scenarioId: 's1', biasOverride: { security: 's1-sec' } },
    { id: 'b2', scenarioId: 's2', biasOverride: {} },
    { id: 'b3', scenarioId: 's3', biasOverride: {} },
  ],
  beatDurationMs: 8000,
};

describe('advanceBeat', () => {
  test('wraps from last beat back to first', () => {
    expect(advanceBeat(0, script)).toBe(1);
    expect(advanceBeat(1, script)).toBe(2);
    expect(advanceBeat(2, script)).toBe(0);
  });

  test('clamps invalid current index to 0', () => {
    expect(advanceBeat(-1, script)).toBe(0);
    expect(advanceBeat(99, script)).toBe(0);
  });
});

describe('scenarioForBeat', () => {
  test('returns base scenarioId when no lens override exists', () => {
    expect(scenarioForBeat(script, 0, 'business')).toBe('s1');
    expect(scenarioForBeat(script, 1, 'security')).toBe('s2');
  });

  test('returns lens-specific override when defined', () => {
    expect(scenarioForBeat(script, 0, 'security')).toBe('s1-sec');
  });

  test('falls back to base when lens override map is empty', () => {
    expect(scenarioForBeat(script, 1, 'compliance')).toBe('s2');
  });
});
