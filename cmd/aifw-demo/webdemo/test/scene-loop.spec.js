import { test, expect, describe, vi } from 'vitest';
import {
  advanceBeat,
  scenarioForBeat,
  stagePresentation,
  startSceneLoop,
  unwrapScenarioResult,
  verdictKind,
} from '../scene-loop.js';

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

describe('unwrapScenarioResult', () => {
  test('preserves gateway and replay provenance', () => {
    const response = { verdict: 'allow' };
    expect(unwrapScenarioResult({ response, source: 'replay' })).toEqual({ response, source: 'replay' });
    expect(unwrapScenarioResult({ response, source: 'gateway' })).toEqual({ response, source: 'gateway' });
  });

  test('keeps compatibility with unwrapped runners', () => {
    const response = { verdict: 'block' };
    expect(unwrapScenarioResult(response)).toEqual({ response, source: 'gateway' });
  });
});

describe('presentation classifiers', () => {
  test('distinguishes restricted and observed responses from allow and block', () => {
    expect(verdictKind({ verdict: 'allow' })).toBe('allow');
    expect(verdictKind({ verdict: 'allow_restricted' })).toBe('restricted');
    expect(verdictKind({ verdict: 'allow', observed: true })).toBe('observed');
    expect(verdictKind({ verdict: 'would_block' })).toBe('observed');
    expect(verdictKind({ verdict: 'block' })).toBe('block');
  });

  test('renders skipped and observed stages without success checkmarks', () => {
    expect(stagePresentation('pass')).toEqual({ kind: 'pass', glyph: '✓' });
    expect(stagePresentation('block')).toEqual({ kind: 'fail', glyph: '✕' });
    expect(stagePresentation('skipped')).toEqual({ kind: 'skipped', glyph: '—' });
    expect(stagePresentation('n/a')).toEqual({ kind: 'skipped', glyph: '—' });
    expect(stagePresentation('observe')).toEqual({ kind: 'observed', glyph: '!' });
    expect(stagePresentation('restricted')).toEqual({ kind: 'restricted', glyph: '!' });
  });
});

describe('startSceneLoop recovery', () => {
  test('forwards an optional scenario model to the runner', async () => {
    const calls = [];
    const loop = startSceneLoop({
      script: { beats: [{ id: 'b1', scenarioId: 's1', biasOverride: {} }], beatDurationMs: 8000 },
      getLens: () => 'overview',
      getEmployees: () => [{ slug: 'employee-1' }],
      getScenarios: () => [{
        id: 's1', employee_slug: 'employee-1', prompt: 'Search the knowledge base', model: 'claude-haiku-4-5',
      }],
      runScenario: (_employee, _prompt, options) => {
        calls.push(options);
        return Promise.resolve({ verdict: 'allow' });
      },
      callbacks: {},
    });

    await Promise.resolve();
    await Promise.resolve();
    expect(calls).toHaveLength(1);
    expect(calls[0]).toMatchObject({ model: 'claude-haiku-4-5' });
    loop.stop();
  });

  test('aborts a timed-out scenario, pauses, and retries immediately on resume', async () => {
    vi.useFakeTimers();
    try {
      let calls = 0;
      let firstSignal;
      const errors = [];
      const responses = [];
      const loop = startSceneLoop({
        script,
        getLens: () => 'overview',
        getEmployees: () => [{ slug: 'employee-1' }],
        getScenarios: () => [{ id: 's1', employee_slug: 'employee-1', prompt: 'hello' }],
        scenarioTimeoutMs: 50,
        runScenario: (_employee, _prompt, { signal }) => {
          calls++;
          if (calls > 1) return Promise.resolve({ verdict: 'allow' });
          firstSignal = signal;
          return new Promise((_resolve, reject) => {
            signal.addEventListener('abort', () => reject(new Error('aborted')), { once: true });
          });
        },
        callbacks: {
          onError: error => errors.push(error),
          onResponse: response => responses.push(response),
        },
      });

      await vi.advanceTimersByTimeAsync(51);
      expect(firstSignal.aborted).toBe(true);
      expect(errors).toMatchObject([{ kind: 'run_timeout', timeoutMs: 50 }]);
      expect(loop.getState()).toMatchObject({ paused: true, awaitingRetry: true, stopped: false });

      loop.resume();
      await Promise.resolve();
      await Promise.resolve();
      expect(calls).toBe(2);
      expect(responses).toHaveLength(1);
      expect(loop.getState()).toMatchObject({ paused: false, awaitingRetry: false, stopped: false });
      loop.stop();
    } finally {
      vi.useRealTimers();
    }
  });
});
