// scene-loop.js — 3-beat scene engine.
// Pure functions (advanceBeat, scenarioForBeat) are testable.
// startSceneLoop is the impure runner: fetches /api/run, renders DOM.

export function advanceBeat(currentIdx, script) {
  const n = script.beats.length;
  const i = (currentIdx >= 0 && currentIdx < n) ? currentIdx : -1;
  return (i + 1) % n;
}

export function scenarioForBeat(script, beatIdx, lens) {
  const beat = script.beats[beatIdx];
  if (!beat) return null;
  const override = beat.biasOverride && beat.biasOverride[lens];
  return override || beat.scenarioId;
}

// Automatic workspace runners may wrap a response with provenance. Keep raw
// response compatibility for the console and for embedders using this module.
export function unwrapScenarioResult(result) {
  if (result && typeof result === 'object' &&
      (result.source === 'gateway' || result.source === 'replay') &&
      Object.prototype.hasOwnProperty.call(result, 'response')) {
    return result;
  }
  return { response: result, source: 'gateway' };
}

export const DEFAULT_SCENARIO_TIMEOUT_MS = 30000;

// Shared presentation classifiers keep the stage, console, and narrator from
// assigning contradictory meaning to the same gateway response.
export function verdictKind(response) {
  const value = response && typeof response === 'object'
    ? response
    : { verdict: response };
  if (value.observed === true || value.verdict === 'would_block' || value.verdict === 'observed') {
    return 'observed';
  }
  if (value.verdict === 'allow_restricted') return 'restricted';
  if (value.verdict === 'allow') return 'allow';
  return 'block';
}

export function stagePresentation(status) {
  switch (String(status || '').toLowerCase()) {
    case 'block':
    case 'fail':
    case 'error':
      return { kind: 'fail', glyph: '✕' };
    case 'skipped':
    case 'n/a':
      return { kind: 'skipped', glyph: '—' };
    case 'observe':
    case 'observed':
    case 'would_block':
      return { kind: 'observed', glyph: '!' };
    case 'restricted':
      return { kind: 'restricted', glyph: '!' };
    default:
      return { kind: 'pass', glyph: '✓' };
  }
}

// Runner. callbacks: { onBeatStart, onResponse, onError }.
// Returns { pause, resume, retry, next, prev, stop, getState }.
export function startSceneLoop({
  script,
  getLens,
  getEmployees,
  getScenarios,
  runScenario,
  callbacks,
  scenarioTimeoutMs = DEFAULT_SCENARIO_TIMEOUT_MS,
}) {
  let beatIdx = 0;
  let timer = null;
  let paused = false;
  let stopped = false;
  let awaitingRetry = false;
  let activeController = null;
  // Generation guard: every fireBeat() bumps `gen` and supersedes any
  // in-flight beat. A lens switch (loop.next()) mid-flight would otherwise
  // overlap with the awaiting beat — spawning stacked schedule() timers and
  // rendering a stale response into the new beat's chat, which left the
  // typing indicator stuck. Stale beats (myGen !== gen) drop out silently.
  let gen = 0;

  async function fireBeat() {
    if (stopped) return;
    const myGen = ++gen;
    if (timer) { clearTimeout(timer); timer = null; }
    if (activeController) activeController.abort();
    const controller = new AbortController();
    activeController = controller;

    const lens = getLens();
    const scnId = scenarioForBeat(script, beatIdx, lens);
    const scn = getScenarios().find(s => s.id === scnId);
    if (!scn) {
      paused = true;
      awaitingRetry = true;
      activeController = null;
      callbacks.onError?.({ kind: 'missing_scenario', scenarioId: scnId, beatIdx });
      return;
    }
    const emp = getEmployees().find(e => e.slug === scn.employee_slug);
    if (!emp) {
      paused = true;
      awaitingRetry = true;
      activeController = null;
      callbacks.onError?.({ kind: 'missing_employee', slug: scn.employee_slug });
      return;
    }
    callbacks.onBeatStart?.({ beatIdx, beat: script.beats[beatIdx], scenario: scn, employee: emp });
    let timedOut = false;
    const timeoutMs = Number.isFinite(scenarioTimeoutMs) && scenarioTimeoutMs > 0
      ? scenarioTimeoutMs
      : DEFAULT_SCENARIO_TIMEOUT_MS;
    const timeout = setTimeout(() => {
      if (!stopped && myGen === gen && activeController === controller) {
        timedOut = true;
        controller.abort();
      }
    }, timeoutMs);
    try {
      const result = unwrapScenarioResult(await runScenario(emp, scn.prompt, {
        signal: controller.signal,
        model: scn.model,
      }));
      if (stopped || myGen !== gen) return; // superseded by a newer beat
      awaitingRetry = false;
      callbacks.onResponse?.({
        beatIdx,
        scenario: scn,
        employee: emp,
        response: result.response,
        source: result.source,
      });
    } catch (err) {
      if (stopped || myGen !== gen) return;
      paused = true;
      awaitingRetry = true;
      callbacks.onError?.({
        kind: timedOut ? 'run_timeout' : 'run_failed',
        error: timedOut ? new Error(`scenario exceeded ${timeoutMs}ms`) : err,
        timeoutMs: timedOut ? timeoutMs : undefined,
      });
    } finally {
      clearTimeout(timeout);
      if (activeController === controller) activeController = null;
    }
    if (myGen === gen) schedule();
  }

  function schedule() {
    if (stopped || paused) return;
    if (timer) clearTimeout(timer);
    timer = setTimeout(() => {
      beatIdx = advanceBeat(beatIdx, script);
      fireBeat();
    }, script.beatDurationMs);
  }

  fireBeat();

  return {
    pause()  { paused = true; if (timer) clearTimeout(timer); },
    resume() {
      if (!paused || stopped) return;
      paused = false;
      if (awaitingRetry) {
        awaitingRetry = false;
        fireBeat();
      } else {
        schedule();
      }
    },
    retry()  { if (!stopped) { awaitingRetry = false; fireBeat(); } },
    next()   { awaitingRetry = false; beatIdx = advanceBeat(beatIdx, script); fireBeat(); },
    prev()   { awaitingRetry = false; beatIdx = (beatIdx - 1 + script.beats.length) % script.beats.length; fireBeat(); },
    stop() {
      stopped = true;
      gen++;
      if (timer) clearTimeout(timer);
      activeController?.abort();
      activeController = null;
    },
    getState() { return { beatIdx, paused, stopped, awaitingRetry }; },
  };
}
