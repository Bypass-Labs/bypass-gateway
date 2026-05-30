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

// Runner. callbacks: { onBeatStart, onResponse, onError }.
// Returns { pause, resume, next, prev, stop, getState }.
export function startSceneLoop({ script, getLens, getEmployees, getScenarios, runScenario, callbacks }) {
  let beatIdx = 0;
  let timer = null;
  let paused = false;
  let stopped = false;

  async function fireBeat() {
    if (stopped) return;
    const lens = getLens();
    const scnId = scenarioForBeat(script, beatIdx, lens);
    const scn = getScenarios().find(s => s.id === scnId);
    if (!scn) {
      callbacks.onError?.({ kind: 'missing_scenario', scenarioId: scnId, beatIdx });
      schedule();
      return;
    }
    const emp = getEmployees().find(e => e.slug === scn.employee_slug);
    if (!emp) {
      callbacks.onError?.({ kind: 'missing_employee', slug: scn.employee_slug });
      schedule();
      return;
    }
    callbacks.onBeatStart?.({ beatIdx, beat: script.beats[beatIdx], scenario: scn, employee: emp });
    try {
      const resp = await runScenario(emp, scn.prompt);
      if (stopped) return;
      callbacks.onResponse?.({ beatIdx, scenario: scn, employee: emp, response: resp });
    } catch (err) {
      callbacks.onError?.({ kind: 'run_failed', error: err });
    }
    schedule();
  }

  function schedule() {
    if (stopped || paused) return;
    timer = setTimeout(() => {
      beatIdx = advanceBeat(beatIdx, script);
      fireBeat();
    }, script.beatDurationMs);
  }

  fireBeat();

  return {
    pause()  { paused = true; if (timer) clearTimeout(timer); },
    resume() { if (paused && !stopped) { paused = false; schedule(); } },
    next()   { if (timer) clearTimeout(timer); beatIdx = advanceBeat(beatIdx, script); fireBeat(); },
    prev()   { if (timer) clearTimeout(timer); beatIdx = (beatIdx - 1 + script.beats.length) % script.beats.length; fireBeat(); },
    stop()   { stopped = true; if (timer) clearTimeout(timer); },
    getState() { return { beatIdx, paused, stopped }; },
  };
}
