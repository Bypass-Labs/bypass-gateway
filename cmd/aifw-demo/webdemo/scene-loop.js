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

    const lens = getLens();
    const scnId = scenarioForBeat(script, beatIdx, lens);
    const scn = getScenarios().find(s => s.id === scnId);
    if (!scn) {
      callbacks.onError?.({ kind: 'missing_scenario', scenarioId: scnId, beatIdx });
      if (myGen === gen) schedule();
      return;
    }
    const emp = getEmployees().find(e => e.slug === scn.employee_slug);
    if (!emp) {
      callbacks.onError?.({ kind: 'missing_employee', slug: scn.employee_slug });
      if (myGen === gen) schedule();
      return;
    }
    callbacks.onBeatStart?.({ beatIdx, beat: script.beats[beatIdx], scenario: scn, employee: emp });
    try {
      const resp = await runScenario(emp, scn.prompt);
      if (stopped || myGen !== gen) return; // superseded by a newer beat
      callbacks.onResponse?.({ beatIdx, scenario: scn, employee: emp, response: resp });
    } catch (err) {
      if (stopped || myGen !== gen) return;
      callbacks.onError?.({ kind: 'run_failed', error: err });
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
    resume() { if (paused && !stopped) { paused = false; schedule(); } },
    next()   { beatIdx = advanceBeat(beatIdx, script); fireBeat(); },
    prev()   { beatIdx = (beatIdx - 1 + script.beats.length) % script.beats.length; fireBeat(); },
    stop()   { stopped = true; gen++; if (timer) clearTimeout(timer); },
    getState() { return { beatIdx, paused, stopped }; },
  };
}
