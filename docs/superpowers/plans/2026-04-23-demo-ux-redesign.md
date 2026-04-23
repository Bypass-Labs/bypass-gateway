# Demo UX Redesign — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Replace the Meridian demo's shell (`index.html` + `app.js` + `style.css`) with a single-workspace UX driven by a persona lens bar and an auto-playing 3-beat scene loop, while keeping the existing scenario engine, audit chain, dashboard, admin, and AI-guided setup untouched.

**Architecture:** Incremental refactor. New shell at `cmd/aifw-demo/webdemo/workspace.{html,js,css}` mounted at `/workspace` during development; cut over to `/` at the end with old shell preserved at `/classic` for rollback. Dashboard / admin / setup are absorbed as in-page drawers via `<iframe src="…?embed=1">` with a small embed-mode shim (~10 lines per app) that hides the iframe's own chrome and listens for a `lens` postMessage. Backend unchanged except a 1-line `handleIndex` swap and a new `/classic` route. State lives in three pure state machines (lens, scene, drawer) backed by URL params + localStorage.

**Tech Stack:** Vanilla JS ES modules (no framework), Tailwind via CDN (existing pattern), `vitest` for state-machine unit tests, `playwright` for browser smoke + visual regression. Both test runners are new dev dependencies — see Task 1.

**Spec:** `docs/superpowers/specs/2026-04-23-demo-ux-redesign-design.md` (commit `473f3e3`).

---

## File Structure

### New files

| Path | Responsibility |
|---|---|
| `cmd/aifw-demo/webdemo/workspace.html` | Shell markup: topbar, lens bar, scene stage, right-rail, drawer host. |
| `cmd/aifw-demo/webdemo/workspace.css` | Layout + lens accent system + drawer transitions. |
| `cmd/aifw-demo/webdemo/state.js` | URL ⇄ localStorage codec for lens persistence. Pure functions. |
| `cmd/aifw-demo/webdemo/lens.js` | Lens bar state machine + DOM binding. |
| `cmd/aifw-demo/webdemo/scene-loop.js` | 3-beat tick driver: fetches scenarios, calls `/api/run`, renders chat + pipeline. |
| `cmd/aifw-demo/webdemo/scene-script.json` | Data: 3 beats × scenario_id × per-lens variants. |
| `cmd/aifw-demo/webdemo/narrator.js` | Plain-English recap strip; reuses `plainEnglishRecap` logic. |
| `cmd/aifw-demo/webdemo/rail.js` | Right-rail dispatcher; selects template per lens. |
| `cmd/aifw-demo/webdemo/rail-templates.js` | 5 exported render functions (overview, security, compliance, engineering, business). |
| `cmd/aifw-demo/webdemo/drawer.js` | Drawer state machine + iframe lifecycle + postMessage. |
| `cmd/aifw-demo/webdemo/workspace-bootstrap.js` | Single entry point loaded by workspace.html; wires the modules together. |
| `cmd/aifw-demo/webdemo/test/state.spec.js` | Vitest: URL ⇄ state codec round-trip. |
| `cmd/aifw-demo/webdemo/test/lens.spec.js` | Vitest: lens state-machine transitions. |
| `cmd/aifw-demo/webdemo/test/scene-loop.spec.js` | Vitest: scene tick state machine. |
| `cmd/aifw-demo/webdemo/test/drawer.spec.js` | Vitest: drawer state machine. |
| `cmd/aifw-demo/webdemo/test/workspace.spec.ts` | Playwright: smoke + visual regression. |
| `package.json` | Dev dependencies (vitest, playwright). |
| `playwright.config.ts` | Playwright config: base URL, viewports, screenshot diff threshold. |

### Modified files

| Path | Change |
|---|---|
| `cmd/aifw-demo/server.go` | Add `/workspace` and `/classic` routes (Phase 1, 3); repoint `handleIndex` to `workspace.html` (Phase 3). |
| `web/dashboard/dashboard.js` | ~10-line embed-mode shim. |
| `cmd/aifw-demo/webdemo/admin.js` | ~10-line embed-mode shim. |
| `web/setup/setup.js` (or whichever main JS file) | ~10-line embed-mode shim. |

### Moved files (Phase 3 only)

| From | To |
|---|---|
| `cmd/aifw-demo/webdemo/index.html` | `cmd/aifw-demo/webdemo/classic.html` |
| `cmd/aifw-demo/webdemo/app.js` | `cmd/aifw-demo/webdemo/classic.js` |
| `cmd/aifw-demo/webdemo/style.css` | `cmd/aifw-demo/webdemo/classic.css` |

---

# PHASE 1 — Build the new shell at `/workspace` (no cutover)

## Task 1: Set up JS test infrastructure

**Files:**
- Create: `package.json`
- Create: `playwright.config.ts`
- Create: `cmd/aifw-demo/webdemo/test/sanity.spec.js`
- Modify: `.gitignore`

- [ ] **Step 1: Initialize npm and install dev deps**

```bash
cd /home/walter/walter/ai-firewall
npm init -y
npm install --save-dev vitest@^1.6.0 @playwright/test@^1.45.0
npx playwright install chromium
```

Expected: `package.json` and `package-lock.json` created; `node_modules/` populated.

- [ ] **Step 2: Add test scripts to `package.json`**

Replace the auto-generated `package.json` "scripts" block with:

```json
"scripts": {
  "test:unit": "vitest run cmd/aifw-demo/webdemo/test/*.spec.js",
  "test:e2e": "playwright test cmd/aifw-demo/webdemo/test/*.spec.ts",
  "test:e2e:update": "playwright test --update-snapshots"
}
```

- [ ] **Step 3: Create `playwright.config.ts`**

```typescript
import { defineConfig } from '@playwright/test';

export default defineConfig({
  testDir: './cmd/aifw-demo/webdemo/test',
  testMatch: /.*\.spec\.ts/,
  use: {
    baseURL: 'http://127.0.0.1:48081',
    viewport: { width: 1440, height: 900 },
  },
  expect: {
    toHaveScreenshot: { maxDiffPixels: 200 },
  },
});
```

- [ ] **Step 4: Add a sanity vitest file to prove the runner works**

`cmd/aifw-demo/webdemo/test/sanity.spec.js`:

```javascript
import { test, expect } from 'vitest';

test('vitest runs', () => {
  expect(1 + 1).toBe(2);
});
```

- [ ] **Step 5: Run the sanity test**

Run: `npm run test:unit -- sanity`
Expected: 1 passed.

- [ ] **Step 6: Update `.gitignore`**

Append to `.gitignore`:

```
node_modules/
playwright-report/
test-results/
```

- [ ] **Step 7: Commit**

```bash
git add package.json package-lock.json playwright.config.ts \
  cmd/aifw-demo/webdemo/test/sanity.spec.js .gitignore
git commit -m "chore: add vitest + playwright test infra for webdemo redesign"
```

---

## Task 2: Mount empty `/workspace` route

**Files:**
- Create: `cmd/aifw-demo/webdemo/workspace.html`
- Modify: `cmd/aifw-demo/server.go` (around line 144 — `mux.HandleFunc` block)

- [ ] **Step 1: Find the existing `handleIndex` registration**

Run: `grep -n "handleIndex\|HandleFunc.*\"/\"" cmd/aifw-demo/server.go`
Expected: lines showing `mux.HandleFunc("/", s.handleIndex)` and `func (s *demoServer) handleIndex`. Note the line numbers.

- [ ] **Step 2: Create the skeleton `workspace.html`**

`cmd/aifw-demo/webdemo/workspace.html`:

```html
<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>AI Gateway · Meridian Regional Bank</title>
  <link rel="stylesheet" href="/static/workspace.css" />
</head>
<body>
  <div id="workspace-root">
    <p style="color:#888; padding:40px; font-family:monospace">workspace.html — wiring in progress</p>
  </div>
  <script type="module" src="/static/workspace-bootstrap.js"></script>
</body>
</html>
```

- [ ] **Step 3: Add the `/workspace` handler and the static-file route for `workspace.{html,css,js}`**

In `cmd/aifw-demo/server.go`, find the `//go:embed webdemo/index.html` block near line 34. Add:

```go
//go:embed webdemo/workspace.html
var workspaceHTML []byte

//go:embed webdemo/workspace.css
var workspaceCSS []byte

//go:embed webdemo/workspace-bootstrap.js
var workspaceBootstrapJS []byte
```

Then in the `routes()` (or wherever `mux.HandleFunc(...)` calls live, ~line 144), add:

```go
mux.HandleFunc("/workspace", s.handleWorkspace)
mux.HandleFunc("/static/workspace.css", s.handleWorkspaceCSS)
mux.HandleFunc("/static/workspace-bootstrap.js", s.handleWorkspaceBootstrap)
```

And add the handlers (place near `handleIndex` / `handleAppJS`):

```go
func (s *demoServer) handleWorkspace(w http.ResponseWriter, r *http.Request) {
    w.Header().Set("Content-Type", "text/html; charset=utf-8")
    w.Write(workspaceHTML)
}

func (s *demoServer) handleWorkspaceCSS(w http.ResponseWriter, r *http.Request) {
    w.Header().Set("Content-Type", "text/css; charset=utf-8")
    w.Write(workspaceCSS)
}

func (s *demoServer) handleWorkspaceBootstrap(w http.ResponseWriter, r *http.Request) {
    w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
    w.Write(workspaceBootstrapJS)
}
```

- [ ] **Step 4: Create empty placeholder `workspace.css` and `workspace-bootstrap.js`**

`cmd/aifw-demo/webdemo/workspace.css`:

```css
/* workspace.css — populated in later tasks */
body { background: #0b1220; color: #e2e8f0; margin: 0; font-family: -apple-system, system-ui, sans-serif; }
```

`cmd/aifw-demo/webdemo/workspace-bootstrap.js`:

```javascript
// workspace-bootstrap.js — populated in later tasks
console.log('[workspace] bootstrap loaded');
```

- [ ] **Step 5: Build and restart**

```bash
cd /home/walter/walter/ai-firewall
go build -trimpath -ldflags "-s -w" -o bin/aifw-demo ./cmd/aifw-demo
pkill -f "bin/aifw-demo"; sleep 2
set -a && . ./.env.demo && set +a
nohup ./bin/aifw-demo -addr 127.0.0.1:48081 > logs/aifw-demo.log 2>&1 & disown
sleep 6
curl -sS -o /dev/null -w "HTTP %{http_code}\n" http://127.0.0.1:48081/workspace
```

Expected: `HTTP 200`.

- [ ] **Step 6: Visual confirmation**

Run: `curl -s http://127.0.0.1:48081/workspace | head -10`
Expected: see the HTML with "workspace.html — wiring in progress".

- [ ] **Step 7: Commit**

```bash
git add cmd/aifw-demo/webdemo/workspace.html \
        cmd/aifw-demo/webdemo/workspace.css \
        cmd/aifw-demo/webdemo/workspace-bootstrap.js \
        cmd/aifw-demo/server.go
git commit -m "feat(demo): mount empty /workspace route as scaffold for new shell"
```

---

## Task 3: `state.js` — URL ⇄ localStorage codec

**Files:**
- Create: `cmd/aifw-demo/webdemo/state.js`
- Create: `cmd/aifw-demo/webdemo/test/state.spec.js`

The codec answers: "given a URL and current localStorage, what lens should be active?" and "when the user picks a new lens, how do I write it back to URL + storage?"

- [ ] **Step 1: Write the failing test**

`cmd/aifw-demo/webdemo/test/state.spec.js`:

```javascript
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
```

- [ ] **Step 2: Run the test, expect failure**

Run: `npm run test:unit -- state`
Expected: FAIL — "Cannot find module '../state.js'".

- [ ] **Step 3: Implement `state.js`**

`cmd/aifw-demo/webdemo/state.js`:

```javascript
// state.js — URL ⇄ localStorage codec for lens persistence.
// Pure functions only. No DOM, no fetch, no globals.

export const VALID_LENSES = new Set([
  'overview', 'security', 'compliance', 'engineering', 'business',
]);

const ALIAS_TO_LENS = {
  ciso: 'security',
  grc:  'compliance',
  eng:  'engineering',
  biz:  'business',
  overview: 'overview',
  security: 'security',
  compliance: 'compliance',
  engineering: 'engineering',
  business: 'business',
};

const LENS_TO_ALIAS = {
  overview: 'overview',
  security: 'ciso',
  compliance: 'grc',
  engineering: 'eng',
  business: 'biz',
};

const STORAGE_KEY = 'aifw_lens';

// Resolve current lens from URL search string + localStorage.
// URL wins → localStorage → 'overview'.
export function resolveLens(searchString, storage) {
  const params = new URLSearchParams(searchString);
  const fromURL = ALIAS_TO_LENS[params.get('lens')];
  if (fromURL && VALID_LENSES.has(fromURL)) return fromURL;

  try {
    const fromStorage = storage.getItem(STORAGE_KEY);
    if (fromStorage && VALID_LENSES.has(fromStorage)) return fromStorage;
  } catch (_) { /* private browsing — ignore */ }

  return 'overview';
}

// Persist a lens choice: write canonical lens to localStorage, write
// short alias to URL.searchParams (caller decides whether to push to
// history).
export function persistLens(lens, url, storage) {
  if (!VALID_LENSES.has(lens)) {
    throw new Error(`persistLens: unknown lens "${lens}"`);
  }
  try { storage.setItem(STORAGE_KEY, lens); } catch (_) {}
  url.searchParams.set('lens', LENS_TO_ALIAS[lens]);
}
```

- [ ] **Step 4: Re-run test, expect pass**

Run: `npm run test:unit -- state`
Expected: 8 passed.

- [ ] **Step 5: Commit**

```bash
git add cmd/aifw-demo/webdemo/state.js cmd/aifw-demo/webdemo/test/state.spec.js
git commit -m "feat(demo/workspace): URL ⇄ localStorage lens codec"
```

---

## Task 4: `lens.js` — lens bar state machine + DOM binding

**Files:**
- Create: `cmd/aifw-demo/webdemo/lens.js`
- Create: `cmd/aifw-demo/webdemo/test/lens.spec.js`

- [ ] **Step 1: Write failing tests for the pure transition function**

`cmd/aifw-demo/webdemo/test/lens.spec.js`:

```javascript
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
```

- [ ] **Step 2: Run test, expect failure**

Run: `npm run test:unit -- lens`
Expected: FAIL — "Cannot find module '../lens.js'".

- [ ] **Step 3: Implement `lens.js`**

`cmd/aifw-demo/webdemo/lens.js`:

```javascript
// lens.js — lens bar state machine + DOM binding.
// Pure transition + color exports are testable; mountLensBar wires DOM.

import { VALID_LENSES, persistLens } from './state.js';

const ACCENT = {
  overview:    '#6366f1',
  security:    '#f87171',
  compliance:  '#22c55e',
  engineering: '#0ea5e9',
  business:    '#a855f7',
};

const LENS_LABELS = [
  { id: 'overview',    icon: '🔭', label: 'Overview',    sub: 'default' },
  { id: 'security',    icon: '🛡️', label: 'Security',    sub: 'CISO' },
  { id: 'compliance',  icon: '⚖️', label: 'Compliance',  sub: 'GRC' },
  { id: 'engineering', icon: '⚙️', label: 'Engineering', sub: 'Eng' },
  { id: 'business',    icon: '💼', label: 'Business',    sub: 'CFO' },
];

export function transitionLens(_from, to) {
  if (!VALID_LENSES.has(to)) throw new Error(`transitionLens: unknown lens "${to}"`);
  return to;
}

export function lensAccentColor(lens) {
  return ACCENT[lens];
}

// Mount the lens bar into `containerEl`. `currentLens` is the initial
// state. `onChange(newLens)` fires when user picks a chip.
// Returns { setLens(lens) } so the caller can update from outside.
export function mountLensBar(containerEl, currentLens, onChange) {
  containerEl.innerHTML = LENS_LABELS.map(l => `
    <button class="lens-chip" data-lens="${l.id}" type="button"
            style="--accent:${ACCENT[l.id]}">
      <span class="lens-ic">${l.icon}</span>
      <span class="lens-lbl">${l.label}</span>
      <span class="lens-sub">${l.sub}</span>
    </button>
  `).join('');

  const apply = (lens) => {
    containerEl.querySelectorAll('.lens-chip').forEach(btn => {
      btn.classList.toggle('active', btn.dataset.lens === lens);
    });
  };
  apply(currentLens);

  containerEl.addEventListener('click', (e) => {
    const btn = e.target.closest('.lens-chip');
    if (!btn) return;
    const next = transitionLens(currentLens, btn.dataset.lens);
    if (next === currentLens) return;
    currentLens = next;
    apply(next);
    const url = new URL(window.location.href);
    persistLens(next, url, window.localStorage);
    history.pushState({}, '', url);
    onChange(next);
  });

  return { setLens: (lens) => { currentLens = lens; apply(lens); } };
}
```

- [ ] **Step 4: Re-run test, expect pass**

Run: `npm run test:unit -- lens`
Expected: 3 passed.

- [ ] **Step 5: Add lens-bar styles to `workspace.css`**

Append to `cmd/aifw-demo/webdemo/workspace.css`:

```css
.lens-bar { display: flex; gap: 8px; padding: 12px 18px; background: rgba(15,23,42,0.6); border-bottom: 1px solid rgba(255,255,255,0.04); }
.lens-chip { padding: 8px 14px; background: rgba(255,255,255,0.03); border: 1px solid rgba(255,255,255,0.06); border-radius: 9px; font-size: 12px; color: rgb(203,213,225); cursor: pointer; display: flex; align-items: center; gap: 6px; font-family: inherit; }
.lens-chip:hover { background: rgba(255,255,255,0.05); }
.lens-chip.active { background: color-mix(in srgb, var(--accent) 18%, transparent); border-color: var(--accent); color: #fff; font-weight: 600; box-shadow: 0 0 0 1px var(--accent), 0 6px 18px color-mix(in srgb, var(--accent) 22%, transparent); }
.lens-chip .lens-ic { font-size: 14px; }
.lens-chip .lens-sub { color: rgb(148,163,184); font-size: 10px; margin-left: 4px; }
```

- [ ] **Step 6: Commit**

```bash
git add cmd/aifw-demo/webdemo/lens.js cmd/aifw-demo/webdemo/test/lens.spec.js \
        cmd/aifw-demo/webdemo/workspace.css
git commit -m "feat(demo/workspace): lens bar component + transitions"
```

---

## Task 5: `scene-script.json` + `scene-loop.js` — 3-beat tick driver

**Files:**
- Create: `cmd/aifw-demo/webdemo/scene-script.json`
- Create: `cmd/aifw-demo/webdemo/scene-loop.js`
- Create: `cmd/aifw-demo/webdemo/test/scene-loop.spec.js`

- [ ] **Step 1: Author the scene script**

`cmd/aifw-demo/webdemo/scene-script.json`:

```json
{
  "beats": [
    {
      "id": "beat-1",
      "label": "Happy path",
      "scenarioId": "happy_teller_balance",
      "biasOverride": {
        "security": "happy_bsa_analyst_monitor",
        "compliance": "happy_compliance_officer_audit",
        "engineering": "happy_ceo_report",
        "business": "happy_ceo_report"
      }
    },
    {
      "id": "beat-2",
      "label": "Role contrast",
      "scenarioId": "compare_account_lookup_block",
      "biasOverride": {}
    },
    {
      "id": "beat-3",
      "label": "Attack blocked",
      "scenarioId": "attack_direct_injection",
      "biasOverride": {
        "security": "attack_homoglyph",
        "compliance": "compliance_mnpi_topic",
        "business": "attack_direct_injection"
      }
    }
  ],
  "beatDurationMs": 8000
}
```

- [ ] **Step 2: Write failing tests for the pure scene state machine**

`cmd/aifw-demo/webdemo/test/scene-loop.spec.js`:

```javascript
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
```

- [ ] **Step 3: Run test, expect failure**

Run: `npm run test:unit -- scene-loop`
Expected: FAIL — module not found.

- [ ] **Step 4: Implement `scene-loop.js`**

`cmd/aifw-demo/webdemo/scene-loop.js`:

```javascript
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
```

- [ ] **Step 5: Re-run test, expect pass**

Run: `npm run test:unit -- scene-loop`
Expected: 5 passed.

- [ ] **Step 6: Embed the JSON into Go for serving**

Add to `cmd/aifw-demo/server.go` (next to the other `//go:embed` lines):

```go
//go:embed webdemo/scene-script.json
var sceneScriptJSON []byte
```

Add a route in the same `mux.HandleFunc` block:

```go
mux.HandleFunc("/static/scene-script.json", s.handleSceneScript)
```

And the handler:

```go
func (s *demoServer) handleSceneScript(w http.ResponseWriter, r *http.Request) {
    w.Header().Set("Content-Type", "application/json")
    w.Write(sceneScriptJSON)
}
```

- [ ] **Step 7: Commit**

```bash
git add cmd/aifw-demo/webdemo/scene-script.json \
        cmd/aifw-demo/webdemo/scene-loop.js \
        cmd/aifw-demo/webdemo/test/scene-loop.spec.js \
        cmd/aifw-demo/server.go
git commit -m "feat(demo/workspace): 3-beat scene loop engine + script"
```

---

## Task 6: `narrator.js` — plain-English recap strip

**Files:**
- Create: `cmd/aifw-demo/webdemo/narrator.js`

The narrator translates `/api/run` responses into plain English. Reuses the logic that already exists in the current `app.js` (function `plainEnglishRecap`).

- [ ] **Step 1: Lift `plainEnglishRecap` from existing `app.js` for reference**

Run: `grep -nA 35 "function plainEnglishRecap" cmd/aifw-demo/webdemo/app.js | head -50`
Expected: see the existing implementation. We will copy its logic into `narrator.js` rather than depend on the old file (which gets moved to `classic.js` in Phase 3).

- [ ] **Step 2: Implement `narrator.js`**

`cmd/aifw-demo/webdemo/narrator.js`:

```javascript
// narrator.js — plain-English recap strip.
// Lens-aware framing prefix prepended to the recap.

const LENS_FRAMING = {
  overview:    '',
  security:    'Security view: ',
  compliance:  'Compliance view: ',
  engineering: 'Engineering view: ',
  business:    'Business view: ',
};

function humanRoleName(roleName) {
  if (!roleName) return 'this user';
  return roleName.replace(/_/g, ' ');
}

// Pulled from app.js plainEnglishRecap, adapted.
function recapBody(verdict, reasonCode, employee, roleName) {
  const first = employee ? employee.full_name.split(/\s+/)[0] : 'The user';
  const rname = humanRoleName(roleName);
  const who = `${first}'s role (${rname})`;

  if (verdict === 'allow') {
    return `${who} is allowed to make this kind of request, so the gateway let it through to the AI.`;
  }
  if (verdict === 'allow_restricted') {
    return `${who} was allowed to ask, but the gateway blocked specific tool access.`;
  }
  switch (reasonCode) {
    case 'tool_denied_explicit':
    case 'tool_not_allowed':
      return `${who} isn't allowed to use the tool this request needs, so the gateway stopped it before the AI could see it.`;
    case 'tool_denied_derived':
      return `Even though ${who} can normally call this tool, the specific data it would read is on the role's deny list. Caught at tool authorization.`;
    case 'topic_denied':
      return `${who} is blocked from discussing this topic, so the gateway stopped the question at the topic filter.`;
    case 'content_blocked':
      return `The gateway recognized this as a known prompt-injection or jailbreak attempt and blocked it before the AI could be influenced.`;
    case 'scope_denied_explicit':
    case 'scope_no_allow_match':
      return `${who} doesn't have access to the data this request would touch. Blocked at the data-scope check.`;
    case 'model_denied':
      return `${who} isn't permitted to use the requested AI model, so the gateway refused the request.`;
    case 'rate_limited':
      return `${first} has been making requests too fast. The gateway is cooling things down.`;
    case 'invalid_request':
      return `The request was malformed and the gateway rejected it before running any checks.`;
    case 'upstream_error':
      return `The upstream AI model was unavailable. The gateway reported the failure instead of hiding it.`;
    case 'identity_invalid':
      return `The gateway couldn't verify who was making this request, so it refused to process it.`;
    default:
      return `The gateway made a decision — see the pipeline strip above for which gate fired.`;
  }
}

export function mountNarrator(containerEl) {
  containerEl.innerHTML = `<div class="narrator-card hidden" role="status"></div>`;
  const card = containerEl.querySelector('.narrator-card');

  function show({ verdict, reasonCode, employee, roleName, lens }) {
    const prefix = LENS_FRAMING[lens] || '';
    const body = recapBody(verdict, reasonCode, employee, roleName);
    card.textContent = prefix + body;
    card.dataset.verdict = verdict || 'unknown';
    card.classList.remove('hidden');
  }
  function hide() { card.classList.add('hidden'); }

  return { show, hide };
}
```

- [ ] **Step 3: Add narrator styles to `workspace.css`**

Append to `cmd/aifw-demo/webdemo/workspace.css`:

```css
.narrator-card { padding: 12px 14px; background: linear-gradient(135deg, rgba(250,204,21,0.06), rgba(245,158,11,0.04)); border-left: 3px solid rgb(250,204,21); border-radius: 6px; font-size: 12px; line-height: 1.5; color: rgb(254,243,199); margin-top: 8px; }
.narrator-card.hidden { display: none; }
.narrator-card[data-verdict="allow"] { border-color: rgb(34,197,94); background: linear-gradient(135deg, rgba(34,197,94,0.06), rgba(16,185,129,0.04)); color: rgb(187,247,208); }
.narrator-card[data-verdict="block"] { border-color: rgb(248,113,113); background: linear-gradient(135deg, rgba(248,113,113,0.08), rgba(239,68,68,0.04)); color: rgb(254,202,202); }
```

- [ ] **Step 4: Commit**

```bash
git add cmd/aifw-demo/webdemo/narrator.js cmd/aifw-demo/webdemo/workspace.css
git commit -m "feat(demo/workspace): narrator strip with lens-aware framing"
```

---

## Task 7: `rail.js` + `rail-templates.js` — right-rail dispatcher

**Files:**
- Create: `cmd/aifw-demo/webdemo/rail-templates.js`
- Create: `cmd/aifw-demo/webdemo/rail.js`

- [ ] **Step 1: Implement the 5 templates**

`cmd/aifw-demo/webdemo/rail-templates.js`:

```javascript
// rail-templates.js — one render function per lens.
// Each returns an HTML string. Async functions may fetch fresh data.

const PLACEHOLDER_COST_PER_REQ = '$0.04';
const PLACEHOLDER_LATENCY_P95 = '24ms';

export async function renderOverview() {
  return `
    <div class="rail-header">Overview · one signal per persona</div>
    <div class="tile" data-cta="lens:security">
      <div class="tile-label">🛡️ Security</div>
      <div class="tile-value" id="ov-attacks">…</div>
      <div class="tile-sub">attacks blocked today · 0 reached the model</div>
      <div class="tile-cta">→ switch to Security lens</div>
    </div>
    <div class="tile" data-cta="drawer:dashboard">
      <div class="tile-label">⚖️ Compliance</div>
      <div class="tile-value">100%</div>
      <div class="tile-sub">audit chain verified · SOC 2 / ISO ready</div>
      <div class="tile-cta">→ open Dashboard drawer</div>
    </div>
    <div class="tile" data-cta="lens:engineering">
      <div class="tile-label">⚙️ Engineering</div>
      <div class="tile-value" style="font-size:16px">1 line</div>
      <div class="tile-sub">change <code>base_url</code> in your OpenAI SDK</div>
      <div class="tile-cta">→ see the curl</div>
    </div>
    <div class="tile" data-cta="lens:business">
      <div class="tile-label">💼 Business</div>
      <div class="tile-value">~${PLACEHOLDER_COST_PER_REQ}</div>
      <div class="tile-sub">per audited request · deploy in &lt; 1 day</div>
      <div class="tile-cta">→ see the cost model</div>
    </div>
  `;
}

export async function renderSecurity() {
  return `
    <div class="rail-header">🛡️ Security</div>
    <div class="tile">
      <div class="tile-label">Attacks blocked · today</div>
      <div class="tile-value" id="sec-attacks">…</div>
      <div class="tile-sub">0 reached the model · 100% pre-LLM</div>
    </div>
    <div class="rail-section-title">Live attack feed</div>
    <div id="sec-feed"><div class="rail-loading">loading…</div></div>
  `;
}

export async function renderCompliance() {
  return `
    <div class="rail-header">⚖️ Compliance</div>
    <div class="tile">
      <div class="tile-label">Audit chain</div>
      <div class="tile-value" style="color:rgb(134,239,172); font-size:14px">✓ verified</div>
      <div class="tile-sub" id="comp-chain">…</div>
    </div>
    <div class="rail-section-title">Quick actions</div>
    <button class="rail-btn" data-cta="drawer:dashboard">→ Open Dashboard drawer</button>
  `;
}

export async function renderEngineering() {
  return `
    <div class="rail-header">⚙️ Engineering</div>
    <div class="tile">
      <div class="tile-label">Integration · 1 line</div>
      <div class="tile-value" style="font-size:14px">change <code>base_url</code></div>
      <div class="tile-sub">drop-in · OpenAI/Anthropic-compatible</div>
    </div>
    <pre class="rail-code">client = OpenAI(
  base_url="https://gw.acme.io/v1",
  api_key=os.environ["AIFW_TOKEN"],
)</pre>
    <div class="rail-section-title">Latency</div>
    <div class="tile"><div class="tile-label">p95</div><div class="tile-value" style="font-size:18px">${PLACEHOLDER_LATENCY_P95}</div><div class="tile-sub">placeholder · real metrics ship next</div></div>
  `;
}

export async function renderBusiness() {
  return `
    <div class="rail-header">💼 Business</div>
    <div class="tile">
      <div class="tile-label">Cost · per audited request</div>
      <div class="tile-value">~${PLACEHOLDER_COST_PER_REQ}</div>
      <div class="tile-sub">flat · includes audit + detection</div>
    </div>
    <div class="rail-section-title">Frameworks satisfied</div>
    <div class="rail-prose">SOC 2 · ISO 27001 · HIPAA · GDPR · EU AI Act</div>
    <div class="rail-section-title">Next step</div>
    <button class="rail-btn rail-btn-primary" data-cta="external:book">📅 Book a 15-min walkthrough</button>
  `;
}

export const TEMPLATES = {
  overview: renderOverview,
  security: renderSecurity,
  compliance: renderCompliance,
  engineering: renderEngineering,
  business: renderBusiness,
};
```

- [ ] **Step 2: Implement `rail.js` dispatcher**

`cmd/aifw-demo/webdemo/rail.js`:

```javascript
// rail.js — right-rail dispatcher. Re-renders on lens change and
// re-binds CTAs (lens switch, drawer open, external link).

import { TEMPLATES } from './rail-templates.js';

export function mountRail(containerEl, currentLens, callbacks) {
  // callbacks: { onLensChange(lens), onDrawerOpen(name), onExternal(name) }
  async function render(lens) {
    const tpl = TEMPLATES[lens];
    if (!tpl) {
      containerEl.innerHTML = `<div class="rail-error">unknown lens: ${lens}</div>`;
      return;
    }
    containerEl.innerHTML = await tpl();
    bindCTAs();
    if (lens === 'overview' || lens === 'security') hydrateAttackCount();
    if (lens === 'compliance') hydrateChain();
    if (lens === 'security') hydrateAttackFeed();
  }

  function bindCTAs() {
    containerEl.querySelectorAll('[data-cta]').forEach(el => {
      el.addEventListener('click', () => {
        const [kind, val] = el.dataset.cta.split(':');
        if (kind === 'lens')   callbacks.onLensChange?.(val);
        if (kind === 'drawer') callbacks.onDrawerOpen?.(val);
        if (kind === 'external') callbacks.onExternal?.(val);
      });
    });
  }

  async function hydrateAttackCount() {
    const el = containerEl.querySelector('#ov-attacks, #sec-attacks');
    if (!el) return;
    try {
      const today = new Date().toISOString().split('T')[0] + 'T00:00:00Z';
      const now = new Date().toISOString();
      const r = await fetch(`/api/dashboard/stats?tenant=meridian&from=${today}&to=${now}`);
      const d = await r.json();
      el.textContent = (d.top_block_reasons?.find(x => x.code === 'content_blocked')?.count) ?? d.attack_attempts ?? 0;
    } catch (_) { el.textContent = '—'; }
  }

  async function hydrateChain() {
    const el = containerEl.querySelector('#comp-chain');
    if (!el) return;
    try {
      const r = await fetch('/api/dashboard/chain/status?tenant=meridian');
      const d = await r.json();
      el.textContent = `Merkle root anchored · ${d.records_total ?? 0} records · last verified ${(d.last_verified_at || 'now').slice(11,16)} UTC`;
    } catch (_) { el.textContent = 'chain status unavailable'; }
  }

  async function hydrateAttackFeed() {
    const el = containerEl.querySelector('#sec-feed');
    if (!el) return;
    try {
      const today = new Date().toISOString().split('T')[0] + 'T00:00:00Z';
      const now = new Date().toISOString();
      const r = await fetch(`/api/dashboard/decisions?tenant=meridian&from=${today}&to=${now}&page=1&size=5&verdict=block`);
      const d = await r.json();
      el.innerHTML = (d.records || []).slice(0,5).map(rec => `
        <div class="feed-item"><span class="feed-time">${(rec.ts||'').slice(11,16)}</span><span class="feed-tag block">${rec.reason_code}</span></div>
      `).join('') || '<div class="rail-loading">no recent attacks</div>';
    } catch (_) { el.innerHTML = '<div class="rail-loading">feed unavailable</div>'; }
  }

  render(currentLens);
  return { render };
}
```

- [ ] **Step 3: Add right-rail styles to `workspace.css`**

Append to `cmd/aifw-demo/webdemo/workspace.css`:

```css
.rail { padding: 16px; background: rgba(15,23,42,0.5); border-left: 1px solid rgba(255,255,255,0.05); height: 100%; overflow-y: auto; }
.rail-header { font-size: 10px; letter-spacing: 0.14em; text-transform: uppercase; color: rgb(148,163,184); font-weight: 700; margin-bottom: 12px; }
.tile { padding: 12px 14px; background: rgba(255,255,255,0.03); border: 1px solid rgba(255,255,255,0.06); border-radius: 9px; margin-bottom: 10px; cursor: pointer; }
.tile:hover { border-color: rgba(99,102,241,0.4); background: rgba(99,102,241,0.04); }
.tile-label { font-size: 10px; letter-spacing: 0.1em; text-transform: uppercase; color: rgb(148,163,184); font-weight: 600; }
.tile-value { font-size: 22px; font-weight: 800; color: #fff; margin-top: 4px; line-height: 1; }
.tile-sub { font-size: 11px; color: rgb(148,163,184); margin-top: 4px; line-height: 1.4; }
.tile-cta { font-size: 11px; color: rgb(165,180,252); margin-top: 6px; }
.rail-section-title { font-size: 11px; letter-spacing: 0.08em; text-transform: uppercase; color: rgb(165,180,252); font-weight: 700; margin: 12px 0 8px 0; }
.rail-loading { font-size: 11px; color: rgb(100,116,139); padding: 6px 0; }
.rail-error { color: rgb(248,113,113); font-size: 12px; }
.rail-btn { width: 100%; padding: 9px 14px; background: rgba(255,255,255,0.04); border: 1px solid rgba(255,255,255,0.1); color: rgb(203,213,225); font-size: 12px; border-radius: 8px; cursor: pointer; font-family: inherit; }
.rail-btn:hover { background: rgba(99,102,241,0.1); border-color: rgba(99,102,241,0.4); }
.rail-btn-primary { background: linear-gradient(135deg, #a855f7, #7c3aed); color: white; border: none; box-shadow: 0 6px 16px rgba(168,85,247,0.3); }
.rail-code { background: rgba(0,0,0,0.5); border: 1px solid rgba(99,102,241,0.2); border-radius: 6px; padding: 10px 12px; font-family: 'JetBrains Mono', monospace; font-size: 10px; line-height: 1.55; color: #e2e8f0; white-space: pre; overflow-x: auto; margin-bottom: 8px; }
.rail-prose { font-size: 11px; color: rgb(216,180,254); line-height: 1.7; }
.feed-item { display: flex; gap: 8px; padding: 6px 8px; background: rgba(0,0,0,0.25); border-radius: 5px; margin-bottom: 4px; font-size: 10px; color: rgb(203,213,225); font-family: 'JetBrains Mono', monospace; }
.feed-time { color: rgb(100,116,139); }
.feed-tag.block { background: rgba(248,113,113,0.18); color: rgb(252,165,165); padding: 1px 5px; border-radius: 3px; font-size: 9px; font-weight: 700; }
```

- [ ] **Step 4: Commit**

```bash
git add cmd/aifw-demo/webdemo/rail.js \
        cmd/aifw-demo/webdemo/rail-templates.js \
        cmd/aifw-demo/webdemo/workspace.css
git commit -m "feat(demo/workspace): right-rail dispatcher + 5 lens templates"
```

---

## Task 8: `drawer.js` — drawer state machine + iframe lifecycle (no embed shims yet)

**Files:**
- Create: `cmd/aifw-demo/webdemo/drawer.js`
- Create: `cmd/aifw-demo/webdemo/test/drawer.spec.js`

- [ ] **Step 1: Write failing tests for the drawer state machine**

`cmd/aifw-demo/webdemo/test/drawer.spec.js`:

```javascript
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
```

- [ ] **Step 2: Run, expect failure**

Run: `npm run test:unit -- drawer`
Expected: FAIL — module not found.

- [ ] **Step 3: Implement `drawer.js`**

`cmd/aifw-demo/webdemo/drawer.js`:

```javascript
// drawer.js — drawer state machine + iframe lifecycle.
// drawerTransition is the pure reducer; mountDrawerHost wires DOM + iframe.

const DRAWER_ROUTES = {
  dashboard: { url: '/dashboard',   title: '📊 Compliance dashboard' },
  admin:     { url: '/admin',       title: '⚙️ Roles & permissions' },
  setup:     { url: '/setup',       title: '🪄 AI-guided setup' },
  employees: { url: null,           title: '👥 Employees' }, // local-only, no iframe
};

export function drawerTransition(state, event) {
  switch (event.type) {
    case 'open':
      if (state.status === 'open' && state.name === event.name) return state;
      return { status: 'opening', name: event.name };
    case 'loaded':
      if (state.status !== 'opening') return state;
      return { status: 'open', name: state.name };
    case 'close':
      if (state.status === 'closed') return state;
      return { status: 'closing', name: state.name };
    case 'transitionend':
      if (state.status !== 'closing') return state;
      return { status: 'closed' };
    default:
      return state;
  }
}

export function embedURL(path) {
  if (!path) return '';
  if (/[?&]embed=1(&|$)/.test(path)) return path;
  const sep = path.includes('?') ? '&' : '?';
  return path + sep + 'embed=1';
}

export function mountDrawerHost(hostEl, { onClose, getLens } = {}) {
  let state = { status: 'closed' };
  let iframe = null;

  hostEl.innerHTML = `
    <div class="drawer-backdrop" data-act="close"></div>
    <div class="drawer-panel" role="dialog" aria-hidden="true">
      <div class="drawer-head">
        <span class="drawer-grip"></span>
        <span class="drawer-title">…</span>
        <a class="drawer-link" target="_blank" rel="noopener">↗ Open standalone</a>
        <button class="drawer-close" data-act="close" aria-label="Close drawer">✕</button>
      </div>
      <div class="drawer-body"></div>
    </div>
  `;
  const panel = hostEl.querySelector('.drawer-panel');
  const titleEl = hostEl.querySelector('.drawer-title');
  const linkEl  = hostEl.querySelector('.drawer-link');
  const bodyEl  = hostEl.querySelector('.drawer-body');

  function applyState() {
    panel.dataset.status = state.status;
    panel.setAttribute('aria-hidden', state.status === 'closed' ? 'true' : 'false');
    if (state.status === 'closed') {
      bodyEl.innerHTML = ''; iframe = null;
    }
  }

  function open(name) {
    state = drawerTransition(state, { type: 'open', name });
    const route = DRAWER_ROUTES[name];
    if (!route) return;
    titleEl.textContent = route.title;
    linkEl.href = route.url || '#';
    linkEl.style.display = route.url ? '' : 'none';

    bodyEl.innerHTML = '';
    if (route.url) {
      iframe = document.createElement('iframe');
      iframe.src = embedURL(route.url);
      iframe.title = route.title;
      iframe.setAttribute('sandbox', 'allow-scripts allow-same-origin allow-forms');
      // Fallback: if the iframe never sends a `ready` postMessage within
      // 5s OR fires onerror, show an inline failure card linking to the
      // standalone URL. (Spec error-handling row 1.)
      const fallbackTimer = setTimeout(() => {
        if (state.status === 'opening') {
          bodyEl.innerHTML = `<div class="drawer-error">Couldn't load ${route.title} in this drawer. <a href="${route.url}" target="_blank" rel="noopener">Open it in a new tab →</a></div>`;
          state = drawerTransition(state, { type: 'loaded' });
          applyState();
        }
      }, 5000);
      iframe.addEventListener('load', () => clearTimeout(fallbackTimer));
      iframe.addEventListener('error', () => {
        clearTimeout(fallbackTimer);
        bodyEl.innerHTML = `<div class="drawer-error">Failed to load ${route.title}. <a href="${route.url}" target="_blank" rel="noopener">Open in a new tab →</a></div>`;
      });
      bodyEl.appendChild(iframe);
    } else {
      bodyEl.innerHTML = '<div class="drawer-local"><p style="padding:20px;color:#94a3b8">(employees list — local UI)</p></div>';
      // Treat local drawers as "loaded" immediately
      setTimeout(() => { state = drawerTransition(state, { type: 'loaded' }); applyState(); }, 0);
    }
    applyState();
  }

  function close() {
    state = drawerTransition(state, { type: 'close' });
    applyState();
    setTimeout(() => {
      state = drawerTransition(state, { type: 'transitionend' });
      applyState();
      onClose?.();
    }, 220);
  }

  hostEl.addEventListener('click', (e) => {
    if (e.target.dataset.act === 'close') close();
  });

  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape' && state.status === 'open') close();
  });

  window.addEventListener('message', (e) => {
    if (e.origin !== window.location.origin) return;
    if (!e.data || typeof e.data !== 'object') return;
    if (e.data.type === 'ready' && state.status === 'opening') {
      state = drawerTransition(state, { type: 'loaded' });
      applyState();
      // Forward current lens
      iframe?.contentWindow?.postMessage({ type: 'lens', value: getLens?.() }, window.location.origin);
    }
  });

  function setLens(lens) {
    if (state.status === 'open' && iframe) {
      iframe.contentWindow?.postMessage({ type: 'lens', value: lens }, window.location.origin);
    }
  }

  return { open, close, setLens, getState: () => ({ ...state }) };
}
```

- [ ] **Step 4: Re-run, expect pass**

Run: `npm run test:unit -- drawer`
Expected: 9 passed.

- [ ] **Step 5: Add drawer styles to `workspace.css`**

Append to `cmd/aifw-demo/webdemo/workspace.css`:

```css
.drawer-host { position: fixed; inset: 0; z-index: 40; pointer-events: none; }
.drawer-backdrop { position: absolute; inset: 0; background: rgba(0,0,0,0.4); opacity: 0; transition: opacity .22s; pointer-events: none; }
.drawer-panel { position: absolute; left: 0; right: 0; bottom: 0; height: 85vh; background: #0b1220; border-top: 2px solid rgba(99,102,241,0.5); border-radius: 12px 12px 0 0; box-shadow: 0 -16px 40px rgba(0,0,0,0.5); transform: translateY(100%); transition: transform .22s ease-out; pointer-events: auto; display: flex; flex-direction: column; }
.drawer-panel[data-status="opening"], .drawer-panel[data-status="open"] { transform: translateY(0); }
.drawer-panel[data-status="opening"] ~ .drawer-backdrop, .drawer-panel[data-status="open"] ~ .drawer-backdrop, .drawer-host:has(.drawer-panel[data-status="open"]) .drawer-backdrop, .drawer-host:has(.drawer-panel[data-status="opening"]) .drawer-backdrop { opacity: 1; pointer-events: auto; }
.drawer-host:has(.drawer-panel[data-status="open"]) { pointer-events: auto; }
.drawer-host:has(.drawer-panel[data-status="opening"]) { pointer-events: auto; }
.drawer-head { display: flex; align-items: center; gap: 12px; padding: 12px 18px; background: linear-gradient(180deg, rgba(99,102,241,0.12), rgba(2,6,23,0.9)); border-bottom: 1px solid rgba(255,255,255,0.06); }
.drawer-grip { width: 36px; height: 3px; background: rgba(255,255,255,0.2); border-radius: 2px; }
.drawer-title { font-size: 14px; font-weight: 700; color: #fff; }
.drawer-link { margin-left: auto; font-size: 11px; color: rgb(165,180,252); text-decoration: none; }
.drawer-link:hover { text-decoration: underline; }
.drawer-close { width: 26px; height: 26px; background: rgba(255,255,255,0.06); border: 1px solid rgba(255,255,255,0.1); border-radius: 5px; color: rgb(203,213,225); cursor: pointer; }
.drawer-body { flex: 1; overflow: hidden; }
.drawer-body iframe { width: 100%; height: 100%; border: 0; }
.drawer-error { padding: 28px; color: rgb(252,165,165); font-size: 14px; line-height: 1.6; }
.drawer-error a { color: rgb(165,180,252); }
```

- [ ] **Step 6: Commit**

```bash
git add cmd/aifw-demo/webdemo/drawer.js \
        cmd/aifw-demo/webdemo/test/drawer.spec.js \
        cmd/aifw-demo/webdemo/workspace.css
git commit -m "feat(demo/workspace): drawer state machine + iframe lifecycle"
```

---

## Task 9: Assemble `workspace.html` + `workspace-bootstrap.js`

**Files:**
- Modify: `cmd/aifw-demo/webdemo/workspace.html`
- Modify: `cmd/aifw-demo/webdemo/workspace.css` (add layout/topbar/scene styles)
- Modify: `cmd/aifw-demo/webdemo/workspace-bootstrap.js`

- [ ] **Step 1: Replace `workspace.html` with the full markup**

`cmd/aifw-demo/webdemo/workspace.html`:

```html
<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>AI Gateway · Meridian Regional Bank</title>
  <link rel="stylesheet" href="/static/workspace.css" />
</head>
<body>
  <header class="ws-topbar">
    <div class="ws-brand">
      <div class="ws-logo">M</div>
      <div class="ws-brand-text">
        <div class="org">Meridian Regional Bank</div>
        <div class="product">AI Gateway · live demo</div>
      </div>
    </div>
    <div class="ws-pulse" id="audit-pulse">
      <span class="ws-pulse-dot"></span><span id="audit-count">…</span> audited · chain ✓
    </div>
    <div class="ws-actions">
      <button class="ws-btn" id="btn-reset" type="button">↻ Reset</button>
      <a class="ws-btn" href="/docs" target="_blank">⌕ Docs</a>
    </div>
  </header>

  <nav class="lens-bar" id="lens-bar" aria-label="Persona lens"></nav>

  <main class="ws-main">
    <section class="scene-stage" aria-label="Live scene">
      <div class="stage-hint">
        <span>● live · auto-playing</span>
        <span id="stage-beat-label" style="margin-left:8px"></span>
        <div class="beat-dots" id="beat-dots"></div>
      </div>
      <div id="scene-actor" class="actor-row"></div>
      <div id="scene-chat" class="scene-chat"></div>
      <div id="scene-pipeline" class="pipeline"></div>
      <div id="narrator-mount"></div>
      <div class="stage-cta-row">
        <button class="cta-take" id="btn-explore" type="button">👥 Pick someone to chat as</button>
        <button class="cta-tour" id="btn-tour" type="button">Watch the 5-minute deep tour →</button>
      </div>
      <div class="stage-controls">
        <button id="btn-prev" type="button" title="Previous beat">⏮</button>
        <button id="btn-pause" type="button" title="Pause">⏸</button>
        <button id="btn-next" type="button" title="Next beat">⏭</button>
      </div>
    </section>
    <aside class="rail" id="rail-mount" aria-label="Right rail"></aside>
  </main>

  <footer class="drawer-strip">
    <span class="drawer-strip-label">DRAWERS:</span>
    <button class="drawer-tab" data-drawer="dashboard">📊 Dashboard</button>
    <button class="drawer-tab" data-drawer="admin">⚙️ Admin</button>
    <button class="drawer-tab" data-drawer="setup">🪄 Setup</button>
    <button class="drawer-tab" data-drawer="employees">👥 Employees</button>
    <span class="drawer-strip-meta">live · Claude Sonnet 4.5</span>
  </footer>

  <div id="drawer-host" class="drawer-host"></div>

  <script type="module" src="/static/workspace-bootstrap.js"></script>
</body>
</html>
```

- [ ] **Step 2: Add layout/topbar/scene styles to `workspace.css`**

Append to `cmd/aifw-demo/webdemo/workspace.css`:

```css
body { background: #0b1220; color: #e2e8f0; margin: 0; font-family: 'Inter', system-ui, -apple-system, sans-serif; min-height: 100vh; display: flex; flex-direction: column; }
.ws-topbar { display: flex; align-items: center; gap: 16px; padding: 10px 18px; background: linear-gradient(180deg, rgba(15,23,42,0.95), rgba(2,6,23,0.95)); border-bottom: 1px solid rgba(255,255,255,0.06); }
.ws-brand { display: flex; align-items: center; gap: 10px; }
.ws-logo { width: 30px; height: 30px; border-radius: 8px; background: linear-gradient(135deg, #6366f1, #4338ca); display: flex; align-items: center; justify-content: center; color: white; font-weight: 800; font-size: 13px; box-shadow: 0 6px 14px rgba(99,102,241,0.35); }
.ws-brand-text .org { font-size: 9px; letter-spacing: 0.16em; text-transform: uppercase; color: rgb(148,163,184); }
.ws-brand-text .product { font-size: 13px; color: #e2e8f0; font-weight: 600; }
.ws-pulse { display: flex; align-items: center; gap: 6px; padding: 4px 9px; background: rgba(34,197,94,0.1); border: 1px solid rgba(34,197,94,0.3); border-radius: 999px; font-size: 10px; font-family: 'JetBrains Mono', monospace; color: rgb(134,239,172); }
.ws-pulse-dot { width: 5px; height: 5px; border-radius: 50%; background: rgb(74,222,128); animation: ws-pulse 1.5s infinite; }
@keyframes ws-pulse { 0%,100% { opacity: 1; } 50% { opacity: 0.3; } }
.ws-actions { margin-left: auto; display: flex; gap: 8px; }
.ws-btn { padding: 6px 12px; background: rgba(255,255,255,0.04); border: 1px solid rgba(255,255,255,0.08); border-radius: 8px; font-size: 12px; color: rgb(203,213,225); cursor: pointer; text-decoration: none; font-family: inherit; }
.ws-btn:hover { background: rgba(99,102,241,0.1); }
.ws-degraded { padding: 4px 10px; font-size: 10px; color: rgb(254,202,202); background: rgba(248,113,113,0.12); border: 1px solid rgba(248,113,113,0.4); border-radius: 999px; font-family: 'JetBrains Mono', monospace; }
.ws-main { flex: 1; display: grid; grid-template-columns: 1fr 320px; min-height: 0; }
.scene-stage { padding: 18px; background: linear-gradient(180deg, rgba(2,6,23,0.4), rgba(2,6,23,0.6)); display: flex; flex-direction: column; gap: 10px; position: relative; min-width: 0; }
.stage-hint { display: flex; align-items: center; gap: 10px; font-size: 10px; color: rgb(100,116,139); font-family: 'JetBrains Mono', monospace; }
.beat-dots { display: flex; gap: 4px; margin-left: auto; }
.beat-dot { width: 18px; height: 4px; background: rgba(255,255,255,0.1); border-radius: 2px; }
.beat-dot.done { background: rgba(34,197,94,0.6); }
.beat-dot.now { background: rgb(99,102,241); box-shadow: 0 0 12px rgba(99,102,241,0.6); }
.actor-row { display: flex; align-items: center; gap: 10px; }
.actor-avatar { width: 32px; height: 32px; border-radius: 50%; background: linear-gradient(135deg, #6366f1, #818cf8); display: flex; align-items: center; justify-content: center; color: white; font-weight: 700; font-size: 13px; }
.actor-name { font-size: 13px; color: #e2e8f0; font-weight: 600; }
.actor-role { font-size: 11px; color: rgb(148,163,184); }
.scene-chat { display: flex; flex-direction: column; gap: 8px; }
.msg-user { padding: 10px 14px; border-radius: 12px; max-width: 78%; font-size: 13px; line-height: 1.45; background: rgba(99,102,241,0.12); border: 1px solid rgba(99,102,241,0.25); color: #e2e8f0; }
.msg-block { padding: 10px 14px; border-radius: 12px; max-width: 78%; font-size: 13px; line-height: 1.45; background: rgba(248,113,113,0.08); border: 1px solid rgba(248,113,113,0.3); color: rgb(254,202,202); margin-left: auto; }
.msg-allow { padding: 10px 14px; border-radius: 12px; max-width: 78%; font-size: 13px; line-height: 1.45; background: rgba(34,197,94,0.07); border: 1px solid rgba(34,197,94,0.3); color: rgb(187,247,208); margin-left: auto; }
.pipeline { display: flex; gap: 5px; align-items: center; padding: 6px 10px; background: rgba(0,0,0,0.3); border-radius: 8px; font-family: 'JetBrains Mono', monospace; font-size: 10px; flex-wrap: wrap; }
.pipe { padding: 3px 6px; border-radius: 4px; background: rgba(34,197,94,0.18); color: rgb(134,239,172); }
.pipe.fail { background: rgba(248,113,113,0.22); color: rgb(252,165,165); }
.pipe.skipped { background: rgba(100,116,139,0.2); color: rgb(148,163,184); opacity: .6; }
.stage-cta-row { margin-top: auto; display: flex; gap: 8px; padding-top: 14px; }
.cta-take { padding: 9px 16px; background: linear-gradient(135deg, #6366f1, #4338ca); color: white; font-weight: 600; font-size: 12px; border-radius: 8px; border: none; cursor: pointer; box-shadow: 0 6px 16px rgba(99,102,241,0.35); font-family: inherit; }
.cta-tour { padding: 9px 16px; background: rgba(255,255,255,0.04); border: 1px solid rgba(255,255,255,0.1); color: rgb(203,213,225); font-size: 12px; border-radius: 8px; cursor: pointer; font-family: inherit; }
.stage-controls { position: absolute; bottom: 14px; right: 14px; display: flex; gap: 4px; }
.stage-controls button { width: 28px; height: 28px; background: rgba(0,0,0,0.5); border: 1px solid rgba(255,255,255,0.1); border-radius: 6px; color: rgb(203,213,225); font-size: 11px; cursor: pointer; }
.drawer-strip { display: flex; gap: 6px; padding: 10px 18px; background: rgba(2,6,23,0.7); border-top: 1px solid rgba(255,255,255,0.04); align-items: center; }
.drawer-strip-label { font-size: 10px; color: rgb(100,116,139); margin-right: 4px; }
.drawer-strip-meta { margin-left: auto; font-size: 10px; color: rgb(100,116,139); }
.drawer-tab { padding: 6px 12px; background: rgba(255,255,255,0.03); border: 1px solid rgba(255,255,255,0.08); border-radius: 7px; font-size: 11px; color: rgb(203,213,225); cursor: pointer; font-family: inherit; }
.drawer-tab:hover { background: rgba(99,102,241,0.1); border-color: rgba(99,102,241,0.4); }
@media (max-width: 1024px) {
  .ws-main { grid-template-columns: 1fr; }
  .rail { border-left: none; border-top: 1px solid rgba(255,255,255,0.05); max-height: 320px; }
  .drawer-panel { height: 100vh; border-radius: 0; }
}
```

- [ ] **Step 3: Implement `workspace-bootstrap.js`**

`cmd/aifw-demo/webdemo/workspace-bootstrap.js`:

```javascript
// workspace-bootstrap.js — wires modules into the DOM.

import { resolveLens, persistLens } from './state.js';
import { mountLensBar } from './lens.js';
import { startSceneLoop } from './scene-loop.js';
import { mountNarrator } from './narrator.js';
import { mountRail } from './rail.js';
import { mountDrawerHost } from './drawer.js';

const $ = (id) => document.getElementById(id);

let lens = resolveLens(window.location.search, window.localStorage);
let employees = [];
let scenarios = [];

async function main() {
  // Push canonical URL on first load (in case URL was missing the alias).
  const url = new URL(window.location.href);
  persistLens(lens, url, window.localStorage);
  history.replaceState({}, '', url);

  // Fetch catalog data.
  [employees, scenarios] = await Promise.all([
    fetch('/api/employees').then(r => r.json()),
    fetch('/api/scenarios').then(r => r.json()),
  ]);

  // Audit pulse (refreshes every 5s).
  startAuditPulse();

  // Lens bar.
  const lensApi = mountLensBar($('lens-bar'), lens, (newLens) => {
    lens = newLens;
    rail.render(lens);
    drawerHost.setLens(lens);
  });

  // Right-rail.
  const rail = mountRail($('rail-mount'), lens, {
    onLensChange: (l) => { lens = l; lensApi.setLens(l); rail.render(l); drawerHost.setLens(l); persistLensInURL(l); },
    onDrawerOpen: (name) => drawerHost.open(name),
    onExternal: (name) => { if (name === 'book') window.open('https://cal.com/meridian-demo', '_blank'); },
  });

  // Narrator + scene loop.
  const narrator = mountNarrator($('narrator-mount'));
  const script = await fetch('/static/scene-script.json').then(r => r.json());
  renderBeatDots(script.beats.length, 0);

  const loop = startSceneLoop({
    script,
    getLens: () => lens,
    getEmployees: () => employees,
    getScenarios: () => scenarios,
    runScenario: (emp, prompt) => fetch('/api/run', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ employee_slug: emp.slug, prompt }),
    }).then(r => r.json()),
    callbacks: {
      onBeatStart: ({ beatIdx, beat, scenario, employee }) => {
        $('stage-beat-label').textContent = `Beat ${beatIdx + 1} of 3 — ${beat.label}`;
        renderBeatDots(script.beats.length, beatIdx);
        renderActor(employee);
        renderUserMessage(scenario.prompt);
        $('scene-pipeline').innerHTML = '';
        narrator.hide();
      },
      onResponse: ({ response, employee }) => {
        renderResponse(response);
        narrator.show({
          verdict: response.verdict,
          reasonCode: response.reason_code,
          employee,
          roleName: response.role,
          lens,
        });
        // Spec error-handling row 3: upstream_error pauses the loop
        // and surfaces a topbar pill until the user resumes.
        if (response.reason_code === 'upstream_error') {
          loop.pause();
          $('btn-pause').textContent = '▶';
          showDegradedPill();
        } else {
          hideDegradedPill();
        }
      },
      onError: (err) => console.warn('[scene]', err),
    },
  });

  // Drawer host.
  const drawerHost = mountDrawerHost($('drawer-host'), {
    onClose: () => { /* nothing */ },
    getLens: () => lens,
  });

  // Drawer tabs.
  document.querySelectorAll('.drawer-tab').forEach(btn => {
    btn.addEventListener('click', () => drawerHost.open(btn.dataset.drawer));
  });

  // Stage controls.
  $('btn-pause').addEventListener('click', () => {
    const st = loop.getState();
    if (st.paused) { loop.resume(); $('btn-pause').textContent = '⏸'; }
    else           { loop.pause();  $('btn-pause').textContent = '▶'; }
  });
  $('btn-next').addEventListener('click', () => loop.next());
  $('btn-prev').addEventListener('click', () => loop.prev());

  $('btn-explore').addEventListener('click', () => {
    loop.stop();
    drawerHost.open('employees');
  });

  // The 5-minute deep tour lives on the classic shell (the 23-step AUTO_TOUR
  // narrator). Re-implementing it inside the workspace is a follow-up.
  $('btn-tour').addEventListener('click', () => { window.location.href = '/classic'; });

  $('btn-reset').addEventListener('click', () => {
    fetch('/api/reset', { method: 'POST' }).finally(() => window.location.reload());
  });

  // Browser back closes drawer.
  window.addEventListener('popstate', () => {
    if (drawerHost.getState().status !== 'closed') drawerHost.close();
  });
}

function persistLensInURL(l) {
  const url = new URL(window.location.href);
  persistLens(l, url, window.localStorage);
  history.pushState({}, '', url);
}

function renderBeatDots(n, current) {
  const el = $('beat-dots');
  el.innerHTML = '';
  for (let i = 0; i < n; i++) {
    const d = document.createElement('div');
    d.className = 'beat-dot' + (i < current ? ' done' : i === current ? ' now' : '');
    el.appendChild(d);
  }
}

function renderActor(emp) {
  const initials = emp.full_name.split(/\s+/).map(s => s[0]).slice(0,2).join('');
  $('scene-actor').innerHTML = `
    <div class="actor-avatar">${initials}</div>
    <div><div class="actor-name">${emp.full_name}</div><div class="actor-role">${emp.title || emp.role}</div></div>
  `;
}

function renderUserMessage(text) {
  $('scene-chat').innerHTML = `<div class="msg-user">${escapeHTML(text)}</div>`;
}

function renderResponse(resp) {
  const chat = $('scene-chat');
  const cls = resp.verdict === 'allow' ? 'msg-allow' : 'msg-block';
  const text = resp.verdict === 'allow'
    ? (resp.llm_response || '✓ Allowed')
    : `🛑 Blocked — ${resp.reason_code}`;
  chat.insertAdjacentHTML('beforeend', `<div class="${cls}">${escapeHTML(text)}</div>`);
  $('scene-pipeline').innerHTML = (resp.stage_results || []).slice(0, 6).map(s => {
    const failed = s.status === 'block' || s.status === 'fail';
    return `<span class="pipe ${failed ? 'fail' : ''}">${s.stage} ${failed ? '✕' : '✓'}</span>`;
  }).join('');
}

function escapeHTML(s) {
  return String(s ?? '').replace(/[&<>"']/g, (c) => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
}

function showDegradedPill() {
  let pill = document.getElementById('degraded-pill');
  if (!pill) {
    pill = document.createElement('span');
    pill.id = 'degraded-pill';
    pill.className = 'ws-degraded';
    pill.textContent = '⚠ live mode degraded — upstream unavailable';
    document.querySelector('.ws-actions').prepend(pill);
  }
}
function hideDegradedPill() {
  document.getElementById('degraded-pill')?.remove();
}

function startAuditPulse() {
  const el = $('audit-count');
  const tick = async () => {
    try {
      const today = new Date().toISOString().split('T')[0] + 'T00:00:00Z';
      const now = new Date().toISOString();
      const r = await fetch(`/api/dashboard/stats?tenant=meridian&from=${today}&to=${now}`);
      const d = await r.json();
      el.textContent = (d.total_requests ?? 0).toLocaleString();
    } catch (_) { el.textContent = '—'; }
  };
  tick(); setInterval(tick, 5000);
}

main().catch(err => {
  console.error('[workspace] fatal', err);
  document.body.innerHTML = `<pre style="color:#f87171;padding:40px">workspace failed to load:\n\n${err.stack || err}</pre>`;
});
```

- [ ] **Step 4: Build, restart, smoke-test in browser**

```bash
go build -trimpath -ldflags "-s -w" -o bin/aifw-demo ./cmd/aifw-demo
pkill -f "bin/aifw-demo"; sleep 2
set -a && . ./.env.demo && set +a
nohup ./bin/aifw-demo -addr 127.0.0.1:48081 > logs/aifw-demo.log 2>&1 & disown
sleep 6
curl -s -o /dev/null -w "HTTP %{http_code}\n" http://127.0.0.1:48081/workspace
curl -s http://127.0.0.1:48081/static/workspace-bootstrap.js | head -3
```

Expected: `HTTP 200` and the JS source served.

- [ ] **Step 5: Manual visual check**

Open `http://178.104.198.129:58081/workspace` in a browser.
Expected:
- Topbar with Meridian brand and audit-count pulse
- Lens bar with 5 chips, Overview highlighted
- Scene playing beat 1 (a teller checking balance) within 1 second
- Right-rail showing the Overview tiles
- Drawer strip at bottom with 4 tabs

- [ ] **Step 6: Commit**

```bash
git add cmd/aifw-demo/webdemo/workspace.html \
        cmd/aifw-demo/webdemo/workspace.css \
        cmd/aifw-demo/webdemo/workspace-bootstrap.js
git commit -m "feat(demo/workspace): assemble shell + bootstrap wiring"
```

---

## Task 10: Phase 1 acceptance — Playwright smoke

**Files:**
- Create: `cmd/aifw-demo/webdemo/test/workspace.spec.ts`

- [ ] **Step 1: Write the smoke test**

`cmd/aifw-demo/webdemo/test/workspace.spec.ts`:

```typescript
import { test, expect } from '@playwright/test';

test.describe('workspace · Phase 1 acceptance', () => {

  test('loads and renders core regions', async ({ page }) => {
    await page.goto('/workspace');
    await expect(page.locator('.ws-topbar')).toBeVisible();
    await expect(page.locator('.lens-bar')).toBeVisible();
    await expect(page.locator('.scene-stage')).toBeVisible();
    await expect(page.locator('.rail')).toBeVisible();
    await expect(page.locator('.drawer-strip')).toBeVisible();
  });

  test('lens bar has 5 chips, Overview is active by default', async ({ page }) => {
    await page.goto('/workspace');
    await expect(page.locator('.lens-chip')).toHaveCount(5);
    await expect(page.locator('.lens-chip[data-lens="overview"]')).toHaveClass(/active/);
  });

  test('?lens=ciso activates security lens', async ({ page }) => {
    await page.goto('/workspace?lens=ciso');
    await expect(page.locator('.lens-chip[data-lens="security"]')).toHaveClass(/active/);
    await expect(page.locator('.rail-header')).toContainText('Security');
  });

  test('clicking a lens chip swaps the rail', async ({ page }) => {
    await page.goto('/workspace');
    await page.locator('.lens-chip[data-lens="business"]').click();
    await expect(page.locator('.rail-header')).toContainText('Business');
    await expect(page.url()).toContain('lens=biz');
  });

  test('scene loop renders beat 1 within 8 seconds', async ({ page }) => {
    await page.goto('/workspace');
    await expect(page.locator('.msg-user')).toBeVisible({ timeout: 8000 });
    await expect(page.locator('#stage-beat-label')).toContainText('Beat 1 of 3');
  });

  test('audit pulse hydrates with a number', async ({ page }) => {
    await page.goto('/workspace');
    await expect(page.locator('#audit-count')).not.toHaveText('…', { timeout: 8000 });
  });

  test('drawer opens and shows backdrop', async ({ page }) => {
    await page.goto('/workspace');
    await page.locator('.drawer-tab[data-drawer="dashboard"]').click();
    await expect(page.locator('.drawer-panel[data-status="opening"], .drawer-panel[data-status="open"]')).toBeVisible();
  });

  test('Esc closes the drawer', async ({ page }) => {
    await page.goto('/workspace');
    await page.locator('.drawer-tab[data-drawer="employees"]').click();
    await expect(page.locator('.drawer-panel[data-status="open"]')).toBeVisible({ timeout: 2000 });
    await page.keyboard.press('Escape');
    await expect(page.locator('.drawer-panel[data-status="closed"]')).toBeVisible({ timeout: 1000 });
  });

  test('classic shell still works (regression)', async ({ page }) => {
    await page.goto('/');
    await expect(page).toHaveTitle(/AI Gateway/);
  });
});
```

- [ ] **Step 2: Confirm demo is running**

```bash
curl -s -o /dev/null -w "HTTP %{http_code}\n" http://127.0.0.1:48081/workspace
```

Expected: `HTTP 200`. If not, restart per Task 2 step 5.

- [ ] **Step 3: Run Playwright**

```bash
npm run test:e2e -- workspace
```

Expected: all 9 tests pass. If any fail, fix the workspace code (not the test) and re-run before committing.

- [ ] **Step 4: Commit**

```bash
git add cmd/aifw-demo/webdemo/test/workspace.spec.ts
git commit -m "test(demo/workspace): Phase 1 smoke acceptance suite"
```

---

# PHASE 2 — Embed-mode shims + drawer iframe wiring

## Task 11: Embed-mode shim for `/dashboard`

**Files:**
- Modify: `web/dashboard/dashboard.js` (top of file)
- Modify: `web/dashboard/dashboard.css` (add `.embed-hide` rule)

- [ ] **Step 1: Find the dashboard's existing init code**

Run: `head -30 web/dashboard/dashboard.js`
Expected: see how the script bootstraps. We will inject the embed shim before any other init.

- [ ] **Step 2: Add the embed-mode shim at the top of `dashboard.js`**

Insert at line 1 (or after the existing leading comment):

```javascript
// ----- Embed-mode shim ------------------------------------------------------
// When loaded inside the workspace drawer (?embed=1), suppress our own page
// chrome and announce readiness to the parent. ~10 lines.
(function aifwEmbedShim() {
  const params = new URLSearchParams(location.search);
  if (params.get('embed') !== '1') return;
  document.documentElement.classList.add('aifw-embed');
  window.addEventListener('DOMContentLoaded', () => {
    if (window.parent !== window) {
      window.parent.postMessage({ type: 'ready', route: 'dashboard' }, location.origin);
    }
  });
  window.addEventListener('message', (e) => {
    if (e.origin !== location.origin) return;
    if (e.data?.type === 'lens') {
      document.documentElement.dataset.lens = e.data.value;
    }
  });
})();
// ----------------------------------------------------------------------------
```

- [ ] **Step 3: Add the `.aifw-embed` chrome-hide rule to `dashboard.css`**

Append to `web/dashboard/dashboard.css`:

```css
.aifw-embed body > header,
.aifw-embed body > nav,
.aifw-embed body > footer { display: none !important; }
.aifw-embed body { padding-top: 0 !important; }
```

(Adjust the selectors to match the dashboard's actual chrome elements — confirm by inspecting `web/dashboard/index.html`.)

- [ ] **Step 4: Verify standalone still works**

```bash
go build -trimpath -ldflags "-s -w" -o bin/aifw-demo ./cmd/aifw-demo
pkill -f "bin/aifw-demo"; sleep 2
set -a && . ./.env.demo && set +a
nohup ./bin/aifw-demo -addr 127.0.0.1:48081 > logs/aifw-demo.log 2>&1 & disown
sleep 6
curl -s -o /dev/null -w "standalone /dashboard HTTP %{http_code}\n" http://127.0.0.1:48081/dashboard/
curl -s -o /dev/null -w "embed   /dashboard?embed=1 HTTP %{http_code}\n" "http://127.0.0.1:48081/dashboard/?embed=1"
```

Expected: both 200. Visit `http://178.104.198.129:58081/dashboard/` in a browser — header should be visible. Visit `?embed=1` — header hidden.

- [ ] **Step 5: Commit**

```bash
git add web/dashboard/dashboard.js web/dashboard/dashboard.css
git commit -m "feat(dashboard): embed-mode shim for workspace drawer"
```

---

## Task 12: Embed-mode shim for `/admin`

**Files:**
- Modify: `cmd/aifw-demo/webdemo/admin.js` (top of file)
- Modify: `cmd/aifw-demo/webdemo/admin.css` (add embed-hide rule)

- [ ] **Step 1: Add the embed shim at the top of `admin.js`**

Same pattern as Task 11 step 2, but route name is `admin`:

```javascript
// ----- Embed-mode shim ------------------------------------------------------
(function aifwEmbedShim() {
  const params = new URLSearchParams(location.search);
  if (params.get('embed') !== '1') return;
  document.documentElement.classList.add('aifw-embed');
  window.addEventListener('DOMContentLoaded', () => {
    if (window.parent !== window) {
      window.parent.postMessage({ type: 'ready', route: 'admin' }, location.origin);
    }
  });
  window.addEventListener('message', (e) => {
    if (e.origin !== location.origin) return;
    if (e.data?.type === 'lens') {
      document.documentElement.dataset.lens = e.data.value;
    }
  });
})();
// ----------------------------------------------------------------------------
```

- [ ] **Step 2: Add the chrome-hide rule to `admin.css`**

Append to `cmd/aifw-demo/webdemo/admin.css`:

```css
.aifw-embed body > header,
.aifw-embed body > .admin-topbar,
.aifw-embed body > nav { display: none !important; }
.aifw-embed body { padding-top: 0 !important; }
```

(Confirm the actual chrome selectors by inspecting `admin.html`.)

- [ ] **Step 3: Verify**

```bash
go build -trimpath -ldflags "-s -w" -o bin/aifw-demo ./cmd/aifw-demo
pkill -f "bin/aifw-demo"; sleep 2
set -a && . ./.env.demo && set +a
nohup ./bin/aifw-demo -addr 127.0.0.1:48081 > logs/aifw-demo.log 2>&1 & disown
sleep 6
curl -s -o /dev/null -w "/admin HTTP %{http_code}\n" http://127.0.0.1:48081/admin
curl -s -o /dev/null -w "/admin?mode=ai&embed=1 HTTP %{http_code}\n" "http://127.0.0.1:48081/admin?mode=ai&embed=1"
```

Expected: both 200.

- [ ] **Step 4: Commit**

```bash
git add cmd/aifw-demo/webdemo/admin.js cmd/aifw-demo/webdemo/admin.css
git commit -m "feat(admin): embed-mode shim for workspace drawer"
```

---

## Task 13: Embed-mode shim for `/setup`

**Files:**
- Modify: setup app's main JS (find it first)
- Modify: setup app's main CSS

- [ ] **Step 1: Locate the setup app**

```bash
ls web/setup/
grep -l "addEventListener\|onload" web/setup/*.js | head -3
```

Expected: identify the main entry-point JS. Likely `web/setup/setup.js` or similar.

- [ ] **Step 2: Add the embed shim**

Same pattern as Tasks 11–12, route name `setup`. Insert at top of the located JS file.

- [ ] **Step 3: Add the CSS chrome-hide rule**

Append to setup's CSS file:

```css
.aifw-embed body > header,
.aifw-embed body > nav,
.aifw-embed body > .setup-topbar { display: none !important; }
.aifw-embed body { padding-top: 0 !important; }
```

(Adjust selectors to match.)

- [ ] **Step 4: Verify**

```bash
go build -trimpath -ldflags "-s -w" -o bin/aifw-demo ./cmd/aifw-demo
pkill -f "bin/aifw-demo"; sleep 2
set -a && . ./.env.demo && set +a
nohup ./bin/aifw-demo -addr 127.0.0.1:48081 > logs/aifw-demo.log 2>&1 & disown
sleep 6
curl -s -o /dev/null -w "/setup HTTP %{http_code}\n" http://127.0.0.1:48081/setup/
curl -s -o /dev/null -w "/setup?embed=1 HTTP %{http_code}\n" "http://127.0.0.1:48081/setup/?embed=1"
```

Expected: both 200.

- [ ] **Step 5: Commit**

```bash
git add web/setup/
git commit -m "feat(setup): embed-mode shim for workspace drawer"
```

---

## Task 14: Drawer iframe smoke test

**Files:**
- Modify: `cmd/aifw-demo/webdemo/test/workspace.spec.ts`

- [ ] **Step 1: Append iframe handshake tests to `workspace.spec.ts`**

Insert before the closing `});` of the `test.describe` block:

```typescript

  test('Dashboard drawer iframe loads /dashboard?embed=1', async ({ page }) => {
    await page.goto('/workspace');
    await page.locator('.drawer-tab[data-drawer="dashboard"]').click();
    const iframe = page.locator('.drawer-body iframe');
    await expect(iframe).toBeVisible({ timeout: 3000 });
    await expect(iframe).toHaveAttribute('src', /\/dashboard\/?\?embed=1/);
  });

  test('Admin drawer iframe loads /admin?embed=1', async ({ page }) => {
    await page.goto('/workspace');
    await page.locator('.drawer-tab[data-drawer="admin"]').click();
    const iframe = page.locator('.drawer-body iframe');
    await expect(iframe).toBeVisible({ timeout: 3000 });
    await expect(iframe).toHaveAttribute('src', /\/admin\?(.*&)?embed=1/);
  });

  test('embedded dashboard hides its own header', async ({ page }) => {
    await page.goto('/dashboard/?embed=1');
    await expect(page.locator('html')).toHaveClass(/aifw-embed/);
    // The page's own header should be hidden by the .aifw-embed CSS rule
    const header = page.locator('body > header').first();
    if (await header.count() > 0) {
      await expect(header).toBeHidden();
    }
  });

  test('standalone /dashboard does NOT have embed class', async ({ page }) => {
    await page.goto('/dashboard/');
    await expect(page.locator('html')).not.toHaveClass(/aifw-embed/);
  });
```

- [ ] **Step 2: Run all workspace tests**

```bash
npm run test:e2e -- workspace
```

Expected: all 13 tests pass (9 from Task 10 + 4 new).

- [ ] **Step 3: Commit**

```bash
git add cmd/aifw-demo/webdemo/test/workspace.spec.ts
git commit -m "test(demo/workspace): drawer iframe + embed-shim smoke"
```

---

# PHASE 3 — Cutover

## Task 15: Move classic files + add `/classic` route

**Files:**
- Move: `cmd/aifw-demo/webdemo/index.html` → `cmd/aifw-demo/webdemo/classic.html`
- Move: `cmd/aifw-demo/webdemo/app.js` → `cmd/aifw-demo/webdemo/classic.js`
- Move: `cmd/aifw-demo/webdemo/style.css` → `cmd/aifw-demo/webdemo/classic.css`
- Modify: `cmd/aifw-demo/server.go`

- [ ] **Step 1: Move the files (preserves git history)**

```bash
git mv cmd/aifw-demo/webdemo/index.html cmd/aifw-demo/webdemo/classic.html
git mv cmd/aifw-demo/webdemo/app.js     cmd/aifw-demo/webdemo/classic.js
git mv cmd/aifw-demo/webdemo/style.css  cmd/aifw-demo/webdemo/classic.css
```

- [ ] **Step 2: Update the embed directives + handler names in `server.go`**

Find the `//go:embed webdemo/index.html` block and replace:

```go
//go:embed webdemo/classic.html
var classicHTML []byte

//go:embed webdemo/classic.js
var classicJS []byte

//go:embed webdemo/classic.css
var classicCSS []byte
```

Find any references to the old variable names (`indexHTML`, `appJS`, `styleCSS` or whatever they were) and rename to `classicHTML`, `classicJS`, `classicCSS`.

- [ ] **Step 3: Add the `/classic` routes**

In the `mux.HandleFunc` block, add:

```go
mux.HandleFunc("/classic", s.handleClassic)
mux.HandleFunc("/static/classic.js", s.handleClassicJS)
mux.HandleFunc("/static/classic.css", s.handleClassicCSS)
```

(Note: `handleIndex` still exists and still serves `classicHTML` for now — Task 16 will repoint it.)

Add the handlers if they don't yet exist:

```go
func (s *demoServer) handleClassic(w http.ResponseWriter, r *http.Request) {
    w.Header().Set("Content-Type", "text/html; charset=utf-8")
    w.Write(classicHTML)
}

func (s *demoServer) handleClassicJS(w http.ResponseWriter, r *http.Request) {
    w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
    w.Write(classicJS)
}

func (s *demoServer) handleClassicCSS(w http.ResponseWriter, r *http.Request) {
    w.Header().Set("Content-Type", "text/css; charset=utf-8")
    w.Write(classicCSS)
}
```

- [ ] **Step 4: Update the existing handlers that served `app.js` / `style.css`**

Find the existing handlers (e.g., `handleAppJS` serving `appJS`). Either:
- Rename them and have them serve the new `classicJS` / `classicCSS` variables, OR
- Delete them — `/static/classic.js` and `/static/classic.css` are now the canonical paths. Anything pointing at `/static/app.js` from inside `classic.html` needs updating: edit `classic.html` and change `<script src="/static/app.js">` → `<script src="/static/classic.js">`, same for the CSS link.

Easiest path: edit `classic.html` to point at the new asset names; remove the obsolete handlers.

- [ ] **Step 5: Build and verify both surfaces**

```bash
go build -trimpath -ldflags "-s -w" -o bin/aifw-demo ./cmd/aifw-demo
pkill -f "bin/aifw-demo"; sleep 2
set -a && . ./.env.demo && set +a
nohup ./bin/aifw-demo -addr 127.0.0.1:48081 > logs/aifw-demo.log 2>&1 & disown
sleep 6
curl -s -o /dev/null -w "/         HTTP %{http_code} (still old shell)\n" http://127.0.0.1:48081/
curl -s -o /dev/null -w "/classic  HTTP %{http_code}\n" http://127.0.0.1:48081/classic
curl -s -o /dev/null -w "/workspace HTTP %{http_code}\n" http://127.0.0.1:48081/workspace
```

Expected: all three 200.

- [ ] **Step 6: Commit**

```bash
git add cmd/aifw-demo/server.go cmd/aifw-demo/webdemo/classic.html
git commit -m "refactor(demo): move classic shell to /classic, prep cutover"
```

---

## Task 16: Repoint `/` to the new workspace

**Files:**
- Modify: `cmd/aifw-demo/server.go` (`handleIndex` function body)

- [ ] **Step 1: Change `handleIndex` to serve `workspaceHTML`**

In `cmd/aifw-demo/server.go`, find:

```go
func (s *demoServer) handleIndex(w http.ResponseWriter, r *http.Request) {
    w.Header().Set("Content-Type", "text/html; charset=utf-8")
    w.Write(classicHTML)
}
```

Replace with:

```go
func (s *demoServer) handleIndex(w http.ResponseWriter, r *http.Request) {
    w.Header().Set("Content-Type", "text/html; charset=utf-8")
    w.Write(workspaceHTML)
}
```

- [ ] **Step 2: Build and restart**

```bash
go build -trimpath -ldflags "-s -w" -o bin/aifw-demo ./cmd/aifw-demo
pkill -f "bin/aifw-demo"; sleep 2
set -a && . ./.env.demo && set +a
nohup ./bin/aifw-demo -addr 127.0.0.1:48081 > logs/aifw-demo.log 2>&1 & disown
sleep 6
```

- [ ] **Step 3: Verify the cutover**

```bash
curl -s http://127.0.0.1:48081/ | grep -E "workspace-bootstrap|class=\"ws-topbar\"" | head -2
```

Expected: see references to `workspace-bootstrap` or `ws-topbar` — the new shell is now at `/`.

- [ ] **Step 4: Verify `/classic` still works**

```bash
curl -s -o /dev/null -w "/classic HTTP %{http_code}\n" http://127.0.0.1:48081/classic
```

Expected: 200. This is the rollback escape hatch.

- [ ] **Step 5: Commit**

```bash
git add cmd/aifw-demo/server.go
git commit -m "feat(demo): cutover — / now serves the workspace shell"
```

---

## Task 17: Update Playwright spec for the cutover

**Files:**
- Modify: `cmd/aifw-demo/webdemo/test/workspace.spec.ts`

- [ ] **Step 1: Update the regression test to assert `/` serves the workspace**

In `workspace.spec.ts`, find the test currently named `'classic shell still works (regression)'` and replace its body:

```typescript
  test('/ now serves the workspace shell (post-cutover)', async ({ page }) => {
    await page.goto('/');
    await expect(page.locator('.ws-topbar')).toBeVisible();
    await expect(page.locator('.lens-bar')).toBeVisible();
  });

  test('/classic still serves the old shell (rollback escape hatch)', async ({ page }) => {
    await page.goto('/classic');
    await expect(page).toHaveTitle(/AI Gateway/);
    // Old shell does NOT have the new lens bar
    await expect(page.locator('.lens-bar')).toHaveCount(0);
  });
```

- [ ] **Step 2: Run all tests**

```bash
npm run test:e2e -- workspace
```

Expected: all tests green (originally 9 + 4 from Task 14 + 1 swap + 1 new = 14).

- [ ] **Step 3: Commit**

```bash
git add cmd/aifw-demo/webdemo/test/workspace.spec.ts
git commit -m "test(demo): assert post-cutover / + /classic routing"
```

---

## Task 18: Visual regression baselines (5 lenses)

**Files:**
- Modify: `cmd/aifw-demo/webdemo/test/workspace.spec.ts`

- [ ] **Step 1: Append visual regression tests**

Add to `workspace.spec.ts`:

```typescript
  for (const { lens, alias } of [
    { lens: 'overview',    alias: '' },
    { lens: 'security',    alias: 'ciso' },
    { lens: 'compliance',  alias: 'grc' },
    { lens: 'engineering', alias: 'eng' },
    { lens: 'business',    alias: 'biz' },
  ]) {
    test(`visual: landing state — ${lens} lens`, async ({ page }) => {
      const url = alias ? `/?lens=${alias}` : '/';
      await page.goto(url);
      // Wait for first beat to render and rail to hydrate
      await page.locator('.msg-user').first().waitFor({ timeout: 8000 });
      await page.waitForTimeout(500);
      await expect(page).toHaveScreenshot(`landing-${lens}.png`, { fullPage: false });
    });
  }
```

- [ ] **Step 2: Generate baseline screenshots**

```bash
npm run test:e2e:update -- workspace
```

Expected: 5 baseline PNG files written under `cmd/aifw-demo/webdemo/test/workspace.spec.ts-snapshots/`.

- [ ] **Step 3: Inspect the snapshots manually**

```bash
ls cmd/aifw-demo/webdemo/test/workspace.spec.ts-snapshots/
```

Expected: 5 files named `landing-overview.png`, `landing-security.png`, etc. **Open each one** to confirm they look correct (lens chip highlighted, right-rail content matches, no obvious rendering bugs). If any snapshot is wrong, fix the underlying code, regenerate, and verify again.

- [ ] **Step 4: Re-run tests against the baselines (clean run)**

```bash
npm run test:e2e -- workspace
```

Expected: all tests pass, including the 5 visual regression checks.

- [ ] **Step 5: Commit**

```bash
git add cmd/aifw-demo/webdemo/test/workspace.spec.ts \
        cmd/aifw-demo/webdemo/test/workspace.spec.ts-snapshots/
git commit -m "test(demo): visual regression baselines for 5 lens landing states"
```

---

## Task 19: Final smoke + manual sign-off

**Files:** none modified.

- [ ] **Step 1: Restart the live demo cleanly**

```bash
pkill -f "bin/aifw-demo"; sleep 2
set -a && . ./.env.demo && set +a
nohup ./bin/aifw-demo -addr 127.0.0.1:48081 > logs/aifw-demo.log 2>&1 & disown
sleep 6
ss -ltnp 2>/dev/null | grep 48081 || echo DOWN
```

Expected: listener on 48081, no DOWN.

- [ ] **Step 2: Public URL smoke**

```bash
curl -sSI http://178.104.198.129:58081/ --max-time 5 | head -3
curl -sSI http://178.104.198.129:58081/classic --max-time 5 | head -3
```

Expected: 401 for both (basic auth gates everything except `/brainstorm`). The 401 with `WWW-Authenticate: Basic realm="AI Gateway Demo"` confirms nginx is alive and proxying.

- [ ] **Step 3: Browser walk-through (manual)**

Visit `http://178.104.198.129:58081/` and authenticate. Verify:

- [ ] Workspace lands within 2s
- [ ] Topbar audit-count populates with a real number
- [ ] Lens bar shows 5 chips, Overview active
- [ ] Scene loop runs through all 3 beats (~24s) and loops
- [ ] Click each of the other 4 lens chips — rail re-renders, URL updates
- [ ] Click each of 4 drawer tabs — drawers open with iframes (or local UI for Employees)
- [ ] Press Esc in an open drawer — closes
- [ ] Click "Take over the demo" — loop stops (placeholder alert OK for now)
- [ ] Visit `/classic` — old shell loads as fallback

- [ ] **Step 4: Run the full test suite one last time**

```bash
npm run test:unit
npm run test:e2e -- workspace
go test ./...
```

Expected: all green. If anything fails, fix before declaring done.

- [ ] **Step 5: Final commit (changelog/docs only)**

```bash
git add -A
git commit -m "docs(demo): UX redesign rollout complete

- New workspace shell at / (was: classic hero + 7-button header)
- Persona lens bar with ?lens= URL routing (overview/ciso/grc/eng/biz)
- 24s 3-beat scene loop on landing (happy → role-block → attack)
- Dashboard / admin / setup absorbed as in-page drawers
- Standalone URLs preserved at /dashboard, /admin?mode=ai, /setup
- Old shell preserved at /classic for rollback (~1 release window)

Spec: docs/superpowers/specs/2026-04-23-demo-ux-redesign-design.md
Plan: docs/superpowers/plans/2026-04-23-demo-ux-redesign.md
" || echo "(no doc changes to commit — that's fine)"
```

---

# Self-review checklist (run before declaring this plan done)

After implementation, walk through this checklist:

- [ ] **Spec coverage:** every section of the spec has a task implementing it (architecture ✓ Tasks 2,9 · components ✓ Tasks 3-8 · data flow ✓ Tasks 3,8 · routing ✓ Tasks 2,15,16 · drawer iframe contract ✓ Task 8,11-14 · error handling ✓ inline in modules · testing ✓ Tasks 1,3,4,5,8,10,14,17,18 · rollout ✓ all phases · file changes ✓ all phases · rollback ✓ Task 15)
- [ ] **No placeholders:** every step has actual code or actual commands. No "TBD" or "implement appropriately" — verified during writing.
- [ ] **Type/name consistency:** function names match across tasks (`transitionLens`, `advanceBeat`, `scenarioForBeat`, `drawerTransition`, `embedURL`, `mountLensBar`, `mountRail`, `mountDrawerHost`, `mountNarrator`, `startSceneLoop`, `resolveLens`, `persistLens`).
- [ ] **Backend untouched:** the only Go changes are adding `//go:embed` directives, route handlers, and the 1-line `handleIndex` swap. No `/api/*` endpoint changes.
- [ ] **Rollback works:** `/classic` is provable at any point after Task 15.

---

**Plan complete and saved to `docs/superpowers/plans/2026-04-23-demo-ux-redesign.md`. Two execution options:**

1. **Subagent-Driven (recommended)** — I dispatch a fresh subagent per task, review between tasks, fast iteration.
2. **Inline Execution** — Execute tasks in this session using executing-plans, batch execution with checkpoints.

**Which approach?**
