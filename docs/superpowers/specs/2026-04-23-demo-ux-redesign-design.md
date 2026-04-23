# Demo UX Redesign — Design Spec

*Date: 2026-04-23*
*Status: Draft — pending user review*

---

## Overview

The Meridian Bank demo is functionally complete (90 scenarios, 4 surfaces, real Anthropic upstream, audit chain, dashboard, AI-guided setup) but suffers from a "lot of features and nothing to look at" first impression. Visitors land on a static hero with two CTAs and a 7-button header, have to choose what to do, and once they pick they're navigating between four separate apps that don't feel like one product.

This spec replaces the demo *shell* (one workspace, lens-driven) without touching the underlying engine, scenario catalog, audit backend, dashboard, admin role-mgmt, or AI-guided setup. **Incremental refactor — surface only.**

## Why

The demo today serves four distinct buyer personas — CISO, GRC/Compliance, Engineering, Business — through a single static hero and a "choose your own adventure" model. Result:

- **First paint feels dead.** Nothing is moving; nothing has happened yet. Visitors hesitate.
- **Header overload.** 7 actions in the topbar suggest "configure me" rather than "watch me work".
- **App-hopping.** Dashboard, admin, and setup live at separate URLs with their own headers; jumping between them breaks the demo's narrative.
- **No persona targeting.** Every visitor sees the same surface, so each one parses past 75% of UI that's not for them.
- **The 5-minute auto-tour is hidden behind a button** — most visitors don't click it; those that do had stale scenario IDs (4 of 6 silently skipping).

## Goals

1. **First paint = something already happening.** The visitor lands on a workspace where a chat is mid-conversation, the pipeline is tracing, and the audit counter is ticking up.
2. **Persona-tunable without forcing a picker.** A lens bar lets any of the four personas surface what matters to them; URL params allow sales engineers to send pre-tuned links.
3. **One product, one workspace.** Dashboard, admin, and setup are reachable as in-page drawers; the standalone URLs keep working for direct linking.
4. **Self-explaining.** A narrator strip describes what just happened after every send; "What does this prove?" disappears as a button.
5. **Preserve the substance.** The 90-scenario engine, audit chain, dashboard backend, and admin API are untouched. Only the shell changes.

## Non-goals

- Rewriting dashboard, admin, or setup as native panels (they iframe in).
- Building a new metrics endpoint (Engineering lens uses a placeholder until one ships).
- Mobile-first redesign (mobile gets a stacked fallback, not a parallel design).
- Any backend changes beyond a 1-line `handleIndex` swap.
- Internationalization or theming beyond the 4 lens accent colors.

---

## Confirmed decisions (from brainstorm)

| Decision | Choice |
|---|---|
| Direction | A+B hybrid — cinematic auto-start + persona lens bar |
| Audience | All four personas (CISO, GRC, Eng, Business) |
| Scope | Incremental refactor — replace shell only, keep engine/backend/dashboards |
| Landing scene | 24-second 3-beat loop: happy → role-block → attack-block |
| Default lens | URL `?lens=` param wins; otherwise `localStorage.aifw_lens`; otherwise `overview` |
| Drawer scope | Dashboard / Admin / Setup as in-page drawers AND standalone URLs preserved |

---

## Architecture

```
┌──────────────────────────────────────────────────────────────────┐
│ Workspace shell                                                  │
│   topbar (brand · live-counter heartbeat · 2 actions)            │
│   ├─ Lens bar                                                    │
│   │    Overview · 🛡️ Security · ⚖️ Compliance · ⚙️ Eng · 💼 Biz  │
│   │                                                              │
│   ├─ Scene stage ──────────────────┐  Right-rail (lens-aware)    │
│   │    auto-loops 3 beats every    │   Overview: 4 persona tiles │
│   │    24s · pause / scrub / take  │   Security: attack feed     │
│   │    over · narrator strip       │   Compliance: chain + ctrls │
│   │                                │   Engineering: curl + p99   │
│   │                                │   Business: cost + ROI      │
│   │                                │                             │
│   └─ Drawer host (one at a time)                                 │
│        📊 Dashboard · ⚙️ Admin · 🪄 Setup · 👥 Employees          │
│        each iframes /dashboard?embed=1, /admin?embed=1, etc.     │
└──────────────────────────────────────────────────────────────────┘
                              │
                              ↓ talks to (unchanged)
                  /api/run · /api/scenarios · /api/employees
                  /api/dashboard/* · /api/admin/* · /api/upstream-mode
```

**Key invariant:** when a lens switches, the scene stage doesn't move. Only the frame around it (right-rail, narrator framing, scenario-rotation bias, accent color) changes. This is what makes lens-switching feel safe.

---

## Components

### Workspace shell (`workspace.html` + `workspace.js`)
- Single page, no client-side router (URL param + hash drive everything).
- Topbar: brand, live audit-chain counter (polls `/api/dashboard/stats` every 5s for `total_records`), 2 actions (Reset, Docs).
- Mounts the lens bar, scene stage, right-rail, and drawer host.

### Lens bar (`lens.js`)
- 5 chips: Overview · Security · Compliance · Engineering · Business.
- Click → write `?lens=` to URL → broadcast `lens-changed` event.
- State machine: 5 states, free transitions (any → any).
- Persistence: URL param wins → `localStorage.aifw_lens` → fallback `overview`.

### Scene loop (`scene-loop.js`)
- Driven by a JSON config (`scene-script.json`) listing 3 beats, each with a `scenario_id`, narrator override, and per-lens variants.
- Tick: 8s per beat, 24s per loop, infinite.
- Controls: pause/play, prev/next, "take over" (exit loop → free-play scenario picker), "watch 5-min tour" (swap to 23-step `AUTO_TOUR` array from current `app.js`).
- Each beat: select employee → call `/api/run` → render chat bubbles + pipeline strip + narrator → wait 8s → next.
- Listens to `lens-changed` to re-bias scenario selection (e.g., Security lens swaps beat 3 to a different attack).

### Right-rail (`rail.js`)
- 5 templates, one per lens. Each template fetches its own data (Security: `/api/dashboard/recent?type=block`, Compliance: `/api/dashboard/chain/status`, Engineering: hard-coded curl + latency placeholder, Business: hard-coded ROI placeholder).
- Re-renders on `lens-changed`.

### Lens accent colors
- Overview: brand indigo `#6366f1`
- Security: rose `#f87171`
- Compliance: green `#22c55e`
- Engineering: sky `#0ea5e9`
- Business: purple `#a855f7`

Each lens applies its accent to: lens-chip border/glow, right-rail border, scene topbar accent line, drawer header gradient. Chart fills inside iframes are NOT re-tinted (risk #4 mitigation).

### Narrator strip (`narrator.js`)
- Bound to scene events. After each `/api/run` response, takes the verdict + reason_code and renders a plain-English explanation using the existing `plainEnglishRecap` logic from `app.js`.
- Lens-aware framing prefix (Security: "the rule engine caught this in N ms"; Compliance: "this decision is hash-chained for SOC 2"; etc.).
- Replaces the existing "What does this prove?" button.

### Drawer host (`drawer.js`)
- Renders an iframe pointed at `/dashboard?embed=1`, `/admin?embed=1&mode=ai`, `/setup?embed=1`, etc.
- One drawer at a time (switching = close current → open new, ~350ms cross-fade).
- Animation: 220ms slide-up from bottom, ~85% viewport height (95% when admin AI-mode active for chat space).
- Close: Esc, X button, click backdrop, browser back button (popstate listener).
- Same-origin postMessage handshake (see iframe contract below).

### Embed-mode shims (modifications to existing apps)
- `web/dashboard/dashboard.js`, `cmd/aifw-demo/webdemo/admin.js`, `web/setup/*.js` each detect `?embed=1` on load. When present:
  - Hide the page's own header, footer, and any nav elements
  - Listen for `postMessage({type:"lens", value})` from parent and re-tint chrome (border, header) to lens accent
  - Send `postMessage({type:"ready", route:<name>})` once initial render completes
- ~10 lines per app; no other changes.

---

## Data flow & state

### URL ⇄ surface mapping

| URL | Surface | Lens | Drawer |
|---|---|---|---|
| `/` | Workspace | Overview (or last-used) | — |
| `/?lens=ciso` | Workspace | Security | — |
| `/?lens=biz#drawer=dashboard` | Workspace | Business | Dashboard |
| `/dashboard` | Standalone /dashboard (existing) | n/a | n/a |
| `/admin?mode=ai` | Standalone /admin (existing) | n/a | n/a |
| `/setup` | Standalone /setup (existing) | n/a | n/a |

**Persistence rule:** lens lives in `?lens` (sharable) → falls back to `localStorage.aifw_lens` → falls back to `overview`. Drawer lives in URL hash only (transient, browser-back closes).

### Three client-side state machines

**Lens.** 5 states (overview, security, compliance, engineering, business). Free transitions. Each switch: re-render right-rail, update scene rotation bias, update narrator framing, write URL.

**Scene loop.** States: `beat-1 → beat-2 → beat-3 → loop`, plus `paused`. Driver tick 8s/beat. "Take over" exits loop → `free-play`. "Watch tour" swaps the loop config to the 23-step narrative.

**Drawer.** States: `closed → opening → open → closing`. Switching drawers = `closed → opening → open` of new while old goes `open → closing → closed` in parallel.

### Drawer iframe contract

```
parent → iframe:  loads /dashboard?embed=1
iframe → parent:  postMessage({type:"ready", route:"dashboard"})
parent → iframe:  postMessage({type:"lens", value:"grc"})
iframe:           when ?embed=1, hide own chrome; on lens msg, re-tint
parent → iframe:  postMessage({type:"close"}) on drawer dismiss
iframe:           cleanup; parent removes node
```

Same-origin only — no cross-origin headache. iframe sandbox attribute set defensively (`allow-scripts allow-same-origin allow-forms`).

---

## Error handling

| Failure | Response |
|---|---|
| Drawer iframe fails to load | Inline error card in the drawer: "Couldn't load Dashboard — open in new tab instead." Log with request ID. |
| Scene loop scenario_id missing | Skip beat with one-line console warn. Loop continues with remaining beats. (Same defensive pattern as today's `AUTO_TOUR`.) |
| `/api/run` returns `upstream_error` | Render existing `plainEnglishRecap` message, pause scene loop, show topbar "live mode degraded" pill. Drawers + static content still work. |
| `localStorage` disabled | Lens falls back to URL → Overview. No persistence; no error to user. |
| Browser back button while drawer open | popstate closes drawer. Two-step back returns to last lens. |
| Lens click mid-beat | Right-rail and narrator re-render immediately. Scene completes current beat before adopting new bias (avoids jarring mid-prompt swap). |

---

## Testing

| Type | What it covers |
|---|---|
| **Unit · state machines** | Each of 3 state machines (lens, scene, drawer) tested in isolation. Pure-function transitions, no DOM. |
| **Unit · URL ⇄ state codec** | Round-trip every URL example from the table. Includes back-button popstate replays. |
| **Smoke · scene loop** | Playwright. Land on `/`, wait for beat-3, assert all three pipeline strips appeared. |
| **Smoke · lens switch** | Click each of 5 lenses, assert the rail's distinguishing element appears (attack feed for security, control coverage for compliance, etc.). |
| **Smoke · drawer lifecycle** | Open Dashboard drawer, assert iframe loaded and `ready` postMessage received. Close via Esc; assert cleaned up. |
| **Smoke · standalone URLs** | Hit `/dashboard`, `/admin?mode=ai`, `/setup` directly. Assert each renders with its existing header (no embed mode). |
| **Visual regression** | Screenshot landing state per lens (5 snapshots). Run on every commit touching `webdemo/` or `web/`. |
| **Existing Go tests preserved** | `main_test.go`, `upstream_real_test.go`, etc. — backend untouched, all pass unchanged. |

---

## Rollout

### Phase 1 — Build new shell in isolation (~6h)

- Create `workspace.{html,css,js}` + modularized JS files (`lens.js`, `scene-loop.js`, `drawer.js`, `narrator.js`, `state.js`, `rail.js`).
- Wire to existing `/api/run`, `/api/scenarios`, `/api/employees`, `/api/dashboard/stats`.
- Build the 3-beat scene loop using existing scenario IDs (`happy_teller_balance`, `compare_account_lookup_block`, `attack_direct_injection` as initial picks).
- Per-lens right-rail content; mock data for Engineering latency / Business cost until real metrics endpoint exists.
- Mounted at `/workspace` for development; `/` still serves classic.

**Exit gate:** scene loop runs end-to-end, all 5 lenses render, no console errors.

### Phase 2 — Embed-mode shims + drawer wiring (~3h)

- Add `?embed=1` detection to `admin.js`, `dashboard.js`, `setup *.js`.
- Each app: hide own header, postMessage handshake, listen for lens.
- Wire drawer host in workspace to iframe + close lifecycle.
- Test all 4 drawers open/close cleanly.
- Test standalone URLs (`/dashboard`, `/admin?mode=ai`) still render with their own header.

**Exit gate:** drawers open/close, standalone URLs unchanged, postMessage handshake works.

### Phase 3 — Cutover, smoke tests, monitor (~3h)

- Move `index.{html,js,css}` → `classic.{html,js,css}`.
- Point `handleIndex` at `workspace.html`. Add `/classic` route serving the moved files.
- Run Playwright smoke + visual regression baselines.
- Manual run-through: 5 lenses × 4 drawers × 3-beat loop.
- Restart demo, verify `http://178.104.198.129:58081/` shows new workspace.

**Exit gate:** smoke green, visual snapshots reviewed, live demo renders.

**Total estimate:** ~12 focused hours over ~2 calendar days.

---

## File-level change list

| Verb | Path | Notes |
|---|---|---|
| new | `cmd/aifw-demo/webdemo/workspace.html` | ~250 lines. Topbar + lens bar + scene + right-rail + drawer host. |
| new | `cmd/aifw-demo/webdemo/workspace.js` | ~600 lines, modularized into ES modules. |
| new | `cmd/aifw-demo/webdemo/workspace.css` | ~400 lines. Lens accent system + drawer transitions. |
| new | `cmd/aifw-demo/webdemo/scene-script.json` | 3-beat loop config + per-lens rotation bias. Data-only. |
| new | `cmd/aifw-demo/webdemo/test/workspace.spec.ts` | Playwright smoke + visual regression. |
| mod | `cmd/aifw-demo/webdemo/admin.js` | ~10 lines: detect `?embed=1`, hide chrome, postMessage. |
| mod | `web/dashboard/dashboard.js` | Same ~10-line embed-mode shim. |
| mod | `web/setup/*.js` | Same ~10-line embed-mode shim. |
| mod | `cmd/aifw-demo/server.go` | 1-line: `handleIndex` serves `workspace.html`. Add `/classic` route. |
| move | `index.html` → `classic.html` | Old shell available at `/classic` for ~1 release. |
| move | `app.js` → `classic.js` | Same. |
| move | `style.css` → `classic.css` | Same. |
| del (later) | `classic.*` | After ~1 release stability window. |
| keep | All Go backend (handlers, audit, scenarios, wiring) | Untouched. |
| keep | `admin.html`, `admin.css` | Existing shell unchanged. |
| keep | `web/dashboard/index.html`, `charts.js`, `dashboard.css` | Existing layout unchanged. |

---

## Rollback plan

1. **Soft fallback (any user):** visit `/classic` to get the old demo. Linked in the workspace footer for the rollout window.
2. **Hard rollback (1-line revert):** in `server.go`, change `handleIndex` back to serving `classic.html`. `git revert <cutover commit>` + restart. ~30 seconds.
3. **Selective rollback:** if only one drawer is broken, hide that drawer tab in the workspace; visitors still get the other three + standalone URL.

**Stability window:** keep `classic.*` for at least 1 release after cutover. Delete in a follow-up PR once you're confident.

---

## Open risks

1. **iframe header double-chrome.** If embed-mode shim misses any element, the embedded app's header shows on top of the workspace topbar. Mitigation: `?embed=1` hides ALL chrome (header, footer, nav), tested per app.
2. **Mobile / narrow viewport.** Right-rail collapses below 1024px today; same needed in new design (stack vertically; drawers go full-screen instead of 85%). Build into Phase 1.
3. **Auto-loop autoplay feels manipulative.** Mitigation: pause control prominent; loop visibly tagged "auto-playing"; "Take over" CTA brightest button on screen.
4. **Lens accent colors clash with dashboard charts.** Mitigation: lens theme only re-tints iframe chrome (border, header), not chart fills.
5. **Scene loop competing with real LLM cost.** Auto-loop in live mode burns ~3 Anthropic calls/24s. Mitigation: cap loop to scripted mode by default; "Take over" + manual sends use live mode.
6. **Admin AI-assisted in iframe.** Chat may want more height. Mitigation: drawer height bumps to 95% when AI mode active; chat input pinned to bottom.

---

## Out of scope

- A real `/api/metrics` endpoint for the Engineering lens (placeholder for now).
- A real cost calculator API for the Business lens (placeholder for now).
- Deleting `classic.*` (separate follow-up PR after stability window).
- Theming beyond the 4 lens accent colors.
- Any change to scenario content, audit chain semantics, or RBAC engine.
