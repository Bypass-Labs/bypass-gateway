# Dashboard consistency pass — page headers, side panels, buttons

Status: **Complete & verified live (2026-07-16).** Visual/structural consistency only —
no navigation, table, workflow, or backend/publication behavior changed.

## What shipped
- **One shared page header** (`pageHead({title,desc,deepLink,meta,actions})`): all 14 admin
  screens route their header through it. h1 @ 24px, description below, optional deep-link,
  compact mono `.ph-meta` row (apps/rules/policies/policy-lifecycle/devices carry meta),
  right-aligned actions. Previously-headerless screens (overview, alerts, activity,
  compliance, chain) gained headers + `d.hd.*.sub` subtitle keys (EN+RU).
- **One 480px canonical side-panel family**, all driven by `--wc-sheet-w` and collapsing to
  full width on mobile: `wcSheet` (Applications, canonical reference), `#drawer` (the ~20
  governed Rules/Policies panels), `.dst-drawer` (the single demo interaction-evidence panel).
  Sheet is drag-resizable and persists its width (`localStorage['wc-sheet-w']`).
- **4-level button system**: primary (accent green — green *inside* `.wc`/`.wc-sheet`, not the
  old dark ink), secondary (bare `.btn`), tertiary (`.btn.tertiary`), danger (`.btn.danger`);
  40px height / 34px `.btn.sm` / 9px radius / focus-visible outline. The dark full-width
  treatment (`.btn.done`) is reserved for closing a read-only panel (Applications "Done").
- **8 consistency-contract tests** in `presentation-controls.spec.js` (static structural
  contracts, the repo's presentation-coverage idiom): header shape, per-screen header
  coverage, 480px panel family, resize+persist, preserved a11y (focus-trap/Esc/scrim/restore),
  named-panel wiring, button system, green-primary-in-sheets.

## Decision: #drawer panels were *visually* unified, not *API*-migrated
The ~20 governed panels (rule detail/editor, policy detail, application-policy publish, tool
editors, etc.) still open through `#drawer` / `openDrawerShell()` rather than being ported to
the `wcSheet()` API. Rationale:
- These panels are load-bearing for the **governed preview→approve publish + immutable audit**
  path. The spec was explicit: "Do not change policy behavior or publication behavior."
  Re-parenting them into a different open/close/focus lifecycle risks that path for zero user-
  visible gain.
- `#drawer` already has the full a11y contract the spec requires — focus-trap (`trapModalFocus`),
  Esc-to-close, scrim click, focus restoration — so migration would not have added capability.
- Instead `#drawer`/`.dst-drawer` were restyled to the **same visual contract** as `wcSheet`
  (480px off `--wc-sheet-w`, 68px head, 17px title, matching body/foot padding, mobile full
  width) and their footers were re-leveled to the 4-level button hierarchy (e.g. rule detail:
  tertiary Close / secondary Version history + Configure / danger Disable — no competing green
  primary). Users see one panel family; the governed publish lifecycle is untouched.

## Verification (live, `/tmp/aifw-demo-reskin2` on 127.0.0.1:8081, acme tenant)
- EN + RU × desktop (1360) + mobile (390): every screen renders an h1, **no leaked `d.*`
  i18n keys**, **no page errors**. Applications sheet = 480px desktop / 390px (full) mobile.
- `#drawer` rule detail: opens at 480px, title renders, Esc closes, footer button hierarchy
  correct (Close=tertiary, Version history/Configure=secondary, Disable=danger).
- `npm run test:unit`: **128/128** (120 prior + 8 new). `go build ./cmd/aifw-demo`: green.
