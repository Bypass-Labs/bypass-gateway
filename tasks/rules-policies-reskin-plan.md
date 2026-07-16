# Rules & Policies reskin — preservation map + plan

Source: `~/Downloads/webcook-rules-policies (6).html` (designer prototype, mobile-first).
Target: `cmd/aifw-demo/webdemo/app.html` — `renderRulesView` + `wcPolicies`.
Constraints (from you): keep backend untouched unless strictly necessary; **do not drop any
current functionality that isn't in the mockup without confirmation**; RU translation; mobile.

## Design read
Prototype uses the SAME visual language already in `.wc` (IBM Plex Sans/Mono + Space Grotesk,
teal `#0E6E66`, blocked/monitored/allowed/redacted tokens). It is a **mobile-first refinement of
layout + interactions**, not a new identity. Net-new components: `.hscroll` chip rows, a Filters
**bottom sheet**, a **select mode** bar, a per-team **policy table** index, a staged **Review &
publish** pendbar, a slide-in sidebar. All map onto the existing token bridge.

## RULES — maps cleanly (reskin as-is)
| Prototype | Current | Backend (unchanged) |
|---|---|---|
| Category groups + counts + "N blocking" | `renderGroupedRuleRows` grouping | — |
| Row: name, Managed/Custom+owner, severity, ID | table row | — |
| Inline action dropdown (Block/Redact/Monitor) | managed action config (drawer) | 🔒 previewTenantRuleWrite→updateTenantRule |
| Enable/disable toggle (confirm if critical) | lifecycle activate/disable | 🔒 previewTenantRuleTransition→transitionTenantRule |
| Priority P{n} + drag (desktop) + stepper (sheet) | priority column + drag | 🔒 setTenantRulePriority |
| Detail sheet: test, version history, activity, priority | details drawer + test + history | testTenantRule, getTenantPolicyHistory |
| Approve & enable / Reject (pending) | approve/reject transitions | 🔒 transitionTenantRule |
| Select mode → Enable/Disable | bulk activate/disable | 🔒 previewTenantRuleBulk→mutateTenantRuleBulk |
| Search + sort (Priority/Matches/Severity/Name) | search + (server filters) | getTenantPolicyRules |

## ⚠️ RULES — in the app today, NOT in the mockup (YOUR CALL: keep / drop / defer)
1. **Manual & AI rule editor** — `openPolicyRuleEditor` (structured fields + JSON tab + publication-
   readiness) and `openAIRuleAuthoring` (NL→draft proposals). The mockup only has "Duplicate as
   custom" (a toast). → **How do users create/edit custom rules in the new design?** Keep the editor
   (as a sheet) or is create/edit out of scope for this reskin?
2. **Rich filter set** — current has 9 server-side filters (source/status/action/severity/application/
   owner/updated-after/updated-before). Mockup's Filters sheet is simpler. → Keep all 9 in the sheet, or
   trim to the mockup's set?
3. **Lifecycle transitions beyond enable/disable/approve** — Validate (draft), Submit for approval,
   Archive. Mockup shows only toggle + approve/reject. → Keep these in the sheet, or drop?
4. **Version history rollback / inspect-diff** — current `openPolicyHistory` + `previewTenantPolicyRollback`
   → `rollbackTenantPolicy` (governed restore). Mockup shows a read-only 3-row history list, no rollback.
   → Keep rollback, or read-only history only?
5. **Per-rule sensitivity control** — mockup ADDS a Low/Standard/High sensitivity select; the backend
   has no such field. → Drop it (no backend), or is a backend addition wanted? (would violate "no backend").

## POLICIES — maps cleanly
| Prototype | Current | Backend (unchanged) |
|---|---|---|
| Team-policy table index (Models/Tools/Scopes/Guardrails/Limits/Denied) | subject rail + summary | getAdminRoles, telemetry |
| Detail: Guided/Code toggle | guided/code | — |
| Summary + health warnings | summary hero + health | — |
| Test a request / Apply template / Edit with AI / Rename | test / wcPolTemplates / wcPolAI / wcPolRename | aiSuggest, 🔒 updateAdminRole |
| Guided sections (access/guardrails/rules/advanced) | accordion sections | (staged) 🔒 updateAdminRole |
| Staged **Review & publish** pendbar | Save/Discard pendbar | 🔒 updateAdminRole |
| Code view (data.roles JSON + fixed rego) | code editor | 🔒 updateAdminRole |
| New policy | wcPolNew | 🔒 createAdminRole |

## ⚠️ POLICIES — in the app today, verify against mockup (YOUR CALL)
1. **Managed-rule exclusions** (exclude group / exclude rule, fail-closed floor) — need to confirm the
   mockup's guided "rules" section includes this. If the mockup omits it → keep (it's a shipped feature)?
2. **Custom rule groups** (localStorage) + **custom-rule attach/detach** governed writes — in mockup?
3. **Advanced section** (tools-deny, scopes-deny, budgets tokens/rpm) — in mockup's guided view?
4. **"Test a request"** is NEW in the mockup (no current equivalent on Policies) — build it against
   `testTenantRule`, or stub?

## Cross-cutting
- **RU translation:** NEITHER screen is translated today (0 `data-i18n`/`t()`) — this is **net-new i18n**
  for both screens. The app's `t()`/`i18n` table + RU toggle exist; I'll add EN+RU keys for every new
  label. Confirm: full RU parity for both screens? (sizeable, but doable.)
- **Mobile:** prototype is mobile-first; I'll carry its `@media` breakpoints + safe-area/tap-target rules.
- **Governed writes:** every 🔒 preview→approve contract (preview_hash + idempotency + version-conflict)
  is preserved exactly — the reskin only changes presentation, never the write path.

## Proposed execution (step-by-step, testing loop each)
1. You confirm the ⚠️ gap decisions above.
2. Reskin **Rules** → build → screenshot desktop + mobile → verify every governed write still fires →
   RU pass → commit.
3. Reskin **Policies** → same loop.
4. Finish client **#1 (CA trust)** in a VM-verifiable pass.

## CONFIRMED DECISIONS (2026-07-16)
- Fidelity: **Preserve everything** — new mobile design; every current governed feature stays reachable (omitted-from-mockup ones move into sheets / "more" sections). Nothing dropped.
- Rule authoring: **Keep the full manual + AI editor** (structured + JSON tabs, publication-readiness, governed preview→approve) as a bottom sheet from New rule / Edit.
- RU: **Full parity** — every new label on both screens wired through t()/i18n with EN+RU keys.

## EXECUTION LOOP (each increment: build → screenshot desktop+mobile → verify governed writes fire → RU keys → commit)
### Rules (screen 1)
- R1: Port prototype component CSS into app.html, namespaced onto the .wc token bridge (listcard, group-head, rrow, toolbar/search, filters-btn, chip, meta-row, selectbar, seg, stepper, sheet, an-stats). No collisions with existing app classes.
- R2: Rewrite the rule LIST to the grouped listcard design (name+badges, inline action select, severity, P{n}, matches, enable/disable toggle, → detail sheet) wired to REAL rules + governed handlers (setTenantRulePriority, transitionTenantRule, managed action write). Drag on desktop, stepper in sheet.
- R3: Rule detail SHEET (test rule, priority stepper, version history, activity, sensitivity[UI-only], approve/reject) — reuse testTenantRule / getTenantPolicyHistory / evidence nav.
- R4: Toolbar — search + sort + Filters bottom-sheet carrying ALL 9 current filters + select mode (bulk enable/disable governed).
- R5: New rule / Edit → the full editor sheet (openPolicyRuleEditor + openAIRuleAuthoring preserved).
- R6: Version-history + rollback surface preserved (reachable from sheet).
- R7: RU keys for all Rules labels; mobile pass.

### Policies (screen 2)
- P1: Team-policy TABLE index (Models/Tools/Scopes/Guardrails/Limits/Denied) from getAdminRoles + telemetry.
- P2: Detail — Guided/Code, summary+health, Test-a-request (new, testTenantRule), Template/AI/Rename, guided accordion (access/guardrails/detection-rules incl. exclusions + attach/detach, advanced), staged Review&publish pendbar, code editor. All governed writes preserved.
- P3: RU keys for all Policies labels; mobile pass.

### Then
- Client #1 (CA trust rotation) — VM-verifiable pass.

## STATUS (2026-07-16) — reskin + full RU complete
- **Rules**: card list (R1/R2), stat card + toolbar + Filters dialog (R4), detail
  drawer + manual editor + AI-authoring drawer preserved. Full RU (R7 parts 1–6):
  chrome, page-head, card severity/action/badges, bulk-selection text, detail drawer
  (incl. managed-rule section), manual editor, AI-authoring drawer. All governed
  writes (transition/priority/bulk/managed-action/editor preview→approve) intact.
- **Policies**: functional guided/code reskin retained; **full RU (P3)** across header,
  rail, summary+health, all four accordions + summaries, every guided section,
  Mode/PII toggles, exclusions, custom-rule attach/detach, budgets, code view, and the
  Review-&-publish pendbar. Governed updateAdminRole path untouched.
- **i18n mechanism**: setLang already re-renders the active view, so inline `t()` (and
  the `tr` alias, used where `t` is shadowed as a local in wcPolPaint) re-translate on
  toggle; static reskin labels use data-i18n + applyI18n.
- **Bug fixed en route**: reskin card select-all was non-functional (checkbox lacked
  data-policy-rule-check) — repaired + verified live (51/51). Card handlers hardened to
  pass rule ids via data attributes, never executable strings.
- **Tests**: frontend 120/120; presentation-contract assertions realigned to the reskin
  + i18n without weakening invariants. Go build ./... + aifw-demo + wcf-client green;
  client cross-builds (windows/darwin) OK.
- **Remaining (needs Windows VM)**: client #1 (CA-trust rotation) + #2 (startup proxy)
  live verification. Minor: a few rare English fallback strings in managed-catalog
  prose (that prose is backend data, not UI copy).
