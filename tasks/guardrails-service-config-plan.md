# Service Configuration + Standalone Guardrails — research, design & plan

Status: **Phases 1–3 implemented & verified (2026-07-16).** Architectural decision confirmed by DEV.

## Implementation status
- **Phase 1 — Applications service configuration: DONE.** "Configure access" on an
  app's detail sheet → effective-access summary + per-team model grant/deny, daily
  token limit, blocked endpoints; review panel then governed updateAdminRole publish.
  States: loading/empty/error/view-only/validation/review. EN+RU. Verified live.
- **Phase 2 — standalone Guardrails nav section: DONE.** New CONTROL nav entry;
  precedence banner; 7 category cards (PII, Topics, Tools, Scopes, Models/Endpoints,
  Input/Output, Limits) with cross-team posture + conflict badges; inline governed
  PII/Limits editors; deep-links for the rest. EN+RU, mobile, all states. Verified.
- **Phase 3 — polish: DONE.** Precedence + conflict visualizations, review-before-
  save, audited governed writes, and an audit deep-link ("View audit history →").
- Frontend 120/120; full Go suite + wcf-client + cross-builds green.


## 0. Decision (confirmed)
**Per-application config = map app → team policy (reuse existing model).** No new
per-app backend fields. An application's service-config surfaces and edits the
**governing team policy's** existing primitives (`models_allow`, `Budgets.TokensPerDay`,
`scopes`, tool/endpoint access) through the current governed preview→publish + audit
path. Accepted limitation: an app cannot get an independent token cap without a
dedicated team; the detail therefore edits *a chosen team context*, and shows the
**effective** result. Revisit a per-app config layer only if this proves too coarse.

## 1. Competitive / industry research (summary)
- **Portkey / LiteLLM / Kong AI Gateway** — per-virtual-key model allowlists + budget/
  rate caps + chained "guardrail" plugins. Closest to the per-app ask.
- **Cloudflare AI Gateway/Firewall** — one consolidated guardrails toggle set
  (prompt-injection, PII, content) + evaluation logs.
- **Lakera Guard / Prompt Security / Protect AI** — input vs output scanners; per-detector
  severity + action (monitor vs enforce).
- **NeMo Guardrails / Guardrails AI** — declarative topic/PII/I-O rails; composability.
- **OpenAI/Anthropic enterprise** — org→workspace→key inheritance with per-key model lists.

**Adopt:** one place for all guardrail categories; input/output separation; monitor-vs-
enforce per control; explicit inheritance/precedence + conflict surfacing; staged review
before publish. **Differentiate on** governed preview→publish + immutable audit chain +
staging pendbar (already ahead of most) — extend to guardrails; lead on auditability +
reversibility.

## 2. Gap analysis
| Want | Today | Gap |
|---|---|---|
| Per-app model enable/deny | per-team `models_allow` | surface via bound team (reuse) |
| Per-app daily token limit | per-team `Budgets.TokensPerDay` | surface via bound team (reuse); note coarseness |
| Per-app blocked endpoints | app = Allow/Monitor/Block on a domain; no sub-paths | reuse tool/scope deny; endpoints as scope patterns |
| "Effective policy" per app | not surfaced | NEW computed precedence view |
| Consolidated Guardrails | scattered in per-team Policy guided editor (Guardrails/Access/Advanced accordions already exist) | NEW nav consolidating + tenant defaults |
| Input vs output axis | rules are detectors, no I/O axis in UI | NEW axis (metadata + filter) |
| Inheritance / precedence / conflicts | rules have override/priority; policies have exclusions | NEW surfacing |

## 3. Information architecture
Precedence model to make explicit in every surface:
`Tenant Guardrail defaults → Team policy (role) → Application (via bound team) → Rule detectors (priority/override)` — most specific wins; show **inherited / default / app-specific** with a conflict badge.

Nav: add **Guardrails** under CONTROL (next to Rules/Policies). Applications gains a
**service-config detail** reusing the Policy guided-section components + the staging pendbar.

## 4. Phased implementation plan
All phases reuse the governed preview→publish + idempotency + audit + staging patterns
already shipped (rules pendbar, `policy.*` audit events). No superficial mockups.

### Phase 1 — Applications service configuration (reuse model)
- App detail (drawer/detail on Applications) with a **team-context selector** (which team
  policy governs this app's access here).
- Sections (reuse `wcPolPaint` guided components): **Models** (see all catalog models,
  grant/deny → team `models_allow`), **Daily tokens** (team `TokensPerDay`), **Endpoints/
  scopes** (`scopes_deny` patterns), each edit **staged** and published as one revision.
- **Effective policy** summary: computed result for the app in that team context, with
  inherited/default/app-specific tags + conflict badges.
- States: loading, empty (no team grants app yet), error, permission-denied (view-only),
  validation, review-before-save.
- Tests: DTO/handler reuse (already covered) + UI contract assertions + effective-policy
  computation unit test.

### Phase 2 — Standalone Guardrails section (new nav)
- New `guardrails` view + sidebar entry (CONTROL group).
- Consolidates existing primitives as **tenant defaults + per-scope view**: Topics
  (allow/deny), PII (detect/log/redact/block), Tools (permit/restrict), Data scopes,
  Model/endpoint restrictions, **Input/Output controls**, Token/usage/rate limits.
- Precedence/conflict panel; progressive disclosure for advanced; sensible defaults.
- All writes go through governed publish + audit; reversible via existing rollback/history.
- Full EN+RU i18n; mobile; all states.
- Tests: guardrail config model, precedence computation, permission gating, validation,
  publish/audit, empty/error states.

### Phase 3 — Polish & differentiation
- Effective-permissions explainer across surfaces; conflict/override visualizations;
  "reviewable summary before high-impact save"; audit deep-links.

## 5. Deliverables mapping
1. Competitive/industry research — §1. 2. Gap analysis — §2. 3. IA + flows — §3/§4.
4. Config model — §0 (reuse). 5. High-fidelity impl — Phases 1–2. 6. Integration —
governed policy/rule system (reused). 7. Tests — per phase. 8. Design writeup — this doc.
