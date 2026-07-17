# Guardrails refocus — plan

Goal: Guardrails owns human-understandable safety OUTCOMES (sensitive-data handling,
prohibited topics), not a copy of Rules/Policies/Applications. Reuse their APIs; never
reproduce their tables/editors. Work in a loop until every completion criterion is met
with no regression.

## Backend capability (resolved from runtime + research)
- Catalog topics = `{id, description}`, 6 entries (compensation, legal_strategy, mnpi, …).
  Topic assignment today = add topic id to a role's `topics_deny`.
- Managed rules: 51, all `source:managed`, id prefixes → categories via `wcRuleCat`:
  PI/PE/RP/RM (prompt attacks), ED/COMBO (exfiltration), OM (obfuscation), JI (harmful),
  PII (sensitive-data). Fields: name, description, purpose, detection, scope, limitations,
  severity, priority, conditions{applications,roles,data_types,keywords}, supported_actions
  [monitor,block], effective_action, override_locked, telemetry.
- PII: 6 hardcoded types + per-role `pii_policy` (log/redact/block).
- Custom topic / custom PII create capability (RESOLVED):
  - `updateAdminRole` (role PATCH) is UNGOVERNED (no audit/preview). Used for PII handling +
    managed-topic assignment (topics_deny) — the only mechanism, keep but don't overclaim.
  - Rules (`createTenantRule` preview→commit) ARE governed + audited (`policy.rule_create`) and
    assign to teams/apps via `conditions.roles`/`applications` (one rule → many teams, first-class).
  - Catalog is static YAML: cannot add a new topic id at runtime → **custom topics + custom
    sensitive-data are built as governed keyword Rules**, NOT topics_deny. This matches the spec.
  - Custom detector fields: name, description, action(monitor|block), severity, conditions/
    exceptions{applications,roles,data_types,keywords}. data_types ∈ {api_key,ssn,credit_card,
    prompt_injection}. NO regex/semantic/threshold/refusal/log-redact for custom → label unavailable.
  - Stats: getDashboardStats (attack_attempts, block/monitor, top_block_reasons, top_roles),
    degrades to empty without audit DB.

## DECISION (user, 2026-07): "Also build backend enforcement"
Custom keyword detectors currently enforce NOWHERE (client stores/logs but never evaluates;
gateway detector loads only the builtin pack — detector.go:101). Build REAL enforcement of
custom keyword rules so custom topics + sensitive-data are genuine (keyword + 4 data_types,
scoped by roles/applications, exceptions, monitor/block). Semantic/regex/threshold stay
labeled unavailable. Enforce at gateway proxy + wcf-client + bundle. Add tests; no regression.

## Phase 0 — backend enforcement: LARGELY ALREADY DONE (research agent was WRONG)
CORRECTION: custom keyword rules ALREADY enforce on BOTH real client enforcement points,
with tests:
- wcf-client: `EvaluateRuntimeRules` (policy_bundle.go:465) matches keywords
  (`strings.Contains(lowerText, keyword)`) + data_types + role/app scope + exceptions; wired
  in the request path (proxy.go:1183,1758); tested (policy_bundle_test.go:348-364 blocks
  "board secret").
- browser extension: `runtime-policy.ts:173` + `sw.ts:796` (`matchingCustomOutcomes`).
So custom topic/sensitive-data builders are REAL/enforced with NO new backend work.
- [ ] (Optional) aifw-demo `internal/proxy` (hosted-gateway mode, detector.go builtin-only) does
      NOT evaluate tenant custom rules — a secondary gap; close only if it's a real enforcement
      path. Not blocking the frontend.

## Increments (each: build → verify live EN+RU desktop/mobile → 129+ tests green → commit)
- [ ] 1. Screen skeleton: Safety posture / Sensitive data / Topics / Protection coverage / Related controls.
- [ ] 2. Protection coverage (replaces 50-row managed table): 5 outcomes + gaps, protected/partial/none,
      monitor vs block, detector count, plain explanation, ONE "View technical rules →" link.
- [ ] 3. Topics: reusable topic objects — inspect (why it triggers: examples/keywords/patterns/action/
      assignments/status), create, edit/duplicate/archive/remove, assign to many teams, inline test.
- [ ] 4. Sensitive data: built-in PII visibility (what/how, always-on note, not fake chips), custom
      definitions (per engine capability), inline tester.
- [ ] 5. Related controls: compact non-editable links to Policies/Applications; remove link-only accordions.
- [ ] 6. Safety posture: protected outcomes, enforcement state, gaps, recent interventions.

## Guardrails
- Reuse getAdminRoles/getTenantPolicyRules/getAdminCatalog/getTenantPolicy + updateAdminRole/
  createTenantRule/bulk publish + governed audit. Present ONE guardrail object; hide decomposition.
- Never fake a control: if engine can't do semantic/regex/examples/threshold/refusal, label unavailable.
- No regression to Rules/Policies/Applications screens or the governed publish path.
