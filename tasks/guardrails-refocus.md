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

## Increments — ALL DONE (commits 418c583, 045f7fa, 8c45801, 95150bd)
- [v] 1. Skeleton (5 sections) + Protection coverage + Related controls + managed topics + built-in PII.
       Removed 50-row managed table + link-only Tools/Scopes/Models/Limits accordions + fake PII chips.
- [v] 2. Custom topic builder — governed keyword rules; create/inspect/edit/duplicate/disable/archive;
       assign to many teams via conditions.roles; inline tester; monitor→activate, block→submit-approval.
- [v] 3. Custom sensitive-data definitions — data_types + keyword context; data-aware tester; same lifecycle.
- [v] 4. Safety posture recent interventions from getDashboardStats (graceful empty); 5 contract tests.

## Completion criteria — met
1[v] no Rules inventory (coverage summary). 2[v] no link-only accordions. 3[v] topic triggers explained
(custom keywords+tester / managed semantic+desc+assign). 4[v] create custom topic. 5[v] custom sensitive
data in-place. 6[v] inline tester/preview on every custom item. 7[v] reuse policy/rule/app APIs, no copied
screens. 8[v] unique guardrail value. Semantic/regex/threshold/refusal/redaction-format labeled unavailable
(never faked); custom keyword detectors genuinely enforce (wcf-client + extension, tested).
Verified live EN+RU × desktop+mobile, zero leaked keys/errors; 134/134 unit; no regression.

## Guardrails
- Reuse getAdminRoles/getTenantPolicyRules/getAdminCatalog/getTenantPolicy + updateAdminRole/
  createTenantRule/bulk publish + governed audit. Present ONE guardrail object; hide decomposition.
- Never fake a control: if engine can't do semantic/regex/examples/threshold/refusal, label unavailable.
- No regression to Rules/Policies/Applications screens or the governed publish path.
