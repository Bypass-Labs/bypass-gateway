# Task: Rule priority + per-policy exclusions + managed-rule grouping (2026-07-16) [FULL ENGINE INTEGRATION]

User chose "Full engine integration": priority-ordered evaluation in the audited engine,
per-policy exclusion of managed rules/groups, and grouping — end-to-end with tests.

## SAFETY INVARIANT (non-negotiable)
The scorer (internal/detection/scoring) enforces TRD floors: Critical severity, any
FailClosed match, and session escalation ALWAYS force Block. Priority must NEVER be able
to downgrade these. Design: priority sets evaluation ORDER + which rule is the "deciding"
rule for the ACTION (monitor/block) in the tenant layer, but Block remains a floor —
a fail-closed/critical match forces Block regardless of a higher-priority monitor rule.
Add a test that proves priority cannot suppress a fail-closed block.

## Priority semantics (agreed)
- Each rule gets `Priority int` (lower = higher priority; 1 = top, "drag to top").
- Engine.Match returns matches sorted by (priority asc, then existing deterministic order) — additive.
- Tenant action resolution: among matching rules, highest-priority rule's effective action
  decides the reported outcome, with the Block floor above.
- Default priority derived from severity so current behavior is preserved until edited.

## Stages (each: implement → test → commit)

### Stage 1 — Engine data model (internal/detection/rules)
- [v] rule.go: added Priority to Rule + ComboRule + Match.
- [v] loader.go: resolvePriority — explicit YAML wins, else severity default (Crit10/High20/Med30/Low40).
- [v] engine.go: sort.SliceStable Match by Priority asc (additive; scorer order-independent).
- [v] builtin YAML UNCHANGED → version hash unchanged, zero cascade (defaults from severity).
- [v] priority_test.go: defaults, explicit-wins, engine sort order. Detection tree green.

### Stage 2 — Role exclusions in policy model (internal/policy + cmd/aifw-demo)
- [v] policy.Permissions: added ExcludedRules + ExcludedCategories (yaml, omitempty).
- [v] adminRoleDTO + adminRolePatchDTO(+empty/apply) + roleToDTO carry both fields.
- [v] client_policy_bundle.go: managedRuleExcluded() pure helper drops excluded managed rules
      in appendManaged; fail-closed rules NEVER droppable (safety floor).
- [v] Tests: unit (fail-closed floor + id/category/case) + integration (bundle drops excluded,
      keeps fail-closed R-EN-PI-001). internal/policy + cmd/aifw-demo green.

### Stage 3 — Priority in tenant rule DTO + action resolution (cmd/aifw-demo)
- [v] rules.DefaultPriority exported (one source of truth for severity→priority scale).
- [v] tenantRule.Priority + managedRuleControl.Priority added (json omitempty).
- [v] runtimeRuleOutcome gains Priority+Locked (json:"-"); evaluatePolicyRules populates + sorts by priority.
- [v] effectiveRuntimeRuleAction: priority decides + fail-closed Block FLOOR + block-wins tie-break.
- [v] policyRuleDTO.Priority populated (managed control||default, custom rule||default).
- [v] Tests: resolution matrix (floor + preempt + tie-break) + severity ordering. Full demo+detection green.
- [v] Governed write to SET priority: POST /api/admin/policy/rule-priority (handleAdminRulePriority) — managed control + custom rule, revision-checked, idempotent. Tests: rule_priority_write_test.go.

### Stage 4 — Frontend: Rules screen (app.html)
- [v] renderGroupedRuleRows: table grouped by Category (friendly names + counts, collapsible headers).
- [v] Priority column: numeric field (onchange→save) + drag handle; drag-onto-row / drag-to-header
      reprioritizes; persists via setTenantRulePriority. Filters/bulk/version-history intact.
- [v] Verified live: priority 20→7 persisted through the numeric field + endpoint.

### Stage 5 — Frontend: Policies detection accordion (app.html)
- [v] Managed-rules card: exclude group / exclude rule pickers (fail-closed excluded), chips with
      restore, "N of M apply" count; wired to W.excluded_rules/categories, saved via updateAdminRole.
- [v] wcNormRole/wcPolSave carry excluded_rules + excluded_categories; category derived from rule ID.
- [v] Verified live: excluding Multi-signal group persisted (42/51 managed after reload, chip shown).

### Stage 6 — Full verification
- [v] go test ./... — ALL Go packages pass (incl. new priority/exclusion/resolution tests).
- [v] npm test:unit — 119/120 pass; 1 failure is pre-existing onboarding-reframe test (not this work).
- [v] gofmt + go vet clean. Live 8081 screenshots captured (grouped Rules+priority; Policies exclusion).
- [v] Enforcement: exclusions filtered in bundle; priority in resolution; fail-closed floor preserved.

## Files (confirm via agents)
internal/detection/rules/{rule.go,loader.go,engine.go,builtin/*.yaml,*_test.go}
internal/detection/scoring/scorer.go (+ test: floor preserved)
internal/policy/{loader.go,role types,opa_gen.go}
cmd/aifw-demo/{admin.go,policy_management_api.go,client_policy_bundle.go,fleet.go,policy_state_store.go}(+ tests)
cmd/aifw-demo/webdemo/{app.html,api.js}
possibly a migration for the policy-doc schema

## Results
Delivered end-to-end (6 commits): engine Priority, per-policy exclusions (bundle-enforced,
fail-closed floor), priority resolution, priority-write endpoint, Rules grouping+priority+drag,
Policies exclusion UI. All Go tests green; both write paths verified live through the UI.
Outstanding: pre-existing onboarding-reframe unit test needs adaptation; Rules-screen e2e specs
may need updating for the new grouped table DOM (not yet run).
