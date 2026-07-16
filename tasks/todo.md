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
- [ ] Governed write to SET priority (managed control + custom rule) — folded into Stage 4 wiring.

### Stage 4 — Frontend: Rules screen (app.html)
- [ ] Group the rule table by Category (friendly names + counts, collapsible).
- [ ] Priority column + numeric field + drag-to-reorder rows (HTML5 drag or ↑/↕ handle);
      persist via governed write. Keep existing filters/bulk/version-history intact.

### Stage 5 — Frontend: Policies detection accordion (app.html)
- [ ] Per-policy "Exclude rules / groups" control: exclude an individual managed rule or a
      whole category-group for this policy; show excluded chips; wire to role ExcludedRules/Categories.
- [ ] api.js: any new fields on role patch / rule patch.

### Stage 6 — Full verification
- [ ] make test (Go) + npm test:unit + relevant e2e, make fmtcheck vet, scripts/lint-*.sh.
- [ ] Live 8081 screenshots: grouped Rules + drag + priority; Policies exclusion.
- [ ] Report enforcement depth honestly.

## Files (confirm via agents)
internal/detection/rules/{rule.go,loader.go,engine.go,builtin/*.yaml,*_test.go}
internal/detection/scoring/scorer.go (+ test: floor preserved)
internal/policy/{loader.go,role types,opa_gen.go}
cmd/aifw-demo/{admin.go,policy_management_api.go,client_policy_bundle.go,fleet.go,policy_state_store.go}(+ tests)
cmd/aifw-demo/webdemo/{app.html,api.js}
possibly a migration for the policy-doc schema

## Results
(pending)
