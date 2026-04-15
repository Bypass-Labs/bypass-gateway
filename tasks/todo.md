# Task: Slice 2 — catalog + policy engine

Source of truth: /tmp/slice2_plan_FINAL.md. Implements §6 of the TRD.

## Files (catalog)
- [v] internal/catalog/doc.go
- [v] internal/catalog/errors.go
- [v] internal/catalog/enums.go
- [v] internal/catalog/catalog.go
- [v] internal/catalog/loader.go
- [v] internal/catalog/validate.go
- [v] internal/catalog/lookup.go
- [v] internal/catalog/version.go
- [v] internal/catalog/testdata/valid_acme.yaml
- [v] internal/catalog/testdata/footgun/*.yaml
- [v] internal/catalog/*_test.go (load, validate, lookup, fuzz)

## Files (policy)
- [v] internal/policy/doc.go
- [v] internal/policy/errors.go
- [v] internal/policy/reasons.go
- [v] internal/policy/request.go
- [v] internal/policy/decision.go
- [v] internal/policy/role.go
- [v] internal/policy/loader.go
- [v] internal/policy/inheritance.go
- [v] internal/policy/scopes.go
- [v] internal/policy/topics.go
- [v] internal/policy/derived_deny.go
- [v] internal/policy/evaluator.go
- [v] internal/policy/tool_authorize.go
- [v] internal/policy/lifecycle.go
- [v] internal/policy/abac/parser.go, eval.go, errors.go, *_test.go
- [v] internal/policy/testdata/*.yaml
- [v] internal/policy/*_test.go (all required tests)

## CI
- [v] scripts/lint-catalog-leaf.sh (executable)

## Verify
- [v] go vet ./... clean
- [v] go test -race -count=1 ./internal/... green
- [v] coverage policy 86.0%, catalog 85.1%, total 85.3%
- [v] make all green
- [v] scripts/lint-catalog-leaf.sh exit 0
- [v] scripts/lint-identity.sh still exit 0
- [v] ./bin/aifw --version

## Results

Slice 2 shipped. Two new packages (`internal/catalog`, `internal/policy` with
`policy/abac` subpackage), one CI lint script (`scripts/lint-catalog-leaf.sh`).

- Catalog is a pure leaf — `lint-catalog-leaf.sh` enforces zero internal imports.
- Multi-segment trailing wildcards (`tickets:*` covers `tickets:assigned_to:alice`);
  intermediate `*` is single-segment; whole-segment-only.
- Tokenizer rejects control bytes, `..`, `\`, `/`, non-ASCII — the actual
  defense against path-traversal attacks.
- Derived deny enforced at `Evaluate` step (TRD §6.10.3.2 rule 5): any tool
  whose `touches_scopes` intersects `data_scopes.deny` is denied even if it
  appears in `tools.allow`.
- `Decision.ReasonCode` is a closed enum (21 values); `TestDecision_NoFreeTextReason`
  is a reflection guard.
- Multi-role merge is most-restrictive: union of denies, intersection of allows.
- Versions are sha256-short hex (16 chars); both catalog and policy versions
  stamped on every Decision.
- ABAC predicate parser is depth-bounded at 16; missing attributes evaluate
  to false.
- Six §6.9 worked examples replicated as `TestEvaluate_WorkedExamples`.
- Threat coverage T10–T13 with named tests; all 16 footgun rejections (F1–F16)
  tested.
- Reviewer cleanup: `knownReasons` package-level map → const-only switch
  (no remaining mutable globals beyond typed error sentinels).

Coverage: catalog 85.1%, policy 86.0%, abac 73.6%, total 85.3%.
~95 named tests + 3 fuzz targets, all passing under `-race`.
