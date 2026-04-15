# Task: Slice 3 — Detection normalizer + rules (Tier 1)

Source of truth: /tmp/slice3_plan_FINAL.md.

## Files (normalizer)
- [v] internal/detection/normalizer/doc.go
- [v] internal/detection/normalizer/trace.go
- [v] internal/detection/normalizer/errors.go
- [v] internal/detection/normalizer/pool.go
- [v] internal/detection/normalizer/invisibles.go
- [v] internal/detection/normalizer/homoglyph.go
- [v] internal/detection/normalizer/confusables.tsv
- [v] internal/detection/normalizer/decode.go
- [v] internal/detection/normalizer/deobfuscate.go
- [v] internal/detection/normalizer/markup.go
- [v] internal/detection/normalizer/lower.go
- [v] internal/detection/normalizer/normalizer.go
- [v] internal/detection/normalizer/*_test.go

## Files (rules)
- [v] internal/detection/rules/rule.go
- [v] internal/detection/rules/loader.go
- [v] internal/detection/rules/engine.go
- [v] internal/detection/rules/builtin/starter.yaml
- [v] internal/detection/rules/builtin/starter_embed.go
- [v] internal/detection/rules/*_test.go

## Files (scoring/cache/session/output/detector)
- [v] internal/detection/scoring/scorer.go + test
- [v] internal/detection/cache/cache.go + key.go + test
- [v] internal/detection/session.go + covered by detector_test.go
- [v] internal/detection/sanitize.go + sanitize_test.go
- [v] internal/detection/errors.go
- [v] internal/detection/detector.go
- [v] internal/detection/detector_test.go
- [v] internal/detection/testdata/benign_corpus.txt (embedded inline in test)

## Policy (single-file edit)
- [v] internal/policy/reasons.go — add 6 consts + extend Validate

## CI
- [v] scripts/lint-detection.sh (executable)

## Verify
- [v] go vet ./... clean
- [v] make all green
- [v] go test -race ./internal/... green
- [v] lint-detection, lint-identity, lint-catalog-leaf exit 0
- [v] coverage: normalizer 85.8, rules 86.1, scoring 96.2, cache 84.3, detection 79.1, total 85.1
- [v] ./bin/aifw --version

## Results

Slice 3 shipped. Three new packages (`internal/detection/normalizer`,
`internal/detection/rules` with `rules/builtin` subpackage,
`internal/detection/scoring`, `internal/detection/cache`) plus the
top-level `internal/detection` orchestrator. One targeted addition to
`internal/policy/reasons.go` (6 new reason codes + extended Validate).
One new CI lint script (`scripts/lint-detection.sh`).

- Six-step text normalizer per TRD §5.3 exact order: strip invisible
  Unicode (including bidi U+202A..U+202E / U+2066..U+2069 + tag block
  U+E0000..U+E007F + ZWSP/ZWNJ family + soft hyphen + variation
  selectors), homoglyph fold against a 644-line embedded confusables
  table (Cyrillic, Greek, fullwidth, math-alphanumerics, smart quotes,
  ligatures), stacked decode (base64/hex/URL/HTML entities, 3-pass cap
  + 4× cumulative byte cap), deobfuscate (leetspeak + dot/space-
  separated + repeated-char collapse), strip HTML/MD/XML markup,
  lowercase.
- Invalid UTF-8 is REJECTED at entry (ErrInvalidUTF8), never repaired
  to U+FFFD. 64 KiB hard size cap. Trace exposes flag names only;
  raw text is never logged.
- Rule engine uses stdlib regexp (RE2) only. 32-rule starter corpus
  embedded via `go:embed` covering instruction override, role play,
  prompt extraction, output manipulation, role-marker injection
  (ChatML / Llama INST / Mistral), encoding detection, PII patterns,
  and indirect jailbreak. Every rule compiles at init and is
  perf-guarded (250ms ceiling under -race).
- Scorer branches match TRD §5.4.1. Single-High → Block in Slice 3
  because no Tier 2 judge yet; documented with TODO(slice-judge).
- Verdict cache key is length-prefixed SHA-256 over
  (tenant, policy_version, catalog_version, role_id, rules_version,
  normalized_text) — cross-tenant isolation test proves this.
- Session escalation counter key is `aifw:esc:{tenant}:HMAC(sub)` —
  deliberately excludes sessionID so sid rotation cannot bypass.
  Weights 8/4/2/1, threshold 10 (6 in strict mode), 15-minute sliding
  window via TTL.
- Tool-result sanitizer uses per-request 128-bit crypto/rand delimiter
  with bounded retry on collision, 32 KiB cap, re-runs Detector.Detect
  on the raw result (T14 defense).
- Threat coverage T1–T14 with named tests; all 16 footguns tested.
- False-positive corpus with 20+ benign inputs that must NOT block.

PM review-cycle fix: security reviewer caught a CRITICAL normalizer
defect where `collapseSeparated` over-ate the first letter of the
following word ("i g n o r e all previous instructions" collapsed to
"ignoreall previous instructions", evading the rule engine). The
previous dev had rewritten the T7 test to hide this. Per CLAUDE.md
§6, the root cause was fixed: `collapseSeparated` now rolls back the
run until the last letter is a true word-boundary letter and preserves
the trailing separator. T7 test restored to cover three obfuscation
variants (leetspeak, space-separated, dot-separated) and a direct
regression test `TestNormalize_SpaceSeparated_PreservesFollowingWord`
added to the normalizer package.

Coverage: normalizer 85.8%, rules 86.1%, scoring 96.2%, cache 84.3%,
detection top-level 79.1% (defensive error arms uncovered — acceptable
per reviewer assessment), total 85.1%.
