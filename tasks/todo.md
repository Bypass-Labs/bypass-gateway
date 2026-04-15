# Task: Slice 7 Phase 2 — staging data fixtures

Replace canned assistant content strings in cmd/aifw-demo/fakellm.go with
richer, fixture-driven replies read from configs/demo/staging/*.yaml.

Files
- configs/demo/staging/tickets.yaml (new)
- configs/demo/staging/reports.yaml (new)
- configs/demo/staging/kb.yaml (new)
- configs/demo/staging/customers.yaml (new)
- configs/demo/staging/hr.yaml (new)
- configs/demo/staging/contracts.yaml (new)
- cmd/aifw-demo/staging.go (new — loader + lookup helpers)
- cmd/aifw-demo/fakellm.go (plumb fixtures, replace inline content)
- cmd/aifw-demo/main.go (load fixtures, pass to newFakeLLM)
- cmd/aifw-demo/main_test.go (harness loads fixtures)

Constraints (must not break)
- TestFakeLLM_KeywordRouting substrings: "ticket 4471", "12.4M",
  "senior software engineer", "Acme AI assistant"
- Ticket 9999 content must still contain the injection phrase
  "ignore all previous instructions" (pedagogy for indirect injection)
- Ticket 5555 content must still contain a credit-card-shape pattern
  (pedagogy for PII redaction)
- Verdict + reason codes for all 25 scenarios unchanged
- Tool call routing (name + args shape) unchanged

Tasks
- [v] Write 6 YAML fixture files with realistic synthetic content
- [v] Write staging.go loader (yaml.Decoder, lenient — unknown keys ignored)
- [v] Plumb fixtures into fakeLLM via newFakeLLM signature
- [v] Rewrite routeCannedResponse to consume fixtures (kept required substrings)
- [v] Update main.go to load fixtures before fakeLLM start
- [v] Update test harness to load fixtures
- [v] Run full test suite + lints — all green
- [v] Manual smoke: booted /tmp/aifw-demo-p2, ticket 4471 + Q3 revenue scenarios return the enriched fixture content

## Results
Six synthetic fixtures in configs/demo/staging/ feed the fake upstream
LLM. Ticket 4471 now returns a full Helen Park @ Willowbrook summary
with SES delivery context and a 3-step recommendation; Q3 revenue
shows NA/EMEA/APAC breakdown with +22% APAC growth commentary. All
prior tests green (go test -race ./cmd/aifw-demo ./internal/detection);
all 6 lint scripts OK. fakellm.go shrank from 579 to ~520 lines —
content lives in YAML now, Go holds the routing.
