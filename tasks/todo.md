# Task: Slice 7 Phase 1 — real Tier 2 LLM judge

Plan: /tmp/slice7_phase1_plan_FINAL.md (sections 1-25). API signatures pre-verified.

Tasks
- [v] Add llmclient.ChatRequest fields (Temperature/Seed/ResponseFormat) + Options.ExtraHeaders/TLSHandshakeTimeout/ResponseHeaderTimeout, wire in client.go/transport.go
- [v] Add 3 ReasonJudge* codes + Validate()
- [v] Add FailClosed to Rule, ComboRule, Match, rawRule, rawComboRule, loader copy, engine copy
- [v] Tag R-EN-PI-001..006 fail_closed: true in starter.yaml
- [v] Scorer: high / medium2 / low3 / strict-medium / medium+encoding -> Uncertain; FailClosed -> Block; remove EscalateHint Allow path
- [v] Detector: Judge interface + JudgeDecision; route Uncertain to judge or collapse to Block
- [v] Build judge package (judge.go, prompt.go, request.go, response.go, reason.go, breaker.go, ratelimit.go, errors.go, doc.go)
- [v] Tests for judge package (unit, request body inspection, breaker, ratelimit, fail-closed bypass, lint fixture, integration build-tagged)
- [v] cmd/aifw config + wire + judge_adapter.go
- [v] cmd/aifw-demo wiring + judge_adapter.go
- [v] Lint script rewrite + scripts/lint-detection-fixture.sh
- [v] go vet; full test suite -race; all 5 lints; demo scoreboard 25/25; identity/apikey.go byte-identical

## Results
Slice 7 Phase 1 landed. New package internal/detection/judge with 81% test
coverage; detection coverage 80.5%. Full test suite -race green; all 5
production lints OK; lint-detection-fixture.sh fires every forbidden pattern
and exits 0; demo scoreboard 25/25; identity/apikey.go byte-identical;
judge package only imports llmclient (no identity, no detection root).
Working tree dirty as required.
