## Task: Layer 3 — repair stale Go test suite (green `go test ./...`)
Files: internal/policy/opa_test.go, cmd/aifw-demo/upstream_real_test.go, cmd/aifw-demo/main_test.go

Root causes (all test-only; no production bugs):
1. opa_test.go asserts RETIRED Acme roles (junior_dev/senior_dev/devops_engineer/
   support_agent) + gpt-4o-mini. The Meridian rework replaced all roles.
2. upstream_real_test.go asserts the prompt contains "internal assistant" but the
   real (correct) prompt says "internal AI assistant" — substring drift.
3. TestDemo_* are full integration tests. They (a) require Groq+Anthropic+Postgres
   env, (b) read staging files via AIFW_DEMO_CONFIGS_DIR (unset in test → wrong cwd),
   (c) assert 50 scenarios (now 90), (d) ToolDeny needs deterministic fake-LLM tool
   calls but buildDemoRuntime now boots live-only → real Claude is non-deterministic.

- [v] Rewrite opa_test.go assertions against real Meridian roles
- [v] Fix upstream_real_test.go substring "internal assistant" → "internal AI assistant"
- [v] main_test.go newTestHarness: skip when integration env absent (Groq/Anthropic/DB)
- [v] main_test.go newTestHarness: set AIFW_DEMO_CONFIGS_DIR so seeding resolves
- [v] main_test.go newTestHarness: SetMode(modeScripted) for deterministic fake-LLM
- [v] main_test.go: scenario count 50 → 90
- [v] Run `go test ./...` bare (TestDemo_* skip) — all green
- [v] Run `go test ./...` with .env.demo sourced (TestDemo_* run) — all green
- [ ] Commit + push

## Results
All Go tests green. 3 test files touched, zero production changes.
- opa_test.go: retired Acme roles → Meridian (teller/ceo/software_engineer/hr_director).
- upstream_real_test.go: substring drift "internal assistant" → "internal AI assistant".
- main_test.go: TestDemo_* integration tests now (a) skip cleanly when Groq/Anthropic/DB
  env is absent, (b) set AIFW_DEMO_CONFIGS_DIR for seeding, (c) force scripted mode so
  the fake LLM gives deterministic tool-deny verdicts (live Claude was non-deterministic),
  (d) assert 90 scenarios (was 50).
Bare `go test ./...`: all ok (TestDemo_* SKIP). With .env.demo: all ok (TestDemo_* PASS).
