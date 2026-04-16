# Task: Slice 7 Phase 3 — live mode (real Claude Sonnet upstream)

Add an env-gated "live" mode that routes an approved request through a
real Anthropic Messages API call instead of the fake LLM, subject to a
per-IP rate limit and a global daily spend cap. The firewall gatekeeping
(detection, policy) still runs in front of the real upstream — that's
the demo's whole point.

Files
- cmd/aifw-demo/upstream_real.go (new — Anthropic client + budget ledger)
- cmd/aifw-demo/upstream_real_test.go (new — rate limit + budget tests)
- cmd/aifw-demo/wiring.go (thread upstream into demoRuntime)
- cmd/aifw-demo/server.go (mode switch in runPipeline, /api/upstream-mode endpoint)
- cmd/aifw-demo/main.go (env gate on AIFW_DEMO_ANTHROPIC_KEY)
- cmd/aifw-demo/webdemo/app.js (UI toggle + state fetch)
- cmd/aifw-demo/webdemo/index.html (toggle button)
- cmd/aifw-demo/webdemo/style.css (toggle styling)

Env / config
- AIFW_DEMO_ANTHROPIC_KEY — if unset, live mode is unavailable (UI toggle disabled)
- AIFW_DEMO_DAILY_SPEND_USD — default $1.00 global cap
- AIFW_DEMO_PER_IP_RPM — default 6 req/min per remote addr
- Anthropic model: "claude-sonnet-4-5" (latest Sonnet)

Constraints
- Live mode is GLOBAL (not per-session). Admin toggles once.
- When budget exhausted: live mode refuses with "budget_exhausted" and
  the UI toggle snaps back to scripted.
- Tests must never spend real money: the budget/rate-limit logic is
  unit-tested with a stub upstream; no test sets AIFW_DEMO_ANTHROPIC_KEY.
- Must not break any existing tests.

Tasks
- [v] upstream_real.go: Anthropic Messages client, rateLimiter, spendLedger
- [v] upstream_real_test.go: 6 tests (happy path, budget cap, rate limit,
      request shape, midnight reset, cost math) — all green
- [v] Plumbed realUpstream into demoRuntime + runPipeline mode switch
- [v] GET/POST /api/upstream-mode with budget snapshot
- [v] UI toggle in header reads state, posts to API, shows budget tooltip
- [v] make all green + go test -race ./cmd/aifw-demo green
- [v] Smoke: /tmp/aifw-demo-p3 without the key → live_available:false,
      POST live returns HTTP 409, scripted mode returns fixture-rich content

## Results
Live mode is fully wired and env-gated. Without AIFW_DEMO_ANTHROPIC_KEY
the binary is byte-identical to Phase 2 at the API boundary
(live_available:false, POST live → 409, scripted /api/run unchanged).
With the key set at boot, the Anthropic Messages API is called directly
for approved prompts, charged against a $1/day global ledger with a
6 RPM per-IP cap, and the UI header pill flips to "Live · Claude Sonnet"
with a budget tooltip. All detection + policy stages still run in
front — live mode only changes the source of the assistant text, not
the gatekeeping.
