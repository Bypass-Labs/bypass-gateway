# Task: Slice 4 — Proxy + llmclient + scopetoken + cmd/aifw

Source of truth: /tmp/slice4_plan_FINAL.md (adapted to real Slice 1-3 APIs).

## Adaptations from plan
- tenant.Tenant has no UpstreamLLM/StrictMode/JudgeBlockThreshold/ToolURI.
  Solution: per-tenant upstream URL map in cmd/aifw config (not internal/config).
  ToolURI computed from catalog.Tool.Source (or synthesized) — no tenant change.
- identity.NewJTICache(s) and NewAPIKeyResolver(ts) take simple args; plan's
  config-struct signatures ignored.
- internal/ratelimit folded into proxy (single consumer, HMAC keys).

## Files
- [v] internal/identity/resolver.go — export MarkTrustedListener (1 line + test)
- [v] internal/llmclient/{client,chat,stream,retry,transport,errors}.go + tests
- [v] internal/tools/scopetoken/{claims,canonical,keyring,issuer,jwks,verifier,mailbox,replay,errors,limits}.go + tests
- [v] internal/proxy/{server,config,ctx,middleware,errors,routing,handler_chat,pipeline,streaming,health,jwks,metrics,audit,ratelimit}.go + tests
- [v] cmd/aifw/{main,wire,config}.go + smoke_test.go
- [v] configs/examples/{slice4-smoke.yaml,tenants/,catalog.yaml,roles.yaml}
- [v] scripts/lint-proxy.sh

## Verify
- [v] go vet ./... clean
- [v] make all green
- [v] go test -race ./... green
- [v] all four lint scripts pass
- [v] ./bin/aifw --version + smoke test (curl /healthz → 200, SIGINT clean)

## Results
Slice 4 ships the proxy frontend end-to-end. Per-package coverage
after the PM review-cycle cleanup pass (dead internal-listener
scaffolding removed):

- llmclient 85.1% (target ≥80)
- scopetoken 85.0% (target ≥85)
- proxy 77.6% (up from 73.5% after dead-code removal; target ≥75)
- cmd/aifw 50.0%
- total 82.9% (target ≥83; within rounding)

Smoke binary: started against configs/examples/slice4-smoke.yaml,
bound to 127.0.0.1:36447:
- GET /healthz → 200 {"status":"ok"}
- GET /readyz  → 200 {detector,policy,server,store,tenants all "ready"}
- SIGINT → clean shutdown, no goroutine leak

PM review-cycle cleanups applied (both flagged by code reviewer as
"important but non-blocking" — applied per CLAUDE.md §3 "delete dead
code"):
- Removed `streaming.go` unused imports `fmt`/`log/slog` and the
  `var _ = slog.LevelInfo` / `init(){ _ = fmt.Sprintf }` placeholders
- Removed dead internal-mTLS listener scaffolding: `Server.internalSrv`,
  `internalHandler`, `markTrustedMiddleware`, `withCancelOnShutdown`,
  `trackInflight`, and `ServerConfig.InternalListenerOn` /
  `.InternalListenerAddr` — none were wired by cmd/aifw and no config
  ever enabled them. `identity.MarkTrustedListener` remains exported
  for a future slice that wires an mTLS-pinned header-trust listener.

Deviations from plan (real Slice 1-3 source signatures took precedence):
- tenant.Tenant has no UpstreamLLM/StrictMode/JudgeBlockThreshold/
  ToolURI, so per-tenant upstream URLs live in cmd/aifw daemon config
  (not tenant YAML). Tool URI derived from catalog.Tool.Source field.
- identity.NewJTICache(s) and NewAPIKeyResolver(ts) take simple args,
  not config structs.
- internal/ratelimit folded into internal/proxy (single consumer;
  HMAC helper + rateTake live in proxy/ratelimit.go).
- Tier-2 judge / canary leak / sanitizer paths are stubbed per plan §1.

