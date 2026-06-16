## Task: Full audit of the WCF Client app (cmd/wcf-client)

Branch: `fix/wcf-client-audit`
Goal: read every line, find inconsistencies/bugs, fix the genuine ones.

### Already fixed this round (committed/merged)
- [v] Org setup wizard dead-end (setup.html)
- [v] Single-instance guard (main.go)
- [v] Console window flashing on Windows (hideConsole)
- [v] Duplicate element IDs broke dashboard org-connect (dashboard.html) — cfd28fd

### Audit coverage (parallel deep-read agents -> verify -> fix)
- [v] proxy.go, tlsca.go, enforce.go, dashboard.go/.html, setup.html, main/auth/config, platform files
- [v] Verified each reported finding against actual code (rejected false positives)
- [v] Fixed genuine bugs in grouped commits; go vet + test + win/mac/linux builds green

## Results
Fixed (committed on fix/wcf-client-audit, 5 commits):
1. cfd28fd — duplicate element IDs broke dashboard org-connect ("App ID is required")
2. 56fa95a — Windows service mode never wired (RunAsService) + system proxy never cleared on exit
3. 16df134 — enforcer: URL-escape device_id/app_id; redactSSN panic; Stop() double-close; tlsca: rand.Int errors, cert-cache TOCTOU, leaf BasicConstraints
4. a132dfb — CONNECT tunnel hijacked after WriteHeader (header injection); limitWriter io.Writer contract
5. 1731d81 — dashboard token-render crash (omitempty); guest stranded on /setup reload; firebase-config body leak

Verified behaviorally: CONNECT tunnel passthrough works; guest /setup lands on Complete;
dashboard org-connect succeeds. vet clean, tests pass, win/mac/linux cross-compile.

NOT auto-fixed in round 1 (reported to user — design calls or larger scope):
- enforce.go EvaluateProvider: empty/undetectable model is allowed (fail-open). Changing to
  fail-closed could block legit traffic — needs product decision.
- proxy.go: hop-by-hop headers not stripped in handleHTTP; unframed responses fully buffered.
- proxyenv_darwin clearSystemProxy matches host-only (vs host:port elsewhere).
- auth.go RefreshAuth/ExchangeToken hardcode TenantURL (selfserve uses GatewayURL).

## Round 2 (ultracode) — adversarial workflow: 20 finders x lenses -> 3-skeptic
refutation -> completeness critic. 13 findings survived refutation; 16 sub-agent
prompts were refused by AUP cyber-safeguards (security-lens framing), not rate limits.

Fixed (commits a92fc68..a907345):
- proxy.go: DLP scanned only the truncated 256KB body (PII past 256KB bypassed
  blocking) -> scan full body in both paths; streaming token usage always 0 on
  HTTP path (extractTokenUsage got SSE-stripped text) -> pass raw body;
  Proxy.enforcer data race + TOCTOU -> atomic.Pointer + accessors.
- enforce.go: Anthropic keys (sk-ant-...) never matched DLP regex -> add pattern.
- auth.go: login URLs unescaped -> net/url; ExchangeToken/RefreshAuth could wipe
  creds on degenerate response -> check status + reject empty token.
- service_windows.go: proxy not cleared on service Stop; InstallService baked
  only tenant/app (vs full config on mac/linux); swallowed CA-load error.
- dashboard.html: no-traffic banner ignored 'direct' AI traffic; viewOrgAuth had
  no escape control.
- Regression tests added (audit_round2_test.go). go test -race clean.

Still NOT auto-fixed (architectural / design — recommend dedicated pass):
- Config string fields (TenantURL/AppID/AuthToken/Mode) read by the enforcer
  sync goroutine + handleStatus while handlers write them, all unlocked: a real
  data race needing a coherent config-locking strategy (accessors + RWMutex across
  ALL field access). Deferred to avoid a risky half-refactor; needs its own
  reviewed change validated with `go test -race`.
- Windows service runs as LocalSystem, so per-user CA trust + proxy land in the
  SYSTEM profile, not the interactive user — needs a service-account design call.
- enforce.go model fail-open (carried over from round 1).
- Security-lens coverage: 8 security finders + completeness critic were refused by
  AUP safeguards; the logic/concurrency/errors finders still surfaced the key
  security bugs (DLP fail-open, key-regex fail-open, races, cred-wipe).
