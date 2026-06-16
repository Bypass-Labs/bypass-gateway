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

NOT auto-fixed (reported to user — design calls or larger scope):
- enforce.go EvaluateProvider: empty/undetectable model is allowed (fail-open). Changing to
  fail-closed could block legit traffic — needs product decision.
- CA trust + system proxy not cleaned by `--remove`/RemoveService (only on graceful exit now).
- dashboard.go: cfg/enforcer read in handleStatus without a lock vs mutating handlers (data race).
- proxy.go: hop-by-hop headers not stripped in handleHTTP; unframed responses fully buffered.
- proxyenv_darwin clearSystemProxy matches host-only (vs host:port elsewhere).
- auth.go RefreshAuth/ExchangeToken hardcode TenantURL (selfserve uses GatewayURL).
