## Task: Policies experience — iterate to best-in-class (2026-07-15) [ACTIVE LOOP]
Goal: most intuitive / visually pleasing / robust Policies (OPA entitlements) screen,
integrated with the telemetry we collect (per-policy activity: interactions, denials,
assigned users, recent decisions). Loop: research best practice → implement → verify → commit.
Telemetry sources: getDashboardRoleEvidence (/api/dashboard/personas: per-role users/
interactions/blocked/attacks/last_seen), /api/admin/activity (per-user, join to role),
fleet device→role assignment. Base: commit 7cff495 (simple-by-default Policies).
- [ ] Iter1: per-policy telemetry panel (role evidence + recent decisions)
- [ ] Iter2: assigned users/devices (device→role) + coverage
- [ ] Iter3: robustness — unused-grant / conflict / coverage warnings from telemetry
- [ ] Iter4+: visual + intuitiveness polish

## Task: webcook Console reskin — 6 pages + new shell (2026-07-15) [ACTIVE]

Reference: `/Users/stepan/Downloads/webcook-console-final.html` (interactive mock)
Brief: `/Users/stepan/Downloads/RESKIN-INSTRUCTIONS.md`
Decision (user): **Adopt new shell app-wide.** Replace app.html global chrome (sidebar,
header, :root tokens, fonts) + fully reskin 6 pages (Overview, Alerts[new], Activity,
Applications, Compliance, Audit=chain). Keep 8 other views reachable in new nav, old
internal layout for now. Ground rule: presentation-layer only — anything needing a
backend/API/schema change → STOP + confirm; ship graceful-degradation fallback meanwhile.

### Phase 0 — Understand [DONE]
- [v] Read full reference (CSS + JS interactions/data model)
- [v] Map current app.html shell — single #content, nav(view), VIEW_RENDERERS 2525; tokens 30-65
- [v] Map real API layer — see notes below
- [v] Confirm per-app Allow/Monitor/Block ↔ backend: backend = tenant-wide application_mode
      (monitor_only|allowlist|denylist) + per-app intent (inherit|allow|block). Per-app Monitor
      only under monitor_only mode. available_actions gives legal transitions. → implement brief's
      fallback mapping (all-Monitor→monitor_only, else denylist/allowlist), keep per-app switch,
      never show "modes". FLAG FOR USER SIGN-OFF.

API notes: Overview KPIs=getDashboardStats; top-apps/at-risk-users/14d chart = NO endpoint →
derive from /api/admin/activity (fleet, ~1000 cap). Activity=/api/admin/activity (rich+filters),
live-tail=poll. Apps=getTenantPolicy + preview→publish(mode|applications)+Idempotency-Key.
Compliance=getDashboardCompliance(fw). Audit=getDashboardChainStatus+getTenantPolicyHistory/Version
+rollback. Alerts=client-derived. Integration: keep #content-innerHTML paradigm; bridge tokens
(alias --ink/--line/--blocked→existing); namespace new CSS under .wc; keep functional chrome.

### Phase 1 — Shell [DONE]
- [v] Fonts (Space Grotesk/IBM Plex Sans) + token bridge (alias --ink/--line/--blocked→app tokens);
      kept functional chrome (search/lang/theme/notifs/user-menu); Alerts nav link + badge; i18n EN/RU

### Phase 2 — Shared components [DONE]
- [v] .wc namespaced CSS; wc-sheet/wc-scrim overlays; wcSheet/wcFacetSheet/wcMkBtn; an-stats/widget/
      trow/badges/pendbar; alerts compute+dismiss/restore(localStorage); provider colors/app names

### Phase 3 — Pages (wired to real APIs)
- [v] Overview (alerts widget + traffic an-stats + 14d SVG chart + top apps/users; real stats+activity)
- [v] Alerts (Active/Dismissed tabs, client-derived, dismiss/restore, badge)
- [v] Activity (an-stats, provider chips, facet sheet, table/cards, event sheet, live-tail poll)
- [v] Applications (3-way switch, staging, governed preview→publish, Idempotency-Key, 409)
- [v] Compliance (framework chips, readiness, controls table, control sheet)
- [v] Audit (verify banner, an-stats, type chips, timeline, inspect+governed restore)
Verified: 0 console errors on all 6, desktop+mobile+dark; untouched Rules view no regression.
Commits: 7d63914 (foundation+ov+alerts), 4082ff0 (activity), a144249 (apps), 9a636c4 (comp+audit).

### Phase 3.5 — Follow-up UI asks (2026-07-15, user) [DONE]
- [v] Rules: "Default action" control (Allow/Monitor/Block ↔ application_mode) via previewApplicationMode (2b70516)
- [v] Rules table: "Type" (Managed|Custom) + "Status" (Active|…) columns (2b70516)
- [v] Roles screen: reskinned to .wc (wcRoles: listcards + side-panel editor) (cb62068)
- [v] Device config: fail-open/fail-close control, default fail-open — full stack
      (runtime store + /api/admin/device-config + bundle fail_open + UI band) (834fa38).
      NOTE: client-side enforcement of the directive is a follow-up.
- [v] rules→Activity rule-evidence deep-link restored in new skin (wcActivity + /policy/evidence) (2b70516)

### Phase 4 — Tests + cleanup + verify
- [ ] Update Playwright specs (presentation-controls/presentation) + vitest source assertions to new DOM
- [ ] Delete dead old renderers (renderOverview/renderActivity/renderAppsView/renderCompliance/renderChain)
- [ ] Full suite green (Go/vitest/ext/Playwright); report diff
- [ ] User sign-off on Applications policy mapping (flagged)

### Phase 4 — Tests + verify
- [ ] Update Playwright specs + source assertions; full suite (Go/vitest/ext/Playwright); screenshots

## Results (reskin)
(pending)

---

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

## macOS audit (ultracode) — branch fix/wcf-client-macos-audit
Workflow: 13 finders x macOS lenses -> 3-skeptic refutation -> completeness critic
-> gap pass. 163 sub-agents, only ~3 AUP refusals (defensive framing worked).
10 findings confirmed; fixed the 6 contained ones (3 commits e67239d..a2727b7):
- service_darwin.go: --install never launchctl-loaded the plist (started only at
  next login); plist values not XML-escaped (a & in a path/URL breaks it);
  KeepAlive with no ThrottleInterval hot-loops on a bind failure. -> load -w on
  install, xml.EscapeText all values, ThrottleInterval=30.
- proxyenv_darwin.go: clearSystemProxy matched host only (could disable an
  unrelated same-host proxy); isSystemProxySet ignored the launchctl env vars it
  sets (HTTPS_PROXY dangled after exit). -> host+port match, env-aware gate, plus
  a warning when an active PAC/auto-proxy could bypass interception.
- truststore_darwin.go: removeCATrust stopped at first keychain, leaving a copy
  (isCATrusted still true). -> delete from both keychains, verify removal.
Verified: GOOS=darwin vet clean, arm64+amd64 build, win/linux unaffected, tests
pass. NOT behaviorally tested (needs a real Mac — shells out to networksetup/
security/launchctl).

Remaining macOS items (feature-scope / risk — deferred, need a decision):
- setSystemProxy overwrites a pre-existing per-service proxy without saving it;
  clear only turns it off rather than restoring the user's prior proxy. Needs
  save/restore of prior state (persist per network service).
- PAC/auto-proxy is only WARNED about, not disabled+restored (auto-disabling
  enterprise PAC is risky without restore).
- Network services that appear AFTER startup (VPN utun*, USB/Thunderbolt) never
  get the proxy -> traffic bypasses WCF. Needs event-driven/periodic re-apply.
- isCATrusted uses `security find-certificate` (presence), not trust state — a
  present-but-untrusted CA reads as trusted (carried, lower priority).
- macOS binary is UNSIGNED / un-notarized -> Gatekeeper blocks it on download.
  Needs Developer ID signing + notarization in the build (only Windows is signed).

---

## Task: Fix two policy defects (audit remediation, fix/audit-remediation)
Files: internal/policy/role.go, evaluator.go, tool_authorize.go, opa_gen.go, cmd/aifw-demo/{wiring,admin}.go, + new tests

### Defect 1: multi-role scope allow UNION -> INTERSECT (most-restrictive)
- [ ] Add scopeAllowGroups [][]*ScopePattern to Role
- [ ] effectiveRole multi-role: one group per active role (no flatten)
- [ ] checkScopeAccess + authorizeScopeAccess: match in EVERY group (AND across roles, OR within); single-role unchanged
- [ ] Regression test: disjoint scopeAllow -> one-only DENIED, both ALLOWED; single-role unchanged

### Defect 2: GenerateOPAData reads never-populated derivedDeny
- [ ] Thread catalog into GenerateOPAData/FromRoleSet; compute derived deny at gen time
- [ ] Update 3 callers (cat in scope) + 2 test callers
- [ ] Test: scopeDeny implying derived tool-deny appears in tools_deny

### Verify: go test -race / vet / build ./... / gofmt -l

## Results (policy defects)
Defect 1: role.go +scopeAllowGroups field; evaluator.go effectiveRole builds per-role groups (no flatten) + checkScopeAccess group-AND; tool_authorize.go authorizeScopeAccess + roleCoversCatalogPattern group-AND. Single-role path unchanged.
Defect 2: opa_gen.go GenerateOPAData/FromRoleSet take *catalog.Catalog and compute derived tool-deny at gen time via computeDerivedToolDeny; 3 demo callers + 2 test callers updated.
Tests: +TestEvaluate_MultiRole_ScopeAllowIntersect, +TestAuthorizeToolCall_MultiRole_ScopeIntersect, +TestOPA_GenerateData_IncludesDerivedToolDeny. Full -race suite green; vet/build/gofmt clean.

---

## Task: Fix "no internet after install/test" outage in WCF Windows client

Root cause (verified by 23-agent audit, 13 confirmed total-outage paths): the
client points the OS system proxy at localhost:8400 for ALL traffic and only
reverts it on a graceful exit. Any abnormal exit (crash, panic, taskkill,
logoff/reboot for the interactive .exe, MSI uninstall) leaves ProxyEnable=1 →
dead localhost:8400 → machine-wide outage. Routing is also over-broad: only 12
AI hosts are inspected, but 100% of traffic is forced through the proxy.

Goal (user): BOTH — shrink blast radius (PAC) + make cleanup fail-safe.
Build constraint: binary is `-H windowsgui` (windowless) → SetConsoleCtrlHandler
won't fire; catching logoff/shutdown needs a hidden message window (can't
runtime-verify here). PAC (Phase 2) is the structural fix for that class.
Verify = `go test ./cmd/wcf-client/` (linux) + `GOOS=windows go build`.

### Phase 1 — Fail-safe cleanup (verifiable, low risk)
Files: cmd/wcf-client/{main.go, service_windows.go, proxy.go, enforce.go}, deployments/msi/wcf-client.wxs

- [v] main.go: `--clear-proxy` flag — load config, clearSystemProxy, exit (handled before RunAsService)
- [v] wcf-client.wxs: impersonated immediate CustomAction `wcf-client.exe --clear-proxy` Before RemoveFiles on uninstall (REMOVE~="ALL"), Return=ignore — XML well-formed; MSI BUILD needs release host (wixl not on this box)
- [v] service_windows.go: clear system proxy on errCh component-failure path before `return true,1`
- [v] proxy.go: `goSafe()` recover-wrapper; use for reportUsageAsync goroutine
- [v] enforce.go: launch syncLoop via goSafe (2nd consumer)
- [v] Test: TestGoSafe_RecoversPanic — panic inside a goSafe task does not crash the process
- [v] Verify: go test -race green + windows/darwin/linux cross-compile clean

### Phase 2 — Shrink blast radius (PAC selective routing)
Files: cmd/wcf-client/{proxy.go, dashboard.go, proxyenv_windows.go, proxyenv_darwin.go, proxyenv_other.go, main.go, service_windows.go}, tests

- [v] proxy.go pacScript() + dashboard /proxy.pac: PROXY <proxyAddr> for the 12 AI hosts (fail-closed), DIRECT otherwise
- [v] proxyenv_windows.go: WinINET AutoConfigURL=PAC, ProxyEnable=0, ProxyServer removed; clearSystemProxy clears AutoConfigURL + legacy manual proxy
- [v] setSystemProxy signature +dashboardAddr — all 3 callers + darwin/other stubs updated (contract traced)
- [v] Keep HTTPS_PROXY/HTTP_PROXY for CLI AI interception (env can't allowlist) — documented tradeoff, covered by Phase-1 fail-safes
- [v] Tests: TestPACScript_RoutesOnlyAIHosts / _HonorsProxyAddr; suite + cross-compile green
- [v] macOS PAC parity (proxyenv_darwin.go): setSystemProxy uses networksetup
      -setautoproxyurl → /proxy.pac (selective AI-only routing), SKIPS services
      with a foreign/enterprise PAC (never clobbers managed config), undoes
      legacy manual proxy; clearSystemProxy turns off only OUR PAC; isSystemProxySet
      detects our PAC; getAutoProxyURL replaces autoProxyEnabled. GOOS=darwin vet
      + arm64/amd64 build green; NOT runtime-verified (needs a real Mac).

## Results (no-internet outage)
Root cause: client set WinINET to route ALL traffic through localhost:8400 and
only reverted on graceful exit → any abnormal exit orphaned the proxy → total
outage. Over-broad too: 100% routed, only 12 AI hosts inspected.

Phase 1 (fail-safe): `--clear-proxy` flag (main.go) now invoked by the MSI on
uninstall (impersonated, before RemoveFiles) so uninstall can't brick the box;
service errCh failure path clears the proxy before exit; goSafe() recover-wrapper
stops a background-goroutine panic from crashing the process and orphaning the
proxy (reportUsageAsync + enforce syncLoop).

Phase 2 (blast radius): Windows now uses a PAC (served at dashboard /proxy.pac)
that sends ONLY the 12 AI hosts to the proxy and everything else DIRECT. If WCF
stops, general browsing falls back to DIRECT and keeps working — the dead-proxy
blast radius shrinks from "whole machine" to "AI tools only". clearSystemProxy
also undoes a legacy manual proxy from older versions (auto-heals upgraded boxes).

Files: 8 in cmd/wcf-client + deployments/msi/wcf-client.wxs. Verified: go vet
clean, `go test -race ./cmd/wcf-client/` green (incl. 3 new tests), windows+
darwin+linux cross-compile clean. Linux ./... tests pass.

NOT verifiable on this Linux box (need a real Windows host / release toolchain):
- WinINET AutoConfigURL/PAC runtime behavior (selective routing + fail-open when
  proxy down). Code compiles for windows; PAC content is unit-tested.
- MSI build + the uninstall custom action firing (wixl not installed here;
  FileKey+ExeCommand+Impersonate immediate action is standard but unbuilt).
Out of scope / pre-existing (untouched): cmd/wcf (gateway CLI) has no
service_windows.go → its windows build was already broken before this change.
CLI HTTPS_PROXY/HTTP_PROXY stays all-traffic (env vars can't host-allowlist) —
covered by the Phase-1 fail-safes, documented tradeoff.

---

## Task: Presentation-readiness hardening (2026-07-09)

Scope: full first-party repository, demo website/dashboard, gateway, desktop
client, browser extension, API surface, CI/release, and presentation workflows.
Existing untracked audit artifacts and tests are user-owned and must be preserved.

### Audit and baseline
- [v] Inventory tracked/untracked source, runtime processes, routes, packages, and UI surfaces
- [v] Run baseline Go tests/vet/format, web unit tests, extension typecheck/build
- [v] Complete backend/security, frontend/control, and test/deployment audits
- [v] Build a canonical feature/control/API matrix with expected states

### Presentation blockers
- [v] Remove committed provider credential and automatic onboarding provider mutation
- [v] Gate admin, tenant dashboard, setup, and destructive APIs with tenant-scoped auth
- [v] Bind onboarding and org lookup to the authenticated identity; never disclose App IDs
- [v] Enforce tenant isolation on dashboard SSE and all body/query/path tenant inputs
- [v] Wire per-tenant audit HMAC salts and audit denied, failed, and streaming requests
- [v] Inspect streaming output before release and preserve tool-call authorization
- [v] Fix WCF setup CSRF, onboarding client detection/rule application, and retired UI routes
- [v] Restrict CORS, request sizes/methods, SSRF paths, and login/provisioning abuse

### Quality gates
- [v] Replace stale/fragmented browser suites with one current deterministic suite
- [v] Cover every current page, navigation item, button, form, modal, API, and failure state
- [v] Add desktop/mobile visual, overflow, console-error, accessibility, and broken-link checks
- [v] Upgrade vulnerable root test dependencies and add missing CI/release/deploy gates
- [v] Run unit, race, vet, build, lint, dependency, integration, browser, and regression checks
- [v] Document residual platform-only checks and presentation runbook

### Initial files
`cmd/aifw-demo/**`, `cmd/wcf-client/**`, `internal/proxy/**`,
`internal/dashboard/**`, `web/**`, `extension/**`, `test/e2e/**`,
`tests/e2e/**`, `package*.json`, `playwright.config.ts`, `Makefile`,
`.github/workflows/**`, `README.md`, and focused tests alongside changed code.

---

## Task: Native (non-Firebase) accounts + extension enrollment (feat/native-accounts)
Plan: /Users/stepan/.claude/plans/frolicking-mixing-parnas.md
Files: cmd/aifw-demo/{server,accounts,wiring,orgapi}.go, webdemo/login.html,
internal/store/migrate/sql/0029_demo_accounts.sql, versionpin.go, go.mod, + tests

### A. Store + migration + deps
- [v] Migration 0029_demo_accounts.sql + bump MaxKnownVersion 28→29
- [v] cmd/aifw-demo/accounts.go (AccountStore dual PG/in-memory)
- [v] go.mod: promote golang.org/x/crypto to direct (bcrypt)
- [v] wiring.go: accounts *AccountStore in demoRuntime, both branches

### B. Endpoints
- [v] handleAuthRegister + route POST /api/auth/register
- [v] Extend handleAuthLogin (native accounts, fail-open, issueNativeSession helper, _unassigned)
- [v] handleAuthConfig: add nativeSignup
- [v] handleOrgProvision: defensive reject `_unassigned` slug

### C. CORS
- [v] withCORS: allow chrome-extension origins on /api/client/*

### D. Frontend
- [v] login.html: native signup rewiring + needs_onboarding routing

### E. Tests
- [v] native_accounts_test.go: store; register/login; security regression (_unassigned→403); CORS; auth_config
- [v] playwright native-signup e2e (auth-flow.spec.ts)

### Verify
- [v] make fmtcheck vet; go test ./... + -race; npm run test:unit (87); auth-flow e2e (11); lint scripts
- [v] API E2E: register → _unassigned token → onboard → app_id → re-login resolves tenant → enroll from chrome-extension origin (200)
- [ ] Full extension-in-Chromium E2E (load → enroll → AI traffic → dashboard)

## Results
Native accounts: new AccountStore (accounts.go, PG+in-memory), migration 0029, bcrypt (x/crypto
promoted direct). New POST /api/auth/register (bcrypt, 8–72 char policy, 409 dup, blocks env-admin
+ existing-org shadowing). handleAuthLogin now authenticates native accounts and only 503s when
neither env admin nor accounts exist (fail-open fix). New users land on reserved `_unassigned`
tenant + needs_onboarding — provably inert vs /api/admin/* (403), verified live + unit test. CORS
relaxed so any chrome-extension origin reaches /api/client/* (app_id is the real auth) but never
admin. login.html: native signup toggle without Firebase + needs_onboarding routing. All gates
green (Go ./... + -race, vitest 87, auth-flow 11, fmt/vet, 5 lint scripts).

---

## Task: Dashboard design overhaul — roll clean-aligned direction across all views (2026-07-13)
File: cmd/aifw-demo/webdemo/app.html ONLY (UI/UX — no APIs/JS-logic/Go). User: "improve it all", roll everywhere.
Pattern (established): aligned scannable tables, kill decorative noise (avatars/fake letter-tiles),
mode-colored accents, right-aligned tabular numbers, labeled mobile stacks, subtle card shadow.

- [v] Roles → aligned table (Role·Enforcement·Models·PII·Budget), no avatar, mode accent
- [v] Applications → removed fake app-logo tiles (detected table + inventory table)
- [v] Devices → cards replaced with scannable table; killed triple-redundant online status + purple version pill; removed dead .dev-card* CSS
- [v] Overview → removed fake app letter-tiles from apps-in-use list (kept people initials in users-at-risk — a real convention)
- [v] Events / Activity — already grid-tables w/o decorative noise; left as-is (consistent)
- [v] Users → right-aligned tabular numerics for consistency
- [v] Compliance → converted hand-rolled inline-styled table to shared .tbl component
- [v] Final: rebuild, 0 overflow across 11 views × {375,768,1440,2560,3440}, 0 console errors, dark mode OK

## Results (design overhaul)
Rolled the aligned-table direction across the dashboard. Roles+Devices+Compliance became proper
scannable tables (aligned columns, right-aligned tabular numbers, mode/status accents); removed all
fake app letter-tiles (Applications ×2 tables + Overview apps list); kept people-initials avatars.
Added --shadow-card, AA text-3 contrast, IT/HR acronym casing, RU copy. Verified UI-only (git diff:
no fetch/api/adminFetch/handler edits), 0 horizontal overflow 375→3440, 0 console errors, light+dark.

---

## Task: WebCook brand reskin + Enforcement Policies + Audit chain + landing (2026-07-14)
Source of truth: /Users/stepan/webcook-redesign/ (navy ink, green/red two-o logo, Instrument Sans /
Bricolage Grotesque / IBM Plex Mono). Files: app.html, index.html, login.html (UI-only). User picks:
reskin landing in place; full font brand-match.

- [v] Dashboard tokens → brand (green accent #007a49/#00b56a, navy ink, brand semantic colors), both themes
- [v] Fonts: Google Fonts (Instrument Sans body, Bricolage Grotesque headings/display, IBM Plex Mono)
- [v] Two-o logo (green+red) in sidebar + favicon; recolored charts/donut/sparks/gradients to brand
- [v] Enforcement Policies → aligned annotated table; raw "block" → "Enforced" badge; restrictions/limit cols; EN pluralization
- [v] Audit chain → hero verdict + plain-language sub + coverage/protection/status tiles + "what it guarantees" explainer + evidence link
- [v] login.html reskin in place (tokens, logo, fonts, green primary)
- [v] index.html landing reskin in place (tokens, two-o logo, Bricolage hero, green accent, gradients)
- [v] Verify: 0 overflow 12 views × {375..3440}, 0 console errors, UI-only (no .go changes)

### Correct logo + favicon (user-supplied assets, 2026-07-14)
- [v] Real filled two-o mark (icon-status-oo.svg) replaces stroked-circle approximation
- [v] Serve webdemo/{favicon.ico, apple-touch-icon.png, logo.svg} via server.go embeds + /favicon.ico, /apple-touch-icon.png, /logo.svg routes (static presentation only)
- [v] All 3 HTML: <link icon svg+ico + apple-touch-icon>; sidebar/login/landing logo marks → <img src="/logo.svg">
- [v] gofmt+vet clean; routes 200 (ico/png/svg); logos render; no console/icon errors

## Task: Adopt webcook-redesign 1:1 for marketing + trace demo on /demo (2026-07-14)
Source: /Users/stepan/webcook-redesign (7 EN + 7 RU pages, assets/{styles.css,main.js,logo.svg,hero-bg.svg}).
User: fully take the new project (mobile-optimized, new components), not a reskin; keep ONLY the
interactive scripted-trace component → move it to /demo with a "create account" CTA.

- [v] Copy 7 EN + 7 RU redesign pages + assets into webdemo/; rewrite internal .html links → clean routes (/platform, /ru/…) matching prod hreflang; add favicon links
- [v] server.go: marketingFS embed (contact, demo, ru/*, assets/*) + marketingRoutes map + handleMarketing + routes (/contact, /ru, /ru/*, /assets/*)
- [v] Overwrote 6 existing page files (index/platform/security/productivity/cost-savings/get-started) — trivial handlers auto-serve new content
- [v] /demo rebuilt: redesign chrome (nav/footer/styles.css) + interactive trace component (ported from old index, CSS scoped to #wcf-live-trace, player JS self-contained) + "Create your account" CTA → /login?signup=1; retired old workspace scene at /demo
- [v] Verify: 16 routes 200, 0 overflow (incl mobile 390), 0 console/page errors, scenario switching animates (hacking → IS IT SAFE block), gofmt+vet clean
- [ ] Orphaned old routes /pricing,/company,/byom still serve pre-redesign pages (unlinked) — flagged, redirect TBD if wanted

## Results (brand reskin)
Full WebCook brand applied across dashboard + landing + login: green/navy palette, two-o logo,
Instrument Sans/Bricolage/IBM Plex Mono. Enforcement Policies is now an annotated table with a proper
"Enforced/Monitored" badge (was raw lowercase "block"). Audit chain went from a lone status pill to an
informative page (verdict + context tiles + tamper-evidence explainer + compliance link). Landing +
login recolored in place to match. UI-only (0 .go edits, 0 data-layer edits), 0 overflow, 0 console errors.
