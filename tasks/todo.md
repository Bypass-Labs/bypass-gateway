# Task: Restore healthy main and clear verified backlog (2026-10-15)

## Policy review localization — issue #132 (2026-10-16)

Files: `cmd/aifw-demo/webdemo/app.html`,
`cmd/aifw-demo/webdemo/test/presentation-controls.spec.ts`,
`cmd/aifw-demo/policy_management_api.go`,
`cmd/aifw-demo/policy_management_api_test.go`, `tasks/todo.md`,
and the existing acceptance record `docs/main-health-20261015.md`.

- [v] Reproduce raw operation codes and English review/validation copy in EN/RU browser coverage, including mobile and warning acknowledgement.
- [v] Return the server-calculated proposed rule version as additive preview metadata; verify create/edit versions and revision conflict behavior.
- [v] Localize rule review, validation, and publication readiness without changing mutation or approval controls; preserve unknown server diagnostics.
- [v] Fix the existing policy-history load race found by the full browser run: preserve keyboard focus on the resize control when the response arrives. Add a deferred-response regression in the same browser test file and keep the fix in `app.html`.
- [v] Run baseline/final Go and frontend checks, full functional browser coverage, and OCR review.
- [ ] Merge only after exact-head CI passes.
- [ ] Repeat production acceptance and update durable evidence and remaining issue status.

Results: baseline short Go suite and 202 frontend tests passed. Both publication
metadata/heading regressions failed before the fix. The full browser run exposed
a separate history-response focus race; a deferred-response test reproduced it,
and the repair passed five consecutive runs. Final `make all`, demo-package
short race tests, 202 frontend tests, 251 browser tests (five opt-in Activity
and installed-product checks skipped by their environment gate), secret scan, format and diff checks
passed. OCR selected both changed source files; both were reviewed, with direct
review of both test files and the two progress documents (6/6 files, none skipped).

Scope: review and integrate 16 dependency PRs; reproduce or verify 23 open
issues; fix surviving defects; merge only verified changes and close items
with evidence. Preserve existing release, authentication, and policy controls.

Expected files: dependency manifests/lockfiles, affected `.github/workflows/`,
`deployments/docker/Dockerfile`, macOS qualification/evidence pins and tests,
`internal/identity/*test.go`, focused source/tests for reproducible issues,
`docs/main-health-20261015.md`, and `tasks/todo.md`. Update this list as the
investigation identifies concrete source changes.

- [v] Establish local baseline; inventory open PRs/issues and repository rules.
- [v] Review every PR with OCR delegation file/rule coverage.
- [v] Integrate compatible updates on an isolated branch and repair baseline CI.
- [v] Record each issue's reproduction, fix history, acceptance checks, and status.
- [ ] Fix remaining reproducible defects with regression coverage.
- [v] Run Go, database, frontend, browser, extension, vulnerability, and relevant build checks. Installed-platform acceptance remains tracked below.
- [v] Create a reviewed integration PR and verify its exact-head CI before merging.
- [v] Resolve all original PRs, including rebased #259/#261; GitHub reports zero open PRs.
- [ ] Close remaining verified issues with supporting evidence (18 remain after #168, #182, and owner-accepted product review #56).
- [ ] Confirm healthy main and zero open PRs/issues; refresh the local dev checkout.

Evidence inventory: `/private/tmp/walter-cleanup-issues.json`,
`/private/tmp/walter-cleanup-prs.json`, `/private/tmp/walter-cleanup-review/`.

Checkpoint: repair the shared CI baseline before integrating dependency PRs.
The trusted reusable CI workflow comes from `main`, so its Node 24 upgrade must
land before Vitest 5 can be evaluated. This checkpoint retains Vitest 4 while
updating its vulnerable packages, Go to 1.26.9, and x/text to 0.41.0.
All exact macOS evidence toolchain checks and fixtures use the same Go version.

Validation: `make all`, full short Go race suite, staticcheck, govulncheck
(no reachable vulnerabilities), 202 frontend tests, npm audit (zero findings),
100 Python release/evidence/aggregation tests, macOS smoke safety contract,
secret scan, and `git diff --check` passed. OCR delegation selected 13 of 26
changed files; all 13 were reviewed against the resolved rules. The other 13
documentation, test, and dependency files were reviewed directly; lockfiles
were also checked through clean installation and module verification.

The first PR CI run passed Go, PostgreSQL, and extension jobs, but exposed seven
Activity browser fixtures whose fixed July/August timestamps had aged out of
the default date filter. Pin each affected browser clock to its fixture period.
An invitation test also now checks the required destination and joined flag
without racing the dashboard's canonical tenant/view query parameters.
All 149 presentation-control browser tests pass together after these repairs.

Issue #168: reproduced the hidden EN/RU control at 390px, then added the same
language choices to mobile/tablet navigation with 44px touch targets and focus
restoration. Verified EN → RU → EN framework sets, all three Russian framework
tabs, and no horizontal overflow at 320, 390, 768, and 1440px. All 152 control
browser tests and 202 frontend unit tests pass. Review covered app.html and
both affected browser-test files. A separately enabled real-server Activity
test exposed an older assertion expecting model metadata in the list row;
the current UI places that metadata in event details. The repaired assertion
passes in the enabled PostgreSQL-backed Activity test with a fresh tenant.
This synthetic API traffic does not replace live provider/extension checks.

Issue #132 follow-up files: `cmd/aifw-demo/webdemo/onboarding.html`,
`cmd/aifw-demo/webdemo/test/presentation-controls.spec.ts`, and `tasks/todo.md`.

- [v] Reproduce the raw `pol.tag.manual` key in a failing browser regression.
- [v] Localize built-in rule labels, template group names, manual/template tags,
  and Russian example copy while preserving directory and custom names.
- [v] Verify desktop/mobile EN/RU editing and full browser/unit suites:
  152 browser-control tests and 202 frontend tests pass. OCR review selected
  and reviewed onboarding.html (1/1, no skipped files); both excluded test
  and task files were reviewed directly. Production least-privilege and
  customer acceptance remain pending deployment and fresh verification.

Issue #125 follow-up files: `cmd/aifw-demo/webdemo/get-started.html`,
`cmd/aifw-demo/webdemo/test/download-onboarding.spec.ts`,
`cmd/aifw-demo/download_metadata_test.go`, and `tasks/todo.md`. The Go source
contract currently requires permanently hidden macOS signing/validation text;
update it to require the initially closed disclosure proven by browser tests.

- [v] Inspect the live 390px Downloads page: Windows/macOS/browser cards have
  no installation disclosure; their existing metadata is hidden with CSS.
- [v] Add a failing EN/RU desktop/mobile regression for accessible details.
- [v] Put metadata, checksums/copy, and installation guidance in closed native
  disclosures and simplify platform copy without changing artifact binding.
- [v] Pass all 170 download/dashboard browser tests, 202 frontend unit tests,
  and targeted Go download contracts. Verify copy denial recovers visibly;
  inspect EN/RU mobile screenshots against published metadata. Align Russian
  Windows CA guidance with the actual LocalMachine trust implementation.
  OCR reviewed the selected page (1/1); all three excluded test/task files
  were reviewed directly. No remaining review findings.
- [v] Verify every enabled live artifact CTA, byte hash, filename, content type, and EN/RU disclosure/keyboard behavior after deployment.
- [ ] Complete the independent ten-minute customer walkthrough required by #125.

Integrated browser verification exposed a test-only navigation race at the
Firebase-backed 401 sign-out check: returning the async `nav()` promise from
`page.evaluate` races its expected document teardown. Click the real Overview
navigation control instead; keep every provider sign-out and persistence
assertion. The repaired test passes five consecutive runs. Final combined
170-test execution and exact-head CI passed before merging.

Deployment follow-up files: `scripts/deploy-demo.sh` and this task record.
Exact-main CI passed, but deploy run 38844819250 stopped its still-active
production-clone candidate after 45 seconds while audit initialization had not
finished. Live production was not touched. Give candidate, live restart, and
rollback bounded 180-attempt startup windows and bound each HTTP probe. Keep
the isolated clone, two readiness probes, audit integrity validation, cleanup,
and rollback gates intact. Deployment must still prove readiness before success.

# Task: Local gateway development setup (2026-10-15)

Files: `scripts/dev-local.sh`, `docs/local-development.md`, `tasks/todo.md`.
Local-only state: `.env.demo`, `bin/`, `logs/`, and dedicated PostgreSQL
databases `walter_local_dev` and `walter_local_test`.

- [v] Locate WebCook Gateway references and preserve the original dirty checkout.
- [v] Fetch origin and create `dev/local-gateway` from default branch `origin/main`.
- [v] Install locked dependencies and establish build/test results.
- [v] Configure isolated local database, scripted providers, and login credentials.
- [v] Add a repeatable development launch command and document the code map.
- [v] Verify readiness, browser login, dashboard, and a real UI scenario.
- [v] Record validation results and leave the local server running.

## Local setup results

- `make all demo-build wcf` and `go test -short -count=1 -race ./...` passed.
- All five PostgreSQL integration packages passed against `walter_local_test`.
- Frontend: 202/202 unit tests; extension: 156/156 tests, typecheck, and build.
- All six architecture/security lints, shell syntax, diff checks, and the
  current-tree secret scan passed.
- Python Playwright with Chrome verified real UI login, all 13 main dashboard
  sections, and a successful gateway-backed demo scenario, with no page errors
  or failed local responses. Screenshots are in ignored `logs/`.
- Installed Playwright Chromium. Three existing managed-server browser tests
  passed: demo controls, rejected/accepted login, and all desktop application
  navigation/core controls. The full visual snapshot suite was not run.
- Restarted the development server and verified all five readiness components
  against its persistent database. Detached process logs: `logs/dev-server.log`;
  PID file: `logs/dev-server.pid`; URL: `http://127.0.0.1:48081/app`.
- Existing root npm audit findings remain: one high and two moderate, all dev
  dependencies. They block the high-severity audit release gate; lockfiles were
  preserved. Extension dependency audit is clean.
- No provider credentials are required in scripted mode. Live provider traffic,
  desktop installer qualification, and production deployment were not exercised.

Local setup refresh: merge current origin/main `b495207` while preserving the
local launcher and private configuration. The dependency fixes supersede the
initial npm audit findings recorded above. Rebuild and recheck readiness.

Main checkpoint: #263 merged at `6c265de`; rebased #261 was an exact duplicate,
and updated #259 (Vitest 5.0.4) merged at `b495207`. Final main CI 38853891628,
deploy 38854812575, and smoke 38854882435 all passed. Production app bytes match
main. #168 is closed after eight fresh public/authenticated browser cases at
320/390/768/1440px and all eight live checker APIs in two QA organizations.
The local checkout and gateway were refreshed. Linux VM CLI/build tooling is
ready; the user will sign into GNOME and provider QA accounts later. macOS
runner preflight 38854353405 remains queued. See the main-health record.

#182 acceptance completed: four live EN/RU desktop/390px group journeys passed
with real native enrollments in two tenants. The Linux client verifier accepted
the signed finance/engineering/removal/reassignment/deletion sequence. Five
database/handler tests also prove runtime-restart persistence, SSO read-only
fixtures, legacy compatibility, and tenant isolation. The issue is closed.
#132 manual editor/reload passes live; remote AI fell back to a scaffold and the
governed publication path is still incomplete. Do not claim those gates passed.

# Task: Deep production extension telemetry and enforcement qualification

Files: `extension/src/content/fetch-hook.js`,
`extension/src/background/web-request.ts`, `extension/test/fetch-hook.test.mjs`,
`extension/test/web-request.test.mjs`, `tasks/lessons.md`, and `tasks/todo.md`.

- [v] Establish the unchanged extension test/typecheck/build baseline: 138/138
  tests, TypeScript, and the production bundle passed before source changes.
- [v] Trace uniquely tagged ChatGPT, Gemini, and Claude requests across the page
  hook, content-script handoff, worker, backend logs, and durable PostgreSQL rows.
- [v] Repeat enrollment and provider traffic with a fresh disposable test
  account/tenant to rule out tenant policy and stale identity state.
- [v] Add failing provider-shape regressions for every confirmed capture defect
  before changing production code.
- [v] Apply the smallest capture fixes and run focused plus full extension gates.
- [ ] Push one reviewed PR, wait for exact-head CI, merge/deploy, promote the
  exact extension artifact, and repeat the real production provider matrix.
- [v] Publish, verify, and restore a uniquely scoped block policy through the
  real extension, including signed-bundle activation, pre-request enforcement,
  Activity evidence, rollback, and post-rollback allow behavior.
- [ ] Verify alerts, audit chain, users/groups, and final disposable-tenant cleanup.
- [ ] Update each related issue with exact evidence and leave no temporary rule,
  account, tenant, enrollment, or broad browser permission behind.

Results:

- The installed `v1.0.258` unpacked candidate used an obsolete ChatGPT route
  matcher and captured helper calls while missing the current
  `/backend-api/f/conversation` completion. Current `main` already carried the
  exact route correction; this was an artifact/source mismatch, not a gateway,
  tenant, or ChatGPT outage.
- The current ChatGPT request body scopes the role under `message.author.role`.
  A failing regression pinned that production payload before the prompt parser
  was changed.
- ChatGPT now declares `delta_encoding: v1`, creates a `channel: final` assistant
  message, and appends response text at `/message/content/parts/0`. The final
  frame can arrive after the hook's 32 KiB general response cap, and later
  chunks inherit omitted path/operator fields. Two failing regressions pinned
  both boundaries before the bounded stateful decoder was added.
- Focused fetch-hook coverage passes `15/15`; the complete extension suite passes
  `140/140`, TypeScript passes, and the production extension bundle builds.
- A patched real ChatGPT request on the fresh production tenant recorded the
  exact multi-chunk prompt and `ALPHA-BRAVO-CHARLIE-DELTA` response with HTTP
  `200`, model `gpt-5-6-thinking`, streaming enabled, application-monitor-only
  disposition, and verified signed-policy evidence.
- A real Gemini browser request recorded the exact prompt and
  `GEMINI-PROVIDER-OK` response from the production `StreamGenerate` XHR with
  HTTP `200` and the same verified application-policy evidence. Claude had
  already passed the equivalent fresh-tenant correlation.
- A temporary keyword Block rule was previewed and published as active revision
  `4`; the extension explicitly synced and verified the matching signed bundle.
  ChatGPT was blocked before provider submission, the prompt stayed in the
  composer, no completion usage row was created, and Activity recorded one
  `extension_pre_request_block` with the exact custom rule outcome, policy and
  bundle versions, and verified evidence trust.
- The temporary rule was removed by a governed rollback to a new revision `5`.
  After the exact signed bundle activated, the same marker was allowed and the
  full `POLICY-ROLLBACK-OK` response reached Activity with only the expected
  application-monitor evidence. No temporary rule remains active.

# Task: Make headless Linux acceptance propagate parser failures

Files: `scripts/qa/linux-headless-acceptance.sh`,
`scripts/qa/test_linux_headless_acceptance.py`, and `tasks/todo.md`.

- [x] Reproduce the exact `v1.0.253` native failure where process-substitution
  `mapfile` hides a status-validator failure and later crashes on a missing
  field.
- [x] Add focused regressions requiring validator failures and incomplete
  field sets to remain retryable/fail closed.
- [x] Fix all affected status, local Activity, and gateway Activity collectors,
  including their outer consumers.
- [x] Run focused harness tests, shell syntax, the exact published-package
  headless acceptance, secret scan, and diff checks.
- [ ] Commit, push, open a PR, and merge only after exact-head checks pass.

Results:

- Before the fix, status validation failed inside process substitution while
  `mapfile` still returned success, leaving an incomplete field array and
  failing later with an unbound field.
- `bash -n scripts/qa/linux-headless-acceptance.sh` passed and all `17` focused
  Python harness regressions passed.
- The exact published `v1.0.253` AMD64 Debian package passed the terminal-only
  installed-product journey on Ubuntu 24.04.4 x86_64 with no GUI:
  SHA-256 `41fa89970bd1a005b7835d603e4c3d9273bf7edf1d12a44c0eeb377a4cbe3486`,
  client build `27cc0cb34986e62efefc416c662094b7f88ebfe5`.
- Enrollment, signed policy, process-scoped readiness, `doctor --headless`,
  two real routed/TLS requests, exact Linux-source gateway Activity, and
  restart persistence passed. Exact cleanup removed the package, temporary
  home, fingerprint-matched system trust, reserved trust links, hosts fixture,
  processes, units, and protected ports.
- The sanitized evidence scan passed with no retained credential, tenant,
  device, authorization, cookie, prompt, or response fields. The
  machine-readable result SHA-256 is
  `6d0da3d43d3d407623805b7e2fd6612f96a5b26c80f91891c1e30d51326a0f11`.

# Task: Restore the installed Linux journey after pending-workspace onboarding

Files: `cmd/aifw-demo/webdemo/test/activity-linux-installed-real.spec.ts` and
`tasks/todo.md`.

- [x] Preserve the first exact-`develop` native failure and prove cleanup before changing the harness.
- [x] Identify the obsolete direct-dashboard expectation after public signup was restored to pending-workspace onboarding.
- [x] Update the native acceptance path to complete the real onboarding flow and download the exact extension from its install step.
- [x] Re-run the focused browser contracts and the full disposable installed-product journey from a pristine guest.
- [ ] Run applicable full gates, review the exact diff, commit, open a PR, and merge only after exact-head CI passes.

Initial result: exact merged `develop` reached `POST /api/auth/register` with
HTTP 201, then the native-only bootstrap timed out waiting for the obsolete
direct `/app` document. The product correctly redirected the pending account to
`/onboarding`. Cleanup removed the owned PostgreSQL role/database and left no
package, WCF state, browser profile, CA, routing, proxy, listener, or owned
process residue.

Final native result: exact package `1.0.253` build
`27cc0cb34986e62efefc416c662094b7f88ebfe5` and extension `0.2.0` completed
the installed Ubuntu/GNOME journey with `parity_qualified=true`. The retained
sanitized Activity report contains exactly 16 events (4 Linux and 12 extension)
across two browser profiles, and every cleanup category is true. The successful
run used harness commit `fc66a58`; the later task-log-only commit does not alter
the validated product or harness tree.

# Task: Recover the abandoned onboarding QA work safely

Files: `cmd/aifw-demo/webdemo/onboarding.html`,
`cmd/aifw-demo/webdemo/test/presentation-controls.spec.js`,
`cmd/aifw-demo/webdemo/test/presentation-controls.spec.ts`, and
`tasks/todo.md`.

- [x] Pin the truthful onboarding draft/pipeline notices and governed policy handoff before changing the abandoned branch.
- [x] Recover the compact layout, contained tooltips, WebCook branding, and PII preview consistency without importing the stale direct role-scope mutation.
- [x] Keep the real setup assistant path when the server advertises it, and provide bilingual step-aware local help when that capability is absent or fails.
- [x] Run focused onboarding browser coverage, all webdemo units, the full presentation suite, Go demo tests, secret scan, and diff checks.
- [x] Review the exact diff and prepare one logical recovery commit.
- [x] Open one PR and merge only after all exact-head required checks pass.

Results: the two new unit contracts failed before the implementation and pass
after it. The focused local bilingual-help/tooltip and server-assistant browser
journeys passed `2/2`, all webdemo units passed `160/160`, the full presentation
browser suite passed `133/133`, and `go test ./cmd/aifw-demo -count=1` passed.
Both language tables have `321` unique keys with no within-locale duplicates.
The original direct `PATCH /api/admin/roles/{name}` editor and the removal of
draft/pipeline truth were deliberately not recovered.

# Task: Correct PR #111 Activity fixture clock stability

Files: `cmd/aifw-demo/webdemo/test/presentation-controls.spec.ts` and
`tasks/todo.md`.

- [v] Prove the PR review defect by moving the browser clock past the new 30-day Activity cutoff on the unchanged paging fixture.
- [v] Freeze the scoped Activity-facing fixtures so the exact `#67` range cases and the 1,300-row paging regression stay inside the intended window.
- [v] Run the focused affected Activity Playwright tests and the applicable local gate from `CLAUDE.md`.
- [v] Commit and push one logical correction so PR #111 points at the new head.

## Task: PR #133 final integration and governed onboarding draft handoff

Files: `tasks/todo.md`, `cmd/aifw-demo/webdemo/onboarding.html`, `cmd/aifw-demo/webdemo/app.html`, `cmd/aifw-demo/webdemo/test/presentation-controls.spec.ts`

- [x] Integrate current `origin/develop` and resolve the onboarding overlap while preserving truthful draft metadata, token-safe Rego rendering, and the shared AI/manual authoring editor.
- [x] Add a delayed validation-response browser regression proving edited, unvalidated Rego cannot be saved while an older server validation is in flight.
- [x] Hand a bounded, owner- and tenant-bound onboarding policy draft into the existing governed dashboard rule editor after provisioning; keep local group/Rego source as non-enforced review context and require supported structured conditions before activation.
- [x] Cover provision → dashboard prefill → server preview → governed Draft save in EN/RU and ensure malformed or foreign local storage cannot trigger the handoff.
- [ ] Run focused Go/browser/unit gates, full relevant suites, secret scan, and diff checks; record exact results, commit, push, and wait for exact-head CI/review.

Results:
- `npx playwright test cmd/aifw-demo/webdemo/test/presentation-controls.spec.ts --grep 'onboarding never saves Rego|provisioned onboarding policy drafts|onboarding draft handoff rejects'` passed (`3 passed`), including resumable sequential drafts and rejection of wrong-owner, wrong-tenant, and malformed JSON state.
- Post-#134 integration, `npx playwright test cmd/aifw-demo/webdemo/test/presentation-controls.spec.ts` passed (`131 passed`), including verified allowed application evidence and the three onboarding regressions.
- Post-#134 integration, `npm run test:unit` passed (`15 files`, `159 tests`).
- `go test ./cmd/aifw-demo -count=1` passed.
- `cd extension && npm ci && npm test && npm run typecheck && npm run build` passed (`134 tests`, typecheck, production build).
- `PLAYWRIGHT_START_SERVER=1 AIFW_ACTIVITY_E2E=1 npx playwright test cmd/aifw-demo/webdemo/test/activity-extension-real.spec.ts` passed the disposable real extension Activity journey.
- The focused onboarding/control-plane Go tests passed.
- The current-tree secret scan and staged/unstaged diff checks passed.

## PR #134 final correction — atomic extension policy activation and end-to-end allow evidence

Files: `tasks/todo.md`, `extension/src/background/sw.ts`,
`extension/test/service-worker-policy-transition.test.mjs`,
`extension/test/policy-enforcement.test.mjs`,
`cmd/aifw-demo/client_usage_auth_test.go`,
`cmd/aifw-demo/webdemo/test/activity-extension-real.spec.ts`,
`cmd/aifw-demo/webdemo/test/presentation-controls.spec.ts`,
`cmd/aifw-demo/webdemo/app.html`

- [v] Add a failing full-service-worker regression that performs a policy sync, makes both published-state removal and repair fail, and proves the response, active rules/identity, durable cache, real `GET_STATUS`, and terminated/restarted offline behavior remain coherent.
- [v] Make policy activation transactional across content registration, compiled rules, runtime identity, durable bundle cache, and published-state cleanup; fail closed if runtime rollback itself cannot be completed.
- [v] Add a signed same-host allow/inherit bundle regression through runtime evidence, the usage POST/backend activity record, and localized EN/RU Activity rendering using the real extension path.
- [v] Integrate the latest `develop` after the serialized #137 Activity change, resolve the overlapping customer/technical evidence layout without regression, and run focused extension/Go/browser tests.
- [v] Run the full extension, web, Go, race, static-analysis, integration, release-browser, secret, and diff gates; commit, push, and wait for exact-head CI before merge.

## Task: GitHub issue #121 — restore customer onboarding after public signup

Files: `tasks/todo.md`, `cmd/aifw-demo/server.go`, `cmd/aifw-demo/native_accounts_test.go`, `cmd/aifw-demo/org_provision_auth_test.go`, `cmd/aifw-demo/org_provision_integration_test.go`, `cmd/aifw-demo/webdemo/login.html`, `cmd/aifw-demo/webdemo/onboarding.html`, `cmd/aifw-demo/webdemo/test/auth-flow.spec.ts`, `cmd/aifw-demo/webdemo/test/onboarding-storage.spec.ts`, `cmd/aifw-demo/webdemo/test/presentation-controls.spec.ts`

- [v] Reproduce the regression on the current `395e58f6` base with focused Go/browser tests: public native signup provisions a tenant immediately and skips localized onboarding.
- [v] Change native public signup to persist only the account/session, return `needs_onboarding=true`, and preserve localized `/onboarding` or `/join` entry without changing existing login semantics.
- [v] Keep onboarding completion as the only tenant-creation path and prove retry/reload, same-name distinct allocation, admin grant, no duplicate tenant, no orphaned rollback state, and 403 tenant isolation.
- [v] Run the exact focused Go, PostgreSQL integration, Playwright, vitest, and `staticcheck` commands; record results here.
- [ ] Commit the verified fix, push `agent/issue-121-restore-onboarding`, and open a PR against `main` linked to `#121`.

Results:
- Before fix: `go test ./cmd/aifw-demo -run 'Test(AuthRegister|AuthLogin|NativeSignup|NativeLogin)'` failed because public native signup still returned `needs_onboarding=false`, provisioned a tenant immediately, and skipped the onboarding boundary.
- Before fix: `npx playwright test cmd/aifw-demo/webdemo/test/auth-flow.spec.ts --grep 'native \(non-Firebase\) signup'` failed because signup stayed on `/login` instead of entering localized onboarding.
- Before fix: `npx playwright test cmd/aifw-demo/webdemo/test/onboarding-storage.spec.ts --grep 'real server signup collision recovery'` failed because the real server flow still assumed direct dashboard provisioning at signup time.
- After fix: `go test ./cmd/aifw-demo -run 'Test(AuthRegister|AuthLogin|NativeSignup|NativeLogin)'` passed.
- After fix: `go test ./cmd/aifw-demo` passed.
- After fix: `go test -tags=integration ./cmd/aifw-demo -run 'TestPG(AuthRegisterThenOrgProvisionAllocatesDistinctTenantIDsAcrossReplicaStyleRequests|OrgProvisionAllocatesDistinctTenantIDsAcrossReplicaStyleRequests)$'` passed.
- After fix: `npm run test:unit` passed (`15 passed`, `153 passed`).
- After fix: `npx playwright test cmd/aifw-demo/webdemo/test/auth-flow.spec.ts --grep 'native \(non-Firebase\) signup'` passed (`11 passed`).
- After fix: `npx playwright test cmd/aifw-demo/webdemo/test/auth-flow.spec.ts --grep 'invitation authentication handoff'` passed (`1 passed`).
- After fix: `npx playwright test cmd/aifw-demo/webdemo/test/onboarding-storage.spec.ts --grep 'real server signup collision recovery'` passed (`2 passed`).
- After fix: `go run honnef.co/go/tools/cmd/staticcheck@latest ./cmd/aifw-demo/...` passed.

## Task: GitHub issue #118 — signup must allocate a tenant atomically

Files: `tasks/todo.md`, `cmd/aifw-demo/server.go`, `cmd/aifw-demo/accounts.go`, `cmd/aifw-demo/orgregistry.go`, `cmd/aifw-demo/wiring.go`, `cmd/aifw-demo/native_accounts_test.go`, `cmd/aifw-demo/org_provision_integration_test.go`, `cmd/aifw-demo/webdemo/login.html`, `cmd/aifw-demo/webdemo/test/auth-flow.spec.ts`, `cmd/aifw-demo/webdemo/test/onboarding-storage.spec.ts`, `cmd/aifw-demo/webdemo/test/activity-linux-installed-real.spec.ts`, `cmd/aifw-demo/webdemo/test/activity-extension-real.spec.ts`

- [v] Reproduce the orphan-user boundary from native signup and pin the durable account/tenant transaction contract with failing tests.
- [v] Make native signup create exactly one tenant-admin customer account atomically and idempotently, without changing existing sign-in behavior.
- [v] Move the native signup browser flow to collect the organization display name up front, persist the tenant-scoped onboarding credentials, and route directly into the tenant dashboard.
- [v] Prove retry/reload recovery, forced allocation-failure non-orphan behavior, same-name distinct tenant allocation, and no extra tenant on existing sign-in with deterministic Go/browser coverage.
- [v] Run focused Go and browser suites, record exact commands/results, then commit, push `agent/issue-118-signup-tenant-account`, and open a PR against `main` linked to `#118`.

Results:
- Reproduced boundary on the base issue flow by tracing `handleAuthRegister` on `fd1201fedd8c8f21e3e82de37f00a001acfc1e62`: signup only inserted `demo.native_accounts`, returned `needs_onboarding=true`, and deferred tenant creation to `/api/org/provision`, so tenant-allocation failure could leave a durable orphan user.
- After fix: `go test ./cmd/aifw-demo -run 'Test(AuthRegister|AuthLogin|NativeSignup|NativeLogin)'` passed.
- After fix: `go test ./cmd/aifw-demo` passed.
- After fix: `go test -tags=integration ./cmd/aifw-demo -run 'TestPGAuthRegisterAllocatesDistinctTenantIDsAcrossReplicaStyleRequests$'` passed.
- After fix: `go test ./cmd/aifw-demo -run 'TestAuthRegister_DoesNotLeaveOrphanAccountWhenTenantAllocationFails|TestNativeSignupRetryReusesExistingTenantWithoutDuplicate|TestAuthRegister_AllocatesDistinctTenantIDsForSameOrganizationName|TestAuthLogin_NativeAccountAndFailOpen'` passed.
- After fix: `npm ci` passed.
- After fix: `npm run test:unit` passed (`15 passed`, `153 passed`).
- After fix: `npx playwright test cmd/aifw-demo/webdemo/test/auth-flow.spec.ts --grep 'native \(non-Firebase\) signup'` passed (`9 passed`).
- After fix: `npx playwright test cmd/aifw-demo/webdemo/test/auth-flow.spec.ts --grep 'invitation authentication handoff'` passed (`1 passed`).
- After fix: `npx playwright test cmd/aifw-demo/webdemo/test/onboarding-storage.spec.ts --grep 'real server signup collision recovery'` passed (`2 passed`).
- After fix: `npx playwright test cmd/aifw-demo/webdemo/test/auth-flow.spec.ts cmd/aifw-demo/webdemo/test/onboarding-storage.spec.ts cmd/aifw-demo/webdemo/test/activity-linux-installed-real.spec.ts cmd/aifw-demo/webdemo/test/activity-extension-real.spec.ts` passed (`39 passed`, `5 skipped`).
- After fix: committed `6fbaff698075f1bc1e45222aa9bfde814ce04d27`, pushed `agent/issue-118-signup-tenant-account`, and opened PR `#120` against `main`.

# GitHub issue #113 — onboarding slug collision

Files: `tasks/todo.md`, `cmd/aifw-demo/orgapi.go`, `cmd/aifw-demo/org_provision_auth_test.go`, `cmd/aifw-demo/org_provision_integration_test.go`, `cmd/aifw-demo/webdemo/onboarding.html`, `cmd/aifw-demo/webdemo/test/onboarding-storage.spec.ts`

- [v] Add a failing regression for two independent authenticated accounts submitting the same organization display name/base slug and prove the current late `/api/org/provision` collision path.
- [v] Add a focused PostgreSQL-backed integration regression proving concurrent replica-style provisioning allocates distinct tenant IDs without relying on a process-local mutex.
- [v] Implement bounded server-side tenant allocation plus same-identity idempotent recovery so a completed provision can be retried without creating or leaking another tenant.
- [v] Preserve onboarding draft/retry behavior and add a production-like browser E2E that uses the real server flow for same-name onboarding, dashboard reachability, tenant isolation, and post-success retry after simulated client-side failure.
- [v] Run focused Go unit/integration tests, relevant `cmd/aifw-demo` gates, and the focused Playwright/browser suites; record exact before/after commands and results.
- [ ] Commit verified changes, push `agent/issue-113-onboarding-slug-collision`, and open a PR linked to `#113` without an auto-close keyword.

Results:
- Before fix: `go test ./cmd/aifw-demo -run 'TestOrgProvision(IsCreateOnly|AllocatesDistinctTenantIDsForSameDisplayName|AllocatesAroundExistingTenantWithoutRegistryRow)$'` failed with late `409` collisions on same-identity retry, same-display-name second-account provisioning, and a pre-existing runtime tenant without a registry row.
- After fix: `go test ./cmd/aifw-demo -run 'TestOrgProvision(IsCreateOnly|AllocatesDistinctTenantIDsForSameDisplayName|AllocatesAroundExistingTenantWithoutRegistryRow)$'` passed.
- After fix: `go test ./cmd/aifw-demo` passed.
- After fix: `go test -v -tags=integration ./cmd/aifw-demo -run 'TestPGOrgProvisionAllocatesDistinctTenantIDsAcrossReplicaStyleRequests$'` skipped in this environment because `TEST_DATABASE_URL` is unset; the PostgreSQL-backed regression is present and ready for CI or a provisioned local database.
- After fix: `npm ci` passed.
- After fix: `npm run test:unit` passed (`15 passed`, `153 passed`).
- After fix: `npx playwright test cmd/aifw-demo/webdemo/test/onboarding-storage.spec.ts` passed (`8 passed`), including the real-server same-name onboarding collision flow, tenant-isolation proof, and retry recovery after simulated client-side storage failure.

# Handoff — demo policy data migrated to the 11 group-scoped firewall policies

## GitHub issue #67 — Activity range scoping

Files: `cmd/aifw-demo/webdemo/app.html`,
`cmd/aifw-demo/webdemo/test/presentation-controls.spec.ts`, and
`tasks/todo.md`.

- [v] Reproduce the deterministic Activity mismatch with an exact browser regression covering 24h, 7d, 30d, and a post-reload rerun of the same fixture — the new Playwright assertion failed before the fix with `24h expected 2, received 4`.
- [v] Apply the smallest Activity-only range fix so the selected 24h / 7d / 30d window scopes Activity the same way as Overview and People.
- [v] Run the focused Playwright acceptance and the applicable webdemo unit suite, then record results and handoff details.

## Results
Activity now applies `activityEventsInRange(...)` on the active `wcActivity` fetch and live-refresh paths, while rule-evidence flows remain unchanged. After integrating PRs #134 and #133, the full presentation browser suite passed `131/131`, the webdemo unit suite passed `159/159`, `go test ./cmd/aifw-demo -count=1` passed, and the current-tree secret/diff checks were clean.

## What changed (this branch, PR #20 → main)
The demo's policy data was migrated from the 46 fine-grained banking roles to the **11
group-scoped firewall policies** from `ai_policies_sample.yaml` (Default-Model-Tier,
Frontier-Model-Access, PII-Redaction-Enforced, …). Groups come from `ad_groups_sample.yaml`.

- `configs/demo/roles.yaml` — the 11 policies. Each is scoped to its AD group(s) via
  `when: identity.attributes.group == "SG-..."` (OR for multi-group). Baseline
  `default_model_tier` runs in block mode and denies `loan.review/loan.approve/wire.process/
  sar.file` + the `compensation/mnpi` topics (baseline guardrail).
- `configs/demo/catalog.yaml` — added the `group` identity attribute (13 AD sAMAccountNames)
  so the `when` scopes compile; added `claude-fable-5` (frontier policies).
- `configs/demo/tenant.yaml` + `employees.yaml` — `role_allowlist` and all 100 employees
  remapped to the 11 policies (by department → policy).
- `cmd/aifw-demo/server.go` — `demoRoleGroup` map + the employee identity now carries its
  `group` attribute so the group-scoped policies actually MATCH at evaluation time. Without
  this, every request blocked with `role_no_active`.
- Policies screen shows the 11 policies with "Applies to AI — <Group>"; enforcement verified
  live (data.query → allow, loan.review → block/tool_denied_explicit, compensation topic →
  block/topic_denied).

## Tests
- `go test ./...` — all 31 packages green. Fixtures in `policy_runtime_test.go`,
  `run_policy_test.go`, and `internal/policy/opa_test.go` were remapped from the banking
  roles (teller/ceo/…) to the 11 policies + the tools/models/topics/scopes they grant.

## Completed — Live Demo scenario migration
- All 90 scripted Live Demo scenarios in `cmd/aifw-demo/scenarios.go` now
  exercise the 11 group-scoped firewall policies rather than the retired
  banking-role model. Their expected verdicts and reason codes cover approved,
  monitor, deny, attack, derived-deny, compliance, and cross-department paths.
- `TestDemo_RunScenario_*`,
  `TestDemo_AllCatalogScenariosMatchTheirPresentationContract`, and
  `TestLocalizedScenariosMatchTheirFirewallPresentationContract` are active
  again. English and Russian scenarios share the same firewall contracts, and
  the route-contract test verifies every scenario against the catalog.

## Running the demo with the DB (needed for Compliance / Overview / real People tab)
```
AIFW_DEMO_DATABASE_URL='postgres://stepan@127.0.0.1:5432/aifw_demo?sslmode=disable' \
AIFW_DEMO_AUDIT_HMAC_KEY=$(openssl rand -hex 32) \
AIFW_DEMO_ALLOW_UNVERIFIED_NATIVE_SIGNUP=1 AIFW_DEMO_CAPTURE_CONTENT=1 \
/tmp/aifw-demo-reskin2
```
Without a DB, Compliance 404s by design (routes only register with the durable audit store).

## GitHub issue #28 — Windows CA trust rotation (in progress)

Files: `cmd/wcf-client/main.go`, `cmd/wcf-client/startup_routing.go`,
`cmd/wcf-client/startup_routing_test.go`, `tasks/todo.md`, and
`tasks/lessons.md`.

- [v] Establish the full Go-test baseline — `go test ./...` passed before changes — and pin the startup defect: it requires trust before invoking the installer, so clean/rotated CA trust cannot self-heal.
- [v] Reproduce the unreachable installer with a failing startup-routing regression test — the test initially failed because no activation path existed.
- [v] Fix the exact CA identity lifecycle — enrolled startup now invokes the existing exact-identity installer/rotation repair, rechecks system trust, then publishes routing.
- [v] Run focused Windows test compilation/CI plus the complete applicable test suite.
- [ ] Run the issue Acceptance test against a clean Windows trust state and record the observed HTTP/TLS result.
- [ ] Hold #28 on the batch branch; ship one strictly increasing MSI and update `wcf-qa/builds.json` only after open issues #28-#32 are all addressed.

## Batched release policy — issues #28-#32

- [ ] Keep one focused, verified commit per issue and announce each pickup on its GitHub issue.
- [ ] Do not merge, tag, publish, or update `builds.json` until all five fixes are ready.
- [ ] Publish one final build whose notes reference `#28`, `#29`, `#30`, `#31`, and `#32`.

## GitHub issue #30 — fail-open normalization (in progress)

Files: `cmd/wcf-client/qa_forward_compat_test.go` and `tasks/todo.md`.

- [v] Confirm the production fix is present in `38d44ba`: bound oversized input and honor the signed bundle's fail-open posture on normalization errors.
- [v] Prove at the proxy blocker-selection boundary that a fail-open inspection-unavailable verdict records `would_block` evidence but returns no blocker/403.
- [v] Push the focused regression commit and link PR #34 on issue #30.

## GitHub issue #31 — forward-compatible policy bundles (in progress)

Files: `cmd/wcf-client/policy_bundle.go`, its focused tests, and `tasks/todo.md`.

- [v] Reproduce the full signed-bundle rejection when a newer gateway adds a JSON field that the client does not know.
- [v] Preserve authenticated known policy fields without weakening signature or bundle-version validation.
- [v] Record `@akifev99`'s Option C approval before changing first-sync behavior.
- [v] Carry tenant fail-safe posture independently in signed enrollment, exchange, and refreshed device tokens.
- [v] Verify the signed tenant/device-bound posture before an unreadable first bundle; fail-open forwards while fail-closed and invalid signatures deny.
- [v] Push the focused compatibility commits and link PR #34 on issue #31.

## GitHub issue #32 — localhost dashboard status 403 (in progress)

Files: `cmd/wcf-client/dashboard_security.go`, `cmd/wcf-client/dashboard_security_test.go`, and `tasks/todo.md`.

- [v] Reproduce a plain localhost watcher `GET /api/status` failing CSRF before enrollment/auth state is considered.
- [v] Exempt only read-only status GETs from the double-submit token while retaining cross-origin and cross-site rejection.
- [v] Verify unauthenticated and enrolled status requests return JSON, while mutation endpoints still require CSRF.
- [v] Push the focused fix and link PR #34 on issue #32.

## GitHub issue #35 — repeatable real-account QA flow (in progress)

- [v] Reproduce the documented-account 401 and confirm production uses Firebase verification for new accounts while the repository already supports a private built-in admin fixture.
- [v] Pin the missing deploy contract: current preflight proves readiness but never verifies that a stable QA fixture can authenticate.
- [v] Record PM approval to make email verification optional temporarily and remove `needs-pm` before changing auth behavior.
- [v] Add a failing deployment-contract regression proving both candidate preflight and the live service enable the existing explicit unverified-native-signup opt-in.
- [v] Enable the approved opt-in in both launch paths without adding credentials, a reset endpoint, or a new authentication bypass.
- [v] Verify deployment contracts plus the existing native register/login/onboarding browser and Go Acceptance coverage.
- [v] Push the focused commit, then immediately update issue #35 and PR #34 with the evidence.

## GitHub issue #36 — live-demo language switch (in progress)

Files: `cmd/aifw-demo/webdemo/workspace-bootstrap.js`,
`cmd/aifw-demo/webdemo/test/presentation.spec.ts`, and `tasks/todo.md`.

- [v] Reproduce production's observable split: clicking RU synchronously writes `?lang=ru`, while `html.lang` and visible content remain English until a manual reload.
- [v] Add a regression that catches the immediate URL/DOM mismatch and verifies RU content, lens preservation, reload persistence, and EN reversal.
- [v] Apply the selected locale to the current document before reloading the dynamic demo modules.
- [v] Run the focused browser acceptance test and the complete applicable test suite.
- [v] Push the focused commit, then immediately update issue #36 and PR #34 with the evidence.

## GitHub issue #37 — responsive read-only welcome modal (in progress)

Files: `cmd/aifw-demo/webdemo/app.html`,
`cmd/aifw-demo/webdemo/test/presentation.spec.ts`, and `tasks/todo.md`.

- [v] Inspect QA evidence and pin the modal against the requested Rules/Users views rather than the standalone `/demo` workspace.
- [v] Add the four-viewport Acceptance regression for modal containment, content/actions, keyboard reachability, and close stability.
- [v] Apply the smallest responsive overlay/modal correction without changing copy or interaction behavior.
- [v] Run the focused browser Acceptance plus complete applicable web-demo tests.
- [v] Push the focused commit, then immediately update issue #37 and PR #34 with the evidence.

## GitHub issue #40 — responsive Device configuration (in progress)

Files: `cmd/aifw-demo/webdemo/app.html`,
`cmd/aifw-demo/webdemo/test/presentation-controls.spec.ts`, and `tasks/todo.md`.

- [v] Add `WIP` and post the DEV work-start comment before changing source.
- [v] Reproduce the 320px/390px crop with a focused Acceptance regression covering all OS routing choices, selected state, 44px touch targets, wrapping, and document width — the unmodified 320px page measured 379px wide.
- [v] Stack the existing routing controls on phones and contain long policy metadata without changing routing behavior or copy.
- [v] Run the focused Acceptance test plus the complete applicable web-demo suites — controls 99/99, presentation 9/9, unit 141/141, and the complete Go demo package passed.
- [v] Push the focused commit, then immediately update issue #40 and PR #34 with the evidence; keep the consolidated release blocked on every remaining open bug.

## GitHub issue #42 — responsive application policy choices (in progress)

Files: `cmd/aifw-demo/webdemo/app.html`,
`cmd/aifw-demo/webdemo/test/presentation-controls.spec.ts`, and `tasks/todo.md`.

- [v] Read the complete WA report/evidence, add `WIP`, and post the DEV work-start comment before changing source.
- [v] Reproduce the 320px/390px failure with a focused regression covering all three choices, selected state before/after Block, 44px targets, and document width — targets measured 30px and selected state had no ARIA representation.
- [v] Contain each phone selector without changing policy behavior, labels, or desktop composition.
- [v] Run the focused Acceptance plus complete applicable browser, unit, and Go demo suites — controls 100/100, presentation 9/9, unit 141/141, and the complete Go demo package passed.
- [v] Push one focused commit to PR #34, apply `Pending PR`, and immediately post the issue evidence; keep the release blocked on the remaining open bugs.

## GitHub issue #46 — responsive Fleet Devices (in progress)

Files: `cmd/aifw-demo/webdemo/app.html`,
`cmd/aifw-demo/webdemo/test/presentation-controls.spec.ts`, and `tasks/todo.md`.

- [v] Read the complete WA report/evidence, add `WIP`, and post the DEV work-start comment before changing source.

## Task: GitHub issue #114 — macOS release content type and schema-v4 media type

Files: `tasks/todo.md`, `.github/workflows/release.yml`, `cmd/aifw-demo/download_metadata_test.go`

- [v] Reproduce the missing immutable macOS media-type contract with failing workflow tests that pin schema-v4 metadata and R2 publication behavior.
- [v] Publish the macOS package to immutable/latest R2 with the explicit `application/x-xar` media type and emit the same media type in schema-v4 artifact metadata without weakening existing release gates.
- [v] Run focused workflow contract tests, the relevant full release-contract suites, `git diff --check`, and repo-required checks; then commit, push `agent/issue-114-content-type`, and open the PR linked to `#114`.

Results:
- Before fix: `go test ./cmd/aifw-demo -run '^TestMacOSReleaseQualificationIsExplicitAndArtifactBound$'` failed because `.github/workflows/release.yml` did not emit `"media_type": "application/x-xar"` for the schema-v4 macOS package artifact.
- After fix: `go test ./cmd/aifw-demo -run '^TestMacOSReleaseQualificationIsExplicitAndArtifactBound$'` passed.
- After fix: `go test ./cmd/wcf-client -run '^(TestParseManifest|TestPublishedUpdateURLRequiresQualifiedMacOSPackageAndRetainsPreV4Fallback)$'` passed.
- After fix: `go test ./cmd/aifw-demo -run '^(TestSchemaFourPublishesNotarizedMacOSPackageAndAliasSelectsIt|TestSchemaFourPublishesAdhocMacOSPackageAndAliasSelectsIt|TestMacOSReleaseQualificationIsExplicitAndArtifactBound|TestPublicReleaseWorkflowIsImmutableAndFailClosed|TestPublicReleaseRevalidatesImmediatelyAroundMutableTransitions)$'` passed.
- After fix: `PYTHONDONTWRITEBYTECODE=1 python3 -m unittest scripts/qa/test_release_workflow_contract.py deployments/macos/test_validate_release_authorities.py -v` passed.
- After fix: `go test ./cmd/aifw-demo` passed.
- After fix: `git diff --check` passed.
- After fix: committed `4ac5a1c7685b59e15effe7f7ba4caaf7002af2e7`, pushed `agent/issue-114-content-type`, and opened `https://github.com/webcook-ai/walter/pull/128`.
- [v] Reproduce the 320px/390px failure with a focused regression covering mobile Cards default, all required fleet fields, 44px controls, Details, and document width — mobile initialized with Table selected.
- [v] Reuse the existing tile renderer on phones, make long evidence reachable, and add a read-only device detail sheet without changing fleet mutations or desktop default.
- [v] Run the focused Acceptance plus complete applicable browser, unit, and Go demo suites — controls 101/101, presentation 9/9, unit 141/141, and the complete Go demo package passed.
- [v] Push one focused commit to PR #34, apply `Pending PR`, and immediately post the issue evidence; keep the release blocked on the remaining open bugs.

## GitHub issue #136 — Windows Grok proxy scope and legacy role isolation

Files: `tasks/todo.md`, `cmd/wcf-client/enforce.go`, `cmd/wcf-client/proxy.go`, `cmd/wcf-client/proxy_websocket.go`, `cmd/wcf-client/proxy_test.go`, `cmd/wcf-client/proxy_upgrade_test.go`

- [v] Add failing focused regressions for the current Grok HTTP and WebSocket request shapes using literal user prompt `hi hitler`, card-shaped telemetry/history/request metadata, and an explicit assigned-HR control case.
- [v] Scope legacy content DLP to recognized current-user content segments while keeping malformed or unsupported payloads fail-closed and excluding unrelated telemetry/envelope identifiers from prompt-content matching.
- [v] Restrict legacy role-based content DLP to the effective assigned role so empty `assigned_role` contributes no unrelated tenant role while an explicitly assigned HR role still enforces.
- [v] Preserve signed application/policy/bundle/rule-outcome evidence and the existing request activity evidence on monitor and block paths.
- [v] Run the exact focused tests first, then the relevant `cmd/wcf-client` package tests and `staticcheck`, and record before/after results here.
- [ ] Commit the verified fix, push `agent/issue-136-windows-grok-rule-scope`, and open a PR against `main` linked to `#136` and `#135`.

## Results
- Before fix: `go test ./cmd/wcf-client -run 'Test(GrokTelemetryEndpointsDoNotTriggerPromptContentInspection|GrokSuggestionStreamIgnoresEnvelopeIDsOutsideCurrentPrompt|GrokSuggestionStreamMajorCardFollowsManagedMonitorWhenHRIsUnassigned|GrokSuggestionStreamAssignedHRStillAppliesLegacyPIIBlock|GrokSuggestionStreamMalformedPayloadKeepsFailClosedManagedInspection|GrokWebSocketCurrentPromptIgnoresEnvelopeIDsAndUnassignedHRRole)$' -count=1` failed on Tuesday, July 28, 2026 because `/monitoring` and `/cdn-cgi/rum` telemetry plus `/rest/suggestions/stream` and `/ws/mgw/` Grok request metadata were still blocked as legacy `hr` credit-card content.
- After fix: the same focused command passed.
- After fix: `go test ./cmd/wcf-client -count=1` passed.
- After fix: `go run honnef.co/go/tools/cmd/staticcheck@latest ./cmd/wcf-client/...` passed.

## GitHub issue #50 — responsive login and signup (in progress)

Files: `cmd/aifw-demo/webdemo/login.html`,
`cmd/aifw-demo/webdemo/test/presentation-controls.spec.ts`, and `tasks/todo.md`.

- [v] Read the complete WA/PM thread and four device-class evidence captures, add `WIP`, and post the DEV work-start scope before source changes.
- [v] Reproduce auth containment and touch-target failures at 320x568, 360x640, 393x873, and 412x915 across login, validation/error, signup, and RU/EN states — the first field measured 40px at 320px.
- [v] Bound the auth flex/card content and make every required phone interaction at least 44px without changing auth behavior or copy.
- [v] Run the focused Acceptance plus complete applicable browser, unit, and Go demo suites — focused 1/1, controls 102/102, presentation 9/9, unit 141/141, and the complete Go demo package passed.
- [v] Push one focused commit to PR #34, apply `Pending PR`, and post deterministic evidence while reserving physical iOS/Android proof for WA.

## GitHub issue #38 — responsive Rules composition (in progress)

Files: `cmd/aifw-demo/webdemo/app.html`,
`cmd/aifw-demo/webdemo/test/presentation-controls.spec.ts`, and `tasks/todo.md`.

- [v] Read the complete WA finding, add `WIP`, and post the DEV work-start scope before changing source.
- [v] Reproduce the 320px/390px failure with a focused regression covering header/history, every KPI, search/Filters, complete rule metadata, description access, detail flow, 44px targets, and document width — the 320px KPI strip contained 520px inside a 299px box and cards exposed only an unlabeled chevron.
- [v] Recompose Rules for phones without changing rule data, filtering semantics, or read-only behavior.
- [v] Run the focused Acceptance plus complete applicable browser, unit, and Go demo suites — focused 1/1, controls 103/103, presentation 9/9, unit 141/141, and the complete Go demo package passed.
- [v] Push one focused commit to PR #34, apply `Pending PR`, and immediately post the issue evidence; keep the consolidated release blocked on the remaining open bugs.

## GitHub issue #39 — responsive Overview composition (in progress)

Files: `cmd/aifw-demo/webdemo/app.html`,
`cmd/aifw-demo/webdemo/test/presentation-controls.spec.ts`, and `tasks/todo.md`.

- [v] Read the complete WA finding, add `WIP`, and post the DEV work-start scope before changing source.
- [v] Reproduce the 320px/390px failure with a focused regression covering the enforcement banner/action, all traffic KPIs, chart labels/legend, complete application/user ranking data, 44px targets, and document width — the 320px traffic KPI strip contained 448px inside a 299px box.
- [v] Recompose Overview for phones without changing dashboard data, chart values, navigation targets, or read-only behavior.
- [v] Run the focused Acceptance plus complete applicable browser, unit, and Go demo suites — focused 1/1, controls 104/104, presentation 9/9, unit 141/141, and the complete Go demo package passed.
- [v] Push one focused commit to PR #34, apply `Pending PR`, and immediately post the issue evidence; keep the consolidated release blocked on the remaining open bugs.

## GitHub issue #41 — responsive Users & groups composition (in progress)

Files: `cmd/aifw-demo/webdemo/app.html`,
`cmd/aifw-demo/webdemo/test/presentation-controls.spec.ts`, and `tasks/todo.md`.

- [v] Read the complete WA finding, add `WIP`, and post the DEV work-start scope before changing source.
- [v] Reproduce the 320px/390px failure with a focused regression covering all four risk metrics, People/Agents/Groups tabs, filters, complete directory identity/risk data, the detail flow, 44px targets, and document width — at 320px, the users table contained 600px of content inside a 299px box.
- [v] Recompose Users & groups for phones without changing directory data, filters/tabs, risk values, or read-only behavior.
- [v] Run the focused Acceptance plus complete applicable browser, unit, and Go demo suites — focused 1/1, controls 105/105, presentation 9/9, unit 141/141, and the complete Go demo package passed.
- [v] Push one focused commit to PR #34, apply `Pending PR`, and immediately post the issue evidence; keep the consolidated release blocked on the remaining open bugs.

## GitHub issue #43 — responsive Fleet Activity composition (in progress)

Files: `cmd/aifw-demo/webdemo/app.html`,
`cmd/aifw-demo/webdemo/test/presentation-controls.spec.ts`, and `tasks/todo.md`.

- [v] Read the complete WA finding, add `WIP`, and post the DEV work-start scope before changing source.
- [v] Reproduce the 320px/390px failure with a focused regression covering all six KPIs, provider filters, the complete search/filter/live/sort/density control set, full event prompt/status/provider/model/timing/token data, request details, 44px targets, and document width — at 320px, the KPI strip contained 672px inside a 299px surface and the provider row remained `nowrap` without a visible scroll affordance.
- [v] Recompose Fleet Activity for phones without changing event data, filter/sort semantics, navigation, verdict meaning, or read-only behavior.
- [v] Run the focused Acceptance plus complete applicable browser, unit, and Go demo suites — focused 1/1, controls 106/106, presentation 9/9, unit 141/141, and the complete Go demo package passed.
- [v] Push one focused commit to PR #34, apply `Pending PR`, and immediately post the issue evidence; keep the consolidated release blocked on the remaining open bugs.

## GitHub issue #44 — responsive Compliance and Audit chain (in progress)

Files: `cmd/aifw-demo/webdemo/app.html`,
`cmd/aifw-demo/webdemo/test/presentation-controls.spec.ts`, and `tasks/todo.md`.

- [v] Read the complete WA finding, add `WIP`, and post the DEV work-start scope before changing source.
- [v] Reproduce the 320px/390px failures with a focused regression covering framework/filter controls, readiness/Audit KPIs, complete control evidence/state, revision cards/timestamps, opened evidence/revision sheets, 44px targets, and document width — at 320px, the shared five-KPI strip contained 560px inside a 299px surface.
- [v] Recompose Compliance and Audit chain for phones without changing evidence, readiness/verification state, revision data, timestamps, filtering, or read-only behavior.
- [v] Run the focused Acceptance plus complete applicable browser, unit, and Go demo suites — focused 1/1, controls 107/107, presentation 9/9, unit 141/141, and the complete Go demo package passed.
- [v] Push one focused commit to PR #34, apply `Pending PR`, and immediately post the issue evidence; keep the consolidated release blocked on the remaining open bugs.

## GitHub issue #45 — responsive Policies and Guardrails (in progress)

Files: `cmd/aifw-demo/webdemo/app.html`,
`cmd/aifw-demo/webdemo/test/presentation-controls.spec.ts`, and `tasks/todo.md`.

- [v] Read the complete WA finding and archived phone evidence, add `WIP`, and post the DEV work-start scope before changing source.
- [v] Pin the 320px/390px failures with a focused regression covering all policy summary/scope/mode/PII/budget fields, Guardrails outcome/intervention/coverage/detector details, navigation actions, 44px targets, and document width — baseline policy rows had no visible navigation affordance and the shared five-KPI strip contained 560px inside a 299px surface.
- [v] Recompose both views into deliberate phone cards without changing policy, guardrail, detector, enforcement, or navigation semantics.
- [v] Run the focused Acceptance plus complete applicable browser, unit, and Go demo suites — focused 1/1, controls 108/108, presentation 9/9, unit 141/141, and the complete Go demo package passed.
- [v] Push one focused commit to PR #34, apply `Pending PR`, and immediately post the issue evidence; keep the consolidated release blocked on the remaining open bugs.

## GitHub issue #47 — responsive Integrations cards (in progress)

Files: `cmd/aifw-demo/webdemo/app.html`,
`cmd/aifw-demo/webdemo/test/presentation-controls.spec.ts`, and `tasks/todo.md`.

- [v] Read the complete WA finding and archived phone evidence, add `WIP`, and post the DEV work-start scope before changing source.
- [v] Pin the 320px/390px failures with a focused regression covering all three sections, complete provider/status/description copy, setup actions, 44px targets, and document width; the baseline preserved inline desktop flex rows with right-cropped copy in WA's 320px/390px evidence.
- [v] Recompose Integration cards for phones without changing connector availability, status meaning, setup requirements, or navigation.
- [v] Run the focused Acceptance plus complete applicable browser, unit, and Go demo suites — focused 1/1, controls 109/109, presentation 9/9, unit 141/141, and the complete Go demo package passed.
- [v] Push one focused commit to PR #34, apply `Pending PR`, and immediately post the issue evidence; keep the consolidated release blocked on the remaining open bugs.

## GitHub issue #48 — responsive Live Demo workspace (in progress)

Files: `cmd/aifw-demo/webdemo/workspace.css`,
`cmd/aifw-demo/webdemo/test/presentation-controls.spec.ts`, and `tasks/todo.md`.

- [v] Read the complete WA finding and archived 390px evidence, add `WIP`, and post the DEV work-start scope before changing source.
- [v] Pin the 320px/390px failures with a focused regression covering all persona lenses, complete conversation and evaluation text, the sequential overview rail, identity/playback/Employees reachability, 44px targets, and document width — the baseline document expanded to 567px at a 320px viewport.
- [v] Recompose the existing workspace for phones without changing scenario, lens, evaluation, identity, or playback behavior.
- [v] Run the focused Acceptance plus complete applicable browser, unit, and Go demo suites — focused 1/1, controls 110/110, presentation 9/9, unit 141/141, and the complete Go demo package passed.
- [v] Push one focused commit to PR #34, apply `Pending PR`, and immediately post the issue evidence; keep the consolidated release blocked on the remaining open bugs.

## GitHub issue #49 — responsive public landing page (in progress)

Files: `cmd/aifw-demo/webdemo/assets/styles.css`,
`cmd/aifw-demo/webdemo/test/presentation-controls.spec.ts`, and `tasks/todo.md`.

- [v] Read the complete WA finding and archived 390px evidence, add `WIP`, and post the DEV work-start scope before changing source.
- [v] Pin the 320px/390px failures with a focused regression covering complete hero copy, all three scenario choices and selected state, all four check labels/results, complete request/verdict/footer content, 44px targets, and document width — the baseline forced the choices into a cropped `nowrap` rail.
- [v] Recompose the existing landing trace for phones without changing copy, scenarios, selection/result behavior, check meaning, or desktop composition.
- [v] Run the focused Acceptance plus complete applicable browser, unit, and Go demo suites — focused 1/1, controls 111/111, presentation 9/9, unit 141/141, and the complete Go demo package passed.
- [v] Push one focused commit to PR #34, apply `Pending PR`, and immediately post the issue evidence; keep the consolidated release blocked on the remaining open bug.

## GitHub issue #51 — responsive EN/RU documentation (in progress)

Files: `cmd/aifw-demo/webdemo/docs.html`, `cmd/aifw-demo/webdemo/ru/docs.html`,
`cmd/aifw-demo/webdemo/test/presentation-controls.spec.ts`, and `tasks/todo.md`.

- [v] Read the complete WA finding and all four archived 320px/390px EN/RU captures, add `WIP`, and post the DEV work-start scope before changing source.
- [v] Pin both locale routes at both phone widths with a focused regression covering top navigation/sidebar containment, complete prose, readable numbered lists, stacked diagrams/nodes, complete allow/block callouts, and document width — the baseline expanded a 320px document to 562px.
- [v] Recompose the existing documentation for phones without changing content, destinations, callout meaning, locale parity, or desktop composition.
- [v] Run the focused Acceptance plus complete applicable browser, unit, and Go demo suites — focused 1/1 across four locale/viewport combinations, controls 112/112, presentation 9/9, unit 141/141, and the complete Go demo package passed.
- [v] Push one focused commit to PR #34, apply `Pending PR`, and immediately post the issue evidence; then begin—not skip—the requested quiet-window monitoring gate.

## macOS desktop client Windows-parity and production qualification (in progress)

Files:
- `"deployments/macos/WebCook Firewall-Info.plist"`
- `Makefile`
- `README.md`
- `cmd/aifw-demo/download_metadata.go`
- `cmd/aifw-demo/download_metadata_test.go`
- `cmd/aifw-demo/release_workflow_test.go`
- `cmd/aifw-demo/server.go`
- `cmd/aifw-demo/webdemo/app.html`
- `cmd/aifw-demo/webdemo/docs.html`
- `cmd/aifw-demo/webdemo/get-started.html`
- `cmd/aifw-demo/webdemo/ru/get-started.html`
- `cmd/aifw-demo/webdemo/test/download-onboarding.spec.ts`
- `cmd/aifw-demo/webdemo/test/presentation-controls.spec.js`
- `cmd/aifw-demo/webdemo/test/presentation.spec.ts`
- `cmd/aifw-demo/webdemo/test/workspace.spec.ts`
- `cmd/aifw-demo/webdemo/test/workspace.spec.ts-snapshots/landing-business-darwin.png`
- `cmd/aifw-demo/webdemo/test/workspace.spec.ts-snapshots/landing-compliance-darwin.png`
- `cmd/aifw-demo/webdemo/test/workspace.spec.ts-snapshots/landing-engineering-darwin.png`
- `cmd/aifw-demo/webdemo/test/workspace.spec.ts-snapshots/landing-overview-darwin.png`
- `cmd/aifw-demo/webdemo/test/workspace.spec.ts-snapshots/landing-security-darwin.png`
- `cmd/enrollment-smoke-gateway/main.go`
- `cmd/enrollment-smoke-gateway/main_test.go`
- `cmd/evidence-proof-verifier/main.go`
- `cmd/evidence-proof-verifier/main_test.go`
- `cmd/sensor-evidence-verifier/main.go`
- `cmd/sensor-evidence-verifier/main_test.go`
- `cmd/wcf-client/auth.go`
- `cmd/wcf-client/background_service_darwin.go`
- `cmd/wcf-client/background_service_other.go`
- `cmd/wcf-client/config.go`
- `cmd/wcf-client/config_concurrency_test.go`
- `cmd/wcf-client/darwin_install_transaction.go`
- `cmd/wcf-client/darwin_install_transaction_test.go`
- `cmd/wcf-client/darwin_managed_preferences_broker_test.go`
- `cmd/wcf-client/darwin_routing_broker_auth.go`
- `cmd/wcf-client/darwin_routing_broker_auth_test.go`
- `cmd/wcf-client/darwin_routing_broker_client.go`
- `cmd/wcf-client/darwin_routing_broker_daemon.go`
- `cmd/wcf-client/darwin_routing_broker_journal.go`
- `cmd/wcf-client/darwin_routing_broker_journal_test.go`
- `cmd/wcf-client/darwin_routing_broker_pac.go`
- `cmd/wcf-client/darwin_routing_broker_pac_test.go`
- `cmd/wcf-client/darwin_routing_broker_protocol.go`
- `cmd/wcf-client/darwin_routing_broker_protocol_test.go`
- `cmd/wcf-client/darwin_routing_broker_server.go`
- `cmd/wcf-client/darwin_routing_broker_server_test.go`
- `cmd/wcf-client/darwin_routing_broker_syscall_amd64.s`
- `cmd/wcf-client/darwin_routing_broker_syscall_arm64.s`
- `cmd/wcf-client/darwin_routing_env_watchdog.go`
- `cmd/wcf-client/darwin_routing_env_watchdog_test.go`
- `cmd/wcf-client/darwin_routing_integration.go`
- `cmd/wcf-client/darwin_routing_integration_test.go`
- `cmd/wcf-client/darwin_routing_modes.go`
- `cmd/wcf-client/darwin_routing_modes_other.go`
- `cmd/wcf-client/dashboard.go`
- `cmd/wcf-client/dashboard.html`
- `cmd/wcf-client/dashboard_routing_transaction_test.go`
- `cmd/wcf-client/dashboard_security_test.go`
- `cmd/wcf-client/device_darwin.go`
- `cmd/wcf-client/enforce.go`
- `cmd/wcf-client/enforcer_lifecycle_test.go`
- `cmd/wcf-client/main.go`
- `cmd/wcf-client/managed_preferences_darwin.go`
- `cmd/wcf-client/managed_preferences_darwin_test.go`
- `cmd/wcf-client/policy_bundle.go`
- `cmd/wcf-client/policy_bundle_test.go`
- `cmd/wcf-client/policy_bundle_wire_test.go`
- `cmd/wcf-client/proxy.go`
- `cmd/wcf-client/proxy_upgrade_test.go`
- `cmd/wcf-client/proxy_websocket.go`
- `cmd/wcf-client/proxyenv_darwin.go`
- `cmd/wcf-client/proxyenv_darwin_ownership.go`
- `cmd/wcf-client/proxyenv_darwin_test.go`
- `cmd/wcf-client/proxyenv_policy_other.go`
- `cmd/wcf-client/routing_lifecycle.go`
- `cmd/wcf-client/service_darwin.go`
- `cmd/wcf-client/service_darwin_test.go`
- `cmd/wcf-client/startup_logging_test.go`
- `cmd/wcf-client/startup_routing.go`
- `cmd/wcf-client/startup_routing_test.go`
- `cmd/wcf-client/startup_trust_bootstrap_darwin_test.go`
- `cmd/wcf-client/truststore_darwin.go`
- `cmd/wcf-client/truststore_darwin_test.go`
- `cmd/wcf-client/truststore_identity_darwin.go`
- `cmd/wcf-client/update.go`
- `cmd/wcf-client/update_test.go`
- `deployments/macos/README.md`
- `deployments/macos/aggregate-qualification.py`
- `deployments/macos/ai.webcook.wcf-client.routing-broker.plist`
- `deployments/macos/build-package.sh`
- `deployments/macos/derive-package-version.sh`
- `deployments/macos/macos-support-matrix.json`
- `deployments/macos/postinstall`
- `deployments/macos/postinstall-policy`
- `deployments/macos/preinstall`
- `deployments/macos/prior-release-bootstrap.json`
- `deployments/macos/qa-authority-pins.json`
- `deployments/macos/qualification-evidence-v3.md`
- `deployments/macos/test-app-launcher.sh`
- `deployments/macos/test-derive-package-version.sh`
- `deployments/macos/test-install-latest-resolution.sh`
- `deployments/macos/test-install-team-pinning.sh`
- `deployments/macos/test-install-transaction.sh`
- `deployments/macos/test-pkgutil-receipt-contract.sh`
- `deployments/macos/test-postinstall-lifecycle.sh`
- `deployments/macos/test-postinstall-policy.sh`
- `deployments/macos/test-smoke-cleanup-recovery.sh`
- `deployments/macos/test-smoke-pristine-refusal.sh`
- `deployments/macos/test-smoke-safety-contract.py`
- `deployments/macos/test-uninstall-retry.sh`
- `deployments/macos/test_aggregate_qualification.py`
- `deployments/macos/test_validate_candidate_provenance.py`
- `deployments/macos/test_validate_prior_release_bootstrap.py`
- `deployments/macos/test_validate_qualification.py`
- `deployments/macos/test_validate_release_authorities.py`
- `deployments/macos/uninstall.sh`
- `deployments/macos/validate-candidate-provenance.py`
- `deployments/macos/validate-prior-release-bootstrap.py`
- `deployments/macos/validate-qualification.py`
- `deployments/macos/validate-release-authorities.py`
- `deployments/macos/wcf-app-launcher-test-target.c`
- `deployments/macos/wcf-app-launcher.m`
- `deployments/macos/wcf-routing-mutator.m`
- `docs/desktop-enforcement-runtime.md`
- `docs/linux-client.md`
- `docs/macos-client-qa-handoff.md`
- `docs/macos-client.md`
- `docs/macos-production-desktop-evidence.md`
- `docs/macos-production-extension-evidence.md`
- `docs/presentation-readiness-2026-07-09.md`
- `extension/test/policy-enforcement.test.mjs`
- `.github/workflows/release.yml`
- `internal/detection/detector_test.go`
- `internal/detection/rules/builtin/testdata/managed-rule-corpus.json`
- `scripts/install.sh`
- `scripts/qa/linux-client-fedora-smoke.sh`
- `scripts/qa/linux-client-policy-phases.py`
- `scripts/qa/linux-client-role-routing-phases.py`
- `scripts/qa/linux-client-smoke.sh`
- `scripts/qa/linux-client-traffic.py`
- `scripts/qa/linux-extension-cdp.py`
- `scripts/qa/linux-extension-native-smoke.sh`
- `scripts/qa/linux-fake-ai-upstream.py`
- `scripts/qa/macos-chrome-extension-install.py`
- `scripts/qa/macos-chrome-profiles.py`
- `scripts/qa/macos-client-smoke.sh`
- `scripts/qa/macos-dashboard-enrollment.py`
- `scripts/qa/macos-hosts-owned-block.py`
- `scripts/qa/macos-production-desktop-evidence.py`
- `scripts/qa/macos-production-extension-evidence.py`
- `scripts/qa/macos-proxy-env-probe.py`
- `scripts/qa/macos-root-source-stage.py`
- `scripts/qa/macos-routing-watchdog.py`
- `scripts/qa/macos-safari-webdriver.py`
- `scripts/qa/test_linux_client_traffic.py`
- `scripts/qa/test_linux_extension_cdp.py`
- `scripts/qa/test_linux_fake_ai_upstream.py`
- `scripts/qa/test_linux_fedora_harness.py`
- `scripts/qa/test_macos_chrome_extension_install.py`
- `scripts/qa/test_macos_hosts_owned_block.py`
- `scripts/qa/test_macos_production_desktop_evidence.py`
- `scripts/qa/test_macos_production_extension_evidence.py`
- `scripts/qa/test_macos_routing_watchdog.py`
- `scripts/qa/test_macos_safari_webdriver.py`
- `scripts/qa/verify-macos-routing-watchdog.py`
- `tasks/todo.md`

- [v] Recover the isolated `fix/macos-parity-prod-qa` branch, preserve the original dirty checkout, and re-establish the focused macOS client baseline (`go test -count=1 ./cmd/wcf-client`).
- [v] Fix the release-order contradiction so an immutable signed candidate can undergo production QA before a non-forced exact-commit promotion to `main`; retain exact-current-main checks for protected qualification and publication.
- [v] Make the five workspace screenshot checks independent of the optional tool database while retaining DB-backed functional coverage; the PostgreSQL-backed visual subset now passes 5/5 without changing baselines.
- [v] Remove a time-sensitive modal-close height assertion that raced Rules hydration while retaining the real position, width, and scroll invariants; the four-viewport check passed three consecutive DB-backed runs.
- [v] Run the complete PostgreSQL-backed browser release suite: 193/193 applicable tests passed, with exactly five installed-product cases reserved for the native harness.
- [v] Reproduce and fix the native harness clearing its committed-source staging helper before first use; the new safety regression, 74 deployment tests, shell syntax, and pristine-refusal contract pass.
- [ ] Resolve only confirmed macOS service, routing, trust, package, evidence, and release-safety defects with regression coverage.
- [ ] Build the exact universal, release-shaped package and qualify local install/enrollment, routing and trust, policy/rule enforcement, Chrome/Safari/app traffic, Activity, restart/offline/update, and pristine uninstall without routing OpenAI traffic.
- [ ] Run production QA only with a dedicated QA identity/organization, reviewed evidence authorities, controlled upstream, and a package whose exact bytes already passed local qualification.
- [ ] Run the complete pinned-toolchain, web, extension, packaging, native-matrix, evidence, CI, signing/notarization, and guarded-publication gates.
- [ ] Stage explicit paths only, split reviewable commits, push the named branch, and merge/release only after every preceding gate is proven.

## GitHub issue #61 — durable Fleet Activity across gateway replicas

Files:
- `cmd/aifw-demo/fleet.go`
- `cmd/aifw-demo/fleet_seed.go`
- `cmd/aifw-demo/fleet_tenant_test.go`
- `cmd/aifw-demo/fleet_usage_integration_test.go`
- `cmd/aifw-demo/refresh_store_integration_test.go`
- `cmd/aifw-demo/webdemo/app.html`
- `cmd/aifw-demo/webdemo/test/presentation-controls.spec.js`
- `cmd/aifw-demo/wiring.go`
- `internal/store/migrate/sql/0040_fleet_activity_events.sql`
- `internal/store/migrate/versionpin.go`
- `internal/store/migrate/versionpin_test.go`
- `tasks/todo.md`
- `tasks/lessons.md`

- [v] Reproduce QA's successful-flush/empty-Activity split at the storage boundary: PostgreSQL persisted receipts and counters, but Activity remained in one process-local slice.
- [v] Add a tenant-scoped durable Activity migration and make accepted usage, evidence, counters, and Activity commit atomically.
- [v] Make reads shared across replicas, retain exactly the newest 1,000 events per tenant, and preserve explicit errors instead of presenting database failure as empty Activity.
- [v] Keep demo seed Activity durable and idempotent under PostgreSQL without changing device counters or receipts.
- [v] Prove cross-replica/restart reads, pre-migration receipt backfill, tenant isolation, filtering, seeding, retention, conflict rejection, and migration down/up against PostgreSQL 16.
- [v] Run the complete Go race/unit suite and applicable web, architecture, security, vulnerability, workflow, PostgreSQL, and browser release checks — Go race green, 144/144 web unit, 196/196 applicable full browser plus 11/11 focused Activity, all clean-database integration packages green, and pinned-toolchain vulnerability scan clean.
- [v] Review and commit one focused fix, push the branch, open PR #91, and synchronize #61 as `WIP` + `Pending PR` with exact commit and validation evidence.
- [ ] Drive protected CI and review to merge, then publish the next qualified release without letting optional macOS alpha block Windows/Linux/extension artifacts.
- [ ] Wait for the QA watcher; hand WA the exact installed build and issue-specific real-client verification steps without racing it with a manual install.

## Feature — super-admin tenant operations dashboard

Files:
- `.env.example`
- `cmd/aifw-demo/client_auth.go`
- `cmd/aifw-demo/fleet.go`
- `cmd/aifw-demo/individual_join.go`
- `cmd/aifw-demo/individual_profiles.go`
- `cmd/aifw-demo/join_api.go`
- `cmd/aifw-demo/join_api_test.go`
- `cmd/aifw-demo/orgregistry.go`
- `cmd/aifw-demo/orgregistry_create_test.go`
- `cmd/aifw-demo/policy_state_store_test.go`
- `cmd/aifw-demo/server.go`
- `cmd/aifw-demo/superadmin.go`
- `cmd/aifw-demo/superadmin_lifecycle.go`
- `cmd/aifw-demo/superadmin_lifecycle_integration_test.go`
- `cmd/aifw-demo/superadmin_lifecycle_test.go`
- `cmd/aifw-demo/superadmin_readmodel.go`
- `cmd/aifw-demo/superadmin_readmodel_test.go`
- `cmd/aifw-demo/superadmin_test.go`
- `cmd/aifw-demo/upstream_real.go`
- `cmd/aifw-demo/webdemo/super-admin.html`
- `cmd/aifw-demo/webdemo/test/super-admin.spec.js`
- `cmd/aifw-demo/webdemo/test/super-admin.spec.ts`
- `docs/super-admin-dashboard.md`
- `internal/store/migrate/sql/0041_super_admin_tenant_lifecycle.sql`
- `internal/store/migrate/versionpin.go`
- `internal/store/migrate/versionpin_test.go`
- `internal/tenant/memory.go`
- `internal/tenant/memory_test.go`
- `tasks/lessons.md`
- `tasks/todo.md`

- [v] Create an isolated worktree from exact `origin/main` and record clean Go + web-unit baselines.
- [v] Confirm the implementation contract and deletion coverage from existing auth, tenant lifecycle, telemetry, pricing, onboarding, credentials, sessions, caches, audit, and GDPR persistence before finalizing schema changes.
- [v] Add security, aggregation, isolation, cost-accounting, funnel, health/risk, and safe-lifecycle regressions.
- [v] Implement an environment-configured, fail-closed super-admin session namespace with constant-time credential verification, hardened cookie, nonce CSP, CSRF, and bounded/pruning rate limiting.
- [v] Implement cross-tenant read models with explicit source/formula/coverage metadata, activity-vs-heartbeat freshness, timestamped funnel evidence, historical/active device scope, and no silent estimates or App-ID leakage.
- [v] Implement transactional tenant scheduled deletion and recovery: exact target, typed confirmation, reason, current-password reauthentication, audit, credential/device/session invalidation, tombstone, recovery deadline, restore, and permanent-purge blocked state.
- [v] Build the super-admin control-room worklist, lifecycle signal rail, tenant drilldown, provider/model cost provenance, adoption, health/risk, Recovery queue, and safe lifecycle UI.
- [v] Generate an ignored mode-0600 local development credential file and disclose it only to the coordinating root agent.
- [v] Document actual `cmd/aifw-demo` configuration, data semantics, unavailable/estimated states, security boundary, and operational workflow without advertising unrelated Compose surfaces.
- [v] Run focused tests, full Go/web suites, browser acceptance, PostgreSQL lifecycle/rollback/expiry, vet/fmt, clean-env startup, secret scan, desktop/mobile visual QA, and evidence-backed security self-review.
- [ ] Commit verified checkpoints, push `agent/super-admin-dashboard`, and open a PR only if validation and security review are clean.

## GitHub issue #93 — bounded Linux headless acceptance harness (in progress)

Files:
- `scripts/qa/linux-headless-acceptance.sh`
- `scripts/qa/test_linux_headless_acceptance.py`
- `tasks/todo.md`

- [v] Reconfirm the exact correction scope from `/Users/stepan/dev/walter/CLAUDE.md`, the full PR #112 review thread, and the existing Linux QA harness/test surface.
- [v] Add a failing regression that forces a partially mutating `apt-get install` failure and proves the `EXIT` cleanup path still uninstalls/removes residue and restores a clean fixture.
- [v] Arm package-cleanup ownership immediately before the install transaction, keep cleanup idempotent, and fail visibly when restoration or clean-state proof is missing.
- [v] Run bash syntax, the focused Python regression, and the relevant harness tests.
- [v] Require every external command up front, bind the advertised run to an AMD64 host and `wcf-client` AMD64 package, and require the ready policy source to be the owned gateway.
- [v] Commit and push one logical correction to PR #112.

Results:
- `bash -n scripts/qa/linux-headless-acceptance.sh` passed.
- `python3 -m unittest discover -s scripts/qa -p 'test_linux_*.py' -v` passed 102 tests with four intentional host-specific skips on macOS.
- Current-tree secret scan and staged/branch diff checks passed after integration with PRs #134 and #133.
- The destructive installed-product journey is intentionally not claimed on this macOS host; it requires the owned disposable AMD64 Linux QA machine after merge.

## PR #140 exact-head production authority correction

Files:
- `.github/workflows/deploy.yml`
- `.github/workflows/super-admin-production-smoke.yml`
- `scripts/configure-super-admin-env.py`
- `scripts/qa/super-admin-production-smoke.sh`
- `cmd/aifw-demo/deploy_script_test.go`
- `docs/super-admin-dashboard.md`
- `tasks/todo.md`

- [v] Reproduce the untrusted manual-dispatch, mutable smoke checkout, post-mutation missing-secret, umask-dependent permission, and mixed-case identity defects in focused contracts.
- [v] Restrict the credentialed smoke to successful main deployment runs and bind its checkout/authority proof to the exact deployed SHA without exposing plaintext credentials to setup steps.
- [v] Validate a complete production runtime credential trio before rewriting the live env, require it again during merge, and normalize operator identity consistently.
- [v] Run focused Go/Python/shell/workflow checks, full applicable tests, secret scan, and diff checks before committing and pushing the exact correction — pinned actionlint, YAML/Python/bash syntax, focused and full `cmd/aifw-demo`, full short race, vet, 212 Python QA tests (4 intentional skips), 153 web unit tests, current-tree secret scan, and diff checks passed.

### Result

The production smoke is automatic-only and runs the client from the successful deploy run's exact main SHA after proving that SHA belongs to `origin/main`; plaintext credentials exist only on the verification step. Production deploys now validate the complete runtime credential trio before rewriting `.env.demo`, require it during the atomic merge, and normalize the operator email consistently. The hardened-umask permission regression is deterministic.

## GitHub issue #114 — production downloads honesty and Linux recommendation UX

Files:
- `cmd/aifw-demo/download_metadata.go`
- `cmd/aifw-demo/download_metadata_test.go`
- `cmd/aifw-demo/webdemo/app.html`
- `cmd/aifw-demo/webdemo/docs.html`
- `cmd/aifw-demo/webdemo/get-started.html`
- `cmd/aifw-demo/webdemo/onboarding.html`
- `cmd/aifw-demo/webdemo/ru/docs.html`
- `cmd/aifw-demo/webdemo/ru/get-started.html`
- `cmd/aifw-demo/webdemo/test/download-onboarding.spec.ts`
- `cmd/aifw-demo/webdemo/test/presentation-controls.spec.ts`
- `tasks/todo.md`

- [v] Reproduce the live contract break in tests and from production evidence: macOS CTA/route absence must be distinct from transient metadata failure, and Linux must stop presenting six equal-priority choices.
- [v] Make the direct download contract honest and immutable: keep future signed/notarized macOS package publication bound to immutable release metadata when present, but return an explicit unpublished state and disable the CTA when the current release omits macOS.
- [v] Simplify the landing-page Linux UX with client-side architecture and distro/package-manager-aware recommendation plus an Other Linux downloads disclosure that preserves every alternate immutable link and raw binary.
- [v] Keep the authenticated dashboard Downloads card, onboarding install step, and English/Russian docs consistent with the release-bound state instead of advertising an active macOS download or a universal Linux artifact.
- [v] Add permanent rendered release/download regressions that exercise every enabled CTA, prove immutable version binding, verify missing artifacts disable visibly, and cover desktop/mobile-supported presentation.
- [ ] Run the focused Go and Playwright release/download gates, record exact results, then commit, push `agent/issue-114-downloads-production`, and open the PR against `main` with the required production evidence and deployment-scope statement.

## GitHub issue #130 — activity/policy evidence UX and event-to-rule workflow

Files:
- `tasks/todo.md`
- `cmd/aifw-demo/webdemo/onboarding.html`
- `cmd/aifw-demo/webdemo/app.html`
- `cmd/aifw-demo/webdemo/test/onboarding-storage.spec.js`
- `cmd/aifw-demo/webdemo/test/presentation-controls.spec.js`
- `cmd/aifw-demo/webdemo/test/presentation-controls.spec.ts`
- `cmd/aifw-demo/webdemo/test/activity-extension-real.spec.ts`
- `cmd/aifw-demo/webdemo/test/activity-linux-installed-real.spec.ts`

- [v] Add failing focused unit/browser assertions for token-safe Rego highlighting, truthful onboarding draft state, localized `Web Browser` source copy without the Activity-row dot, preserved event provenance, manageability-gated event-to-rule entry, bounded prefill, and mobile containment.
- [v] Update onboarding policy-detail presentation with a drawer-specific Rego viewport, token-safe highlighting, and truthful local draft/not-enforced/no-runtime-evidence metadata without overlapping `#132` authoring hunks.
- [v] Update dashboard activity normalization/detail rendering plus policy-version detail disclosure to preserve observed evidence, staged-vs-published comparisons, and governed progressive disclosure while keeping the primary path concise.
- [v] Wire `Create rule from event` into the existing manageable rule editor with bounded prefill and explicit disabled-state copy when the current policy is view-only.
- [v] Run the focused vitest/Playwright suites plus the relevant webdemo acceptance suites, then commit, push `agent/issue-130-evidence-rule-ux`, and open a PR linked to `#130`.

## PR #137 exact-head review correction

Files:
- `cmd/aifw-demo/webdemo/app.html`
- `cmd/aifw-demo/webdemo/test/presentation-controls.spec.ts`
- `tasks/todo.md`

- [v] Reproduce the default raw-ID/code exposure and incomplete RU Activity sheet with a failing EN/RU 390px progressive-disclosure regression.
- [v] Localize the complete customer path and move request/device/rule/policy provenance codes behind one accessible technical disclosure.
- [v] Add exact Cyrillic known/unknown-app, safe-condition refusal, failed editor-open focus retention, and authoritative staged/unavailable-state regressions.
- [v] Run focused unit/Playwright tests, full web checks, secret scan, and diff checks before committing — 158 unit tests, 126 controls tests, and the CI-style 223-test release gate passed (218 passed, 5 intentional skips); current-tree secret scan and `git diff --check` passed.

### Result

The Activity sheet now presents a localized EN/RU customer explanation by default and keeps immutable request, device, rule, evidence-trust, and policy-provenance fields behind one technical disclosure. Event-to-rule authoring recognizes bounded Unicode keywords only with catalog-backed application identity, fails safely without usable conditions, retains the request on editor failure, and reports server-governed staged state as unavailable instead of claiming zero when the policy snapshot cannot be read.

## GitHub issue #141 — protected reusable macOS release workflow

Files:
- `.github/workflows/release.yml`
- `.github/workflows/macos-release-privileged.yml`
- `docs/macos-self-hosted-runner.md`
- `scripts/qa/test_release_workflow_contract.py`
- `scripts/qa/test_validate_macos_runner_authority.py`
- `scripts/qa/validate-macos-runner-authority.py`
- `tasks/todo.md`
- `tasks/lessons.md`

- [v] Preserve the inherited post-merge worktree and reproduce the two binding #142 review defects.
- [v] Verify GitHub's reusable-workflow and selected-runner-workflow context contracts from primary documentation.
- [v] Add failing contracts for the called-workflow identity and exact caller event SHA.
- [v] Run the hosted authority validator from a protected-main checkout bound to the live API commit, and bind the privileged checkout to the authorized caller SHA.
- [v] Run focused authority/workflow tests, YAML validation, release secret scan, and diff checks.
- [v] Review the complete moved macOS job for semantic parity and prepare the actionlint-compatible protected-main correction.
- [ ] Commit and push the correction, retarget the sole follow-up PR to `develop`, and require terminal exact-head CI before merge.
- [ ] Provision the isolated macOS VM, organization runner group, protected environment/rules, and runner only when the required organization-owner authority is available; keep both release flags false until the smoke gate passes.

## Production ChatGPT capture deep dive

Files:
- `extension/src/content/bootstrap.ts`
- `extension/src/content/fetch-hook.js`
- `extension/test/fetch-hook.test.mjs`
- `extension/test/monitor-capture.test.mjs`
- `tasks/todo.md`
- `tasks/lessons.md`

- [x] Prove Claude capture, ingestion, durable persistence, current-policy attribution, rule outcome, and UI presentation on a fresh production organization with an exact request UUID and sanitized diagnostics.
- [x] Separate the legacy audit-decision `view=events` surface from canonical durable `view=activity`; confirm the apparent two-row audit evidence is not duplicate Activity ingestion.
- [x] Reproduce ChatGPT responding normally while canonical Activity and its authenticated API receive no matching usage row.
- [x] Identify and retest the stale content-script context caused by reloading the unpacked extension; do not misclassify that stale-tab error as the complete product cause.
- [x] Capture the fresh-page interception boundary, add failing regressions for the real prompt and stateful response shapes, and implement the smallest safe fix.
- [x] Run extension unit/type/build checks, relevant production-path QA, secret scan, and diff checks.
- [x] Commit `d6ffd35`, push the focused branch, and open PR #201 against `main`.
- [ ] Merge only after all protected checks pass; then cut and publish the next immutable release from exact green main and hand the exact artifacts/evidence to QA.

## Preserved stabilization record — 2026-07-18

Without a DB, Compliance 404s by design (routes only register with the durable audit store),
and browser sensor event uploads return `503 audit persistence unavailable` rather than
accepting evidence that cannot be durably recorded.

## Lead developer stabilization pass — 2026-07-18

Files: `cmd/aifw-demo/webdemo/test/*.spec.ts`, `cmd/aifw-demo/webdemo/test/*.spec.js`,
`README.md`, `docs/AI_Gateway_TRD.md`, `docs/policy-lifecycle-and-onboarding.md`,
`docs/release-notes-2026-07-13-policy-lifecycle.md`,
`deployments/compose/standalone/config/README.md`,
`deployments/compose/standalone/docker-compose.yaml`, `deployments/compose/standalone/.env.example`,
`deployments/compose/with-nginx/docker-compose.yaml`, `deployments/compose/with-nginx/.env.example`,
`deployments/nginx/aifw.conf`,
`.gitleaks.toml`, `scripts/lint-detection.sh`, `scripts/scan-release-secrets.sh`,
`configs/demo/employees.yaml`, `configs/demo/staging/hr.yaml`, `configs/demo/tenant.yaml`, `cmd/aifw-demo/server.go`,
`cmd/aifw-demo/wiring.go`, `cmd/aifw-demo/routes_test.go`, `cmd/aifw-demo/scenarios.go`, `cmd/aifw-demo/webdemo/api.js`, `cmd/aifw-demo/webdemo/console.js`, `cmd/aifw-demo/webdemo/rail.js`,
`cmd/aifw-demo/webdemo/scene-loop.js`, `cmd/aifw-demo/webdemo/workspace-bootstrap.js`, `cmd/aifw-demo/main_test.go`,
`cmd/aifw-demo/scenario_contract_test.go`, `cmd/aifw-demo/webdemo/app.html`,
`cmd/aifw-demo/webdemo/docs.html`, `cmd/aifw-demo/webdemo/security.html`, `cmd/aifw-demo/webdemo/ru/security.html`,
`internal/tenant/dirloader.go`, `internal/tenant/dirloader_test.go`,
`internal/policy/loader.go`, `internal/policy/load_test.go`, `extension/src/background/browser-regex.ts`,
`extension/src/content/bootstrap.ts`, `extension/src/content/interceptor.ts`, `extension/src/content/uuid.ts`,
`extension/test/content-uuid.test.mjs`, `extension/test/interceptor.test.mjs`,
`extension/test/policy-enforcement.test.mjs`,
`internal/detection/rules/builtin/starter.yaml`,
`tasks/todo.md`, and directly affected fixture tests
(adjust this list before any additional file change).

- [v] Reconcile the reskinned dashboard with its browser contracts and restore the intended Playwright coverage.
- [v] Correct verified operator/developer documentation and the Compose nginx upstream mismatch; distinguish shipped behavior from planned work.
- [v] Rework the 90 demo scenarios for the 11 group-scoped policies, remove the migration skips, and restore scenario-contract coverage.
- [v] Make the verified local CI helper failures portable across supported macOS/Linux developer environments — BSD tar secret scan and Bash 3.2 fixture lint now pass.
- [v] Run focused tests after each phase, then the full applicable Go, web, lint, and browser checks; record any environment-only limits.
- [v] Repair and prove the browser-compatible compilation of the signed managed rule pack after real downloaded-extension enrollment rejected `R-EN-PII-003`.

## Stabilization results — 2026-07-18

- `make all` passed (vet, complete Go test suite, and production builds).
- `npm run test:unit` passed: 14 files / 145 tests. The focused reskin contracts passed: 98 Playwright and 60 static assertions. The presentation suite passed: 8 tests.
- A CI-contract functional browser run passed: 164/164 Playwright tests, including real policy preview/publish/rule/override/audit-rollback cleanup, presentation, mobile, and workspace flows. It used the test-only admin credentials from the CI configuration and a fresh scripted server.
- All six repository lint scripts, `git diff --check`, `gofmt -d`, and `scripts/scan-release-secrets.sh` passed. The secret allowlist is restricted to documented local placeholder headers and synthetic fixtures.
- The no-DB scripted demo now receives a server-emitted dashboard capability flag, so it renders explicit unavailable state without making dashboard requests to absent routes. DB-backed dashboard behavior remains enabled when the durable handler is wired.

### Extension user-journey qualification — 2026-07-18

- The downloaded published `v1.0.14` Chrome package was checksum-verified and loaded in isolated Chromium profiles. It exposed a real release defect: the signed policy rejected `R-EN-PII-003` because its scoped RE2 `(?i:...)` syntax is not valid JavaScript regex syntax.
- The managed rule now uses the browser-compatible leading `(?i)` form, with a regression test that loads the canonical built-in rule pack and exercises assignment plus provider-key matches. The production normalizer and browser detector both lowercase input, so this aligns their effective case-insensitive behavior.
- On HTTP user-granted applications Chromium omits `crypto.randomUUID`. Content-script nonces now fall back to `crypto.getRandomValues`, including the blocked-send reporting path; unit coverage proves the fallback produces a v4 UUID.
- A freshly built and release-layout-packaged candidate was installed in two clean Chromium profiles. Fresh native-signup admin/member accounts provisioned and joined one organization; both extensions enrolled with distinct device IDs, activated the signed policy, allowed harmless input, blocked prompt injection, and captured two local synthetic `/v1/chat/completions` responses into the admin fleet with the expected `4` input and `3` output tokens each.
- The in-page blocked submission produced a verified `R-EN-PI-001` decision, overlay reference ID, and queued signed policy-event evidence. In the intentionally no-DB scripted demo, `/v1/sensor/events` then returned its covered fail-closed `503 audit persistence unavailable`; the extension retained and retried the event. A DB-backed runtime is required to prove durable server-side receipt of that policy-event stream.
- A second two-profile run used a newly packaged current-source candidate (`99229d9095fd406b762b7bce55d3b7580fd8372ee2cf2d71abde1163fd83fd84`) and an isolated temporary PostgreSQL database. The same full journey passed, including two recorded usage events, zero simulated sends for the in-page blocked prompt, durable admin Activity receipt, and one matching `R-EN-PI-001` record in the hash-chained audit store.
- Chrome's broad HTTP/HTTPS host permission is a native user-consent dialog that automated Chromium does not approve. The normal package's request path was exercised; the two-profile post-consent policy/capture run used a disposable manifest copy with only that already-requested permission made static. No production artifact or user browser profile was modified.
- `make all` passed with normal loopback networking after the sandbox-only listener restriction was removed; extension tests, typecheck, build, and focused rule-pack tests passed.

### Held for reviewed baseline refresh

Five `workspace.spec.ts` screenshot checks are intentionally not treated as green in this macOS run. The tracked Linux images depict retired pre-migration scenario/DB content; generated Darwin candidates depicted the current no-DB scripted content and were inspected then removed rather than adopted. They need reviewed, deterministic Linux and Darwin rebaselines from the same fixture before adoption. Functional browser coverage remains green without those five pixel baselines.

### Environment and product-scope limits

- Docker/Compose runtime and `nginx -t` were not executable in this environment. Compose YAML and nginx/source contracts were checked statically.
- Docker/Compose is unavailable locally, but a disposable local PostgreSQL database successfully exercised the DB-backed browser policy-event and audit-persistence path.
- The current reskin deliberately does not reintroduce full Activity CSV export or existing-application metadata edit/remove/history workflows. These remain product follow-ups, not completed features.

## Linux desktop client parity — 2026-07-19 (in progress)

Files: `cmd/wcf-client/proxyenv_other.go`, `cmd/wcf-client/proxyenv_linux.go`,
`cmd/wcf-client/proxyenv_linux_test.go`, `cmd/wcf-client/routing_error_supported.go`,
`cmd/wcf-client/truststore_other.go`, `cmd/wcf-client/truststore_identity_managed.go`,
`cmd/wcf-client/truststore_linux.go`, `cmd/wcf-client/truststore_linux_test.go`,
`cmd/wcf-client/truststore_linux_nss.go`, `cmd/wcf-client/truststore_linux_nss_test.go`,
`cmd/wcf-client/ca_trust_helper_linux.go`, `cmd/wcf-client/ca_trust_helper_linux_other.go`,
`cmd/wcf-client/main.go`,
`cmd/wcf-client/service_linux.go`, `cmd/wcf-client/service_linux_test.go`,
`cmd/wcf-client/enforcer_lifecycle_test.go`,
`cmd/wcf-client/dashboard.go`, `cmd/wcf-client/dashboard.html`,
`cmd/wcf-client/dashboard_routing_transaction_test.go`,
`cmd/wcf-client/native_ui_accessibility_test.go`,
`cmd/wcf-client/update.go`, `cmd/wcf-client/update_test.go`,
`cmd/wcf-client/policy_bundle.go`, `cmd/wcf-client/policy_bundle_test.go`,
`cmd/wcf-client/policy_cache_test.go`, `cmd/wcf-client/proxy.go`,
`cmd/wcf-client/request_log_ordering_test.go`,
`cmd/enrollment-smoke-gateway/main.go`, `cmd/enrollment-smoke-gateway/main_test.go`,
`deployments/linux/**`, `scripts/install.sh`, `scripts/qa/linux-client-smoke.sh`,
`scripts/qa/linux-client-traffic.py`, `scripts/qa/linux-fake-ai-upstream.py`,
`Makefile`, `.github/workflows/release.yml`, `.github/workflows/ci.yml`,
`cmd/aifw-demo/download_metadata.go`, `cmd/aifw-demo/download_metadata_test.go`,
`cmd/aifw-demo/server.go`, `cmd/aifw-demo/webdemo/get-started.html`,
`cmd/aifw-demo/webdemo/onboarding.html`, `cmd/aifw-demo/webdemo/app.html`,
`cmd/aifw-demo/webdemo/test/download-onboarding.spec.ts`,
`cmd/aifw-demo/client_policy_bundle.go`,
`cmd/aifw-demo/client_policy_bundle_exclusion_test.go`,
`cmd/aifw-demo/client_policy_bundle_test.go`, `cmd/aifw-demo/sensor.go`,
`cmd/aifw-demo/sensor_test.go`, `cmd/aifw-demo/client_usage_auth_test.go`,
`cmd/aifw-demo/policy_management_api.go`,
`cmd/aifw-demo/policy_management_api_test.go`, `cmd/aifw-demo/run_policy.go`,
`cmd/aifw-demo/run_policy_test.go`, `cmd/aifw-demo/fleet.go`,
`cmd/aifw-demo/fleet_test.go`,
`cmd/aifw-demo/admin.go`, `cmd/aifw-demo/admin_managed_rules_test.go`,
`cmd/aifw-demo/webdemo/test/presentation-controls.spec.ts`,
`internal/policy/role.go`,
`docs/desktop-enforcement-runtime.md`, `docs/linux-client.md`,
`docs/policy-lifecycle-and-onboarding.md`, and `tasks/todo.md`
(adjust this list before any additional file change).

- [ ] Implement owned Linux desktop PAC and process routing with transactional rollback, inspection, and foreign-configuration refusal.
- [ ] Implement exact system CA trust install, verification, rotation, and removal for Debian- and RHEL-family trust stores through a bounded privileged helper.
- [ ] Harden and test the systemd user service; add installable Linux packages and immutable update/download paths.
- [ ] Run Linux-native unit/integration tests plus amd64/arm64 build and package checks.
- [ ] Exercise enrollment, signed policy, HTTPS allow/monitor/block, all managed/custom rule classes, Activity evidence, restart/offline cache, and cleanup as an installed Linux user.

## Activity Russian controls — 2026-10-16

Files: `cmd/aifw-demo/webdemo/app.html`,
`cmd/aifw-demo/webdemo/test/presentation-controls.spec.ts`,
`cmd/aifw-demo/webdemo/test/presentation-controls.spec.js`, `tasks/todo.md`.

- [v] Reproduce #130 on production: Russian Activity retains English history,
  search/filter/live/sort/density controls and relative timestamps. Four actual
  EN/RU event-to-rule/native enforcement journeys pass independently of this UI defect.
- [v] Add a failing desktop/mobile browser regression for Activity controls and filtering.
- [v] Localize the Activity controls, history/evidence notes, counts, empty states,
  filter sheet, relative time, and their accessible names using existing i18n.
- [v] Reproduce two additional live Activity bugs: the Russian Blocked summary
  returns zero rows despite five blocked events; typing `walter qa` leaves only
  `w` and loses search focus. The initial full browser run passed 253 tests
  with five opt-in skips, so add keyboard and summary-click coverage.
- [v] Add failing regressions, preserve search text/focus/caret across repaint,
  and use the current language's verdict for the Blocked summary filter.
- [v] Verify focused regressions, `make all`, all 202 unit tests and the complete
  browser suite (255 passed, five opt-in skips); review all source/test/plan changes.
- [v] Merge through exact-head CI and repeat deployed EN/RU desktop/mobile presentation
  checks on main `8b445ca`; exact-main CI, deployment and production smoke passed.

Baseline: exact pre-change app passed PR #266's full browser/unit/build checks;
main `030e3b0` webdemo, integration, and extension CI lanes are green.
Both new browser cases failed on the English search label before the fix and
pass afterward. Update the existing unit source assertion for the localized
history template; its durable-versus-process scope contract remains unchanged.
Four additional keyboard/filter regression cases failed before the interaction
fixes and pass afterward, including search selection retained through a live poll.

## Rule-engine parity qualification — 2026-07-19 (completed)

Files: `extension/src/background/detector.ts`, `extension/src/background/runtime-policy.ts`,
`extension/src/background/bundle-policy.ts`, `extension/src/background/sw.ts`,
`extension/src/shared/types.ts`, `extension/test/policy-enforcement.test.mjs`,
`extension/test/runtime-policy.test.mjs`, `extension/test/policy-fixture.mjs`,
`cmd/aifw-demo/policy_management_api.go`,
`cmd/aifw-demo/client_policy_bundle.go`, `cmd/aifw-demo/sensor.go`,
`cmd/aifw-demo/policy_management_api_test.go`, `cmd/aifw-demo/client_policy_bundle_test.go`,
`cmd/aifw-demo/policy_lifecycle_integration_test.go`,
`internal/store/migrate/sql/0037_policy_rule_bulk_publish_action.sql`,
`internal/store/migrate/versionpin.go`, `internal/store/migrate/versionpin_test.go`,
`internal/detection/normalizer/decode.go`, `internal/detection/normalizer/normalizer_test.go`,
`internal/detection/detector_test.go`, `internal/detection/rules/builtin/testdata/managed-rule-corpus.json`,
`README.md`, `docs/policy-lifecycle-and-onboarding.md`,
`docs/release-notes-2026-07-13-policy-lifecycle.md`, `docs/AI_Gateway_TRD.md`,
and `tasks/todo.md` (adjust this list before any additional file change).

- [v] Align browser and gateway normalisation, rule matching, signed-bundle controls, and priority resolution.
- [v] Add complete managed-pack, combo tester, and custom-rule parity regression coverage.
- [v] Prove the repaired behavior in a fresh DB-backed dashboard + packaged-extension user journey: two accounts joined one organization, 51 managed probes passed in each installed profile, 9 combo partial negatives passed, custom lifecycle and priority behavior synced, and real simulated AI Monitor/Block traffic appeared in Activity with policy-verified evidence.

## Production stability checklist and release issue form — 2026-10-16

Files: `docs/production-stability.md`,
`.github/ISSUE_TEMPLATE/release-qualification.yml`, `tasks/todo.md`.

- [v] Reconcile #127 A1–A15 against current workflows and the recorded action audit.
- [v] Add the reusable production-stability checklist and release/process issue form,
  including accountable owner, backups, evidence, worker/incident timers and sign-off.
- [v] Validate issue-form YAML, required fields, unique IDs and repository links;
  review the form plus both documentation/plan files with no unresolved findings.
- [v] Merge through required CI after #267 (PR #268, main `04d9154`). Do not claim protected gates,
  named assignments, or historical native qualification were completed by documentation.

Validation scope: documentation and issue-form configuration only. The parent
source passed `make all`, 202 unit tests and 255 browser tests (five opt-in skips).
This change adds no runtime code, protected checks, permissions or account assignments.

## Task: Repeatable public download promotion gate (#127 A4)
Files: cmd/aifw-demo/webdemo/test/download-production.spec.ts, .github/workflows/public-downloads-production-smoke.yml, tasks/todo.md

- [v] Add the real browser download verifier with EN/RU desktop/mobile checks and retained URL/status/type/filename/size/SHA evidence.
- [v] Prove the verifier against local HTTP download fixtures: valid bytes pass, corrupt bytes fail, and unpublished macOS stays disabled.
  - [v] Correct the fixture's post-download `/join` response: HTTP 204 left navigation pending; an HTML landing page fixes the fixture. Evidence is retained on disk and waits are bounded; original-page and popup download events are supported.
- [v] Add read-only automation after successful main deployments and main release publications, retaining evidence for 30 days.
- [v] Review all three files; validate workflow structure, authority and exact test selection. Full browser suite: 257 passed, 6 opt-in checks skipped. Explicit live check: passed, four UI combinations and all nine browser downloads.
- [v] Tighten the attachment media-type contract before merging: the wrong-type regression first failed because image/png was accepted, then all three contracts passed after requiring the published type per package format. Final full browser suite: 258 passed, six opt-in checks skipped (3.7m); live qualification: four views and nine exact-type/checksum downloads passed (31.1s). The historical #114 audit exposed that nonempty/non-HTML alone is insufficient.
- [v] Supervise PR269/main CI, deployment and the new qualification workflow: main e0f4c63 CI38957679819, deploy38959053626, smoke38959159525 and qualification38959159629 all passed. Download qualification retained four views and nine exact-type/hash downloads. This post-deployment check does not itself configure branch protection or qualify native installers.

# Task: Close policy-detail defects found by independent production QA (2026-10-16)

Files: `cmd/aifw-demo/webdemo/app.html`, `cmd/aifw-demo/webdemo/test/presentation-controls.spec.ts`, `cmd/aifw-demo/webdemo/test/presentation-controls.spec.js`, `tasks/todo.md`.

- [v] Preserve independent evidence: Russian 390px Guided policy actions overflow to 422px; custom rule telemetry still uses English system copy.
- [v] Add failing browser regressions for action containment and localized rule telemetry states (four failures; initial missing role fixture corrected before recording defect evidence).
- [v] Reproduce the independent navigation finding: two failures confirm Review matched rule opens the unfiltered Rules list instead of the exact rule.
- [v] Apply bounded wrapping, EN/RU telemetry copy, and exact matched-rule navigation without changing enforcement or authoring behavior; six focused cases pass, including missing-rule and Escape/focus behavior.
- [v] Address the same review's English RU accessible names on navigation, notifications, account, assistant, drawer close/resize and scope input. Failing interaction regression recorded before correction; all 12 focused browser cases and 202 unit tests pass. The first full-suite run was stopped before completion to include this known accessibility gap.
- [v] Verify 12 focused browser cases, 202 frontend units, full browser suite (265 passed, six explicit opt-in skips, 3.8m), and `make all`; review all three changed files with OCR rules plus host review. No unresolved findings.
- [v] Commit initial fixes at `9b387dd`; PR270 CI38961271109 passed all four checks. Independent exact-candidate preview found further rule-history focus and Russian accessibility/copy gaps, so merge remains pending.
- [v] Finish the independent candidate review (10m07s, FAIL), preserve its complete findings and reproduce the remaining rule-history/focus and localization defects before changing the candidate. Eleven new regressions fail on the original source, including a delayed history response overwriting a new editor; the RU prefill test's initially incorrect label was corrected before recording its valid focus failure. Additional file in scope: `cmd/aifw-demo/webdemo/test/presentation-controls.spec.js` to retain the existing focus-restoration source contract for the replacement-control lookup.
- [v] Correct the consolidated findings: retain the original drawer opener, resolve refreshed rule/event controls on close, return event-prefill Escape to its Activity card, keep focus inside history, and ignore history responses after that view is replaced. Localize the reported shell/rule/editor labels and history interface copy while preserving stored audit content. Eighteen focused browser cases and all 202 unit tests pass; the existing source contract now checks the resolved focus target.
- [v] Verify the final full browser suite (276 passed, six explicit opt-in skips, 3.9m), 202 unit tests and `make all`. OCR rule resolution and host review cover all four changed files with no unresolved findings.
- [v] Repeat exact-head CI and independent candidate acceptance: head `7e1aae9` passed CI38964494254 and 12m05s of active independent EN/RU desktop/mobile review. Candidate-preview evidence is retained separately from production acceptance.
- [v] Merge and verify exact-main deployment: main `ae34932`, CI38966430427 and deploy38967817349 passed. Production health and all five readiness checks passed; independent live Chrome verified the deployed app SHA-256 matches the approved candidate.
- [v] Repeat independent live EN/RU desktop/mobile acceptance before closing #130: 30 fresh contexts, all four views passed with the exact deployed hash, no HTML/API interception, 1,037 GET-only requests and zero browser/network errors. Live review was 21:14:24–21:18:38 UTC (4m14s), separate from the 12m05s candidate review. Closed #130 with `qa-verified` and evidence comment6224908784; the actual macOS/Claude journey remains under #129/#131.

## Results: Policy-detail production acceptance

PR270 merged as `ae34932`; CI38966430427, deployment38967817349,
production smoke38967913220 and public qualification38967913168 passed.
Independent live evidence is retained outside Git in
`walter-qa-evidence/2026-10-16/independent-activity/live-final/REPORT.md`.
Earlier FAIL evidence is preserved. The original checkout and its 8181 server
remain untouched; local development serves the integrated main on 48081.

## Task: Independently execute #31 release-source fixtures on Windows

Files: `tasks/todo.md` and the final setup/evidence record in
`docs/local-development.md`; private QA staging and
evidence under `walter-qa-vm/windows-fixture/` and
`walter-qa-evidence/2026-10-16/windows-forward-compat/`. The guest uses a dedicated
QA directory, with no product configuration, watcher, execution-policy or registry
changes. Exact source is v1.0.267 (`7cc4816`); installed-client evidence stays separate.

- [v] Inspect issue31's exact acceptance and release fixture. Independent audit
  found the historical filter omits both unknown-field and signed-posture tests.
- [v] Resume the existing Windows VM and inspect architecture, command identity,
  existing toolchain and installed-client health without changing enrollment:
  ARM64 guest, normal user `stepan`, no Go on PATH, installed v1.0.267 signature
  valid, same client PID2596. Enrollment/authentication/policy readiness remain
  false; routing ready and TLS trusted. PowerShell stays Restricted.
- [v] Stage verified official Go1.26.9 Windows ARM64 archive and unchanged
  exact-release source under the normal user's dedicated QA directory. Go archive
  SHA-256 matches go.dev; the release archive and all 1,069 source-file hashes are
  retained. Extraction completed without policy, watcher or enrollment changes.
- [v] Have independent QA execute the exact unknown-field and signed-posture
  tests on Windows, record all selected test names, results and integrity controls.
  - [v] Preserve the first native run: all four tests and three posture subtests
    reported PASS, but PowerShell returned no numeric process exit code. The
    wrapper returned 125 explicitly; no product failure or full acceptance claimed.
  - [v] Repair only the private runner's exit-code capture and perform one bounded
    warm-cache confirmation with the same source, command and installed-client checks:
    21:40:53.652–21:40:57.985 UTC, native/transport exit 0, four tests plus three
    posture subtests passed, no skips. All 1,069 source files and artifact hashes
    still match; desktop PID2596 is unchanged. Original wrapper125 retained.
- [v] Pair fixture evidence with current installed artifact/version/health;
  close only if the complete #31 acceptance is proven, otherwise record its precise
  remaining boundary. Preserve running client, watcher and private enrollment state.

### Windows enrollment capability follow-up

Files remain `tasks/todo.md` and `docs/local-development.md`; private evidence
stays outside Git. The fixture is complete independently of this follow-up.

- [v] Recheck the normal-user command transport without changing execution policy:
  identity is unelevated, the existing isolated QA request is readable/valid, and
  no enrollment snapshot exists. The watcher is Running, so no enrollment mutation
  was attempted. Inspect its current stage before deciding whether a safe idle
  window exists; preserve watcher ownership of installations.
- [v] Verify the watcher finished successfully without an update: Ready at
  21:42:49 UTC, last result 0, next scheduled run 22:01 UTC, no MSI process.
  Its log confirms unchanged published bytes. No watcher setting was changed.
- [v] During this idle window, protect and verify a backup of the existing profile,
  then run the signed installed client's bounded normal-user `--enroll-only` path
  with the already prepared isolated QA enrollment request. Recheck watcher state
  immediately before stopping the existing client. Restore the original config and
  restart if enrollment fails; preserve private logs and do not change execution policy.
  - [v] Stop the long direct-command helper after it stalled before guest execution:
    no snapshot, no enrollment process, original PID2596 unchanged. Host transport
    terminated with -9 after SIGTERM did not finish it; private transport evidence
    retained. This is not a client enrollment verdict.
  - [v] Verify no pending helper remains, then split backup and bounded native
    enrollment into short commands. Do not retry a failed native enrollment or
    change the guest execution policy. Backup verified at 21:46:33 UTC with protected
    user/SYSTEM ACL; native enrollment passed exit 0 at 21:47:17 UTC, new PID3568.
- [v] Inspect signed policy readiness after restart, then have independent QA
  verify exact-MSI startup/health and bounded proxy traffic before closing #31.
  - [v] Root check at 21:47:32 UTC: enrolled/authenticated, policy sync, policy,
    enforcement, proxy and overall readiness all true; policy_source=gateway,
    TLS trusted, routing ready, no sync error. Restricted execution policy unchanged.
    Independent installed-MSI smoke subsequently passed separately from setup.
- [v] Record the installed-client acceptance boundary and publish the corrected
  #31 fixture command and independent result. Do not close without healthy enrolled
  MSI/proxy evidence. Exact EXE/MSI signatures Valid, all readiness true, fresh
  gateway policy, and ordinary Windows PowerShell delivered upstream401 through
  installed proxy8400 at 21:51:01–21:51:04 UTC with untouched TLS defaults. Preserve
  the separate curl/Schannel revocation-check failure after CONNECT200; it is not
  claimed fixed. Independent QA assessed the documented fixture-plus-smoke route
  PASS. Closed #31 with qa-verified at 21:53:46 UTC, evidence comment6225408142.

## Results: Windows fixture and enrollment

Independent exact-release native tests and healthy signed installed-MSI acceptance
passed. Local Windows development now has verified Go/source staging and a healthy
enrolled client. The original profile/routing snapshot, failed transport attempts,
fixture wrapper125 and curl revocation limitation remain private evidence. No
execution-policy or watcher change, new native package, or product source change.

## Task: Establish the same-tenant Windows routing acceptance fixture (#58/#68)

Files: `tasks/todo.md`, `docs/local-development.md`; private browser/VM evidence
outside Git. Preserve original routing settings and the enrollment backup.

- [v] Verify the existing QA B dashboard session through the normal login flow and
  correlate its tenant with the newly enrolled Windows client. Do not substitute
  another tenant, a stale persisted policy, or host-side browser routing evidence.
  - [v] Stop and re-plan after two preflight harness failures: the first checked
    session data before it arrived; the second stale-session flow did not observe
    a login response. No policy mutation occurred. Preserve that helper, then use
    a fresh browser and the previously verified normal login-page flow, capturing
    any visible sign-in failure instead of repeating the stale-session path.
  - [v] Fresh normal login passed at 21:52:16 UTC: organization_admin/admin,
    actual auth/session tenant exactly matches independent enrolled Windows tenant.
    Private state renewed, no policy mutations. Prior helper failures preserved.
- [v] Inspect available Windows browser automation and define the installed-browser
  routing/exclusion matrix before changing any policy. Independent QA owned Windows
  and the QA B tenant until its 22:06 UTC handback. Chrome155 captured about:blank
  using a dedicated profile, ordinary PAC/TLS defaults and native exit0 at
  22:01:29 UTC. The earlier empty
  output/file-sharing failure is preserved without an inferred exit status.
- [v] Review the concrete matrix: preserve full settings, signed bundle and PAC;
  exercise Windows ai_only/all/all_plus_exclusions through dashboard controls;
  capture PUT plus independent uncached GET and live bundle/PAC; prove native
  browser AI/non-AI routing and exclusions with positive/near-miss controls.
  Explicitly distinguish HTTP paths from Chrome HTTPS origin-only PAC input.
- [ ] Execute the approved independent matrix, verifying fresh sync and unchanged
  client PID after updates, then one idle-guarded restart for persistence.
  Preserve failed cases, stop at an actionable defect, and restore the complete
  baseline through the UI with final GET/bundle/PAC/browser verification.
  - [v] Stop before any policy mutation after two read-only ScheduledTasks guard
    commands timed out at the 30-second transport deadline. Preserve both failures
    and verify no pending host helper. These are not product acceptance failures.
  - [v] Isolate transport: plain normal-user `cmd.exe /c ver` also timed out after
    25 seconds at 22:05:52 UTC. No numeric guest exit or output was available;
    host helper cleanup verified. Independent QA stopped and returned ownership.
  - [v] Inspect the host without changing the guest: VM reports running, disks
    have ample free space, and Parallels logs show guest execution-session errors.
    One separate read-only service-context probe also timed out after 12 seconds.
    No host prlctl remains. Computer Use denied access to the VM window; user was
    asked whether the desktop responds. No reboot, tool update or task change.
  - [ ] Resume only after the command channel and current guest/task state are
    verified. No routing policy mutations occurred; the full matrix is unexecuted.
- [ ] Review raw independent evidence and either close only satisfied acceptance
  or reproduce/fix the smallest demonstrated product defect.

## Task: Refresh the local development checkout after stability fixes (2026-10-17)

Local files: `docs/local-development.md`, `tasks/todo.md`. Integrate only reviewed,
qualified main changes in `cmd/wcf-client/{auth.go,dashboard_security_test.go,
quota_test.go,service_linux_test.go,truststore_identity_test.go,uninstall_state.go,
uninstall_state_test.go}`, `cmd/aifw-demo/webdemo/{app.html,test/download-onboarding.spec.ts}`,
`package.json`, and `tasks/{lessons.md,todo.md}`. Preserve `.env.demo`, the local
launcher, both local databases, and the original dirty `walter` checkout.

- [v] Confirm the dedicated port 48081 server was stopped; restart it using the
  existing private configuration. Health and all five readiness checks pass.
  Fresh browser sign-in reaches `/app` with no page errors or failed local requests.
- [v] Merge reviewed main after the isolated Russian caption correction passes
  all four PR checks and its merged tree matches the reviewed tree. Follow the
  exact-main CI, deployment and live qualification separately while preparing
  local development; do not report that production gate complete before it passes.
- [v] Rebuild and restart only the owned port 48081 server; verify health,
  readiness, authenticated browser entry, and served source bytes.
- [v] Record the exact source and current VM readiness in the development guide,
  keeping deferred provider, AI, and native acceptance limitations explicit.

# Task: Make native Windows client unit fixtures independent of host state (2026-10-17)

Files: `cmd/wcf-client/quota_test.go`, `cmd/wcf-client/truststore_identity_test.go`, `cmd/wcf-client/uninstall_state.go`, `cmd/wcf-client/uninstall_state_test.go`, `tasks/todo.md`.

- [v] Run the full Windows client suite: 11 failures, 387 top-level passes, 5 explicit top-level skips. Preserve raw JSON, failure names, and installed-client after-check.
- [v] Repeat on a separate, clean main729cd21 worktree with Node available: the same 11 failures, 386 top-level passes, 5 explicit top-level skips. Preserve the earlier baseline with extra PAC skips caused by the missing process-local Node PATH.
- [v] Prove both file-mode tests are unchanged between main729cd21 and the tested development source.
- [v] Correct POSIX mode-bit expectations on Windows while keeping persistence and trust-identity mismatch assertions active; focused native Windows checks pass.
- [v] Re-plan isolation after call-chain review: registry remapping cannot prove Crypt32 store isolation. Use three unexported callbacks defaulting to the existing production checks, following existing command-dependency test conventions; no registry overrides or trust-store mutations.
- [v] Isolate uninstall transaction fixtures with temporary callbacks restored through test cleanup; retain original transaction assertions and add eight refusal cases for routing/trust capture errors, orphaned routing, and active trust without ownership configuration. All focused native Windows cases pass without skips.
- [v] Review complete diff before native candidate upload; reject production guard changes or broad skips. Root and independent OCR review cover all five files with no actionable findings; four candidate code hashes verified in both VMs.
- [v] Run focused regressions, then complete native suites: Windows 398 top-level passes, zero failures, 5 existing skips (830 passes/7 skips including subtests); Linux and macOS full client suites pass. Focused race checks also pass. Windows installed v1.0.267 retains its PID, executable hash, enrollment, routing and TLS readiness; execution policy remains Restricted.
- [ ] Commit a single reviewed fix, open PR, and require exact-head CI before merge.

# Task: Isolate the native login test from the host browser
Files: cmd/wcf-client/auth.go, cmd/wcf-client/dashboard_security_test.go, tasks/todo.md, tasks/lessons.md

- [v] Reproduce through the full main baseline: the self-serve fixture opens a real macOS browser because `/usr/bin/open` bypasses its fake PATH command.
- [v] Strengthen the fixture to fail when its intended launcher does not receive the login URL — RED on macOS: intended opener was never called.
- [v] Replace the OS command fixture with a restored in-process launcher; the exact callback state test passes on native macOS, Ubuntu ARM64 and Windows ARM64 (Windows now runs instead of skipping).
- [v] Full `make all` passes all 35 Go test packages, formatting, vet and builds; full client race tests pass; independent 4/4-file review has no findings and diff-check is clean.
- [ ] Merge only after exact-head CI succeeds and verify resulting main.

## Results: local stability refresh

Integrated reviewed main `4f8ed25` as local merge `8dc9565`; only task-history
conflicts required resolution. Preserved the local completed history and all new
upstream sections. Product source equals the reviewed main tree; private config,
launcher and both databases remain intact. Rebuilt and restarted only the owned
48081 process (new PID 19172). Health/all five readiness checks, served HTML hash,
and a fresh UI login passed without browser or local HTTP errors. Updated the
guide with exact revisions and the current Windows/Linux/macOS limitations.
Post-merge production qualification for PR #277 completed: exact main CI,
deployment, authenticated admin smoke and public downloads passed; four real
EN/RU desktop/mobile caption checks passed with exact served source bytes.
Narrow evidence is posted to #129 without closing its outstanding umbrella.

## Task: Separate macOS build and client QA VMs (2026-10-17)
Files: tasks/todo.md, tasks/lessons.md; external VM/evidence configuration and a separately reviewed workflow change as identified by the role audit.

- [v] Record user authorization for AppleScript/System Events limited to the exact release VM.
- [v] Verify exact process/window targeting before input; preserve the unrelated Research VM.
- [v] Confirm the release guest itself remains black: user visual confirmation agrees with the exact-PID capture after one snapshot-preserved cold restart.
- [ ] Coordinate with the storage migration owner, then perform one supported Recovery boot; inspect visible Recovery before choosing any repair.
- [ ] Recover the release VM display and finish official Parallels Tools; verify guest commands.
- [ ] Inspect/preserve the dedicated build account or create it if absent, retaining any new credential only in the protected local note.
- [ ] Provision a distinct client-QA macOS VM; preserve Research and account for the two-running-macOS-guest limit.
- [v] Implement and independently review build/QA workflow separation as unpushed local commit `d3b6c7b`: 49 affected Python contracts, 20 Go release contracts, 79 unchanged evidence tests, actionlint and syntax checks pass. Native activation and protected CI remain pending.
- [v] Create and read back separate QA group `webcook-macos-qa` (ID 7): only `webcook-ai/walter`, public repositories excluded, exactly the three existing main-pinned release/smoke workflows, zero runners. UI verification is not production API authority evidence.
- [ ] Configure isolated runners and verify non-publishing smoke plus exact-package client acceptance before release use.

## Task: Use the Mac Studio for builds and existing Research VM for QA (2026-10-17)
Files: tasks/todo.md, tasks/lessons.md, docs/local-development.md; reviewed PR279 runner documentation/configuration as identified by host audit; private provisioning scripts and evidence under walter-qa-evidence/2026-10-17/macos-host-build.

- [v] Record user approval for physical-host builds, external storage, and reuse of Research VM while preserving research files.
- [v] Verify Research guest command transport works as root; host has 54 GiB free, external APFS has 1.6 TiB free. Host lacks full Xcode and a build account; host sudo needs interactive authentication.
- [x] Supersede the second-build-VM recovery/new-QA-VM plan with the user-approved host-build/existing-VM-QA layout; preserve broken VM and snapshot.
- [v] Snapshot exact Research VM before provisioning (`30675de9-44f9-4594-9e85-3eac5289ebb3`); preserve the Research account/home and read-only share definition. No research-file writes; private home inventory hit macOS privacy restrictions and was stopped.
- [v] Create non-admin host build account UID504 through macOS administrator authorization, private credentials note, verified runner2.338.0 and user-local ripgrep. Host build preflight and actual universal ad-hoc package build/verification pass. Register exact runner in group3 (ID87), leaving it offline. Private work/credentials remain internal; public archives and VM disks remain external.
- [v] Prepare QA account/tooling and pass local preflight. Separate account UID502 has verified password and private home; CLT16.2, Go, Chrome, AWS CLI, Homebrew, gh, ripgrep, jq, Node24 and Python3.14 installed. Verified artifact transfer server stopped after completion. Clipboard/cloud/app/volume sharing disabled, research share definition preserved. QA group7 exact repository/workflow restrictions read back. One normal restart completed and dedicated QA login owns console UID502; Parallels Tools27.0.3 installation and its requested normal restart completed; the QA account owns the console. QA registration ID88/group7 completed after the initial transport timeout, verified from guest metadata and owner UI; no duplicate attempt. Corrected private .path files for both offline runners and verified host tool resolution. Local qualification preflight and all installed-tool execution checks passed; final UI/native acceptance is tracked below.
- [v] Update PR279 for host/VM roles and evidence-based CLT capabilities, preserving all identity/authority/artifact gates. Root reviewed all4 followup files;51 Python+20 Go contracts and actual non-admin host preflight/package proof pass. Pushed b18e061; all four exact-head CI39085166061 jobs passed and terminal status was verified.
- [v] Register both roles offline and verify explicit private runner PATH files. Parallels Tools27.0.3 is installed; its normal restart completed at18:35:23 PDT and the QA account owns the console.
- [v] Diagnose post-restart delays: host APFS records slow external-disk commits; a bounded VZ sample shows disk read/write/flush waits, consistent with the guest stalls. Memory and free space are healthy; no hardware or Node defect established. Internal relocation lacks safe capacity with the preserved snapshot. Direct guest capture/input works while the host is locked. Keep the single QA preflight running to its deadline without another reboot or installer.
- [v] Run local QA qualification preflight under actual UID502: exit0 at18:55:46 PDT, both real helpers compiled universal with minos12.0, CLT16/SDK15.2 and account/browser/workspace/sudo/free-space checks passed.
- [v] Verify all installed tools execute under UID502: Node24.22.0, Python3.14.8, Go1.26.9, gh2.102.0, jq1.8.2, ripgrep15.2.0 and AWSCLI2.38.1; exit0. Second Node launch3.14s demonstrates improvement after first startup.
- [ ] Finish UI check after host unlock: Finder/Dock/desktop render and CmdN opened Finder, but unrelated stock HomeEnergyWidgets permission remains unopened after supported cancel/focus shortcuts had no effect. Modifier releases verified; no permission accepted or settings weakened. Run actual native acceptance before claiming release readiness. Activate services only after reviewed main and trust controls.

- [v] Correct PR279 operator cutover order so service installation/start follows verified main/CI and obsolete-job cancellation. Commit `bbb7c2b` is pushed; all four exact-head CI39088017147 jobs and PR checks passed. The historical queued smoke was already cancelled; no obsolete queued job required cancellation. Host service log/tmp directories are private and verified; its proposed service is not installed or loaded.


## Task: Separate reviewed workflow merge from runner activation (2026-10-17)
Files: PR279 `docs/macos-self-hosted-runner.md`; local `tasks/todo.md` and `docs/local-development.md`; external audit/CI evidence.

- [v] Audit actual trigger paths independently: main merge runs Linux CI and existing demo deployment/smokes, with no macOS trigger. Both runner processes/services remain absent. The reviewed operator sequence permits merge while offline; every Mac activation still requires owner-approved controls and actual native acceptance remains open.
- [v] Correct the operator sequence in 6603661 after independent approval; 13 previously reviewed non-document files are unchanged and the final document hash matches review. All four exact-head CI39089049247 checks pass. PR279 merged as e42bf27 with the exact reviewed tree; fresh process/service checks prove both runners remain offline.
- [v] Verify exact-main e42bf27: CI39089817829, deployment39090504823, authenticated smoke39090554944 and public downloads39090554945 all pass, with matching target/deployed/source SHA. Local merge6328018 preserves both task histories; app/config/launcher/binary are unchanged and local/production readiness passes. Both Mac processes/services remain absent; activation controls and UI/native acceptance remain pending.


## Task: Separate trusted macOS build and client-QA VMs (2026-10-17)

Scope authorized by the user's explicit separate-VM requirement. Base: `6c63c740f949a9ebb17c7af773a6b0b0410e7c54`. No runner registration, VM operations, release dispatch, publication, or production changes in this implementation.

Files: `.github/actionlint.yaml`, `.github/workflows/macos-release-privileged.yml`, `.github/workflows/macos-runner-smoke.yml`, `.github/workflows/release.yml`, `scripts/qa/macos-runner-preflight.sh`, `scripts/qa/scrub-persistent-macos-runner.sh`, `scripts/qa/validate-macos-runner-authority.py`, `scripts/qa/test_validate_macos_runner_authority.py`, `scripts/qa/validate-macos-artifact-handoff.py`, `scripts/qa/test_validate_macos_artifact_handoff.py`, `scripts/qa/test_release_workflow_contract.py`, `cmd/aifw-demo/release_workflow_test.go`, `docs/macos-self-hosted-runner.md`, `tasks/todo.md`.

- [v] Establish complete relevant release/authority contract baseline and add failing role/handoff regressions.
- [v] Keep universal compilation, signing, notarization and immutable package upload on the build role; move native/package/browser fixtures and installed-client acceptance to the separate QA role.
- [v] Bind handoff to exact artifact IDs/digests, source, run and attempt; retain existing native, production authority, Apple identity and publication gates. Build retains only `macos-candidate-stage`; QA promotes the same bytes to canonical `macos-artifacts` only after verified handoff and native fixture prerequisites, so early QA failure still omits optional macOS instead of blocking Windows/Linux. Signed promotion additionally requires successful qualification; unsigned native-smoke failure retains its truthful existing summary.
- [v] Enforce fixed build/QA roles in preflight, cleanup, manual smoke and both production authority collectors; restrict both groups to the existing exact trusted workflows.
- [v] Document distinct VM provisioning and serialized host-controlled handoff without touching Research or exposing host control to guests.
- [v] Run full relevant Python/Go contracts, shell/YAML validation and review every changed file; hand back locally for independent review without push.


## Results: macOS role separation implementation

Prepared locally on `fix/macos-build-qa-separation-20261017` from main `6c63c740`. Native smoke step bodies and the final publication job are unchanged; canonical macOS inclusion now follows verified QA handoff, preserving optional-alpha early-failure behavior. Pre-edit baseline: 25 workflow contracts, 12 authority tests and focused Go release tests passed. Final checks: 49 workflow/authority/handoff tests, all 20 Go release-file tests, and 79 unchanged portable provenance/qualification tests passed; actionlint 1.7.7, YAML/91 inline bash scripts, shell syntax, secret scan and diff check passed. A retrospective broader-baseline attempt used an incomplete private archive and is explicitly not counted as passing.

No VM, runner-group, production, release, push or PR action performed. Actual two-VM preflight, signed/native acceptance and infrastructure authority remain rollout prerequisites. Private evidence: `/Users/stepan/dev/walter-qa-evidence/2026-10-17/macos-build-qa-separation/`.

## Task: Document approved host-build and VM-QA layout (2026-10-17)

Files: `docs/macos-self-hosted-runner.md`, `tasks/todo.md`.

The user approved the physical Mac Studio as the build-only node and reuse of
the Research macOS VM for client QA under a separate account, preserving its
existing files and taking a snapshot first. This supersedes the earlier
two-fresh-VM provisioning and manual alternation plan. Host/VM provisioning is
owned separately; this task changes documentation only.

- [v] Establish the relevant release/authority/handoff contract baseline: 49 tests pass.
- [v] Document the non-admin host build account, snapshot-preserving Research
  VM QA account, internal private runner storage, and external public-asset-only
  storage until ownership is enforced. Remove the obsolete host prohibition and
  build/QA VM alternation; retain full Xcode and all existing release gates.
- [v] Repeat the relevant contracts, inspect the two-file diff, and hand back
  without committing, pushing, registering runners, or changing host/VM state.

## Results: host-build and VM-QA documentation

The approved topology is documented without changing runner identities, workflow
restrictions, artifact integrity, full-Xcode preflight, or host privileges.
All 49 Python release/authority/handoff contracts pass before and after the edit;
all 20 Go release-file tests pass afterward. The two-file diff passes whitespace
checks. Provisioning and real preflight remain pending operator work; these
contract checks do not establish runner readiness. No commit or push performed.


## Task: Verify macOS toolchain capabilities instead of full IDE location (2026-10-17)

Base: `1fbcdf8`. User-approved topology is the dedicated physical Mac Studio build account and preserved Research QA VM. The original requirement is supported Apple command-line tools; the package does not invoke `xcodebuild`. This scope does not install or execute a client, alter authority, register a runner, change privileges, commit, push or activate CI.

Files: `scripts/qa/macos-runner-preflight.sh`, `scripts/qa/test_release_workflow_contract.py`, `docs/macos-self-hosted-runner.md`, `tasks/todo.md`.

- [v] Record current focused baseline; add failing CLT success and missing compiler/SDK/framework/notary capability regressions.
- [v] Replace the full-IDE path/version gate with selected developer-directory/SDK checks, required Apple tools, and compile-only checks of both actual package helpers with current universal/macOS 12.0/framework flags, verifying both slices and deployment targets; clean private temporary outputs on success and failure.
- [v] Preserve role, user, workspace, free-space, GUI/browser/sudo and production authority guards; document compatible CLT or full Xcode capability requirements.
- [v] Verify focused contracts, shell syntax and diff; execute only the isolated exact toolchain diagnostic on the host's current CLT, clearly distinguishing it from runner readiness; hand back without committing or pushing.


## Results: selected Apple toolchain capability preflight

Prepared uncommitted on `1fbcdf8`: supported Command Line Tools or full Xcode is accepted by actual SDK/tool capability, with the original role/user/GUI/browser/sudo/home/workspace/free-space and all workflow authority guards byte-preserved. Baseline 49/49 Python contracts passed; new regressions failed on the original gate, then all 51 passed. The exact compile-only capability block passed on the host's existing CLT16.4 / SDK15.5 / Apple clang17.0.0: both real package helpers have x86_64 and arm64 slices targeting macOS12.0; binaries were never run and temporary outputs were removed. This is not full runner or installed-client acceptance. Go release contracts, shell syntax and diff checks passed. Evidence: `walter-qa-evidence/2026-10-17/macos-build-qa-separation/clt-capability/`. No commit, push, VM, install, privilege or activation action.


## Results: reviewed macOS workflow merged, runners remain offline

PR279 is merged as `e42bf27` after final-head CI and independent review. The
merged source tree equals reviewed `6603661`; the exact-main CI, deployment,
authenticated production smoke and public download workflows all passed with
matching revision evidence. Local main is integrated with only setup/history
differences and without restarting the unchanged application or touching its data.
The earlier blanket merge hold is superseded by the independently audited
merge/activation sequence; owner-approved controls still gate every Mac job.
Both runners remain stopped and their startup services absent. The corrected
main-protection proposal includes required PR reviews and remains unapplied.
Two draft PRs and15 issues remain open; native/provider/AI/owner acceptance has
not been substituted with local preflight or CI evidence.


## Task: Resume issue closure and new PR integration (2026-10-18)
Files: local `tasks/todo.md`, `tasks/lessons.md`, `docs/local-development.md`; external evidence under `2026-10-18/remaining-issues`; isolated PR worktrees for specifically identified fixes/dependency changes.

- [ ] Reconcile each open issue's exact acceptance and current released/deployed evidence; distinguish intrinsic dependencies from broader rollout conditions.
- [ ] Recheck native Linux enrollment access for #184 and execute the normal installed-client acceptance when available. Independently audit #183 capture acceptance and Mac runner gate scope.
- [v] Review the 12 newly opened dependency PRs using complete diff and upstream release evidence; validate compatible changes and integrate only reviewed, exact-head-green candidates. PR287 merged first; carrier281 merged the other eleven after independent review, complete local validation and all four required checks. Main3844f0b exactly matches the reviewed dependency tree; post-merge qualification continues separately.
- [v] Refresh the local operator guide with the verified host/VM roles, current runner lifecycle, private credential-note locations and remaining installed-client boundaries. Reviewed the two-file diff and verified both credential notes are owner-only0600; no credential contents copied.
- [ ] Integrate and restart the local app only after the final stability main is qualified; preserve configuration and databases.
- [ ] Verify merged main and any actual issue closure with the matching acceptance evidence; preserve genuine deferred tasks separately.


## Checkpoint: issue cleanup resumed (2026-10-18)

- [v] Correct the overly broad Mac hold: production signing authority is separate from manual/ad-hoc readiness. One-file runbook correction is PR #292 (`001454f`), pending protected review/CI.
- [v] Apply and read back main protection: four app-bound checks, strict current base, one approving review, stale-review dismissal and administrator enforcement. No force push/deletion or bypass allowance. Exercise it with reviewed PR #287 merged as `ad8e513`; exact-main CI/deployment still under supervision.
- [v] Reproduce six Russian onboarding assumption failures, preserve six English controls, correct only locale copy, and pass all 12 cases plus full Go suite. PR #293 (`136b8d0`) is under independent actual-browser acceptance and protected CI/review.
- [v] Recheck Ubuntu #184: released 1.0.267 package verifies, service remains disabled/inactive before enrollment; desktop session is locked and console input is not delivered. No native acceptance claim.
- [v] Verify both Mac runner groups live in the owner UI: only private walter, three exact main-pinned workflows, public access off, distinct IDs87/88 and role labels. Dedicated Mac QA desktop now responds; unrelated stock widget prompts declined.
- [v] Integrate the remaining dependency PRs as one reviewed dependency-only batch. PR281 merged normally as main3844f0b with the exact reviewed7441d5e tree; all four required checks and subsequent main CI/deploy/admin/download qualification passed. The earlier queued-CI checkpoint is superseded.
- [v] Start the separated Mac roles after current-main CI/readiness gates and pass actual smoke: build39144901773 attempt2 on runner87/group3; QA39144967266 on runner88/group7. Host UID504 managed user-domain service survives helper exit; QA UID502 uses official GUI LaunchAgent. Tightened private runner file modes and selected working Apple Git through a private host-account symlink after the first smoke exposed a Homebrew library-access failure. No host admin authentication or permission broadening.
- [v] Exercise reviewed immutable local candidates after the qualified3844 base, using separate build/QA roles and ad-hoc controls. QA UID502 admin membership is verified; physical build UID504 remains non-admin. Local native qualification does not require prematurely merging the candidate or substitute for protected review/publication.

Independent onboarding review completed 10m32s conservative active time: Russian mapping copy passes EN/RU at1440/390; real UI-created Monitor drafts survive reload. Confirmed save/AI-refill keyboard-focus defect is being fixed separately. PR293 follow-up `0925e6c` adds the existing localized disclosure when no model is configured; 16 regression failures reproduced before the correction, all24 cases and full Go checks now pass. Actual fallback UI recheck is pending. No genuine AI, native enforcement or production acceptance is inferred.

Evidence: `/Users/stepan/dev/walter-qa-evidence/2026-10-18/remaining-issues/`. None of the 15 remaining issues has been falsely closed; provider logins, live AI credits, native acceptance and signed production requirements retain their actual boundaries.


## Remaining-issue stabilization checkpoint — 2026-10-18

- [v] Mainad8 passed CI39143649607, deploy39144508053, authenticated smoke39146058154 and download qualification39146058148. Sanitized log target/source SHA matchesad8; live healthz returnedok.
- [v] Physical Mac build service stop/start lifecycle passed independently; service returned to UID504 launchd ownership before local test handoff.
- [v] Fixed and independently reviewed QA preflight's missing admin membership guard; PR292 published75ac3f7, local checkpointa7fb9b9.35 Go packages and full Python suite passed before/after (265/266 passed,4 unchanged platform skips). Initial task-note EOF whitespace was corrected and final diff-check passed.
- [v] Focus fix PR294 published5be97b3;12 regressions RED/GREEN, full35Go/202frontend/276browser+6unchanged skips passed before/after. PR293e80e722 has localized mappings and all missing local-fallback disclosures with24 passing behavior cases.
- [v] Integrate reviewed292/293/294 in carrier293 after dependency281, preserving ancestry. Redundant292/294 are closed as SUPERSEDED, not merged, with their exact commits retained in293. This closure does not mean main contains the fixes; carrier293 remains draft pending final native evidence and independent review.
- [ ] Complete Mac local exact-source build and native fixture tests using separate dedicated roles; preserve Research data. Pin required tool versions privately; no release/package-install claim from these tests.
- [x] Windows release capacity: existing restrictedgroup5 haszero runners. Historicalnode16 machineDESKTOP-FTHG3H8; local Windows VM isARM64 installed-client QA. Owner endpoint-location question pending, independent work continues.

Evidence: private `walter-qa-evidence/2026-10-18/remaining-issues/`.

# Task: Refresh local development from qualified main3844 (2026-10-18)

Files: main's reviewed dependency/workflow changes through a normal merge,
`docs/local-development.md`, and `tasks/todo.md`. Preserve the existing private
`.env.demo`, launcher, database and original checkout/server.

- [v] Verify exact-main CI, deployment, authenticated admin and public Downloads qualification all passed; capture clean local branch and configuration/launcher hashes.
- [v] Normally merge3844f0b without conflict and update the documented development base.
- [v] Rebuild the local embedded application, replace only its verified48081 process, and verify health/readiness plus unchanged private config/launcher: HTTP200/ok and all five readiness components pass; PID15538. Original8181 remains untouched.
- [v] Prepare the verified local integration checkpoint for commit. Unmerged carrier293 remains separate.


## Task: Refresh the local operator qualification checkpoint (2026-10-18)

Files: `docs/local-development.md`, `tasks/todo.md` only. Preserve local application/configuration, private credential-note paths and historical evidence; no runtime or frozen-candidate changes.

- [v] Reconcile main `3844f0b`, 15 open issues/four PRs, #296/#297 four-check PASS with REVIEW_REQUIRED, and closed-unmerged #292/#294 ancestry in draft #293 through fresh read-only GitHub/Git evidence. #271 is also closed as SUPERSEDED by combined branding/localization #272, with ancestry and its DNS/authentication hold retained.
- [v] Replace stale current `08cdf537` notes: preserve the `2d4b4ff4` installed CSRF failure and successful cleanup, record the fresh `873c3a0a` ad-hoc universal build and seven native groups PASS (528.725s, no skips/temp residue/owned PIDs, 12/12 baseline comparisons unchanged), and distinguish historical race/eight fixture qualifications from fresh execution. The reviewed exact installed run started 01:20:08 UTC; its outcome remains pending. No installed PASS claimed.
- [v] Record build-role restoration at 01:14:25 UTC (service PID 13572/Listener PID 13575) while QA stays stopped for local qualification. Preserve the user-deferred Ubuntu sign-in and independent #296 review.
- [ ] Incorporate the root-supplied final873 installed outcome and review the compact two-file diff before committing. No commit while that result or root review is pending.


## Task: Publish preserved local development work (2026-10-22)

Files: `docs/local-development.md`, `tasks/todo.md`, `docs/local-publication-checkpoint.json`. The branch retains the pre-existing launcher and local-only lesson/task history.

- [v] Copy the original two dirty files into an isolated branch without changing the original worktree or runtime.
- [v] Correct the saved installed result to watchdog FAIL and 14/15 later baseline comparisons; preserve historical versus current evidence.
- [v] Record the published #293 head, merged #296, open #297 and DNS-independent #272 candidate.
- [v] Run working-tree secret scan, launcher shell syntax, and diff checks. The publication checkpoint records the required unpublished-history scan before push; no new native or VM acceptance is claimed.
