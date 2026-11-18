# Task: Preserve optional macOS client address defaults (2026-10-18)

Files: `deployments/macos/preinstall`, `deployments/macos/postinstall`,
`deployments/macos/uninstall.sh`, `deployments/macos/test-postinstall-lifecycle.sh`,
`deployments/macos/test-install-transaction.sh`,
`deployments/macos/test-uninstall-retry.sh`, and `tasks/todo.md`.

- [v] Reproduce native lifecycle failure from launcher parent modes under umask077; explicitly model the package's0755 launcher directories without weakening production validation.
- [v] Reproduce the subsequent native config-only failure: Apple plutil writes missing-key diagnostics to stdout, and optional-address reads capture them as configuration values.
- [v] Record full portable baseline:35 Go packages and270 Python tests (266pass,4 existing Darwin skips); preserve native failure evidence.
- [v] Cover missing optional addresses, actual nondefault loopback ports, malformed configuration refusal and invalid configured-address refusal in existing native fixtures.
- [v] Read optional addresses through a small script-local helper used by each script's multiple callers: validate an object through read-only canonical JSON conversion, distinguish a missing key from a present non-string value, and emit only successful string extractions. Keep configuration contents private. Preserve mandatory identity, ownership, PID, health, loopback and transaction guards. Apple `plutil -lint` rejects valid nonempty JSON and is unsuitable here.
- [v] Run full portable after checks, independent diff review, and exact-source native lifecycle/install/uninstall fixtures:35 Go packages and270 Python tests (266pass,4 unchanged skips);33 native helper cases; all seven native invocations pass after the two documented fixture/environment corrections. Preserve original failures and unchanged production hashes.
- [v] Commit the verified repair and combine it with reviewed onboarding fixes before updating the carrier PR.

Native evidence: private `2026-10-18/remaining-issues/macos-gate-audit/fixture-mode-validation/`.
This repair does not establish installed-client or signed-release acceptance.

Replan after native verification: both lifecycle permission cases, policy, launcher
and install-transaction fixtures passed. The new uninstall invalid-config assertion
incorrectly rejected the required read-only `--version` identity check, although
the configuration refusal itself passed. Permit only that call in this new
assertion, retain all mutation-count and state-preservation checks, then rerun
uninstall-retry and the not-yet-run version fixture. Preserve the first failure;
the production scripts and five passing fixture invocations remain unchanged.

The corrected uninstall fixture passed in106.04s. The version fixture reached its
final real-repository check and correctly refused the branch-only test clone's
missing release tags. Copy the existing historical tag refs, with exact hashes,
into that isolated clone and rerun the unchanged version fixture. No tag creation,
release publication, production source edit or remote ref change is involved.

## Results: optional macOS address defaults

All seven native fixture invocations and 33 helper cases pass on macOS15.2.
The final guest baseline is unchanged, fixture remnants are cleaned, Research
files and agents are preserved, and the official QA runner service is restored.
Portable before/after suites pass:35 Go packages and270 Python tests (266 passed,
four unchanged platform skips). The six executable files exactly match their
reviewed and tested hashes. This proves installer fixtures, not full installed
package acceptance. Evidence: private `2026-10-18/remaining-issues/macos-gate-audit/optional-address-uninstall-continuation/FINAL-NATIVE-REPORT.json`.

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
- [ ] Repeat exact-head CI and independent candidate acceptance.
- [ ] Merge and verify exact-main deployment.
- [ ] Repeat independent live EN/RU desktop/mobile acceptance before closing #130.

## Task: Rebrand the complete gateway product to Bypass Gateway

User authorization: replace WebCook branding with Bypass Gateway, use the current
identity from https://bypasslabs.ai, and use gateway.bypasslabs.ai. This explicitly
authorizes the cross-surface changes below. Preserve existing installation, trust,
signing, repository and runner identities until their migration is proven; list
any retained compatibility identifier separately rather than break an upgrade.

Design: official split red/ink mark; brand red #E8391F, dark accent #FF4A2C,
ink #161311, paper #F5F4F0, warm background #EEE9E0, muted #827873. Space
Grotesk for display/body, JetBrains Mono for utility. Use the supplied identity
within the current gateway layout; retain green/amber/red enforcement semantics.
Product wordmark says Bypass Gateway; company attribution says Bypass Labs.

Root file scope (plus exact additions recorded below):
- `README.md`
- `cmd/aifw-demo/admin.go`
- `cmd/aifw-demo/help_chat.go`
- `cmd/aifw-demo/onboarding_policy_suggest.go`
- `cmd/aifw-demo/server.go`
- `cmd/aifw-demo/webdemo/app.html`
- `cmd/aifw-demo/webdemo/assets/logo.svg`
- `cmd/aifw-demo/webdemo/assets/main.js`
- `cmd/aifw-demo/webdemo/assets/styles.css`
- `cmd/aifw-demo/webdemo/auth-session.js`
- `cmd/aifw-demo/webdemo/contact.html`
- `cmd/aifw-demo/webdemo/cost-savings.html`
- `cmd/aifw-demo/webdemo/docs.html`
- `cmd/aifw-demo/webdemo/get-started.html`
- `cmd/aifw-demo/webdemo/index.html`
- `cmd/aifw-demo/webdemo/join.html`
- `cmd/aifw-demo/webdemo/login.html`
- `cmd/aifw-demo/webdemo/onboarding.html`
- `cmd/aifw-demo/webdemo/platform.html`
- `cmd/aifw-demo/webdemo/productivity.html`
- `cmd/aifw-demo/webdemo/ru/contact.html`
- `cmd/aifw-demo/webdemo/ru/cost-savings.html`
- `cmd/aifw-demo/webdemo/ru/docs.html`
- `cmd/aifw-demo/webdemo/ru/get-started.html`
- `cmd/aifw-demo/webdemo/ru/index.html`
- `cmd/aifw-demo/webdemo/ru/platform.html`
- `cmd/aifw-demo/webdemo/ru/productivity.html`
- `cmd/aifw-demo/webdemo/ru/security.html`
- `cmd/aifw-demo/webdemo/security.html`
- `cmd/aifw-demo/webdemo/super-admin.html`
- `cmd/aifw-demo/webdemo/test/api-auth.spec.js`
- `cmd/aifw-demo/webdemo/test/presentation-controls.spec.js`
- `cmd/aifw-demo/webdemo/workspace.css`
- `cmd/aifw-demo/webdemo/workspace.html`
- `deployments/nginx/gateway-demo.conf`
- `docs/TECHNICAL-ARCHITECTURE.md`
- `docs/desktop-enforcement-runtime.md`
- `docs/linux-client-admin-portal-qa.md`
- `docs/linux-client.md`
- `docs/linux-self-hosted-runner.md`
- `docs/macos-client-qa-handoff.md`
- `docs/macos-client.md`
- `docs/macos-self-hosted-runner.md`
- `docs/main-health-20261015.md`
- `docs/production-stability.md`
- `docs/super-admin-dashboard.md`
- `docs/windows-release-qa.md`
- `docs/windows-self-hosted-runner.md`
- `scripts/install.sh`

Asset tooling: isolated private Python venv `walter-qa-vm/bypass-brand-tools`
with fontTools/Brotli and Pillow for deterministic SVG outline/icon conversion;
no product dependencies or lockfiles change.

New assets/tests/docs: `cmd/aifw-demo/webdemo/assets/brand.css`,
`cmd/aifw-demo/webdemo/assets/fonts/space-grotesk-latin.woff2`,
`cmd/aifw-demo/webdemo/assets/fonts/jetbrains-mono-latin.woff2`,
`cmd/aifw-demo/webdemo/test/branding.spec.ts`, `docs/bypass-rebrand.md`;
existing favicon/apple-touch assets and logo SVGs also change.
Native/extension/package exact file plan will be recorded before that lane edits.
Domain rollout files and workflow test targets will be recorded after tracing callers.

### Native, extension, CLI and package rebrand lane

Approved display names: **Bypass Gateway Client** and **Bypass Gateway Sensor**.
Use `gateway.bypasslabs.ai` for new/empty enrollment defaults only; retain existing
enrolled origins and the old gateway bypass. Shipping depends on the parent
domain/auth readiness gate. No VM changes or native publication in this lane.
Do not add previously absent OS application icons. Preserve CA subjects, actual
publisher/legal identities, installed paths, receipts, authority/runner identities,
state keys, permissions and historical evidence. Support contact: info@bypasslabs.ai.

Exact source/asset scope:
- `cmd/wcf-client/dashboard.html`, `cmd/wcf-client/setup.html`, `cmd/wcf-client/dashboard.go`
- `cmd/wcf-client/webcook-shield.svg`, `cmd/wcf-client/webcook-shield-white.svg`
- `cmd/wcf-client/main.go`, `cmd/wcf-client/auth.go`, `cmd/wcf-client/instance_lock.go`
- `cmd/wcf-client/msi_context.go`, `cmd/wcf-client/error_windows.go`, `cmd/wcf-client/service_windows.go`
- `cmd/wcf-client/service_linux.go`, `cmd/wcf-client/config.go`, `cmd/wcf-client/proxy.go`
- `cmd/wcf-client/truststore_linux.go`, `cmd/wcf-client/truststore_linux_nss.go`, `cmd/wcf-client/proxyenv_linux.go`
- `cmd/wcf-client/darwin_install_transaction.go`, `cmd/wcf-client/winres/winres.json`
- `cmd/wcf/main.go`, `cmd/wcf/setup.go`, `cmd/wcf/service_linux.go`
- `extension/manifest.json`, `extension/src/popup/popup.html`, `extension/src/popup/popup.ts`
- `extension/src/blocked/blocked.html`, `extension/src/content/overlay.ts`
- `extension/icons/webcook-shield.svg`, `extension/icons/icon-16.png`, `extension/icons/icon-32.png`, `extension/icons/icon-48.png`, `extension/icons/icon-128.png`
- `deployments/macos/WebCook Firewall-Info.plist`, `deployments/macos/build-package.sh`, `deployments/macos/wcf-app-launcher.m`, `deployments/macos/uninstall.sh`
- `deployments/macos/installer-ui/welcome.html`, `deployments/macos/installer-ui/conclusion.html`
- `deployments/msi/wcf-client.wxs`, `deployments/msi/build-msi.sh`, `deployments/msi/license.rtf`
- `deployments/linux/wcf-client.desktop`, `deployments/linux/wcf-client.service`, `deployments/linux/wcf-client.spec`, `deployments/linux/debian/control.in`, `deployments/linux/README.Linux`
- `scripts/install.sh`, `scripts/qa/scrub-persistent-windows-runner.ps1`

Exact regression/qualification scope:
- `cmd/wcf-client/dashboard_brand_test.go`, `cmd/wcf-client/native_ui_accessibility_test.go`, `cmd/wcf-client/dashboard_routing_transaction_test.go`
- `cmd/wcf-client/darwin_install_transaction_test.go`, `cmd/wcf-client/msi_context_test.go`, `cmd/wcf-client/service_linux_test.go`
- `cmd/wcf-client/pac_test.go`, `cmd/wcf-client/policy_cache_test.go`, `cmd/wcf-client/config_test.go`
- `extension/test/manifest-permissions.test.mjs`
- `deployments/macos/test-app-launcher.sh`, `deployments/macos/test-uninstall-retry.sh`
- `deployments/macos/aggregate-qualification.py`, `deployments/macos/validate-qualification.py`, `deployments/macos/test_aggregate_qualification.py`, `deployments/macos/test_validate_qualification.py`, `deployments/macos/test-smoke-pristine-refusal.sh`
- `scripts/qa/macos-client-smoke.sh`, `scripts/qa/macos-chrome-extension-install.py`, `scripts/qa/test_macos_chrome_extension_install.py`
- `scripts/qa/linux-client-smoke.sh`, `scripts/qa/linux-client-fedora-smoke.sh`, `scripts/qa/linux-installed-product-journey.sh`
- `scripts/qa/linux-extension-native-smoke.sh`, `scripts/qa/linux-extension-cdp.py`, `scripts/qa/linux-extension-product-journey.py`

Platform documentation scope transferred from root:
- `deployments/macos/README.md` (MSI/extension README files do not exist; no new files are needed)
- `docs/desktop-enforcement-runtime.md`, `docs/linux-client-admin-portal-qa.md`, `docs/linux-client.md`, `docs/linux-self-hosted-runner.md`
- `docs/macos-client-qa-handoff.md`, `docs/macos-client.md`, `docs/macos-self-hosted-runner.md`
- `docs/windows-release-qa.md`, `docs/windows-self-hosted-runner.md`

- [v] Audit presentation, exact installer metadata, service ownership, extension qualification and trust identities before source changes.
- [v] Apply supplied identity to current UI/icon surfaces and product copy; preserve semantic status colors.
- [v] Add narrow Linux old/new service-template compatibility and Windows shortcut-component migration.
- [v] Update new-enrollment defaults and retain both control-plane bypass hosts.
- [v] Update qualification expectations and platform docs without rewriting historical evidence or actual paths.
- [v] Run native contracts, extension type/build/tests, and inspect rendered native/extension UI; report exact limitations to root.
- [v] Review and hand off the uncommitted lane diff to root for coordinated full validation and publication gates. Root owns the final independent review and exact-candidate full suites.

- [v] Create isolated branch/worktree at exact main ae34932 and inventory visible
  branding, site assets, generated copy and operational identity references.
- [v] Read official live branding, inspect rendered screenshot/computed tokens,
  and retain original SVG/PNG assets. User selected gateway.bypasslabs.ai.
- [v] Independently run complete baseline tests on unmodified exact main (35 Go packages, 202 frontend, 156 extension, 276 browser passed; 6 opt-in skipped).
- [v] Replace gateway copy, metadata, marks, typography and brand colors across
  English/Russian marketing, auth, onboarding, dashboard and support flows.
- [v] Rebrand client, extension and package presentation with reviewed compatibility
  handling; verify that existing enrollment/trust and upgrade state remain usable.
- [x] Activate and verify the new hostname/TLS and external sign-in: blocked on
  Cloudflare DNS/SSL permission and Firebase/Entra console sign-in. Candidate
  URLs and dual-host nginx configuration are prepared; old enrollment origins
  remain intact. No unavailable endpoint is called ready.
- [v] Verify brand inventory and rendered desktop/mobile/light/dark flows, plus
  full Go/web/extension suites and applicable native source/package contracts.
- [v] Independently review all 174 changed files and verify final file hashes;
  no skipped files or open findings.
- [v] Commit the reviewed rebrand and open draft PR #271.
- [ ] Verify exact-head CI; record the final commit and run outcome in PR #271
  and the retained validation record before handing off.
- [x] Merge and verify exact-main deployment/new-domain production journeys:
  blocked until domain/auth activation passes. Native publication also remains
  gated on the established release workflow and native qualification.

Native font additions (approved, self-hosted; existing extension icons packaging retained):
- `cmd/wcf-client/brand-fonts/space-grotesk-latin.woff2`, `cmd/wcf-client/brand-fonts/jetbrains-mono-latin.woff2`
- `extension/icons/fonts/space-grotesk-latin.woff2`, `extension/icons/fonts/jetbrains-mono-latin.woff2`
Font-serving and packaged-font contracts extend the already listed native/extension brand tests.

Root follow-up exact scope: webdemo/test/auth-flow.spec.ts, presentation-controls.spec.ts, download-production.spec.ts; assets/fonts/{space-grotesk,jetbrains-mono}-OFL.txt, docs-assets current product screenshots, README.md. Tests update product assertions and examples only; retain legacy enrollment fixture coverage.

Font license additions: `cmd/wcf-client/brand-fonts/space-grotesk-OFL.txt`, `cmd/wcf-client/brand-fonts/jetbrains-mono-OFL.txt`, `extension/icons/fonts/space-grotesk-OFL.txt`, `extension/icons/fonts/jetbrains-mono-OFL.txt`; embed and serve native licenses beside the fonts.

### Delegated documentation screenshot refresh (independent QA)

Authorized scope: regenerate only the following existing JPG assets through the local candidate UI at127.0.0.1:48082; no pixel editing, production or authenticated-admin mutations.

- `cmd/aifw-demo/webdemo/docs-assets/01-overview.jpg`
- `cmd/aifw-demo/webdemo/docs-assets/02-policies.jpg`
- `cmd/aifw-demo/webdemo/docs-assets/03-policy-detail.jpg`
- `cmd/aifw-demo/webdemo/docs-assets/04-policy-code.jpg`
- `cmd/aifw-demo/webdemo/docs-assets/05-rules.jpg`
- `cmd/aifw-demo/webdemo/docs-assets/06-users-groups.jpg`
- `cmd/aifw-demo/webdemo/docs-assets/08-device-config.jpg`
- `cmd/aifw-demo/webdemo/docs-assets/09-compliance.jpg`
- `cmd/aifw-demo/webdemo/docs-assets/10-audit-chain.jpg`
- `cmd/aifw-demo/webdemo/docs-assets/11-activity.jpg`
- `cmd/aifw-demo/webdemo/docs-assets/13-onboarding.jpg`
- `cmd/aifw-demo/webdemo/docs-assets/15-block-overlay.jpg`

- [v] Match each image to its current caption/context and capture the corresponding candidate UI.
- [v] Inspect replacement screenshots and desktop/mobile light/dark rendering; report unavailable states explicitly.
- [v] Preserve independent evidence and hand assets back before the coordinated full suite.

Root visual follow-up exact file: `cmd/aifw-demo/webdemo/assets/hero-bg.svg` (warm official palette). Font notices are embedded/served with unchanged font binaries.

### Delegated canonical and legacy production qualification

Files: `.github/workflows/super-admin-production-smoke.yml`, `scripts/qa/super-admin-production-smoke.sh`, `cmd/aifw-demo/deploy_script_test.go`, `cmd/aifw-demo/webdemo/test/download-production.spec.ts`, `.github/workflows/public-downloads-production-smoke.yml`, `docs/super-admin-dashboard.md`, `docs/TECHNICAL-ARCHITECTURE.md`, `README.md`, `docs/bypass-rebrand.md`. Root retains nginx and coordinated publication ownership.

- [v] Extend production-origin regressions to require the canonical and compatibility hosts and reject every unapproved credential target.
- [v] Configure mandatory qualification for both exact HTTPS origins; retain no credential redirects and explicit live-test opt-in outside the production workflow.
- [v] Update current product documentation and document official identity sources, compatibility contracts, external hostname/auth blockers, rollout and rollback.
- [v] Run the focused no-database contract suites, inspect the bounded diff, and hand off without committing or changing production.

Visual verification corrections: first brand suite exposed missing canonical metadata on the bespoke EN Downloads/docs pages, unreadable mobile documentation mark sizing, and Russian cost-stat overflow after typography changes. These are corrected in the already scoped pages/styles; tests retain explicit no-overflow and readable-mark checks. First source-unit failure was the obsolete gradient assertion, updated to the required solid brand action.

Additional installer wording regression file: `deployments/macos/test-install-team-pinning.sh` (match neutral signing-team wording while retaining the exact rejection cases).

Root exact follow-up: `cmd/aifw-demo/superadmin_test.go`, `configs/demo/roles.yaml`. Super-admin brand stylesheet uses its existing per-response nonce; only same-origin fonts are allowed, with script restrictions unchanged and test assertions added.

Final browser-suite replan: the stalled-auth test server stalls every unhandled
request, including the new local brand stylesheet. Extend the existing
`auth-flow.spec.ts` fixture with exact real stylesheet/font routes while keeping
all stalled API behavior and timeout assertions. Preserve the initial failed run
and rerun focused cases, then the full suite. Also finish display-name consistency
in the already scoped `login.html`, `onboarding.html`, `app.html`,
`get-started.html`, and the onboarding heading assertion in
`presentation-controls.spec.ts`: use Bypass Gateway Client in prose, preserving
the literal installed `/Library/Application Support/WebCook/WCF Client` paths.

Visual-baseline follow-up after the complete browser run: preserve its seven
failures as evidence. Update the intentional font expectations in the existing
`presentation-controls.spec.ts` and the two explicit light-theme paper-color
expectations in `cmd/aifw-demo/webdemo/test/presentation.spec.ts`. Keep the
functional, layout, theme, and screenshot assertions unchanged. Independently
inspect and regenerate these exact rendered snapshots on their actual platforms:
- `cmd/aifw-demo/webdemo/test/workspace.spec.ts-snapshots/landing-overview-darwin.png`
- `cmd/aifw-demo/webdemo/test/workspace.spec.ts-snapshots/landing-security-darwin.png`
- `cmd/aifw-demo/webdemo/test/workspace.spec.ts-snapshots/landing-compliance-darwin.png`
- `cmd/aifw-demo/webdemo/test/workspace.spec.ts-snapshots/landing-engineering-darwin.png`
- `cmd/aifw-demo/webdemo/test/workspace.spec.ts-snapshots/landing-business-darwin.png`
- `cmd/aifw-demo/webdemo/test/workspace.spec.ts-snapshots/landing-overview-linux.png`
- `cmd/aifw-demo/webdemo/test/workspace.spec.ts-snapshots/landing-security-linux.png`
- `cmd/aifw-demo/webdemo/test/workspace.spec.ts-snapshots/landing-compliance-linux.png`
- `cmd/aifw-demo/webdemo/test/workspace.spec.ts-snapshots/landing-engineering-linux.png`
- `cmd/aifw-demo/webdemo/test/workspace.spec.ts-snapshots/landing-business-linux.png`

Category-specific lens accents and masked live-counter regions remain as before;
the changed global palette, typography, and product mark require new baselines.

Canonical/legacy lane results: the new origin/allowlist regressions failed against the original script, then the focused `TestProductionSuperAdminSmoke*` Go tests passed. Shell syntax and the assigned-file diff check passed. All three local public-download gate browser fixtures passed (15.2 s), including corrupt-byte and media-type negatives. Live canonical/legacy tests were not run; DNS, TLS, Firebase, and Entra activation still require the recorded administrator access. Source remains uncommitted for coordinated root review.

Native lane final evidence: `/Users/stepan/dev/walter-qa-evidence/2026-10-16/bypass-rebrand/native/native-validation.json`
and `visual-check.json` (12 light/dark desktop/mobile native and actual temporary
unpacked-extension views). `go test ./cmd/wcf-client ./cmd/wcf` passed; extension
157 tests, typecheck and build passed; 55 macOS qualification and seven Chrome
installer-helper tests passed. Linux service ownership/migration/default/PAC/asset
contracts passed in an ephemeral networkless Ubuntu container. Windows amd64
client test binary cross-compiled successfully after Go cache access approval.
macOS app-launcher and uninstall-retry fixtures passed; the latter explicitly
skipped its real root-permission subcase (`sudo -n` unavailable). The signing-team
fixture stopped before payload checks at `active macOS console identity is
unavailable`; do not count it as passed. No VM mutations, package installation,
publication or enrollment. Root corrected the overlay SVG backplate size after
handoff and owns its final screenshot and exact-candidate regression run.

Native evidence recovery: the original `.qa-artifacts` parent was relocated to
an external-volume symlink; the native evidence subdirectory was absent from
that archive. The lane did not delete or move it. All 12 visual views were
re-captured read-only from retained preview inputs to the stable native evidence
directory above; input/artifact SHA-256 manifests and the capture harness are
retained there. `native-validation.json` distinguishes recovered earlier tool
results from the new captures and links byte-for-byte copies of root’s real
final Go/extension logs. Recovery performed no installers or VM operations.

### Local rebrand validation results

The final managed browser suite passed 283 tests with zero failures/flaky tests;
seven explicit opt-in checks remain skipped (real Activity, four installed Linux
journeys, and the two live public origins). The baseline passed 276 tests with six
opt-in skips. No failing assertion was removed: the stalled-auth fixture now
serves the real local brand dependencies, and reviewed typography/paper/screenshot
expectations match the intentional new identity.

`make all` passed (35 tested Go packages, seven without tests, vet and builds),
202 frontend tests passed, and 157 extension tests plus typecheck/build passed.
The final embedded web assets also passed the focused demo-package Go suite.
All ten workspace screenshots were independently inspected and passed unchanged
comparisons on their actual Darwin and Linux arm64 platforms. The Linux container
used a local loopback relay to provide the secure browser context required by the
existing app; failed amd64 emulation was not counted as qualification. Native
Linux amd64 remains an exact-head CI gate. Twenty-five release-workflow contracts,
secret scanning and whitespace checks passed. Platform/signing limitations above
remain explicit; these local results do not activate the new domain or publish
native packages.

Review covers 174/174 final changed paths: 74 web, 90 native/extension, nine
canonical/legacy rollout files and this task record. OCR selected 83 paths;
excluded binary/document/test files and its unenumerated apple-touch icon were
reviewed directly. Evidence is retained under
`/Users/stepan/dev/walter-qa-evidence/2026-10-16/bypass-rebrand/`.

Exact-head CI follow-up: run38989075909 reproduced staticcheck ST1005 on the two
new proper-name error strings in `cmd/wcf-client/msi_context.go` (lines40/57).
Prefix each with lowercase `the`, preserving the Bypass Gateway Client name and
all ownership/routing conditions. Re-run staticcheck and the native package tests;
independently review the two-line source delta before the next CI commit.

The two-line CI correction passed the complete local staticcheck command and
fresh native package tests (client14.570s, CLI0.072s). Independent review found no
issues, and all other89 native file hashes remain unchanged. The first CI run is
retained as a failure, not counted as acceptance. Draft PR #271 remains blocked
from merge on the DNS/TLS/Firebase/Entra prerequisites described above.

The first CI run also found an onboarding download-card height regression and
five Linux screenshot differences. Native Linux reproduced the unchanged layout
assertion with fonts fully loaded: the wrapped macOS subtitle made its row
73.1875px high. In the already scoped `onboarding.html`, set the download title's
line height to1.3 so the existing desktop72px limit remains satisfied without
truncation or altered copy. Retain the failing CI/local evidence and verify EN/RU
desktop/mobile, existing focused tests and the affected web suites. Inspect the
actual AMD64 screenshot differences before deciding whether their platform
baselines or source typography need adjustment; do not relax image tolerances.

Screenshot diagnosis: the CI runner is Ubuntu Resolute AMD64 (FreeType2.14.2,
fontconfig2.17.1), while the local ARM64 browser container is Ubuntu Noble
(FreeType2.13.2, fontconfig2.15.0). All fifteen actual/expected/diff images were
reviewed. Bundled Latin typography matches; existing checkmark/play symbols and
inline-code browser fallbacks have different metrics, shifting subsequent chips
and the Engineering rail. No new clipping, missing assets or global layout defect
was found. Use the five inspected actual images from exact-head CI38989075909 as
the canonical Linux runner baselines; retain Noble captures as separate platform
evidence. Darwin baselines and all masks/tolerances remain unchanged. The next
exact-head CI run must prove the canonical comparisons. No platform fonts are
added or source behavior changed to manufacture matching screenshots.


## Task: Four-language Gateway localization

Base c371ebdb62e747c6a05896bcc9da69b8b0f37650; branch feat/gateway-localization-20261016 stacked on the reviewed Bypass rebrand. Existing production and rebrand preview stay unchanged.

Contract: English is the unprefixed public default regardless of browser headers or legacy browser-global storage. Explicit ru/es/ar paths select complete public journeys; legacy explicit lang links remain compatible without saving a preference. Dashboard default is a durable, authenticated, provider-separated per-user preference (English if unset). Explicit localized links override the current view, not the saved default. Language setting is available to every signed-in user and does not change tenant policy. No language switcher on public landing pages. Neutral international Spanish; Modern Standard Arabic, including RTL, Arabic font, bidi isolation and locale/plural formatting. No changes to security verdicts, product/legal identifiers, installed clients, OAuth redirect identities or policy authority.

## Files and ownership
- Root: tasks/todo.md; docs/localization.md; new cmd/aifw-demo/webdemo/assets/locale.js and tests; assets/brand.css, styles.css, main.js; self-hosted Arabic font+OFL; app.html runtime/settings/formatting/dynamic text; bootstrap.js, i18n.js, workspace.html/css and formatting consumers as identified; all public EN/RU HTML headers/nav/links; new es/ar index/platform/security/productivity/cost-savings/contact/docs HTML; localized documentation interactions; browser and unit regression assertions affected by intentional control changes; no unrelated snapshot updates.
- Backend agent: cmd/aifw-demo/server.go, wiring.go, routes_test.go; new localization.go/localization_test.go and user_preferences.go/user_preferences_test.go/user_preferences_integration_test.go; internal/store/migrate/sql/0044_user_preferences.sql and versionpin.go. Strict path and API contracts, PG/memory stores, migration and auth isolation tests first.
- Translation agent: new webdemo/locales/app.js and workspace.js; full catalog/variable/markup parity, glossary review; private extracted source remains evidence only.
- QA/auth lane after baseline: login.html, onboarding.html, get-started.html, ru/get-started.html; new locales/login.js,onboarding.js,get-started.js; auth-callback.js, join-flow.js/auth-session.js only where localized safe return paths require it; matching unit/browser tests. Scope finalized before implementation.

## Checklist
- [v] Freeze fresh full c371 baseline in isolated walter_localization_test, port48083: Go/build, frontend202, extension157/type/build, browser283pass7opt-in-skips; prior ENOSPC interruption retained.
- [v] Add authenticated language preference persistence and migration44: strict browser identity, provider separation, CORS/lifecycle tests, memory concurrency, PG restart/upsert/constraints and protected downgrade verified.
- [v] Add bounded locale routing, legacy query compatibility and embedded asset handlers; all four dynamic page shells plus aliases/query precedence verified.
- [v] Finish the complete static public page and locale asset route matrix after frontend-owned ES/AR pages and all catalogs are present; all four languages and six modules passed focused Go route checks.
- [v] Add shared locale resolution/link helpers, preserving query/hash and auth trust boundaries; pure-function tests and complete auth handoff checks pass.
- [v] Translate complete catalogs and public content; verify key, placeholder, markup and intentional technical-literal parity.
- [v] Add dashboard default-language setting with save/error/session behavior; remove landing switches. Eighteen focused Settings cases and independent cross-account/two-tab probes pass.
- [v] Apply Arabic RTL, readable self-hosted Arabic typography, logical layout and technical-value isolation.
- [v] Verify public EN always default, direct/deep locale links, auth/onboarding continuity, per-account preference reload and separation, invalid locale rejection, all four desktop/mobile layouts and visible errors.
- [v] Run full local post-change suites and Go integration, inspect screenshots, independently review source/language quality, and submit the candidate to trusted Linux CI. Final CI status is tracked by PR#272 checks.
- [v] Commit verified checkpoints, publish dependent draft PR#272, and leave the database-backed local preview running at127.0.0.1:48083. Preserve canonical-host activation blockers; no deployment while DNS/auth is blocked.

## Backend scope addendum (root approved; baseline GO received)
- Extend explicit language acceptance and deterministic localized demo content in `cmd/aifw-demo/scenarios.go`, new `scenario_locales.go`, `fakellm.go`, new `demo_response_locales.go`, `server.go`, `upstream_real.go`, `onboarding_policy_suggest.go`, `scenario_contract_test.go`, `join_api_test.go`, and new `onboarding_policy_locale_test.go`; add directly related pure-function tests in new `demo_response_locales_test.go` and `scenario_locales_test.go`.
- Extend `cmd/aifw-demo/help_chat.go` and `help_chat_test.go` for supported es/ar requests and localized unavailable messages; change only `handleAdminAISuggest`'s AI-unavailable display fallback in `cmd/aifw-demo/admin.go`.
- Use the existing exact scripted-prompt canonicalization to preserve tools/verdicts for all four catalog languages. Keep raw spaced-letter and Cyrillic-homoglyph payloads inside translated framing; preserve opaque identifiers, fixture names, configured policy names, verdict/reason codes and live tool/model content.
- Localize deterministic scenario titles/descriptions/prompts, known scripted display prose and onboarding draft fallback prose. Real upstream responses remain upstream-generated; add fixed supported-language system instructions, never arbitrary request interpolation or post-hoc machine translation.
- New asset routes include `/assets/fonts/noto-sans-arabic.ttf` (`font/ttf`) and `/assets/fonts/noto-sans-arabic-OFL.txt` along with `/assets/locale.js` and all six `/locales/*.js` modules (including join). Actual translated modules and official font are supplied by their owners before embedding/green verification.
- Implement and verify the authenticated GET/PUT `/api/user/preferences` contract early; JSON is exactly `{ "language": "en|ru|es|ar" }`, provider-separated verified identity, no tenant/admin role requirement, GET does not create rows, URL overrides do not save preferences, and database failures do not masquerade as a successful save.
- Fresh browser baseline passed after ENOSPC/reboot; backend edits started only after root GO. Initial RED evidence is retained separately from focused green checkpoints.

## Reboot recovery and implementation detail
- Original browser baseline was interrupted by ENOSPC and PostgreSQL SQLSTATE53100; keep it as incomplete under baseline/interrupted-enospc. Five non-browser scopes passed. Only the missing full browser scope is rerun from unchanged c371, with a 20GiB disk guard and 1800s deadline.
- Original three workers resumed; no duplicate workers. PostgreSQL restored by system; no production or VM changes.
- Additional root files: webdemo/api.js (uncached authenticated preference GET/PUT), test/locale.spec.js, test/localization.spec.ts, scripts/localize-public.py, webdemo/locales/public.json. Public pages are generated at development time from reviewed catalogs; no runtime translation service or new runtime dependency.
- Existing app EN/RU catalog and translation lookup move to module scope so member/individual workspaces can share the same language setting; app.js supplies the new ES/AR catalog. Keep view-specific rendering inside its existing authenticated initializer. Personal Settings is available in the account menu and limited-workspace settings. Save writes only the verified user's preference; failures remain visible and do not pretend success. Public demo may preview a language, but never writes an account preference.
- The backend lane additionally localizes deterministic help-chat copy, AI-unavailable feedback and existing demo scenarios. Exact files are recorded in its staging plan. It must preserve canonical attacks, tools, policy decisions and live model outputs.

- Language validation remains a narrow script check: Arabic mirrors existing Cyrillic validation; English and Spanish share Latin-script acceptance. No Spanish function-word heuristic or provider prose rewriting. Requested generation language comes from a fixed supported-language system instruction.


## Backend localization checkpoint
- [v] Translate all 90 scenario titles/descriptions and 24 distinct prompts into neutral Spanish and Modern Standard Arabic. Verify four-language catalog completeness and all 360 tool/verdict/reason contracts through the scripted API; preserve exact attack payloads and fixture identifiers.
- [v] Localize deterministic draft/help/error/scripted response copy and request fixed upstream languages. Keep existing policy authority, actual tool data and live model output intact; a local provider fixture proves its English response is not rewritten.
- [v] Pass focused backend Go checks, preference race checks and migration unit checks. PostgreSQL preference integration passed against isolated `walter_localization_test`; migration44 remains, test rows were cleaned up, and the DB was handed back to root.
- [v] Complete the shared frontend route/asset matrix, full local post-change suites and independent review with the remaining localization lanes. No production rollout or canonical-host activation is claimed.
Evidence: `walter-qa-evidence/2026-10-16/localization/backend-checks/` retains initial RED, focused GREEN, PG integration and migration logs. A source checkpoint is not full-feature acceptance.

Localization scope clarification: `webdemo/join.html`, new `webdemo/locales/join.js`, and focused join/auth browser fixtures belong to the auth/onboarding owner. Joining is part of the complete localized public and invitation journey. Backend serves the sixth `/locales/*.js` module through the same exact asset allowlist. Preserve provider callback registration and opaque invitation fields.

Public generation validation adds `scripts/test_localize_public.py`, `webdemo/locales/public-context.json`, and `webdemo/locales/public-interactive.json`. Context overrides preserve complete grammatical paragraphs with their original semantic tags and destinations; interactive mappings change display explanations without changing policy enums, tools, models, or compiled configuration.

## Governed AI rule output localization (root-approved bounded scope)
Files: `cmd/aifw-demo/policy_management_api.go`, `policy_ai_authoring.go`, new `policy_ai_locales.go`, new `policy_ai_locale_test.go`.
- [v] First reproduce rejected language payloads, missing fixed output-language instructions, untranslated deterministic feedback, and replay language isolation with focused tests.
- [v] Add optional exact-enum `lang`; omitted/explicit English share the legacy request fingerprint, while distinct non-English output languages remain distinct idempotent requests.
- [v] Localize new proposal display text and gateway-authored clarifications/errors; use fixed language instructions for both model paths. Preserve provider text, IDs, actions, conditions, exceptions, approval/provenance and human-review gates.
- [v] Preserve English-only action/negation/grounding authority. An ungrounded instruction returns a localized explanation that governed AI rule instructions currently require English, with the localized manual editor available. This feature does not claim multilingual policy interpretation.
- [v] Run existing policy authoring tests plus focused locale/replay/security regressions before a separate checkpoint commit. Root owns frontend limitation copy and payload integration.

Focused policy/authoring and complete locale page/asset matrix checks passed (0.133s). Initial failure and final green logs: `walter-qa-evidence/2026-10-16/localization/backend-checks/policy-ai-locale-red.log` and `policy-ai-routes-final.log`. No language grammar, scope authority, existing audit prose or upstream response rewriting was introduced. Full feature acceptance remains with the coordinated frontend/CI pass.

## Localized Downloads canonical and setup greeting follow-up
Files: `cmd/aifw-demo/localization.go`, `localization_test.go`; `internal/setup/handler.go`, `conversation.go`, new `locale_test.go`.
- [v] Preserve the exact public canonical origin and inject the locale into only the shared Downloads canonical path; route regression must reject host-header/query influence.
- [v] Accept optional exact `lang` on setup start, retain only an in-memory display language, and append a fixed supported-language instruction for greeting and subsequent responses. Preserve tenant authorization, tool schemas, technical values, config builder and apply authority; no provider-content rewriting.
- [v] Verify default-English compatibility, invalid-language rejection before LLM/state creation, localized failure text and unchanged tool/config behavior; run existing setup and related route/auth tests before checkpoint.

Locale continuity follow-up includes `webdemo/drawer.js` and `test/drawer.spec.js`: localize the compliance iframe and standalone fallback through the shared explicit-link helper; preserve embed parameters. Setup start API caller coverage stays in `api.js` and `test/api-auth.spec.js`. RED reproduced both missing languages; focused GREEN passed29 tests. App sign-out and storage-event redirects preserve the view language without modifying provider callback registration.

Setup package passed with race detection (1.027s); focused complete locale/routes and control-plane auth checks passed (0.224s). Localized Downloads canonical RED then GREEN retained. Selected conversation language stays in memory only; no persisted account preference or configuration identifier is changed.

## Account-isolation review corrections
Files: app.html, api.js, test/localization.spec.ts, test/api-auth.spec.js; auth owner login/join/onboarding and related tests.
- [v] Reproduce and fix saved-language leakage on logout: keep only an explicit visit override; an unprefixed account visit returns to English public sign-in. All three workspace roles verified.
- [v] Bind preference loading/saving to the current credential. Reject stale session/preference responses, never overwrite a newer sign-in token, and reload before a stale Settings form can write. Browser races and A→B replacement verified.
- [v] Prevent an expired preference response for account A from signing out replacement account B. API regression reproduced RED, then GREEN while normal401 behavior remains covered.
- [v] Preserve explicit English through all authenticated login/join/onboarding destinations without marking ordinary public English links or changing registered OAuth callbacks.
- [v] Complete display-only dashboard copy integration with AST occurrence restrictions; preserve semantic state strings, demo category fields, security enums and historic/user evidence. Final targeted checks preserve16 protected functions,159 API calls/arguments,172 guard predicates and150 selectors;336 interpolation/escaping cases pass. Full frontend234 tests pass on the frozen copy.

Public generation checkpoint902f16e passed four generator tests and independent ES/AR review of28 page/viewport cases. Five reported defects were fixed and rechecked at390/1280/1366/1440. The current full feature still awaits final integration/full suites.

Final auth scope includes `test/auth-redirect-wiring.spec.js` for its exact shared-helper import contract. Auth checkpoint9189dc6 passed86 browser cases and47 focused units. Root full frontend suite234/234 passed after display-source expectations moved to their precise catalog bindings; authority/selection/idempotency assertions remain intact.

The independent review reproduced schedule-dependent renewal loops between two tabs. Async session/preference credential mismatches now stop at a localized Retry state, while a stale Settings submit reloads before any write. Independent exact-source probes close all findings: five race cases (zero automatic reloads), six explicit-only logout cases, six complete language handoff chains and four callback/public exclusions. Eighteen Settings/browser cases pass, including public-demo preview without any preference request.

Final populated-dashboard review covers56 ES/AR desktop/mobile states. Complete remaining active Overview/Applications/Policies labels, accessible names, singular Spanish rule badges and automatic direction on raw provider/user prose before source freeze. Preserve all raw evidence and machine values. An additional pending-workspace handoff regression reproduces explicit English being lost between app and join; use the shared authenticated-target helper and retain the Arabic path-precedence control. Browser evidence retains the initial invalid pending fixture separately from the valid RED reproduction.

CI publication detail: the protected CI caller and engine accept only PR bases `main` or `develop`, with no manual dispatch. Publish the localization branch as a dependent draft against `main`, clearly identifying prerequisite draft#271 and its included branding commits, so the unchanged trusted workflow can validate the complete candidate. Do not merge either draft or activate the host while the existing DNS/TLS/identity-provider holds remain. No workflow trust rules are widened for this task.

The pending-workspace explicit-English regression now passes with the Arabic path-precedence control (2/2). The same authenticated-target helper is used by personal Settings' Join organization action; its additional browser regression passes without preference writes. The final catalog adds82 bound four-language keys, including active Overview and policy presentation. Raw Activity and managed-rule prose use `dir=auto`; technical values remain literal. Independent visual closure and complete frozen-source acceptance are the remaining gates.

Frozen4445d1f acceptance: make all, frontend234, extension157/type/build, generator4, PostgreSQL preferences and preference race checks pass. Full browser run completed321 passed/26 failed/7 pre-existing opt-in skips. Preserve its report before corrections: actual defects include double-escaped review caption, an accidental Retry catalog override and the sync-message helper's lexical scope. Correct these and restore original English heading contracts; retain localized policy display labels. Independent follow-up verifies four layout fixes on18 states. Russian caret failure is a test precondition: Home does not move the caret on this platform; use ArrowLeft and assert the selection before and after refresh.

Additional acceptance files in scope: `test/download-production.spec.ts` bounded fixture locale-script routes; `test/activity-extension-real.spec.ts` replaces its removed language toggle with an explicit localized link (live qualification remains opt-in); five Darwin workspace snapshots after inspecting the intentional removed language controls. Update existing presentation fixtures for localized paths, new first Settings menu item, fresh-visit staged-state setup and translated display copy while preserving authority, count, focus, checksum and publication assertions. No screenshot tolerance or mask changes. Complete a clean full rerun and exact-head trusted CI after these verified corrections.

Acceptance correction checkpoint: all26 previously failing browser cases now pass against the managed database-backed server; allfive Darwin screenshots pass after reviewed header-only updates. Frontend234 tests also pass. Independent review confirms the sync helper shares the escaping function scope and test updates preserve publication, checksum, counts and focus contracts. Align the remaining negative mode-display assertion with its localized label; full final acceptance remains pending.

Final active-path audit also identified four remaining English bindings in Audit revision inspection/restore. Bind the export caption and no-message failures to existing translated helpers, preserving escaped provider errors, correlation references, 409 handling and all rollback payloads. This bounded four-line correction remains inside app.html localization scope.

CI integration follow-up scope: `internal/store/migrate/sql/0044_user_preferences.sql` and `internal/store/pgstore/pgstore_integration_test.go`. The pgstore harness uses independent Goose ledgers but shared fixed-demo tables. Match existing migrations with idempotent table creation and add a regression proving replay preserves saved preferences and the nonempty downgrade refusal. Private RED/GREEN and complete pgstore/preferences/migrate checks are retained in `localization/migration44-ci-fix/`. Do not bypass schema checksums; use a fresh isolated final acceptance database after the prior browser run.

Frozen5636711 complete local acceptance passes: Go/build,234 frontend,157 extension/type/build,4 generator,preference integration/race,347 browser passed with7 unchanged opt-in skips. CI caught the migration-replay issue above; full acceptance and exact-headCI continue on the corrected candidate.

Linux snapshot follow-up scope: the five `test/workspace.spec.ts-snapshots/landing-*-linux.png` baselines. Original CI39000771840 completed342 browser passes,7 unchanged opt-in skips and exactly5 intentional header screenshot failures;234 frontend tests,Go/security and extension passed. Compare all expected/actual/diff artifacts before accepting generated Linux baselines; do not edit image content or change tolerances/masks.

## Localization acceptance results

Corrected84237eb passes fresh-database Go/build, complete pgstore/migrate integration, durable-preference integration, and347 browser tests with7 existing opt-in skips. The unchanged frontend/extension trees retain234 frontend and157 extension tests/type/build passes;4 public-generator and preference race checks passed. The live preview additionally proves a Settings save persists across independent browser contexts, explicit Arabic URLs leave the saved Spanish preference intact, and the original test-account default is restored. Public English remains default under a Spanish browser locale; allfour landing languages have correct direction and no language switcher or overflow. Final trustedCI results are maintained on [PR#272](https://github.com/webcook-ai/walter/pull/272), which depends on draft#271. DNS/TLS and Firebase/Entra activation remain deployment holds.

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


## Task: Localize pending download details and Spanish enforcement readiness (2026-10-18)

Files: `cmd/aifw-demo/webdemo/get-started.html`, `cmd/aifw-demo/webdemo/locales/get-started.js`, `cmd/aifw-demo/webdemo/test/download-onboarding.spec.ts`, `tasks/todo.md`.

- [v] Preserve unchanged exact-9b50 frontend unit and managed browser baselines: 234/234 unit tests; 347 browser passes, seven existing skips, zero failures/flaky. The known old real-server fixture orphan required ownership-proven SIGTERM cleanup; task DB reached zero connections and was dropped, and the managed listener stopped.
- [v] Add eight actual-page held-metadata regressions: old product source passed both English cases and failed all six RU/ES/AR cases on English pending copy. No skips/flaky cases; task database and listener cleaned naturally.
- [v] Localize all 54 pending metadata values/assurances with signing/distribution distinction, and correct only the Spanish policy-enforcement readiness clause; exact product diff reviewed privately before application.
- [v] Verify eight new browser cases and all 22 existing Downloads cases, plus 234/234 frontend unit/catalog tests; no failures, skips, or flaky focused cases. Arabic mobile and all four pending-state screenshots were reviewed. Root will run one full after-browser suite after normally combining this fix with the separately owned relative-time fix from the same exact baseline.
- [v] Obtain independent source review and freeze the locally committed checkpoint; root reviewed all four files, exact composition, unchanged prior tests, and ES/Arabic screenshots (`root-review.json`). No push, merge, domain, provider, or VM changes.

Scope excludes dashboard relative-time grammar, glossary preferences, inherited documentation copy, feature-branch refresh, and all deployment changes. Original draft checkout and branches remain untouched.


## Results: Pending download localization checkpoint (2026-10-18)

All 54 pending artifact labels now use the selected locale, preserving signing versus distribution wording and English defaults. The Spanish macOS instructions explicitly wait for policy enforcement readiness. Metadata loader/validation code, download URLs, enabled-state rules, credentials, domains, and backend routes are byte-unchanged. Existing browser test bytes are preserved; eight real-page cases were appended.

Exact parent 9b50a377: unchanged baseline 234 unit passes and 347 browser passes with seven existing opt-in skips, zero failures/flaky. New regression RED: two English passes and six RU/ES/AR failures on old-source English pending text. After: eight new cases plus 22 existing Downloads cases passed, and all 234 unit/catalog tests passed. Focused runs naturally ended with zero task-DB connections, dropped databases, and stopped listeners. Baseline alone needed the documented ownership-proven cleanup of the inherited real-server fixture child; that separately repaired helper is not changed here. Full after-browser acceptance is reserved for root's combined Downloads/relative-time candidate.

Private evidence: `/Users/stepan/dev/walter-qa-evidence/2026-10-18/remaining-issues/localization-download-pending/`. Static marketing-page regeneration is unnecessary because all four get-started routes serve the shared runtime HTML/catalog. No PR, branch refresh, DNS/auth configuration, production, or VM mutation was performed.


# Task: Correct ES/MSA relative-time grammar (2026-10-18)

Files: `cmd/aifw-demo/webdemo/app.html`, `cmd/aifw-demo/webdemo/test/relative-time.spec.js`, `tasks/todo.md`.

- [v] Preserve exact9b50 provenance and root-owned full browser baseline (347 passed,7 opt-in skips); run existing frontend unit baseline and the new actual-source regression file RED before product changes.
- [v] Add one count/unit formatter for the three source consumers, using native ES/AR grammar while preserving EN/RU templates, caller rounding/thresholds, invalid/future/now behavior, numeric14 chart input, existing direction/layout and fmtTimeAgo.
- [v] Run focused RED/GREEN, full units/catalogs on host default and Node24; collect focused EN/ES/AR real-page synthetic-fixture rendering without shared services.
- [v] Review exact three-file diff, preserve final hashes/results and commit the verified checkpoint without push; root owns combined full browser validation/integration.

## Results

Existing frontend baseline234/234 passed. The new actual-source regression file failed17 of38 cases before the formatter change and passed38/38 afterward. Full frontend/catalog suites pass272/272 on Node26.8.2 and Node24.21.0 (both ICU78.3), with no skips. Six synthetic local-page rendering cases pass for EN/ES/AR at1440/390; current Activity rows/details and the Overview numeric14-day caption fit without overflow or browser errors. The legacy Overview event expression is covered by unit tests, not claimed as a current routed UI journey. Exact EN/RU abbreviations, caller rounding/thresholds, timestamp guards, fmtTimeAgo and chart direction/layout remain unchanged. Root-owned exact9b50 browser baseline347 passed/7 existing opt-in skips is reused by explicit instruction; root owns the combined final full browser suite and integration. Private evidence: localization-relative-time-implementation/{REPORT.md,SUMMARY.json}. No push, shared service, provider or VM work.

# Task: Correct ES/MSA Guided policy counts (2026-10-18)

Files: `cmd/aifw-demo/webdemo/app.html`, `cmd/aifw-demo/webdemo/locales/app.js`, `cmd/aifw-demo/webdemo/test/policy-counts.spec.js`, `tasks/todo.md`.

- [v] Record exact c2c142e base and full272-unit baseline; add actual-source focused regression and retain RED before product changes.
- [v] Extend existing ES/AR metric forms for policy tools/models/data scopes/topics, with a narrow optional Arabic oblique-dual argument; preserve existing defaults and original EN/RU consumer branches. Correct only the ES/AR neutral conflict captions.
- [v] Verify summary, health and accordion phrases for0/1/2/3/11, construct-state scope dual, unchanged default metrics/EN/RU markup, full units/catalogs and scoped ES/AR desktop/mobile rendered evidence. Members/matches remain separate.
- [v] Correct the reviewed guard-caption boundary: its verb prefix requires Arabic oblique dual, while access captions remain standalone. Add full-caption actual-source RED/GREEN and rendered full-caption assertions, preserving initial candidate evidence.
- [v] Root reviewed the corrected exact four-file patch, verified the frozen evidence hashes and inspected ES/AR mobile rendering before this checkpoint. Root owns full browser integration acceptance; no push or shared-service changes.

## Results

Full frontend baseline272/272 passed. The original actual-source regression reproduced9 failures with7 preservation controls passing. Initial candidate16/16 focused and288/288 full results remain preserved separately. Root review then found the Arabic verb-prefixed guard dual; the new complete-caption test reproduced exactly1 failure in24 cases before its correction. Final focused24/24 and full frontend/catalog296/296 pass on Node26.8.2 and24.21.0 (ICU78.3), with no skips. Two test-harness mistakes are retained separately and are not counted as product RED. Four local synthetic ES/AR1440/390 rendering contexts pass16 count states, including full guard-caption assertions, normal selector navigation and no overflow/page errors/network mutations. Existing mobile accordion ellipsis, policy data and original EN/RU expression branches remain unchanged. Final private evidence: localization-policy-counts/final-candidate/{REPORT.md,SUMMARY.json,candidate.patch}; initial evidence is preserved in its parent directory. Root verified the final frozen manifest and source before committing; the combined full browser suite remains pending.


## Task: Correct ES/MSA member and rule-match row counts (2026-10-18)

Files: `cmd/aifw-demo/webdemo/app.html`, `cmd/aifw-demo/webdemo/test/policy-row-counts.spec.js`, `tasks/todo.md`.

- [v] Create isolated child of reviewed `0db403fb` and verify fresh full frontend baseline: 296 tests pass. Reuse the prior exact-c2 full browser baseline (355 pass, seven opt-in skips) as coordinated.
- [v] Execute the actual policy/rule renderers in new regressions; preserve meaningful old-source RED for ES singular and Arabic count/label forms, with EN/RU compatibility controls.
- [v] Correct only the two row consumers using existing metric forms/helpers, preserving numeric emphasis, zero class/truthiness, escaped localized copy, live data sources, and complete EN/RU expressions.
- [v] Verify focused and full frontend units; 27 focused / 323 full pass, and all four real-page ES/AR 1440/390 runs pass counts, zero/bold behavior, escaping, refresh, and RTL fit. Root owns the final combined full browser run.
- [v] Obtain independent final source review and commit this isolated checkpoint locally; root reviewed all three files, exact hashes/logs, and Arabic mobile/Spanish desktop screenshots with no findings. No push, PR, domain, provider, or VM changes.

## Results — ES/MSA member and rule-match row counts

Fresh parent baseline: 296 frontend tests pass. The 27 new whole-renderer regressions reproduce nine old-source failures with 18 compatibility/control passes, then all 27 pass; full final frontend suite: 323 pass. Four isolated actual-page browser runs cover ES/AR at 1440/390 with synthetic GET-only API data, counts 0/1/2/3/11/1000, unchanged zero/bold semantics, escaped raw names, numeric coercion, ordinary reload refresh, and no page/console errors, outbound requests, mutations, or document overflow. All eight screenshots inspected. The observed Spanish desktop `1000 coincidencias` cell can overlap the neighboring control; its text and CSS are unchanged by this grammar fix, so this separate existing layout observation is not claimed fixed. Root owns the final combined full browser run; no standalone full-after-browser claim or deployment/provider/native acceptance.

# Task: Correct remaining Guided count captions in ES/MSA (2026-10-18)

Files: `cmd/aifw-demo/webdemo/app.html`, `cmd/aifw-demo/webdemo/locales/app.js`, `cmd/aifw-demo/webdemo/test/policy-counts.spec.js`, `tasks/todo.md`.

- [v] Establish fresh296-unit baseline on exact0db403f and add whole-caption source regressions RED before product edits.
- [v] Correct only ES/AR Guided rules/advanced/scope-picker label:value captions and the bounded catalogue agreement templates; preserve full EN/RU expressions, numeric values, ratios, health gates, escaping and policy behavior.
- [v] Run focused RED/GREEN and full units/catalogs; collect ES/AR1440/390 real-page synthetic rendering for singular, mixed1of3, zero omission and scope picker.
- [v] Freeze exact four-file patch/results for root review before commit. No push, shared service, production or VM actions; root owns the combined full browser suite.

## Results: Remaining Guided count captions

Fresh exact0db403f frontend baseline296/296 passed. The expanded actual-source regression retained32 passing controls and reproduced10 caption failures before product changes (42total). After, focused42/42 and full frontend/catalog314/314 pass on Node26.8.2 and24.21.0 (ICU78.3), with zero failures/skips. The patch changes only three Guided-renderer expressions and ten ES/AR catalogue values; original EN/RU expressions, counts/ratios, health gates, scope option IDs/escaping and all other member consumers remain unchanged. Four synthetic real-page ES/AR1440/390 contexts pass20 count states plus the existing scope-picker options, with no overflow/browser errors/outbound or mutation requests. Complete accordion text is asserted in DOM; existing mobile ellipsis remains. Scope-picker singular/dual cases are unit-covered; the unchanged built-in browser directory options have counts3–4820. Private evidence: localization-guided-caption-fix/{REPORT.md,SUMMARY.json,candidate.patch}. Root reviewed the exact four-file patch, source proof,42 tests, manifest and screenshots, then authorized this local checkpoint; root owns combined full browser validation. No source outside the four named files, shared service, provider, production or VM changes.


## Task: Contain localized rule match text in its desktop cell (2026-10-18)

Files: `cmd/aifw-demo/webdemo/app.html`, `cmd/aifw-demo/webdemo/test/presentation-controls.spec.ts`, `tasks/todo.md`.

- [v] Create isolated child of reviewed `63736ae` and verify fresh full frontend baseline: 323 tests pass. Preserve root's prior complete browser baseline (355 pass, seven opt-in skips).
- [v] Add actual-page count-cell bounds regressions for EN/RU/ES/AR at desktop/mobile, including numeric emphasis, zero, and desktop selection mode; capture unchanged-CSS RED. Initial RED also exposed an overly strict vertical inline-box check; root-approved correction checks horizontal cell bounds, owning-row vertical bounds, and all neighboring controls without widening tolerances.
- [v] Change only the existing desktop `.rlr .m` whitespace value from nowrap to normal, retaining grid widths, mobile styling, count copy, and actions.
- [v] Verify focused browser GREEN and full frontend units; inspect all relevant locale/viewport captures. Root owns final combined full-browser acceptance.
- [v] Obtain independent final review and commit this three-file checkpoint locally; root verified the final source/evidence/patch hashes and task diff with no findings; no push, shared integration, domain, provider, or VM changes.

## Results — Rule match count layout

Fresh parent baseline and final full frontend suites each pass all 323 tests. The final actual-page regression reproduces four desktop failures with four mobile controls passing on unchanged CSS; after the single desktop `white-space` change, all eight EN/RU/ES/AR 1440/390 cases pass, including ordinary desktop selection mode. Exact count text, numeric-only emphasis, unbolded zero/class, horizontal text containment, owning-row vertical bounds, neighboring controls and document fit are checked. All 12 final captures were inspected. The initial five-failure/three-pass measurement run remains preserved separately: its extra Arabic mobile inline-line-box failure was corrected to actual row/neighbor geometry after review, without relaxing the one-pixel allowance or changing mobile CSS. Both RED runs and final GREEN naturally leave zero database connections, drop their owned databases and stop their listeners. Source hashes are unchanged during final checks. Root reviewed the one-value CSS and 71-line browser test addition plus ES/AR screenshots; root also verified the final manifest/task diff and approved this local checkpoint. Root owns combined full-browser acceptance; no production, provider, domain, shared integration or VM changes.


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


# Task: Localize onboarding application-mapping assumptions (2026-10-18)

Scope: `cmd/aifw-demo/onboarding_policy_suggest.go`, `cmd/aifw-demo/join_api_test.go`, and this plan. Preserve generated Rego, bindings, auth, draft-only behavior, and English copy. No production state or provider requests.

- [v] Record clean-main full Go baseline before edits: make all PASS, 20.827s, exact main e42bf27.
- [v] Add failing regression for EN/RU ChatGPT and Claude assumptions in deterministic, successful remote, and failed remote suggestions: six Russian failures and six English passes before the fix.
- [v] Localize only application-mapping assumption text using the existing locale structure; preserve English strings and application IDs.
- [v] Run focused regressions (4 top-level tests and 12 subtests PASS), full make all (35 test-bearing packages PASS before and after; 20.827s / 18.303s), and git diff --check; retain red/green evidence.
- [v] Prepare uncommitted patch and evidence for root; issue #132 remains open for its broader acceptance requirements.

## Follow-up: disclose local onboarding scaffolds when no model is configured

Same three-file scope. Independent browser QA found that offline/scripted suggestions omitted the localized fallback disclosure that model errors already show. Preserve draft method, Rego, bindings and remote-success behavior.

- [v] Record the current candidate's full Go baseline before edits: `make all` passes.
- [v] Extend EN/RU regression coverage to absent runtime, absent upstream, scripted mode and successful/failed upstream responses: 16 missing-disclosure failures before the fix, all 24 cases pass afterward.
- [v] Reuse the existing localized fallback notice in both early returns; focused onboarding tests, full `make all` before/after and `git diff --check` pass.
- [v] Check the real browser flow on `0925e6c`: English disclosure and mapping visibly pass; Russian response200 and DOM contain localized assumptions. The final Russian screenshot remains unqualified because the test helper closed an already-open disclosure; failures are retained and no product failure was inferred. Earlier independent Russian mapping checks pass at1440/390.


# Task: Consolidate reviewed onboarding and macOS readiness fixes (2026-10-18)

Files: `cmd/aifw-demo/onboarding_policy_suggest.go`, `cmd/aifw-demo/join_api_test.go`,
`cmd/aifw-demo/webdemo/onboarding.html`, `cmd/aifw-demo/webdemo/test/presentation-controls.spec.ts`,
`scripts/qa/macos-runner-preflight.sh`, `scripts/qa/test_release_workflow_contract.py`,
`docs/macos-self-hosted-runner.md`, `tasks/todo.md`; final main refresh may include the separately reviewed PR281 dependency files.

- [v] Preserve carrier PR293 ancestry and normally merge reviewed PR294 and PR292 checkpoints; retain every additive task section.
- [v] Wait for PR281's final main base, merge it normally, and verify ancestry plus exact reviewed code bytes.
- [v] Freeze the combined source and run full Go/Python/frontend/browser verification once, including targeted24 fallback,12 focus and QA-admin regressions.
- [v] Prepare accurate combined PR description/diff/evidence for root review before any push; reference132/129/141 without auto-close.

Integration adds no product behavior beyond the individually reviewed fixes. Root owns PR/CI consolidation decisions; no independent approval, merge, closure or CI cancellation.

# Task: Preserve onboarding drawer return focus (2026-10-18)

Files: `cmd/aifw-demo/webdemo/onboarding.html`,
`cmd/aifw-demo/webdemo/test/presentation-controls.spec.ts`, `tasks/todo.md`.

- [v] Establish full Go/frontend/browser baseline on main `ad8e513`:35 Go packages,202 frontend tests,276 browser tests passed;6 existing opt-in skips.
- [v] Reproduce lost focus after manual save and AI refill/Escape with ordinary UI regression at EN/RU1440/390: all12 focus assertions failed before product changes.
- [v] Keep original drawer opener across content refill and restore the current opening control after policy-list replacement. Preserve validation/draft semantics. Focused regression passes all12 new assertions and existing editor checks.
- [v] Run focused red/green, full Go/frontend/browser verification and report exact outcomes:12 focus assertions RED before the fix, focused GREEN; both full runs35 Go packages/202 frontend/276 browser passed,6 unchanged opt-in skips.

Scope is New Draft manual save / AI refill-Escape / AI save focus. Existing nonfocusable policy-card edit controls are a separate accessibility boundary. Scope excludes provider/fallback disclosure, Russian mapping, server policy persistence, publication and native enforcement.

## Results — New Draft return focus

The drawer preserves its original opener while AI refills its content. Saving renders
the replacement policy list before closing and resolves a detached opener by stable
ID. Only New Draft save/refill focus is qualified; existing nonfocusable policy-card
editing remains a separate boundary. No policy validation/persistence/enforcement
semantics changed. Full baseline and after checks pass; no snapshots updated.
Evidence: private `2026-10-18/remaining-issues/onboarding-focus/`.

# Task: Match macOS QA preflight to native account requirements (2026-10-18)

Files: `scripts/qa/macos-runner-preflight.sh`,
`scripts/qa/test_release_workflow_contract.py`,
`docs/macos-self-hosted-runner.md`, `tasks/todo.md`.

- [v] Baseline full suite:35 Go packages and269 Python tests (265 passed,4 existing Darwin skips).
- [v] Regression first:3 non-admin group fixtures incorrectly reached the GUI boundary; all failed before the guard.
- [v] Require exact admin membership only for qualification. Positive admin boundary and non-admin build controls pass.
- [v] Updated provisioning docs;33 release contracts and full after suites pass:35 Go packages,270 Python tests (266 passed,4 unchanged Darwin skips), shell syntax/diff checks. Independent review: no findings.
- [v] Independent review passed; updated PR #292 published at75ac3f7 with exact local evidence. Required CI and external maintainer review remain pending.

# Task: Make existing onboarding drafts keyboard editable (2026-10-18)

Files: `cmd/aifw-demo/webdemo/onboarding.html`, `cmd/aifw-demo/webdemo/test/presentation-controls.spec.ts`, `tasks/todo.md`. Frozen carrier PR293 remains untouched.

- [v] Retain exact bcf9183 combined full baseline:35 Go packages,266 Python passes/4 existing skips,202 frontend passes,276 browser passes/6 existing opt-ins; source/tree invariant.
- [v] Reproduce through normal local signup and a manual draft: a complete Tab cycle has Remove but no Edit affordance; pointer opening works. Preserve the separate wizard-restoration helper error without claiming a second product defect.
- [v] Add failing real-browser keyboard regression: Tab cannot reach the missing Edit button. Add localized semantic Edit and stable return target; the focused case now passes EN/RU desktop/390px Enter/Space, Escape/save and pointer controls without changing Remove or draft content.
- [v] Four-view keyboard/edit regression passes. Fresh normal UI EN1440/RU390 checks also pass with no page errors/failed requests/overflow. Full after:35 Go packages/vet/build,202 frontend,276 browser passes;6 unchanged opt-in skips,0 flaky results. All frozen tracked hashes match.
- [v] Root reviewed the three-file patch with no blocking findings. Commit locally after full PASS; hold carrier integration/push for the separately reviewed macOS fixture follow-up.

## Results — existing onboarding draft keyboard edit

A native localized Edit button opens the same existing draft with Enter or Space. Its stable ID restores focus after Save replaces the list; pointer card clicks focus the same control before opening. Remove and draft name/Rego/bindings/validation are preserved. Regression RED preceded the product change; focused four-view and full after suites pass. Original frozen carrier remains untouched. Evidence: private `2026-10-18/remaining-issues/existing-card-keyboard/`; the earlier fresh-context helper error remains explicitly unqualified.

## Results: final reviewed fix integration (2026-10-18)

The carrier preserves the reviewed original PR292/293/294 commits and current
main3844f0b. Normal merges also retain keyboard-edit repairfce7903 and Mac address
repairac2db52 without code conflicts. Existing drafts now expose a keyboard Edit
control and retain return focus across saves/refills; localized local-fallback
disclosure and exact macOS QA admin checks remain intact.

The base carrier's full local suites and all four protected CI jobs passed. The
keyboard follow-up passed35 Go packages,202 frontend tests and276 browser tests
(six unchanged opt-in skips, zero flaky results). The disjoint Mac repair passed
full Go/Python suites,33 native helper cases and seven native fixture invocations
with baseline restoration. Final integration compares all executable bytes to
those reviewed candidates. Final-head protected CI, independent maintainer
approval and actual installed-package acceptance remain separate pending gates.
Refs132/129/141; no broad issue is auto-closed by these scoped repairs.


## Task: Cover existing customer sign-in in the real-server onboarding regression
Files: cmd/aifw-demo/webdemo/test/onboarding-storage.spec.ts, tasks/todo.md.

- [v] Run the unchanged full browser suite on frozen97339155 with an isolated disposable PostgreSQL database; retain baseline and cleanup evidence.
- [v] Extend the existing signup-retry case with a new browser context and normal /login → POST /api/auth/login using the newly created customer's credentials.
- [v] Assert the same tenant/dashboard identity and no signup or provisioning request during the returning-customer sign-in; preserve existing retry/isolation assertions.
- [v] Run the focused real-server case and the full browser suite after the test-only change, using separate disposable databases. First focused attempt found a test observation race reading response JSON after navigation; the pre-click capture also hit Chromium navigation eviction, so stop that approach and verify the genuine authenticated /api/auth/session response after UI navigation instead, retaining login200 and same-tenant/no-provision assertions.
- [v] Review the two-file diff and record actual results/limitations for the final root review; local commit/push/PR are held until that review.

The test must use the real server and normal browser login. No provider or production calls, direct database modification, synthetic auth response, product source change, or test weakening is permitted. The separate A3 negative-control canary is now published by root as diagnostic draft PR #295. Root observed the required browser RED; terminal workflow outcome was still pending at that handoff. This worktree does not modify that canary.


### Reviewed lifecycle addition
- [v] Reproduce and trace the pre-existing fixture orphan to `go run` wrapper-only termination; retain exact PID/cwd/task database evidence and the successful browser baseline separately.
- [v] Build a private executable asynchronously with promisified execFile, spawn the actual server directly, and await its close event before deleting only its private directory. Preserve bounded TERM/KILL cleanup and cleanup of build/start failures.
- [v] Run both real-server cases and require natural zero task database connections, no owned server and no private fixture executable left over; no external cleanup workaround.
- [v] Run the single full browser after suite with the same natural cleanup assertions.

Root independently reviewed the proposed direct-child lifecycle diff. Review correction: use asynchronous execFile with timeout240000, not execFileSync, so compilation does not block the test worker/event-loop timeouts. No mirrored process-mock tests are added. Windows uses a direct .exe child; no process groups, taskkill or broad PID signalling are introduced. Current native execution is macOS; Windows/Linux runtime acceptance is not claimed.


### Results
Unchanged full browser baseline: 276 passed, 6 existing opt-in skips, 0 flaky. Its browser exit was0; the private wrapper exited1 because the old go-run fixture left3 task-DB connections. Exact owned PID/cwd/DB evidence and scoped cleanup are retained. Two intermediate focused attempts exposed a test-only Chromium response-body/navigation observation race; both failures remain archived. The stable authenticated-session observation passed1/1, then the direct-child fixture passed both real-server cases2/2 with natural cleanup. Final full after suite: 276 passed, the same6 opt-in skips, 0 flaky, exit0; no cleanup workaround, no task DB connections/server/listener/private executable directory remained. Only the test and this task log changed. Native local validation used Go1.26.9, Node26.8.2, npm11.19.1 on macOS; Windows/Linux runtime qualification is not claimed. Evidence: `/Users/stepan/dev/walter-qa-evidence/2026-10-18/remaining-issues/a3-existing-login/`.

## Task: Respect command-scoped sudo authorization during macOS uninstall

Files: `deployments/macos/uninstall.sh`, `scripts/qa/macos-client-smoke.sh`,
`deployments/macos/test-uninstall-retry.sh`,
`deployments/macos/test-smoke-safety-contract.py`, `tasks/todo.md`.

- [v] Preserve exact973 installed native RED: ordinary codesign cannot read the valid root0700 mutator; the same signature verifies with sudo. Mixed PASSWD/NOPASSWD policy permits the harmless command but denies validation-only sudo.
- [v] Extend existing fixtures for noninteractive authorization, interactive fallback, denial without mutation, real protected signed helper verification and invalid-signature refusal, and keepalive success/failure.
- [v] Use the harmless command authorization probe with ordinary interactive fallback; verify the already-validated mutator signature with sudo; use the same harmless command in the bounded keepalive. No sudo policy or file-mode relaxation.
- [v] Run focused RED/GREEN and existing applicable package/helper contracts; independently review exact diff before any installed recovery. Preserve the failed full-package run and its residual recovery assets.
- [v] Record final source hashes, test evidence, and a separately reviewed VM-only recovery procedure. No package install, full smoke retry, or release action in this change.

## Results: macOS uninstall authorization repair

The updated uninstall and keepalive tests fail against unchanged `97339155`
production source and pass against this patch. Four isolated macOS 15.2 / UID 502
fixtures pass: uninstall retry 59.48s (including real root0700 signed Mach-O,
corrupt signature, and unsafe-mode cases), install transaction 174.61s, smoke
cleanup 0.50s, and smoke safety 5.51s. The full Python suite completes 270 tests
(266 passed, 4 unchanged Darwin skips); host syntax and focused contracts pass.

A separately reviewed root-owned 0555 copy of the fixed uninstaller recovered
the exact failed 1.0.268 ad-hoc package as its recorded ordinary owner, exit 0 in
11.07s. Installed source, sudo policy, and protected helper modes were not
rewritten. Both versions of the three inert `.wcf` files were archived and
hash-verified before removing only those known files. Independent final
baseline proves package, receipt, broker, transaction, app, client state,
proxy/CA/hosts/environment residue absent and the original trust policy restored.
The exact QA runner service was restored after an empty five-status GitHub
queue readback; independent status proves launchd → bash 6635 → node 6640 → Listener 6641
as UID 502, with no Worker.

The original 973 installed smoke remains RED. Separate Chrome diagnostics
proved endpoint creation 16.089s on the first probe and complete HTTP readiness
26.194s on the second; the separate browser-readiness lane owns that fix.
No full package smoke retry, release, tag, or publication is claimed here.
Evidence: `/Users/stepan/dev/walter-qa-evidence/2026-10-18/remaining-issues/macos-gate-audit/candidate-97339155/uninstall-fix/`.


# Task: Bound installed macOS Chrome startup readiness (2026-10-18)

Files: `scripts/qa/macos-dashboard-enrollment.py`,
`scripts/qa/test_macos_dashboard_enrollment.py`, `tasks/todo.md`,
`.github/workflows/macos-release-privileged.yml`, `.github/workflows/macos-runner-smoke.yml`.

- [v] Retain exact 97339155 baseline and native slow-start evidence. Frozen baseline: 270 Python tests, 266 passed, four existing skips, all tracked hashes unchanged.
- [v] Add startup regressions and capture old-source RED for delayed endpoint, transient HTTP readiness, liveness, deadline and strict refusal; fast-start controls remain valid.
- [v] Use one 120-second startup budget, bounded HTTP attempts, child-exit failure and strict discovery validation. Cover Python 3.9 socket.timeout separately and reject missing/non-string/empty target types; legitimate target absence remains retryable.
- [v] Register the new regression file in both existing native workflow test lists. Root approved this two-line scope expansion; no workflow authority or execution gate changes.
- [v] Final focused 13/13 and full 283 Python tests pass: 279 passed, four identical skips; all 270 baseline cases retained and executable hashes unchanged during the final run. Pinned actionlint 1.7.7, smoke safety contract and diff checks pass. Root independently reviewed the final executable changes; commit/integration remain root-owned.

## Results — installed Chrome startup readiness

Cold-VM evidence showed the endpoint file at 4.144 seconds but usable HTTP discovery
at 26.194 seconds after two transport timeouts. Startup now shares a 120-second
monotonic deadline across the endpoint file and target discovery, caps HTTP socket
timeouts by the remaining budget, rejects late success and stops when the owned
Chrome child exits. Malformed/unsafe/multiple-page responses fail immediately.
No dashboard action or enrollment retry was added; secret handling, launch flags,
enrollment completion, cleanup and evidence output are unchanged.

The initial broad run passed but overlapped the subsequent workflow edits and is
retained as a mixed run, not an exact baseline. The authoritative before run used
a separate clean checkout at 97339155; the final after run used frozen candidate
bytes. A prior green candidate and the later strict target-type RED/GREEN are also
retained. Native installed-client acceptance on the final helper is still pending
with the Mac QA owner; local Python tests do not substitute for it.
Evidence: private `2026-10-18/remaining-issues/macos-chrome-startup-readiness/`.

## Results: native startup and fixture follow-up integration (2026-10-18)

Normal merges retain the independently reviewed returning-customer sign-in/server
cleanup, macOS uninstall authorization, and Chrome readiness checkpoints. The
only merge conflicts were appended task records, all preserved in full; every
executable/test/workflow file matches its reviewed checkpoint exactly. The
original failed973 package run and successful recovery remain recorded. Fresh
combined-source checks, protected CI and installed native qualification follow
this frozen candidate; independent maintainer approval remains required.

# Task: Preserve macOS enrollment DevTools timeout context and socket cleanup (2026-10-18)

Files: `scripts/qa/macos-dashboard-enrollment.py`,
`scripts/qa/test_macos_dashboard_enrollment.py`, `tasks/todo.md`.

- [v] Record the exact 5140e5c baseline and run the complete existing Python QA suite before executable edits: 283 tests, 279 passed, four unchanged skips; helper/test hashes stable.
- [v] Reproduce failed WebSocket construction leaking its connected socket and DevTools transport timeout losing its method label: four close failures and four send/receive timeout errors on unchanged helper; all 13 original cases plus success/refusal controls retained.
- [v] Close only the failed constructor's owned socket and translate command send/receive timeout into a fixed, secret-safe method-labelled error without retries or changed timeout budgets: focused 18/18 GREEN.
- [v] Verify the complete Python QA suite, source invariance, diff and OCR delegate review: 288 tests, 284 passed, four identical skips; executable/test hashes frozen throughout.
- [v] Root independently reviewed all three files and verified final source/log identities; no findings. Commit and publication remain separate steps.

The successful blank-Chrome native probe does not establish the stage of the
original installed-enrollment timeout. Startup budgets, enrollment actions and
completion assertions stay unchanged; native qualification remains separate.

## Results — DevTools cleanup and timeout context

Full Python QA baseline passed 283 tests (279 passed, four existing Linux-only
skips); focused unchanged-helper RED produced four missing-close failures and
four unlabelled send/receive timeout errors. The five new test methods pass with
the fix, and the full after suite passes 288 tests (284 passed, the same four
skips). All 13 original test methods remain unchanged. Removing only the two
added exception-handler wrappers reconstructs the original helper AST exactly.

The approved host FreeRDP dependency transaction occurred between baseline and
after, with no overlapping tests; Python 3.9.6 and the core development tools
were unchanged and linkage checks passed before after-tests began. Evidence and
exact commands are in private `2026-10-18/remaining-issues/macos-devtools-timeout/`.
This is cleanup/diagnostic coverage, not a claim that the original installed Mac
enrollment timeout is fixed or that native qualification passed. No native run,
source commit or remote push was performed in this lane.

# Task: Separate Node startup from the operator-safety PAC execution budget (2026-10-18)

Files: `scripts/qa/macos-client-smoke.sh`,
`scripts/qa/test_release_workflow_contract.py`, `tasks/todo.md`.

- [v] Retain exact 5c9a229 source/native audit and run the existing release-workflow regression module before edits: 33/33 passed, source hashes unchanged.
- [v] Add real-Node RED cases against the extracted operator-safety check: nine methods yielded 15 failing subcases and two expected timeout errors on unchanged source; valid PAC and pre-routing ordering controls passed.
- [v] Run dnsDomainIs, the fetched PAC and all eight checks within one 5000ms VM evaluation; use a separate bounded 30-second total process allowance and fixed diagnostics without raw PAC/host capabilities.
- [v] Run focused RED/GREEN, the complete existing regression module, shell syntax/diff and OCR review: 42/42 passed, no skips; executable hashes frozen; verified checkpoint ready to commit.

The outer 30-second allowance covers Node startup, compilation and IPC; it is
not an expanded JavaScript budget. No retries, native actions, service changes,
browser-lane edits or shared-carrier mutations are authorized in this lane.
Root owns the later combined full-suite/integration run and publication.

## Results — operator-safety PAC execution budget

The unchanged 33-test module passes. New real-Node cases reproduce the old
five-second whole-process failure after delayed startup and distinguish route,
syntax, aggregate-call and top-level/function/microtask loop failures. The final
module passes all 42 tests in 37.736 seconds, with no removed tests or new skips.
The existing smoke-safety contract and shell syntax check also pass. All eight
URL/host pairs and source outside this one Python heredoc remain byte-identical;
the original 33-test class is AST-identical.

The fixed bootstrap receives the PAC on stdin, uses one timed context without
exposed process/require/schedulers, and emits only fixed diagnostics. Node VM is
not a security sandbox; this is the existing signed-policy PAC qualification
boundary. Host verification used Node26.8.2/Python3.9.6. Native Node24.22.0 and
the combined full suite remain separate root-owned checks. No VM, service,
browser, carrier, remote publication or routing changes occurred in this lane.
Evidence: private `2026-10-18/remaining-issues/macos-pac-budget/`.

# Task: Own the default browser launched by the macOS application smoke (2026-10-18)

Files: `scripts/qa/macos-client-smoke.sh`,
`deployments/macos/test-smoke-safety-contract.py`, `tasks/todo.md`.

- [v] Freeze exact 5c9a229 baseline in an isolated worktree; existing safety-contract and cleanup-recovery tests pass. Retain the actual installed-run Safari residue as native RED evidence.
- [v] Add focused failing ownership/normal-quit regression coverage without opening a browser or changing native state: unchanged source refuses the new ownership contract; the retained installed-run Safari residue is the actual native RED.
- [v] Bind the actual default HTTP handler and its new NSRunningApplication identity, UID, launch date, process start and executable; refuse preexisting/ambiguous applications. Preserve the real installed-app invocation, normally quit only the owned browser with bounded observed exit, including failure cleanup.
- [v] Run scoped before/after safety, cleanup and Swift compilation checks; review the frozen three-file diff. Root owns full-suite integration and subsequent native installed qualification.

No force quit, broad process kill, browser profile access/deletion, TCC changes,
product launch suppression, VM/service operations or release actions are in scope.
The PAC operator check is a separate repair and remains byte-for-byte unchanged.

## Results — default browser lifecycle ownership

The existing safety and cleanup-recovery tests pass before and after the change.
The new ownership contract fails on unchanged 5c9a229; the fixed inline Swift
logic passes 18 behavior cases covering preexisting/ambiguous/foreign identity,
partial metadata becoming observable, PID reuse, changed identity, already exited
apps, normal-quit refusal, asynchronous exit and the 15-second quit deadline.
The complete AppKit/libproc phase compiles and links with host Swift 6.1.2 on
macOS 26.3.1; neither it nor any live browser was executed. Native macOS 15.2
compilation and actual termination remain pending, not inferred from these tests.

The actual `/usr/bin/open -W -n` invocation and all canary arguments are preserved.
Its 15-second handoff bound remains separate from a 60-second browser discovery/
finished-launch bound and 15-second observed normal-quit bound. Cooperative failure
cleanup runs before later launcher assertions; it never force-quits a browser.
Fixed earlier failure context is retained when a later timeout/refusal is added.
All harness bytes outside this launch phase, including the PAC operator check and
existing launcher assertions/evidence, match the exact baseline. No VM, service,
UI, browser profile, TCC or product environment changes were made. Private evidence:
`2026-10-18/remaining-issues/macos-launcher-browser-ownership/`.

## Task: Bind macOS fixture NO_PROXY to its startup policy (2026-10-18)
Files: `scripts/qa/macos-client-smoke.sh`, `scripts/qa/macos-routing-watchdog.py`, `scripts/qa/macos-proxy-env-probe.py`, `scripts/qa/verify-macos-routing-watchdog.py`, `scripts/qa/test_macos_routing_watchdog.py`, `tasks/todo.md`.

Scope approved: isolated child of `08cdf537`; fixture initial policy has `excluded-ai.test` followed by four operator families. Production retains exactly four families. No client, policy, timeout, cleanup authority, VM, or release changes. Both fixture watchdogs start after initial policy restoration; replacement/removed phases retain operator-only exclusions after readiness. Nonmatching cleanup values remain for canonical ownership-aware client cleanup.

- [v] Record full Python and relevant Go contract baseline — 297 tests, 4 unchanged skips; release/runner contracts and four signed-policy/ownership cases pass.
- [v] Add failing tests for exact initial startup/probe/evidence, wrong-stage and foreign values, phase transitions, and ownership-limited cleanup — six methods: five fail against original source; production rejection control passes.
- [v] Correct only fixture expectations; retain production exactness and four direct HTTP probes — six focused methods pass.
- [v] Run focused regressions, full Python suite, relevant Go contracts, shell syntax and diff checks — after: 303 Python tests (299 passed, 4 unchanged skips), 35 release/runner Go contracts and 4 signed-policy/ownership Go cases pass.
- [v] Freeze exact diff/hashes for independent root review before commit; installed native acceptance remains pending.

## Results: Fixture startup NO_PROXY correction
The exact initial fixture value now includes `excluded-ai.test` before the four operator families. Production remains exact four-family; direct probes remain four. Native replacement/removal retains four families after startup readiness, then restores initial before teardown; the existing continuous PAC guard is unchanged. Cleanup removes only the bound initial value and preserves a later-phase value for canonical client ownership cleanup. Six new behavioral methods cover exactness, wrong-stage/foreign refusal, phase polling/restoration, evidence hashes, and cleanup preservation.

Original installed `08cdf537` failure is preserved. Local baseline/RED/GREEN evidence and frozen hashes: `/Users/stepan/dev/walter-qa-evidence/2026-10-18/remaining-issues/macos-fixture-no-proxy/`. Full Python before: 297 (293 passed, 4 skipped); after: 303 (299 passed, same 4 skipped). Node 24.21.0 / Python 3.9.6 host validation; both versions of the 38-case watchdog module are proposed additions to the next fresh native candidate pipeline. No VM, client policy, timeout, release, or authority changes; native installed acceptance remains pending.


# Task: Bound macOS service shutdown and preserve cleanup ordering (2026-10-18)

Files: `cmd/wcf-client/service_darwin.go`, `cmd/wcf-client/service_darwin_test.go`, `cmd/wcf-client/enforcer_lifecycle_test.go` (exact bootstrap token only), `scripts/qa/macos-client-smoke.sh`, `deployments/macos/test-smoke-cleanup-recovery.sh`, `tasks/todo.md`.

- [v] Trace the three stop callers (install replacement, install rollback, removal), all inspection/launchctl callers, and the bootstrap ordering source contract.
- [v] Run unchanged baselines: make all passed35 packages and both builds with child umask022; Python: 297 executed / 293 passed / 4 existing skips; cleanup fixture passed. Preserved initial umask077 fixture-only failure separately.
- [v] Reproduce delayed shutdown beyond the old20 samples and downstream cleanup after failed removal with failing executable tests; both RED before product changes.
- [v] Derive one 80-second stop deadline before initial inspection: the existing five-second listener shutdown plus the existing 75-second Darwin routing lifecycle recovery budget. Propagate parent context and retain the per-command 15-second cap, one bootout, exact identity checks, and failure retention. A nonzero bootout retains only the old approximately two-second observation grace, capped by the parent deadline; conclusive disappearance still succeeds.
- [v] Guard uninstall-cleanup and broker mutation after failed --remove, without changing the separate NO_PROXY lane.
- [v] Verify delayed stop, aggregate cancellation, inspection/identity errors, permanent loaded state, and existing success/refusal coverage. Focused 12 top-level tests plus 7 subtests PASS; full make all 35 packages/builds PASS; full QA Python 297 executed / 293 passed / 4 existing skips; full client race 1264 PASS records including subtests, 1 existing platform skip, 0 failures; cleanup regression and syntax/diff checks PASS.
- [v] Freeze diff, source hashes, and evidence for root review before commit. Root reviewed the code and RED/GREEN scope without findings; final hash review remains pending. No commit, push, or native acceptance claim.

This bounded wait does not guarantee every pathological sequential recovery operation finishes: expiry fails closed and preserves retry assets. Native installed acceptance remains separate. No VM or service operation is part of these fixtures.

## Results
Both executable regressions failed before the product fix and pass afterward. The bounded stop observes one listener allowance plus one routing-operation budget; expiry preserves recovery assets. Native shutdown latency remains unmeasured. The original installed smoke failure is preserved separately. Six reviewed files only; no NO_PROXY or VM changes.


## Task: Enforce six uninstall-fixture negative assertions (2026-10-18)
Files: deployments/macos/test-uninstall-retry.sh, tasks/todo.md.
Dependency: isolated child of frozen `2d4b4ff40dc77d5c334417a2585ff5b7d1f41f2d`,
the unmerged PR 293 successor. This is not an independent main-based change;
main `3844f0b` lacks the later address/auth/signature fixture coverage.
No production scripts, VM state, native controllers, or retained evidence change.

- [v] Read operating rules and verify the isolated child fixture is byte-identical
  to frozen 2d4 (`74aaea9cbae81f6ea79321b8c693322163c1faf4ad9f639f86447097416fde4c`).
- [v] Review the narrow guard/test-first proposal before executable edits.
- [v] Execute the exact six source guard fragments with harmless private inputs:
  unexpectedly successful checks must reject; ordinary unsuccessful checks must
  continue. Original RED: seven unexpected-success cases incorrectly exited 0;
  all six denial controls continued. Evidence: `macos-uninstall-assertion-guards/before.json`.
- [v] Replace only the six standalone negations with explicit if/diagnostic/exit
  guards; retain all 23 uninstall invocations and every positive assertion.
- [v] Repeat the same behavioral cases to GREEN; verify shell syntax, diff,
  source identity outside the six guard spans, and relevant existing contracts.
- [v] Report exact source/proof hashes and dependency for root review.
- [v] Run the full revised fixture once in the isolated macOS QA VM and verify
  all native assertions and complete cleanup before committing.

Separate observations (not bundled): preinstall creates its temporary work at
line 1158 before lifecycle-lock acquisition at 1167 and cleanup-trap installation
at 1183, leaving a directory on early lock refusal. Postinstall writes the final
health response at lines 401-408 but omits `.client-final-health` from cleanup at
1011-1017. These are bounded temporary-output cleanup gaps; this task does not
change preinstall/postinstall or claim the earlier unexplained native RED fixed.

## Results: Six uninstall-fixture negative assertions
The same private real-file cases went from seven unexpected-success failures
plus six passing denial controls to 13/13 PASS. Each corrected guard now exits 1
with a specific diagnostic before the continuation sentinel. No command mocks,
sudo, VM access or package installation were used in that initial guard test.
Only the six guard spans differ; all other fixture bytes, including positive
assertions and the canonical 23 uninstall invocation paths, are unchanged.
`bash -n` and `git diff --check` pass. The existing
`TestMacOSPackageLifecycleContractsRunInCI` passes with installed Go 1.26.9;
the initial PATH Go 1.26.5 refusal is retained as environment evidence.
Fixture SHA256: `55bee6d2e0f9161acba87c4104fd05c46430eade6ca0572f923f97f8de32083b`.
Evidence: `/Users/stepan/dev/walter-qa-evidence/2026-10-18/remaining-issues/macos-uninstall-assertion-guards/`.
Root then ran the complete revised fixture on native macOS under QA UID502:
23 exact uninstall results, all six corrected negative assertions, 16 retained
entry checks and three signed-helper checks passed, with no permission skip.
The run finished in 32.555s; both controller/fixture process groups, private TMP
and global wu.* paths were empty, and the pristine product/network/trust baseline
was unchanged. Original failed/diagnostic/recheck/installed evidence stayed intact.
Trace SHA256: `2c67e94d3629fa5aab9df0bba1abee8830c8a7c66521894d9456e533a10a853f`.
This qualifies the revised fixture, not the separate installed-package run.


## Task: Seed native smoke mutation CSRF through the health endpoint (2026-10-18)
Files: scripts/qa/macos-client-smoke.sh, deployments/macos/test-smoke-safety-contract.py, tasks/todo.md.
Base: isolated child of frozen2d4b4ff; depends on the unmerged PR293 successor.
The original native curl failure discarded its reason and remains unproven.
This fixes the independently confirmed unnecessary native-status inspection
dependency when only a CSRF cookie is needed.

- [v] Run the existing complete smoke-safety contract baseline (PASS,25.544s).
- [v] Add real loopback HTTP behavioral coverage: expensive status unavailable,
  healthy CSRF seed and correct double-submit POST; health error/missing cookie
  refuse; existing exact409 retry and nonretryable failure remain enforced.
- [v] Preserve RED against the unchanged harness before editing it: all six
  scenarios requested /api/status and issued zero POSTs, including healthy CSRF.
- [v] Change only dashboard_post CSRF seeding to existing /api/health; retain
  numeric curl/HTTP failures without response/header/cookie values. Preserve
  native routing status checks, POST budgets and narrow409 retry rules.
- [v] Run the full revised smoke-safety contract (PASS,29.930s, including all
  18 browser-ownership cases and six new HTTP cases) and five existing Go
  dashboard-security tests (PASS). Syntax and diff checks PASS. Exact source
  comparison proves all harness bytes outside the seven-line replacement unchanged.
- [v] Report frozen hashes/evidence under remaining-issues/macos-dashboard-csrf-health.
  Root reviewed all three files, byte equivalence and retained results. An additional
  42 release-workflow tests and the actual package-lifecycle Go contract pass.
  No VM or native install was used for this patch; actual installed qualification
  of a future integrated candidate remains separate.


# Task: Remove installer-owned temporary outputs on refusal and completion (2026-10-18)

Files: `deployments/macos/preinstall`, `deployments/macos/postinstall`, `deployments/macos/test-install-transaction.sh`, `tasks/todo.md`. Base: `2d4b4ff40dc77d5c334417a2585ff5b7d1f41f2d`; isolated worktree only.

- [v] Trace confirmed live-lock refusal work/metadata leak and final-health output omission; preserve all ownership, serialization and recovery contracts.
- [v] Establish unchanged full transaction, postinstall lifecycle and postinstall policy fixture baseline on host with exact cached Go1.26.9 — all three PASS (50.708s / 17.585s / 0.460s); retained transaction work/metadata and final-health leaks, no VM/protected path use.
- [v] Add full-fixture temporary-output assertions before product edits — actual RED exit1 in44.151s identifies both leaks after all prior lifecycle/Go assertions pass; foreign lock bytes/mode and refusal exit1 retained.
- [v] Arm existing early cleanup before transaction-directory validation and lock acquisition; add only client-final-health to cleanup. Existing cleanup body, foreign-lock ownership and error-status preservation remain unchanged.
- [v] Run focused GREEN and the same complete fixture set — transaction52.177s, lifecycle17.370s, policy0.358s, all exit0; syntax/diff checks pass, private temporary outputs empty. Source hashes unchanged during each run.
- [v] Freeze and submit the four-file patch, source hashes, baseline/RED/GREEN logs and cleanup proof for root review. Root reviewed the complete patch, runner, source hashes and baseline/RED/GREEN evidence before committing. No VM or production action; installed qualification remains separate.

## Contract and limits

Only script-owned temporary work/output is removed. Existing root-owned lock identity checks, one-owner serialization, transaction retention, recovery behavior and installed profile/payload state remain unchanged. The regression observes installer temporary paths before the outer fixture cleanup; it must not erase leaked outputs to manufacture a pass. The adjacent client-restore-health output is a separate potential omission until behavior evidence justifies any additional scope.

## Results: Installer temporary-output cleanup

The actual transaction fixture reproduced both leaks before the fix (exit1) while all prior lifecycle and Go reconciliation checks passed. The same fixture now passes and retains the original live-lock refusal exit1, foreign-lock bytes/ownership/mode, nondefault health endpoint and transaction assertions. All three full host fixtures pass before/after; shell syntax and diff checks pass. Existing early cleanup is armed before directory validation/lock acquisition, and postinstall removes its exact final-health output. The adjacent restore-health omission was not exercised by the current fixtures and remains outside this patch. Evidence: `2026-10-18/remaining-issues/macos-installer-temp-cleanup/`. Native package acceptance is not claimed.


## Task: Enforce both configured-listener negative fixture assertions (2026-10-18)
Files: deployments/macos/test-postinstall-lifecycle.sh,
deployments/macos/test-install-transaction.sh, tasks/todo.md.
Base: isolated child of frozen2d4b4ff; depends on the unmerged PR293 successor.
Scope: exactly two standalone negated grep assertions; no production or cleanup edits.

- [v] Bind the existing complete unchanged fixture baselines to exact source hashes:
  transaction PASS50.708s and lifecycle PASS17.585s; byte identity verified against
  the independently retained before/after source manifest, reused with root authorization.
- [v] Execute each original guard fragment against harmless private call logs;
  prove forbidden default listeners/health URL are falsely accepted and configured
  18400/18401 calls remain accepted. RED: six forbidden cases falsely continued;
  both allowed controls passed.
- [v] Replace only those two assertions with explicit diagnostic failure guards.
- [v] Repeat the behavioral cases: eight of eight PASS; all six forbidden cases
  now fail with a diagnostic and both configured-port controls still pass.
- [v] Run both complete revised host fake fixtures: lifecycle PASS17.447s and
  transaction PASS41.314s, including its existing Go reconciler/parser sub-suite.
  The known transaction temporary-output gaps remain preserved and are handled
  in the separate cleanup lane; lifecycle left no temporary residue.
- [v] Prove every other fixture byte unchanged by exact single-span substitution.
- [v] Report diff, hashes and limitations under
  remaining-issues/macos-configured-port-assertions for root review. No VM
  operations or product changes. Root reviewed the complete patch, source
  equivalence and baseline/RED/GREEN evidence before the local commit.

## Results
Both originally ineffective negative port checks now stop on a forbidden match.
Eight executable guard cases and both complete revised fixtures pass. Baseline
provenance is bound to identical source; every other fixture byte is unchanged.
Native qualification of a future integrated candidate remains separate.

## Task: Refresh held feature drafts with qualified main (2026-10-18)

Merge inputs: qualified `3844f0bd` main into held Bypass draft `af4f0db6`, then the reviewed Bypass merge into localization `d50acb7d`. Automatically inherited changes are the already-qualified main runner-role/toolchain and dependency updates. Handwritten resolution files: `docs/macos-self-hosted-runner.md`, `tasks/todo.md`; other feature source remains unchanged by conflict resolution.

- [v] Verify exact remote main/draft heads, OPEN/DRAFT holds and clean original worktrees; create separate integration worktrees, preserving original branches.
- [v] Resolve the runner runbook to exact current-main authority/provisioning/role/activation/cleanup content with only its heading naming Bypass Gateway; retain both task histories.
- [ ] Obtain independent review of complete staged diffs, conflict inputs/resolution and source/tree proof before normal merge commits.
- [ ] Refresh the localization stack normally and verify that no unmerged stability/native work, feature behavior or rollout controls are introduced.
- [ ] Run authorized refreshed-source acceptance and publish only after independent review; preserve both draft states and user-deferred DNS/auth/domain activation.


## Task: Publish a bounded Gateway checkpoint (2026-10-22)

Files: `docs/bypass-rebrand.md`, `tasks/lessons.md`, `tasks/todo.md`.

- [v] Verify live/configured hostname, prepared PR heads, saved installed-client failure, and user-deferred DNS activation.
- [v] Review both green prerequisite PRs without additional agents; preserve their exact successful CI evidence.
- [v] Attempt the explicitly authorized admin merge for #296; GitHub rejects it because administrator enforcement still requires one approving review. Leave protections intact; #297 has the same rule.
- [v] Clarify prepared versus live branding and the source/deployment map; record bounded-work and publication lessons.
- [v] Verify the three-file documentation-only diff with `git diff --check`; retain exact `4c46860` product qualification without unrelated reruns. Record subsequent publication SHAs and deployment status in the bounded checkpoint.

# Task: Localize retained policy history presentation (2026-10-18)

Base: f9f2e75565e84d4246e5e22af22a377f51b09501, fresh isolated worktree.
Approved scope: cmd/aifw-demo/webdemo/app.html; cmd/aifw-demo/webdemo/locales/app.js; cmd/aifw-demo/webdemo/test/policy-history-localization.spec.js; tasks/todo.md.

- [v] Establish full frontend-unit baseline and an actual-source failing regression before product edits.
- [v] Localize exact known history actions and only rule_create descriptions with matching retained rule_id/target and valid status/action. Do not parse summary or read present-day rule names.
- [v] Preserve original Change evidence, raw snapshots and exports; unknown/incomplete metadata and freeform summaries remain unchanged.
- [v] Verify all three row renderers and version headline, escaping/bidi, immutable events, exact original evidence; full units/catalog checks.
- [v] Inspect actual-page fixture EN/RU/ES/AR at 1440/390, Inspect/Close/RTL; freeze evidence.
- [ ] Commit the reviewed checkpoint locally; no remote push or issue closure.

## Results
Baseline: 341 frontend units passed. Final new regression against unchanged base: 29 executed, 24 failed and 5 raw-evidence controls passed. After: 29 focused and 370 full units passed, including catalogue parity. Eight routed synthetic real-page cases passed (four locales at 1440/390), with exact original evidence accessible through Inspect, Close/Escape, no document/drawer overflow or page/console errors. Raw audit/CSV/snapshot bytes stay unchanged. No live API or customer acceptance is claimed; paid-AI/native acceptance remains separate. Private evidence: walter-qa-evidence/2026-10-18/remaining-issues/localized-policy-history. Initial harness failures are retained separately.


## Task: Stop the owned real-server browser fixture completely (2026-10-18)

Files: `cmd/aifw-demo/webdemo/test/onboarding-storage.spec.ts`, `tasks/todo.md`. Isolated base: reviewed/refreshed `f9f2e755`; no product, policy, domain, workflow, native or other test changes.

- [v] Retain current-source baseline RED: d50/f9 browser cases pass but the go-run server grandchild survives teardown with task database connections; source is identical on main3844.
- [v] Reuse only the exact previously reviewed dce2f02 lifecycle helper/imports/optional afterAll: async private build, directly owned server child, bounded shutdown awaiting actual close, then private binary cleanup. Preserve every current test name/body/assertion.
- [v] Run the unchanged two real-server cases on the new candidate; require naturally zero task database connections, no private fixture binary process/listener/directory before any rescue. Any rescue fails validation.
- [v] Independent root review verified every source/evidence hash and accepted the explicit metadata/postcondition supplements; commit this approved checkpoint locally. Root owns integration with history localization and the single final combined browser run.

## Results — Direct-child browser fixture lifecycle

The unchanged two real-server cases pass (18.8s) on the exact proposed lifecycle helper. After ordinary teardown, the owned database has zero connections, the directly spawned fixture PID is gone, its private directory is absent, and managed/observed listeners are closed; no rescue signal was needed. The early observer recorded the auxiliary listener before the primary HTTP port was published; a separately timed check of the captured argv HTTP port also confirms it closed. The original metadata probe ran `go version` outside the candidate and reported the launcher1.26.5; a retained supplement records candidate-cwd resolution to Go1.26.9 under `GOTOOLCHAIN=auto`, matching go.mod. Original evidence is preserved without relabeling. Source bytes stayed frozen, the owned DB was dropped and dependency symlink removed. Root independently reviewed and approved the exact two-file checkpoint, including these explicit metadata/postcondition supplements. No broad rerun, added/skipped/renamed case, provider/production/native/VM action or push; root owns final combined browser acceptance.


## Task: Publish Bypass branding independently of DNS (2026-10-22)

Scope: public HTML and localization catalogs under `cmd/aifw-demo/webdemo`, public metadata generator/tests, localized-route and deployment contracts, native-client gateway defaults/help/forms and config test, extension popup default/form, production smoke target lists, nginx server-name ordering, current client/architecture/smoke/rollout docs, and this task note. Preserve all product branding, four languages, existing registered identities, customer-configured origins, and both hostnames in compatibility allowlists.

- [v] Reproduce premature-origin defaults with current config/metadata tests expecting the existing production hostname.
- [v] Keep canonical links and new-enrollment defaults on gateway.webcook.app; qualify only the active origin until a reviewed hostname activation.
- [v] Correct live Downloads qualification for language-prefixed HTML without weakening artifact/source checks.
- [v] Run changed-surface Go/Python, frontend units, browser branding/download checks, and extension checks; record the exact publication head and remote gates in the PR/checkpoint.

## Results: Branding on the active origin

Before the fix, both the native default-origin regression and metadata-origin regression failed against the proposed future hostname. After: 370 frontend units, 157 extension tests, extension typecheck/build, four Python localization tests, 32 workflow contracts, focused Go route/deploy/default tests, actionlint, and diff checks pass. Four Downloads browser contracts pass, including corrupted localized HTML, artifact bytes, and content-type refusal. Nine public branding/assets browser cases pass through actual Go HTTP handlers (64 page/locale/width visits plus fonts/marks); the temporary test server closed normally. Forty source/catalog/page files differ solely by the intended hostname, and regenerating all 14 ES/AR pages is reproducible. A Python test first launched from the extension directory failed to locate its module; the correctly located invocation passed. No live-provider, production deploy, signed-release, or installed-native acceptance is claimed. Unchanged styling, account preference, auth, and native enforcement qualification is retained. Existing original-worktree changes are untouched.



## Task: Stop the main browser fixture server completely (2026-10-18)

Files: `cmd/aifw-demo/webdemo/test/onboarding-storage.spec.ts`, `tasks/todo.md`. Isolated main base: `3844f0bd`; reuse the reviewed lifecycle-only repair from `1e8c4227` independently of branding, DNS, localization and native changes. Every existing test name, body and assertion stays unchanged.

- [v] Verify main fixture bytes equal the f9 baseline with its documented go-run child leak; prepare the exact reviewed helper/import/optional-afterAll patch and scoped controllers.
- [v] Root independently reviewed the exact patch, original controller and separate after-controller baseline-supplement gate; original controller and baseline evidence remain immutable.
- [v] Main baseline passed all 202 frontend units and 276 browser cases with six existing opt-in skips and all 282 identities unchanged. Natural cleanup failed with three DB connections: Go used its cache for the orphan executable, outside the frozen observer matcher. Root reverified exact PID/cwd/argv/UID/start time and DB sockets, sent one TERM, proved all ports/DB connections closed, and dropped the private DB. Original cleanup RED and controller exit 1 remain preserved.
- [v] Applied only the exact reviewed fixture repair. Full after acceptance passed 202 frontend units and 276 browser cases with the same six opt-in skips, zero failures/flaky cases and all 282 identities/outcomes unchanged. Natural cleanup passed: zero DB sessions, owned PID gone, no private fixture directory, primary/auxiliary and managed listeners closed; no rescue. The private DB was dropped and dependency symlink removed.
- [v] Root independently reviewed the full two-file patch, all 107 during-run source pins, unchanged case identities, logs, baseline recovery distinction and strict after natural cleanup; approved this exact local checkpoint. No push or product/domain/native/service changes.

## Results — Main browser fixture lifecycle

Main and f9 baseline fixture bytes are identical. Before and after each pass all 202 frontend units plus 276 browser cases and six unchanged opt-in skips. The baseline leaked its cached go-run child and three database connections; the frozen observer refused cleanup because its temporary-path matcher did not cover Go cached executables. Root separately verified exact PID/cwd/argv/UID/start time and DB sockets, then performed scoped recovery. That original cleanup RED/controller exit 1 remains intact. The fixed after run passed natural cleanup without rescue, preserves all 282 test identities/outcomes, and kept all source/config hashes frozen during testing. Browser durations: baseline 249.037s; after 245.248s. Go/extension/native source and dependencies remain unchanged; their qualified-main results are retained without unrelated reruns. Final independent root review passed and authorized the local checkpoint; no push.


## Task: Declare Node for trusted CI PAC runtime tests (2026-10-18)
Files: `.github/workflows/ci-engine.yml`, `tasks/todo.md`.

- [v] Preserve the exact PR #293 CI failure: run `39174909453`, head `08cdf537e92f70203dbb37ad959d464768268d12`; all nine real PAC tests fail because the trusted `ci` job has no Node executable, while the 33 existing workflow contracts pass.
- [v] Establish the unchanged main `3844f0bdbbd6d0ce8a285963ee899c0d721d2ed6` workflow/security contract baseline: 32 Python workflow tests, 20 Go release tests, all six architecture/security lints, secret scan, and actionlint pass.
- [v] Add the existing pinned `actions/setup-node` action with Node 24 before architecture/security lints; explicitly disable automatic package-manager caching and retain all permissions, guards, runner selection, and test assertions.
- [v] Validate the workflow and existing workflow/security contracts: before/after 32 Python tests, 20 Go release tests, all six architecture/security lints, secret scan, and actionlint 1.7.7 pass. All nine unchanged candidate PAC tests pass with Node 24.21.0 and Python 3.9.6 (36.984s); source hashes are unchanged.
- [v] Prepare the two-file diff and validation evidence for independent review; no push or main-pinned caller change. The prerequisite PR must reach protected main before a fresh PR #293 run can use the repaired trusted engine.

## Results
Added only the existing pinned Node 24 setup step with automatic package caching disabled. No permissions, triggers, runner selection, assertions, or runtime product source changed. Evidence: `/Users/stepan/dev/walter-qa-evidence/2026-10-18/remaining-issues/ci-node-prerequisite/`. Original run `39174909453` remains failed evidence; local checks do not establish remote or native acceptance.


## 2026-10-22 — Go certificate-validation security patch

- Updated the module/current native evidence toolchain pin from Go 1.26.9 to 1.26.10 and both pinned Docker builders from Go 1.27.2 to 1.27.3 for GO-2026-6809 (crypto/x509). The official Docker multiarch digest was verified with `docker buildx imagetools inspect`.
- Updated exact-version evidence validators and their fixtures together; historical qualification reports remain unchanged. Existing evidence does not qualify the new compiler. Native release flags remain disabled pending fresh successful qualification.
- Validation: Go 1.26.10 vulnerability scan reports no reachable vulnerabilities; module tidy diff, release secret scan, 75 native evidence/qualification unit tests, static native safety contract, shell syntax, and diff checks pass. Corrected the stale Installer logo assertion to require the existing inline Bypass mark while retaining the offline/no-script checks.


## Task: Reconcile PR293 with healthy main and diagnose native watchdog (2026-10-22)

Files: normal main integration; conflict resolutions in `cmd/aifw-demo/onboarding_policy_suggest.go` and `tasks/todo.md`; watchdog diagnostic and focused regression files as needed. Original worktrees remain untouched.

- [v] Preserve saved installed FAIL, collect the retained watchdog JSONL, and integrate main961766f with four-language application mapping and both task histories.
- [v] Preserve why the original predicate is unproven: the installed watchdog discarded its exception and child stderr. Retain fixed validation diagnostics and child exit status without raw output; keep fail-closed routing behavior unchanged.
- [v] Full watchdog suite:39 passed; focused onboarding/locale Go tests passed; secret scan clean. Native prerequisites remain Go1.26.9 against required1.26.10, with no fresh source-bound package/extension.
- [ ] Publish the exact candidate to PR293 and collect bounded native reproduction evidence; the original installed run remains FAIL.

## Task: Restore populated and consistent Meridian demo widgets (2026-11-17)

Files: `cmd/aifw-demo/fleet.go`, `cmd/aifw-demo/fleet_seed.go`,
`cmd/aifw-demo/fleet_seed_test.go`, `cmd/aifw-demo/fleet_usage_integration_test.go`,
`cmd/aifw-demo/webdemo/app.html`, `cmd/aifw-demo/webdemo/test/presentation.spec.ts`,
`tasks/todo.md`, and `tasks/lessons.md`. Dependency lockfiles may require a separately
verified patch if the newly reported picomatch advisory blocks required CI.

- [v] Reproduce live: 210 durable fixture events are from July and fall outside the 30-day UI window; Overview audit totals disagree with Activity.
- [v] Establish existing demo Go and frontend unit-test baselines before edits.
- [v] Add regressions using an isolated PostgreSQL database with aged seed rows, checking real events and other tenants remain unchanged.
- [v] Refresh only reserved Meridian fixtures at startup; provide a representative 30-day event distribution, consistent decisions, and demo device totals.
- [v] Derive demo Overview totals, trends, rankings, and credential alert drill-downs from the Activity dataset.
- [v] Verify API/UI consistency, filters, detail panels, CSV export, mobile, and populated related demo views; retain real-tenant error behavior.
- [ ] Pass relevant local suites and required CI, merge without human review, deploy the web app, and verify the exact live demo URL. No desktop release.

CI prerequisite: the newly updated GHSA-fc5q-39xc-vjpf has no patched release. Add a documented, expiring development-only exception with a fail-closed audit wrapper and regression tests in scripts/audit-npm{,.test}.mjs; wire root npm audits in CI/deploy/release. No dependency downgrade or blanket audit exclusion. Extension audits remain unchanged.

Validation before publication: aged-PostgreSQL regression failed on the original code and passes after the fix; full demo integration suite passes; 370 frontend unit tests pass; focused PostgreSQL-backed browser consistency regression passes, including drill-downs, CSV, details, and mobile overflow; audit exception tests and live registry check pass. Full browser acceptance and required remote CI remain pending.

### Same-PR follow-up: central server environment setup (2026-11-17)

Files: `.env.example`, `cmd/aifw-demo/main.go`, `cmd/aifw-demo/env_file_test.go`,
`cmd/aifw-demo/wiring.go`, `README.md`, `docs/development.md`, `docs/README.md`,
`docs/server-configuration.md`, `deployments/systemd/bypass-gateway.service.example`,
and task notes. Existing hosted `.env.demo` deployment remains compatible.

- [v] Test canonical `.env` discovery, explicit `AIFW_ENV_FILE`, legacy fallback, environment precedence, literal quoted values, and private-file/error boundaries.
- [v] Load one selected file without merging; retain exported variables and optional file-free startup; make listener/config defaults configurable from the same environment.
- [v] Organize one runnable template by feature, including Firebase, live LLM/judge/setup keys, persistence, auth, retention, and network settings.
- [v] Document copy/run, environment-only hosting, stable secrets, Firebase setup, and a portable service example; verify the documented startup paths without real credentials or provider calls.
- [ ] Add changes to PR340 and complete CI, deployment, and live demo verification together.

The environment trace also found `AIFW_TRUSTED_PROXIES` was read during package initialization, before any file could load. Include `cmd/aifw-demo/server.go` to re-read this setting once at startup after the selected file; retain the existing request-time trust checks and cover the file-supplied proxy configuration.

Environment follow-up validation: new discovery/path/quote regressions fail on the prior loader and pass after implementation; full short demo Go suite and 370 frontend unit tests pass. Five real-process smoke cases verify `.env`, explicit file, legacy file, environment-only, and CLI override startup, Firebase web configuration, and exported-value precedence without live credentials. Full-browser acceptance initially exposed the removed dashboard auth probe; restoring it makes both the revoked-Firebase-session and Meridian regression tests pass. The complete browser suite is rerunning.
