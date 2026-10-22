# Local Bypass Gateway development

The gateway repository is `webcook-ai/walter`. The local `webcook/` directory
is a separate frontend project. The product architecture reference is
[TECHNICAL-ARCHITECTURE.md](TECHNICAL-ARCHITECTURE.md); the full requirements are
in [AI_Gateway_TRD.md](AI_Gateway_TRD.md).

## This machine

- Checkout: `/Users/stepan/dev/walter-local`
- Branch: `dev/local-gateway`, with `origin/main` at `3844f0b` integrated on
  2026-10-18. Local launcher/configuration commits are preserved. `main` is
  the remote default and includes the policy-review, Activity and Downloads fixes.
- Application: <http://127.0.0.1:48081/app>
- Demo workspace: <http://127.0.0.1:48081/demo>
- Login: `developer@example.test`; password is `DEMO_ADMIN_PASSWORD` in the
  private, ignored `.env.demo` in this checkout.
- PostgreSQL: existing Homebrew PostgreSQL 16 at `127.0.0.1:5432`, local user
  `stepan`, development database `walter_local_dev`.
- Integration database: `walter_local_test`, separate from application data.
- Go `1.26.9`, Node `26.8.2`, npm `11.19.1` were used for verification.

The original `/Users/stepan/dev/walter` checkout retains its existing work and
server on port 8181. Use `walter-local` for new development.

## Run and edit

```bash
cd /Users/stepan/dev/walter-local
./scripts/dev-local.sh
```

The launcher loads this checkout's `.env.demo`, rebuilds `bin/aifw-demo`, and
starts the control plane and gateway on loopback. Stop it with Ctrl-C. Restart
the same command after edits: the HTML, CSS, JavaScript, and configuration
fixtures are embedded in the Go binary, so a browser refresh alone does not
load source changes.

To stop an already-running instance, identify its PID with
`lsof -nP -iTCP:48081 -sTCP:LISTEN`, verify the command is `aifw-demo`, and send
`kill -TERM <PID>`. Do not stop the separate instance on 8181.

The setup session left the server running. Find its current PID with the
listener command above; the launcher prints its startup and request logs.

```bash
curl -fsS http://127.0.0.1:48081/healthz
curl -fsS http://127.0.0.1:48081/readyz
```

This configuration uses `AIFW_DEMO_SCRIPTED_ONLY=1`: real policy enforcement,
database persistence, and audit paths with deterministic local LLM responses.
No provider keys are needed. Live provider calls and the AI setup wizard need
separate credentials; see the root README and `.env.example`. Native signup is
enabled only in this local configuration for onboarding development.

Startup applies the embedded database migrations (currently version 43) and
seeds the demo data. Keep `AIFW_DEMO_AUDIT_HMAC_KEY` stable across restarts.
Do not point integration tests at the development database: tests create and
remove database state.

To reproduce dependency installation, use `npm ci` in the repository root and
in `extension/`. To recreate local configuration, start with `.env.example`,
set the database URL and login credentials, generate the audit key with
`openssl rand -hex 32`, and set `.env.demo` permissions to `0600`. Create the
dedicated databases with PostgreSQL's `createdb` before first startup.

## Where features belong

| Area | Source |
| --- | --- |
| Control plane, login, organizations, enrollment, application API | `cmd/aifw-demo/` |
| Main application UI | `cmd/aifw-demo/webdemo/app.html` and sibling assets/modules |
| Standalone inference proxy | `cmd/aifw/`, `internal/proxy/`, `internal/llmclient/` |
| Identity, policy, rules, normalization | `internal/identity/`, `internal/policy/`, `internal/detection/` |
| Application policy and routing | `internal/applicationpolicy/`, `internal/trafficrouting/` |
| Durable stores and migrations | `internal/store/pgstore/`, `internal/store/migrate/sql/` |
| Audit and compliance | `internal/audit/`, `internal/compliance/`, `internal/dashboard/` |
| Browser extension | `extension/src/` (build output in `extension/dist/`) |
| Desktop endpoint client and CLI | `cmd/wcf-client/`, `cmd/wcf/` |
| Demo tenant, catalog, users, and policy fixtures | `configs/demo/` |

`aifw-demo` is the actual control plane despite its historical name. It also
starts the real proxy and a fake upstream on ephemeral loopback ports. The
standalone `aifw` executable is a separate deployment option; see “Running the
daemon locally” in the root README. `web/dashboard` and `web/setup` are legacy
UI packages and must stay out of runtime binaries.

## Verify changes

```bash
make all demo-build wcf
go test -short -count=1 -race ./...
npm run test:unit
npm --prefix extension test
npm --prefix extension run typecheck
npm --prefix extension run build
```

Database integration tests, serialized across packages:

```bash
AIFW_DEV=1 \
TEST_DATABASE_URL='postgres://stepan@127.0.0.1:5432/walter_local_test?sslmode=disable' \
AIFW_TEST_DATABASE_URL='postgres://stepan@127.0.0.1:5432/walter_local_test?sslmode=disable' \
go test -p 1 -tags=integration ./cmd/aifw-demo ./internal/store/migrate \
  ./internal/store/pgstore ./internal/audit ./internal/dashboard -count=1
```

For the managed Playwright suite, install its Chromium with
`npx playwright install chromium`, then run the following in Bash. It starts
a separate test server on 48082. Run it after the integration tests finish.

```bash
set -a
source .env.demo
set +a
PLAYWRIGHT_START_SERVER=1 DEMO_URL=http://127.0.0.1:48082 \
AIFW_DEMO_DATABASE_URL='postgres://stepan@127.0.0.1:5432/walter_local_test?sslmode=disable' \
npm run test:e2e:release
```

Check `.github/workflows/ci.yml` for the full release gates, including
architecture lints, secret scanning, dependency audits, static analysis, and
cross-platform packaging. Local development verification does not qualify
desktop installers or a production deployment.

## Verification record (2026-10-15)

- `make all demo-build wcf`: passed, including formatting, vet, and all Go tests.
- PostgreSQL lifecycle/store/audit/dashboard integration tests: all five packages passed.
- Frontend unit tests: 202 passed across 16 files.
- Extension: 156 tests passed; TypeScript and bundle build passed.
- All six architecture/security lint scripts passed.
- Development database migrated and seeded; all five readiness components ready.
- Full Go race-detector suite passed.
- Browser login, all 13 main dashboard sections, and a gateway-backed demo
  scenario passed without page errors or failed local responses.
- Playwright Chromium installed; three existing managed-server browser tests
  passed (demo controls, login, desktop navigation/core controls). The full
  visual snapshot suite was not run.
- Secret scan passed; local server restart and persistent database readiness passed.
- The initial dependency audit findings were resolved on main. Clean installs
  after integrating `b495207` report zero findings in both root and extension
  dependencies. Vitest is 5.0.4 and Playwright is 1.64.0.

Dependencies were installed from the committed lockfiles. The refreshed server
uses the merged main source and retains its existing development database.

On 2026-10-16, main `ae34932` (PR #270) was merged without discarding the local
setup. The server was rebuilt from that integrated source and passed all five
readiness checks, normal browser login, dashboard loading, and demo navigation
without browser errors. Its served app SHA-256 matches the reviewed source:
`2d669e916c667d72f307986a66514739916bf5e11a80375e130e846d0a9f90b9`.
The PR source passed `make all`, 202 frontend unit tests, and the full browser
suite: 276 passed, six explicit opt-in checks skipped. These skips include live
provider/native qualification; they are not evidence that those journeys passed.
Database migrations remain at version 43; the original checkout on 8181 is untouched.

The exact main revision also passed all four CI jobs in run `38966430427`,
deployment `38967817349`, super-admin production smoke `38967913220`, and
public download qualification `38967913168`. The latter verified all four
language/width combinations and nine enabled download buttons against the
published media types and checksums. The public native release remains
`v1.0.267`; these checks do not qualify an installed macOS/Windows/Linux journey.

Independent live UI verification also passed for EN/RU at 1440px and 390px:
30 fresh browser contexts received the exact reviewed HTML without interception,
and recorded zero browser/network errors. Issue #130 is closed with evidence at
<https://github.com/webcook-ai/walter/issues/130#issuecomment-6224908784>.
Native/provider qualification and the explicitly deferred AI verification remain
open; the issue handoff is outside Git at
`/Users/stepan/dev/walter-qa-evidence/2026-10-16/open-issue-handoff.json`.

## Windows release-source fixture environment

The existing Parallels Windows 11 VM now has an isolated QA toolchain at
`C:\Users\stepan\AppData\Local\WalterGatewayQA\forward-compat-20261016`.
Its `go\bin\go.exe` is Go 1.26.9 for Windows ARM64; source is extracted into
`walter-v1.0.267` from exact release commit
`7cc4816898cc8709d7ed23b50df69c333c0606f2`. The archive checksum and all 1,069
source files were independently verified. No global PATH or PowerShell execution
policy change was needed.

Independent QA used normal-user Windows execution with `GOOS=windows`,
`GOARCH=amd64` (matching the shipped MSI, using Windows x64 emulation),
`GOTOOLCHAIN=local`, `GOWORK=off`, and dedicated cache/module/temp directories.
From that source directory, the exact test selection is:

```text
go test -p 1 -parallel 1 -mod=readonly -count=1 -v -timeout 90s -run '^(TestPolicyBundleDecodeToleratesUnknownFields|TestUndecodableFirstBundleHonorsSignedFailSafePosture|TestInvalidV2SyncDoesNotReplaceLastKnownGoodPolicyOrFallback|TestInvalidOnlineProofCannotReplacePersistedLastKnownGood)$' ./cmd/wcf-client
```

All four tests and three posture subtests passed with numeric exit 0 on
2026-10-16 at 21:40:53–21:40:58 UTC. The first cold run also reported PASS,
but its wrapper could not capture the numeric exit; that evidence is preserved
alongside the single corrected confirmation. The historical #31 regex omitted
both core forward-compatibility tests and must not be reused.

The fixture verifies unknown-field compatibility, authenticated fail-safe
posture and last-known-good policy retention using synthetic local inputs.
It does not alone establish healthy enrolled installed-client traffic. At the
start, v1.0.267 was proxy-ready and TLS-trusted but unenrolled, with policy and
enforcement readiness false. A protected profile backup was then verified and
the signed installed client's normal-user `--enroll-only` command completed with
exit 0. After restart, all readiness checks passed with fresh gateway policy,
enrollment and authentication. The backup remains under
`C:\Users\stepan\AppData\Local\WalterGatewayQA\before-enrollment-20261016`;
execution policy and the update watcher are unchanged.

Independent installed-MSI review then verified both signatures, fresh signed
gateway policy and upstream HTTP 401 through the actual proxy using ordinary
Windows PowerShell with untouched TLS defaults. That completes the documented
fixture-plus-smoke route; [issue #31 is closed with QA evidence](https://github.com/webcook-ai/walter/issues/31#issuecomment-6225408142).
Default curl/Schannel separately failed its revocation check after CONNECT200;
that limitation remains recorded and is not claimed fixed. Windows routing and
exclusion acceptance continues under #58/#68 using the correlated QA admin/device
tenant; provider sign-ins remain separate.
The independent report, exact commands, checksums and full native logs are at
`/Users/stepan/dev/walter-qa-evidence/2026-10-16/windows-forward-compat/REPORT.md`.

At 22:02–22:07 UTC, Windows guest-command execution stopped returning results.
Both normal-user and service-context version probes timed out. Parallels still
reports the VM running, but current guest/client health cannot be freshly checked.
Independent #58/#68 QA stopped before any routing-policy mutation; its prior
about:blank Chrome screenshot proves rendering only. The baseline remains
unchanged by this task. No restart, watcher change or Parallels Tools update was
attempted. Inspect the guest and recover the command channel before resuming the
approved routing matrix; preserve the earlier successful #31 evidence separately.
The blocker and exact bounded commands are retained at
`/Users/stepan/dev/walter-qa-evidence/2026-10-16/windows-routing/independent/REPORT.md`
and the adjacent `host-diagnostics/` directory.

## Local stability refresh (2026-10-17)

The local checkout now includes main `4f8ed25d94319de5906e9745574e952ee56634ff`
(PR #277), merged locally as `8dc95653c2b3476e3364519e72e5ee1438382766`.
The merged product tree exactly matches reviewed PR head `5a90efa`, whose four
CI jobs passed. This includes the native test-isolation and download-fixture
repairs from PR #276 and the existing Russian custom-rules caption correction.
Only local documentation, the launcher and task history differ from main.

The server was rebuilt and restarted on loopback port 48081. Health, all five
readiness components, and a fresh normal browser sign-in passed at 21:36 UTC,
with no page errors or failed local responses. The served app SHA-256 is
`4cbd32fc97475189189ec98b3334eef65623330e6cd3f0e8198751ec88468b84`, matching
this checkout's source. The private `.env.demo`, audit key, launcher and existing
databases were preserved. The original checkout and port 8181 were untouched.
The process and private log manifest are at
`/Users/stepan/.config/bypass-gateway-qa/local-development/server-stability-20261017.json`.

Main `4f8ed25` completed production qualification at 21:51 UTC:
[all four CI jobs](https://github.com/webcook-ai/walter/actions/runs/39071565962),
[deployment](https://github.com/webcook-ai/walter/actions/runs/39072359117),
[authenticated admin smoke](https://github.com/webcook-ai/walter/actions/runs/39072411760),
and [public downloads](https://github.com/webcook-ai/walter/actions/runs/39072411727)
passed with matching target/deployed/source revisions. Fresh production QA login
and unmodified EN/RU responses at 1440/390px verified the corrected category
heading, collapse/expand, no horizontal overflow, and no page or HTTP errors.
The observed app bytes match the SHA-256 above. The narrow caption follow-up is
[recorded in #129](https://github.com/webcook-ai/walter/issues/129#issuecomment-6241776348);
the full native/provider acceptance requirements remain open.
Evidence is under
`/Users/stepan/dev/walter-qa-evidence/2026-10-17/stability/local-development`.

PR #278's documentation-only main `6c63c740f949a9ebb17c7af773a6b0b0410e7c54`
is integrated as local merge `368ef879cfe265f6c73ad0906953e1b234b5df96`.
The architecture guide now accurately describes default bounded content capture
and the gateway/extension opt-outs. All four exact PR checks passed. Application
source is unchanged from the running `8dc9565` build, so no restart was needed.
Main `6c63c740` completed production qualification at 22:13 UTC:
[CI](https://github.com/webcook-ai/walter/actions/runs/39073187065),
[deployment](https://github.com/webcook-ai/walter/actions/runs/39073980689),
[authenticated admin smoke](https://github.com/webcook-ai/walter/actions/runs/39074035602),
and [public downloads](https://github.com/webcook-ai/walter/actions/runs/39074035599)
all passed with matching target/deployed/source revisions. The documentation
correction is [recorded in #183](https://github.com/webcook-ai/walter/issues/183#issuecomment-6241887241);
installed native/extension and provider acceptance remains outstanding.

## Current runner and VM readiness (2026-10-18)

The physical Mac Studio is the build node. Its dedicated `webcook-runner`
account is UID504, non-admin, with private work under
`/Users/webcook-runner/actions-runner`. Runner87 belongs to restricted build
group3. The managed service is `user/504/ai.webcook.macos-build-runner`; it uses
the official runner service and is started explicitly, without automatic login
or reboot startup. Do not install a second system service. Private account-local
tools select Go1.26.9, Node24.22.0 and Apple Git2.39.5 without changing the
personal user's toolchain. The actual [build smoke, attempt2](https://github.com/webcook-ai/walter/actions/runs/39144901773)
passed after a private Git-path correction; the failed first attempt is retained.
At 01:14:25 UTC on October 19, the build service was restored (service PID 13572,
Listener PID 13575). The QA service was stopped for that local installed run;
these saved PIDs are not current process identities.

Client QA uses the existing `macOS 15.2 Research` VM, UUID
`2b293105-6497-4399-a4ce-a515ca0bc4ea`, on the external drive. Research's UID501
account/files and snapshot `30675de9-44f9-4594-9e85-3eac5289ebb3` remain preserved.
The separate `webcook-runner` UID502 owns the GUI console and now has the guest
admin membership required by the native installer tests. This guest privilege
does not extend to the physical build account. Runner88 uses restricted QA
group7 and the official GUI LaunchAgent
`actions.runner.webcook-ai.webcook-macos-qa-01`. The actual [QA runner smoke](https://github.com/webcook-ai/walter/actions/runs/39144967266)
passed. Parallels Tools27.0.3 and the pinned QA toolchain execute successfully.

Both groups are restricted to private `webcook-ai/walter` and the exact existing
main-pinned release, privileged reusable release, and manual-smoke workflows.
Main protection now enforces all four GitHub Actions checks, an up-to-date base,
one approving review with stale approvals dismissed, and administrator enforcement.
Release/signing flags remain disabled. These controls supersede the historical
unprotected/offline observations below; signed production authority remains a
separate requirement.

The previous installed attempt, `2d4b4ff4`, failed while seeding CSRF
before a routing-cleanup POST. Enrollment passed, but the curl failure's exact
cause was not retained; later launcher, PAC and watchdog phases were not reached.
Automatic cleanup and the independent pristine baseline passed, including trust
authorization restoration. The earlier `08cdf537` watchdog failure and delayed
cleanup remain preserved in their original evidence directories.

The local successor `873c3a0a` has a fresh successful universal ad-hoc package and
extension build. All seven selected native fixture groups passed in 528.725s,
with no skips, temporary residue or remaining owned processes; all 12 baseline
comparisons were unchanged. The cold-Go transaction fixture took 284.437s.
After reviewed controls and a fresh pristine baseline, the exact installed run
started at 01:20:09 UTC on October 19 (supervisor PID 45880) and ended at
01:29:26 UTC with exit 1: the independent routing watchdog did not reach
readiness. Installation, managed preferences, Chrome enrollment, post-enrollment
routing cleanup, LaunchServices and initial TLS routing progressed successfully.
The harness reported incomplete cleanup; its wrapper restored trust policy.
The saved 02:43:50 UTC baseline passed 14 of 15 comparisons, including product,
network and trust state. The sole browser/runner flag matched
`SafariWidgetExtension`, not evidence of a running browser or runner. Preserve
the original cleanup warning and failed outcome; the watchdog cause remains
unresolved. These are saved observations, not a new VM check.
Local version1.0.268 is internal test material, not a published release.
The qualification combines fresh executions with
explicit historical evidence: the 528.331-second client race and seven unchanged
fixture groups ran at `2d4b4ff4`; the corrected uninstall fixture ran separately
with source hash `55bee6d2`. Exact input equivalence was independently verified.
These are not new race or full-fixture runs at `873c3a0a`, and they do not replace
fresh installed-package acceptance. Evidence is under
`macos-gate-audit/candidate-873c3a0a/`, including `source-proof/` and the separate
build/native records.

At the October 22 publication checkpoint, [PR #296](https://github.com/webcook-ai/walter/pull/296)
is merged as `57216b825a18a75c4e43f71468f015536f5146dd`.
[PR #297](https://github.com/webcook-ai/walter/pull/297) remains open; its source
is preserved in the branding candidate through normal ancestry. The user
explicitly authorized technically ready merges without human review; merge
coordination and temporary review exceptions belong to the supervising thread.
Do not independently alter branch protection from this local development branch.

Carrier [PR #293](https://github.com/webcook-ai/walter/pull/293) is published at
`873c3a0ad963dda565fdbbdcd94b7b6740a2ca10` and remains draft because installed
qualification failed. PRs #292 and #294 were closed as **superseded**, not merged;
their commits remain in #293's ancestry. Branding PR #271 is likewise superseded
by [PR #272](https://github.com/webcook-ai/walter/pull/272), now ready for review
at `1b07c9aa8a962694a4b63911c3b1238ad4fbb0b5` with CI pending. The rebrand keeps
`gateway.webcook.app` canonical; deferred DNS/auth activation no longer blocks
branding. These are publication snapshots, not live-deployment or release claims.

This guide and the existing `scripts/dev-local.sh` launcher are published on
`wip/local-development-checkpoint-20261022` from the preserved local branch.
The original development checkout, running service, databases, configuration,
and credential notes have not been changed by publication. Its integrated
runtime remains the historical source described at the top of this guide.

Account credentials are available to the host owner only in the private notes
`/Users/stepan/.config/bypass-gateway-qa/macos-runner-account.json` and
`/Users/stepan/.config/bypass-gateway-qa/macos-qa-account.json`. Never copy their
contents into logs, Git, issues or chat. Reviewed service controls, local-test
records and recovery procedures are retained under
`/Users/stepan/dev/walter-qa-evidence/2026-10-18/remaining-issues/macos-gate-audit/`.
Use the admin-aware QA controller after the membership correction. Native
installation, browser enforcement and exact-artifact publication still require
their own successful evidence before the corresponding issues can close.

The Windows release group5 currently has no runner. The previous node was
`webcook-windows-release-01` on `DESKTOP-FTHG3H8`; its location is pending.
The local ARM64 Windows11 VM remains an installed-client QA machine and is not
an x64 release node. Windows UI routing acceptance remains separate. Ubuntu's
guest command channel works; the original UID1000 session9 remains locked, and
the dedicated QA UID1003 has no interactive session at the 01:05 UTC read-only
check. RDP is active, but independent QA login and the actual #184 enrollment
and persistence journeys remain pending. The user explicitly deferred Ubuntu
sign-in until later; do not treat the available command channel as that login.

## Historical VM development readiness (2026-10-17)

Windows 11 ARM64 guest commands are working again. The installed signed
v1.0.267 client remains available, and the browser-launch regression passed
natively with no skipped test. Native browser routing and exclusions still need
the installed-client acceptance matrix; source tests do not satisfy #58/#68.

Ubuntu 24.04 ARM64 has working guest commands, Go 1.26.9, Node 24.22.0,
a local PostgreSQL-backed gateway on loopback port 8081, and the verified
v1.0.267 DEB. The native client has not been enrolled or launched. Its disabled
service before enrollment is expected. Real GNOME enrollment, service handoff,
logout/reboot, trust and routing acceptance remain pending under #184.

Fedora 44 KDE reached Plasma setup without an account, guest tools or SSH
connection. The last interactive checks found failed Parallels mouse/keyboard
capture for the Linux consoles; the manual Begin Setup check remains pending.
The latest read-only window checks failed, so they do not establish a newer
desktop or setup state. No further guest input was attempted.
Do not treat a visible desktop or a staged package as completed acceptance.

The user-approved macOS layout now uses the physical Mac Studio for builds and
`macOS 15.2 Research` for client QA. The unused black-screen release VM is stopped
with its disk and snapshot preserved. Research's existing account/files are
preserved, with recovery snapshot `30675de9-44f9-4594-9e85-3eac5289ebb3` taken
before provisioning. Its disks remain on the external drive; host build state
stays on the internal ownership-enforced filesystem.

Each OS has its own dedicated `webcook-runner` account: non-admin UID504 on the
host, UID502 with installation sudo inside QA. Credentials are recorded only in
private local notes outside Git. Host preflight and an actual universal ad-hoc
package build/signature/expansion check pass; the package was not installed or
published. Build runner ID87 and QA runner ID88 are registered in their separate
restricted organization groups and remain offline. Their private runner PATHs
include the installed tools; host resolution is verified.

QA has compatible Apple CLT16.2, Go, Chrome, AWS CLI, Homebrew, GitHub CLI,
ripgrep, jq, Node24 and Python3.14 installed. Its separate account successfully
logged in. Parallels Tools27.0.3 installed successfully; its normal restart completed
at 18:35 PDT and the QA account owns the console. Direct Parallels capture shows
Finder, including while the host screen is locked. External-disk small-I/O latency
is slowing startup. Local qualification preflight passed at 18:55 PDT: both actual
helpers compiled for arm64/x86_64 with macOS12.0 targets, and all account, browser,
SDK, workspace, sudo and free-space checks passed. Node24.22.0, Python3.14.8,
Go1.26.9, gh2.102.0, jq1.8.2, ripgrep15.2.0 and AWS CLI2.38.1 all execute under
UID502. A second Node launch took3.14s after the slow first launch. An unrelated
stock-widget permission prompt remains unopened; mouse dismissal and installed
browser/client interaction remain pending. This is not installed-client acceptance. Preserve
running work rather than repeating installers or registrations after a transport
timeout; inspect existing guest processes and GitHub identity first.

[PR #279](https://github.com/webcook-ai/walter/pull/279) is merged as
`e42bf27e9a97f77200385105dd9efdb2a244932d`. It separates host builds from
system-changing QA. All four final-head checks passed for `6603661` in
[CI39089049247](https://github.com/webcook-ai/walter/actions/runs/39089049247),
and the merged tree exactly matches the reviewed candidate. The exact merged
revision passed [main CI](https://github.com/webcook-ai/walter/actions/runs/39089817829),
[deployment](https://github.com/webcook-ai/walter/actions/runs/39090504823),
[authenticated admin smoke](https://github.com/webcook-ai/walter/actions/runs/39090554944),
and [public download qualification](https://github.com/webcook-ai/walter/actions/runs/39090554945).
The deployment and both production checks record the same source SHA. Ordinary
curl health/readiness checks returned HTTP200 with all five components ready.
One Python urllib health probe returned403; that client-specific result is retained,
with no access-control changes or broader compatibility claim.
Local merge `6328018` preserves both task histories. Every upstream file except
local task/lesson history matches main; private configuration, launcher, running
binary and web source checksums are unchanged. Local readiness passes all five
checks and no application restart or database mutation was needed.
The independent trigger audit permits this reviewed merge while both runner
processes and startup services remain absent; fresh checks confirm that state.
Before any Mac job or service start, owner-approved main/tag/environment/group
controls must be verified. Main is still unprotected and signed release environment
controls are absent. The earlier protection proposal also lacked required PR
reviews; a corrected one-review proposal is prepared outside Git and not applied.
Trusted main-only preflights, package handoff and actual installed-client acceptance
are not yet established. #179/#174/#172/#141 remain open.

Provider account sign-ins and credit-dependent AI drafting verification are
user-deferred. DNS changes are also deferred; the branding and localization
branches remain separate from the stability deployment.
