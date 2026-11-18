# Lessons Log

## Trace workflow test lists across languages
Native workflow Python test lists also have exact-set Go contracts in
`cmd/aifw-demo/release_workflow_test.go`. When adding a native module, update the
reviewed expected list while preserving membership and count assertions, then
run the Go contracts before publishing. Python tests and workflow lint alone do
not verify that cross-language contract.

## Honor explicitly deferred infrastructure work
When the user takes ownership of DNS and prioritizes bugs and stability, stop
domain activation and its preparatory infrastructure lane. Preserve the work
and continue reproducible defects and release stability. A later explicit
instruction to publish pending work authorizes draft-branch publication; it
does not establish DNS, authentication, or deployment readiness.

## Bound work and reuse qualified evidence
Use one agent when requested, complete a small milestone, and return a concrete
checkpoint. Do not repeatedly poll unchanged blockers, re-review large unchanged
logs, or rerun qualified suites without a relevant source change or unresolved
failure. Distinguish internal token counters from account billing. Record exact
heads, failures, and next steps so resuming does not repeat the investigation.

## Do not classify missing production Activity from one provider or one tenant
When a real provider request is absent from Activity, trace the complete boundary
before filing or fixing: confirm the provider request and current request shape,
the page capture hook, content-script handoff, service-worker decision and POST,
backend logs, and the durable database row. Compare a second supported provider
and a clean test account/tenant to separate provider drift from enrollment,
policy, ingestion, persistence, and dashboard defects. Preserve unique synthetic
markers at every layer and do not bypass the real extension path with direct API
posts.

## Treat declared stream encodings as state machines
When a provider declares a delta encoding, do not parse each JSON frame as a
self-contained event. Confirm whether omitted path/operator fields inherit from
the previous frame, retain the response-specific frames after any general body
cap, and keep the decoder bounded. A one-chunk synthetic SSE fixture can look
green while production silently captures only the first token group; use a large
leading context frame and at least two inherited response deltas in the
regression, then verify the exact final text through the real client and durable
Activity record.

## Authority-plane contracts must stay literal from schema through UI and runbook
For privileged lifecycle features, do not let a name imply behavior that does not
exist: a restore deadline is `recovery_expires_at`, never `purge_after`, when no
automatic purge occurs. Carry the same literal semantics through JSON, UI copy,
tests, and docs. Likewise, separate AI activity freshness from device heartbeats,
label historical versus active fleet measures, expose funnel denominators/timestamps,
and state whether summary values remain global when the worklist is filtered.

Treat disabled example configuration as a tested state. Optional authority-plane
knobs must all be blank in a copyable `.env.example`; a documented default belongs
in comments and code, not as a nonempty value that accidentally signals config
intent. Execute the exact runbook command from a clean environment so hidden
provider-key or database assumptions are caught.

Privileged browser flows must clear plaintext fields and one-time credentials on
every close path, including Escape and session expiry. Never show logout as
successful after a network/server failure, and never keep an expired recovery
action enabled just because the tombstone remains visible for review.

## After editing webdemo HTML (login.html / app.html), run BOTH test runners
`cmd/aifw-demo/webdemo/test/*.spec.js` are **vitest** unit tests (`npm run test:unit`)
that pin **exact source-string** snippets of login.html/app.html/onboarding.html
(e.g. `expect(login).toContain("location.replace(tenantID ? tenantDashboardTarget(tenantID) : '/onboarding')")`).
`*.spec.ts` are **Playwright** browser tests (`npm run test:e2e`).

Editing an HTML file's markup/JS can break a `.spec.js` string assertion even when
every Playwright test passes. Before pushing an HTML change, run **`npm run test:unit`**
in addition to the Playwright suites — I once pushed a login-routing fix with green
Playwright but a red vitest source-contract assertion, and CI failed.

Reproduce the Playwright presentation/auth suites locally with a DB-backed managed
server (see the walter-presentation-tests-need-db memory): `PLAYWRIGHT_START_SERVER=1`
+ `AIFW_DEMO_DATABASE_URL` + `AIFW_DEMO_AUDIT_HMAC_KEY` + `DEMO_ADMIN_EMAIL/PASSWORD`.

## Always test/generate data like a real user — never POST to APIs directly
When generating test activity or validating flows, drive the REAL user path (the
extension service worker / the dashboard UI), not raw POSTs to /api/client/usage
or other endpoints. If content (prompts/responses) isn't captured through the
extension, fix the real cause (enable content capture in the org policy so the
extension sends it) rather than bypassing the client. Direct API calls hide
client-side gating and don't represent what a user actually experiences.

## Run the full test suite yourself — don't trust a "green" claim in a handoff/summary
When resuming the Rules/Policies reskin, a prior summary asserted "frontend unit
120/120 green" after the card reskin. In reality the reskin had replaced the rule
TABLE with cards and left 4 presentation-contract assertions RED (they asserted the
old table markup: data-policy-rule-check, aria-haspopup="dialog", the select-all
inline-disabled ternary, openPolicyRuleDetails(this.dataset.ruleId,this)). One of
those wasn't just a stale test — it caught a real functional regression: the card
checkbox carried data-chk instead of data-policy-rule-check, so policyToggleAllRules
found zero elements and "Select visible" silently did nothing.
**Why:** a red baseline hides behind an inaccurate status line; layering i18n/reskin
changes on top makes it look like *you* broke things when the baseline was already
broken.
**How to apply:** at the start of any resumed UI work, run `npm run test:unit` (and
the Go suites) to establish the REAL baseline before editing. When a presentation-
contract test asserts exact source markup that a reskin legitimately changed, first
confirm the underlying INVARIANT still holds in the running app (I verified select-all
live: 51 cards select), fix the code if it doesn't, then realign the assertion to the
new markup — never just delete/loosen it to green. See [[verify-dashboard-not-qa]].

## Continue the assigned issue loop after status checkpoints
When the user assigns the DEV bug-fix loop and asks to start by listing/selecting an
issue, that is an initial checkpoint, not a request to stop. Post the required
work-started issue comment, then continue through reproduction, fix, local acceptance,
shipping, and the QA handoff while actionable work remains.

## Batch bug fixes when the release policy calls for one QA cycle
Do not translate “one real change per build” into one public release per issue when
the human explicitly wants a consolidated build. Keep each issue isolated in its
own commit and locally verified, but merge/tag/publish only after every issue in
the named batch is addressed. This avoids flooding QA and the release channel.

## Get PM approval before committing material behavior choices
When a fix has multiple credible approaches or materially changes user-facing
behavior, security posture, policy defaults, or another critical contract, stop
before committing. On the issue add `needs-pm`, tag `@akifev99`, and provide the
current behavior plus 2-3 concrete options, tradeoffs, and a recommendation.
Do not escalate when the acceptance test already defines the behavior and the
implementation stays inside that contract.

## Finish technical isolation before escalating to Product
Do not ask PM while a technical reproduction is still incomplete. First separate
and fix defects already governed by the Acceptance test, and prove those fixes at
the real validation boundary. Only then escalate the smallest genuinely undecided
behavior, using the completed technical evidence so Product is not asked to decide
around a defect that engineering had not fully isolated.

## Keep issue labels synchronized with the DEV/release state
Add `WIP` as soon as DEV starts work. Once the fix is pushed to an open PR but is
not in a released build, add `Pending PR` (and keep `WIP` while the batch remains
active). After the consolidated build is released, replace those development-state
labels with `pending QA`; WA then verifies the installed build under the issue
Acceptance test before the existing `qa-verified`/closure workflow.

## A GitHub release is not a watcher handoff
Do not report a Windows release as delivered to QA merely because the GitHub
release and MSI exist. DEV must promote the exact qualified MSI and version
metadata to the watcher R2 channel, verify the GitHub and R2 byte hashes match,
then wait for the watcher-owned installation evidence. Never race that watcher
with a manual install. Optional unsigned macOS alpha may be omitted or fail
without blocking required Windows, Linux, and extension publication.

## Reusable workflow trust is a platform boundary

In a called GitHub Actions workflow, `github.*` remains associated with the
caller. Treat the runner group's exact selected-workflow allowlist as the
platform identity boundary, check out validator code from protected
`refs/heads/main`, prove that checkout equals the live main API commit, and
bind candidate source separately to `github.sha`. This also stays compatible
with the repository's pinned actionlint schema, which does not yet recognize
newer `job.workflow_*` context properties.

## Verify demo fixtures against aged durable data and cross-widget invariants
A fresh in-memory demo can look populated while a long-lived PostgreSQL demo is
empty: fixed seed IDs plus `ON CONFLICT DO NOTHING` preserve timestamps outside
the UI window. Test an aged persistent seed before reseeding, and compare Overview
KPIs, rankings, chart buckets, Activity rows, and drill-down counts from the same
records. Preserve genuine events, other tenants, and immutable audit history when
refreshing explicitly fictional demo data.

### Central configuration must reach settings evaluated before startup (2026-11-17)

A consolidated environment template is not sufficient if a setting is read during package initialization before the file loader runs. Trace consumers such as trusted-proxy configuration, load files before resolving CLI defaults, and verify file/environment/flag precedence with an actual process. Keep one selected file and preserve legacy installations without merging conflicting secret sources.

### Keep authentication behavior when changing demo metric sources (2026-11-17)

Demo-only display statistics can use Activity while authenticated demo sessions still depend on existing API error handling. Removing an apparently redundant stats request broke the revoked-Firebase-session regression. Retain the authentication probe and change which successful values drive the widgets.
