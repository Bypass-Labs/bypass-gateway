# Production stability and release qualification

Use the **Release or production qualification** issue form for each release or
production stabilization effort. Keep one current acceptance contract in that
issue, with one named accountable release owner. The owner records the final
readiness decision after reviewing the evidence below. A queued check, merged
fix, successful deployment, or historical native test is not that decision.

This checklist implements the process requirements in
[#127](https://github.com/Bypass-Labs/bypass-gateway/issues/127). It does not itself add
protected workflow gates, assign people, or qualify an artifact. Preserve those
distinctions when auditing the retrospective's remaining actions.

## Ownership and working lanes

Before starting, name the release owner and an owner plus backup for each surface:

| Surface | Owner | Backup | Acceptance evidence |
| --- | --- | --- | --- |
| Signup, onboarding and tenant isolation | Required | Required | Fresh customer journey |
| Download metadata and EN/RU UI | Required | Required | Rendered controls and downloaded bytes |
| Release workflows and immutable publication | Required | Required | Candidate and publication runs |
| Native package QA | Required per applicable platform | Required | Exact Windows/Linux/macOS artifact |

Record one branch, worktree, owner and terminal gate for each DEV lane. Limit
active production DEV work to two isolated lanes. Resolve file overlap before
editing; cancel stale workers and superseded CI without discarding their evidence.
When requirements change, replace the acceptance contract explicitly and tell
each affected owner which version supersedes the old one.

Track assignments in the release issue:

| Owner / lane | Assigned UTC | First diff or test UTC + link | Commit/PR or exact blocker UTC + link | Last evidence UTC | Intervention |
| --- | --- | --- | --- | --- | --- |
| Fill when assigned | | Due within 20 minutes | Due within 45 minutes | | |

The release owner intervenes when either deadline is missed. A precise external
blocker includes the failed action, evidence, responsible party and next step.
Assignment messages and repeated status checks do not replace a deliverable.

## Promotion checklist

For every item, retain a link to evidence for the exact source/artifact or record
`pending`, `blocked` with its cause, or `N/A` with a reason accepted by the release
owner. Do not mark pending native work as passed because CI smoke succeeded.

- [ ] Freeze the current acceptance contract, affected platforms and owner map.
- [ ] Record the exact reviewed PR head and complete review coverage. All required
  protected checks and applicable focused regressions pass on that head.
- [ ] Merge explicitly; record the merge SHA and exact-main CI run. Confirm main
  has not changed before using it as release authority.
- [ ] Record deployment of that exact main SHA, healthy `/healthz` and `/readyz`,
  and deployed source/build identity. Continue supervision through live proof.
- [ ] From a fresh browser, complete public landing → signup → localized
  onboarding → exactly one tenant/admin → the correct dashboard. Use a second
  account with the same organization display name and confirm a distinct tenant.
- [ ] Verify reload/retry creates no duplicate, existing login creates no new
  tenant, own-tenant access succeeds and cross-tenant access is denied.
- [ ] Verify EN/RU desktop and 390px mobile Get Started, keyboard/focus, collapsed
  and expanded details, layout, console/network failures and broken links.
- [ ] Click every enabled download action, including the Linux recommendation
  and alternatives. Retain final URL, HTTP status, filename, content type, byte
  count and SHA-256; compare them with the exact immutable release metadata.
- [ ] Complete any issue-specific independent customer exploration requirement;
  record start/end UTC, active duration, build identity and findings. Preserve
  failed attempts separately from corrected-build acceptance.
- [ ] Record independent Windows, Linux and macOS acceptance where applicable:
  artifact/version/SHA, device/VM and architecture, install/enrollment, policy,
  routing/TLS, restart/upgrade, privacy, Activity and cleanup. State each untested
  boundary explicitly. A provider 401 demonstrates forwarding, not AI output.
- [ ] For publication, bind the exact tag/source, candidate run and attempt,
  build identity, checksums and provenance to one publication. Verify current-main
  authority, existing R2 compare-and-swap checks, and GitHub/R2 byte parity.
  Use the existing release workflow; do not weaken its authority or native gates.
- [ ] Update issue labels and evidence, record residual risks/blockers, and have
  the named release owner post the terminal decision below.

Existing entry points:

- [CI](../.github/workflows/ci.yml), [deployment](../.github/workflows/deploy.yml)
  and [release](../.github/workflows/release.yml) workflows.
- [Real signup/onboarding regressions](../cmd/aifw-demo/webdemo/test/onboarding-storage.spec.ts),
  [download browser coverage](../cmd/aifw-demo/webdemo/test/download-onboarding.spec.ts)
  and [release contract tests](../scripts/qa/test_release_workflow_contract.py).
- [Windows QA](windows-release-qa.md), [Linux native/portal QA](linux-client-admin-portal-qa.md)
  and [macOS handoff](macos-client-qa-handoff.md).

These links identify coverage to inspect. They are not evidence that every
checklist item is automatically enforced or has passed on the current release.

## P0 incident timing

Start the clock at the first known customer-flow failure and record actual UTC
timestamps plus links. A missed timer requires release-owner escalation and a
concrete blocker; do not reset the clock when work changes hands.

| Milestone | Deadline |
| --- | --- |
| Acknowledge the customer-flow failure | 10 minutes |
| Assign an owner and reproduce or isolate the blocker | 20 minutes |
| Produce the first fix diff or failing regression | 40 minutes |
| Inspect a failed deployment's logs | 10 minutes after failure |

## Evidence and status

Use `DEV fixed` for a reviewed/tested source correction, `released` for the exact
deployed or published build, and `QA verified` only after applicable acceptance
passes. Keep unresolved scenarios open. Apply existing labels consistently and
remove stale waiting states when their prerequisites are resolved.

Keep credentials, enrollment tokens, browser storage, raw private conversations
and privileged signing material out of issues and artifacts. Share sanitized
evidence links with the intended reviewers; state access limitations instead of
claiming an inaccessible local path is publicly reviewable.

The release owner posts this terminal block with their own identity and UTC time:

```text
Decision: customer-ready / partially qualified / blocked
Release owner and sign-off UTC:
Acceptance-contract revision and scope:
PR(s) and reviewed head(s):
Merged main SHA and exact-main CI:
Deployment run and live source/build identity:
Release/tag, candidate run/attempt and publication run (or N/A reason):
Fresh customer-journey evidence:
EN/RU desktop/mobile and enabled-download byte evidence:
Windows / Linux / macOS native status and evidence:
Independent review evidence, if required:
Residual blockers, risks, owners and next actions:
```

After the next applicable release, compare promotion lead time, reversed PASS
claims, reopened defects and corrective rework with #127's incident baseline.
Audit five subsequent issue dispositions. Link the measured results and each
A1–A15 action's durable evidence before closing the retrospective. This checklist
and a completed form alone do not satisfy that closure requirement.
