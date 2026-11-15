# Follow-up to the 6 August 2026 QA report

> Historical verification record from October. The later
> [v1.0.273 release](releases.md) shipped with successful Windows release QA,
> Mac native alpha qualification, and public-download verification. Those results
> supersede the old release-runner/publication status at the end of this document,
> but do not close the original-device incidents marked unverified below.

This records the source changes and verification performed on 24 October 2026.
It is not a declaration that a new desktop release has shipped or that the
original QA incidents are closed. The public desktop release at the start of
this work was v1.0.267. WCG-WIN-001 is excluded at the owner's request.

| Report item | Change or existing behavior | Verification and remaining work |
| --- | --- | --- |
| WCG-LNX-016: persistent gateway 401 | Persist rejected-session state, report authentication accurately, stop credential retry storms, and offer browser sign-in while retaining device identity, cached policy, and cleanup access. Reject stale refresh results after enrollment changes. | Auth tests, race checks, and dashboard browser check passed. This fixes recovery/status behavior; it does not establish why the original `gnome-qa` credentials stopped working. Original device or incident logs are still required. No original device was reenrolled. |
| WCG-LNX-017: stale root-owned CA record | Existing identity-bound privileged removal is covered by a regression with a missing system anchor and retained ownership record. Linux cleanup advice names `/var/lib/wcf-client/ca-trust-ownership.json` and PolicyKit approval. | Linux fixture proves inactive routing remains inspectable and one privileged helper invocation removes the owned record. The original routing/Disable deadlock was not reproduced; native incident closure remains pending. |
| WCG-LNX-005: NSS directory permissions | Explicit trust setup removes group/world write permissions from current-user-owned real NSS ancestor directories. Foreign owners and symlinks remain rejected. | Linux permission, native NSS fixture, and trust rollback tests passed. An installed-client journey under a second desktop user is still required. Existing service `UMask=0077` protects newly created files but cannot repair old directories by itself. |
| WCG-LNX-018: upgrade reload and lost history | Debian/RPM hooks reload active user managers without enabling/restarting clients. Retain up to 200 completed metadata entries for seven days, scoped to identity, tenant, and device. | Debian package built; its real root-run hook cleared `NeedDaemonReload` in an active Ubuntu user manager. History restart, scope, size, privacy, and Windows ACL tests passed. Bodies, headers, URL paths, and raw detection excerpts remain memory-only; this is metadata continuity, not durable conversation retention. RPM install/upgrade qualification remains pending. |
| WCG-LNX-011: role shown as denial reason/rule | Display a model-denial reason, policy role, and actual matched rule IDs separately. | Client tests and rendered dashboard browser check passed. |
| Provider-support traffic counted as AI usage (original item 3) | Apply the existing generation/application policy relevance filter to local AI counters as well as central usage. | Provider-support, handshake, and proxy regressions passed. Original tenant counter-delta check still depends on restored authentication. |
| Gemini StreamGenerate / original item 2 | Existing managed-rule enforcement and evidence remain in place; role names no longer masquerade as matched rule IDs in the local log. | Gemini/proxy tests passed. Original device-to-portal injection journey remains blocked by WCG-LNX-016. |
| Policy-role attribution and manual endpoint groups (items 4–5, WCG-LNX-001) | Existing endpoint-to-policy assignment and historical attribution behavior retained. | Browser assignment flows passed. Verify live policy delivery and attribution during a role transition after the original endpoint reconnects. |
| Revision display / empty model allowlist (item 6, WCG-LNX-015) | Existing fixes retained. | The supplied QA report already confirms these; current client/web regression suites passed. |
| WCG-LNX-009: conversation content and token counts | Current source enables bounded capture by default and supports provider token extraction/estimates. | Relevant client/web tests passed. Portal behavior on the original device remains unverified while its telemetry is rejected; a blocked request need not have response/output tokens. |
| WCG-LNX-010 and WCG-LNX-014: search | No new source change; the supplied report says these scenarios no longer reproduce. | Current regression suites passed; this does not establish the cause of an older unreproduced scenario. |
| WCG-LNX-013 / Events vs Activity | Clarify that endpoint-reported decisions remain unverified in audit Events, while Activity shows reported block outcomes. | Web tests passed. Historical totals and the 30 old rule matches cannot be reconstructed from the report alone; do not relabel client telemetry as independently verified gateway enforcement. |
| WCG-WIN-002: accepted enrollment lost on restart | Add a process-restart regression through production enrollment and configuration loading, including overwriting an existing configuration. | Passed on Windows 11 ARM64 using the x64 test executable under emulation. This is not native x64 MSI/install qualification or proof of the original v1.0.253 failure's cause. |
| Download routes and onboarding links | Add canonical MSI alias, EXE, and `version.json` routes with immutable release validation. Pin Windows/macOS onboarding links and reject unverified destinations. Existing non-Linux fallback selects AMD64; unavailable macOS stays explicit. | Gateway tests and browser download/onboarding checks passed. Verify new routes against deployed source and published checksums after deployment. |
| Conflicting App ID instructions | Desktop instructions consistently use the local Join Organization form and Linux service handoff. Document the current Windows installation-owner restriction accurately. | Documentation browser checks passed. No WIN-001 installer behavior was changed. |
| Onboarding security/policy drafts | Existing governed handoff to rule editing, preview, and publication remains explicit. | English and Russian browser journeys through draft publication passed. A local draft is not described as enforced policy. |

## Existing issue mapping

- [#183](https://github.com/webcook-ai/walter/issues/183) concerns default Activity
  conversation capture and corresponds to part of WCG-LNX-009. It remains open
  pending production/native verification.
- [#184](https://github.com/webcook-ai/walter/issues/184) concerns Linux interactive
  enrollment's user-service handoff. It is an installation/onboarding issue,
  separate from WCG-LNX-018's upgrade reload. It remains open.
- [#185](https://github.com/webcook-ai/walter/issues/185) documents the unsupported
  XFCE automatic-routing boundary. It is closed as a support-boundary decision,
  not a claim that XFCE routing was implemented.

## Retrieved incident evidence

The retained deployment records narrow the rollout hypothesis:

- The [6b081f8 deployment](https://github.com/webcook-ai/walter/actions/runs/31043282034)
  ran its build/restart step on 5 August from **20:26:35 to 20:26:55 UTC**.
- The [f75d151 deployment](https://github.com/webcook-ai/walter/actions/runs/31045002824)
  ran its build/restart step from **20:50:15 to 20:50:33 UTC**, after QA's first
  reported 401 at 20:49:14. Its workflow was created at 20:38:07 but waited before
  deployment; workflow creation time is not service restart time.

Thus a deployment occurred during the reported timeout window, but the next
deployment did not precede the first 401. Timing alone does not establish why
refresh credentials were rejected.

A [sanitized read of the exact historical Activity event](https://github.com/webcook-ai/walter/actions/runs/40137539702)
found one durable Linux/Gemini row with policy `pv_4_24dd8a5b0f34d72c` and bundle
`pb_7946f404b5a229b172b192131f2a31ff`. Both prompt and response were absent in the
stored row. Current runtime content capture was enabled, with zero matching
ingestion errors in the diagnostic's preceding 30-minute window. These are
current runtime facts and historical row facts, respectively; they do not prove
the original device is connected now or recover content that was never stored.

The client's `device:` subject is a hash of tenant ID and fleet device ID; it is
not expected to equal the portal's `wcf_...` identifier. The report's two strings
alone therefore do not establish an enrollment identity mismatch.

## Verification boundary

Client and gateway unit suites passed; focused auth/history tests passed with the
race detector. Web unit tests passed (370). The Linux harness suite ran 196 tests
with four platform-dependent skips. Release workflow contract tests passed (42).
Browser checks covered downloads, onboarding publication, device-role assignment,
and the local rejected-session dashboard. Native Ubuntu and Windows fixture
results must not be substituted for complete installed product qualification.

Publishing a new desktop release still requires the native Windows x64 release
runner, which was absent from the available inventory, plus remaining functional
qualification. The available Windows VM is ARM64. Apple signing is not a blocker
by owner instruction; incomplete macOS functional qualification is separate.
