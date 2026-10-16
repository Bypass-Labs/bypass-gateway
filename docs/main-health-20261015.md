# Main health and backlog qualification — 2026-10-15

This is an in-progress evidence record, refreshed on 2026-10-16 UTC: **zero open
PRs and 18 open issues** before the next console-fix PR. It is not a declaration that every open issue
has passed acceptance. The requested endpoint is healthy main, zero open PRs,
and zero open issues. A source fix or synthetic fixture does not by itself prove
installed-client or production-provider behavior.

## Development environment

- Repository: `webcook-ai/walter`; the original dirty checkout is preserved.
- Isolated local development checkout: `../walter-local`, with
  `scripts/dev-local.sh` and `docs/local-development.md`.
- Gateway: `http://127.0.0.1:48081`; PostgreSQL 16 on loopback; separate local
  development and test databases. Credentials remain in ignored local files.
- Chrome profile: `../walter-qa-browser`, named **Walter Gateway QA**. Provider
  sign-in is pending the user; no passwords or browser-session data belong here.
- Ubuntu 24.04.3 ARM64 is installed as **Walter Gateway QA Ubuntu** in Parallels
  (VM `b72a1b50-d73b-4ca4-bcbf-422234645360`, shared-network address
  `10.211.55.7`). Host folder sharing is disabled. Parallels Tools and pinned SSH
  access work. Go 1.26.9, Node 24.22.0, PostgreSQL 16, and Chromium are installed.
  Main `b495207` builds natively, including the ARM64 DEB and browser extension;
  202 frontend tests pass in the VM. The user will complete the GNOME login
  later. Native desktop acceptance remains pending; SSH is not a GUI session.
- The refreshed local checkout includes `b495207`; the gateway restarted and
  all five readiness components passed with its existing development database.
- Dedicated production QA organizations were created through normal signup
  and onboarding, with a separate viewer invited through the normal join flow.
  Credentials and browser state remain in ignored private files.
- Two isolated Linux users enrolled actual native clients into separate QA
  organizations. One-shot enrollment and signed-policy synchronization do not
  start desktop routing or modify the GNOME user's trust/service state.
- The Linux installed-product test launcher is ready at
  `/home/parallels/run-walter-installed-journey.sh`, with exact candidate hashes.
  It must run from the normal signed-in GNOME session and validates a local
  development build, not a published release.
- Sanitized acceptance records and screenshots are archived under
  `../walter-qa-evidence/2026-10-16/`, with hashes in `manifest.json`.
  Credential files and browser sessions are excluded.

## Integrated changes and checks

[PR #262](https://github.com/webcook-ai/walter/pull/262) merged at
`072f6a05f28ac6b28fd67c82a209d8179eb29dc5` after all four checks passed in
[CI 38842936044](https://github.com/webcook-ai/walter/actions/runs/38842936044).
It updates the secure Go/frontend baseline, moves trusted CI to Node 24, and
fixes calendar-dependent Activity fixtures. Exact-main CI is tracked separately
in [38843931116](https://github.com/webcook-ai/walter/actions/runs/38843931116)
also passed. Deployment [38844819250](https://github.com/webcook-ai/walter/actions/runs/38844819250)
stopped its still-active disposable clone after 45 seconds during audit startup;
live production was not changed. The integration extends bounded startup
windows and HTTP timeouts without removing readiness, audit, or cleanup gates.
Deployment [38848194266](https://github.com/webcook-ai/walter/actions/runs/38848194266)
subsequently passed: the isolated production clone became ready after about
64 seconds, then the live service became healthy. Audit/readiness gates remained
enabled. The post-deploy smoke also passed.

[PR #263](https://github.com/webcook-ai/walter/pull/263) integrates the original
heads of dependency PRs #231, #233, #236, #238, #239, #240, #242, #243, #249,
#250, #252, #253, #254, #259, #260, and #261, preserving ancestry. Subsequent
Dependabot rebases must be reconciled after merge rather than assumed merged.
The integration also contains [PR #264](https://github.com/webcook-ai/walter/pull/264)
and the Downloads disclosure fix. It merged as `6c265de` after all four PR and
exact-main CI jobs passed. The bot-rebased #261 was closed as an exact dependency
duplicate after comparing package-lock records. The updated #259 introduced
Vitest 5.0.4, passed clean installation, 202 unit tests, zero audit findings, and
all four CI jobs, then merged as `b495207`. No original dependency PR remains open.

Final main `b49520780bcb9786b37f91a3dd3860637c3b8c8e` passed:

- [All four CI jobs](https://github.com/webcook-ai/walter/actions/runs/38853891628)
- [Exact-main deployment](https://github.com/webcook-ai/walter/actions/runs/38854812575)
- [Production smoke](https://github.com/webcook-ai/walter/actions/runs/38854882435)

Production `/app` matches the main source byte for byte at SHA-256
`f377b662ba1e9a450deb73d4320f7a9fbf78f82560921d16bcdd7ad33b54efc5`.
The non-publishing [macOS runner preflight](https://github.com/webcook-ai/walter/actions/runs/38854353405)
is queued. The repository runner API lists only the Linux runner; organization
runner-policy access returns 403. No runner scope or release controls were changed.

Completed local checks:

- `make all`, full short Go race suite, staticcheck, module verification, and
  govulncheck with no reachable vulnerabilities.
- All five PostgreSQL integration packages against a fresh database. An older
  seeded database correctly refused a migration downgrade; the guard was not
  weakened to accommodate test reuse.
- 202 frontend unit tests, including execution with Vitest 5; 156 extension
  tests, TypeScript, production bundle, and zero findings in both npm audits.
- Architecture/security lints and the current-tree secret scan.
- Both gateway and admin Docker images build with the pinned Go 1.27.2 builder
  and start their CLI help with container networking disabled.
- All 170 download/dashboard browser tests pass together under Playwright 1.64
  on the combined branch. A reproduced logout-test race was repaired by using
  the real navigation control; its provider-persistence assertions also pass
  five consecutive focused runs. Final exact-head and exact-main CI also passed.
- The optional real-backend Activity browser test passes with PostgreSQL and
  fresh synthetic tenant/device records. It does not prove live-provider capture.
- The bootstrap's 100 release/evidence/aggregation Python tests and macOS smoke
  safety contract pass; installed-platform qualification is a separate gate.

Review used OCR's deterministic file/rule selection with host-driven review.
Every selected source file was reviewed; excluded tests, documentation,
lockfiles, and Go module files received direct review. No source control or
release-authority checks were bypassed.

The next console checkpoint localizes the rule-publication heading, validation,
warning acknowledgement, readiness explanations, and save confirmation. The
preview now includes its server-calculated proposed rule version. A deferred
policy-history response also preserves an operator's existing focus in the
drawer. Both defects were reproduced first. Local verification passes:
`make all`, demo-package short race tests, 202 frontend tests, and the complete
functional browser run (251 passed, including five screenshot checks; five
opt-in Activity/installed-product checks skipped). The history focus regression also passed five consecutive runs.
The checkpoint is awaiting exact-head CI, merge, and production requalification.

## Issue disposition

| Issue | Evidence and remaining acceptance |
| --- | --- |
| #185 | Closed completed: Linux docs and packaged README explicitly bound XFCE support to manual/process proxy behavior and identify GNOME/KDE requirements. |
| #126 | Closed not planned: explicitly deferred F99 roadmap item archived as planning history; no implementation claim. |
| #184 | Enrollment/service source fix already merged. Needs a fresh supported Linux desktop: ordinary enrollment, enabled/active user service, logout/login/reboot, routing and CA persistence. |
| #183 | Capture/content defaults and provider decoders have source fixes. Needs logged-in ChatGPT multi-chunk, Claude, and Gemini traffic, idempotence, and privacy-off acceptance. |
| #182 | Closed completed. Four live EN/RU desktop/390px group journeys passed create/bind/assign/reload/rebind/direct-role-change/delete and cross-tenant rejection. The real ARM64 client synchronizer and signed-bundle verifier accepted finance → engineering → removed → engineering → deleted. PostgreSQL runtime-restart, SSO read-only fixture, legacy membership, and isolation checks passed. Native desktop routing remains separate under #184. |
| #179 | Owner's earlier runner allowlist change has successful historical runs. Needs fresh tagged macOS candidate and publication evidence; no runner scope was broadened during cleanup. |
| #174 | Current release source permits ad-hoc macOS without the production signing authority secret. Needs a fresh successful ad-hoc candidate and published exact artifact. |
| #172 | Reusable-workflow permission chain is fixed in source. Needs a fresh successful tagged release matrix. |
| #168 | Closed completed. Final deployed main passes fresh public and authenticated EN 5 → RU 8 → EN 5 at 320/390/768/1440px, all RU-only controls, real authenticated framework requests, focus, overflow, and console/network checks. All eight checker APIs return 200 JSON for each QA organization. Public sample evidence was checked separately. |
| #141 | Shared Mac Studio runner configuration exists. Needs current-source package qualification and publication on the isolated runner; signing is conditional on configured credentials. |
| #136 | Grok envelope/current-prompt attribution has source regression coverage. Needs fresh logged-in Grok REST/WebSocket and current installed Windows client. |
| #135 | Grok false-card/cross-role paths have source fixes. Needs same-tenant native QA with real provider traffic, policy roles, privacy settings, and mode transitions. |
| #132 | Fixed raw translation keys and built-in labels. Live EN/RU desktop/390px manual draft editing/validation/save/reload passed; three drafts reached durable governed rule storage. Anonymous calls return 401; viewer/pending admin mutations return 403; completed workspaces receive the current 409 onboarding-draft rejection. Fresh AI assist returned a labeled fallback scaffold, so model-generated drafting remains unverified. A further live review defect (raw operation code and English validation in RU) is repaired locally with EN/RU desktop/mobile regression coverage; production requalification remains pending. |
| #131 | Claude capture and application-block fixes exist. Needs the packaged enrolled macOS extension, live allowed/blocked traffic, privacy-off behavior, retry, and Activity evidence. |
| #130 | First live EN desktop journey passes with the real ARM64 client's supported process mode: Anthropic 401 → durable Activity → editable prefill → return to event → scoped Block rule publication → signed policy sync → exact marker 403 and negative probe 401. The blocked Activity record contains the exact rule and matching policy/bundle versions with verified metadata. RU/mobile and final-source checks remain; this does not qualify desktop routing or logged-in provider capture. |
| #129 | Acceptance umbrella remains open until its child customer journeys, native capture, and isolation checks pass. CI/demo fixtures alone are insufficient. |
| #127 | Retrospective/process follow-up requires a durable acceptance audit, fresh release/native evidence, and disposition of its action items. Not closed as a fixed code defect. |
| #125 | Fixed in `02f1714`. Live EN/RU desktop/390px native disclosures, keyboard/focus, checksum clipboard, and overflow checks pass. All nine enabled download actions (eight artifacts plus the Linux recommendation) downloaded successfully; filenames, content types, bytes, and SHA-256 match published metadata. No page errors or failed responses. The required independent ten-minute customer walkthrough remains pending. |
| #68 | Windows all-traffic/PAC source fix exists. Needs enrolled current client, AI/all mode transitions, restart, routing and telemetry verification. |
| #61 | Gemini streaming decoder fixes exist. Needs logged-in real Gemini StreamGenerate capture in the installed extension. |
| #58 | Windows exclusion source fix exists. Needs exact/near-miss host/path/regex/contains routing checks, removal and restart/restoration in a native fixture. |
| #56 | Closed completed after the owner explicitly accepted the current presentation. Live native evidence shows separate configured/effective actions, an initially collapsed technical provenance disclosure, published/staged policy fields, and successful exact rule-ID search. Separate platform/provider qualification remains open. |
| #31 | Unknown signed-bundle fields have forward-compatibility coverage while invalid bundles remain fail-closed. Needs current installed Windows client proof with the actual bundle path. |

## Completion gates

- Completed: verified integration merge, exact-main CI/deploy, and reconciliation
  of every original PR, including bot-rebased heads.
- Execute native and production acceptance above, repair any surviving defects,
  and close each issue with concrete evidence or an explicit planning disposition.
- Completed: refresh the local development checkout and running gateway without
  overwriting the original work.
- Re-query GitHub and confirm zero open PRs/issues plus healthy main.
