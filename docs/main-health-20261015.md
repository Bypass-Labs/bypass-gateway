# Main health and backlog qualification — 2026-10-15

This is an in-progress evidence record, not a declaration that every open issue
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
  `10.211.55.7`). Host folder sharing is disabled. First login, guest tools,
  and native acceptance are pending; the console did not accept automated
  login clicks and the user has been asked to complete first login.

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
The longer window still needs a successful production-clone deployment run.

[PR #263](https://github.com/webcook-ai/walter/pull/263) integrates the original
heads of dependency PRs #231, #233, #236, #238, #239, #240, #242, #243, #249,
#250, #252, #253, #254, #259, #260, and #261, preserving ancestry. Subsequent
Dependabot rebases must be reconciled after merge rather than assumed merged.
The integration also contains [PR #264](https://github.com/webcook-ai/walter/pull/264)
and the Downloads disclosure fix.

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
  five consecutive focused runs. Final exact-head CI remains required.
- The optional real-backend Activity browser test passes with PostgreSQL and
  fresh synthetic tenant/device records. It does not prove live-provider capture.
- The bootstrap's 100 release/evidence/aggregation Python tests and macOS smoke
  safety contract pass; installed-platform qualification is a separate gate.

Review used OCR's deterministic file/rule selection with host-driven review.
Every selected source file was reviewed; excluded tests, documentation,
lockfiles, and Go module files received direct review. No source control or
release-authority checks were bypassed.

## Issue disposition

| Issue | Evidence and remaining acceptance |
| --- | --- |
| #185 | Closed completed: Linux docs and packaged README explicitly bound XFCE support to manual/process proxy behavior and identify GNOME/KDE requirements. |
| #126 | Closed not planned: explicitly deferred F99 roadmap item archived as planning history; no implementation claim. |
| #184 | Enrollment/service source fix already merged. Needs a fresh supported Linux desktop: ordinary enrollment, enabled/active user service, logout/login/reboot, routing and CA persistence. |
| #183 | Capture/content defaults and provider decoders have source fixes. Needs logged-in ChatGPT multi-chunk, Claude, and Gemini traffic, idempotence, and privacy-off acceptance. |
| #182 | PRs #223/#225 implemented manual endpoint groups, role binding, and RU copy. Needs authenticated two-tenant CRUD, endpoint role sync, persistence, direct-role reflection, SSO read-only, and EN/RU desktop/mobile acceptance. |
| #179 | Owner's earlier runner allowlist change has successful historical runs. Needs fresh tagged macOS candidate and publication evidence; no runner scope was broadened during cleanup. |
| #174 | Current release source permits ad-hoc macOS without the production signing authority secret. Needs a fresh successful ad-hoc candidate and published exact artifact. |
| #172 | Reusable-workflow permission chain is fixed in source. Needs a fresh successful tagged release matrix. |
| #168 | Reproduced missing mobile language UI; fixed in commit `4e3ec19`. Browser checks prove EN 5 → RU 8 → EN 5, all RU-only tabs, focus, and overflow at 320/390/768/1440px. Needs exact-main deploy and live repetition. |
| #141 | Shared Mac Studio runner configuration exists. Needs current-source package qualification and publication on the isolated runner; signing is conditional on configured credentials. |
| #136 | Grok envelope/current-prompt attribution has source regression coverage. Needs fresh logged-in Grok REST/WebSocket and current installed Windows client. |
| #135 | Grok false-card/cross-role paths have source fixes. Needs same-tenant native QA with real provider traffic, policy roles, privacy settings, and mode transitions. |
| #132 | Reproduced raw `pol.tag.manual` and untranslated built-in content. Fixed in `3f462e7`; EN/RU desktop/mobile editor tests pass. Needs deployed fresh tenant-admin and distinct least-privileged role, draft persistence/governed publication, and isolation verification. Product/provider names such as ChatGPT remain proper names. |
| #131 | Claude capture and application-block fixes exist. Needs the packaged enrolled macOS extension, live allowed/blocked traffic, privacy-off behavior, retry, and Activity evidence. |
| #130 | Event-to-rule and evidence UX fixes exist; browser controls and enabled PostgreSQL Activity checks pass. Needs the full authenticated deployed event → prefill/edit/validate/save/publish/enforce/return journey. |
| #129 | Acceptance umbrella remains open until its child customer journeys, native capture, and isolation checks pass. CI/demo fixtures alone are insufficient. |
| #127 | Retrospective/process follow-up requires a durable acceptance audit, fresh release/native evidence, and disposition of its action items. Not closed as a fixed code defect. |
| #125 | Live 390px page reproduced permanently hidden metadata and no installation disclosures. Fixed in `02f1714`: closed native disclosures, filename/version/checksum copy, preserved installation facts, EN/RU copy, Linux recommendation details. 170 browser tests, targeted Go contracts, visual checks, and copy-denial recovery pass. Needs live-byte checks for every enabled CTA and post-deploy customer walkthrough. |
| #68 | Windows all-traffic/PAC source fix exists. Needs enrolled current client, AI/all mode transitions, restart, routing and telemetry verification. |
| #61 | Gemini streaming decoder fixes exist. Needs logged-in real Gemini StreamGenerate capture in the installed extension. |
| #58 | Windows exclusion source fix exists. Needs exact/near-miss host/path/regex/contains routing checks, removal and restart/restoration in a native fixture. |
| #56 | Product evidence review remains a product decision, not an unresolved code defect by inference. Review configured/effective action and override clarity against current evidence. |
| #31 | Unknown signed-bundle fields have forward-compatibility coverage while invalid bundles remain fail-closed. Needs current installed Windows client proof with the actual bundle path. |

## Completion gates

- Merge only the final verified integration head; observe exact-main CI/deploy.
- Reconcile every original PR, including bot-rebased heads, with evidence.
- Execute native and production acceptance above, repair any surviving defects,
  and close each issue with concrete evidence or an explicit planning disposition.
- Refresh the local development checkout without overwriting the original work.
- Re-query GitHub and confirm zero open PRs/issues plus healthy main.
