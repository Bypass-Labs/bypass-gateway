# Separate Bypass Gateway macOS build and client-QA runners

Use the physical Mac Studio as the build-only node under a dedicated non-admin
account. It compiles universal binaries, creates packages, signs and notarizes
them. The separate client-QA macOS VM runs
native client/package/browser tests and installed-client acceptance, including
installation, removal, trust, authorization, routing and launch-agent changes.
The user approved reusing the existing Research VM for QA after a preserving
snapshot, with a separate QA account and its existing files retained. Client QA
must never run in another account on the physical build host.

## Fixed roles and trusted scheduling

| Role | Runner name | Group and custom label | System-changing client QA |
| --- | --- | --- | --- |
| Build | `webcook-macos-release-01` | `webcook-macos-release` | Never |
| Client QA | `webcook-macos-qa-01` | `webcook-macos-qa` | Only in this VM |

Both registrations retain the default `self-hosted`, `macOS`, `ARM64` labels.
Never put the QA runner in the build group or give it the build custom label.
Use one runner process per role and operating-system instance. Preflight checks
the exact role-specific runner name, native Apple silicon, non-root
`webcook-runner` account, home/workspace,
a capable selected Apple toolchain/SDK, required tools, temporary storage and at least 20 GiB free. Only QA
requires the active GUI account with admin membership in its runner process,
identified Safari/Chrome installations and pre-authorized non-interactive sudo.
The host build account has no admin or
client-QA sudo grant and does not use the operator's account, keychain or profile.

Keep both organization groups limited to `Bypass-Labs/bypass-gateway`, with
`visibility=selected`, `allows_public_repositories=true` and
`restricted_to_workflows=true`. Each group must select exactly:

- `Bypass-Labs/bypass-gateway/.github/workflows/release.yml@refs/heads/main`
- `Bypass-Labs/bypass-gateway/.github/workflows/macos-release-privileged.yml@refs/heads/main`
- `Bypass-Labs/bypass-gateway/.github/workflows/macos-runner-smoke.yml@refs/heads/main`

This selected-workflow allowlist is the platform identity boundary. No fork,
general CI, arbitrary workflow ref or GitHub-hosted fallback is allowed. The
production authority validator requires primary API evidence for both exact
groups with distinct IDs; a missing QA group fails authorization. Runner names
and groups do not attest operating-system separation: provisioning review must
record the host build account and the separate QA VM identity, disk and account.

Protect `main` with required pull-request reviews, required status checks and
administrator enforcement. This protected-main requirement and the restricted
groups above apply to every mode, including non-secret manual smoke.

Before Developer ID signing or notarized production qualification, retain the
active `macos-release-tags` ruleset for
`refs/tags/v*`, restricting creation, update and deletion. Protect the
`macos-production-qualification` environment with the nonempty
`Bypass-Labs/release-maintainers` team as required reviewers, administrator bypass
disabled and protected-branch/tag deployment policy. Before signed production
execution, the hosted authority job verifies these controls and both groups.
HTTP 403 or missing policy is a blocker, not evidence of protection.

Use a least-privilege organization-owner GitHub App or fine-grained credential
able to read this policy as the protected environment secret
`MACOS_RUNNER_AUTHORITY_TOKEN`; do not create a broad personal token. The tag
caller uses `macos-release-privileged.yml@main`. Its hosted gate runs validator
code from a protected `refs/heads/main` checkout, proves that checkout equals
the exact live main API commit, and binds the caller event commit and release
tag to the same commit before either self-hosted role can start.

Ad-hoc alpha retains its narrower, existing current-main/tag authority gate and
does not consume the owner credential or claim production protection. A failed
optional alpha does not block the required Windows/Linux candidate. It cannot
claim successful native acceptance without the actual attestation. These rules
do not make signed production optional.

## Immutable build-to-QA handoff

`build-macos` retains `macos-candidate-stage` after package/provenance creation. Its
upload action exposes immutable artifact ID and digest and the computed
version. The dependent `qualify-macos-candidate` job uses these outputs, the
caller's exact extension upload ID/digest and the hosted authority artifact
ID/digest. Before consuming them it verifies GitHub artifact metadata: exact
ID, name, digest, unexpired state, workflow run and source commit. Downloads
use artifact IDs and `digest-mismatch: error`, never a mutable name lookup.

QA then validates package provenance against the exact run, attempt, source,
version, package bytes and, for signed candidates, expected Apple identities.
It revalidates the retained source authority before running native fixtures or
installing anything. QA does not rebuild or re-sign the package and receives no
P12, signing-keychain or notary secrets. Its native smoke retains the existing
trust-right restoration, authenticated cleanup, real browser and exact-package
acceptance. Only QA uploads `macos-native-qualification-evidence` and the
truthful ad-hoc publication summary. QA alone uploads the same package and
provenance bytes as canonical `macos-artifacts` after verified handoff and
successful native fixture prerequisites. Early QA preflight, transport or
fixture failure leaves only the staging artifact, so the unchanged candidate
gate omits optional macOS and can still qualify Windows/Linux. Signed promotion
requires all QA steps to succeed. Unsigned native smoke failure retains the
existing explicit failed-native summary; it never claims passed acceptance.
Build cleanup removes signing material;
QA cleanup removes its qualification and trust-recovery temporary material.

Phase-two `qualify-macos-release` also runs on the QA role. It verifies the
immutable candidate and aggregates the existing independently supplied
production enrollment and true prior-version upgrade evidence. This evidence
aggregation is not a substitute for installed-client QA. Current source pins,
protected environment review, Apple identity/notarization checks, native
attestation, production/upgrade authorities and final publication revalidation
remain required. No changes to release gates are implied by moving jobs.

The main-only manual workflow offers `mode=preflight` with `role=build` or
`role=qualification`. Run both separately. `mode=develop-release-candidate`
first binds the requested SHA to current `develop`, builds a non-publishing
ad-hoc candidate on the build host, then runs the existing native fixture/harness
tests on QA. Trusted role-control scripts come from the reviewed workflow's
exact main checkout, even when develop lacks them. The artifact is bound by
upload ID/digest, checksums and metadata to its exact source, run and attempt.
This develop mode does **not** claim installed-client acceptance or publication.

## Provision and cut over

1. Preserve the existing Research VM's files and accounts, and record a completed
   snapshot before preparing its separate QA account. System-changing QA affects
   that guest's trust, routing and services, so reserve the VM for QA during each
   run and verify cleanup before resuming other work. Keep its disk, keychains and
   network state separate from the physical build host. Keep at least 20 GiB free
   on each runner's working filesystem. Never clone a live runner registration.
2. On the host create a dedicated non-admin `webcook-runner` build account with
   private home and runner directories; do not grant it sudo or access to the
   operator's credentials. In the QA VM create or reuse its separate non-root
   `webcook-runner` administrator account without replacing existing users or passwords. Install
   current security updates and a compatible Apple Command Line Tools package
   or full Xcode, selected with `xcode-select`. Match the supported tool version
   to each machine's macOS version; do not copy the host's toolchain into the VM.
   [Apple documents Command Line Tools as an alternative to full Xcode](https://developer.apple.com/documentation/xcode/installing-the-command-line-tools).
   Preflight verifies a selected macOS SDK, `clang`, `vtool`, `notarytool` and
   `stapler`; it compiles/links both actual package helpers with the package's
   Foundation/SystemConfiguration and AppKit flags, verifies exact arm64 and
   x86_64 slices targeting macOS 12.0, then deletes its private outputs. It never
   runs those helpers, installs a client or changes machine state. A full IDE
   path or `xcodebuild` version is not required; failed capability checks are
   blockers. This compile-only proof does not establish signing credentials,
   notary-service access, runner authority or installed-client acceptance.
3. Preinstall Homebrew, Git, Python 3, ripgrep, GitHub CLI, jq, Go from `go.mod`
   and the Apple tools required by preflight. QA additionally needs AWS CLI v2,
   Safari, current Chrome and its active account's GUI session. Native test
   tools are supplied by the pinned Go/Node setup actions where applicable.
4. Grant non-interactive sudo only inside the isolated QA VM for the real
   installation harness. Verify `sudo -n /usr/bin/true` there. The native harness
   also requires `admin` in the QA runner process's `id -Gn` output; sudo access
   alone is insufficient. After changing membership, restart the QA runner
   session and verify the new process groups before qualification. Keep the build
   runner free of this QA privilege and of installed client state.
5. Create the two restricted organization runner groups above. From GitHub's
   New self-hosted runner page use the generated download/checksum commands.
   Register each role under `/Users/webcook-runner/actions-runner` in its own OS
   using its exact name, group and custom label. Keep default labels and `_work`
   as workspace.
   Registration tokens are short-lived: never retain them in evidence or Git.
   Keep the host home, registration, work and temporary files on its internal,
   ownership-enforced filesystem with private directory permissions. The existing
   external APFS volume ignores ownership: the host runner may use it only for
   public installer archives verified against official checksums. Do not put host
   runner state, caches, workspaces or secrets there unless a separately reviewed location enforces
   ownership and the exact workspace contract is updated and verified.
6. Prepare each runner's service under its dedicated account, but leave both
   runners offline until step 8 completes the activation checks. Do not install
   an auto-start service yet: a reboot or login could otherwise start the old
   combined-role workflow on the physical host. QA's process owner must own
   `/dev/console`. GitHub's macOS `svc.sh` runs without sudo and installs a
   per-user LaunchAgent; its login-session lifecycle must be accounted for.
   Any separately provisioned custom service must still run as the non-admin
   build account and invoke `runsvc.sh`, as required by
   [GitHub's service documentation](https://docs.github.com/en/actions/how-tos/manage-runners/self-hosted-runners/configure-the-application?platform=mac).
   Verify the build registration maps to the physical host and QA to its VM.
   Do not store Apple signing files, notary keys, workflow GitHub tokens or R2
   credentials in machine images or persistent user profiles. Protected workflows
   supply temporary credentials at runtime.
7. With both roles provisioned, review the workflow change and require its
   exact-head CI to pass before merging. Verify the merged main revision and
   its CI while keeping both runners offline. Merging configuration does not
   authorize runner activation or establish native acceptance.
8. Before installing or starting either runner service, verify protected main
   with the required reviews, checks and administrator enforcement; both exact
   restricted runner groups, names, labels and separate OS roles; and the
   reviewed current-main revision with passing CI. Confirm both local role
   preflights pass and QA has its dedicated account's active GUI session.
   Cancel stale or unrequested queued macOS jobs, including any from the earlier
   combined-role workflow, before installing and starting the prepared services.
   These common activation requirements apply to every macOS job.
   Keep `APPLE_SIGNING_ENABLED=false` and `MACOS_RELEASE_ENABLED=false` during
   readiness checks. Run both manual preflight roles from main and inspect the
   exact runner identities. Manual preflight and the non-publishing develop
   candidate do not require the production reviewer team, tag ruleset,
   protected production environment, owner-authority token or Apple credentials.
   No throwaway release tag is needed for readiness. A planned ad-hoc alpha
   candidate may enable `MACOS_RELEASE_ENABLED` after readiness passes; it must
   retain exact current-main/tag authority, artifact handoff, native acceptance
   and truthful alpha publication evidence. Its reusable authority job still
   names `macos-production-qualification` and must honor any protections already
   configured on that environment.
9. Before enabling Developer ID signing or notarized production qualification,
   verify the signed-production tag/environment/group controls above, the
   approved reviewer team and least-privilege authority credential, and the
   approved Apple signing/notarization identities and secrets. Keep the full
   production authority validator fail-closed. Use the next planned candidate
   for actual signing, notarization, native qualification and exact-artifact
   publication; successful smoke or ad-hoc alpha does not establish those claims.

## Operation and recovery

All macOS jobs retain the shared `macos-release-host` concurrency group and
never cancel an active release. Job concurrency does not start or stop VMs.
The host build runner and the one client-QA VM can remain available together;
no build/QA VM alternation is required. The dependent QA job waits for its
distinct runner and consumes only the verified artifact handoff. Before stopping
QA, wait for runner idle and completed cleanup, with no installer, uninstaller,
trust restoration or browser qualification remaining. Guests receive no
host-control credentials or shared runner state.

Patch each environment deliberately and rerun its preflight after tool/runner
changes.
Inspect QA for retained client, trust, routing and launch-agent state after
interruption; do not resume until authenticated cleanup is verified. Inspect
build for temporary signing material. If a runner is offline, the correct role
queues without falling back. Disabling `MACOS_RELEASE_ENABLED` before creating
a planned release tag explicitly omits macOS; it never weakens acceptance for
an included macOS package.

After suspected compromise, disable that registration, revoke credentials,
rotate secrets exposed to affected jobs and preserve incident evidence. Rebuild
an affected QA environment from a trusted clean state while preserving the user's
Research files. For a host build compromise, investigate the physical host and
restore a trusted OS/account state before creating a clean build registration;
recreating the account alone does not establish that the host is clean. Rerun
preflight in the original restricted role and review the other role and retained
artifact/evidence before accepting a release.
