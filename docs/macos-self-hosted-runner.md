# Separate macOS build and client-QA runners

Use two distinct macOS VMs on the Mac Studio. The build VM compiles universal
binaries, creates packages, signs and notarizes them. The client-QA VM runs
native client/package/browser tests and installed-client acceptance, including
installation, removal, trust, authorization, routing and launch-agent changes.
A second account on the build VM is not this isolation boundary.

## Fixed roles and trusted scheduling

| Role | Runner name | Group and custom label | System-changing client QA |
| --- | --- | --- | --- |
| Build | `webcook-macos-release-01` | `webcook-macos-release` | Never |
| Client QA | `webcook-macos-qa-01` | `webcook-macos-qa` | Only in this VM |

Both registrations retain the default `self-hosted`, `macOS`, `ARM64` labels.
Never put the QA runner in the build group or give it the build custom label.
Use one runner process per VM. Preflight checks the exact role-specific runner
name, native Apple silicon, non-root `webcook-runner` account, home/workspace,
full Xcode, required tools, temporary storage and at least 20 GiB free. Only QA
requires the active GUI account, identified Safari/Chrome installations and
pre-authorized non-interactive sudo. The build VM needs no client-QA sudo grant.

Keep both organization groups limited to `webcook-ai/walter`, with
`visibility=selected`, `allows_public_repositories=false` and
`restricted_to_workflows=true`. Each group must select exactly:

- `webcook-ai/walter/.github/workflows/release.yml@refs/heads/main`
- `webcook-ai/walter/.github/workflows/macos-release-privileged.yml@refs/heads/main`
- `webcook-ai/walter/.github/workflows/macos-runner-smoke.yml@refs/heads/main`

This selected-workflow allowlist is the platform identity boundary. No fork,
general CI, arbitrary workflow ref or GitHub-hosted fallback is allowed. The
production authority validator requires primary API evidence for both exact
groups with distinct IDs; a missing QA group fails authorization. Runner names
and groups do not attest physical VM separation: provisioning review must
record that the two registrations run in distinct VMs with separate disks.

Protect `main` with required pull-request reviews, required status checks and
administrator enforcement. Retain the active `macos-release-tags` ruleset for
`refs/tags/v*`, restricting creation, update and deletion. Protect the
`macos-production-qualification` environment with the nonempty
`webcook-ai/release-maintainers` team as required reviewers, administrator bypass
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
ad-hoc candidate on the build VM, then runs the existing native fixture/harness
tests on QA. Trusted role-control scripts come from the reviewed workflow's
exact main checkout, even when develop lacks them. The artifact is bound by
upload ID/digest, checksums and metadata to its exact source, run and attempt.
This develop mode does **not** claim installed-client acceptance or publication.

## Provision and cut over

1. Provision separate persistent macOS VMs with no personal or unrelated work,
   separate disks, login keychains, network state and clean snapshots. Reserve
   at least 100 GiB per VM and keep at least 20 GiB free. Do not register either
   worker on the shared host OS or clone a live runner registration.
2. In each VM create the non-root `webcook-runner` account. Install current
   security updates, full Xcode under `/Applications`, select it with
   `xcode-select` and accept its license. Command Line Tools alone are not enough.
3. Preinstall Homebrew, Git, Python 3, ripgrep, GitHub CLI, jq, Go from `go.mod`
   and the Apple tools required by preflight. QA additionally needs AWS CLI v2,
   Safari, current Chrome and its active account's GUI session. Native test
   tools are supplied by the pinned Go/Node setup actions where applicable.
4. Grant non-interactive sudo only inside the isolated QA VM for the real
   installation harness. Verify `sudo -n /usr/bin/true` there. Keep the build
   runner free of this QA privilege and of installed client state.
5. Create the two restricted organization runner groups above. From GitHub's
   New self-hosted runner page use the generated download/checksum commands.
   Register each VM under `/Users/webcook-runner/actions-runner` using its exact
   name, group and custom label. Keep default labels and `_work` as workspace.
   Registration tokens are short-lived: never retain them in evidence or Git.
6. Start each runner under its dedicated account; QA's process owner must own
   `/dev/console`. Verify both registrations map to distinct VM disks. Do not
   store Apple signing files, notary keys, GitHub tokens or R2 credentials in
   either VM image. Protected workflows supply temporary credentials at runtime.
7. Review and merge the workflow change only with both roles provisioned and
   the required trust controls verified. Run both manual preflight roles from
   main and inspect the exact runner identities. No throwaway release tag is
   needed for readiness. Then use the next planned candidate for actual native
   acceptance, signing, notarization and publication qualification.

## Serialized operation on this host

All macOS jobs retain the shared `macos-release-host` concurrency group and
never cancel an active release. Job concurrency does not start or stop VMs.
Parallels on this Apple silicon host permits only two macOS VMs to run at once;
keep the existing Research VM untouched and alternate the build and QA VMs.
See [Parallels' documented limit](https://kb.parallels.com/128867).

After the build job finishes artifact upload, cleanup and runner post-job
steps, the host operator verifies it is idle and no signing/notarization task
remains, shuts down that VM normally, and starts the QA VM. The dependent QA
job stays queued until its distinct runner is online. After QA and cleanup
finish, wait for idle and ensure no installer, uninstaller, trust restoration
or browser qualification remains before shutting down QA. Never force-stop a
busy guest to satisfy the VM limit. Guests receive no host-control credentials,
shared runner state or mechanism to boot another VM. Keep this handoff manual
until a separately reviewed host scheduler exists.

Patch each VM deliberately and rerun its preflight after tool/runner changes.
Inspect QA for retained client, trust, routing and launch-agent state after
interruption; do not resume until authenticated cleanup is verified. Inspect
build for temporary signing material. If a runner is offline, the correct role
queues without falling back. Disabling `MACOS_RELEASE_ENABLED` before creating
a planned release tag explicitly omits macOS; it never weakens acceptance for
an included macOS package.

After suspected compromise, disable that registration, revoke credentials,
rotate secrets exposed to affected jobs, discard the affected VM, provision a
clean registration in its original restricted role and rerun preflight. Review
the other role and any retained artifact/evidence before accepting a release.
