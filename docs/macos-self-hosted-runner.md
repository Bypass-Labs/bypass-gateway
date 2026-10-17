# Self-hosted macOS release runner

This runbook moves Bypass Gateway’s macOS release build, native tests, signing,
packaging, notarization, and protected qualification from GitHub-hosted macOS
compute to the Mac Studio runner labeled `webcook-macos-release`.

## Isolation boundary

The release harness is not a read-only build. It installs and removes the
client package, changes user trust and routing state, exercises launch agents,
and uses non-interactive `sudo`. A separate user on a shared macOS installation
does not isolate those system-wide effects.

Run the worker inside a dedicated macOS VM on the Mac Studio:

- the VM contains no personal or unrelated development workloads;
- one non-root runner account owns the active GUI session;
- only one GitHub runner instance exists in the VM;
- the VM has its own disk, login keychain, network state, and snapshots;
- the host can continue running unrelated work outside the VM; and
- the runner account has pre-authorized non-interactive `sudo` only inside this
  isolated VM.

Do not register the release runner directly on the shared host OS. Do not expose
it to fork pull requests or general CI.

## Repository controls

The two release jobs and the manual smoke workflow explicitly target the
organization runner group `webcook-macos-release` and require all of these
labels:

```text
self-hosted
macOS
ARM64
webcook-macos-release
```

Runner selection is pinned in reviewed workflow code rather than redirected by
a mutable repository variable. A missing or offline runner queues the job and
cannot silently route work to `macos-latest`.

Keep the organization runner group limited to `webcook-ai/walter` and exactly
these selected workflows pinned to the protected `main` ref:

- `webcook-ai/walter/.github/workflows/release.yml@refs/heads/main`
- `webcook-ai/walter/.github/workflows/macos-release-privileged.yml@refs/heads/main`
- `webcook-ai/walter/.github/workflows/macos-runner-smoke.yml@refs/heads/main`

Before a Developer ID signed/notarized production run, an organization owner
must retain the runner-group API evidence showing `visibility=selected`,
`restricted_to_workflows=true`, the single selected repository, and those three
selected workflow refs. Repository tokens returning HTTP 403 are not evidence
that this production boundary exists. Store a least-privilege
organization-owner GitHub App or fine-grained token able to read runner-group
policy as the protected environment secret `MACOS_RUNNER_AUTHORITY_TOKEN`; do
not use a general personal token. Ad-hoc alpha runs do not consume that owner
credential or claim that production authority: their hosted gate uses the
read-only workflow token to prove that the caller source, exact release tag,
trusted reusable workflow checkout, and current `main` all name one commit,
then retains that narrower alpha authority evidence.
The tag-triggered workflow calls `macos-release-privileged.yml@main`; only jobs
directly defined in that protected-main reusable workflow receive runner-group
access. The exact selected-workflow allowlist is the platform identity
boundary. The hosted authority job runs validator code from a protected
`refs/heads/main` checkout, proves that checkout is the exact live main API
commit, and separately proves that the caller event commit and release tag
both resolve to that commit before the self-hosted job can start. The
self-hosted job then checks out that authorized caller commit explicitly.

Protect `main` with required pull-request reviews, required status checks, and
administrator enforcement. Create the active `macos-release-tags` tag ruleset
covering `refs/tags/v*` and restricting creation, update, and deletion. Protect
the `macos-production-qualification` environment with the nonempty
`webcook-ai/release-maintainers` team as its required reviewers, administrator
bypass disabled, and protected-branch/tag deployment policy. The hosted
`authorize-macos-runner` job verifies and retains all of this primary API
evidence for production signing. In ad-hoc alpha mode it instead retains the
narrow current-main/tag binding described above. Both modes require the release
tag to resolve to exact current `main` before any tagged code can queue a
privileged macOS job.

## VM provisioning

1. Create a persistent macOS VM on the Mac Studio with enough CPU and memory for
   universal Go builds and native browser tests, at least 100 GiB of disk, and
   at least 20 GiB free before every job.
2. Create a dedicated non-root account named `webcook-runner`. Log that account
   into the GUI, keep the VM awake while the runner is enabled, and do not use
   the account for interactive development.
3. Install current macOS security updates and full Xcode under `/Applications`,
   select it with `xcode-select`, and accept its license. Command Line Tools
   alone are insufficient.
4. Preinstall Homebrew, Safari, current Google Chrome, `git`, Go from `go.mod`,
   Python 3, ripgrep, GitHub CLI, AWS CLI v2,
   and the Apple command-line tools used by `codesign`, `pkgbuild`,
   `productbuild`, `productsign`, `notarytool`, and `stapler`.
5. Confirm the runner account can execute `sudo -n /usr/bin/true`. This broad
   privilege is acceptable only inside the dedicated release VM because the
   native harness must install and remove real packages.
6. From the organization's **Settings > Actions > Runners > New self-hosted
   runner** page, use GitHub's generated download and checksum commands. The
   registration token is short-lived and must never be committed or posted in
   an issue.
7. Configure the downloaded runner from the VM's runner account:

   ```bash
   cd /Users/webcook-runner/actions-runner
   ./config.sh \
     --url https://github.com/webcook-ai \
     --token "$RUNNER_REGISTRATION_TOKEN" \
     --name webcook-macos-release-01 \
     --runnergroup webcook-macos-release \
     --labels webcook-macos-release \
     --work _work \
     --unattended \
     --replace
   ```

   Keep GitHub's default `self-hosted`, `macOS`, and architecture labels. Do not
   use `--no-default-labels`.
8. Start the runner in the dedicated account's active GUI session and configure
   it to return after VM restarts. The runner process owner and `/dev/console`
   owner must be the same account.

Do not store Apple signing files, notary keys, GitHub tokens, or R2 credentials
in the VM image. The protected workflows supply them at runtime, use temporary
paths and a temporary keychain, and scrub those paths after use.

## Cutover

1. Confirm the runner is **Online** and **Idle** in repository settings with the
   four required labels.
2. Merge the workflow change only after the runner is online.
3. Manually run **macOS Self-Hosted Runner Smoke** from `main`. It uses no
   repository secrets and verifies the active GUI owner, required tools,
   non-root execution, non-interactive privilege, selected full-Xcode path and
   version, Homebrew identity/version, Safari and Chrome bundle
   identities/versions, temporary storage, and free disk.
4. Inspect the smoke logs and confirm it ran on
   `webcook-macos-release-01`, not a GitHub-hosted machine.
5. Use the next planned release tag for the first complete candidate. Verify
   native tests, signing, notarization, package evidence, and artifact upload
   before approving protected publication.

Do not create a throwaway version tag solely to test the runner. The manual
smoke workflow is the non-publishing readiness gate.

## Routine operation

- Keep one runner process and one job at a time. All macOS release and smoke
  jobs share the `macos-release-host` concurrency group and never cancel a
  release already in progress.
- Keep at least 20 GiB free. Remove old runner diagnostic logs and rebuild the
  VM from a clean snapshot when unexplained state persists.
- Patch macOS, Xcode tools, Go, Python, `gh`, `aws`, and `rg` deliberately.
  Re-run the manual smoke after every host-tool or runner update.
- Inspect the VM for stale client package, trust, routing, launch-agent, and
  temporary-keychain state after a cancelled or power-interrupted native job.
  Do not approve another release until cleanup is verified.
- Keep the physical Mac Studio's other workloads outside the VM and reserve
  enough host capacity that a release job cannot starve them.

## Failure and rollback

If the VM or runner is offline, macOS jobs remain queued and do not fall back to
billable hosted macOS compute. Restore the VM and resume the queued job.

If macOS must be removed from an urgent cross-platform candidate, set
`MACOS_RELEASE_ENABLED=false` before creating the release tag. This explicitly
omits macOS; it does not weaken signing or qualification for a candidate that
contains a macOS package.

After suspected runner compromise:

1. disable or delete the runner in repository settings;
2. revoke its runner registration and GitHub credentials;
3. rotate every secret exposed to jobs that ran after the suspected event;
4. discard the VM rather than attempting in-place cleanup;
5. provision a clean VM and registration; and
6. run the manual smoke before restoring macOS releases.
