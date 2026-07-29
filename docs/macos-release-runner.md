# Shared Mac Studio release runner

This document operates the single repository-scoped macOS release runner for
`webcook-ai/walter`. The runner is fail-closed: an offline or unconfigured Mac
leaves macOS work queued or skipped and never falls back to a GitHub-hosted Mac.

## Security and ownership

- Local account: `webcook-runner`, standard/unprivileged, with home
  `/Users/webcook-runner`.
- Runner directory: `/Users/webcook-runner/actions-runner`.
- Runner label: `webcook-macos-release` in addition to GitHub's `self-hosted`,
  `macOS`, and `ARM64` labels.
- Scope: repository `webcook-ai/walter`, or an organization runner group whose
  selected-repository allowlist contains only this repository.
- Capacity: exactly one runner installation. A runner executes only one job at
  a time.
- Never paste registration tokens, keychain passwords, signing certificates,
  Apple credentials, or notarization credentials into commands saved in shell
  history, issue comments, repository files, or logs.

An administrator must create the account and ensure other user homes remain
unreadable. Do not add the runner account to `admin`, `_developer`, or another
privileged group. Full Xcode may be installed system-wide only with host-owner
approval; select and license it before runner enablement.

## Registration

Use GitHub's current ARM64 runner download commands from repository
**Settings → Actions → Runners → New self-hosted runner** while logged in as
`webcook-runner`. Verify the published SHA-256 before extraction. Configure
exactly once:

```bash
cd /Users/webcook-runner/actions-runner
./config.sh \
  --url https://github.com/webcook-ai/walter \
  --token '<short-lived token entered interactively>' \
  --name 'webcook-mac-studio-release-01' \
  --labels 'webcook-macos-release' \
  --work '_work' \
  --unattended \
  --replace
```

The administrator then sets repository variable
`MACOS_RELEASE_RUNNER=webcook-macos-release`. Keep `MACOS_RELEASE_ENABLED=false`
and Apple signing disabled until the smoke workflow passes.

Install the service using GitHub's generated `svc.sh` under the runner account.
The host administrator performs only the service registration step requiring
elevation; the service itself must run as `webcook-runner`.

## Start, stop, status, and recovery

From the runner directory:

```bash
./svc.sh status
./svc.sh stop
./svc.sh start
```

If the runner is offline:

1. Leave queued release work untouched; do not change the workflow to a hosted
   runner.
2. Check `./svc.sh status` and `_diag/Runner_*.log` for the latest bounded
   diagnostic evidence.
3. Stop the service before changing the runner application.
4. Apply the GitHub-supported runner update, verify its checksum, restart, and
   dispatch `macOS release runner smoke` from `main`.
5. If identity or registration is corrupt, remove and re-register with a new
   short-lived token. Never reuse a token from logs or history.

## Disk and cleanup

The smoke gate requires at least 80 GiB free before work begins. Keep runner
data inside the dedicated home. After each release window, with no job active:

```bash
cd /Users/webcook-runner/actions-runner
./svc.sh status
find _work/_temp -mindepth 1 -maxdepth 1 -mtime +1 -exec rm -rf {} +
find _work -mindepth 1 -maxdepth 1 -type d -mtime +7 ! -name '_temp' -exec rm -rf {} +
find ~/Library/Developer/Xcode/DerivedData -mindepth 1 -maxdepth 1 -mtime +7 -exec rm -rf {} +
find _diag -type f -mtime +30 -delete
df -h /
```

Temporary signing keychains must be created inside `$RUNNER_TEMP`, locked and
deleted by an `always()` cleanup step. Persistent Apple credentials are not
stored in the repository or the normal login keychain.

## Safe removal

First disable macOS release work and confirm no runner job is active. Then:

```bash
cd /Users/webcook-runner/actions-runner
./svc.sh stop
./svc.sh uninstall
./config.sh remove --token '<fresh removal token entered interactively>'
```

After GitHub shows the runner removed, the host administrator may archive or
delete the dedicated account and its home. Do not delete another user's files,
global developer tools, shared Homebrew installation, or host security config.

## Qualification sequence

1. Dispatch `macOS release runner smoke` from protected `main` and retain the
   run URL.
2. Confirm the runner name is `webcook-mac-studio-release-01`, all tool and disk
   checks pass, another user's workspace is unreadable, and cleanup completes.
3. Enable the next authorized immutable macOS candidate.
4. Prove `build-macos` and `qualify-macos-release` ran on this runner, signing
   and notarization leaked no secrets, qualification consumed the exact retained
   artifact, and publication rebuilt nothing.
5. Record host responsiveness and confirm no `macos-latest` macOS job ran for
   that candidate.
