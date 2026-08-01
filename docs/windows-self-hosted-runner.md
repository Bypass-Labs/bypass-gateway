# Windows self-hosted runners

## Organization boundary

The privileged Windows release runner belongs to the
`webcook-windows-release` organization runner group. The group:

- is available only to `webcook-ai/walter`;
- does not allow public repositories;
- is restricted to the reviewed `windows-release.yml` and
  `windows-runner-smoke.yml` workflows on `main`;
- uses the required `webcook-windows-release` custom label.

Tag-triggered candidate runs call `windows-release.yml@main` as a reusable
workflow. Before checkout, that reviewed workflow resolves the exact tag
through the GitHub API and requires its commit to be the current `main` commit
or an ancestor of `main`. This keeps the privileged runner group pinned to
reviewed workflow code while still building the caller's exact release tag.

The release workflow also uses the `windows-release-host` concurrency group.
Only one MSI installation, certificate-store test, signing operation, or
release build can execute on the host at a time.

## Host contract

`webcook-windows-release-01` is a dedicated x64 Windows runner installed under
`C:\actions-runner\webcook-release`. It runs as a LocalSystem service because
the release qualification installs and removes an MSI, changes system trust,
and exercises Windows proxy settings.

The host must provide:

- Git for Windows and Git Bash;
- PowerShell 7.4 or newer;
- Chocolatey;
- WiX Toolset `3.14.1.20250415`;
- at least 50 GiB free on `C:`;
- Windows Time synchronized to an approved network source.

The workflow installs Go with `actions/setup-go` and disables its shared cache.
The checked-in preflight starts Windows Time when an idle runner has stopped the
service. If a standalone host has fallen back to its local hardware clock, the
preflight configures `time.cloudflare.com` explicitly in NTP client mode,
restarts Windows Time, and forces source rediscovery and synchronization. It
then still rejects an unapproved source, excessive clock skew, or any other
mismatched host state before native qualification.
The final cleanup step runs even after failure and fails closed if processes,
MSI state, proxy settings, CA trust, credentials, or workspace files remain.

Run the non-secret preflight from **Actions > Windows Self-Hosted Runner Smoke**
on `main` after host maintenance or runner upgrades.

## Windows CI capacity

Do not register general pull-request runners on the privileged release
machine. The `webcook-windows-ci` organization runner group already exists,
is limited to `webcook-ai/walter`, and is restricted to an empty workflow
allowlist so it fails closed. Two runners should be registered into that group
from two separate Windows VM endpoints, without release signing secrets. This
preserves concurrent CI capacity without allowing general build workloads to
share the release host's trust and signing boundary.

Each future CI VM should use its own runner directory, service identity, runner
name, and work directory. Register it with a short-lived organization runner
token and the labels assigned by the reviewed Windows CI workflow; never place
the registration token in the repository or a persistent script.
