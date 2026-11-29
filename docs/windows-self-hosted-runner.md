# Windows self-hosted runners

## Organization boundary

The Windows release build runner belongs to the
`webcook-windows-release` organization runner group. The group:

- is available only to `Bypass-Labs/bypass-gateway`;
- allows public access only for that selected repository;
- is restricted to the reviewed `windows-release.yml` and
  `windows-runner-smoke.yml` workflows on `main`;
- uses the required `webcook-windows-release` custom label.

Tag-triggered candidate runs call `windows-release.yml@main` as a reusable
workflow. Before checkout, that reviewed workflow resolves the exact tag
through the GitHub API and requires its commit to be the current `main` commit
or an ancestor of `main`. This keeps the privileged runner group pinned to
reviewed workflow code while still building the caller's exact release tag.

The release workflow also uses the `windows-release-host` concurrency group.
Only one build or runner-maintenance operation can execute on the local host
at a time. Signing and installer qualification run on separate disposable hosts.

## Host contract

`webcook-windows-release-01` is a dedicated Windows build runner installed under
`C:\actions-runner\webcook-release`. It may use an x64 or ARM64 runner binary;
its architecture label must describe the real runner. An ARM64 VM cross-compiles
the client and enrollment fixture for Windows AMD64. It is not evidence of native
x64 installer behavior.

The service runs as LocalSystem with a protected workspace. The VM must have no
personal workload, host-folder/application sharing, or existing WCF installation,
proxy configuration, or CA trust. Use an isolated VM copy, keeping the original
QA VM and its client state intact.

The host must provide:

- Git for Windows and Git Bash on the service PATH;
- PowerShell 7.4 or newer;
- at least 50 GiB free on `C:`;
- Windows Time synchronized to an approved network source.

The local VM receives no Azure signing credentials. It uploads an immutable
unsigned handoff with source, version, and hashes, then scrubs its workspace.
A separate clean `windows-2025` job validates that handoff, installs pinned WiX
`3.14.1.20250415` and .NET SDK `8.0.423`, signs only the client executable, builds
the MSI from that signed executable, and signs only the new MSI. Historical
upgrade fixtures are not re-signed. Azure Artifact Signing's x64 toolchain stays
on that x64 host.

A third clean `windows-2025` job verifies the signed handoff, runs native
certificate-store tests, and qualifies MSI installation, enrollment, routing,
uninstall, and upgrades as an interactive administrator. It has no Azure signing
credentials. Only this job publishes the qualified Windows artifact bundle.

The workflow installs Go with `actions/setup-go` and disables its shared cache.
The checked-in preflight starts Windows Time when an idle runner has stopped the
service. If a standalone host has fallen back to its local hardware clock, the
preflight configures `time.cloudflare.com` explicitly in NTP client mode,
restarts Windows Time, and forces source rediscovery and synchronization. It
then still rejects an unapproved source, excessive clock skew, or any other
mismatched host state before accepting build work.
The final cleanup step runs even after failure and fails closed if processes,
MSI state, proxy settings, CA trust, credentials, or workspace files remain.

Run the non-secret preflight from **Actions > Windows Self-Hosted Runner Smoke**
on `main` after host maintenance or runner upgrades.

## Windows CI capacity

Do not register general pull-request runners on the privileged release
machine. The `webcook-windows-ci` organization runner group already exists,
is limited to `Bypass-Labs/bypass-gateway`, and is restricted to an empty workflow
allowlist so it fails closed. Two runners should be registered into that group
from two separate Windows VM endpoints, without release signing secrets. This
preserves concurrent CI capacity without allowing general build workloads to
share the release host's trust and signing boundary.

Each future CI VM should use its own runner directory, service identity, runner
name, and work directory. Register it with a short-lived organization runner
token and the labels assigned by the reviewed Windows CI workflow; never place
the registration token in the repository or a persistent script.
