# macOS host runner

The unsigned alpha uses the dedicated `webcook-runner` account on the host Mac.
Keep its GUI login session alive; the operator can use another account without
switching desktops for each release. A full reboot still requires an ordinary
macOS login before native GUI qualification can run.

Two persistent registrations use separate directories:

| Role | Registration | Directory | Service domain |
|---|---|---|---|
| Build | `webcook-macos-release-01` | `/Users/webcook-runner/actions-runner` | system LaunchDaemon |
| QA | `webcook-macos-qa-01` | `/Users/webcook-runner/actions-runner-qa` | `gui/504` LaunchAgent on the current host |

Resolve the account UID with `id -u webcook-runner` when provisioning another
host. Do not rename the directories between jobs. Both workflows use the
`macos-release-host` concurrency group, so installation and build jobs remain
serialized even though both listeners are online.

The QA LaunchAgent uses `runsvc.sh`, `WorkingDirectory` and diagnostic log paths
inside `actions-runner-qa`, `HOME=/Users/webcook-runner`, and a tool-only PATH
starting with `/opt/homebrew/bin`. Install the distribution's `bin/runsvc.sh`
at that runner's root if it is missing. If a runner directory was copied,
verify that its `bin` and `externals` symlinks resolve inside its own directory;
absolute links into the build registration cause a conflicting runner session.
Runner credentials must remain separate and private.

Unsigned qualification enables `WCF_MACOS_BACKGROUND_QA=1` together with
`WCF_MACOS_SMOKE_ALLOW_ADHOC=1`. Preflight requires the dedicated administrator
account, its actual Aqua launchd session, noninteractive sudo, installed browsers,
the Apple toolchain, and sufficient disk space. It does not equate a logged-in
background desktop with the current foreground console user.

For this mode, the native harness invokes the installer through the protected
`macos-install-owner-request.py` helper from its exact committed source stage.
The helper binds the real sudo caller, directory GUID, live installer PID, boot
identity, package version and payload hashes using the product's existing
owner-request protocol. Installation therefore cannot drift into the operator's
foreground account. The exact-package lifecycle, browser, routing, trust and
cleanup tests still run. Native failures remain failures.

Developer ID/Safari qualification retains the foreground-session requirement.
No login password is stored in the service, repository, or workflow. Existing
keychain and GUI state are checked separately; a successful listener connection
alone is not evidence that native qualification passed.
