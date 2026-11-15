# Linux endpoint client

The product is presented as **Bypass Gateway Client**. Existing `wcf-client`
commands, installed paths and service/receipt IDs are retained for upgrades.
The locally generated trust root remains named **WebCook Firewall CA**; the
rebrand neither replaces its key nor expands its trust scope. Existing enrolled
gateway origins remain unchanged. New enrollments default to
`https://gateway.webcook.app`. The future Bypass hostname is activated separately
only after DNS, TLS, and sign-in checks pass.


The Bypass Gateway Client is distributed for Linux as static
`amd64` and `arm64` binaries plus native `.deb` and `.rpm` packages. The native
packages are the intended installation path because they place the executable
at the protected `/usr/bin/wcf-client` path and install the runtime dependencies
needed for system CA and Chromium trust management.

The [Linux admin-portal QA guide](linux-client-admin-portal-qa.md) is the
release-acceptance checklist for administrators and QA engineers. It covers
enrollment, two browser profiles, all managed rules, custom rules, application
and role controls, Activity evidence, offline behavior, upgrades, and cleanup.
The [v1.0.223 qualification record](linux-client-v1.0.223-qualification.md)
binds that release's exact artifact hashes, evidence boundaries, retained
caveats, and sealed acceptance results.

## Published artifacts and qualified reference lanes

The current audited release is [v1.0.273](releases.md). Its Linux binaries and
packages passed build/package checks. The detailed native reference evidence
below belongs to **v1.0.223** and must not be relabeled as native acceptance of
every subsequent artifact. See [remaining acceptance work](known-limitations.md).

| Installation | Architectures | Availability and qualification |
|---|---|---|
| Debian/Ubuntu `.deb` | `amd64`, `arm64` | Published evaluation package; v1.0.223 was natively qualified only as Ubuntu 24.04 `amd64` with GNOME |
| Fedora/RHEL `.rpm` | `amd64`, `arm64` | Published evaluation package; v1.0.223 was natively qualified only as Fedora 44 `arm64` with KDE |
| Standalone binary | `amd64`, `arm64` | Manual local-proxy evaluation; no automatic-routing claim unless an administrator reproduces the complete protected-path and dependency contract |

The v1.0.223 release workflow builds all six Linux artifacts. Native release
qualification is performed on reference systems rather than claiming that every derivative
distribution, desktop fork, browser package, and kernel combination was driven
end to end. For v1.0.223 the exact published artifacts were qualified on:

| Reference lane | Package/browser | Native checks |
|---|---|---|
| Ubuntu 24.04 `amd64`, GNOME Wayland | Exact v1.0.223 `.deb` and raw binary, snap Chromium | Upgrade from a qualification-only v1.0.18 `.deb` predecessor, visible browser, two extension profiles, routing/trust, policy and Activity suites, offline cache, removal |
| Fedora 44 `arm64`, KDE Plasma 6 Wayland, SELinux Enforcing | Exact v1.0.223 `.rpm` and raw binary, native Chromium | Current RPM layout, visible browser, two extension profiles, routing/trust, policy and Activity suites, offline cache, removal |

The v1.0.18 predecessor package used by the exact Ubuntu qualification was built
only for that disposable test lane; it was not published and is not a release
artifact. Separate legacy-compatibility harnesses wrap the checksum-pinned,
published v1.0.16 raw binary to exercise package replacement and cleanup. Those
wrappers are also qualification-only artifacts, and their current results must
not be presented as exact-v1.0.223-package qualification. v1.0.16 was not
published as a `.deb` or `.rpm`.

An artifact being published for another architecture is not evidence that the
same release was natively exercised on that architecture. Treat unlisted
distribution/version combinations as compatible candidates that still need a
pilot against the automatic-routing desktop contract before fleet rollout.

## Automatic-routing desktop contract

> **XFCE is not currently supported for automatic routing or automatic CA
> trust.** On XFCE, use the documented local proxy with explicit per-process
> configuration. Do not interpret a running client process as host-routing
> readiness. GNOME-family and KDE/Plasma sessions are the currently supported
> automatic-routing desktop families.

Automatic routing requires all of the following:

- a signed-in, non-root desktop user with a running systemd user manager;
- a real, user-owned home; every already-existing component of the
  `~/.config/systemd/user` path must not be writable by group or other users
  (the client creates missing descendants privately);
- an unambiguous GNOME/Unity/Cinnamon or KDE/Plasma session;
- `gsettings`, or `KDE_SESSION_VERSION=5|6` with the matching
  `kreadconfig5`/`kwriteconfig5` or `kreadconfig6`/`kwriteconfig6` pair;
- PolicyKit and `pkexec` for the bounded system-CA helper;
- Debian-family `update-ca-certificates` or RHEL-family `update-ca-trust`; and
- NSS `certutil` when an installed Chrome or Chromium runtime needs its user
  certificate database updated.

Headless machines and unsupported desktop sessions can run the local proxy with
explicit per-process configuration, but the client does not claim that
automatic operating-system routing is ready on those systems.

The standalone binary is a manual, local-proxy-only evaluation fallback. It
does not by itself establish the protected executable path, systemd unit,
PolicyKit helper boundary, distribution CA tooling, or Chromium NSS tooling
required by automatic setup. Native `.deb` and `.rpm` packages are recommended.
Only an administrator-managed installation of the raw binary at the documented
protected path with every declared runtime dependency can use the same
automatic-routing contract.

Release qualification exercises the two supported desktop families separately:
Ubuntu/GNOME with snap Chromium for the Debian path, and Fedora/KDE with native
Chromium for the RHEL path. Both reference lanes include a browser window in
the logged-in Wayland session; the Fedora lane additionally proves enforcement
while SELinux is Enforcing.

## Install, enroll, and start

### Headless three-command journey

When the organization App ID already exists, a GUI-less Linux user can use
process-scoped enforcement without installing GNOME/KDE or system-wide CA
trust:

```sh
sudo apt install ./wcf-client-linux-amd64.deb
wcf-client enroll --tenant-url https://gateway.example.com --app-id "$WCF_APP_ID"
wcf-client start --headless --foreground
```

In a second terminal, run the protected application with:

```sh
wcf-client run -- codex exec "your prompt"
wcf-client doctor --headless
```

`run --` supplies the loopback HTTP(S) proxy and the exact local WCF CA
certificate only to its child process. It does not modify the shell, desktop
proxy, or system trust store. The status API reports `coverage_mode=process`,
`process_enforcement_ready=true`, and `ready=true` when the local CA, proxy,
and signed policy are ready. A supported desktop reports
`coverage_mode=desktop`; there, `ready` requires host routing and exact system
trust. The legacy `enforcement_ready` field continues to mean complete host
routing plus system trust.

On a systemd desktop, the existing user service and automatic GNOME/KDE routing
remain available. On a systemd headless host, the service can host the local
proxy while applications use `run --`. In a container or minimal host without
a systemd user manager, `start --headless --foreground` is the supported
lifecycle. A missing desktop or systemd user manager never invalidates the
local CA used by process-scoped enforcement.

Verify the artifact against the SHA-256 checksum in the release manifest, then
install the package matching the machine architecture and distribution family:

```sh
sudo apt install ./wcf-client-linux-amd64.deb
# or
sudo dnf install ./wcf-client-linux-amd64.rpm
```

When using `scripts/install.sh` from a source checkout instead, its default
`WCF_VERSION=latest` path requires Python 3. It strictly validates the mutable
`latest/version.json` commit marker, resolves one exact `vMAJOR.MINOR.PATCH`,
and downloads the manifest, checksums, and binary only from that immutable tag
prefix. Set an explicit strict tag such as `WCF_VERSION=v1.2.3` to select that
immutable release directly; the internal binary version must still match.

For the normal desktop journey, launch the client as the signed-in user, never
with `sudo`:

```sh
wcf-client
```

Enter the organization gateway and App ID in the local setup page. After the
gateway accepts enrollment, the interactive process shuts down cleanly and the
client transactionally installs, enables, starts, and verifies the systemd user
service. Enrollment is the only onboarding action; no separate service command
is required. The bounded `wcf-client enroll`/`--enroll-only` flow remains
available for headless and managed automation, where lifecycle is selected
explicitly as described above.

If another tool created the systemd path with a permissive umask, secure its
existing user-controlled components before installation:

```sh
chmod go-w "$HOME" "$HOME/.config" "$HOME/.config/systemd" \
  "$HOME/.config/systemd/user"
```

The automatic service handoff deliberately refuses a symlinked, foreign-owned, or
group/other-writable component because replacing an ancestor could otherwise
change the command systemd executes. It does not silently change permissions
on directories shared with other user services. The systemd process is
background-only and never opens a browser during login, restart, or crash
recovery; launching `wcf-client` interactively still opens the existing local
dashboard when another instance is already running.

Open <http://127.0.0.1:8401>. Wait for the signed organization policy to report
ready, then choose **Enable routing**. Administrator approval is requested only
for the exact system CA mutation. Enrollment tokens, the signed last-known-good
policy, the CA private key, and logs remain in the enrolling user's private
`~/.wcf` directory.

## What automatic setup owns

Linux setup is one verified transaction across these layers:

1. The desktop proxy is set to the client-owned PAC at
   `http://127.0.0.1:8401/proxy.pac`.
2. `~/.config/environment.d/90-wcf-client.conf` and the current systemd user
   manager receive matching upper- and lower-case HTTP proxy variables plus
   loopback `NO_PROXY` values.
3. `NODE_EXTRA_CA_CERTS` points to the exact WebCook CA. `SSL_CERT_FILE` and
   `REQUESTS_CA_BUNDLE` point to the refreshed distribution aggregate bundle,
   which preserves public roots while adding the WebCook CA.
4. The exact WebCook CA is installed in the Debian or RHEL system trust store.
5. Detected Chrome/Chromium NSS stores receive the exact CA with SSL CA trust.

For a browser that has no NSS database yet, WCF initializes
`~/.pki/nssdb`. Chromium releases before M146 require that location, and
M146 and later deliberately keep using it when it exists. If Chromium has
already initialized `${XDG_DATA_HOME:-~/.local/share}/pki/nssdb`, WCF keeps
using that existing database instead of silently changing the browser's store.
The same selection is applied inside each confined snap revision's user home.

The client verifies every postcondition before reporting `routing_state=ready`,
`tls_trusted=true`, or `enforcement_ready=true`. If a later step fails, completed
steps are rolled back. An uncertain privileged mutation is reported as cleanup
required and routing remains off.

The client does not overwrite a foreign PAC, manual proxy, process-proxy value,
CA file, NSS certificate, or certificate nickname. Remove those settings using
the management system that owns them, or compose WCF routing into the existing
enterprise PAC.

## Signed routing modes and exclusions

The client applies the signed mode for its own operating system. `ai_only`
routes known policy and AI destinations, `all` routes all HTTP(S)/WebSocket
traffic except WCF infrastructure, and `all_plus_exclusions` applies `all` plus
explicit direct-routing carve-outs. Exclusions are security-sensitive because
matching traffic bypasses inspection.

Host exclusions are canonical DNS names and include subdomains. PAC rules match
the URL supplied by the browser: `path` uses its path (never its query or
fragment), while `contains` and `regex` use the supplied URL. Chrome removes
paths and queries from HTTPS URLs before PAC evaluation, so use **host**
exclusions for reliable HTTPS bypass. A path or URL rule cannot match a component
the browser removes, and a full-URL JavaScript test does not establish native
browser behavior. See [Chrome's PAC URL contract](https://chromium.googlesource.com/chromium/src/+/HEAD/net/docs/proxy.md#Arguments-passed-to-FindProxyForURL-in-PAC-scripts).

Regex exclusions use a conservative syntax shared by
the admin gateway and native client: inline flags, named groups, Go-only
anchors/quoting, POSIX or Unicode classes, and nested repetition are rejected.
This keeps Go validation and the browser PAC's ECMAScript evaluation aligned
and avoids backtracking-heavy expressions. If PAC regex construction still
fails at runtime, that exclusion is treated as not matching so full coverage
continues through the WCF proxy.

The PAC lowercases destination hosts and removes terminal DNS dots before
matching, so an absolute name such as `claude.ai.` cannot bypass `ai_only`.
Malformed exclusions are rejected before publication and again before client
activation; a client never replaces its authenticated last-known-good policy
with a bundle it cannot safely enforce.

Chrome and Chromium must be restarted after trust changes. Browser profiles in
the same runtime share its NSS database; confined snap Chromium uses a separate
user data root from a native browser installation. While system trust remains
bound to the exact enrolled CA, the client reconciles a newly installed native
browser or current snap revision before reporting TLS trust ready, so startup
does not route around enforcement merely because a browser appeared after the
original enrollment.

WCF records every directory, SQL database file, and snap `current` alias that
it creates. Clean rollback and final removal delete those objects only when
their filesystem identity is unchanged, the database contains no foreign
certificate or private key, and created directories contain no browser/profile
state. Pre-existing objects are never claimed. If another process adopts a
created store or adds state concurrently, WCF removes only its exact
certificate, preserves the foreign state, and reports cleanup required rather
than guessing that recursive deletion is safe.

## Upgrade

Package upgrades replace `/usr/bin/wcf-client` but preserve `~/.wcf`. Restart
the user service so it executes the new binary:

```sh
sudo apt install ./wcf-client-linux-amd64.deb
systemctl --user restart wcf-client.service
```

Use the equivalent `dnf install` command for an RPM. The dashboard must show the
new version, the same enrollment, an authenticated signed policy (online or
last-known-good), and `enforcement_ready=true` before the upgrade is accepted.

Update notifications are bound to artifact membership in the published release
manifest. On Linux the client prefers the matching `.deb` or `.rpm` only when
that exact architecture/package artifact is published, otherwise it falls back
to the published raw binary. If neither artifact is listed, the client does not
show an update download URL.

Linux v1.0.223 is notify-only: it never installs an update automatically. The
demo portal reports that limitation directly and does not expose an automatic
rollout control. Deploy the selected native package through endpoint or package
management.

## Safe removal

Security-state cleanup must run while the protected binary is still installed
and from the same user account that enrolled it:

```sh
wcf-client --remove
wcf-client --uninstall-cleanup
sudo apt remove wcf-client
# or: sudo dnf remove wcf-client
```

Do not remove the package when cleanup reports an error. The binary and local
CA identity are intentionally retained so the exact owned PAC, process
environment, system anchor, and browser certificates can be reconciled on a
retry. Package removal never guesses which user's profile owns those settings.

## Diagnostics

```sh
systemctl --user status wcf-client.service
journalctl --user -u wcf-client.service
curl --noproxy '*' http://127.0.0.1:8401/api/health
gsettings get org.gnome.system.proxy mode
gsettings get org.gnome.system.proxy autoconfig-url
systemctl --user show-environment
```

The native qualification `result.json` distinguishes package installation,
enrollment, upgrade, browser/CLI traffic, policy evidence, Activity receipt,
and clean teardown. The published `version.json` reports only assurance that
the release workflow can verify for the exact artifact; any separately attached
native qualification must be bound to the release commit, version/build ID, and
artifact SHA-256. A build, extraction, or inert install smoke is never proof
that browser routing, TLS interception, policy enforcement, or Activity
telemetry passed.

## Browser extension on Linux

The Chrome extension complements the machine-wide desktop proxy. It enforces
signed policy in supported browser composers and applies signed application
access controls inside Chrome; the desktop client covers other browsers, IDEs,
CLI tools, and direct API clients. The extension does not install or reuse the
desktop client's private CA.

Install only the checksum-verified `wcf-sensor-chrome.zip` from the same
release. Extract it to a stable private directory, open `chrome://extensions`,
enable Developer mode, choose **Load unpacked**, and select the directory that
contains `manifest.json`. Open the extension popup, grant Chrome's requested
application-protection host access, enter the organization gateway and App ID,
then wait for **Connected**. Each Chrome profile is a distinct device and must
be enrolled separately, even when several profiles join the same organization.

The admin Activity view identifies these records as **Browser extension** and
always shows the device ID. On rule-match records it also shows the signed policy
identity and ordered managed/custom outcomes; non-allow application-policy
evidence appears when applicable. Raw prompt and model response content are
captured by default for AI-visibility workflows. A deployment can set
`AIFW_DEMO_CAPTURE_CONTENT=0` as an emergency metadata-only opt-out.

The Linux release gate installs the exact release ZIP in two isolated Chromium
profiles at the same time and repeats both profiles after browser restart. It
compares all 51 managed controls plus custom rules, exceptions, application
Allowlist/Denylist/Monitor modes, disabled/overridden controls, cross-source
priority, equal-priority Block/Monitor ordering, and lexical tie behavior to
the desktop oracle. It also requires exact gateway receipt, rotating refresh
credentials, signed bundle/JWKS restoration, and removal of all disposable
browser state. A desktop-only smoke or a unit-test pass is not full Linux
parity qualification.
