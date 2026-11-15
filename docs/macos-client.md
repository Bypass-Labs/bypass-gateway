# macOS endpoint client

The product is presented as **Bypass Gateway Client**. Existing `wcf-client`
commands, installed paths and service/receipt IDs are retained for upgrades.
The locally generated trust root remains named **WebCook Firewall CA**; the
rebrand neither replaces its key nor expands its trust scope. Existing enrolled
gateway origins remain unchanged. New enrollments default to
`https://gateway.webcook.app`. The future Bypass hostname is activated separately
only after DNS, TLS, and sign-in checks pass.


The Bypass Gateway Client for macOS is delivered as a universal Apple installer
package. It runs a local inspection proxy and dashboard in the enrolled user's
session, receives signed organization policy, publishes a PAC for browser
traffic, and reports policy evidence to the organization Activity view.

## Current release: unsigned native alpha

[v1.0.273](releases.md) includes a universal package with
`native_alpha_smoke_passed` evidence. It was tested under a dedicated signed-in
host account for install, routing, restart, reinstall, and cleanup. Its binary
is ad-hoc signed; the installer is not Developer ID signed or notarized.
Apple production signing is not required for this explicitly labeled alpha lane.

Verify its immutable release checksum and qualification/provenance files before
evaluation. The production signature/Gatekeeper/stapler checks below are not
expected to pass for this alpha, and `scripts/install.sh` intentionally requires
a Developer ID package: it is not an alpha installer. Use the downloaded package
only in a dedicated evaluation account with the OS's explicit user approval;
do not disable Gatekeeper globally or remove unrelated trust/routing settings.
Full production enrollment, Safari, prior-release upgrades, and all OS/CPU/user
combinations remain unqualified by this native alpha run.

## Production deployment target

The rest of this document describes the intended production deployment contract. A package
is not a production-qualified macOS release merely because it builds or
installs. The exact package must also have a valid Developer ID signature,
Apple notarization ticket, native product-journey evidence, and production
enrollment evidence bound to its version, commit, and SHA-256 digest. See the
[macOS QA handoff](macos-client-qa-handoff.md) for those gates.

## Target systems and qualification scope

| Item | Contract |
|---|---|
| Operating system | macOS 12, 13, 14, 15, and 26 |
| Processor | Apple silicon (`arm64`) or Intel (`x86_64`) |
| Artifact | One universal `wcf-client-macos-universal.pkg` containing exactly both native slices |
| Installation | An administrator installs the root-owned package; enrollment and runtime state belong to one signed-in non-root user |
| Background lifecycle | Per-user LaunchAgent `ai.webcook.wcf-client` |
| Privileged routing boundary | Package-wide root LaunchDaemon `ai.webcook.wcf-client.routing-broker`; it owns no enrollment and accepts only the recorded desktop owner |
| Local endpoints | Proxy `127.0.0.1:8400`; dashboard and PAC `127.0.0.1:8401` |

The build sets a macOS 12.0 deployment target for both slices. That linker
target is not compatibility evidence by itself. Release qualification must
exercise every required native OS, processor, and account-class case in the
reviewed `deployments/macos/macos-support-matrix.json` contract described in
the QA handoff.
Running the Intel slice under Rosetta is useful additional coverage, but it
does not replace execution on Intel hardware.

Client OS support and browser-vendor support are separate. Safari remains the
native browser on macOS 12. Google designates Chrome 150 as the last release
for macOS 12; Chrome 151 requires macOS 13. A release may therefore support the
WCF client on macOS 12 without claiming a perpetually current Chrome there.
Native QA records the exact browser version, and current-Chrome qualification
uses macOS 13 or later once that vendor cutoff applies.

Automatic setup is a signed-in desktop-user feature. A headless client daemon,
shared enrollment state between several macOS accounts, and installing or
enrolling the client as `root` are not supported. The required package-wide
root routing broker is a narrow privilege boundary, not a headless client: it
has no tenant credentials, policy cache, proxy, dashboard, or Activity identity.
Each supported package installation is bound to one desktop account with its
own enrollment, CA ownership record, policy cache, LaunchAgent, and logs.

## Obtain and verify the package

Use the macOS package named by the release's `version.json` and
`checksums.txt`. Do not substitute the historical raw
`wcf-client-macos-universal` binary for a production deployment. Schema-v4
release metadata identifies the signed package; the raw file is a bounded
compatibility fallback for older evaluation releases.

Before installation, verify the downloaded file:

```sh
shasum -a 256 wcf-client-macos-universal.pkg
pkgutil --check-signature wcf-client-macos-universal.pkg
spctl --assess --type install --verbose=2 wcf-client-macos-universal.pkg
xcrun stapler validate wcf-client-macos-universal.pkg
```

For production-qualified packages, the digest must equal the manifest entry. `pkgutil` must identify the expected
Developer ID Installer signer, Gatekeeper must accept the package, and stapler
must find a valid ticket. Stop if any check fails; bypassing Gatekeeper is not a
supported installation procedure.

For the repository download installer, pin the approved ten-character Apple
Developer Team ID. The installer checks that exact team on both the package and
installed application:

```sh
WCF_APPLE_TEAM_ID=XXXXXXXXXX ./scripts/install.sh
```

The script's default `WCF_VERSION=latest` path requires Python 3 for strict,
duplicate-field-rejecting marker validation. It resolves
`latest/version.json` to one exact immutable tag, requires the immutable
`version.json` bytes and checksummed digest to match that pointer, downloads no
package or checksum from the mutable `latest/` payload keys, and verifies the
package's internal version against the resolved tag. An explicit strict
`WCF_VERSION=vMAJOR.MINOR.PATCH` continues to select that immutable tag
directly.

Install with Finder or:

```sh
sudo /usr/sbin/installer \
  -pkg ./wcf-client-macos-universal.pkg \
  -target /
```

The package installs:

- `/Library/Application Support/WebCook/WCF Client/wcf-client`, the stable,
  root-owned executable;
- `/Library/Application Support/WebCook/WCF Client/uninstall.sh`, the protected,
  version-matched removal entry point;
- `/Library/Application Support/WebCook/WCF Client/wcf-routing-mutator`, the
  root-only, package-signed SystemConfiguration transaction helper;
- `/Library/LaunchDaemons/ai.webcook.wcf-client.routing-broker.plist`, the
  root-owned routing broker service definition;
- `/Library/Application Support/WebCook/WCF Client/Run`, a root-owned mode-0755
  runtime directory containing an owner-only mode-0600 broker socket;
- `/Library/Application Support/WebCook/WCF Client/Routing Broker`, a root-only
  mode-0700 recovery directory containing any in-flight PAC transaction journal;
- `/Applications/WebCook Firewall.app`, the signed Finder and Spotlight entry
  point that opens the fixed protected client without command-line enrollment,
  configuration, or secret arguments;
- `/Library/Application Support/WebCook/WCF Client/bin/wcf-client`, a
  product-owned symlink to the executable; and
- `/Library/Application Support/WebCook/WCF Client/bin/wcf-client-uninstall`,
  a product-owned symlink to the removal entry point.

Before Installer replaces anything, `preinstall` rejects a foreign package
receipt, executable, uninstaller, command symlink, or unsafe writable/symlinked
parent. The sole receipt-less migration exception is the exact official
universal v1.0.223 raw executable, identified by SHA-256
`a6fbbe9ab226f6c01116a71e42dc591933d16b07673fd010930aa18e3dce637f`.
No similar exception applies to another raw binary. The package deliberately
does not traverse or alter `/usr/local/bin`; its command aliases remain inside
the root-owned product directory so Homebrew and developer-managed macOS hosts
retain their existing `/usr/local` authority.

The package declares a canonical `root:admin 0775` `/Applications` parent for
a newly created payload root. On an existing macOS installation, the installer
accepts only the safe system variants `root:admin 0775` and `root:wheel 0755`
and requires that exact pre-install authority to remain unchanged through
install and uninstall. Every `WebCook Firewall.app` descendant is
`root:wheel` with an exact six-entry bundle topology. The app, executable,
`Info.plist`, and code resources are validated as one signed generation during
install, reinstall, recovery, receipt reconciliation, and uninstall. A partial,
foreign, symlinked, writable, hard-linked, or mixed-generation bundle fails
closed.

Open **Bypass Gateway Client** from Finder, Spotlight, or Launchpad to start the
client. If the enrolled client is already running, this opens its loopback
dashboard and exits without creating a second client. The launcher always
executes `/Library/Application Support/WebCook/WCF Client/wcf-client` with no
additional arguments. It does not accept a Tenant URL, App ID, token, alternate
binary path, or update source, and it strips unsafe test and network-listener
override variables before execution. Enrollment remains in the local dashboard;
do not place enrollment values in Finder arguments, shell commands, logs, or QA
evidence.

The root installer deliberately does not create enrollment, Keychain trust,
PAC settings, launchd environment values, or a LaunchAgent for whichever user
happens to be at the console. On an interactive fresh install it writes a
root-owned, mode-0600 schema-two installation-owner record binding the package
to the exact account `RecordName`, numeric `UniqueID`, canonical
`NFSHomeDirectory`, and immutable `GeneratedUID`. It also loads the package-wide
root routing broker, but the broker publishes an owner-only socket and does not
change routing until that exact account requests an authenticated transaction.

On upgrade, preinstall first asks the prior broker to recover any protected PAC
journal, quiesces either an exact owned LaunchAgent or exact foreground client,
verifies release of the private profile lock and both configured listeners,
and stops the prior broker before replacing its executable and helper.
If PackageKit is interrupted between payload objects and a reboot auto-loads
the client, broker, or both, the retained transaction authenticates each live
PID, UID, mapped executable, profile lock, listener, and health identity before
returning it to the same quiesced checkpoint. An incomplete generation is never
treated as runnable merely because launchd reports the reserved label.
Postinstall loads and probes the replacement broker before repairing and
restarting only an exact owned LaunchAgent. A foreground-only config with no
plist is preserved and is not silently converted into a background service; if
that exact foreground runtime crosses the payload window, postinstall shuts it
down and does not succeed until the packaged replacement owns the private lock
and dashboard listener and reports the packaged version. A failed upgrade
restores only validated owner and loaded/unloaded service intent using the
conclusively current on-disk generation after routing recovery is proved; it
does not assume PackageKit restored prior bytes. Otherwise routing remains
clean and a root-only transaction marker is retained for exact retry. State in
another local account, an offline or ambiguous owner, a foreign reserved
service, or an unresolved protected journal fails explicitly.

Verify the installed version as the desktop user:

```sh
"/Library/Application Support/WebCook/WCF Client/bin/wcf-client" --version
pkgutil --pkg-info ai.webcook.wcf-client
```

## Optional protected fleet enrollment defaults

Device-management administrators may provision the `ai.webcook.wcf-client`
defaults file at
`/Library/Managed Preferences/ai.webcook.wcf-client.plist`. The only supported
keys are string `TenantURL`, string `AppID`, and boolean or integer
`UpdateCheck`; `false` or `0` disables update checks. `TenantURL` and `AppID`
must be supplied together; an `UpdateCheck`-only profile is also valid.

The App ID is an enrollment secret. A standard configuration-profile payload
that materializes this preference as mode `0644` is deliberately rejected: a
world-readable App ID would let another local account copy the organization's
enrollment password. The approved deployment mechanism must create this exact
leaf as root:wheel mode `0600`, without an extended ACL or hard link. If the
MDM product cannot preserve those bytes and permissions across refresh, deploy
only through the local dashboard; do not weaken the file mode. Never put a
production-QA App ID in the synthetic native fixture.

A blank local target may consume the managed tuple, while an existing complete
target always wins. A partial local target is completed only when its populated
identifier exactly matches the same managed identifier and no tenant identity,
access token, refresh token, or account email exists. This prevents a managed
App ID from being sent to a locally preseeded gateway, a local App ID from being
bound to a different managed gateway, or old credentials from being rebound. A
`true` or `1` update preference never clears another update-check opt-out.

An explicit local `guest` or `selfserve` mode is also preserved; managed
organization identifiers are applied only while mode is empty or already
`org`. The independent update-check opt-out still applies in every mode.

The signed-in LaunchAgent never opens the secret file. The root routing broker
opens it relative to the same root-owned, non-writable, ACL-free
managed-preferences directory and requires an exact root:wheel `0600` regular
leaf with one link. It revalidates both fixed-path identities around one bounded
descriptor snapshot, strictly parses XML or binary plists, and returns only a
bounded typed response over the installation owner's mode-`0600` Unix socket.
The broker authenticates the packaged owner process both before and after the
request and serves this read independently of any routing lease. The client
validates the typed response again. An unsafe, unavailable, or malformed domain
is ignored as a whole with one value-free warning. Binary conversion uses the
pinned `/usr/bin/plutil`, verified bytes on standard input, bounded output, and
a three-second deadline; no enrollment value enters arguments, environment,
logs, or temporary files. Remove, uninstall, recovery, and existing-instance
paths do not request managed defaults.

Release qualification exercises this fixed path on a disposable, non-MDM Mac
with no installed WCF configuration profile. Through the installed LaunchAgent
and root broker it rejects mode `0644`, mode `0666`, a signed-in-user-writable
extended ACL, Tenant URL-only, App ID-only, malformed XML, an unknown key, and a
type-confused value as whole-domain failures. It then proves an
`UpdateCheck`-only profile, explicit `guest` and `selfserve` preservation, XML
and binary full tuples, matching partial-target completion, foreign
partial-target non-mixing, complete and partial credential-bound identity
preservation, boolean `false` and integer `0` opt-outs, and boolean
`true`/integer `1` both permitting checks normally and preserving an independent
launchd opt-out. The final safe tuple is reapplied after an actual LaunchAgent
restart. Every phase requires exact event-count deltas and checks live and
post-removal routing, both Keychains, and broker recovery state. All synthetic
values are forbidden in process, launchd, LaunchAgent, install/remove output,
client logs, and retained evidence. Dashboard status intentionally exposes the
Tenant URL and account email, so its separate scan forbids every App ID,
credential token, tenant ID, and fixed managed path.

Outside the exact root-only fleet-default file and the enrolled user's private
client state, the App ID must never be placed in process arguments, environment,
temporary files, logs, screenshots, tickets, or QA evidence. Auth and refresh
tokens remain solely in the enrolled user's private client state. The local dashboard remains the required
production-QA enrollment path; managed defaults are for an approved fleet
provisioning workflow and do not prove production enrollment.

## Enroll from the local dashboard

Ask an organization administrator for the Tenant URL and App ID shown under
**Devices** in the admin portal. The App ID is the enrollment secret that lets a
device join the organization; treat it like an enrollment password:

- do not put it in command-line arguments, shell history, scripts, MDM command
  lines, tickets, screenshots, or QA evidence;
- do not add it to a LaunchAgent plist or process environment; and
- paste it only into the loopback dashboard on the intended Mac.

Start the installed client as the signed-in user, without `sudo`:

```sh
"/Library/Application Support/WebCook/WCF Client/bin/wcf-client"
```

Open <http://127.0.0.1:8401> if the browser does not open automatically. Choose
**Join Organization**, enter the Tenant URL and App ID, and select **Connect**.
Follow any organization sign-in prompt. The dashboard must show the expected
organization, an assigned role, and **Organization policy active** with
nonempty policy and bundle versions before routing is considered protected.
After enrollment, the local status API deliberately omits the App ID; browser
automation, diagnostics, and QA evidence must not recover or print it from the
dashboard.

`--enroll-only --tenant-url ... --app-id ...` exists for bounded managed
deployment and test automation, but it places restricted configuration in the
process invocation. It is not the normal user or production-QA enrollment
path.

Enrollment material and the authenticated last-known-good policy are stored in
the enrolling user's private `~/.wcf` directory. Do not copy that directory to
another user or Mac. A policy cache copied from another gateway, tenant, App ID,
or device is rejected.

## Enable routing and trust

In the local dashboard, select **Enable system proxy**. Wait for the signed
organization policy to finish synchronizing before responding to any macOS
Keychain or network-settings prompt. The operation is complete only when the
dashboard reports all of these together:

- `policy_sync_ready=true` with nonempty policy and bundle versions;
- `routing_state=ready`, not `partial` or `deployment_blocked`;
- `tls_trusted=true`; and
- `enforcement_ready=true`.

The setup is one verified transaction:

1. The client verifies that every enabled macOS network service is safe to
   mutate.
2. It installs the exact generated WebCook CA with a durable ownership record,
   in the current user's resolved default login Keychain. New installations
   never mutate or fall back to the System Keychain. WCF inspects both the
   login and System Keychains so it can refuse an unowned preexisting exact CA;
   System-Keychain cleanup is retained only for a legacy WCF ownership record.
   Canceling a Keychain prompt leaves routing disabled.
3. It sets each enabled service's automatic proxy URL to
   `http://127.0.0.1:8401/proxy.pac` and enables that PAC.
4. It publishes exact `HTTP_PROXY`, `HTTPS_PROXY`, and
   `NODE_EXTRA_CA_CERTS` values in the user's launchd environment for newly
   started processes in every traffic mode. In `all_plus_exclusions` only, it
   also derives `NO_PROXY` from the active signed macOS **host** exclusions,
   preserving their validated order as canonical apex and `.subdomain` pairs.
   `ai_only` and `all` publish no WCF `NO_PROXY`. Policy rotation removes or
   replaces the old exact value before publishing the new policy; an uncertain
   rotation disables the exact WCF PAC and owned environment instead of
   retaining a stale bypass.
5. It reads the native state back and reports ready only when every required
   postcondition holds.

The v1.0.223 compatibility migration adopts CA ownership without adding or
deleting trust only when the private historical identity file matches the
exact local certificate and that certificate is present and trusted in
exactly one recognized store (login or System). A copy in both stores, a
mismatched identity, an untrusted sole copy, or an existing cleanup marker is
ambiguous and is refused. Once adopted, normal exact-store removal is
retryable through the current ownership record.

`NODE_EXTRA_CA_CERTS` extends Node's public trust roots. WCF does not point
`REQUESTS_CA_BUNDLE` or `SSL_CERT_FILE` at the generated root because those
variables replace the normal public bundle for Python Requests and OpenSSL
consumers. Exact legacy values left by an older WCF client are removed during a
successful transition; unrelated values are never replaced.

Chrome, Safari, terminals, IDEs, and other applications that were already open
may have cached proxy, environment, DNS, connection, or trust state. Quit and
reopen them after initial enablement or a CA change. launchd environment
changes affect newly launched processes, not processes that already inherited
an older environment.

The launchd `NO_PROXY` value is an exact translation of validated signed host
exclusions in `all_plus_exclusions`, not of path, contains, or regex
exclusions. PAC-aware browsers can apply all four types. A CLI that honors
`HTTP_PROXY` directly does not evaluate PAC JavaScript: `NO_PROXY` can represent
host families only. In `ai_only`, environment-aware traffic first reaches the
local proxy; the proxy selects governed AI traffic for inspection and tunnels
unrelated traffic without creating governed Activity. Test transport routing
and Activity semantics separately.

The supported generic paths are Safari and Chrome through the system PAC,
Apple `/usr/bin/curl` through the published proxy environment and native trust,
and Node through `HTTP(S)_PROXY` plus `NODE_EXTRA_CA_CERTS`. Python `urllib` can
honor the proxy variables, but an HTTPS Python runtime using certifi or another
private CA bundle does not automatically inherit login-Keychain trust.
Python Requests, Homebrew curl, OpenSSL-based IDE runtimes, and any tool with a
custom trust store require an explicit per-product qualification; they are not
covered by a generic “macOS trust” claim.

## Browser extension on macOS

The Chrome extension complements the desktop proxy. It enforces the same
signed managed/custom rules and application access controls inside supported
browser composers; the macOS client continues to cover Safari, IDEs, CLI
tools, direct API clients, and other system-PAC traffic. The extension does not
install or reuse the desktop client's private CA.

Install only the checksum-verified `wcf-sensor-chrome.zip` named by the same
release. Extract it into a stable private directory, open
`chrome://extensions`, enable Developer mode, choose **Load unpacked**, and
select the directory containing `manifest.json`. Then open the extension
popup, grant the requested application-protection host access, enter the
organization gateway and App ID, and wait for **Connected**. Every Chrome
profile enrolls as a separate device, even when two profiles join the same
organization.

Google-branded Chrome does not qualify through `--load-extension` or
`--disable-extensions-except`. Release QA bootstraps the exact unpacked package
through each disposable profile’s DevTools endpoint, then clicks its normal
Developer mode **Reload** button and observes unloading and loading. It verifies
the exact enabled path, version, and ID, then restarts both profiles without
`--enable-unsafe-extension-debugging`, extension-loading flags, or another
installation call. A transient CDP-only load cannot satisfy this check. It compares all 51 managed positive/near-miss pairs, seven custom
positive/control pairs, application modes, exception behavior, and priority
ordering with the desktop oracle. Admin **Activity** must identify these
events as **Browser extension**, not macOS client, with the same signed policy
and ordered outcomes. Raw prompt/response content remains absent when capture
is disabled.

### Permission requirements

Package installation requires administrator authorization. Per-user
enrollment, login-Keychain trust, and LaunchAgent creation do not require root.
Changing per-user trust can still require the logged-in user to authenticate,
unlock, or confirm use of the current default login Keychain; a new
installation must not request System-Keychain administrator authorization.
PAC changes do not grant the desktop client direct root access and do not
require the enrolled user to be authorized for `/usr/sbin/networksetup`.
Instead, the package-owned root LaunchDaemon accepts a bounded transaction over
its owner-only Unix socket and the root-only helper commits all enabled-service
changes atomically through SystemConfiguration. The broker authenticates the
kernel peer audit token, exact installation owner, executable path, code-signing
identity and CDHash, and hardened-runtime state before every request. A copied
binary, another local account, a changed account identity, or a foreign socket
cannot use this boundary.

The broker writes the pre-change state to its protected journal before commit.
It restores that state after client/watchdog lease loss, broker restart, or an
interrupted package operation before publishing a new socket. A missing,
corrupt, or identity-inconsistent journal fails closed and retains the recovery
tools. Do not treat a stock unattended or headless runner as native trust
evidence unless current-user Keychain authentication was explicitly
provisioned and observed in that environment.

After exact-generation cleanup, a package-managed background LaunchAgent exits
gracefully so launchd `KeepAlive` can replay the complete identity, cached
policy, trust, and routing startup contract and acquire a fresh lease. An
interactive foreground client remains open in a direct, visibly degraded state
instead of silently terminating or racing a user's Disable action. Native QA
must prove the automatic background restart is stable and that post-recovery
traffic and Activity remain continuous.

Do not claim automatic-routing support for a standard-user deployment until it
has been exercised with the organization's actual package-approval and MDM
profile. If broker authentication, atomic SystemConfiguration mutation, or
login-Keychain mutation is denied, WCF reports an error, rolls back completed
owned steps, and keeps enforcement readiness false. An administrator may
instead deploy a composed PAC and trust profile through MDM, but that is an
enterprise-managed routing contract and must be validated separately.

Release evidence for a standard-user deployment must identify the approved MDM,
package-management, or witnessed installer-authorization path,
bind one-way hashes of its approval reference and sanitized observed evidence,
and prove package installation, exact broker identity/readiness, owner-socket
authentication, login-Keychain trust, and atomic PAC apply/removal as the
standard user. A generic “authorized” checkbox is not support evidence.

### Existing enterprise proxies and CA settings

WCF does not overwrite or compose an unknown routing layer. Before mutation it
checks all enabled network services for:

- a non-WCF automatic proxy URL;
- enabled HTTP, HTTPS, or SOCKS manual proxies; and
- non-WCF launchd proxy or CA environment values, including upper- and
  lower-case HTTP(S), `ALL_PROXY`, `NO_PROXY`, and common language/tool CA
  overrides.

If any such value is active, setup stops before changing native state. The
dashboard reports `deployment_blocked` or `partial`, preserves the foreign
configuration, and keeps `enforcement_ready=false`. The error and logs do not
echo a foreign proxy URL.

The owner of an enterprise PAC must explicitly compose the WCF decision into
that PAC or deploy process routing from the same management plane. Removing a
corporate proxy merely to make WCF's button succeed is not an acceptable
workaround. WCF cleanup also removes only values that still exactly identify
this client's loopback addresses and CA; a setting changed later by another
owner is left untouched and may require administrator reconciliation.

## Background operation

Register the client for login startup as the enrolled user, without `sudo`:

```sh
"/Library/Application Support/WebCook/WCF Client/bin/wcf-client" --install
```

The client creates a private
`~/Library/LaunchAgents/ai.webcook.wcf-client.plist` and loads it in the
current `gui/<uid>` launchd domain. The plist contains only the resolved
executable path, log paths, and `WCF_BACKGROUND_SERVICE=1`; it must not contain
the Tenant URL, App ID, tokens, local addresses, routing mode, or other runtime
configuration. It uses `RunAtLoad` and `KeepAlive`, and a background launch
must not open a setup or dashboard browser window. A first background start
also must not initiate a Keychain prompt or publish PAC routing. It can restore
routing only when the exact WCF CA is already trusted and owned; first-time
enablement remains an explicit local-dashboard action.

The installer refuses a symlinked, foreign-owned, or group/other-writable
executable or service path. It also refuses to replace an unknown plist or a
loaded service whose program identity does not match the owned plist. Updating
an existing WCF LaunchAgent is transactional: a failed replacement restores
the previous files and runtime when that can be proven safe.

Inspect the service without exposing enrollment data:

```sh
launchctl print "gui/$(id -u)/ai.webcook.wcf-client"
plutil -p "$HOME/Library/LaunchAgents/ai.webcook.wcf-client.plist"
tail -n 100 "$HOME/.wcf/logs/wcf-client.err"
```

Interactive launches open the existing local dashboard when a client is
already running. Login, crash recovery, package upgrade, and launchd restart
must remain background-only.

## Signed routing modes and exclusions

The macOS client applies only the signed `macos` routing configuration:

- **AI traffic only** (`ai_only`) sends known policy and AI destinations
  through WCF and returns `DIRECT` for unrelated destinations.
- **All traffic** (`all`) sends HTTP, HTTPS, WebSocket, and secure WebSocket
  traffic through WCF except the local dashboard, enrolled gateway, update
  host, and other bounded recovery destinations.
- **All traffic + exclusions** (`all_plus_exclusions`) applies full coverage and
  returns `DIRECT` for validated macOS host, path, contains, or regex carve-outs.

WebSocket and secure-WebSocket routing validates the WebSocket v13 handshake,
removes extension/compression offers, and rejects an invalid or extension-
negotiating upstream 101 before it reaches the browser. After the switch, WCF
holds fragmented masked client data until a complete text or binary message is
available and evaluates a fresh signed policy snapshot for every message.
Application, provider/model, managed, custom, DLP, and role-quota decisions are
recorded in message-level Activity; monitor-only findings pass as
`would_block`, while blocked messages send close code 1008 without forwarding
their payload. Protocol violations and the 4 MiB/1,024-fragment bounds close
with 1002 or 1009. Realtime query-model capture is bounded to the exact `model`
parameter. A denied or malformed explicit query model is rejected before the
upstream handshake; an absent model is deferred to inspected messages. Other
query values are excluded from WebSocket Activity. Server frames are
structurally validated and bounded, but server-to-client payload content is not
policy-inspected.

Host exclusions match a canonical DNS name and its subdomains. PAC rules use
the URL supplied by the networking stack. A `path` exclusion evaluates its
path, never its query or fragment; `contains` and `regex` evaluate that supplied
URL. Native CFNetwork on macOS 15.2 supplies only the origin, even when its
explicit PAC evaluator receives a full HTTP or HTTPS URL. Chrome also strips
the path and query from HTTPS URLs before PAC evaluation. Use **host** exclusions
when traffic must reliably bypass the proxy across native apps and browsers;
path and URL rules cannot match components the caller removes. A full-URL
JavaScript test alone is not proof of native routing behavior.
See [Chrome's PAC URL contract](https://chromium.googlesource.com/chromium/src/+/HEAD/net/docs/proxy.md#Arguments-passed-to-FindProxyForURL-in-PAC-scripts).

Regex syntax is restricted to the safe
intersection accepted by the gateway, Go client, and PAC JavaScript runtime.
Malformed exclusions are rejected before publication and again before client
activation. A failed exclusion match construction does not become a bypass;
the traffic remains routed through WCF.

Exclusions bypass inspection and therefore require the same review as an
allow rule. Validate a positive match and a nearby negative control whenever
an exclusion is added, replaced, or removed.

## Policy and Activity expectations

The client enforces the same signed application modes, managed rules, custom
rules, priorities, overrides, role exclusions, and fail-safe posture as the
Windows client. Application and Rule Block outcomes stop a request before the
upstream. Monitor outcomes allow the request and still emit evidence. When
several rules match, lower numeric priority wins; Block wins over Monitor only
at equal priority, while every matched outcome remains in evidence.

Local **Recent AI Activity** is useful for diagnosis but is not proof that the
organization received telemetry. In the admin portal, filter **Activity** by
**macOS client** and verify the exact device and request ID. Expected evidence
includes source `macos`, device ID, client version, destination, status,
verdict, ordered matched rules and rule outcomes, policy version, bundle
version, and the device-bound signed evidence proof. Raw prompts and responses
are captured by default; when `AIFW_DEMO_CAPTURE_CONTENT=0` is set they must be
absent.

The production demo Activity store is a bounded, process-local recent-event
buffer. Capture evidence immediately; a gateway restart or enough later events
can remove an observation from that view.

## Restart and offline behavior

On a normal restart the LaunchAgent restores the same device identity and
authenticated last-known-good policy before its PAC becomes available. If the
gateway is temporarily unreachable, the cached bundle must still be verified
and enforced. The gateway and update endpoints remain direct so the client can
recover. An invalid online bundle must not replace the authenticated cache.

If routing exists without exact active CA trust, startup clears WCF-owned
routing instead of exposing HTTPS traffic to an untrusted interception path.
If cleanup is ambiguous, the dashboard reports cleanup required and does not
claim protection.

## Upgrade behavior

Install the newer signed and notarized package over the existing version. The
pre-payload gate first validates every reserved filesystem object, the exact
installation owner, and the prior runtime identity. It stops an exact loaded
LaunchAgent or sends an authenticated loopback shutdown to an exact foreground
client, waits up to 15 seconds for the private instance lock, proxy listener,
and dashboard listener to disappear, reconciles prior routing with the old
binary, and snapshots state only after that boundary. A failure restarts the
prior exact runtime when it can first prove no copy remains active, and aborts
before payload replacement. The new
postinstall runs the installed binary's transactional `--install`, which also
migrates the exact legacy plist that carried runtime arguments. Foreign or
ambiguous paths/services are refused. The upgrade must preserve enrollment,
device ID, CA identity and ownership, signed policy cache, quota state, and
routing configuration.

The current client updater is **notification-only**. The local dashboard's
**Download update** button opens the immutable package URL from the published manifest;
the client does not download or install the package itself. The admin portal's
fleet `auto_update` setting is not, by itself, evidence of unattended macOS
updates. Do not document or sell automatic installation until a client
implementation and native upgrade test prove it.

After an upgrade, verify the new version, the same device ID, the same active
policy and bundle (or a valid newly signed successor), `routing_state=ready`,
`tls_trusted=true`, and fresh Activity with source `macos`.

A same-version package reinstall proves restart and state-preservation
stability only; it is not upgrade evidence. An exact `vX.Y.Z` checkout builds
package version `X.Y.Z`. An untagged local or CI checkout derives the next patch
after the highest strict semver tag merged into that checkout (for example,
`v1.0.223` derives `1.0.224`) instead of using commit count. An explicit branch
version must be numerically greater than that highest merged tag. This creates
a branch-package identity; it does not create or predict a release tag.

## Safe removal

Run the version-matched uninstaller installed by the package from the same
signed-in account that enrolled the client:

```sh
wcf-client-uninstall
```

Do not substitute a script copied from a source checkout or another client
version. The installed command resolves to
`/Library/Application Support/WebCook/WCF Client/uninstall.sh`, which ships in
the same signed package as the client binary.

The uninstaller requests one bounded `sudo` authorization near the start so it
can read—but not expose—the root-only owner/recovery record and query the
root-only routing journal. It copies those small records into its private
temporary directory, validates their exact schemas, and then proves the caller's
live `RecordName`, `UniqueID`, `NFSHomeDirectory`, and `GeneratedUID` before any
mutation. It verifies the package receipt and exact broker payload, stops and
removes only the owned LaunchAgent, and gracefully shuts down an exact
foreground runtime if it owns the private lock and dashboard listener.

It invokes `--uninstall-cleanup` while the trusted installed binary and broker
are still available. Security cleanup removes exact WCF-owned PAC and launchd
values, exact CA trust and ownership records, local CA material, enrollment
credentials, and policy cache. The client then asks the broker to recover,
proves the protected journal absent using a root-authoritative check, stops the
exact system service, and proves that neither its socket nor journal returned.
Only then does it publish a root-owned security-clean marker and remove the
LaunchDaemon, mutator, runtime/state directories, executable, command links,
and receipt. Every checked transaction and lifecycle release completes while
the authenticated direct uninstaller, owner record, and recovery marker still
exist. Deleting that direct uninstaller is the final fallible removal step;
failure there leaves the exact records required for another invocation.

Release QA invokes this packaged command while enforcement, trust, and the safe
native PAC are active and while the independent routing watchdog is running.
The command must remove the service, PAC, exact launchd environment, trust,
credentials, policy/quota state, package files, and receipt. A deterministic
cleanup-failure test must also prove that the package and ownership evidence
remain retryable before a successful second invocation.

If routing, trust, broker recovery, journal proof, or broker shutdown reports an
error, the script stops and retains the binary, helper, LaunchDaemon,
version-matched uninstaller, owner record, and `~/.wcf` evidence so the same
user can retry safely. After security cleanup it publishes a root-owned
recovery marker; binary-removal or receipt-forget failures keep the direct
uninstaller path, owner, and marker for a bounded retry without repeating
completed credential/trust cleanup. If a retry finds the exact broker loaded,
it re-probes recovery before removal. A different signed-in user is refused
before mutation. Do not delete
`~/.wcf`, the installed binary, or Keychain items manually first: that can
destroy the identity needed to distinguish WCF state from foreign state.
Diagnostic log files may remain after successful security cleanup. Retain or
delete those under the organization's log-retention policy; never treat their
presence alone as active enrollment.

## Diagnostics

```sh
curl --noproxy '*' http://127.0.0.1:8401/api/health
launchctl print "gui/$(id -u)/ai.webcook.wcf-client"
launchctl print system/ai.webcook.wcf-client.routing-broker
"/Library/Application Support/WebCook/WCF Client/bin/wcf-client" --darwin-routing-broker-probe
stat -f '%Su:%Sg %Lp %N' \
  "/Library/Application Support/WebCook/WCF Client/Run" \
  "/Library/Application Support/WebCook/WCF Client/Run/routing.sock"
sudo stat -f '%Su:%Sg %Lp %N' \
  "/Library/Application Support/WebCook/WCF Client/Routing Broker"
networksetup -listallnetworkservices
launchctl getenv HTTP_PROXY
launchctl getenv HTTPS_PROXY
launchctl getenv NO_PROXY
launchctl getenv NODE_EXTRA_CA_CERTS
tail -n 200 "$HOME/.wcf/wcf-client.log"
tail -n 200 "$HOME/.wcf/logs/wcf-client.err"
```

The richer local status endpoints use the dashboard's CSRF cookie and header;
a bare `curl /api/status` returning 403 is not an enrollment or authorization
failure. Use the local dashboard or an approved CSRF-aware diagnostic tool.

`networksetup` and launchd output can reveal an organization's proxy design.
Redact foreign values before attaching diagnostics. Never attach
`installation-owner`, the broker socket or PAC transaction journal,
`client-config.json`, Keychain exports, the App ID, access or refresh tokens,
the CA private key, PAC bodies, or unredacted prompt content.

## Native QA boundaries

The destructive native harness requires a disposable GUI Mac and
`WCF_MACOS_SMOKE_DISPOSABLE=1`. Before invoking it, an administrator may prime
the normal sudo timestamp with `sudo -v`; the harness itself accepts only
pre-authorized non-interactive `sudo -n`, never prompts for a password, and
maintains that authorization with a bounded background validation that is
stopped during cleanup. Its temporary `/etc/hosts` fixture is a uniquely tagged
owned block. Cleanup removes only that still-exact block and preserves unrelated
changes made during the run; an altered or ambiguous block fails visibly rather
than restoring a whole-file snapshot over foreign edits.

The harness requires tracked source bytes to match the expected commit, permits
only the release package and candidate-provenance outputs as untracked checkout
artifacts, and derives every privilege-bound helper hash from the committed Git
blob. Before any package/helper crosses a privileged boundary, it copies the
package, extension ZIP, hosts helper, controlled upstream, and routing watchdog
into an identity-bound root-owned stage under `/private/var/tmp`, re-hashes each
published file, and uses only that immutable copy. Every package install
bookends the root-staged mode and hash. Cleanup removes only the exact owned
stage and fails visibly if its identity or inventory changed.

Native mock qualification joins the deterministic organization through the
installed dashboard's **Join Organization** UI in an isolated Chrome profile.
The one-use App ID is absent from process arguments, browser diagnostics, logs,
and retained evidence. It exercises two persistent Chrome profiles before and
after restart, with exact local Activity, gateway Activity, and upstream counts
for monitor, application-block, and routing cases. Safari remains an explicit
shipping-browser opt-in gate.

The same journey installs the exact release extension through Google Chrome's
Developer mode UI in two additional isolated profiles. Each profile executes
the 121-case full rule oracle and survives a clean restart. The v2 native
attestation requires the combined 242 policy cases, 170 accepted extension
usage events, 384 accepted sensor events, signed refresh/restoration, distinct
device identities, cleanup, and retained-evidence sanitization, and binds all
of it to the extension ZIP SHA-256 and manifest version.

While host routing is enabled, the harness activates only the signed
`all_plus_exclusions` safety policy and continuously proves the four protected
families are direct through both PAC and newly launched proxy-environment
clients. `ai_only` and `all` PAC output is evaluated with host routing disabled
and explicit isolated transports. Native activation of either broad mode still
requires a separately signed disposable-lab attestation. Deterministic mock
enrollment does not satisfy production enrollment; QA must test the immutable
candidate against the production admin portal and bind that separate evidence
to the package SHA-256, version, build commit, tenant, and device without
retaining the App ID or credentials.

The production enrollment journey must use the explicit production operator
watchdog documented in the QA handoff. It binds one protected foreground client
PID/executable/dashboard generation, continuously evaluates the eight logical
OpenAI safety hosts and eight boundary controls, and makes six credential-free
public HTTPS response probes without sending an API key, cookie, or body. The
other two logical hosts are currently NXDOMAIN and are not reported as live
responses. Finish, parent loss, or a safety failure quiesces the exact client
before exact-only PAC/environment cleanup and a two-window reacquisition dwell;
production mode never calls the deterministic gateway's `/control` endpoints.

Production qualification uses the v3 evidence contract and repeats the
extension test rather than inheriting the local result. It binds the exact
`wcf-sensor-chrome.zip` filename, SHA-256, version, MV3 manifest, and name
through the native attestation, two signed production evidence files, detached
production attestation, and final release qualification. Two distinct hashed
extension profiles/devices must be installed through `macos-ui`, survive a
flagless restart, and supply the exact 121 rule receipts plus nine policy-phase
receipts each. The aggregator reconstructs the taxonomy, checks unique
profile-bound evidence IDs and signed policy/bundle identities, and derives
170 usage plus 384 sensor events. Admin Activity must report
`source=extension` with `traffic_surface=chrome_extension`; desktop PAC traffic
reported as `source=macos` is separate evidence and cannot satisfy this gate.
