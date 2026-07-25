# Desktop Enforcement Runtime

## Restart behavior

The desktop client accepts schema-v2 organization policy only after all of the
following checks succeed. The v2 decoder tolerates unknown fields for forward
compatibility, while every field used for enforcement is validated:

- strict bundle schema and policy validation;
- deterministic `bundle_version` content validation;
- Ed25519 proof verification against `/api/org/jwks`;
- exact tenant, device, policy-version, and bundle-version binding; and
- atomic persistence of the validated bundle and its public signing key.

Managed and active custom rules carry a positive signed priority. Lower numbers
win when several rules match; Block wins over Monitor only when priorities are
equal. Every matched rule still contributes its configured/effective action and
version to usage evidence, including matches that did not decide the request.
The same ordering is restored from the authenticated last-known-good cache.

This behavior is capability negotiated. Current clients request
`capability=rule_priority_admin_v1`; only that bundle variant carries priorities
and treats the managed pack's former `fail_closed` marker as an unlocked default.
No-capability requests use trusted enrollment provenance. Exact v1.0.15 through
v1.0.17 clients receive their frozen no-priority contract: the current managed
pack plus `fail_open` and `traffic_modes`, but no priorities or traffic
exclusions. Rows that predate trusted enrollment-version storage use that same
rollout-compatible contract. Exact v1.0.14 and other nonempty, unknown versions
receive the frozen v1.0.14 wire shape: no post-v1.0.14 fields, with former
fail-closed controls active, Block, and override-locked. That variant serves the
exact embedded v1.0.14 managed-pack fingerprint `29dd6b3a2cabd3bb`. Mutable usage
telemetry never selects a compatibility profile.

The persisted last-known-good bundle is revalidated and restored before the
local PAC or proxy endpoints are exposed after restart. A cache copied from a
different gateway, tenant, App ID, or device is rejected. Invalid online
updates do not replace the active or persisted last-known-good policy.

Allowlist routing covers every destination, so the evaluator can apply signed
per-application dependency domains as well as primary identities. A dependency
is allowed and attributed only when its owning service is explicitly allowed.
Denylist evaluation deliberately ignores dependencies: blocking an application
does not turn its authentication, API, or CDN dependencies into blocked service
identities. Primary domains and aliases retain normal longest-suffix intent
semantics.

An enrolled organization client with no valid v2 bundle routes HTTP, HTTPS,
WebSocket, and secure WebSocket traffic through the local proxy and denies it
as policy-unavailable. Loopback, the enrolled gateway, and the configured
update host remain direct so policy and client recovery can proceed.

For enrolled WebSocket connections in policy scope, WCF accepts only a valid
HTTP/1.1 WebSocket v13 handshake. It removes extension offers before dispatch
and rejects the upstream handshake if the server nevertheless negotiates an
extension, returns the wrong accept value, or selects an invalid or unoffered
case-sensitive subprotocol. Compressed post-upgrade traffic is therefore never
treated as inspectable plaintext.

After status 101, masked client frames are parsed with strict RFC 6455 control,
fragmentation, length, close-code, and UTF-8 checks. WCF retains every fragment
until the complete text or binary message is available; a 4 MiB message or more
than 1,024 fragments fails closed without forwarding message data. Each complete
message takes a new immutable signed policy snapshot and evaluates application,
provider/model, managed and custom rules, DLP, and role quota. Monitor findings
pass with `would_block` Activity. A policy denial sends close code 1008 and a
malformed or oversized message sends 1002 or 1009; prohibited message bytes do
not reach upstream. Realtime model policy uses only a bounded explicit `model`
query value or a recognized `session.update` model. A denied or malformed
explicit query model is rejected before upstream dispatch; an absent model is
deferred to inspected messages. Arbitrary query values are not retained in
WebSocket Activity. Upstream frames are structurally validated and bounded for
safe relay, but server-to-client payload content is not policy-inspected.
Because an upgraded response cannot be safely correlated to one outbound
message, a daily-token reservation for a forwarded message is completed
conservatively as uncertain usage.

## Enterprise PAC coexistence

WCF does not automatically chain or overwrite a PAC it does not own. Reliable
PAC composition would require preserving arbitrary authentication, DNS,
failover, and JavaScript return semantics; treating composition as a string
merge would create a silent enforcement bypass.

Automatic setup therefore stops before changing routing when a managed PAC is
present. The status API reports one of these typed states:

- `ready`: WCF PAC and process-level HTTP(S) routing are active;
- `partial`: only some required routing layers are active;
- `deployment_blocked`: a managed PAC must be updated by its owning enterprise
  deployment system;
- `inactive`, `unsupported`, or `error`: routing is not enforcement-ready.

`enforcement_ready` is true only for `ready`. Logs and status details report a
safe state code and never include the managed PAC URL. Enterprise deployments
that retain a corporate PAC must add the WCF proxy decision inside that PAC or
deploy explicit process proxy settings through the same management plane.

## Linux routing and trust

On Linux, ready means more than a process listening on localhost. The client
requires exact coverage across the active GNOME or KDE PAC, the owned XDG
`environment.d` file, the current systemd user-manager environment, the
distribution aggregate CA bundle, and every detected supported Chrome/Chromium
NSS store. Upper- and lower-case proxy variables are published together;
loopback is excluded through matching `NO_PROXY` values.

`NODE_EXTRA_CA_CERTS` extends Node's normal public roots with the exact WebCook
CA. `SSL_CERT_FILE` and `REQUESTS_CA_BUNDLE` point to the refreshed distribution
aggregate rather than to the lone WebCook root, because those variables replace
the default bundle for OpenSSL and Requests consumers.

System trust changes run through a bounded `pkexec` helper from a root-owned,
non-writable installed binary. Browser NSS changes remain in the enrolled
user's profile and are tracked by exact fingerprint. A foreign anchor,
certificate, nickname, PAC, manual proxy, or environment value is never
silently replaced. See [Linux endpoint client](linux-client.md) for package,
upgrade, cleanup, and diagnostic instructions.

Fresh Chrome/Chromium trust uses the backwards-compatible `.pki/nssdb` path;
an already-initialized XDG NSS database remains authoritative. Product-created
NSS paths are tracked by filesystem identity and removed only when logically
empty and otherwise unchanged. Newly discovered native browsers and current
snap revisions are reconciled while the exact system trust ownership remains
valid, before TLS readiness can return true.

## macOS routing and trust

On macOS, ready requires the exact WCF PAC on every enabled network service,
exact upper-case launchd HTTP(S) proxy values for newly launched applications,
the exact `NODE_EXTRA_CA_CERTS` extension, and native trust evaluation of the
CA named by WCF's private durable Keychain ownership record. Certificate
presence without successful trust evaluation is not ready.

The per-user client never runs a general privileged command. The installer
loads `ai.webcook.wcf-client.routing-broker` as a root LaunchDaemon and installs
a root-only SystemConfiguration mutator. Its mode-0600 Unix socket is owned by
the schema-two installation owner. The broker additionally authenticates the
peer audit token, immutable account identity, exact installed executable,
CDHash, and hardened-runtime status before accepting the bounded PAC
transaction protocol. The helper locks SystemConfiguration preferences and
applies all enabled-service changes in one commit.

Before mutation, the broker persists an exact root-only journal. The active
client and an independent watchdog hold generation-bound leases; loss of both,
an authenticated release, broker restart, or interrupted package maintenance
causes journal-first restoration. Recovery is authoritative even if the live
owner record is missing or malformed. Corrupt or conflicting protected state
fails closed, retains the broker/helper/journal, and prevents a new socket from
being published until an operator can recover safely.

Once an owned background generation has been cleaned, the package-managed
LaunchAgent gracefully leaves the main lifecycle and launchd `KeepAlive`
restarts it. Startup then revalidates the current enrollment, last-known-good
signed policy, exact Keychain trust, and routing postconditions before acquiring
a new lease. Foreground sessions remain open but direct/degraded, avoiding an
unserialized automatic retry that could race an explicit Disable action.

Automatic setup installs and owns trust only in the current user's resolved
default login Keychain. It inspects the System Keychain to reject an unowned
preexisting exact CA, but never uses System as a fallback. System-Keychain
removal is available only to reconcile a durable legacy WCF ownership record.

Setup refuses an existing foreign PAC, enabled HTTP/HTTPS/SOCKS manual proxy,
or non-WCF proxy/CA launchd environment value before mutation. It does not
compose enterprise PAC JavaScript or overwrite a corporate owner. Every
completed native mutation has a rollback; cleanup removes only values still
identifying the exact WCF loopback endpoints and CA. Ambiguous trust or routing
cleanup keeps enforcement unavailable and retains identity evidence for a safe
retry.

`NODE_EXTRA_CA_CERTS` extends Node's normal roots. macOS does not set
`REQUESTS_CA_BUNDLE` or `SSL_CERT_FILE` to the generated CA alone, because that
would replace public roots for Python/OpenSSL clients. The LaunchAgent contains
no enrollment or runtime configuration and suppresses browser launch during
login and recovery. See [macOS endpoint client](macos-client.md) for the full
deployment contract and [macOS QA handoff](macos-client-qa-handoff.md) for
release acceptance.

For Windows provisioning parity, macOS can consume protected Tenant URL, App ID,
and update-check defaults from the fixed
`/Library/Managed Preferences/ai.webcook.wcf-client.plist` domain. Because the
App ID is an enrollment secret, the root broker accepts only an exact root:wheel
mode-`0600`, ACL-free, single-link file; ordinary mode-`0644` configuration
profile output is rejected. The signed-in process receives a bounded typed
response only after dual package-owner authentication over the owner-only broker
socket and never reads the plist itself. The verified tuple cannot replace an
existing or credential-bound local identity and never carries tokens. Partial
targets are completed only when the existing identifier exactly matches the
same managed identifier, so local and managed tuple provenance cannot be
mixed. The dashboard remains the production-QA enrollment authority.
