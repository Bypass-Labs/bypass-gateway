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
