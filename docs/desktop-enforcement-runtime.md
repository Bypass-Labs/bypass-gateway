# Desktop Enforcement Runtime

## Restart behavior

The desktop client accepts schema-v2 organization policy only after all of the
following checks succeed:

- strict bundle schema and policy validation;
- deterministic `bundle_version` content validation;
- Ed25519 proof verification against `/api/org/jwks`;
- exact tenant, device, policy-version, and bundle-version binding; and
- atomic persistence of the validated bundle and its public signing key.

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
