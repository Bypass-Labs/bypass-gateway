# Operational model

This describes route ownership, exposure, and privacy boundaries in current
source. Read [known limitations](known-limitations.md) alongside it.

## Components and exposure

`cmd/aifw` is the standalone Chat Completions proxy. `cmd/aifw-demo` is the
historically named combined control-plane/UI binary, also used for the synthetic
Meridian demo. They have different API surfaces and configuration paths.

The combined binary binds to loopback by default and validates its listen
addresses. Scripted fixture mode is for local evaluation. A hosted deployment
places the service behind its configured edge and authentication controls;
sharing the same binary does not make the local demo configuration production
ready. Review provider credentials, enrollment/authentication, database/HMAC
keys, native-signup settings, capture/retention, and edge TLS explicitly.

## Route ownership

| Route | `cmd/aifw` | `cmd/aifw-demo` |
| --- | --- | --- |
| `/healthz`, `/readyz` | Health/readiness | Health/readiness |
| `POST /v1/chat/completions` | Authenticated inference | Uses its internal firewall runtime for configured application/demo flows |
| `/.well-known/aifw-jwks/{tenant}` | Scope-token public verification keys | Do not infer an identical public API from the standalone daemon |
| `/`, `/get-started`, `/downloads/*` | Not mounted | Public site and qualified download routing |
| `/demo`, `/workspace` | Not mounted | Scripted workspace; `/workspace` is a compatibility redirect |
| `/app`, `/admin` | Not mounted | Application/admin UI with its applicable auth guards |
| `/api/dashboard/*` | Conditional operator-authenticated, tenant-scoped audit/report/GDPR APIs | Control-plane/dashboard API |
| `/api/setup/*` | Conditional operator-authenticated, tenant-scoped setup API | Configured setup flows |
| `/api/auth/*`, `/api/org/*`, `/api/client/*`, `/v1/sensor/*` | Not mounted | Control-plane authentication, enrollment, fleet, policy, and sensor APIs |
| `/api/admin/*` | Not mounted | Protected control-plane administration APIs |
| `/api/run`, `/api/employees`, `/api/scenarios`, `/api/role/*` | Not mounted | Synthetic demonstration flows |
| `/dashboard`, `/setup` legacy static packages | Not mounted | Not mounted |

Exact methods and guards are defined in the route registrations and their tests;
this table groups responsibilities rather than documenting every endpoint.
Database/audit and setup APIs in the standalone daemon fail closed at startup
when enabled without operator credentials. The `web/dashboard` and `web/setup`
prototype packages are not imported by either runtime command.

## Audit metadata and Activity content

Standalone gateway audit pseudonyms use per-tenant salts. Identity and source
IP HMACs use distinct field labels; request paths requiring audit fail closed
when their salt is absent, invalid, or shredded. Records are hash-chained and
can be checked with the audit verifier; daily Merkle roots are separate integrity
metadata. This is tamper-evidence within the implemented model, not external
anchoring, a WORM store, or proof against a privileged database administrator.

Destroying a salt prevents recomputing those pseudonyms with that salt. It does
not delete every related field, captured conversation, export, or backup, and it
is not by itself a regulatory erasure determination.

The combined control plane has a separate Activity-content path. Incoming
prompt/response retention is enabled by default unless
`AIFW_DEMO_CAPTURE_CONTENT=0`. Disabling future retention does not erase already
stored data or disable local endpoint inspection. Some request/response bodies
may be absent because capture was unsupported, disabled, or never received.

Database-backed combined-runtime audit requires one stable 32-byte HMAC key via
`AIFW_DEMO_AUDIT_HMAC_KEY` or `AIFW_DEMO_AUDIT_HMAC_KEY_FILE`; startup rejects
missing/invalid keys. This is distinct from the standalone per-tenant salt model.
Synthetic seed data and fixture credentials are public demonstration material.

A device-authenticated usage report is still endpoint-reported evidence. Preserve
that distinction between Events/audit and Activity; do not relabel reported blocks
as independently verified central enforcement or expect every view's totals to
match. Local retained history is bounded metadata continuity, not a durable full
conversation archive.

## Implementation references

- `cmd/aifw/wire.go`, `cmd/aifw/operator_auth.go`, `internal/proxy/server.go`
- `cmd/aifw-demo/routes_test.go`, `cmd/aifw-demo/fleet.go`
- `internal/proxy/audit_hmac_test.go`, `internal/audit/verifier_test.go`
- `internal/dashboard/gdpr_test.go`, `cmd/aifw-demo/audit_seed_test.go`

See [Security](../SECURITY.md) for private reporting and
[Releases](releases.md) for publication authority and exact-artifact verification.
