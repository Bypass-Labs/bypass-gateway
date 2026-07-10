# Operational Model

This document records the current route ownership, exposure boundaries, and
audit privacy guarantees for the gateway, demo, and local client surfaces.

## Demo And Public Exposure

`cmd/aifw-demo` is a sales/demo binary, not a public production service.

- Default bind is `127.0.0.1:8081`; keep demo deployments on localhost or behind
  an authenticated internal tunnel.
- Do not bind the demo to `0.0.0.0` on an untrusted network. The demo seeds
  deterministic Meridian data, demo auth material, relaxed demo flows, and
  UI surfaces intended for evaluation.
- Demo admin APIs are protected by the demo admin bearer guard, but the data and
  credentials remain demo-grade. Treat them as sample material only.
- Demo client enrollment, token, fleet, dashboard, setup, and admin routes share
  one process to make demos easy. That is intentionally different from a
  hardened production topology.
- Production `cmd/aifw` protects dashboard/setup APIs with operator auth when
  those routes are enabled. Enabling dashboard, GDPR, or setup APIs without an
  operator token is fail-closed; legacy static UI packages are not mounted.

## Route Ownership

| Route | Owner | Production `cmd/aifw` | Demo `cmd/aifw-demo` | Notes |
| --- | --- | --- | --- | --- |
| `/healthz` | Demo server | Not used by daemon | Public health JSON | CI/demo readiness probe. |
| `/` | Demo marketing | Not mounted | Public marketing page | Must stay separate from workspace. |
| `/demo` | Workspace shell | Not mounted | Canonical workspace | Main demo app. |
| `/workspace` | Workspace compatibility | Not mounted | Redirects to `/demo` preserving query | Legacy route only. |
| `/app` | Demo admin/dashboard shell | Not mounted | Demo app shell | Used by `/admin` redirect and drawers. |
| `/admin` | Demo admin UI redirect | Not mounted | Redirects to roles view | Admin API calls require demo admin bearer. |
| `/dashboard`, `/dashboard/` | Legacy static dashboard prototype | Not mounted | Not mounted | `web/dashboard` remains source-only; the canonical demo UI is `/app`. |
| `/setup`, `/setup/` | Legacy static setup prototype | Not mounted | Not mounted | `web/setup` remains source-only; setup functionality is API-backed and surfaced by canonical clients. |
| `/api/dashboard/*` | `internal/dashboard` | Operator-auth protected and tenant-scoped | Demo dashboard API | Includes stats, decisions, feed, reports, export/distill, GDPR. |
| `/api/setup/*` | `internal/setup` | Operator-auth protected, tenant-scoped, rate-limited | Demo setup API when configured | `/api/setup/status` reports whether apply is supported. |
| `/api/admin/*` | Demo admin | Not mounted | Demo-only admin API | Bearer token required. |
| `/api/run` | Demo scenario runner | Not mounted | Demo-only prompt/scenario execution | Drives workspace employee console. |
| `/api/employees`, `/api/scenarios`, `/api/role/*` | Demo fixtures | Not mounted | Demo-only fixture APIs | Canonical e2e source for current demo data. |
| `/api/client/*` | Client/fleet APIs | Daemon API where configured | Demo org/fleet simulation | Used by browser/endpoint clients. |
| `/v1/*` | Gateway proxy | Production LLM-compatible API | Demo routes through internal firewall runtime | End-user traffic surface. |

Tests that define this contract:

- `cmd/aifw-demo/routes_test.go`
- `cmd/aifw/operator_auth_test.go`
- `cmd/aifw-demo/webdemo/test/workspace.spec.ts`
- `cmd/aifw-demo/webdemo/test/presentation.spec.ts`

`web/dashboard` and `web/setup` each contain a standalone `go:embed` package,
but neither package is imported by `cmd/aifw` or `cmd/aifw-demo`; `go list -deps`
confirms they are absent from both runtime binaries. `demo-ui/sentrygate-site` is
an untracked local prototype with simulated connectors and unsupported product
claims. It is ignored by Git and Docker and has no route, build, package, or
deployment reference.

## Audit Privacy

Audit records are designed to support compliance reporting without storing raw
principal identifiers in the audit table.

- Production request audit uses per-tenant 32-byte salts from `tenant_salts`.
- `identity_hmac` is `HMAC-SHA256(tenant_salt, "identity" || 0x00 || sub)`.
- `source_ip_hmac` is `HMAC-SHA256(tenant_salt, "source_ip" || 0x00 || ip)`.
- The field label and zero separator are deliberate domain separation, so the
  same input cannot collide across audit fields.
- If a tenant salt is missing, invalid, or shredded, production audit writes
  fail closed for request paths that require audit.
- GDPR erasure destroys the tenant salt and writes an erasure certificate; old
  records remain for aggregate/integrity evidence, but identity/source-IP HMACs
  can no longer be recomputed for that tenant.
- Record integrity is separate from privacy: each record hash is
  `SHA-256(prev_hash || canonical_record_json)`, and daily Merkle roots hash
  pairs with SHA-256.
- API key storage uses raw SHA-256 of the API key secret. Setup export cannot
  compute that hash because it never collects raw API key material, so exported
  tenant YAML intentionally contains a replacement placeholder and warning.
- Synthetic demo seed data remains deterministic for repeatable dashboards.
  Live database-backed demo records require exactly one stable 32-byte key via
  `AIFW_DEMO_AUDIT_HMAC_KEY` or `AIFW_DEMO_AUDIT_HMAC_KEY_FILE`; startup fails
  if it is missing or invalid. Do not treat demo key management as the
  production per-tenant salt model.

Tests that define this contract:

- `internal/proxy/audit_hmac_test.go`
- `internal/audit/record_test.go`
- `internal/audit/verifier_test.go`
- `internal/audit/merkle_test.go`
- `internal/dashboard/gdpr_test.go`
- `cmd/aifw-demo/audit_seed_test.go`
