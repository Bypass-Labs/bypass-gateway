# Presentation Readiness Review - 2026-07-09

Last fully verified: 2026-07-10.

## Decision

The current working tree is ready for a deterministic, scripted local product
presentation. External presentation and repository sharing are not ready: first
revoke/rotate the GitHub, provider and database credentials found in ignored
local environment files or historical test fallbacks, revoke the exposed
historical provider credential, and rewrite Git history. Ignored files are
excluded from release inputs and the shareable source set is redacted, but
credentials remain reachable in history.

This review covers the first-party Go services, demo UI, control plane, WCF
desktop client, Chrome extension, database migrations, compliance output,
CI/release/deploy workflows, and the canonical desktop/mobile browser flows.

## Feature Matrix

| Surface | Presentation state | Evidence / boundary |
|---|---|---|
| Marketing pages and internal links | Verified | Desktop/mobile overflow, broken-link, structure, console and response checks; claims distinguish implemented, evaluation, illustrative and roadmap behavior |
| Scripted demo workspace | Verified | 90 catalog scenarios exercised by Go contract tests; lenses, playback, reset, language and drawers exercised in Chromium |
| Live model mode | Supported when configured | Scripted-only mode makes rehearsal independent of paid/remote providers; UI no longer claims a live model while scripted |
| Built-in login | Verified | Bad and valid credentials, rate limits, safe `return_to`, protected `/app` |
| Firebase login | Optional | Lazy-loaded only when complete Firebase config exists; live IdP flow requires external credentials |
| Entra onboarding | Implemented | Token validation and tenant binding are enforced; live Microsoft flow requires external credentials |
| Okta, Google and generic SAML onboarding | Disabled | Shown as unavailable instead of claiming completion |
| Tenant-wide enforcement mode | Verified mutation | Uses the authenticated admin API and reports API failures |
| Managed detector rules | Read-only | No fake per-detector toggle or promotion actions |
| Custom dashboard rules | Browser-local draft | Explicitly labelled not enforced; persists locally for presentation continuity |
| Interaction evidence | Verified read-only | Role-level counts come from audit records; export is explicitly audit metadata, not model training data |
| Model distillation | Unavailable | Simulated training, metrics and deployment state removed; mutation endpoint returns `501 Not Implemented` |
| Event false-positive disposition | Unavailable | Read-only drawer; fake success actions removed |
| Per-app sanction/block actions | Unavailable | Presentation records are read-only; fake mutations removed |
| Demo session reset | Verified mutation | Clears only escalation state for the requesting browser session; invalid, cross-tenant and failed resets never report success |
| Roles and policy bundles | Verified | Authenticated, tenant-scoped admin/client APIs; device role updates are tenant scoped |
| Compliance views/reports | Verified | Status derives from matching audit evidence; JSON, PDF and OSCAL mappings are validated |
| Audit chain and live feed | Verified | Per-tenant HMACs, cross-process chain serialization, indexed leaf lookup, persisted-only SSE publication; startup verifies immutable links and fails closed instead of rehashing mismatches |
| Demo startup and readiness | Verified | Loopback-only listeners; strict private environment loading; migrations, schema compatibility and migration hashes fail closed; `/readyz` probes the UI, deterministic model, firewall, configured database and compliance handlers |
| Production chat proxy | Verified | Auth, policy, detection, tool authorization, output quarantine, request/response caps and audited error/stream paths |
| Setup conversations | Verified boundary | Every start/message/config/validate/export/apply operation re-authorizes the bound tenant |
| WCF desktop proxy | Verified in code | Request cap, full response relay, bounded capture, PAC routing, CSRF-safe setup, serialized refresh/config access; provider traffic stays endpoint-side while policy and authenticated telemetry are coordinated centrally |
| Chrome extension | Verified in code | Stable device enrollment, authenticated bundle/usage calls, one refresh retry, origin/nonce validation and body variants |
| Local WCF service manager | Verified in code | Setup requires non-echoed admin credentials; private atomic config/unit files, deterministic environment, OS-state-aware start/restart/status, and dependency-aware readiness confirmation; native launchctl execution remains external |
| Legacy UI prototypes | Excluded | `demo-ui/sentrygate-site`, `web/dashboard`, and `web/setup` are not imported, routed, packaged, or deployed; canonical surfaces are under `cmd/aifw-demo/webdemo` |
| CI, release and deploy | Verified configuration | Immutable action/image pins, current-tree secret scan, race/vet/static/vulnerability/lint/build gates, full presentation browser tests, tag-only publication and deploy rollback |

## API Trust Matrix

| API class | Access rule |
|---|---|
| Public site, health and scripted scenario reads | Public by design; methods and body sizes are bounded |
| Public Meridian dashboard demo reads | Exact GET-only allowlist; all other dashboard operations require control-plane auth |
| Login and password reset | Public, rate limited, generic failures, bounded bodies |
| Org lookup and provisioning | Verified login identity; email must match token; provisioning is create-only |
| Admin, setup, reports and GDPR | Bearer role plus tenant authorization from query, body, path or conversation binding |
| Client enrollment | High-entropy org enrollment credential plus stable device ID; issues only an opaque `device` subject and minimal role |
| Human client token exchange | Verified IdP/gateway token; human email and roles come only from signed claims |
| Refresh | One-time rotation; 256-bit tokens are stored only as SHA-256 digests |
| Sensor bundle, events, policy and usage | Tenant bearer token; device and tenant inputs are checked |
| LLM upstreams | Explicit host allowlist, DNS/private-address guard, redirect refusal and HTTPS outside explicit development mode |

## Verification Evidence

- `go test -short -count=1 -race ./...`
- `go vet ./...`
- Full `staticcheck ./...`
- All six architecture/security lint scripts
- Windows amd64, macOS amd64/arm64, Linux amd64/arm64 WCF builds
- Linux production gateway and demo builds
- Web unit suite: 74 passed
- Extension tests: 13 passed; TypeScript and production bundle passed
- Root and extension npm audits: 0 vulnerabilities
- `govulncheck ./...`: 0 called or imported-package vulnerabilities; 15
  module-level advisories are on code paths the project does not call
- Final presentation Playwright suite: 69 passed through both maintained and
  compatibility npm entry points; CI/release now run that same complete suite.
  Five visual snapshots were stable on an immediate focused rerun. Coverage
  includes public pages, login,
  every app navigation view, demo controls, viewport matrix, headers,
  console/network failures and screenshots
- PostgreSQL integration suites passed under race detection against a fresh
  disposable database. Presentation startup reached schema version 28, seeded
  30 days of synthetic audit evidence, and verified the immutable chain before
  `/readyz` reported success.
- GitHub workflow YAML and expressions validated with actionlint
- `./scripts/scan-release-secrets.sh` passed for Git's tracked and non-ignored
  shareable-source set with narrow synthetic-fixture allowlists; ignored local
  environment files and worktrees are not release inputs. The `--history` gate
  still blocks with three findings across 357 commits, requiring credential
  revocation and history rewrite.

## Rehearsal

Use a dedicated presentation database and credentials. Scripted-only mode avoids
network/provider variance while retaining the real policy, detection, tools,
audit and dashboard paths. Any discovered `.env.demo` must be a regular `0400`
or `0600` file; malformed, duplicate or oversized configuration fails startup.

```bash
PATH="/home/walter/.local/go/bin:$PATH" \
AIFW_DEMO_IGNORE_ENV_FILE=1 \
AIFW_DEMO_SCRIPTED_ONLY=1 \
AIFW_DEMO_DATABASE_URL="$PRESENTATION_DATABASE_URL" \
AIFW_DEMO_AUDIT_HMAC_KEY="$PRESENTATION_AUDIT_HMAC_KEY" \
DEMO_ADMIN_EMAIL="$PRESENTATION_ADMIN_EMAIL" \
DEMO_ADMIN_PASSWORD="$PRESENTATION_ADMIN_PASSWORD" \
go run ./cmd/aifw-demo -addr 127.0.0.1:8081 -configs configs/demo
```

Recommended flow: `/` simulator, `/demo` security/compliance/engineering lenses,
then `/login?return_to=/app` and the authenticated overview, events, rules,
roles, devices, interaction evidence, activity, compliance and playground views.
Gate rehearsal and service startup on `/readyz`; `/healthz` is liveness only.

## Remaining External Work

1. Revoke/rotate the GitHub PAT and provider credentials detected in ignored
   local environment files, plus the database credential removed from historical
   integration-test fallbacks, before any external presentation or repository
   sharing. Ignored files are excluded from releases, but their credentials must
   be treated as compromised. Revoke the OpenAI-shaped credential removed from
   the canonical UI and prototype copy, then rewrite history. Credentials remain
   reachable in history even though the shareable current tree is redacted.
2. Exercise WinINET/PAC/MSI behavior on Windows and authenticated root-broker/
   SystemConfiguration PAC behavior on macOS. Cross-compilation and
   platform-independent tests cannot prove OS policy behavior.
3. Sign the Windows installer and sign/notarize the macOS release artifacts.
   The public update manifest is currently absent because no tag has been
   published. Do not publish a tag until signing is complete; untagged main
   builds no longer overwrite `/latest` artifacts, and tagged publication is
   disabled unless both `RELEASE_PUBLISH_ENABLED=true` and Windows signing are
   enabled deliberately.
4. Exercise live Entra/Firebase/provider flows with presentation-owned accounts.
5. Install the unpacked extension in a clean Chrome profile and perform a manual
   end-to-end capture/bundle/refresh check.
6. Per-device and refresh-family revocation are implemented. Add rotation or
   revocation for the shared enrollment App ID, or replace it with one-time
   enrollment grants, before treating the demo provisioning model as a general
   production device-management plane.
7. A prolonged audit-database outage now backpressures and reports shutdown loss,
   but a disk-backed spool is still required for durability across process/host failure.
8. BYOM training, evaluation and deployment require a separate governed data and
   infrastructure project; the current product records audit metadata only.
9. Replace the extension's broad `https://*/*` gateway host grant with optional,
   per-tenant origin permission before Chrome Web Store distribution.
10. Add a daemon database-URL environment/file override before calling the
    Compose Postgres setup one-secret automation; the documented local topology
    currently requires the same URL-safe password in `.env` and `daemon.yaml`.
11. Resolve the public-demo exposure contract before internet deployment. The
    checked-in nginx demo site is open by design, while the operational guidance
    requires localhost or an authenticated internal edge; Cloudflare Access and
    rate/spend policy are external and not proven by this repository.
12. Replace the Azure signing service-principal secret with GitHub OIDC workload
    identity before treating the release workflow as a long-term production
    signing pipeline. The current helper stores the secret without printing it,
    but it remains a rotatable long-lived credential.

These are explicit presentation or production boundaries. Unsupported UI actions
are disabled, absent or labelled local/read-only rather than simulated as success.
