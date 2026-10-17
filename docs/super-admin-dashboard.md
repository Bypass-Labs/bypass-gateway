# Bypass Gateway super-admin tenant operations dashboard

The super-admin console is a separate authority plane for operators who need a
cross-tenant portfolio view. It is implemented by `cmd/aifw-demo` and is
available at `/super-admin`; it is not part of the `cmd/aifw` daemon or the
standalone Compose examples.

The console covers dynamic organizations in `demo.org_registry`. It does not
grant authority over the built-in Meridian presentation tenant, reserved
unassigned identities, or personal workspaces.

## Configure and run locally

The console is disabled when no `AIFW_SUPER_ADMIN_*` setting is present. Setting
any super-admin option expresses configuration intent: the process refuses to
start unless email, bcrypt hash, and session secret are all valid.

Generate a unique password, a bcrypt hash at cost 12 or higher, and a 32-byte
session secret:

```sh
htpasswd -bnBC 12 superadmin 'replace-with-a-strong-unique-password' | cut -d: -f2
openssl rand -hex 32
```

Set these values in the process environment or the private mode-0600
`.env.demo` used by `cmd/aifw-demo`:

```dotenv
AIFW_SUPER_ADMIN_EMAIL=platform-owner@example.com
AIFW_SUPER_ADMIN_PASSWORD_BCRYPT=$2y$12$replace_with_generated_hash
AIFW_SUPER_ADMIN_SESSION_SECRET=
AIFW_SUPER_ADMIN_ALLOW_INSECURE_LOOPBACK=1
AIFW_SUPER_ADMIN_RECOVERY_DAYS=30
```

Fill `AIFW_SUPER_ADMIN_SESSION_SECRET` with the `openssl rand -hex 32` output;
the blank value above is intentional so secret scanners and copied examples do
not normalize a fake credential.

`AIFW_SUPER_ADMIN_ALLOW_INSECURE_LOOPBACK=1` is only for local development. It
is rejected unless the listener binds exclusively to loopback, and every
request must also originate from loopback with a loopback Host. For a shared
environment, leave it disabled and serve the console through TLS. A loopback
reverse proxy may signal TLS with `X-Forwarded-Proto: https`; untrusted peers
cannot make that header authoritative.

This branch also creates an ignored mode-0600 `.env.super-admin.local` bootstrap
file. Source it for local development; never copy it into source control,
support tickets, screenshots, or shared shell history:

```sh
set -a
source .env.super-admin.local
set +a
go run ./cmd/aifw-demo -addr 127.0.0.1:8081 -configs configs/demo
```

Open `http://127.0.0.1:8081/super-admin`. The page and every super-admin API
response use `Cache-Control: no-store`.

The ignored bootstrap includes `AIFW_DEMO_SCRIPTED_ONLY=1`, so this local command
does not require provider or judge keys. If you do not use that bootstrap, set
scripted-only mode yourself or first load the normal complete `.env.demo`.

### Hosted production and CI smoke

The hosted deployment merges its super-admin settings into the existing private
`.env.demo` without replacing unrelated runtime credentials. Configure these
encrypted GitHub Actions repository secrets together:

- `PROD_SUPER_ADMIN_EMAIL`
- `PROD_SUPER_ADMIN_PASSWORD_BCRYPT`
- `PROD_SUPER_ADMIN_SESSION_SECRET`
- `PROD_SUPER_ADMIN_PASSWORD`

The deploy job receives the email, bcrypt hash, and independent session secret.
It never receives the plaintext password. Deployment validates that the
complete email/hash/session-secret trio is present and well-formed before
rewriting `.env.demo`, requires the trio again during the atomic merge, and
stops before restart if either check fails.

The `Super-admin production smoke` workflow receives the email and plaintext
password only on its verification step. Its two required matrix entries target
exactly `https://gateway.bypasslabs.ai` (canonical) and
`https://gateway.webcook.app` (existing-client compatibility). Each independently
performs login, session, overview, logout, and post-logout revocation checks.
Failures on either origin fail qualification; one does not cancel the other.

The smoke client rejects every other target, including HTTP, extra paths,
ports, user information, queries, fragments, and lookalike hostnames, before
handling credentials. It never follows redirects. It does not call tenant
lifecycle endpoints or upload response bodies. The new hostname must finish
its [DNS, TLS, and authentication rollout](bypass-rebrand.md) before these
production checks can pass; local contract tests do not prove live readiness.

The smoke runs only after a successful `Deploy demo` workflow for `main`; it has
no manual or pull-request trigger. The default-branch workflow validates the
deploy run's exact 40-character commit, checks out that commit, proves it is on
`origin/main`, and then executes the smoke client from that exact deployed
revision. If the repository later supports a protected, approval-gated
production environment, the plaintext smoke credential can move there without
changing the runtime credential split.

## Durable lifecycle prerequisite

Portfolio reads work with either the in-memory demo stores or PostgreSQL.
Schedule-delete and restore deliberately fail closed unless organization,
refresh-token, fleet-device, invitation, and audit stores share the same
PostgreSQL transaction and the deployment has a 32-byte audit HMAC key:

```dotenv
AIFW_DEMO_DATABASE_URL=postgres://user:password@127.0.0.1:5432/aifw_demo?sslmode=disable
AIFW_DEMO_AUDIT_HMAC_KEY=replace_with_a_separate_64_hex_character_key
```

Migration 41 must be applied before enabling lifecycle operations. Normal
`cmd/aifw-demo` startup applies known migrations.

## Authentication and session boundary

- The super-admin credential is environment-configured and separate from every
  tenant administrator, Firebase identity, native account, and gateway JWT.
- The password is stored only as bcrypt. Login failures are generic and limited
  to five attempts per source IP per minute. Lifecycle reauthentication is also
  limited to five attempts per source IP and super-admin session per minute.
  Rate-limit key storage is bounded and expired keys are pruned.
- The browser receives an encrypted, opaque, `HttpOnly`, `SameSite=Strict`
  cookie. HTTPS sessions use a `Secure` `__Host-` cookie. JavaScript never
  receives the session token.
- Mutations require a same-origin Origin or Referer and the session-bound CSRF
  token. Lifecycle mutations also require the current operator password.
- Sessions expire after 30 minutes and rotate after 10 minutes. They are
  intentionally tied to one process boot, so a restart invalidates them.
  Revocation and rotation state is process-local; sticky routing is required if
  multiple replicas expose this console.
- The page has a per-response nonce CSP with scripts disabled by default and
  cannot be framed. Login passwords, lifecycle reauthentication values, reasons,
  confirmations, and one-time restored App IDs are cleared from the DOM when
  their flow closes or the session expires.
- A failed logout remains visible as a failure. The UI does not claim that the
  session was revoked unless the server confirms logout or reports that the
  session was already unauthorized.

## Portfolio and funnel semantics

The summary strip is always the global, unfiltered dynamic-tenant portfolio.
The worklist reports its separate matching count so a local search or stage
filter cannot be mistaken for a recomputed global total.

The activation cohort is active dynamic tenants only; recovery-queue tenants
are excluded. Every funnel step and tenant evidence record includes that cohort
denominator.

- **Provisioned:** a dynamic organization registry record exists.
- **Enrolled:** at least one retained device enrollment record exists.
- **Policy:** a tenant policy head is configured.
- **First activity:** at least one retained Fleet Activity event exists.
- **Recent:** the last retained Fleet Activity event is no more than 30 days
  old.

Tenant detail exposes created, first-enrolled, policy-configured (when durable
timestamp evidence exists), first-activity, and last-activity timestamps.
Device heartbeat is shown separately and never makes stale AI activity look
recent. A tenant cannot be healthy without a configured policy.

Device and platform measures are labeled explicitly:

- `device_count` and `historical_platforms` include retained revoked enrollment
  records.
- `active_device_count` and `active_platforms` include only rows whose
  `revoked_at` is null.
- Activity and cost use the newest 1,000 retained durable Fleet Activity events
  per tenant. This is a retained-history view, not a lifetime total.

Blank activity sources are normalized to `unknown`.

## Cost estimates

Cost is an estimate over retained authenticated client telemetry. It is not a
provider invoice. Exact provider plus exact model is the only pricing match;
unknown combinations are never guessed.

Every tenant includes a provider/model breakdown with input/output tokens,
priced and unpriced tokens, estimate, and exact-price coverage. Portfolio and
tenant totals report one of:

- `complete`: every observed token has an exact catalog entry;
- `partial`: an estimate is available for only part of the observed usage;
- `unpriced`: observed usage exists, but no defensible estimate is available.

All-unpriced usage is displayed as unpriced, never as a zero-dollar estimate.
The built-in catalog records its version, effective date, assumptions, and
official source URLs:

- <https://platform.claude.com/docs/en/about-claude/pricing>
- <https://developers.openai.com/api/docs/models>

Override the entire catalog with `AIFW_SUPER_ADMIN_PRICING_JSON`. An override
must provide a version, `YYYY-MM-DD` effective date, assumptions, sources, and
unique non-negative exact provider/model entries. Invalid or partial JSON fails
startup.

## Schedule-delete and restore

Only a dynamic tenant can be selected. The operator must select a current
revision, type the exact tenant ID, provide an 8–500 character reason, and
reauthenticate.

Schedule-delete is one serializable PostgreSQL transaction:

1. lock the exact tenant revision;
2. rotate its App ID to an internal tombstone;
3. move it to `deletion_pending`, advance the lifecycle revision, and set
   `recovery_expires_at`;
4. advance the session cutoff to the next JWT whole second;
5. revoke all refresh tokens, enrolled device credentials, and unconsumed
   invitations;
6. clear only exact tenant budget-counter prefixes;
7. append `super_admin.tenant_schedule_delete` to the admin audit chain; and
8. commit, then evict the local tenant and role caches.

Access is revoked immediately. The configured 1–90 day recovery window is only
a restore deadline. Nothing is automatically purged when it expires.

Restore before `recovery_expires_at` is also revision-checked, audited, and
transactional. It creates a fresh App ID, advances the session cutoff again,
and rehydrates local runtime caches. The App ID is returned and displayed once.
Old App IDs, sessions, refresh tokens, invitations, and device credentials
remain dead; administrators must sign in again and endpoints must re-enroll.
An expired restore returns HTTP 410 and leaves the tombstone and revocations
unchanged.

The reason is retained in organization state and immutable admin audit evidence.
Do not enter credentials, secrets, health information, or unnecessary personal
data in that field.

Permanent purge is intentionally unsupported and returns HTTP 501 with blockers.
The feature does not claim GDPR erasure: immutable policy/admin audit evidence,
deployment-wide audit pseudonyms, external endpoint state, and non-durable
cross-replica cache invalidation need a separate reviewed erasure architecture.

## API surface

| Method | Route | Purpose |
| --- | --- | --- |
| `POST` | `/api/super-admin/login` | Create the isolated operator session |
| `GET` | `/api/super-admin/session` | Check or rotate the session |
| `POST` | `/api/super-admin/logout` | Revoke the current session |
| `GET` | `/api/super-admin/overview` | Global summary, funnel, worklist, recovery queue |
| `GET` | `/api/super-admin/tenants/{tenant_id}` | One tenant’s evidence and cost detail |
| `POST` | `/api/super-admin/tenants/{tenant_id}/lifecycle/schedule-delete` | Revoke access and open recovery |
| `POST` | `/api/super-admin/tenants/{tenant_id}/lifecycle/restore` | Restore before the deadline |
| `POST` | `/api/super-admin/tenants/{tenant_id}/lifecycle/purge` | Explicit unsupported capability response |

Overview accepts `q`, `stage`, and `state` query filters. Global summary and
funnel values remain global; `filtered_tenant_count` describes the returned
worklist.
