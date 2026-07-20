# Policy Lifecycle and Onboarding

This guide describes the demo/control-plane tenant policy model through the
current embedded schema version, migration 39: migration 33 introduced the
policy model, migration 34 added the AI-instruction-retention audit action,
migration 35 added hash-chained gateway rule outcomes, and migration 36 added
durable demo role-budget counters. Migration 37 permits the
`policy.rule_bulk_publish` action in immutable policy and audit history, so
dashboard publication of staged managed-rule changes is durable. Migration 38
stores the version established by validated schema-one enrollment in
`fleet_devices.enrollment_version`, separately from the telemetry-reported
display version. It is the operator and presentation reference for application
access, rule publication, runtime enforcement, evidence, and organization
onboarding. Migration 39 stores per-tenant device routing modes and exclusions
durably so dashboard and client-sync requests agree across gateway replicas.

It does not broaden the `cmd/aifw` public API or scaling contract. The core
daemon currently exposes only chat completions and uses process-local runtime
state even when PostgreSQL is configured. Migration 36's
`demo.gateway_budget_counters` table is consumed by the database-backed demo
path, not by the core daemon's memory-backed budget store.

## Application access

One mutually exclusive mode is active per tenant:

| Mode | Listed service | Unlisted service | Enforcement |
|---|---|---|---|
| Allowlist | An explicit `allow` intent is allowed | Blocked | Enforced |
| Denylist | An explicit `block` intent is blocked | Allowed | Enforced |
| Monitor-only | `allow` and `block` intents are saved as prepared changes | Monitored | Never blocks solely because of application policy |

Applications and Policies read the same authoritative policy head, backed by
immutable policy versions. A change is a two-step operation: preview the exact
candidate and inventory impact, then publish that preview with its hash,
expected revision, and an idempotency key.
Catalog or policy drift invalidates the preview. Switching from Monitor-only
clears prepared intents that are incompatible with the selected enforcement
mode and lists those removals in the confirmation.

Application identity domains and runtime dependency domains have different
signed semantics. A primary domain or alias carries the application's normal
Allowlist or Denylist intent. A dependency is allowed and attributed to its
application only when that application has an explicit Allowlist `allow`;
dependencies are ignored by Denylist matching and therefore retain the
unlisted default-allow behavior. Each signed dependency declares a closed set
of browser resource capabilities, such as navigation, script, XHR, or WebSocket.
The built-in ChatGPT dependency catalog uses only OpenAI-owned API,
authentication, static-content, and file-content domains from OpenAI's
published network recommendations. Shared payment, analytics, support,
identity-provider, and CDN domains are deliberately excluded.

## Rule lifecycle

Rules use separate configured and effective actions. Supported configured
actions are `Monitor` and `Block`; a tenant override can change any active
rule's effective action without erasing its configured action. A managed
pack's `fail_closed` marker seeds the secure default (`Block`) but is not a
tenant-control lock: an administrator can explicitly publish `Monitor`,
`Disabled`, a role exclusion, or a tenant-wide override.

Custom rule states are `Draft`, `Pending approval`, `Active`, `Disabled`, and
`Archived`. Activation, approval, disabling, archiving, managed-rule changes,
bulk activation/deactivation, overrides, and rollback require an impact preview
bound to the current revision and application catalog. Block wins when Block
and Monitor have equal priority; otherwise the highest-priority matching rule
decides.

Every publication creates a new immutable tenant policy version. Editing an
Active rule is an atomic replacement: the previous version remains enforced
unless the validated replacement publishes successfully. High-impact rules use
the approval path. AI-authored rules also require explicit human review after
their last edit.

Bulk Activate and Disable are available only when every selected rule supports
the same transition. A bulk publication accepts at most 100 rules. AI-authored
and approval-required Drafts remain individual review operations so bulk action
cannot bypass human review or approval.

## Runtime enforcement

The same application and rule model is distributed to all enforcement paths:

- The Windows, macOS, and Linux desktop clients receive a schema-v2 policy
  bundle. They verify the bundle hash, complete managed pack, assigned role,
  applications, active custom rules, and every rule priority before atomically
  replacing the last verified bundle. Runtime matches use the same priority
  resolution as the browser and gateway while retaining all per-rule evidence.
  Allowlist routes all HTTP(S) destinations through enforcement, with explicit
  gateway and local-control exceptions so the client can recover and
  resynchronize.
  Priority ordering and full administrator control are exposed only to clients
  that request the versioned `rule_priority_admin_v1` capability. Without that
  capability, trusted enrollment provenance selects a frozen compatibility
  contract: exact v1.0.15 through v1.0.17 clients (and pre-migration rows with
  no trusted version) receive the current managed pack with their historical
  `fail_open` and `traffic_modes` fields but no priorities or traffic
  exclusions. Exact v1.0.14 and nonempty unknown versions receive the strict
  v1.0.14 shape and historical fail-closed safety locks, including managed-pack
  fingerprint `29dd6b3a2cabd3bb`. Telemetry-reported versions never select the
  profile.
- The browser sensor receives a signed bundle, registers only tenant inventory
  origins for content inspection, and applies dynamic request rules. Allowlist
  additionally requires broad HTTP(S) host coverage and installs a default block
  with higher-priority allows for explicit services and control-plane origins.
  A signed dependency target receives a narrower higher-priority allowance only
  for its declared resource types and only when initiated by the explicitly
  allowed application's primary, alias, or signed dependency chain. This
  supports authentication redirects and required script, XHR, and WebSocket
  traffic without making the dependency independently navigable. Direct user
  navigation, unrelated initiators, undeclared resource types, and unlisted
  third-party dependencies remain blocked.
  Unenrollment removes extension-owned permissions and enforcement state.
- The demo `/api/run` path evaluates the tenant lifecycle policy before every
  upstream call, returns the application decision and per-rule outcomes, and
  writes each outcome's rule version, configured action, effective action,
  result, and override state into the hash-chained audit record.

Application blocks and Rule Block outcomes stop the request before upstream.
Monitor outcomes allow the request and emit evidence. Existing role, topic, DLP,
normalization-failure, unknown-detector, and session-escalation safety decisions
retain their denial precedence; known managed detectors follow the published
tenant lifecycle and action controls.

## Versions and evidence

`policy_version` identifies the immutable tenant configuration. `bundle_version`
identifies the complete runtime bundle, including role policy, application
inventory, managed pack, and tenant rules. Desktop bundle IDs use `pb_`; signed
browser bundle IDs use `sb_`. Gateway-evaluated `/api/run` evidence has no
client bundle; it exposes the detector `catalog_version` separately so the
dashboard never presents a catalog revision as a deployed client bundle.

Authenticated clients report configured action, effective action, override
state, rule version, policy version, and bundle version. Each report includes a
gateway-signed, device-bound proof of the exact bundle tuple. The gateway
verifies that proof and the referenced immutable policy metadata before
persisting evidence. Match truth remains explicitly client-reported; raw prompt
content is not required. Policy heads, history, and evidence reject unauthorized
delete, truncate, or mutation operations at the database layer.

Managed-rule counts cover unique structured outcomes recorded in the last 30
days. They deduplicate by evidence source, request ID, and rule ID, combine
hash-chained gateway outcomes with verified enrolled-client evidence, and do
not count detector-only flags. A successful durable query reports a real zero;
an unavailable durable store reports no count. Related-evidence navigation
uses the same durable sources, deduplication key, and 30-day window. The focused
view contains policy metadata only, not raw prompts, responses, or usernames.

View-only policy users can inspect effective application and rule state,
managed-rule behavior, versions, and history. Selection and publication controls
remain disabled. When managed-rule telemetry exposes related evidence, the
dashboard opens the durable Rule evidence view with the stable rule ID as an
exact server-side filter.

## AI-assisted authoring

Create with AI produces supported structured Draft rules only. In a configured
live, OpenAI-compatible, or custom mode, it uses the selected production
upstream; scripted presentation and CI use the deterministic constrained
authoring path. Remote output must be strict JSON and is rebuilt and validated
server-side against known applications, roles, data types, exceptions, and
Monitor/Block actions. Sensitive values are redacted before remote processing.
Unknown identities or applications, negated actions, unsupported exception
language, and ambiguous scope return targeted questions. Each tenant publishes
an instruction-retention mode through the same preview, confirmation,
idempotency, and immutable-version workflow as other policy settings. The
default `redacted` mode records a bounded, redacted instruction with its SHA-256
digest. `hash_only` records no instruction text. Both modes retain generator and
model provenance, structured interpretation, assumptions, generated proposal
version, validation, and later review/publication events. Changing the mode
affects future proposals and never rewrites existing immutable versions.

Manual creation remains available if assisted authoring is unavailable. No AI
proposal is active until validation, impact review, and explicit human action
succeed. Manual and AI Draft editors expose the same rule through structured
fields or an editable JSON representation. JSON edits must match the supported
schema, are applied back to the structured model, and receive a fresh
server-side validation and impact preview before any Draft save or activation.
Condition and exception scopes both preserve applications, roles, data types,
and exact keywords through editing, review, and immutable publication.

## Organization onboarding

After download, an authenticated user can join with an email-bound one-time
invitation or a valid App ID, or choose Do this later. Skipping creates a durable
individual evaluation profile. The dashboard keeps a non-blocking Join
organization entry point.

Organization membership is separate from organization administration. Join
credentials grant only `member` or `viewer`; an App ID never grants administrator
authority. Invitation plaintext is returned once, stored only as a digest,
expires, and is consumed atomically. Join and skip operations are idempotent and
audited without storing invitation secrets.

An invitation link places its secret in the URL fragment. The join page removes
that fragment from browser history immediately and exchanges it once through
`/api/onboarding/invitation/resume` for an AES-GCM-sealed, 30-minute `HttpOnly`,
`SameSite=Strict` cookie scoped to `/api/onboarding`. The raw invitation is not
written to local or session storage and is omitted from resumed preview and join
bodies. Database-backed replicas must share the stable deployment audit-HMAC
key used to derive the sealing key; an ephemeral no-database demo intentionally
invalidates a resume on restart.

Joining preserves the installed device identity, local installation, proxy,
TLS, update preferences, and local request history. Local detector and routing
preferences are not transferred automatically and must be reviewed separately.
The organization manages browser workspace membership, the signed browser
session, and policy in the organization workspace. Completing this browser
step does not reconfigure installed clients.

## Operational notes

- Apply through migration 39 before deploying current binaries. Migration 37
  remains the minimum for the database-backed demo's durable role budgets, AI
  authoring retention, lifecycle evidence, and managed-rule telemetry.
- Migration 38's `Down` intentionally retains its additive nullable column.
  Older binaries use explicit column lists and ignore it; retaining it keeps a
  mixed-version rollback from racing enrollment queries or discarding trusted
  enrollment provenance.
- Migration 39's `Down` retains `demo.device_routing_configs`; dropping live
  routing state during rollback would silently revert tenants to AI-only.
- Do not downgrade below migration 37 while immutable history contains
  `policy.rule_bulk_publish`, or below migration 36 while
  `demo.gateway_budget_counters` contains rows. Do not downgrade below
  migration 35 while hash-chained gateway rule outcomes exist, below migration
  34 while AI instruction-retention history exists, or below migration 33
  while policy, client evidence, invitation, or individual-profile rows exist.
  The migrations intentionally refuse destructive downgrade.
- The binary embeds migrations from `internal/store/migrate/sql/` and currently
  pins `MaxKnownVersion` to 39. Use `aifw-admin migrate up|verify` or the
  daemon's `database.auto_migrate: true`; do not treat the top-level
  `migrations/` directory as the runtime migration source.
- Treat HTTP `409` as a stale revision: reload, preview again, and ask the user
  to reconfirm. Treat HTTP `428` as a missing or stale preview/idempotency guard.
- A publication is successful only after the server returns the new revision and
  version. The dashboard must not optimistically change effective state.
- Rotate exposed credentials; never place App IDs, invitations, access tokens,
  or raw sensitive prompt content in logs or policy summaries.
- Dependency catalogs are intentionally conservative and versioned with the
  signed application bundle. A provider adding a new required host can cause a
  feature to fail closed until that vendor-owned host is reviewed and shipped.

## Presentation smoke path

1. Open Applications, preview each mode, and publish a list action.
2. Show the identical mode and new immutable version in Policies.
3. Create a Monitor rule, test it with safe input, preview, and activate it.
4. Show a monitored request and its configured/effective action in evidence.
5. Preview a tenant Block override, apply it, then remove it and show restoration.
6. Disable two rules with one bulk preview and restore an earlier policy version.
7. Create an AI proposal with an exception, review its interpretation, and leave
   it as Draft.
8. Demonstrate Do this later, the persistent Join organization entry point, and
   least-privilege organization membership.
