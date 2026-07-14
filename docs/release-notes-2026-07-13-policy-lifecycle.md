# Policy Lifecycle and Enforcement Release

Release date: July 13, 2026

This release completes the tenant application-policy, rule-lifecycle,
organization-onboarding, and assisted-authoring work introduced in database
migration 33. Migration 34 extends the allowed immutable audit actions for the
AI instruction-retention publication workflow. Migration 35 adds structured
per-rule outcomes to the hash-chained gateway audit record and a shared durable
read model for managed-rule telemetry and drill-down.

## Application access

- Administrators can select one mutually exclusive mode: Allowlist, Denylist,
  or Monitor-only.
- Applications and Policies use the same authoritative tenant policy head,
  backed by immutable versions, and show the same effective state.
- Single and bulk application changes require an inventory-bound impact preview,
  explicit confirmation, the expected policy revision, and an idempotency key.
- Monitor-only saves Allow and Block selections as prepared intent without
  denying traffic.
- Policy history supports inspection and confirmed rollback to an earlier
  document as a new immutable version.

Allowlist is deliberately strict. Enrolled clients route or cover all HTTP(S)
destinations and block every destination that is not explicitly allowed. This
is not limited to the currently known AI inventory. The browser extension must
have broad HTTP(S) host coverage before an Allowlist bundle can become active;
if permission or reconciliation fails, it retains its last verified bundle and
reports a coverage error. Gateway, enrollment, refresh, and local client-control
origins are infrastructure exceptions so policy updates cannot block recovery.

## Rules and evidence

- Rules have separate configured and effective actions: Monitor or Block.
- Lifecycle states are Draft, Pending approval, Active, Disabled, and Archived.
- Create, edit, validate, test, submit, approve, activate, disable, archive,
  bulk change, tenant override, and rollback operations are auditable.
- Active edits publish atomically. A failed replacement leaves the prior Active
  version in force.
- Tenant overrides preserve individual configured actions. Removing an override
  restores them. Fail-closed managed rules cannot be weakened.
- Managed details include purpose, safe detection description, scope,
  exclusions, coverage surfaces, limitations, examples, actions, version,
  activation impact, telemetry availability, related-activity navigation, and
  release-history notice.
- View-only policy access keeps selection and publication controls disabled.
- Bulk controls enable only for a compatible selection of at most 100 rules;
  AI-authored and approval-required Drafts remain individual review operations.
- Block wins when Monitor and Block rules match one request.
- Gateway audit records persist the exact matched rule version, configured and
  effective actions, outcome, and override state inside the canonical hash.
- Managed counts and Rule evidence use the same deduplicated gateway and
  verified-client sources over a documented 30-day window. Reliable zero is
  distinct from evidence-store unavailability, and detector-only flags are not
  counted as lifecycle outcomes.
- Gateway Rule evidence reports detector `catalog_version` separately from the
  `pb_` or `sb_` bundle version carried only by verified clients.
- Managed-rule release notes now identify the active pack content hash and
  distinguish material detector changes from documentation or loader hardening.

Desktop and browser evidence carries a gateway-signed, device-bound proof of
the exact policy and bundle versions. The gateway validates that proof and the
referenced immutable rule metadata before persisting evidence. Match truth is
still identified as client-reported; raw request content is not required.

## Assisted authoring

Create with AI translates a natural-language requirement into supported
structured Draft rules. In a configured live, OpenAI-compatible, or custom
runtime mode, authoring uses that selected upstream and accepts only strict JSON
that the gateway revalidates against known applications, roles, data types, and
Monitor/Block actions. Sensitive values are redacted before remote processing.

Scripted presentation and CI mode use the deterministic constrained authoring
path. Remote failure returns a safe unavailable response and leaves manual rule
creation usable. No proposal can become Active without validation, impact
preview, and explicit human review. Tenants can publish either redacted or
hash-only instruction retention after an impact preview. Redacted mode stores a
bounded, sanitized instruction in protected immutable history; hash-only mode
stores no instruction text. Both retain the instruction digest and structured
provenance, and mode changes do not rewrite older versions.

Rule Drafts can be edited through structured fields or a strict JSON policy
representation. Representation edits reject unsupported fields, must be
explicitly applied, and still pass the normal server validation preview before
save or activation. Exception data types now remain visible and round-trip with
the other exception scope fields.

## Organization onboarding

- After download, users can join an organization or choose Do this later.
- Do this later creates a durable individual evaluation workspace.
- Users can join later without a blocking prompt.
- App IDs and one-time email-bound invitations grant only member or viewer
  access; neither can grant organization administration.
- Invitation plaintext is returned once, stored only as a digest, expires, and
  is consumed atomically.
- Invitation fragments are removed from history immediately and exchanged for
  an AES-GCM-sealed, 30-minute `HttpOnly`, `SameSite=Strict` onboarding cookie.
  Resumed preview/join requests contain no raw invitation, and replicas require
  the same stable deployment key to resume across restarts.
- Joining preserves installed device identity, proxy/TLS/update preferences,
  and local history. Detector/routing preferences require separate review; the
  browser join step does not reconfigure installed clients.

## Deployment notes

1. Apply through migration 35 before deploying the updated gateway, desktop
   client, or browser extension.
2. Do not downgrade below migration 35 while hash-chained gateway rule outcomes
   exist. Do not downgrade below migration 34 while AI instruction-retention
   history exists. Do not downgrade below migration 33 while tenant policy,
   client evidence, invitation, membership, or individual-workspace state
   exists. The migrations refuse destructive downgrade.
3. Enroll or update browser clients and grant broad host coverage before
   publishing Allowlist.
4. Verify the new policy and bundle versions in client health before relying on
   enforcement.
5. Treat HTTP 409 as revision conflict and HTTP 428 as missing or stale preview
   confirmation. Reload, preview again, and reconfirm; do not show optimistic
   success.

## Verification coverage

The release test matrix covers unit and race tests, static/security analysis,
fresh PostgreSQL migrations and immutable-history guards, concurrent and
idempotent publication, desktop and browser bundle validation, application and
rule precedence, evidence proof forgery, stale policy updates, role boundaries,
AI-output validation, onboarding recovery, dashboard contracts, accessibility,
responsive browser flows, and cross-platform client builds.
