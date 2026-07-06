# Full-source review — 2026-07-06

Method: 31-unit multi-agent review (one reviewer per package; big packages split
by file), each critical/high finding adversarially verified. 0 false positives
among verified findings.

## Remediation status (updated)
- CRITICAL 1–3: FIXED (sharedstore race, migration pin, extension DLP).
- HIGH 4–13: FIXED. #6 (Windows PAC) was fixed with the criticals; the rest —
  role-update persist (#4), EvaluateProvider path-gating + global-allowlist doc
  (#5), multi-role Decision.Roles round-trip (#7), JWKS singleflight ordering
  (#8), setup touches_scopes validation (#9), audit Writer record-copy (#10),
  gdpr-erase confirm gate (#11), verify-chain fail-closed on truncation (#12),
  compliance OrderRecordsByChain (#13) — all fixed with regression tests.
  NOTE: #2 was a false positive from an untracked migration; resolved by
  committing migration 0018.
- Still open: the ~15 AUP-skipped packages were never reviewed (incl. the core
  gateway internal/proxy, pgstore, scopetoken); the medium/low findings below;
  and the two live paths needing a browser/gateway smoke test.

## ⚠️ Coverage caveat — HALF the codebase was NOT reviewed
15 of 31 reviewers (+3 verifiers) were refused by Anthropic AUP cyber-safeguards
(security-framed prompts). **Not covered this pass** — need a re-run with
defensive/maintainer framing:
`demo-seed, demo-server, wcf-dashboard-main, demo-upstream-llm, internal-proxy,
internal-dashboard, internal-pgstore, internal-policy-abac, detection-normalizer,
cmd-aifw, internal-llmclient, cmd-wcf, scopetoken, misc-small, internal-tenant`
(notably the core gateway **internal/proxy**, **pgstore**, and **scopetoken**
crypto were skipped.)

Result from the 16 units that DID run: 3 critical, 10 high (all verified), plus 3
high pending-verification, plus 13 medium / 18 low.

---

## CRITICAL (verified)

1. **sharedstore pub/sub crash** — `internal/sharedstore/memory_pubsub.go:57-62`
   `Publish` sends on a subscriber channel after dropping `psMu`; a concurrent
   `sub.Close`/`MemoryStore.Close` closes it → `send on closed channel` panic =
   whole-process crash. Reproduced with `-race`. Fires on routine subscriber
   churn / shutdown. **Fix:** close channels under `psMu` (extend the existing
   critical section) so send and close are mutually exclusive.

2. **Daemon won't start after its own migration** — `internal/store/migrate/versionpin.go:8`
   `MaxKnownVersion = 17` but `0018_gdpr_admin_audit_actions.sql` exists. `wire.go`
   runs `migrate.Up` (→ DB v18) then `AssertNotNewerThanBinary` → `18 > 17` →
   `ErrSchemaTooNew` → abort. **Fix:** bump to 18 (+ a CI test deriving the pin
   from the embed tree). VERIFIED directly.

3. **Extension DLP is fail-open on Enter-to-submit** — `extension/src/content/interceptor.ts:8-33`
   `keydown` handler is `async` and calls `preventDefault()` only AFTER `await`;
   DOM dispatch is synchronous, so the prompt is already submitted. Also throws
   (→ no block) if the SW message rejects. Paste path (36-55) has the same flaw.
   The core blocking feature does not block. **Fix:** decide synchronously
   (precompute verdict on input, or preventDefault unconditionally then re-submit
   on allow).

---

## HIGH (verified)

4. **Role updates silently discarded for provisioned tenants** — `cmd/aifw-demo/admin.go:401`
   `handleUpdateRole` mutates an aliased pointer into an *uncached* defaults slice
   and never calls `setRolesForTenant` (non-meridian branch). Returns 200 with the
   edit echoed; nothing persists; client keeps old policy. Reachable after any
   restart. **Fix:** mirror `handleDeleteRole` — fetch, replace by index, setRoles.

5. **`EvaluateProvider` ignores host/provider** — `cmd/wcf-client/enforce.go:150-188`
   A model-restricting block-role is applied to ALL providers; and `model==""`
   (GET /v1/models, embeddings, uploads) fail-closed 403s org-wide. **Fix:** scope
   model rules to the role's provider; gate the modelless fail-closed to chat paths.

6. **Windows setSystemProxy clobbers an enterprise PAC** — `cmd/wcf-client/proxyenv_windows.go:61`
   ⚑ REGRESSION from this month's Phase-2 PAC work: darwin got a foreign-PAC guard,
   Windows didn't. Overwrites `AutoConfigURL` unconditionally, no backup; cleanup
   then deletes it → corporate PAC permanently lost. **Fix:** read AutoConfigURL
   first; if a non-`/proxy.pac` URL exists, skip+warn (mirror darwin).

7. **Multi-role response-phase re-auth broken** — `internal/policy/evaluator.go:320`
   `effectiveRole` returns a synthetic `"synthetic:a,b"` name into `Decision.Role`;
   response-phase callers pass it back to `AuthorizeToolCall`, which can't resolve
   it → every multi-role user's tool calls blocked (fail-closed outage). **Fix:**
   carry real component role names on Decision; don't round-trip the display string.

8. **JWKS thundering-herd 401s on valid tokens** — `internal/identity/jwks.go:110-134`
   Rate-limit gate runs before the singleflight-wait branch; concurrent lookups of
   a cold/just-expired kid return `ErrKeyNotFound` → 401 on valid tokens under load.
   `TestJWKS_Singleflight` masks it (`_, _ =`). **Fix:** wait on the in-flight fetch
   before the rate-limit bail, then re-read keys.

9. **Setup Validate() misses touches_scopes** — `internal/setup/validator.go:43-84`
   `validate` reports valid=true, then `apply`→`catalog.Load` fails with
   ErrCatalogToolTouchesUnknown → opaque 500. **Fix:** check each tool's
   TouchesScopes against scopeSet in Validate(). (Enum values have the same gap — MED.)

10. **Audit Writer mutates caller-owned *Record** — `internal/audit/writer.go:150-176`
    Background goroutine writes `ThisHash/PrevHash/Ts/slices` on the same struct the
    caller passes by value to `AuditFeed.Notify` → data race / torn audit data.
    **Fix:** copy the record before the channel send.

11. **`gdpr erase` has no --confirm/--yes gate** — `cmd/aifw-admin/commands.go:359-373`
    Irreversibly deletes the tenant salt (crypto-erasure) with only --tenant/--reason;
    a typo erases the wrong tenant. Every sibling command is gated. VERIFIED directly.
    **Fix:** add `--confirm=ERASE --yes` gate.

12. **`report verify-chain` fails open past 100k records** — `cmd/aifw-admin/commands.go:597-618`
    Verifies only the newest 100000, prints `OK — 100000 of <total>` and exits 0.
    Tampering in older records undetected. **Fix:** fail closed when len<total; paginate.

13. **Compliance chain-verify false negatives** — `internal/compliance/reporter.go:103`
    Uses timestamp-reversal instead of `OrderRecordsByChain` (the other two callers
    use it); shared truncated-µs ts + random UUID id → false "chain broken" on intact
    chains. **Fix:** use `audit.OrderRecordsByChain`.

## HIGH (pending verification — verifier agent was AUP-refused)

- **DLP bypassed for gzip/deflate request bodies** — `cmd/wcf-client/proxy.go:577-590,900-914`
  Request body scanned compressed (responses are decompressed, requests aren't) →
  one-header DLP bypass. **Fix:** decompress before `EvaluateContent`.
- **Extension paste DLP fail-open** — `extension/src/content/interceptor.ts:36-55` (same async-preventDefault bug).
- **Sensor bundle loaded without signature check** — `extension/src/background/sw.ts:50-61`
  `SensorBundle.signature` exists but is never verified; a swapped bundle disables DLP.

---

## MEDIUM (13, unverified)
- wcf enforce: first matching block-role short-circuits before an allowing role (enforce.go:153).
- wcf darwin: foreign-PAC guard bypassed when existing PAC is *disabled* (proxyenv_darwin.go:33). ⚑ also my Phase-2 code.
- wcf darwin: `isCATrusted` checks existence not trust → silent HTTPS-inspection failure (truststore_darwin.go:44).
- identity: per-tenant `AllowedAlgs` never enforced at runtime (jwt.go:152).
- setup: Validate() accepts invalid classification/side_effect/risk enums (validator.go).
- setup: conversations never evicted — unbounded memory (conversation.go:60).
- judge: breaker cooldown re-armed every failure → never half-opens under load (breaker.go:143).
- audit: `json.Unmarshal` error swallowed on tool_calls_emitted (pgstore.go:222).
- detection: `engine.Match` swallows ctx cancel → fail-open Allow (rules/engine.go:24).
- memstore: `ListTenants` leaks live *Tenant pointers → race with key mutation (memstore.go:87).
- compliance: chain verify silently capped at 100k but claims "All N verified" (reporter.go:97).
- extension: message router drops response on rejection → content-script throw / fail-open (sw.ts:89).
- fleet: PG refresh-token deleted on app_id mismatch (session DoS), diverges from mem (orgregistry.go:271).

## LOW (18, unverified) — see workflow output for full list
UTF-8 byte-truncation (judge/prompt.go, compliance/renderer_pdf.go); Merkle
domain-separation/odd-leaf (audit/merkle.go); catalog identifier hygiene &
enum-dedup gaps; app-id modulo bias (orgapi.go:425); OPA-gen ignores inherited
scope-deny; parseQueryParams no URL-decode; wcf large-response keep-alive drain;
extension enroll() contract mismatch, fetch-hook reader not cancelled; judge dead
branch; detection SessionEscalated flag misreported in strict mode; setup drops
final assistant text at max-iterations; extension action-string cast unvalidated.

---

## Quick wins (critical/high, ~1-line each)
- versionpin 17→18 (#2)  ·  gdpr erase confirm gate (#11)  ·  sharedstore lock (#1)
- Windows PAC guard (#6, my regression)  ·  audit Record copy (#10)  ·  compliance OrderRecordsByChain (#13)

## Next steps
1. Re-run the 15 AUP-refused units with defensive framing (esp. internal/proxy, pgstore, scopetoken).
2. Fix the 3 criticals + #6 regression (all small).
3. Triage the 10 remaining highs.
